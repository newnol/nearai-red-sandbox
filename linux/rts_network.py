#!/usr/bin/env python3
"""rts-network: host:port allowlist proxy and audit for the rts-linux sandbox.

This implements the upstream NEAR AI Red SandBox network contract
(docs/operations.md, "Network access") for the Linux prototype:

- entries: the `packages` preset, a host name (`name` or `name:port`), or an IP
  address with a port (`ip:port`, IPv6 as `[addr]:port`); the port defaults to
  443 for names; there are no wildcards and no UDP;
- refused before anything runs: ports 0 and 22, loopback, link-local (which
  covers the cloud metadata address), unspecified, multicast and
  100.64.0.0/10 addresses, `localhost`, unresolvable names, names that resolve
  only to refused ranges, and more than 64 expanded entries;
- enforcement: the jail gets a network namespace with loopback only, brought up
  by a small stage program that then drops its capabilities and execs the
  command. The only way out is a local relay that forwards to this proxy over a
  unix-domain socket bind-mounted into the jail. The proxy runs on the host
  outside the jail, resolves names itself, admits only pinned ip:port
  destinations, and writes every allowed and denied connection to
  `network.jsonl`;
- probing: the launcher probes each expanded entry once through the proxy after
  boot; a failure ends the session naming the entry.

Like everything in linux/, this is a prototype: the audit is not chain-signed,
there are no byte or rate caps, and the check is by destination IP only (a
host on a shared CDN admits the CDN's other sites on the same addresses),
matching the upstream semantics.

Usage (called by rts_linux.py, not normally by hand):

  rts_network.py proxy --socket PATH --entries PATH --network-jsonl PATH
"""
from __future__ import annotations

import argparse
import dataclasses
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

# The same preset as the macOS launcher: package registries on 443.
PACKAGES_PRESET = {
    "dl-cdn.alpinelinux.org": 443,
    "pypi.org": 443,
    "files.pythonhosted.org": 443,
    "registry.npmjs.org": 443,
    "index.crates.io": 443,
    "static.crates.io": 443,
    "crates.io": 443,
}
MAX_ENTRIES = 64
REFUSED_PORTS = {0, 22}
DEFAULT_PORT = 443
CGNAT = ipaddress.ip_network("100.64.0.0/10")
CONNECT_TIMEOUT = 15.0


@dataclasses.dataclass(frozen=True)
class Entry:
    """One expanded allowlist destination, with the addresses pinned at launch."""

    source: str  # the entry as written, or "packages" for preset members
    name: str | None  # None for raw-IP entries
    port: int
    ips: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"source": self.source, "name": self.name, "port": self.port, "ips": list(self.ips)}


def _refused_ip_reason(raw: str) -> str | None:
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return None  # names are checked after resolution
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local (includes the cloud metadata address)"
    if addr.is_multicast:
        return "multicast"
    if addr.is_unspecified:
        return "unspecified"
    if addr.version == 4 and addr in CGNAT:
        return "100.64.0.0/10"
    return None


def _split_host_port(raw: str) -> tuple[str, int | None]:
    """Split `name`, `name:port`, `ip:port` or `[v6]:port` into (host, port)."""
    entry = raw.strip()
    if not entry:
        raise ValueError("empty entry")
    if entry.startswith("["):
        host, _, rest = entry[1:].partition("]")
        if not rest:
            raise ValueError("an IPv6 entry needs a port: [addr]:port")
        if not rest.startswith(":") or not rest[1:].isdigit():
            raise ValueError("an IPv6 entry needs a port: [addr]:port")
        return host, int(rest[1:])
    if ":" in entry:
        host, _, port = entry.rpartition(":")
        if not host:
            raise ValueError("empty host")
        if not port.isdigit():
            raise ValueError("malformed entry")
        return host, int(port)
    return entry, None


def parse_entry(raw: str) -> list[Entry]:
    """Parse one allowlist entry into 0..n expanded Entries (no DNS yet)."""
    if not isinstance(raw, str):
        raise ValueError("entry must be a string")
    entry = raw.strip()
    if entry.lower() == "packages":
        return [Entry(source="packages", name=host, port=port) for host, port in PACKAGES_PRESET.items()]
    if any(c in entry for c in "*?/"):
        raise ValueError("wildcards and path separators are not allowed in an entry")
    if any(c.isspace() for c in entry):
        raise ValueError("whitespace is not allowed in an entry")
    host, port = _split_host_port(entry)
    if host.lower() == "packages":
        raise ValueError("the packages preset takes no port")
    if port is None:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            port = DEFAULT_PORT  # a bare name defaults to 443
        else:
            raise ValueError("an IP entry needs a port: ip:port")
    if not 1 <= port <= 65_535:
        raise ValueError(f"port {port} is out of range")
    if port in REFUSED_PORTS:
        raise ValueError(f"port {port} is refused")
    if host.lower() == "localhost":
        raise ValueError("localhost entries are refused; name a LAN address instead")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return [Entry(source=entry, name=host, port=port)]
    reason = _refused_ip_reason(host)
    if reason:
        raise ValueError(f"{host} is a refused address ({reason})")
    return [Entry(source=entry, name=None, port=port, ips=(host,))]


def _resolve(name: str) -> tuple[str, ...]:
    """Resolve a name on the host, keeping only admissible addresses."""
    seen: list[str] = []
    for _, _, _, _, sockaddr in socket.getaddrinfo(name, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
        raw = sockaddr[0]
        if raw in seen or _refused_ip_reason(raw):
            continue
        seen.append(raw)
    return tuple(seen)


def parse_allowlist(raw: object, resolve: bool = True) -> tuple[list[Entry], list[str]]:
    """Expand and validate the whole `network.allow` list.

    Returns (entries, errors). With resolve=True, name entries are resolved and
    pinned here; the proxy later admits only these addresses.
    """
    if not isinstance(raw, list):
        return [], ["network.allow must be a list of strings"]
    entries: list[Entry] = []
    errors: list[str] = []
    for index, item in enumerate(raw):
        try:
            expanded = parse_entry(item)
        except ValueError as exc:
            errors.append(f"network.allow[{index}]: {exc}")
            continue
        for entry in expanded:
            if resolve and entry.name is not None and not entry.ips:
                try:
                    ips = _resolve(entry.name)
                except OSError as exc:
                    errors.append(f"network.allow[{index}]: {entry.name} does not resolve ({exc})")
                    continue
                if not ips:
                    errors.append(f"network.allow[{index}]: {entry.name} resolves only to refused addresses")
                    continue
                entry = dataclasses.replace(entry, ips=ips)
            entries.append(entry)
    if not errors and len(entries) > MAX_ENTRIES:
        errors.append(f"{len(entries)} entries (after preset expansion) exceeds the limit of {MAX_ENTRIES}")
    return entries, errors


def allowed_set(entries: list[Entry]) -> set[tuple[str, int]]:
    return {(ip, entry.port) for entry in entries for ip in entry.ips}


def has_dns() -> bool:
    try:
        socket.getaddrinfo("one.one.one.one", None)
    except OSError:
        return False
    return True


# ------------------------------------------------------------------ audit
class NetworkAudit:
    """Append-only JSONL audit: one record per allowed or denied connection."""

    def __init__(self, path: Path | str):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._file = self._path.open("a", encoding="utf-8")

    def record(self, **fields) -> None:
        row = {"ts": round(time.time(), 3)}
        row.update(fields)
        line = json.dumps(row, sort_keys=True)
        with self._lock:
            self._file.write(line + "\n")
            self._file.flush()

    def close(self) -> None:
        with self._lock:
            self._file.close()


# ------------------------------------------------------------------ proxy
class AllowlistProxy:
    """Host-side proxy: HTTP CONNECT + SOCKS5 over a unix socket, allowlist only."""

    def __init__(self, socket_path: Path | str, entries: list[Entry], audit: NetworkAudit,
                 connect_timeout: float = CONNECT_TIMEOUT):
        self.socket_path = Path(socket_path)
        self.allowed = allowed_set(entries)
        self.audit = audit
        self.connect_timeout = connect_timeout

    # -- destination handling
    def _candidates(self, host: str) -> list[str]:
        """Resolve a requested destination to candidate addresses.

        Refused ranges are entry-time concerns: they cannot be pinned in an
        allowlist, so a plain IP:port membership check denies them here
        without a second range check. Candidate resolutions are filtered for
        the audit note only.
        """
        try:
            ipaddress.ip_address(host)
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            except OSError:
                return []
            out: list[str] = []
            for _, _, _, _, sockaddr in infos:
                raw = sockaddr[0]
                if raw not in out and not _refused_ip_reason(raw):
                    out.append(raw)
            return out
        return [host]

    def _decide(self, host: str, port: int) -> tuple[list[str], list[str]]:
        """Return (admitted candidates, all resolved candidates)."""
        candidates = self._candidates(host)
        admitted = [ip for ip in candidates if (ip, port) in self.allowed]
        return admitted, candidates

    def _connect(self, candidates: list[str], port: int) -> socket.socket:
        last: Exception | None = None
        for ip in candidates:
            try:
                upstream = socket.create_connection((ip, port), timeout=self.connect_timeout)
                upstream.settimeout(None)
                return upstream
            except OSError as exc:
                last = exc
        raise OSError(last or "no address")

    # -- tunnel plumbing
    @staticmethod
    def _pump(src: socket.socket, dst: socket.socket) -> int:
        total = 0
        try:
            while True:
                data = src.recv(65_536)
                if not data:
                    break
                dst.sendall(data)
                total += len(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        return total

    def _tunnel(self, client: socket.socket, upstream: socket.socket,
                proto: str, host: str, ip: str, port: int) -> None:
        thread = threading.Thread(target=self._pump, args=(client, upstream), daemon=True)
        thread.start()
        total = self._pump(upstream, client)
        thread.join(timeout=5)
        try:
            client.close()
            upstream.close()
        except OSError:
            pass
        self.audit.record(event="connection", verdict="allowed", proto=proto,
                          host=host, ip=ip, port=port, bytes=total)

    def _deny(self, client: socket.socket, proto: str, host: str, port: int,
              note: str, refused: bytes) -> None:
        self.audit.record(event="connection", verdict="denied", proto=proto,
                          host=host, ip=None, port=port, note=note)
        try:
            client.sendall(refused)
            client.close()
        except OSError:
            pass

    # -- protocols
    def _serve_http(self, client: socket.socket, head: bytes) -> None:
        try:
            first, _, _rest = head.partition(b"\r\n")
            parts = first.split()
            if len(parts) != 3:
                raise ValueError("malformed request line")
            method, target, _version = (p.decode("latin-1") for p in parts)
            if method.upper() == "CONNECT":
                host, _, port_text = target.rpartition(":")
                if not host or not port_text.isdigit():
                    raise ValueError("malformed CONNECT target")
                self._serve_connect(client, host, int(port_text))
                return
            if method.upper() in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"} and \
                    target.lower().startswith(("http://", "https://")):
                self._serve_absolute(client, head, method, target)
                return
            self._deny(client, "http", method, 0, "only CONNECT and absolute-form proxying are supported",
                       b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n")
        except (ValueError, IndexError):
            self._deny(client, "http", "", 0, "malformed request",
                       b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")

    def _serve_connect(self, client: socket.socket, host: str, port: int) -> None:
        if not 1 <= port <= 65_535 or port in REFUSED_PORTS:
            self._deny(client, "http-connect", host, port, f"port {port} is refused",
                       b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        admitted, candidates = self._decide(host, port)
        if not admitted:
            note = "no allowed address" + (f" (resolved: {','.join(candidates)})" if candidates else "")
            self._deny(client, "http-connect", host, port, note,
                       b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        try:
            upstream = self._connect(admitted, port)
        except OSError as exc:
            self.audit.record(event="connection", verdict="upstream-failed", proto="http-connect",
                              host=host, ip=admitted[0], port=port, note=str(exc))
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                client.close()
            except OSError:
                pass
            return
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self._tunnel(client, upstream, "http-connect", host, admitted[0], port)

    def _serve_absolute(self, client: socket.socket, head: bytes, method: str, target: str) -> None:
        from urllib.parse import urlsplit

        split = urlsplit(target)
        host = split.hostname or ""
        port = split.port or (443 if split.scheme == "https" else 80)
        admitted, candidates = self._decide(host, port)
        if not admitted:
            note = "no allowed address" + (f" (resolved: {','.join(candidates)})" if candidates else "")
            self._deny(client, "http-absolute", host, port, note,
                       b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        try:
            upstream = self._connect(admitted, port)
        except OSError as exc:
            self.audit.record(event="connection", verdict="upstream-failed", proto="http-absolute",
                              host=host, ip=admitted[0], port=port, note=str(exc))
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                client.close()
            except OSError:
                pass
            return
        path = split.path or "/"
        if split.query:
            path += "?" + split.query
        head_lines = head.split(b"\r\n", 1)
        rewritten = head_lines[0].replace(
            target.encode("latin-1"), path.encode("latin-1"), 1)
        forwarded = rewritten + (b"\r\n" + head_lines[1] if len(head_lines) > 1 else b"")
        upstream.sendall(forwarded)
        self._tunnel(client, upstream, "http-absolute", host, admitted[0], port)

    def _serve_socks5(self, client: socket.socket, greeting: bytes) -> None:
        reply = b"\x05\x00"  # no authentication
        client.sendall(reply)
        try:
            request = b""
            while len(request) < 8:
                chunk = client.recv(512)
                if not chunk:
                    client.close()
                    return
                request += chunk
            version, cmd, _rsv, atyp = request[0], request[1], request[2], request[3]
            if version != 5 or cmd != 1:
                self._socks_reply(client, 0x07)  # command not supported
                return
            if atyp == 1:
                host = socket.inet_ntoa(request[4:8])
                rest = request[8:]
            elif atyp == 3:
                name_len = request[4]
                while len(request) < 5 + name_len + 2:
                    chunk = client.recv(512)
                    if not chunk:
                        client.close()
                        return
                    request += chunk
                host = request[5:5 + name_len].decode("latin-1")
                rest = request[5 + name_len:]
            elif atyp == 4:
                while len(request) < 22:
                    chunk = client.recv(512)
                    if not chunk:
                        client.close()
                        return
                    request += chunk
                host = socket.inet_ntop(socket.AF_INET6, request[4:20])
                rest = request[20:]
            else:
                self._socks_reply(client, 0x08)  # address type not supported
                return
            port = int.from_bytes(rest[:2], "big")
            if not 1 <= port <= 65_535 or port in REFUSED_PORTS:
                self._deny_socks(client, host, port, f"port {port} is refused", 0x02)
                return
            admitted, candidates = self._decide(host, port)
            if not admitted:
                note = "no allowed address" + (f" (resolved: {','.join(candidates)})" if candidates else "")
                self._deny_socks(client, host, port, note, 0x02)
                return
            try:
                upstream = self._connect(admitted, port)
            except OSError as exc:
                self.audit.record(event="connection", verdict="upstream-failed", proto="socks5",
                                  host=host, ip=admitted[0], port=port, note=str(exc))
                self._socks_reply(client, 0x01)
                return
            self._socks_reply(client, 0x00)
            self._tunnel(client, upstream, "socks5", host, admitted[0], port)
        except (OSError, IndexError, ValueError):
            try:
                client.close()
            except OSError:
                pass

    def _socks_reply(self, client: socket.socket, rep: int) -> None:
        try:
            client.sendall(b"\x05" + bytes([rep]) + b"\x00\x01" + b"\x00" * 4 + b"\x00" * 2)
            if rep != 0:
                client.close()
        except OSError:
            pass

    def _deny_socks(self, client: socket.socket, host: str, port: int, note: str, rep: int) -> None:
        self.audit.record(event="connection", verdict="denied", proto="socks5",
                          host=host, ip=None, port=port, note=note)
        self._socks_reply(client, rep)

    # -- accept loop
    def handle(self, client: socket.socket) -> None:
        client.settimeout(30)
        try:
            first = client.recv(64)
            if not first:
                client.close()
                return
            client.settimeout(None)
            if first[0] == 0x05:
                self._serve_socks5(client, first)
                return
            head = first
            while b"\r\n\r\n" not in head and len(head) < 8192:
                chunk = client.recv(4096)
                if not chunk:
                    break
                head += chunk
            self._serve_http(client, head)
        except OSError:
            try:
                client.close()
            except OSError:
                pass

    def serve(self) -> None:
        path = self.socket_path
        if path.exists():
            path.unlink()
        path.parent.mkdir(parents=True, exist_ok=True)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0)
        try:
            server.bind(str(path))
            os.chmod(path, 0o666)  # connectable through the jail's read-only bind
        finally:
            os.umask(old_umask)
        server.listen(128)
        self.audit.record(event="listen", socket=str(path), entries=len(self.allowed))
        while True:
            client, _ = server.accept()
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()


# ------------------------------------------------------------------ probe (client side)
def probe_via_proxy(socket_path: Path | str, ip: str, port: int, timeout: float = 10.0) -> tuple[bool, str]:
    """Probe one allowlist destination through the proxy, like the guest would."""
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
        sock.sendall(f"CONNECT {ip}:{port} HTTP/1.1\r\nHost: {ip}:{port}\r\n\r\n".encode())
        status = b""
        while b"\r\n" not in status and len(status) < 128:
            chunk = sock.recv(64)
            if not chunk:
                break
            status += chunk
        sock.close()
    except OSError as exc:
        return False, str(exc)
    line = status.split(b"\r\n", 1)[0].decode("latin-1") or "no response"
    parts = line.split()
    return (len(parts) > 1 and parts[1] == "200"), line


# ------------------------------------------------------------------ jail stage
# Runs inside the bwrap jail as pid 1. It brings loopback up in the private
# network namespace (the only interface there), starts the local relay that
# forwards 127.0.0.1:1080 to the host proxy's unix socket, drops every
# capability it can, and execs the command. When the command exits, the PID
# namespace is torn down and the relay dies with it.
STAGE_SOURCE = '''#!/usr/bin/env python3
"""Jail stage for the rts-linux allowlist proxy (generated; do not edit)."""
import ctypes
import os
import platform
import socket
import struct
import sys
import threading

SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
IFF_UP = 0x1
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
CAP_LAST = 40
CAPSET_NR = {"x86_64": 126, "aarch64": 126, "riscv64": 126, "armv8l": 126,
             "i686": 185, "i386": 185, "armv7l": 185, "armv6l": 185}


def die(message):
    sys.stderr.write("rts stage: " + message + "\\n")
    raise SystemExit(1)


def bring_loopback_up():
    libc = ctypes.CDLL(None, use_errno=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        buf = ctypes.create_string_buffer(40)
        buf.raw = b"lo" + b"\\0" * 38
        if libc.ioctl(sock.fileno(), SIOCGIFFLAGS, buf) < 0:
            die("cannot read lo flags (errno %s)" % ctypes.get_errno())
        flags = struct.unpack_from("H", buf, 16)[0]
        struct.pack_into("H", buf, 16, flags | IFF_UP)
        if libc.ioctl(sock.fileno(), SIOCSIFFLAGS, buf) < 0:
            die("cannot bring lo up (errno %s)" % ctypes.get_errno())
    finally:
        sock.close()


def drop_capabilities():
    """Drop everything the stage no longer needs before exec.

    The capability bounding set is per-thread, so the relay child drops its own
    after fork and the parent drops before exec. PR_SET_NO_NEW_PRIVS plus an
    empty bounding set means the exec'd shell starts with no capabilities, the
    same end state as bwrap --cap-drop ALL; capset() is also attempted because
    the relay child never execs.
    """
    libc = ctypes.CDLL(None)
    for cap in range(CAP_LAST + 1):
        libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)
    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    try:
        capset = getattr(libc, "capset", None)
        header = ctypes.create_string_buffer(struct.pack("II", 0x20080522, 0))
        data = ctypes.create_string_buffer(b"\\0" * 24)
        if capset is not None:
            capset(header, data)
        else:
            nr = CAPSET_NR.get(platform.machine())
            if nr is not None:
                libc.syscall(ctypes.c_long(nr), header, data)
    except Exception:
        pass


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def join(client, upstream):
    thread = threading.Thread(target=pump, args=(client, upstream), daemon=True)
    thread.start()
    pump(upstream, client)
    thread.join(timeout=5)
    try:
        client.close()
        upstream.close()
    except OSError:
        pass


def run_relay(server, socket_path):
    while True:
        client, _ = server.accept()
        try:
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.connect(socket_path)
        except OSError:
            client.close()
            continue
        threading.Thread(target=join, args=(client, upstream), daemon=True).start()


def main():
    listen = os.environ.get("RTS_PROXY_LISTEN", "127.0.0.1:1080")
    socket_path = os.environ.get("RTS_PROXY_SOCKET")
    command = os.environ.get("RTS_STAGE_CMD")
    if not socket_path or not command:
        die("RTS_PROXY_SOCKET and RTS_STAGE_CMD are required")
    host, _, port_text = listen.rpartition(":")
    port = int(port_text)
    bring_loopback_up()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(128)
    pid = os.fork()
    if pid == 0:
        drop_capabilities()
        run_relay(server, socket_path)
        return
    server.close()
    drop_capabilities()
    for key in list(os.environ):
        if key.startswith("RTS_"):
            del os.environ[key]
    os.execvp("/bin/sh", ["/bin/sh", "-c", command])


if __name__ == "__main__":
    main()
'''


def write_stage_file(path: Path | str) -> None:
    Path(path).write_text(STAGE_SOURCE, encoding="utf-8")
    Path(path).chmod(0o755)


# ------------------------------------------------------------------ CLI
def proxy_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rts-network")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("proxy", help="run the allowlist proxy on a unix socket")
    p.add_argument("--socket", required=True)
    p.add_argument("--entries", required=True, help="entries.json written by rts-linux launch")
    p.add_argument("--network-jsonl", required=True)
    p.add_argument("--connect-timeout", type=float, default=CONNECT_TIMEOUT)
    args = parser.parse_args(argv)
    entries_data = json.loads(Path(args.entries).read_text())
    entries = [
        Entry(source=item["source"], name=item.get("name"), port=item["port"], ips=tuple(item.get("ips") or ()))
        for item in entries_data
    ]
    audit = NetworkAudit(args.network_jsonl)
    proxy = AllowlistProxy(args.socket, entries, audit, connect_timeout=args.connect_timeout)
    try:
        proxy.serve()
    except KeyboardInterrupt:
        pass
    finally:
        audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(proxy_main())
