from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rts_network  # noqa: E402

needs_dns = pytest.mark.skipif(not rts_network.has_dns(), reason="no DNS resolution here")


# ------------------------------------------------------------------ entry parsing
def test_packages_preset_expands():
    entries, errors = rts_network.parse_allowlist(["packages"], resolve=False)
    assert errors == []
    assert len(entries) == 7
    assert {e.name for e in entries} == set(rts_network.PACKAGES_PRESET)
    assert all(e.port == 443 and e.source == "packages" for e in entries)


def test_invalid_entries_are_refused():
    bad = [
        "localhost:443", "127.0.0.1:443", "[::1]:443", "169.254.169.254:80",
        "0.0.0.0:443", "224.0.0.1:443", "100.64.1.1:443", "[fe80::1]:443",
        "example.com:22", "example.com:0", "example.com:70000",
        "198.51.100.7", "[2001:db8::1]", "*.example.com", "ex ample.com:443",
        "example.com/x", "", "packages:443",
    ]
    for entry in bad:
        with pytest.raises(ValueError):
            rts_network.parse_entry(entry)
    _entries, errors = rts_network.parse_allowlist(["127.0.0.1:443", "x.com:22"], resolve=False)
    assert len(errors) == 2
    _entries, errors = rts_network.parse_allowlist("example.com:443", resolve=False)
    assert errors and "must be a list" in errors[0]


def test_valid_entries_and_default_ports():
    entry = rts_network.parse_entry("198.51.100.7:8443")[0]
    assert (entry.name, entry.port, entry.ips) == (None, 8443, ("198.51.100.7",))
    entry = rts_network.parse_entry("[2001:db8::1]:8443")[0]
    assert (entry.port, entry.ips) == (8443, ("2001:db8::1",))
    entry = rts_network.parse_entry("example.com")[0]
    assert (entry.name, entry.port, entry.source) == ("example.com", 443, "example.com")
    entry = rts_network.parse_entry("example.com:8443")[0]
    assert entry.port == 8443


def test_entry_limit_counts_expanded_entries():
    entries, errors = rts_network.parse_allowlist(["x%d.com" % i for i in range(64)], resolve=False)
    assert errors == [] and len(entries) == 64
    _entries, errors = rts_network.parse_allowlist(["x%d.com" % i for i in range(65)], resolve=False)
    assert errors and "exceeds the limit" in errors[0]


@needs_dns
def test_name_entries_resolve_and_pin():
    entries, errors = rts_network.parse_allowlist(["one.one.one.one"])
    assert errors == []
    assert entries[0].name == "one.one.one.one"
    assert "1.1.1.1" in entries[0].ips
    _entries, errors = rts_network.parse_allowlist(["does-not-exist.invalid"])
    assert errors and "does not resolve" in errors[0]


# ------------------------------------------------------------------ proxy
def _echo_upstream() -> tuple[int, threading.Thread]:
    """A tiny upstream that echoes the request line back in the response body."""
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    port = server.getsockname()[1]

    def run():
        while True:
            conn, _ = server.accept()
            def handle(client):
                try:
                    data = client.recv(65_536)
                    body = b"echo:" + data.split(b"\r\n", 1)[0]
                    client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                                   b"Connection: close\r\n\r\n%s" % (len(body), body))
                except OSError:
                    pass
                finally:
                    client.close()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread


def _start_proxy(tmp_path: Path, port: int) -> tuple[Path, Path, subprocess.Popen]:
    # Operator-facing entries may not name loopback, but the proxy only checks
    # (ip, port) membership, so tests pin it directly to exercise the decision.
    entries = [{"source": f"127.0.0.1:{port}", "name": None, "port": port, "ips": ["127.0.0.1"]}]
    entries_path = tmp_path / "entries.json"
    entries_path.write_text(json.dumps(entries))
    socket_path = tmp_path / "proxy.sock"
    audit_path = tmp_path / "network.jsonl"
    proc = subprocess.Popen(
        [sys.executable, str(HERE / "rts_network.py"), "proxy",
         "--socket", str(socket_path), "--entries", str(entries_path),
         "--network-jsonl", str(audit_path)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    for _ in range(100):
        if socket_path.exists() or proc.poll() is not None:
            break
        time.sleep(0.05)
    assert socket_path.exists(), "the proxy did not create its socket"
    return socket_path, audit_path, proc


def _stop_proxy(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def _connect(socket_path: Path, target: str) -> tuple[socket.socket, bytes]:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
    client.connect(str(socket_path))
    client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    response = b""
    while b"\r\n\r\n" not in response and len(response) < 4096:
        chunk = client.recv(1024)
        if not chunk:
            break
        response += chunk
    return client, response


def _exchange(client: socket.socket, request: bytes) -> bytes:
    client.sendall(request)
    data = b""
    while True:
        chunk = client.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def test_proxy_allows_denies_and_audits(tmp_path: Path):
    port, _ = _echo_upstream()
    socket_path, audit_path, proc = _start_proxy(tmp_path, port)
    try:
        # allowed HTTP CONNECT, with traffic flowing through the tunnel
        client, response = _connect(socket_path, f"127.0.0.1:{port}")
        assert response.startswith(b"HTTP/1.1 200"), response
        assert b"echo:GET /ping" in _exchange(
            client, b"GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        client.close()
        # denied: a different port on the same host
        client, response = _connect(socket_path, "127.0.0.1:9")
        assert response.startswith(b"HTTP/1.1 403"), response
        client.close()
        # denied: refused port
        client, response = _connect(socket_path, "127.0.0.1:22")
        assert response.startswith(b"HTTP/1.1 403"), response
        client.close()
        # allowed SOCKS5 CONNECT
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10)
        client.connect(str(socket_path))
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + port.to_bytes(2, "big"))
        reply = client.recv(10)
        assert reply[1] == 0, reply
        assert b"echo:GET /socks" in _exchange(
            client, b"GET /socks HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        client.close()
        # denied SOCKS5 CONNECT
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10)
        client.connect(str(socket_path))
        client.sendall(b"\x05\x01\x00")
        client.recv(2)
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + (9).to_bytes(2, "big"))
        assert client.recv(10)[1] == 0x02
        client.close()
        # allowed absolute-form HTTP proxying
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(10)
        client.connect(str(socket_path))
        request = (f"GET http://127.0.0.1:{port}/abs HTTP/1.1\r\n"
                   "Host: x\r\nConnection: close\r\n\r\n").encode()
        data = _exchange(client, request)
        assert b"echo:GET /abs HTTP/1.1" in data, data
        client.close()
        # the probe helper uses the same path as the guest would
        ok, detail = rts_network.probe_via_proxy(socket_path, "127.0.0.1", port)
        assert ok, detail
        ok, detail = rts_network.probe_via_proxy(socket_path, "127.0.0.1", 9)
        assert not ok and "403" in detail, detail
    finally:
        _stop_proxy(proc)

    time.sleep(0.3)
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert any(r["event"] == "listen" for r in records)
    connections = [r for r in records if r["event"] == "connection"]
    assert [r["verdict"] for r in connections].count("allowed") == 4  # connect, socks5, absolute, probe
    assert [r["verdict"] for r in connections].count("denied") == 4  # port 9, port 22, socks port 9, probe port 9
    tunneled = [r for r in connections if r["verdict"] == "allowed" and r["bytes"] > 0]
    assert {r["proto"] for r in tunneled} == {"http-connect", "socks5", "http-absolute"}


def test_stage_source_sets_up_the_relay_and_drops_capabilities():
    stage = rts_network.STAGE_SOURCE
    compile(stage, "stage.py", "exec")  # the generated stage must be valid python
    assert "SIOCSIFFLAGS" in stage and "PR_CAPBSET_DROP" in stage
    assert "RTS_PROXY_LISTEN" in stage and "RTS_STAGE_CMD" in stage
    assert 'startswith("RTS_")' in stage  # the RTS_* env is not visible to the command
    target = Path("/tmp/rts-stage-check.py")
    rts_network.write_stage_file(target)
    try:
        assert target.read_text() == stage
        result = subprocess.run([sys.executable, str(target)], capture_output=True, text=True, timeout=10)
        assert result.returncode != 0
        assert "RTS_PROXY_SOCKET and RTS_STAGE_CMD are required" in result.stderr
    finally:
        target.unlink(missing_ok=True)
