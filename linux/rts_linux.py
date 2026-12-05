#!/usr/bin/env python3
"""rts-linux: a small Linux/bubblewrap prototype for the NEAR AI Red SandBox contract.

This is deliberately a prototype, not a production microVM:
- it reuses upstream `plugin/` unchanged (six sandboxed tools, model allowlist, no MCP);
- it copies inputs into a private root, exports /out, and records a session;
- it uses bubblewrap user namespaces instead of mvm/HVF;
- network is off by default; `network.allow` entries get a host:port allowlist proxy
  with a `network.jsonl` audit (see rts_network.py); `--network` shares the whole
  host network and cannot be combined with an allowlist;
- no attestation, canaries, or host RSS ceiling yet.

Usage:
  rts-linux launch --config session.json --prompt "Review /in" [--network]
  rts-linux tool shell                 # JSON request on stdin, called by the plugin
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import rts_network
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TOOLS = ("shell", "read", "write", "edit", "glob", "grep")
MAX_OUTPUT = 65_536
PROMPT_MAX = 65_536
# Host directories the jailed shell may see, read-only. Everything else on the host
# (home directories, /root, /run, /var, other sessions, this session's own config and
# API key) stays invisible. Missing entries are skipped (`--ro-bind-try`), and on
# merged-/usr systems /bin, /lib etc. are symlinks that bwrap recreates.
SYSTEM_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt")
API_KEY_ENV = "RTS_LINUX_API_KEY"


def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)


# ------------------------------------------------------------------ path safety
def safe_path(root: Path, raw: str) -> Path:
    if not raw:
        raise ValueError("path is required")
    candidate = (root / raw.lstrip("/")).resolve()
    root_resolved = root.resolve()
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise ValueError("path escapes the session root")
    return candidate


def _guest(root: Path, path: str) -> Path:
    """Map /in/foo, /out/foo, /work/foo to the host session root."""
    p = path.strip()
    if p in ("/in", "/tmp/in"):
        return root / "in"
    if p in ("/out", "/tmp/out"):
        return root / "out"
    if p in ("/work", "/tmp/work"):
        return root / "work"
    if p.startswith("/in/"):
        return safe_path(root / "in", p[3:].lstrip("/"))
    if p.startswith("/out/"):
        return safe_path(root / "out", p[4:].lstrip("/"))
    if p.startswith("/work/"):
        return safe_path(root / "work", p[5:].lstrip("/"))
    if p.startswith("/tmp/in/"):
        return safe_path(root / "in", p[7:].lstrip("/"))
    if p.startswith("/tmp/out/"):
        return safe_path(root / "out", p[8:].lstrip("/"))
    if p.startswith("/tmp/work/"):
        return safe_path(root / "work", p[9:].lstrip("/"))
    return safe_path(root / "work", p)


# ------------------------------------------------------------------ tools
def tool_shell(root: Path, options: dict, payload: dict) -> str:
    command = payload.get("command")
    if not isinstance(command, str) or not command:
        raise ValueError("command is required")
    if payload.get("background"):
        raise ValueError("background mode is not supported")
    timeout = max(1, int(payload.get("timeout_ms") or options.get("timeoutMs") or 120_000)) / 1000
    mode = options.get("networkMode") or ("host" if options.get("network") else "none")
    proxy_socket = None
    stage_file = None
    if mode == "proxy":
        proxy_socket = Path(options.get("proxySocket") or (root / ".net" / "proxy.sock"))
        stage_file = proxy_socket.parent / "stage.py"
        if not proxy_socket.exists() or not stage_file.exists():
            raise ValueError("the allowlist proxy is not running; launch the session with network.allow first")
    argv = ["bwrap", "--die-with-parent", "--new-session", "--clearenv"]
    for d in SYSTEM_DIRS:
        argv += ["--ro-bind-try", d, d]
    argv += [
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--unshare-user",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--bind",
        str(root / "in"),
        "/tmp/in",
        "--bind",
        str(root / "out"),
        "/tmp/out",
        "--bind",
        str(root / "work"),
        "/tmp/work",
        "--chdir",
        "/tmp/work",
        "--setenv",
        "HOME",
        "/tmp/work",
        "--setenv",
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
    ]
    if mode == "proxy":
        # The stage needs capabilities to bring the private loopback up; it drops
        # every capability itself before exec, the same end state as --cap-drop ALL.
        proxy_listen = options.get("proxyListen") or "127.0.0.1:1080"
        argv += [
            "--unshare-net",
            "--ro-bind",
            str(proxy_socket),
            "/tmp/.rts-proxy.sock",
            "--ro-bind",
            str(stage_file),
            "/tmp/.rts-stage.py",
        ]
        proxy_url = f"http://{proxy_listen}"
        for key, value in (
            ("HTTPS_PROXY", proxy_url),
            ("https_proxy", proxy_url),
            ("HTTP_PROXY", proxy_url),
            ("http_proxy", proxy_url),
            ("ALL_PROXY", proxy_url),
            ("all_proxy", proxy_url),
            ("NO_PROXY", "127.0.0.1,localhost"),
            ("no_proxy", "127.0.0.1,localhost"),
            ("RTS_PROXY_LISTEN", proxy_listen),
            ("RTS_PROXY_SOCKET", "/tmp/.rts-proxy.sock"),
            ("RTS_STAGE_CMD", command),
        ):
            argv += ["--setenv", key, value]
        argv += ["--", "python3", "/tmp/.rts-stage.py"]
    else:
        argv += ["--cap-drop", "ALL"]
        if mode == "host":
            # systemd-resolved hosts point /etc/resolv.conf here.
            argv += ["--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve"]
        else:
            argv.append("--unshare-net")
        argv += ["--", "/bin/sh", "-c", command]
    try:
        result = subprocess.run(argv, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError(f"command timed out after {timeout:.0f}s")
    out = result.stdout
    err = result.stderr
    text = out[:MAX_OUTPUT].decode("utf-8", "replace")
    if err:
        text += ("\n" if text else "") + "[stderr]\n" + err[:MAX_OUTPUT].decode("utf-8", "replace")
    if result.returncode != 0:
        text += f"\n[exit {result.returncode}]"
    return text


def tool_read(root: Path, options: dict, payload: dict) -> str:
    path = _guest(root, payload.get("path", ""))
    if not path.exists():
        raise ValueError("file not found")
    if path.is_dir():
        return "\n".join(sorted(p.name + ("/" if p.is_dir() else "") for p in path.iterdir()))
    text = path.read_text(errors="replace")
    offset = max(1, int(payload.get("offset") or 1))
    limit = max(1, int(payload.get("limit") or 2000))
    lines = text.splitlines()[offset - 1 : offset - 1 + limit]
    return "\n".join(f"{offset + i}: {line}" for i, line in enumerate(lines))[:MAX_OUTPUT]


def tool_write(root: Path, options: dict, payload: dict) -> str:
    path = _guest(root, payload.get("path", ""))
    content = payload.get("content")
    if not isinstance(content, str):
        raise ValueError("content is required")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return f"wrote {path.relative_to(root)} ({len(content)} bytes)"


def tool_edit(root: Path, options: dict, payload: dict) -> str:
    path = _guest(root, payload.get("path", ""))
    old = payload.get("oldString")
    new = payload.get("newString")
    if not isinstance(old, str) or not isinstance(new, str):
        raise ValueError("oldString and newString are required")
    text = path.read_text()
    count = text.count(old)
    if count == 0:
        raise ValueError("oldString not found")
    if count > 1 and not payload.get("replaceAll"):
        raise ValueError(f"oldString matches {count} times; set replaceAll")
    path.write_text(text.replace(old, new, -1 if payload.get("replaceAll") else 1))
    return f"edited {path.relative_to(root)}"


def _walk_files(root: Path, base: Path):
    """Regular files under base that really live inside the session root.

    glob and grep run on the host, outside the jail, so a symlink planted by the
    shell tool (e.g. /tmp/work/k -> /home/user/.ssh/id_rsa) must not be followed.
    """
    root_resolved = root.resolve()
    for path in base.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        resolved = path.resolve()
        if root_resolved not in resolved.parents:
            continue
        yield path


def tool_glob(root: Path, options: dict, payload: dict) -> str:
    pattern = payload.get("pattern") or "*"
    base = _guest(root, payload.get("path") or "/work")
    matches = []
    for path in _walk_files(root, base):
        if fnmatch.fnmatch(str(path.relative_to(base)), pattern):
            matches.append(str(path.relative_to(root)))
            if len(matches) >= 500:
                break
    return "\n".join(sorted(matches))


def tool_grep(root: Path, options: dict, payload: dict) -> str:
    pattern = payload.get("pattern")
    if not pattern:
        raise ValueError("pattern is required")
    literal = bool(payload.get("literal"))
    case_sensitive = bool(payload.get("caseSensitive"))
    include = payload.get("include")
    base = _guest(root, payload.get("path") or "/work")
    regex = re.compile(re.escape(pattern) if literal else pattern, 0 if case_sensitive else re.I)
    out = []
    for path in _walk_files(root, base):
        if include and not fnmatch.fnmatch(path.name, include):
            continue
        try:
            for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                if regex.search(line):
                    out.append(f"{path.relative_to(root)}:{n}: {line[:400]}")
                    if len(out) >= 200:
                        return "\n".join(out)
        except OSError:
            continue
    return "\n".join(out)


def tool_call(name: str) -> int:
    if name not in TOOLS:
        die(f"tool not allowed in sandbox: {name}", 2)
    try:
        request = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        die(f"bad tool request: {exc}", 2)
    options = request.get("options") or {}
    payload = request.get("input") or {}
    root = Path(options.get("root") or "").expanduser().resolve()
    if not root.is_dir():
        die("sandbox session root is unavailable", 3)
    try:
        result = {
            "shell": tool_shell,
            "read": tool_read,
            "write": tool_write,
            "edit": tool_edit,
            "glob": tool_glob,
            "grep": tool_grep,
        }[name](root, options, payload)
    except Exception as exc:  # noqa: BLE001
        die(f"{name} failed: {exc}", 1)
    sys.stdout.write(result)
    return 0


# ------------------------------------------------------------------ launch
def load_config(path: str | None) -> dict:
    if not path:
        return {}
    try:
        return json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        die(f"cannot read config: {exc}", 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rts-linux")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("tool", help="execute one sandboxed tool (plugin bridge)")
    p.add_argument("name")
    p = sub.add_parser("launch", help="run a headless OpenCode session in a bwrap sandbox")
    p.add_argument("--config", default=None)
    p.add_argument("--prompt", default=None)
    p.add_argument("--prompt-file", default=None)
    p.add_argument("--network", action="store_true",
                   help="share the whole host network (cannot be combined with network.allow)")
    p.add_argument("--sessions-dir", default=None)
    p.add_argument("--plugin-dir", default=None)
    p.add_argument("--opencode", default="opencode")
    args = parser.parse_args(argv)
    if args.cmd == "tool":
        return tool_call(args.name)
    if args.cmd == "launch":
        return launch(args)
    return 2


def launch(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    base = Path(args.config).resolve().parent if args.config else Path.cwd()
    prompt = args.prompt
    if args.prompt_file:
        prompt = Path(args.prompt_file).read_text()
    if prompt is None:
        die("a --prompt or --prompt-file is required for the headless prototype", 2)
    prompt = prompt[:PROMPT_MAX]
    provider = cfg.get("provider") or {}
    base_url = provider.get("baseURL") or os.environ.get("RTS_LINUX_PROVIDER_URL") or "http://127.0.0.1:8001/v1"
    model = provider.get("model") or os.environ.get("RTS_LINUX_MODEL") or "deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated"
    api_key_env = provider.get("apiKeyEnv") or "NEARAI_API_KEY"
    api_key = provider.get("apiKey") or os.environ.get(api_key_env) or ""
    limit = float((cfg.get("limits") or {}).get("sessionHours", 1))
    allow = (cfg.get("network") or {}).get("allow") or []
    if allow and args.network:
        # --network means the whole host namespace; an allowlist must not be widened to it.
        die("--network shares the whole host network; pass --network or network.allow, not both", 2)
    for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        if os.environ.get(var):
            die(f"refusing to launch with host ${var} set; chained proxies are not supported", 2)
    if not isinstance(allow, list):
        die("network.allow must be a list of strings", 2)
    entries: list[rts_network.Entry] = []
    if allow:
        entries, errors = rts_network.parse_allowlist(allow)
        if errors:
            die("; ".join(errors), 2)
    network = bool(args.network)
    network_mode = "proxy" if allow else ("host" if network else "none")
    sessions_dir = Path(args.sessions_dir or os.environ.get("RTS_LINUX_SESSIONS") or (Path.cwd() / "sessions")).resolve()
    sessions_dir.mkdir(parents=True, exist_ok=True)
    sid = "rts-" + secrets.token_hex(6)
    root = sessions_dir / sid
    for sub in ("in", "out", "work"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    inputs = cfg.get("inputsDir")
    if inputs:
        src = (base / inputs).resolve()
        if not src.is_dir():
            die(f"inputsDir not found: {src}", 2)
        for item in src.iterdir():
            dest = root / "in" / item.name
            if item.is_dir():
                shutil.copytree(item, dest, symlinks=False)
            else:
                shutil.copy2(item, dest)
    proxy_proc = None
    probes: list[dict] = []
    if network_mode == "proxy":
        net_dir = root / ".net"
        net_dir.mkdir(mode=0o700)
        socket_path = net_dir / "proxy.sock"
        (net_dir / "entries.json").write_text(json.dumps([e.to_dict() for e in entries], indent=2))
        rts_network.write_stage_file(net_dir / "stage.py")
        proxy_log = (net_dir / "proxy.log").open("w")
        proxy_proc = subprocess.Popen(
            [sys.executable, str(Path(rts_network.__file__).resolve()), "proxy",
             "--socket", str(socket_path), "--entries", str(net_dir / "entries.json"),
             "--network-jsonl", str(root / "network.jsonl")],
            stdout=proxy_log,
            stderr=proxy_log,
        )
        for _ in range(100):
            if socket_path.exists() or proxy_proc.poll() is not None:
                break
            time.sleep(0.1)
        if not socket_path.exists():
            proxy_proc.kill()
            die("the allowlist proxy did not start; see the session's .net/proxy.log", 2)
        # Probe each expanded entry once through the proxy, like the guest would;
        # a failure ends the session naming the entry.
        for entry in entries:
            ok, detail = rts_network.probe_via_proxy(socket_path, entry.ips[0], entry.port)
            probes.append({"source": entry.source, "host": entry.name or entry.ips[0],
                           "ip": entry.ips[0], "port": entry.port, "ok": ok, "detail": detail})
            if not ok:
                proxy_proc.terminate()
                (root / "session.json").write_text(json.dumps(
                    {"id": sid, "root": str(root), "endedAt": time.time(),
                     "network": {"mode": network_mode, "allow": allow,
                                 "expanded": [e.to_dict() for e in entries],
                                 "probes": probes,
                                 "error": f"probe failed for {entry.source}"}},
                    indent=2))
                die(f"probe failed for {entry.source} ({entry.ips[0]}:{entry.port}): {detail}", 2)
    plugin_dir = Path(args.plugin_dir or (Path(__file__).resolve().parents[1] / "plugin")).resolve()
    if not (plugin_dir / "package.json").is_file():
        die(f"plugin directory not found: {plugin_dir}", 2)
    nonce = secrets.token_hex(16)
    ready = root / "ready"
    options = {
        "machine": sid,
        "nonce": nonce,
        "readyFile": str(ready),
        "auditFile": str(root / "tools.jsonl"),
        "provider": "rth",
        "models": [model],
        "toolCommand": [str(Path(__file__).resolve()), "tool"],
        "bridge": {"machine": sid, "root": str(root), "network": network, "timeoutMs": 120_000,
                   "networkMode": network_mode, **({"proxySocket": str(root / ".net" / "proxy.sock"),
                                                     "proxyListen": "127.0.0.1:1080"}
                                                    if network_mode == "proxy" else {})},
    }
    opencode = {
        "$schema": "https://opencode.ai/config.json",
        "plugin": [[str(plugin_dir), options]],
        "provider": {
            "rth": {
                "npm": "@ai-sdk/openai-compatible",
                "name": "RTH Linux Sandbox",
                # The key stays in the environment; OpenCode substitutes it at load time,
                # so it is never written into the session directory.
                "options": {"baseURL": base_url, "apiKey": "{env:%s}" % API_KEY_ENV},
                "models": {model: {"name": "RTH model", "tool_call": True}},
            }
        },
        "model": f"rth/{model}",
        "enabled_providers": ["rth"],
        "share": "disabled",
        "autoupdate": False,
    }
    global_dir = root / "home" / ".config" / "opencode"
    global_dir.mkdir(parents=True, exist_ok=True)
    (global_dir / "opencode.json").write_text(json.dumps(opencode, indent=2))
    # Keep a copy beside the session for review; OpenCode reads the global config above.
    (root / "opencode.json").write_text(json.dumps(opencode, indent=2))
    if network_mode == "proxy":
        sources = ", ".join(e.source for e in entries[:8]) + ("..." if len(entries) > 8 else "")
        net_text = (
            f"enabled through the allowlist proxy on http://127.0.0.1:1080 (HTTP and SOCKS): "
            f"proxy-aware tools reach {len(entries)} allowed destination(s) ({sources}); "
            "every connection is allowed or denied against the allowlist and logged."
        )
    elif network_mode == "host":
        net_text = "enabled (the whole host network namespace)."
    else:
        net_text = "disabled."
    (root / "AGENTS.md").write_text(
        "You are running inside a Linux bwrap sandbox. Inputs are in /tmp/in, writable work is "
        "/tmp/work, and /tmp/out is exported when the session ends. Network is " + net_text
        + " Use only the provided shell/read/write/edit/glob/grep tools."
    )
    env = dict(os.environ)
    for key in (
        "AI_AGENT", "OPENCODE", "OPENCODE_TERMINAL", "OPENCODE_SESSION_ID",
        # Host config overrides would be merged into the generated session config.
        "OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG_DIR",
        "NEARAI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
    ):
        env.pop(key, None)
    env[API_KEY_ENV] = api_key
    env["HOME"] = str(root / "home")
    env["XDG_CONFIG_HOME"] = str(root / "home" / ".config")
    env["XDG_DATA_HOME"] = str(root / "home" / ".local" / "share")
    env["OPENCODE_CONFIG"] = str(global_dir / "opencode.json")
    Path(env["HOME"]).mkdir(parents=True, exist_ok=True)
    session = {
        "id": sid,
        "root": str(root),
        "network": {
            "mode": network_mode,
            "allow": allow,
            "expanded": [e.to_dict() for e in entries],
            "probes": probes,
            **({"proxyPid": proxy_proc.pid} if proxy_proc is not None else {}),
        },
        "model": model,
        "provider": base_url,
        "startedAt": time.time(),
        "limits": {"sessionHours": limit},
    }
    (root / "session.json").write_text(json.dumps(session, indent=2))
    net_print = {"proxy": f"proxy({len(entries)} allowed)", "host": "host", "none": "none"}[network_mode]
    print(f"[rts-linux] session {sid} · root {root} · net={net_print}", flush=True)
    try:
        proc = subprocess.run(
            [args.opencode, "run", "--standalone", "--format", "json", "--title", "NEAR AI Red Linux Sandbox", prompt],
            cwd=root / "work",
            env=env,
            timeout=max(60, int(limit * 3600)),
        )
        print(f"[rts-linux] opencode exit {proc.returncode}", flush=True)
    except subprocess.TimeoutExpired:
        print("[rts-linux] session timed out", file=sys.stderr)
        return 124
    finally:
        (root / "session.json").write_text(json.dumps({**session, "endedAt": time.time()}, indent=2))
        print(f"[rts-linux] exported /out: {root / 'out'}", flush=True)
        if proxy_proc is not None:
            proxy_proc.terminate()
            try:
                proxy_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy_proc.kill()
            print(f"[rts-linux] network audit: {root / 'network.jsonl'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
