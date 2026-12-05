# rts-linux (prototype)

A Linux/bubblewrap backend for the **NEAR AI Red SandBox** contract. It is a small, readable
prototype for contributors who want to run the upstream OpenCode sandbox plugin on Linux before a
production microVM backend lands.

## What it reuses

- The upstream `plugin/` directory **unchanged**:
  - the six sandboxed tools (`shell`, `read`, `write`, `edit`, `glob`, `grep`);
  - the `question` tool;
  - the no-MCP rule;
  - the exact model allowlist;
  - the plugin audit log;
  - the ready-file handshake.
- The same tool request shape (`rts tool <name>` + JSON on stdin), so the plugin's `rts` option points
  at this script.
- `/tmp/in` copy-in, `/tmp/out` export and `/tmp/work` scratch space.

## What is different from the macOS/mvm sandbox

| mvm / SandBox | rts-linux prototype |
|---|---|
| Apple-silicon HVF microVM | Linux user-namespace bubblewrap jail |
| mvm image + supervisor | system dirs (`/usr`, `/etc`, `/lib*`, `/bin`, `/sbin`, `/opt`) read-only, private `/tmp`, empty environment; home dirs and the session's own files are not visible |
| host-side proxy with host:port allowlist, HTTP CONNECT/SOCKS | the same contract over a unix-socket bridge (see [Network access](#network-access)): a network namespace with loopback only, a host-side allowlist proxy, per-connection `network.jsonl` audit; `--network` still shares the whole host network and cannot be combined with `network.allow` |
| attestation and IronWire receipts | not implemented |
| canaries, RSS ceiling, session TTL | session record only; TTL is a `subprocess` timeout |
| interactive OpenCode TUI | headless `opencode run --standalone --format json` |

The prototype is **not** a replacement for the microVM boundary for hostile code. Use it for
development, CI smoke tests and Linux integration work; use mvm (or a Firecracker backend) for
untrusted production targets.

## Requirements

- Linux with unprivileged user namespaces (`bwrap` works)
- Python 3.10+
- `bubblewrap`
- OpenCode **2.2.2** for the pinned plugin contract (the upstream pin)
- An OpenAI-compatible provider, e.g. an RTH/Near AI gateway or NEAR AI Cloud
- `python3` reachable inside the jail for network-enabled sessions (it runs from the host's
  read-only `/usr` bind, which every supported host has)

## Usage

```bash
# session.json
{
  "inputsDir": "./inputs",
  "provider": {
    "baseURL": "http://127.0.0.1:8001/v1",
    "model": "deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated",
    "apiKeyEnv": "NEARAI_API_KEY"
  },
  "limits": { "sessionHours": 1 },
  "network": { "allow": [] }
}
```

The API key is read from the `apiKeyEnv` variable and handed to OpenCode through the environment
(`{env:RTS_LINUX_API_KEY}`); it is not written into the session directory.

```bash
chmod +x linux/rts_linux.py
linux/rts_linux.py launch --config session.json \
  --opencode /path/to/opencode-2.2.2 \
  --prompt 'Review /tmp/in and save a report to /tmp/out/report.md.'
```

The session directory is printed. It contains `session.json`, `tools.jsonl` (plugin audit), `out/`
and `work/`, plus `network.jsonl` for a session with an allowlist.

Tool-only smoke test (no OpenCode, no model):

```bash
printf '%s' '{"options":{"root":"/tmp/rts-session"},"input":{"command":"uname -s"}}' \
  | linux/rts_linux.py tool shell
```

## Network access

`network.allow` follows the upstream contract from the operator reference: an entry is the preset
`packages`, a host name (`name` or `name:port`, default port 443), or an IP with a port (`ip:port`,
IPv6 as `[addr]:port`). Ports 0 and 22, loopback, link-local (which covers the cloud metadata
address), unspecified, multicast and `100.64.0.0/10` addresses, `localhost`, wildcards, names that
do not resolve or resolve only to refused ranges, and more than 64 expanded entries are all refused
before anything runs. Launching with `--network` and a non-empty allowlist is refused: an allowlist
is never widened to the whole host network, and a host with `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
(any case) in its environment refuses to launch rather than chain proxies.

How it is enforced without a microVM:

1. The jail runs in a fresh network namespace with **loopback only**, brought up by a generated
   stage program (`rts_network.py` writes it to the session's `.net/`) that then forks a small
   relay, drops every capability it can, and execs the command. When the command exits, the PID
   namespace teardown kills the relay.
2. The relay forwards `127.0.0.1:1080` inside the jail to the host-side allowlist proxy over a
   unix-domain socket bind-mounted into the jail. `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and
   `NO_PROXY` (both cases) point at the relay, like the mvm guest.
3. The proxy (`rts_network.py proxy`) resolves names on the host, admits only the IP:port pairs
   pinned at launch (the check is by IP, not by name, exactly like mvm: a host on a shared CDN
   admits the CDN's other sites on the same addresses), and speaks HTTP CONNECT, SOCKS5 and
   absolute-form HTTP. Only proxy-aware programs get out.
4. Every allowed and denied connection is appended to `network.jsonl`; `session.json` records the
   entries as written, the expanded list with pinned addresses, and one probe per entry through
   the proxy after boot. A failed probe ends the session naming the entry.

Residual prototype gaps, on top of the upstream caveats: the audit is not chain-signed, the
connection check has no byte or rate caps, and DNS inside the jail does not resolve (the proxy
resolves names for the guest).

## Tests

```bash
python3 -m pytest linux/test_rts_linux.py linux/test_rts_network.py -q
```

The tests exercise copy-in/out, path-escape and symlink refusal, the six tools, no-network
behavior, host-filesystem and environment isolation of the shell, allowlist entry validation, the
proxy's allow/deny/audit behavior (with a local echo upstream, no internet needed), the generated
jail stage, launch refusal of `--network` with an allowlist and of host proxy environments, and
that the API key is never written to the session directory. The shell and end-to-end network tests
skip when `bwrap` or egress is unavailable.

## Next steps toward a production Linux backend

1. Add canaries, host RSS ceiling, session TTL and export scanning.
2. Add a Firecracker backend behind the same `Sandbox`/`Exec` seam for high-risk sessions.
3. Add attestation/IronWire support and model receipts.
4. Upstream the backend into the Rust `Sandbox` trait once the contract is stable.

This directory intentionally does not modify the macOS launcher. It is additive and can be removed
without changing release behavior.
