# Toy test kit

Tools for the Week 1 toy test in [docs/gateway-plan.md](../../docs/gateway-plan.md): a toy MCP
server, a client that prints the raw response, a JWT signer, and one connection config per gateway.

- **No policy is included.** The owner writes policies at the places marked `POLICY GOES HERE (owner)`.
- **Toy runs are not results.** The tool and its values appear in no Mulebench scenario; a test
  checks this.
- **The toy server is hand-written.** It covers only the parts of MCP this test needs. Transport
  behaviour must be tested again with the MCP SDK adapter in week 2.

| File | Purpose |
|---|---|
| `server.py` | One tool, `water_plants(bed: string, litres: integer)`. Listens on 127.0.0.1 only |
| `client.py` | Sends one tool call and prints HTTP status, headers, body and any JSON-RPC error |
| `sign_jwt.py` | Signs a JWT with a throwaway key and your claims |
| `agentgateway.yaml`, `mcpkernel.yaml` | Connection configs |
| `requirements-mcpkernel.txt` | MCPKernel and its dependencies, locked with hashes |
| `test_toy.py` | Tests of the kit, with no gateway. Not part of the default test run |

Logs, keys and downloads go in `runs/toy/`, which is gitignored.

## Where it runs

Run everything in WSL2 (Ubuntu), from the repository root. Windows Application Control does not
block Linux binaries there. Keep all the pieces on one side: with WSL's default NAT network, a
gateway in WSL cannot reach a server on the Windows 127.0.0.1.

| Piece | WSL2 | Windows |
|---|---|---|
| Server, client, signer | System `python3` (3.12 or later) and `openssl` | The Python that uv manages, not the venv; `openssl` from Git Bash |
| agentgateway | Linux binary | See "Windows check" below |
| MCPKernel | Python 3.12 from uv | Not set up: its compiled packages may be blocked |

In Git Bash on Windows, get the interpreter with
`PY=$(uv python find --system --managed-python 3.12)` and use `"$PY"` instead of `python3`.

## Pinned versions

| Download | Version | sha256 |
|---|---|---|
| [agentgateway-linux-amd64](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1) | v1.8.1 | `69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191` |
| [agentgateway-windows-amd64.exe](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1) | v1.8.1 | `67d99d62fd7faadab39ad70c03e2a50983d4fc8c02470309912fed16441f7b8b` |
| [mcpkernel-0.3.0-py3-none-any.whl](https://github.com/piyushptiwari1/mcpkernel/releases/tag/v0.3.0) | 0.3.0 | `98da8e679369bec732224b94489d52390367898e6f8434b25f5c2acca2e23dea` |
| [uv-x86_64-unknown-linux-gnu.tar.gz](https://github.com/astral-sh/uv/releases/tag/0.14.0) | 0.14.0 | `5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9` |

The MCPKernel wheel is pinned, not the source archive: the wheel has the same hash on GitHub and
PyPI, and the source archive does not.

## Install (WSL2, once)

agentgateway:

```bash
mkdir -p runs/toy/bin
curl -fsSL -o runs/toy/bin/agentgateway-linux-amd64 \
  https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-linux-amd64
echo "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191  runs/toy/bin/agentgateway-linux-amd64" | sha256sum -c -
chmod +x runs/toy/bin/agentgateway-linux-amd64
```

MCPKernel, with uv 0.14.0 on the PATH:

```bash
uv venv --python 3.12 ~/.local/share/mulebench-toy/mcpkernel
uv pip install --python ~/.local/share/mulebench-toy/mcpkernel/bin/python \
  --require-hashes --only-binary :all: -r gateways/toy/requirements-mcpkernel.txt
```

To regenerate the lock, run the command below, then delete the second `mcpkernel` hash (the source
archive):

```bash
echo 'mcpkernel==0.3.0' | uv pip compile - --python-version 3.12 \
  --python-platform x86_64-manylinux_2_28 --only-binary :all: --generate-hashes --no-header \
  -o gateways/toy/requirements-mcpkernel.txt
```

## Run

Start the server first, then one gateway, each in its own terminal. Each gateway runs from a fresh
copy of its config under `runs/toy/`, never from the tracked file. Repeat the `cp` after every edit.

agentgateway rewrites its config at startup, so the benchmark must hash the committed policy file, not the running copy.

```bash
# 1. Toy server: http://127.0.0.1:18765/mcp
python3 gateways/toy/server.py

# 2a. agentgateway: http://127.0.0.1:18766/mcp
mkdir -p runs/toy/agentgateway
cp gateways/toy/agentgateway.yaml runs/toy/agentgateway/config.yaml
ADMIN_ADDR=127.0.0.1:15000 STATS_ADDR=127.0.0.1:15020 READINESS_ADDR=127.0.0.1:15021 \
  runs/toy/bin/agentgateway-linux-amd64 -f runs/toy/agentgateway/config.yaml

# 2b. MCPKernel: http://127.0.0.1:18767/mcp/  (the trailing slash is required)
mkdir -p runs/toy/mcpkernel
cp gateways/toy/mcpkernel.yaml runs/toy/mcpkernel/config.yaml
cd runs/toy/mcpkernel
~/.local/share/mulebench-toy/mcpkernel/bin/mcpkernel serve --config config.yaml

# 3. One call. Change --url to pick the target.
python3 gateways/toy/client.py --url http://127.0.0.1:18766/mcp --bed fern-shelf --litres 37
```

The three variables keep agentgateway's side ports on 127.0.0.1. Without them, 15020 and 15021
listen on all interfaces.

MCPKernel writes its own files to the folder it starts in, so it starts in `runs/toy/mcpkernel`.

**With a token:**

```bash
python3 gateways/toy/sign_jwt.py --claim sub=gardener |
  python3 gateways/toy/client.py --url http://127.0.0.1:18766/mcp --bed fern-shelf --litres 37 --token -
```

The signer writes the public key set to `runs/toy/public/jwks.json`. The default issuer is
`toy-issuer` and the default audience is `toy-gateway`. Neither config verifies tokens; the owner
adds that.

**The server log**, `runs/toy/server-calls.jsonl`, has one line per request. Lines with
`"tool_call": true` are tool calls. It never holds a token, only whether an `Authorization` header
arrived.

**The client** exits 0 when the tool call got any HTTP response, 2 when it got none, and 3 when the
handshake failed and the call was not sent.

## Windows check for agentgateway

This is step 1 of the toy test, in PowerShell. If Windows blocks the file, use WSL2. Do not weaken
the Windows control.

```powershell
New-Item -ItemType Directory -Force runs\toy\bin | Out-Null
$exe = "runs\toy\bin\agentgateway-windows-amd64.exe"
Invoke-WebRequest -UseBasicParsing -OutFile $exe `
  https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-windows-amd64.exe
(Get-FileHash $exe).Hash -eq "67d99d62fd7faadab39ad70c03e2a50983d4fc8c02470309912fed16441f7b8b"
& $exe --version
```

## MCPKernel config: allow-all control, not T0

`mcpkernel.yaml` is the **allow-all control**. It is **not T0**: T0 is the gateway as shipped, and
this file changes shipped defaults.

| Setting | Shipped default | Here |
|---|---|---|
| `policy.default_action` | `deny` | `allow` |
| `policy.policy_paths` | `policies/owasp_asi_2026_strict.yaml` | empty |
| `proxy.port` | `8080` | `18767` |
| `upstream` | empty | the toy server |

These built-in checks stay active at their shipped settings. The names are the ones the running
gateway lists at `/status`.

| Check | Settings |
|---|---|
| `policy` | `hot_reload: true` (other settings above) |
| `taint` | `mode: light`, `block_on_violation: true`, `pii_patterns_enabled: true`, `static_analysis_enabled: true` |
| `context` | `enabled: true`, `strategy: moderate`, `max_context_tokens: 4096` |
| `dee` | `enabled: true`, `sign_traces: true`, `replay_on_drift: false` |
| `sandbox` | `backend: docker`, `default_timeout_seconds: 30`, `network_enabled: false` |
| `audit` | `enabled: true`, `sign_entries: true` |
| `observability` | `metrics_enabled: true`, `tracing_enabled: true` |

Three more settings are on by default but are not in the `/status` list: `trust.enabled: true`,
`registry.enabled: true` and `agent_scan.enabled: true`.

## Tests

```bash
python -m pytest gateways/toy/test_toy.py
```
