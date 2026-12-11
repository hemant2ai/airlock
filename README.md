# airlock

[![CI (Rust + Python Parity)](https://github.com/hemant2ai/airlock/actions/workflows/ci.yml/badge.svg)](https://github.com/hemant2ai/airlock/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**`airlock` is a fail-closed, local-first `stdio` proxy for Model Context Protocol (MCP) servers that enforces typed argument policies, path canonicalization, call/byte budgets, hash-chained audit logs, and deterministic offline replay.**

---

## Target Users & Threat Model

- **Who this is for:** Individual developers wrapping local `stdio` MCP servers in Claude Desktop or Cursor, and teams running deterministic MCP regression tests in CI (`--strict-replay`).
- **What `airlock` protects against:** A misbehaving or prompt-injected MCP client sending malformed, oversized, unauthorized, path-traversing, or rate-abusing JSON-RPC `tools/call` / batched requests to a local `stdio` MCP server.
- **What `airlock` does NOT protect against:**
  - **Allowed tools executing arbitrary code:** If your policy allows `run_shell` and permits `python -c "..."`, `airlock` inspects the JSON-RPC arguments—not OS syscalls inside the child process. Pair `airlock` with OS/container sandboxing for untrusted code execution.
  - **Malicious server responses / prompt injection inside allowed data:** `airlock` does not run ML classifiers on unstructured text returned by an allowed tool.
  - **Remote HTTP/SSE transports:** v0.1 targets local `stdio` MCP servers only.

---

## Install & Run

### Rust Binary (Canonical Production Build)
```bash
cargo build --release
./target/release/airlock --policy policies/strict-workspace.json --validate
./target/release/airlock --policy policies/strict-workspace.json --audit audit.jsonl -- python demo_unsafe_server.py
```

### Zero-Dependency Python (Fallback / Prototyping)
```bash
python airlock.py --policy policies/strict-workspace.json --validate
python airlock.py --policy policies/strict-workspace.json --audit audit.jsonl -- python demo_unsafe_server.py
```

### Rust vs. Python Parity
The **Rust binary (`src/`) is the canonical implementation** for production use due to memory safety and compile-time typing. `airlock.py` is maintained as a zero-dependency fallback for environments without a Rust toolchain. Both implementations are tested against the **identical adversarial JSON-RPC suite** ([`tests/test_airlock.py`](tests/test_airlock.py)) in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`AIRLOCK_BIN=./target/release/airlock`).

---

## Baseline Policy Templates (`policies/`)

Start from a tested baseline instead of writing rules from scratch (schema in [`docs/policy-schema.md`](docs/policy-schema.md)):

| Template | Posture | Intended Use |
|---|---|---|
| [`policies/read-only.json`](policies/read-only.json) | Workspace reads only; denies `run_shell` & `delete_db` | Codebase exploration & review agents |
| [`policies/no-shell.json`](policies/no-shell.json) | Allows `read_file` & `list_dir`; denies all shell execution | Safe local research assistants |
| [`policies/strict-workspace.json`](policies/strict-workspace.json) | Workspace `allowed_roots`, secret/SSH deny regex, call & byte caps | Coding agents with bounded shell access |

---

## Claude Desktop & Cursor Config Snippets

### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "airlock",
      "args": [
        "--policy", "/path/to/policies/read-only.json",
        "--audit", "/path/to/audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "python",
      "args": [
        "/path/to/airlock.py",
        "--policy", "/path/to/policies/read-only.json",
        "--audit", "/path/to/audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

---

## Demo & Adversarial Test Evidence

See [`docs/adversarial-tests.md`](docs/adversarial-tests.md) for verified payloads covering `../`, `..%2f..%2f`, Unicode fullwidth `．．／`, `~/.ssh/id_rsa`, type confusion, batched bypass attempts, and audit tamper detection:

```text
> {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"rm -rf /"}}}
< {"jsonrpc":"2.0","id":1,"error":{"code":-32003,"message":"[airlock:arg_rule[1]:deny_regex] Destructive shell, SQL, or SSH key access is denied. Adjust '/cmd' and retry."}}

> {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}
< {"jsonrpc":"2.0","id":2,"error":{"code":-32003,"message":"[airlock:arg_rule[0]:allowed_roots] Path '~/.ssh/id_rsa' resolves outside allowed roots for 'read_file'."}}
```

Verify the SHA-256 hash-chained audit log after a session:
```bash
airlock --verify-audit audit.jsonl
# Verified 2 audit entries cleanly.
```

---

## Lockfile Pinning & Response DLP (v0.2)
- **Tool Manifest Pinning (Rug-Pull Defense):** Run `--write-lockfile airlock.lock.json` to pin SHA-256 hashes of each tool's `(name, description, inputSchema)`. Running with `--lockfile airlock.lock.json` strips and blocks any tool whose manifest drifts.
- **Outbound Secret Redaction & Truncation:** Masks AWS keys (`AKIA...`), GitHub tokens (`ghp_...`), API keys (`sk-...`), and private keys in child responses (`redact_secrets: true`) and caps output size via `--max-response-bytes`.

---

## Comparison

| Project | Deployment Model | Local `stdio` Wrapping | Typed JSON-Pointer & Path Canon | Hash-Chained Audit & Strict Replay |
|---|---|---|---|---|
| **`airlock`** | Single Rust binary / zero-dep Python | **Yes (drop-in)** | **Yes** | **Yes** |
| **`agent-airlock` / `mcp-airlock`** | Python proxy / middleware | Yes | Output sanitization / tracing focus | Tracing / dry-run focus |
| **agentgateway** | Cloud-native proxy (K8s / HTTP / A2A) | Secondary | CEL expressions | Telemetry focus |
| **Stacklok ToolHive** | Container runtime + K8s operator | Requires containers | Container isolation | Registry focus |
| **Pomerium** | Enterprise zero-trust edge proxy | No (perimeter proxy) | Identity/JWT claims | Enterprise access logs |

---

## Contributing (`good-first-issue` Ideas)
- Try to bypass `allowed_roots` with Windows UNC, 8.3 short paths, or Unicode edge cases (and add a failing test)
- Add TOML policy loading (`policy.toml`) alongside `policy.json`
- Add interactive terminal/webhook approval prompts (`decision: "ASK"`)
- Add session taint rules to block cross-tool exfiltration (e.g., `fetch_url` → `run_shell`)
- Add Ed25519 session attestation (`--attest`) signing the final `audit.jsonl` root hash

## Run Tests
```bash
cargo test
cargo build --release
AIRLOCK_BIN=./target/release/airlock python -m unittest discover -s tests -v
```

## License
[Apache-2.0](LICENSE)
