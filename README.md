# mcp-gate

[![CI (Rust + Python)](https://github.com/hemant2ai/mcp-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/hemant2ai/mcp-gate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**`mcp-gate` is a fail-closed, local-first `stdio` proxy for Model Context Protocol (MCP) servers that enforces typed argument policies, path canonicalization, call/byte budgets, hash-chained audit logs, and deterministic offline replay.**

---

## Install & Run

### Rust Binary
```bash
cargo build --release
./target/release/mcp-gate --policy policy.json --validate
./target/release/mcp-gate --policy policy.json --audit audit.jsonl -- python demo_unsafe_server.py
```

### Zero-Dependency Python
```bash
python mcp_gate.py --policy policy.json --validate
python mcp_gate.py --policy policy.json --audit audit.jsonl -- python demo_unsafe_server.py
```

---

## Claude Desktop & Cursor Config Snippets

Wrap any existing `stdio` MCP server command with `mcp-gate`:

### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcp-gate",
      "args": [
        "--policy", "/path/to/policy.json",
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
        "/path/to/mcp_gate.py",
        "--policy", "/path/to/policy.json",
        "--audit", "/path/to/audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

---

## Demo: Blocking `rm -rf` and `~/.ssh/id_rsa`

```text
> {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_shell","arguments":{"cmd":"rm -rf /"}}}
< {"jsonrpc":"2.0","id":1,"error":{"code":-32003,"message":"[mcp-gate:arg_rule[1]:deny_regex] Destructive shell, SQL, or SSH key access is denied. Adjust '/cmd' and retry."}}

> {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}
< {"jsonrpc":"2.0","id":2,"error":{"code":-32003,"message":"[mcp-gate:arg_rule[0]:allowed_roots] Path '~/.ssh/id_rsa' resolves outside allowed roots for 'read_file'."}}
```

Verify the SHA-256 hash-chained audit log after a session:
```bash
python mcp_gate.py --verify-audit audit.jsonl
# Verified 2 audit entries cleanly.
```

---

## Core Capabilities
- **Fail-Closed by Default (`version: 1`):** Unknown tools, malformed JSON, unexpected field types, and oversized messages (`max_message_bytes`) are denied before reaching the child server. See [`docs/policy-schema.md`](docs/policy-schema.md).
- **Typed JSON-Pointer Rules + Path Canonicalization:** Resolves `../`, symlinks, `~`, URL-encoded (`%2e%2e%2f`), and NFKC/Unicode slash variants before checking `allowed_roots` or `deny_regex`.
- **Rule Parity:** `tools/list` filtering and `tools/call` enforcement use the same `is_tool_allowed_name` check so hidden tools cannot be invoked directly.
- **Protocol Robustness:** Handles JSON-RPC batched requests (every item checked individually), notifications/cancellations, child timeouts (`--timeout-ms`), and non-JSON stdout noise.
- **Dry-Run & CI Replay:** `--dry-run` logs `WOULD_DENY` without blocking; `--record` / `--replay --strict-replay` fails CI on missing or unexpected calls.

---

## What This Does Not Protect Against
- **Allowed tools executing arbitrary code:** If you allow `run_shell` and permit `python -c "..."`, `mcp-gate` inspects the JSON-RPC arguments—not OS syscalls inside the child process. Pair `mcp-gate` with container/OS sandboxing for untrusted code execution.
- **Prompt injection inside allowed data:** `mcp-gate` does not run ML classifiers on unstructured text returned by allowed tools.
- **Remote HTTP/SSE MCP transports (yet):** v0.1 targets local `stdio` MCP servers.

---

## Comparison

| Project | Deployment Model | Local `stdio` Wrapping | Typed JSON-Pointer & Path Canon | Hash-Chained Audit & Strict Replay |
|---|---|---|---|---|
| **`mcp-gate`** | Single local binary / zero-dep Python | **Yes (drop-in)** | **Yes** | **Yes** |
| **agentgateway** | Cloud-native proxy (K8s / HTTP / A2A) | Secondary | CEL expressions | Telemetry focus |
| **Stacklok ToolHive** | Container runtime + K8s operator | Requires containers | Container isolation | Registry focus |
| **Pomerium** | Enterprise zero-trust edge proxy | No (perimeter proxy) | Identity/JWT claims | Enterprise access logs |

---

## Contributing (`good-first-issue` Ideas)
- Add TOML policy loading (`policy.toml`) alongside `policy.json`
- Add interactive terminal/webhook approval prompts (`decision: "ASK"`)
- Add `--max-response-bytes` truncation for oversized tool outputs
- Add Windows symlink & UNC path edge-case tests in `cargo test`

## Run Tests
```bash
cargo test
python -m unittest discover -s tests -v
```

## License
[Apache-2.0](LICENSE)
