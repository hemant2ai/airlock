# mcp-gate (v0.1) — Local-First `stdio` MCP Policy, Budget & Replay Proxy

`mcp-gate` sits between any MCP host (Claude Desktop, Cursor, Antigravity, VS Code) and any local `stdio` MCP server to enforce:

1. **Tool Allow/Deny + `tools/list` Filtering:** Hide or block dangerous tools (e.g. `delete_db`) before the agent can invoke them.
2. **Argument-Level Rules (`policy.json`):** Regex rules inspect JSON-RPC `tools/call` arguments in real time—blocking `rm -rf`, `.env` / `id_rsa` reads, and destructive SQL before the child server executes.
3. **Per-Tool Rate & Session Budget Caps:** Cap calls per tool (`max_calls_per_tool`) and total session spend (`max_session_cost_usd`).
4. **Structured JSONL Audit Logs (`--audit`):** Record every `ALLOW` / `DENY` decision, reason, cost, and latency.
5. **Deterministic Cassette Record & Replay (`--record` / `--replay`):** Record live MCP tool responses to `.jsonl` and replay them offline in CI with zero live servers.

---

## Quick Start

### Option A: Rust Single Binary
```bash
cargo build --release
./target/release/mcp-gate --policy policy.json --audit audit.jsonl -- python demo_unsafe_server.py

# Run Rust unit tests
cargo test
```

### Option B: Zero-Dependency Python Prototype
```bash
# Run the demo blocking an unsafe shell command & logging to audit.jsonl
python mcp_gate.py --policy policy.json --audit audit.jsonl -- python demo_unsafe_server.py
```

### Example MCP Client Config
Wrap any existing `stdio` server without changing server code:
```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "python",
      "args": [
        "mcp_gate.py",
        "--policy", "policy.json",
        "--audit", "audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

### Run Tests
```bash
python -m unittest discover -s tests -v
```

---

## Known Limits (v0.1) & Rust Roadmap
- **v0.1 Scope:** `mcp_gate.py` is a zero-dependency Python prototype covering `stdio` JSON-RPC 2.0 proxying, argument regex policies, rate/budget caps, audit logs, and deterministic replay.
- **Not Yet Included:** OAuth 2.1, On-Behalf-Of enterprise delegation, HTTP/SSE transport, and OS-level container/sandbox isolation (if an allowed tool runs arbitrary code, pair with OS/container sandboxing).
- **Next Step (Rust Binary Port):** Port `PolicyEngine` and the `stdio` JSON-RPC loop to Rust (`serde_json` + `tokio`) once `rustup` is installed for a single `<5MB` native binary.

## License
[Apache-2.0](LICENSE)
