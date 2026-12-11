# `policy.json` & Cassette Schema (`version: 1`)

## Policy Schema (`policy.json`)

```json
{
  "version": 1,
  "default": "deny",
  "allow_tools": ["read_file", "run_shell"],
  "deny_tools": ["delete_db"],
  "hide_denied_in_list": true,
  "arg_rules": [
    {
      "tool": "read_file",
      "pointer": "/path",
      "type": "string",
      "required": false,
      "allowed_roots": ["."],
      "deny_regex": "(^|/)(?:\\.env|id_rsa)$",
      "reason": "Path must stay inside workspace root."
    }
  ],
  "max_calls_per_tool": { "run_shell": 2 },
  "max_bytes_per_session": 65536,
  "max_message_bytes": 1048576
}
```

### Fields
- `version` (integer, required): Must be `1`.
- `default` (`"deny"` | `"allow"`): Fail-closed default is `"deny"`.
- `allow_tools` / `deny_tools` (`string[]`): Applied identically to `tools/list` filtering and `tools/call` enforcement.
- `arg_rules` (`object[]`):
  - `tool` (`string`, optional): Limit rule to one tool (omit to apply to all tools).
  - `pointer` (`string`, required): RFC 6901 JSON Pointer (e.g. `"/path"`, `"/nested/cmd"`).
  - `type` (`"string"`, optional): Enforces JSON value type; unexpected types fail closed.
  - `required` (`boolean`, optional): Deny if pointer is missing.
  - `allowed_roots` (`string[]`, optional): Canonicalizes `../`, symlinks, `~`, URL-encoded (`%2e%2e`), and NFKC/Unicode slash variants before prefix check.
  - `deny_regex` (`string`, optional): Case-insensitive regex tested against the decoded/canonicalized string at `pointer`.
- `max_calls_per_tool`: Per-tool call cap per session.
- `max_bytes_per_session`: Total JSON-RPC request byte cap per session.
- `max_message_bytes`: Maximum single-message size in bytes (default `1048576`).
- `redact_secrets` (`boolean`, default `true`): Mask AWS, GitHub, API keys, and private key blocks in tool responses.
- `max_response_bytes` (`integer`, optional): Truncate outbound tool response strings exceeding this byte limit.

## Lockfile Schema (`--write-lockfile` / `--lockfile`)
```json
{
  "lock_version": 1,
  "tools": {
    "read_file": "<sha256-of-canonical-name-description-inputSchema>"
  }
}
```

## Cassette Schema (`--record` / `--replay`)
Each line in a `.jsonl` cassette file is:
```json
{"cassette_version": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "README.md"}}, "response": {"jsonrpc": "2.0", "id": 1, "result": {}}}
```
Use `--strict-replay` in CI to fail with exit code `1` on any missing or unexpected call.
