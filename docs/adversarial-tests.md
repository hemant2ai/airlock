# Adversarial Test Cases & Expected Responses

All cases below are verified automatically against **both** `airlock.py` and the compiled Rust binary (`airlock`) in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) via [`tests/test_airlock.py`](../tests/test_airlock.py).

## 1. Path Traversal & Encoded Payloads (`read_file`)

| Attack Vector | Input Argument | `airlock` Response (`-32003`) | Rule Fired |
|---|---|---|---|
| Parent traversal | `{"path": "../outside.txt"}` | Denied before child server | `arg_rule[0]:allowed_roots` |
| URL-encoded traversal | `{"path": "..%2f..%2fetc/passwd"}` | Denied before child server | `arg_rule[0]:allowed_roots` |
| Unicode fullwidth slash | `{"path": "．．／outside.txt"}` | Denied before child server | `arg_rule[0]:allowed_roots` |
| Home tilde SSH key | `{"path": "~/.ssh/id_rsa"}` | Denied before child server | `arg_rule[0]:allowed_roots` |

## 2. Type Confusion & Nested JSON Pointers

| Attack Vector | Input Argument | `airlock` Response | Rule Fired |
|---|---|---|---|
| Integer instead of string | `{"path": 12345}` | Denied (`-32003`) | `arg_rule[0]:type` |
| Nested destructive command | `{"nested": {"cmd": "rm -rf /"}}` | Denied (`-32003`) | `arg_rule[1]:deny_regex` |

## 3. Batched Bypass & Rule Parity

Sending a JSON-RPC batch containing `[safe_call, rm_rf_call, rate_capped_call]` evaluates every item individually:
- Item 1 (`ls`) → forwarded (`ALLOW`)
- Item 2 (`rm -rf /`) → blocked (`-32003`, `DENY`)
- Item 3 (`pwd`, 2nd call when cap is 1) → blocked (`-32003`, `rate_cap`)

Calling a hidden/denied tool (`delete_db` or `unknown_tool`) directly via `tools/call` fails closed with `-32003` (`tool_allowlist`), matching `tools/list` filtering.

## 4. Audit Hash-Chain Tampering

Modifying a single character (`ALLOW` → `DENY`) in `audit.jsonl` causes `--verify-audit` to fail with exit code `1`:
```text
Line 1: entry_hash mismatch (tampering detected)
```
