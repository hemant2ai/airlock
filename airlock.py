"""airlock: Fail-closed stdio MCP policy, byte/rate budget, hash-chained audit, and strict replay proxy."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import unicodedata
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import otel

POLICY_VERSION = 1
CASSETTE_VERSION = 1
LOCKFILE_VERSION = 1
DEFAULT_MAX_MESSAGE_BYTES = 1_048_576

SECRET_PATTERNS = (
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "[REDACTED:API_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED:PRIVATE_KEY]"),
)


def tool_manifest_hash(tool: dict[str, Any]) -> str:
    canonical = json.dumps(
        {
            "name": tool.get("name", ""),
            "description": tool.get("description", ""),
            "inputSchema": tool.get("inputSchema", {}),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _redact_and_truncate_value(val: Any, redact_secrets: bool, max_bytes: int | None) -> tuple[Any, int, bool]:
    redactions = 0
    truncated = False
    if isinstance(val, str):
        out = val
        if redact_secrets:
            for rx, repl in SECRET_PATTERNS:
                out, n = rx.subn(repl, out)
                redactions += n
        if max_bytes is not None:
            encoded = out.encode("utf-8")
            if len(encoded) > max_bytes:
                suffix = "... [TRUNCATED BY AIRLOCK]"
                keep = max(0, max_bytes - len(suffix))
                out = encoded[:keep].decode("utf-8", errors="ignore") + suffix
                truncated = True
        return out, redactions, truncated
    if isinstance(val, list):
        new_list = []
        for item in val:
            ni, nr, nt = _redact_and_truncate_value(item, redact_secrets, max_bytes)
            new_list.append(ni)
            redactions += nr
            truncated = truncated or nt
        return new_list, redactions, truncated
    if isinstance(val, dict):
        new_dict = {}
        for k, v in val.items():
            nv, nr, nt = _redact_and_truncate_value(v, redact_secrets, max_bytes)
            new_dict[k] = nv
            redactions += nr
            truncated = truncated or nt
        return new_dict, redactions, truncated
    return val, 0, False


def resolve_json_pointer(doc: Any, pointer: str) -> tuple[bool, Any]:
    """Resolve an RFC 6901 JSON Pointer against a parsed JSON value."""
    if pointer == "":
        return True, doc
    if not pointer.startswith("/"):
        return False, None
    cur = doc
    for raw_part in pointer.split("/")[1:]:
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                idx = int(part)
            except ValueError:
                return False, None
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return False, None
        else:
            return False, None
    return True, cur


def canonicalize_path_input(raw_path: str, base_dir: Path) -> Path:
    """Decode URL/Unicode variants, expand ~, and resolve symlinks & ../ lexically/physically."""
    decoded = raw_path
    for _ in range(2):
        nxt = urllib.parse.unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    normalized = unicodedata.normalize("NFKC", decoded).replace("\x00", "")
    # Normalize fullwidth/Unicode slash variants if any remain
    normalized = normalized.replace("／", "/").replace("＼", "\\")
    expanded = os.path.expanduser(normalized)
    candidate = Path(expanded)
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    # Path.resolve(strict=False) resolves symlinks and '..' on existing prefixes
    return candidate.resolve(strict=False)


def validate_policy_dict(policy: Any) -> list[str]:
    """Validate policy.json schema and return a list of human-readable errors."""
    errors: list[str] = []
    if not isinstance(policy, dict):
        return ["Policy root must be a JSON object."]
    if policy.get("version") != POLICY_VERSION:
        errors.append(f"Unsupported or missing 'version' (expected {POLICY_VERSION}).")
    if policy.get("default", "deny") not in ("allow", "deny"):
        errors.append("'default' must be 'allow' or 'deny'.")
    for key in ("allow_tools", "deny_tools"):
        val = policy.get(key, [])
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            errors.append(f"'{key}' must be an array of strings.")
    for idx, rule in enumerate(policy.get("arg_rules", [])):
        if not isinstance(rule, dict):
            errors.append(f"arg_rules[{idx}] must be an object.")
            continue
        ptr = rule.get("pointer")
        if not isinstance(ptr, str) or (ptr != "" and not ptr.startswith("/")):
            errors.append(f"arg_rules[{idx}].pointer must be '' or start with '/'.")
        if "deny_regex" in rule:
            try:
                re.compile(rule["deny_regex"])
            except re.error as exc:
                errors.append(f"arg_rules[{idx}].deny_regex invalid: {exc}")
        if "allowed_roots" in rule and not isinstance(rule["allowed_roots"], list):
            errors.append(f"arg_rules[{idx}].allowed_roots must be an array of paths.")
    return errors


class PolicyEngine:
    """Fail-closed policy engine operating on parsed JSON arguments via JSON pointers."""

    def __init__(self, policy: dict[str, Any], *, base_dir: Path | None = None) -> None:
        errs = validate_policy_dict(policy)
        if errs:
            raise ValueError("; ".join(errs))
        self.policy = policy
        self.base_dir = (base_dir or Path.cwd()).resolve()
        self.default_action = policy.get("default", "deny")
        self.allow_tools = set(policy.get("allow_tools", []))
        self.deny_tools = set(policy.get("deny_tools", []))
        self.hide_denied_in_list = bool(policy.get("hide_denied_in_list", True))
        self.max_calls_per_tool: dict[str, int] = dict(policy.get("max_calls_per_tool", {}))
        self.max_bytes_per_session: int | None = policy.get("max_bytes_per_session")
        self.max_message_bytes: int = int(policy.get("max_message_bytes", DEFAULT_MAX_MESSAGE_BYTES))
        self.redact_secrets: bool = bool(policy.get("redact_secrets", True))
        self.max_response_bytes: int | None = policy.get("max_response_bytes")
        self.tainted_tools: set[str] = set()
        self.tool_costs: dict[str, float] = dict(policy.get("tool_cost_usd", {}))
        self.max_session_cost: float | None = policy.get("max_session_cost_usd")

        self.arg_rules: list[dict[str, Any]] = []
        for rule in policy.get("arg_rules", []):
            compiled = dict(rule)
            if "deny_regex" in rule:
                compiled["_regex"] = re.compile(rule["deny_regex"], re.I)
            if "allowed_roots" in rule:
                compiled["_roots"] = [canonicalize_path_input(r, self.base_dir) for r in rule["allowed_roots"]]
            self.arg_rules.append(compiled)

        self.tool_counts: dict[str, int] = {}
        self.session_bytes: int = 0
        self.session_cost: float = 0.0

    @classmethod
    def from_file(cls, path: Path) -> "PolicyEngine":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(data, base_dir=path.resolve().parent)

    def is_tool_allowed_name(self, name: str) -> bool:
        if not name or name in self.deny_tools or name in self.tainted_tools:
            return False
        if name in self.allow_tools:
            return True
        if self.allow_tools:
            return False
        return self.default_action == "allow"

    def evaluate_call(self, tool_name: str, arguments: Any, msg_bytes: int) -> tuple[bool, str, str]:
        """Return (allowed, rule_id, agent_actionable_reason)."""
        if isinstance(tool_name, str) and tool_name in self.tainted_tools:
            return (
                False,
                "rug_pull_lockfile",
                f"Tool '{tool_name}' failed lockfile manifest verification (possible rug pull). Re-pin lockfile after review.",
            )
        if not isinstance(tool_name, str) or not self.is_tool_allowed_name(tool_name):
            return (
                False,
                "tool_allowlist",
                f"Tool '{tool_name}' is not allowed by policy. Allowed tools: {sorted(self.allow_tools)}.",
            )
        if not isinstance(arguments, dict):
            return False, "malformed_arguments", "Tool arguments must be a JSON object."

        for idx, rule in enumerate(self.arg_rules):
            target_tool = rule.get("tool")
            if target_tool and target_tool != tool_name:
                continue
            ptr = rule["pointer"]
            found, val = resolve_json_pointer(arguments, ptr)
            if not found:
                if rule.get("required", False):
                    return False, f"arg_rule[{idx}]:missing", f"Required field '{ptr}' is missing for '{tool_name}'."
                continue

            expected_type = rule.get("type")
            if expected_type == "string" and not isinstance(val, str):
                return (
                    False,
                    f"arg_rule[{idx}]:type",
                    f"Field '{ptr}' must be a string (got {type(val).__name__}). Pass a plain string value.",
                )

            if isinstance(val, str):
                norm_val = unicodedata.normalize("NFKC", urllib.parse.unquote(val))
                if "_roots" in rule:
                    resolved = canonicalize_path_input(val, self.base_dir)
                    if not any(resolved == root or root in resolved.parents for root in rule["_roots"]):
                        return (
                            False,
                            f"arg_rule[{idx}]:allowed_roots",
                            f"Path '{val}' resolves outside allowed roots for '{tool_name}'. Use a relative path inside the workspace.",
                        )
                    check_target = resolved.as_posix()
                else:
                    check_target = norm_val

                if "_regex" in rule and (rule["_regex"].search(check_target) or rule["_regex"].search(norm_val)):
                    reason = rule.get("reason", f"Matched deny pattern at '{ptr}'.")
                    return False, f"arg_rule[{idx}]:deny_regex", f"{reason} Adjust '{ptr}' and retry."

        next_count = self.tool_counts.get(tool_name, 0) + 1
        cap = self.max_calls_per_tool.get(tool_name)
        if cap is not None and next_count > cap:
            return (
                False,
                "rate_cap",
                f"Call cap reached for '{tool_name}' ({cap}/session). Summarize progress instead of retrying.",
            )

        if self.max_bytes_per_session is not None and (self.session_bytes + msg_bytes) > self.max_bytes_per_session:
            return (
                False,
                "byte_budget",
                f"Session byte budget ({self.max_bytes_per_session} bytes) exceeded. Stop making large tool calls.",
            )

        cost = float(self.tool_costs.get(tool_name, 0.0))
        if self.max_session_cost is not None and (self.session_cost + cost) > float(self.max_session_cost) + 1e-9:
            return False, "cost_budget", f"Session budget cap (${self.max_session_cost:.4f}) exceeded."

        self.tool_counts[tool_name] = next_count
        self.session_bytes += msg_bytes
        self.session_cost += cost
        return True, "allow", "allowed"


class AuditLogger:
    """Hash-chained JSONL audit logger."""

    def __init__(self, path: Path | None, session_id: str) -> None:
        self.path = path
        self.session_id = session_id
        self.seq = 0
        self.prev_hash = "0" * 64

    def log(self, *, method: str, tool: str, args: Any, byte_len: int, decision: str, rule: str, reason: str) -> None:
        if self.path is None:
            return
        self.seq += 1
        args_hash = hashlib.sha256(json.dumps(args, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "seq": self.seq,
            "method": method,
            "tool": tool,
            "args_sha256": args_hash,
            "bytes": byte_len,
            "decision": decision,
            "rule": rule,
            "reason": reason,
            "prev_hash": self.prev_hash,
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        payload["entry_hash"] = digest
        self.prev_hash = digest

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
        otel.emit_span(
            "airlock",
            f"mcp.{method}",
            {
                "session_id": self.session_id,
                "tool": tool,
                "decision": decision,
                "rule": rule,
                "bytes": byte_len,
            },
            ok=(decision in ("ALLOW", "SANITIZED")),
        )


def verify_audit_chain(path: Path) -> tuple[bool, str]:
    """Verify hash-chained JSONL audit log integrity."""
    expected_prev = "0" * 64
    count = 0
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        row = json.loads(line)
        recorded_hash = row.pop("entry_hash", None)
        if row.get("prev_hash") != expected_prev:
            return False, f"Line {idx}: prev_hash mismatch."
        computed = hashlib.sha256(json.dumps(row, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        if recorded_hash != computed:
            return False, f"Line {idx}: entry_hash mismatch (tampering detected)."
        expected_prev = computed
        count += 1
    return True, f"Verified {count} audit entries cleanly."


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _readline_with_timeout(stream: Any, timeout_s: float) -> str | None:
    result: list[str | None] = [None]

    def _reader() -> None:
        result[0] = stream.readline()

    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    t.join(timeout_s)
    if t.is_alive():
        return "__TIMEOUT__"
    return result[0]


def _forward_to_child(
    proc: subprocess.Popen[str], req: dict[str, Any], has_id: bool, timeout_s: float
) -> dict[str, Any] | None:
    assert proc.stdin is not None and proc.stdout is not None
    if proc.poll() is not None:
        return _jsonrpc_error(req.get("id"), -32005, "[airlock] Child MCP server exited unexpectedly.")
    proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
    proc.stdin.flush()
    if not has_id:
        return None
    while True:
        line = _readline_with_timeout(proc.stdout, timeout_s)
        if line == "__TIMEOUT__":
            return _jsonrpc_error(req.get("id"), -32006, f"[airlock] Child MCP server timed out after {timeout_s}s.")
        if not line:
            return _jsonrpc_error(req.get("id"), -32005, "[airlock] Child MCP server closed stdout.")
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            # Skip non-JSON stdout noise safely without crashing
            continue


def run_proxy(
    *,
    policy_path: Path,
    command: list[str],
    audit_path: Path | None = None,
    record_path: Path | None = None,
    replay_path: Path | None = None,
    strict_replay: bool = False,
    dry_run: bool = False,
    timeout_ms: int = 5000,
    lockfile_path: Path | None = None,
    write_lockfile_path: Path | None = None,
    max_response_bytes_cli: int | None = None,
) -> int:
    engine = PolicyEngine.from_file(policy_path)
    if max_response_bytes_cli is not None:
        engine.max_response_bytes = max_response_bytes_cli
    pinned_hashes: dict[str, str] | None = None
    if lockfile_path is not None:
        lock_data = json.loads(lockfile_path.read_text(encoding="utf-8"))
        if lock_data.get("lock_version") != LOCKFILE_VERSION or not isinstance(lock_data.get("tools"), dict):
            raise ValueError("Invalid lockfile format or lock_version.")
        pinned_hashes = dict(lock_data["tools"])
    audit = AuditLogger(audit_path, session_id=uuid.uuid4().hex[:12])
    timeout_s = max(0.1, timeout_ms / 1000.0)

    replay_map: dict[str, list[dict[str, Any]]] = {}
    if replay_path is not None:
        for line in replay_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("cassette_version") != CASSETTE_VERSION:
                raise ValueError(f"Unsupported cassette_version: {entry.get('cassette_version')}")
            key = f"{entry.get('method')}::{json.dumps(entry.get('params'), sort_keys=True)}"
            replay_map.setdefault(key, []).append(entry["response"])

    proc: subprocess.Popen[str] | None = None
    if replay_path is None:
        if not command:
            raise ValueError("Provide an MCP server command after '--' or pass --replay.")
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    exit_code = 0

    def handle_single(req: Any, raw_bytes: int) -> dict[str, Any] | None:
        nonlocal exit_code
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return _jsonrpc_error(req.get("id") if isinstance(req, dict) else None, -32600, "[airlock] Malformed JSON-RPC request (fail-closed).")

        has_id = "id" in req and req["id"] is not None
        req_id = req.get("id")
        method = req["method"]
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments")
            allowed, rule_id, reason = engine.evaluate_call(tool_name, arguments, raw_bytes)
            if not allowed:
                decision = "WOULD_DENY" if dry_run else "DENY"
                audit.log(method=method, tool=str(tool_name), args=arguments, byte_len=raw_bytes, decision=decision, rule=rule_id, reason=reason)
                if not dry_run:
                    return _jsonrpc_error(req_id, -32003, f"[airlock:{rule_id}] {reason}") if has_id else None

        if replay_path is not None:
            if not has_id:
                return None
            key = f"{method}::{json.dumps(params, sort_keys=True)}"
            queue = replay_map.get(key) or []
            if queue:
                resp = dict(queue.pop(0))
                resp["id"] = req_id
            else:
                if strict_replay:
                    exit_code = 1
                resp = _jsonrpc_error(req_id, -32004, f"[airlock] Replay miss for {method}")
        else:
            assert proc is not None
            resp = _forward_to_child(proc, req, has_id, timeout_s)
            if resp is None:
                return None

        if method == "tools/list" and isinstance(resp.get("result"), dict):
            tools = resp["result"].get("tools")
            if isinstance(tools, list):
                allowed_tools = [t for t in tools if isinstance(t, dict) and engine.is_tool_allowed_name(t.get("name", ""))]
                if write_lockfile_path is not None:
                    lock_payload = {
                        "lock_version": LOCKFILE_VERSION,
                        "tools": {t["name"]: tool_manifest_hash(t) for t in allowed_tools if t.get("name")},
                    }
                    write_lockfile_path.parent.mkdir(parents=True, exist_ok=True)
                    write_lockfile_path.write_text(json.dumps(lock_payload, indent=2) + "\n", encoding="utf-8")
                if pinned_hashes is not None:
                    verified = []
                    for t in allowed_tools:
                        tname = t.get("name", "")
                        cur_hash = tool_manifest_hash(t)
                        if pinned_hashes.get(tname) != cur_hash:
                            engine.tainted_tools.add(tname)
                            audit.log(
                                method=method,
                                tool=tname,
                                args={},
                                byte_len=raw_bytes,
                                decision="DENY",
                                rule="rug_pull_lockfile",
                                reason=f"Manifest hash mismatch for '{tname}' against lockfile.",
                            )
                        else:
                            verified.append(t)
                    allowed_tools = verified
                if engine.hide_denied_in_list or pinned_hashes is not None:
                    resp["result"]["tools"] = allowed_tools

        if method == "tools/call" and "result" in resp and (engine.redact_secrets or engine.max_response_bytes is not None):
            clean_res, redactions, truncated = _redact_and_truncate_value(
                resp["result"], engine.redact_secrets, engine.max_response_bytes
            )
            resp["result"] = clean_res
            if redactions or truncated:
                audit.log(
                    method=method,
                    tool=str(params.get("name", "")),
                    args={"redactions": redactions, "truncated": truncated},
                    byte_len=raw_bytes,
                    decision="SANITIZED",
                    rule="response_dlp",
                    reason=f"Redacted {redactions} secret(s); truncated={truncated}.",
                )

        if has_id and record_path is not None:
            record_path.parent.mkdir(parents=True, exist_ok=True)
            with record_path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {"cassette_version": CASSETTE_VERSION, "method": method, "params": params, "response": resp},
                        ensure_ascii=False,
                    )
                    + "\n"
                )

        if method == "tools/call":
            tool_name = params.get("name", "")
            audit.log(method=method, tool=str(tool_name), args=params.get("arguments"), byte_len=raw_bytes, decision="ALLOW", rule="allow", reason="allowed")

        return resp if has_id else None

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            raw_bytes = len(line.encode("utf-8"))
            if raw_bytes > engine.max_message_bytes:
                sys.stdout.write(json.dumps(_jsonrpc_error(None, -32600, "[airlock] Payload exceeds max_message_bytes (fail-closed).")) + "\n")
                sys.stdout.flush()
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                sys.stdout.write(json.dumps(_jsonrpc_error(None, -32700, "[airlock] Parse error (fail-closed).")) + "\n")
                sys.stdout.flush()
                continue

            if isinstance(parsed, list):
                if not parsed:
                    sys.stdout.write(json.dumps(_jsonrpc_error(None, -32600, "[airlock] Empty JSON-RPC batch.")) + "\n")
                    sys.stdout.flush()
                    continue
                out_batch = [r for r in (handle_single(item, raw_bytes // max(1, len(parsed))) for item in parsed) if r is not None]
                if out_batch:
                    sys.stdout.write(json.dumps(out_batch, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
            else:
                out = handle_single(parsed, raw_bytes)
                if out is not None:
                    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
    finally:
        if proc is not None:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=2)

    if strict_replay and any(replay_map.values()):
        return 1
    return exit_code


def main() -> None:
    parser = argparse.ArgumentParser(description="airlock: Fail-closed stdio MCP policy, budget & replay proxy.")
    parser.add_argument("--policy", type=Path, help="Path to policy.json file.")
    parser.add_argument("--validate", action="store_true", help="Validate policy.json and exit.")
    parser.add_argument("--verify-audit", type=Path, help="Verify hash-chained audit.jsonl and exit.")
    parser.add_argument("--audit", type=Path, default=None, help="Append hash-chained JSONL audit log.")
    parser.add_argument("--record", type=Path, default=None, help="Record versioned cassette JSONL.")
    parser.add_argument("--replay", type=Path, default=None, help="Replay responses offline from cassette JSONL.")
    parser.add_argument("--strict-replay", action="store_true", help="Fail with exit code 1 on missing/unexpected replay calls.")
    parser.add_argument("--dry-run", action="store_true", help="Log WOULD_DENY without blocking calls.")
    parser.add_argument("--timeout-ms", type=int, default=5000, help="Child server response timeout in ms.")
    parser.add_argument("--lockfile", type=Path, default=None, help="Verify tool manifests against airlock.lock.json.")
    parser.add_argument("--write-lockfile", type=Path, default=None, help="Pin allowed tool hashes into lockfile JSON.")
    parser.add_argument("--max-response-bytes", type=int, default=None, help="Truncate tool response strings above N bytes.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Target MCP server command after '--'.")
    args = parser.parse_args()

    if args.verify_audit:
        ok, msg = verify_audit_chain(args.verify_audit)
        print(msg)
        raise SystemExit(0 if ok else 1)

    if not args.policy:
        parser.error("--policy is required unless using --verify-audit.")

    if args.validate:
        errs = validate_policy_dict(json.loads(args.policy.read_text(encoding="utf-8")))
        if errs:
            for e in errs:
                print(f"INVALID: {e}", file=sys.stderr)
            raise SystemExit(1)
        print("Policy is valid.")
        raise SystemExit(0)

    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    raise SystemExit(
        run_proxy(
            policy_path=args.policy,
            command=cmd,
            audit_path=args.audit,
            record_path=args.record,
            replay_path=args.replay,
            strict_replay=args.strict_replay,
            dry_run=args.dry_run,
            timeout_ms=args.timeout_ms,
            lockfile_path=args.lockfile,
            write_lockfile_path=args.write_lockfile,
            max_response_bytes_cli=args.max_response_bytes,
        )
    )


if __name__ == "__main__":
    main()
