"""mcp-gate: Local-first stdio MCP policy, budget, audit-log, and replay proxy."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class PolicyEngine:
    """Evaluates MCP tools/list and tools/call requests against a local JSON policy."""

    def __init__(self, policy: dict[str, Any]) -> None:
        self.policy = policy
        self.default_action = policy.get("default", "allow")
        self.allow_tools = set(policy.get("allow_tools", []))
        self.deny_tools = set(policy.get("deny_tools", []))
        self.hide_denied_in_list = bool(policy.get("hide_denied_in_list", True))
        self.deny_arg_patterns = [
            (re.compile(rule["pattern"], re.I), rule.get("reason", "Matched denied argument pattern"))
            for rule in policy.get("deny_arg_patterns", [])
        ]
        self.max_calls_per_tool: dict[str, int] = policy.get("max_calls_per_tool", {})
        self.tool_costs: dict[str, float] = policy.get("tool_cost_usd", {})
        self.max_session_cost: float | None = policy.get("max_session_cost_usd")

        self.tool_counts: dict[str, int] = {}
        self.session_cost: float = 0.0

    @classmethod
    def from_file(cls, path: Path) -> "PolicyEngine":
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def is_tool_allowed_name(self, name: str) -> bool:
        if name in self.deny_tools:
            return False
        if self.allow_tools and name not in self.allow_tools:
            return False
        return self.default_action == "allow" or name in self.allow_tools

    def evaluate_call(self, tool_name: str, arguments: Any) -> tuple[bool, str, float]:
        if not self.is_tool_allowed_name(tool_name):
            return False, f"Tool '{tool_name}' is denied by policy.", 0.0

        arg_str = json.dumps(arguments, ensure_ascii=False)
        for regex, reason in self.deny_arg_patterns:
            if regex.search(arg_str):
                return False, f"Blocked by argument rule: {reason}", 0.0

        count = self.tool_counts.get(tool_name, 0) + 1
        cap = self.max_calls_per_tool.get(tool_name)
        if cap is not None and count > cap:
            return False, f"Rate cap exceeded for '{tool_name}' ({cap} max calls/session).", 0.0

        cost = float(self.tool_costs.get(tool_name, 0.0))
        if self.max_session_cost is not None and (self.session_cost + cost) > float(self.max_session_cost) + 1e-9:
            return False, f"Session budget cap (${self.max_session_cost:.4f}) exceeded.", 0.0

        self.tool_counts[tool_name] = count
        self.session_cost += cost
        return True, "allowed", cost


def _write_jsonl(path: Path | None, record: dict[str, Any]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def run_proxy(
    *,
    policy_path: Path,
    command: list[str],
    audit_path: Path | None = None,
    record_path: Path | None = None,
    replay_path: Path | None = None,
) -> int:
    engine = PolicyEngine.from_file(policy_path)

    replay_map: dict[str, list[dict[str, Any]]] = {}
    if replay_path is not None:
        for line in replay_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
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

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            t0 = time.perf_counter()
            req = json.loads(line)
            req_id = req.get("id")
            method = req.get("method", "")
            params = req.get("params") or {}

            # Enforce policy on tools/call before forwarding
            if method == "tools/call":
                tool_name = params.get("name", "")
                arguments = params.get("arguments", {})
                allowed, reason, cost = engine.evaluate_call(tool_name, arguments)
                if not allowed:
                    resp = _jsonrpc_error(req_id, -32003, f"[mcp-gate] {reason}")
                    _write_jsonl(
                        audit_path,
                        {
                            "ts": datetime.now(timezone.utc).isoformat(),
                            "method": method,
                            "tool": tool_name,
                            "decision": "DENY",
                            "reason": reason,
                            "cost_usd": 0.0,
                            "latency_ms": round((time.perf_counter() - t0) * 1000, 3),
                        },
                    )
                    if req_id is not None:
                        sys.stdout.write(json.dumps(resp) + "\n")
                        sys.stdout.flush()
                    continue

            # Replay mode or live child process
            if replay_path is not None:
                key = f"{method}::{json.dumps(params, sort_keys=True)}"
                queue = replay_map.get(key) or []
                if queue:
                    resp = dict(queue.pop(0))
                    if req_id is not None:
                        resp["id"] = req_id
                else:
                    resp = _jsonrpc_error(req_id, -32004, f"[mcp-gate] No recorded tape entry for {method}")
            else:
                assert proc is not None and proc.stdin is not None and proc.stdout is not None
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                if req_id is None:
                    continue
                resp_line = proc.stdout.readline()
                if not resp_line:
                    break
                resp = json.loads(resp_line)

            if method == "tools/list" and engine.hide_denied_in_list and isinstance(resp.get("result"), dict):
                tools = resp["result"].get("tools")
                if isinstance(tools, list):
                    resp["result"]["tools"] = [t for t in tools if engine.is_tool_allowed_name(t.get("name", ""))]

            if record_path is not None and req_id is not None:
                _write_jsonl(record_path, {"method": method, "params": params, "response": resp})

            if method == "tools/call":
                tool_name = params.get("name", "")
                _write_jsonl(
                    audit_path,
                    {
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "method": method,
                        "tool": tool_name,
                        "decision": "ALLOW",
                        "reason": "allowed",
                        "cost_usd": float(engine.tool_costs.get(tool_name, 0.0)),
                        "latency_ms": round((time.perf_counter() - t0) * 1000, 3),
                    },
                )

            if req_id is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
    finally:
        if proc is not None:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="mcp-gate: Local-first stdio MCP policy, budget & replay proxy.")
    parser.add_argument("--policy", type=Path, required=True, help="Path to policy JSON file.")
    parser.add_argument("--audit", type=Path, default=None, help="Append JSONL audit log to this path.")
    parser.add_argument("--record", type=Path, default=None, help="Record JSON-RPC responses to tape JSONL.")
    parser.add_argument("--replay", type=Path, default=None, help="Replay responses offline from tape JSONL.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Target MCP server command after '--'.")
    args = parser.parse_args()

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
        )
    )


if __name__ == "__main__":
    main()
