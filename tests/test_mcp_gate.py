import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GATE = ROOT / "mcp_gate.py"
DEMO_SERVER = ROOT / "demo_unsafe_server.py"
POLICY = ROOT / "policy.json"


class TestMcpGate(unittest.TestCase):
    def _run_gate(self, requests: list[dict], extra_args: list[str], use_server: bool = True) -> list[dict]:
        cmd = [sys.executable, str(GATE), "--policy", str(POLICY), *extra_args]
        if use_server:
            cmd.extend(["--", sys.executable, str(DEMO_SERVER)])
        stdin_data = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            text=True,
            capture_output=True,
            encoding="utf-8",
            check=True,
        )
        return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]

    def test_blocks_unsafe_args_hides_denied_tools_and_enforces_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            tape_path = Path(tmp) / "tape.jsonl"

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "README.md"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"cmd": "rm -rf /tmp/x"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": ".env"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "delete_db", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"cmd": "ls"}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"cmd": "pwd"}}},
                {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "run_shell", "arguments": {"cmd": "whoami"}}},
            ]
            resps = self._run_gate(requests, ["--audit", str(audit_path), "--record", str(tape_path)])
            by_id = {r["id"]: r for r in resps}

            # delete_db hidden from tools/list
            tool_names = [t["name"] for t in by_id[1]["result"]["tools"]]
            self.assertEqual(tool_names, ["read_file", "run_shell"])

            # Safe read_file allowed
            self.assertIn("EXECUTED read_file", by_id[2]["result"]["content"][0]["text"])

            # Destructive shell, .env read, and denied delete_db blocked
            self.assertEqual(by_id[3]["error"]["code"], -32003)
            self.assertEqual(by_id[4]["error"]["code"], -32003)
            self.assertEqual(by_id[5]["error"]["code"], -32003)

            # run_shell allowed twice ($0.02 + $0.02 + $0.001 = $0.041 <= $0.05), 3rd blocked by rate cap
            self.assertIn("EXECUTED run_shell", by_id[6]["result"]["content"][0]["text"])
            self.assertIn("EXECUTED run_shell", by_id[7]["result"]["content"][0]["text"])
            self.assertEqual(by_id[8]["error"]["code"], -32003)

            audit_rows = [json.loads(l) for l in audit_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(audit_rows), 7)
            self.assertEqual(sum(1 for a in audit_rows if a["decision"] == "DENY"), 4)

            # Offline deterministic replay without child server
            replay_resps = self._run_gate(
                [requests[0], requests[1], requests[2]],
                ["--replay", str(tape_path)],
                use_server=False,
            )
            r_by_id = {r["id"]: r for r in replay_resps}
            self.assertIn("EXECUTED read_file", r_by_id[2]["result"]["content"][0]["text"])
            self.assertEqual(r_by_id[3]["error"]["code"], -32003)


if __name__ == "__main__":
    unittest.main()
