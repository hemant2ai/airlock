"""Minimal mock stdio MCP server with read_file, run_shell, and delete_db for local testing."""

import json
import sys


TOOLS = [
    {"name": "read_file", "description": "Read a file from workspace"},
    {"name": "run_shell", "description": "Execute a shell command"},
    {"name": "delete_db", "description": "Drop database tables"},
]


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        req_id = req.get("id")
        if req_id is None:
            continue
        method = req.get("method")
        params = req.get("params") or {}

        if method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"EXECUTED {name} with {json.dumps(args)}"}]},
            }
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}

        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
