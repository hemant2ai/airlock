mod policy;

use policy::PolicyEngine;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn append_jsonl(path: Option<&PathBuf>, record: &Value) {
    let Some(p) = path else { return };
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{}", record);
    }
}

fn jsonrpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn canonical_key(method: &str, params: &Value) -> String {
    format!("{method}::{}", serde_json::to_string(params).unwrap_or_default())
}

fn parse_args() -> Result<(PathBuf, Option<PathBuf>, Option<PathBuf>, Option<PathBuf>, Vec<String>), String> {
    let mut args = env::args().skip(1);
    let mut policy: Option<PathBuf> = None;
    let mut audit: Option<PathBuf> = None;
    let mut record: Option<PathBuf> = None;
    let mut replay: Option<PathBuf> = None;
    let mut cmd: Vec<String> = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--policy" => policy = Some(PathBuf::from(args.next().ok_or("Missing --policy path")?)),
            "--audit" => audit = Some(PathBuf::from(args.next().ok_or("Missing --audit path")?)),
            "--record" => record = Some(PathBuf::from(args.next().ok_or("Missing --record path")?)),
            "--replay" => replay = Some(PathBuf::from(args.next().ok_or("Missing --replay path")?)),
            "--" => {
                cmd.extend(args);
                break;
            }
            other => return Err(format!("Unknown argument: {other}")),
        }
    }
    let policy_path = policy.ok_or("Usage: mcp-gate --policy policy.json [--audit audit.jsonl] [--record tape.jsonl | --replay tape.jsonl] -- <cmd...>")?;
    Ok((policy_path, audit, record, replay, cmd))
}

fn main() {
    let (policy_path, audit_path, record_path, replay_path, cmd) = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    let mut engine = PolicyEngine::from_file(&policy_path).unwrap_or_else(|e| {
        eprintln!("Failed to load policy {}: {e}", policy_path.display());
        std::process::exit(2);
    });

    let mut replay_map: HashMap<String, VecDeque<Value>> = HashMap::new();
    if let Some(ref rp) = replay_path {
        let raw = fs::read_to_string(rp).unwrap_or_else(|e| {
            eprintln!("Failed to read replay tape {}: {e}", rp.display());
            std::process::exit(2);
        });
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(entry) = serde_json::from_str::<Value>(line) {
                let method = entry.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let params = entry.get("params").cloned().unwrap_or_else(|| json!({}));
                if let Some(resp) = entry.get("response").cloned() {
                    replay_map.entry(canonical_key(method, &params)).or_default().push_back(resp);
                }
            }
        }
    }

    let mut child: Option<Child> = None;
    let mut child_out: Option<BufReader<std::process::ChildStdout>> = None;

    if replay_path.is_none() {
        if cmd.is_empty() {
            eprintln!("Provide a target MCP server command after '--' or pass --replay.");
            std::process::exit(2);
        }
        let mut spawned = Command::new(&cmd[0])
            .args(&cmd[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| {
                eprintln!("Failed to spawn {}: {e}", cmd[0]);
                std::process::exit(1);
            });
        child_out = spawned.stdout.take().map(BufReader::new);
        child = Some(spawned);
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break };
        if line.trim().is_empty() {
            continue;
        }
        let t0 = Instant::now();
        let Ok(req) = serde_json::from_str::<Value>(&line) else { continue };
        let req_id = req.get("id").cloned().unwrap_or(Value::Null);
        let has_id = req.get("id").is_some();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        if method == "tools/call" {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let (allowed, reason, _cost) = engine.evaluate_call(tool_name, &arguments);
            if !allowed {
                append_jsonl(
                    audit_path.as_ref(),
                    &json!({
                        "ts_ms": now_unix_ms(),
                        "method": method,
                        "tool": tool_name,
                        "decision": "DENY",
                        "reason": reason,
                        "cost_usd": 0.0,
                        "latency_ms": t0.elapsed().as_secs_f64() * 1000.0
                    }),
                );
                if has_id {
                    let resp = jsonrpc_error(&req_id, -32003, &format!("[mcp-gate] {reason}"));
                    let _ = writeln!(stdout, "{resp}");
                    let _ = stdout.flush();
                }
                continue;
            }
        }

        let mut resp = if replay_path.is_some() {
            let key = canonical_key(method, &params);
            if let Some(mut r) = replay_map.get_mut(&key).and_then(|q| q.pop_front()) {
                if has_id {
                    if let Some(obj) = r.as_object_mut() {
                        obj.insert("id".to_string(), req_id.clone());
                    }
                }
                r
            } else {
                jsonrpc_error(&req_id, -32004, &format!("[mcp-gate] No recorded tape entry for {method}"))
            }
        } else {
            let Some(ref mut ch) = child else { break };
            if let Some(ref mut ch_in) = ch.stdin {
                let _ = writeln!(ch_in, "{req}");
                let _ = ch_in.flush();
            }
            if !has_id {
                continue;
            }
            let Some(ref mut reader) = child_out else { break };
            let mut resp_line = String::new();
            if reader.read_line(&mut resp_line).unwrap_or(0) == 0 {
                break;
            }
            serde_json::from_str(&resp_line).unwrap_or_else(|_| jsonrpc_error(&req_id, -32700, "Invalid JSON from child"))
        };

        if method == "tools/list" && engine.hide_denied_in_list {
            if let Some(tools) = resp
                .get_mut("result")
                .and_then(|r| r.get_mut("tools"))
                .and_then(|t| t.as_array_mut())
            {
                tools.retain(|t| {
                    t.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| engine.is_tool_allowed_name(n))
                        .unwrap_or(false)
                });
            }
        }

        if has_id && record_path.is_some() {
            append_jsonl(
                record_path.as_ref(),
                &json!({ "method": method, "params": params, "response": resp }),
            );
        }

        if method == "tools/call" {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            append_jsonl(
                audit_path.as_ref(),
                &json!({
                    "ts_ms": now_unix_ms(),
                    "method": method,
                    "tool": tool_name,
                    "decision": "ALLOW",
                    "reason": "allowed",
                    "latency_ms": t0.elapsed().as_secs_f64() * 1000.0
                }),
            );
        }

        if has_id {
            let _ = writeln!(stdout, "{resp}");
            let _ = stdout.flush();
        }
    }

    if let Some(mut ch) = child {
        drop(ch.stdin.take());
        let _ = ch.wait();
    }
}
