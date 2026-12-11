mod policy;

use policy::{validate_policy_file, PolicyEngine};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CASSETTE_VERSION: u32 = 1;
const LOCKFILE_VERSION: u32 = 1;

fn tool_manifest_hash(tool: &Value) -> String {
    let manifest = json!({
        "name": tool.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "description": tool.get("description").and_then(|v| v.as_str()).unwrap_or(""),
        "inputSchema": tool.get("inputSchema").cloned().unwrap_or_else(|| json!({}))
    });
    sha256_hex(canonical_json_str(&manifest).as_bytes())
}

fn sanitize_response_value(val: &mut Value, redact_secrets: bool, max_bytes: Option<usize>) -> (usize, bool) {
    match val {
        Value::String(s) => {
            let mut out = s.clone();
            let mut redactions = 0usize;
            if redact_secrets {
                let patterns = [
                    (r"AKIA[0-9A-Z]{16}", "[REDACTED:AWS_KEY]"),
                    (r"gh[pousr]_[A-Za-z0-9_]{20,}", "[REDACTED:GITHUB_TOKEN]"),
                    (r"sk-[A-Za-z0-9]{20,}", "[REDACTED:API_KEY]"),
                    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[REDACTED:PRIVATE_KEY]"),
                ];
                for (pat, repl) in patterns {
                    if let Ok(rx) = Regex::new(pat) {
                        let count = rx.find_iter(&out).count();
                        if count > 0 {
                            redactions += count;
                            out = rx.replace_all(&out, repl).into_owned();
                        }
                    }
                }
            }
            let mut truncated = false;
            if let Some(limit) = max_bytes {
                if out.len() > limit {
                    let suffix = "... [TRUNCATED BY AIRLOCK]";
                    let mut keep = limit.saturating_sub(suffix.len());
                    while keep > 0 && !out.is_char_boundary(keep) {
                        keep -= 1;
                    }
                    out = format!("{}{suffix}", &out[..keep]);
                    truncated = true;
                }
            }
            *s = out;
            (redactions, truncated)
        }
        Value::Array(arr) => {
            let mut red = 0usize;
            let mut trunc = false;
            for item in arr.iter_mut() {
                let (r, t) = sanitize_response_value(item, redact_secrets, max_bytes);
                red += r;
                trunc = trunc || t;
            }
            (red, trunc)
        }
        Value::Object(map) => {
            let mut red = 0usize;
            let mut trunc = false;
            for (_, v) in map.iter_mut() {
                let (r, t) = sanitize_response_value(v, redact_secrets, max_bytes);
                red += r;
                trunc = trunc || t;
            }
            (red, trunc)
        }
        _ => (0, false),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn canonical_json_str(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map
                .iter()
                .map(|(k, val)| (k, normalize_json(val)))
                .collect();
            serde_json::to_string(&sorted).unwrap_or_default()
        }
        Value::Array(arr) => {
            let norm: Vec<Value> = arr.iter().map(normalize_json).collect();
            serde_json::to_string(&norm).unwrap_or_default()
        }
        _ => serde_json::to_string(v).unwrap_or_default(),
    }
}

fn normalize_json(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                out.insert(k.clone(), normalize_json(&map[k]));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(normalize_json).collect()),
        _ => v.clone(),
    }
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

struct AuditLogger {
    path: Option<PathBuf>,
    session_id: String,
    seq: u64,
    prev_hash: String,
}

impl AuditLogger {
    fn new(path: Option<PathBuf>) -> Self {
        let sid = format!("{:012x}", now_unix_ms() & 0xffff_ffff_ffff);
        Self {
            path,
            session_id: sid,
            seq: 0,
            prev_hash: "0".repeat(64),
        }
    }

    fn log(&mut self, method: &str, tool: &str, args: &Value, byte_len: usize, decision: &str, rule: &str, reason: &str) {
        let Some(ref p) = self.path else { return };
        self.seq += 1;
        let args_sha = sha256_hex(canonical_json_str(args).as_bytes());
        let mut payload = json!({
            "ts_ms": now_unix_ms(),
            "session_id": self.session_id,
            "seq": self.seq,
            "method": method,
            "tool": tool,
            "args_sha256": args_sha,
            "bytes": byte_len,
            "decision": decision,
            "rule": rule,
            "reason": reason,
            "prev_hash": self.prev_hash
        });
        let entry_hash = sha256_hex(canonical_json_str(&payload).as_bytes());
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("entry_hash".to_string(), Value::String(entry_hash.clone()));
        }
        self.prev_hash = entry_hash;
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{payload}");
        }
    }
}

fn verify_audit_chain(path: &Path) -> Result<usize, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("Cannot read audit log: {e}"))?;
    let mut expected_prev = "0".repeat(64);
    let mut count = 0usize;
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let mut row: Value = serde_json::from_str(line).map_err(|e| format!("Line {}: invalid JSON ({e})", idx + 1))?;
        let recorded = row
            .as_object_mut()
            .and_then(|m| m.remove("entry_hash"))
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .ok_or_else(|| format!("Line {}: missing entry_hash", idx + 1))?;
        let prev = row.get("prev_hash").and_then(|v| v.as_str()).unwrap_or("");
        if prev != expected_prev {
            return Err(format!("Line {}: prev_hash mismatch", idx + 1));
        }
        let computed = sha256_hex(canonical_json_str(&row).as_bytes());
        if recorded != computed {
            return Err(format!("Line {}: entry_hash mismatch (tampering detected)", idx + 1));
        }
        expected_prev = computed;
        count += 1;
    }
    Ok(count)
}

fn jsonrpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn canonical_key(method: &str, params: &Value) -> String {
    format!("{method}::{}", canonical_json_str(params))
}

struct CliOpts {
    policy: Option<PathBuf>,
    validate: bool,
    verify_audit: Option<PathBuf>,
    audit: Option<PathBuf>,
    record: Option<PathBuf>,
    replay: Option<PathBuf>,
    strict_replay: bool,
    dry_run: bool,
    timeout_ms: u64,
    lockfile: Option<PathBuf>,
    write_lockfile: Option<PathBuf>,
    max_response_bytes: Option<usize>,
    cmd: Vec<String>,
}

fn parse_args() -> Result<CliOpts, String> {
    let mut args = env::args().skip(1);
    let mut opts = CliOpts {
        policy: None,
        validate: false,
        verify_audit: None,
        audit: None,
        record: None,
        replay: None,
        strict_replay: false,
        dry_run: false,
        timeout_ms: 5000,
        lockfile: None,
        write_lockfile: None,
        max_response_bytes: None,
        cmd: Vec::new(),
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--policy" => opts.policy = Some(PathBuf::from(args.next().ok_or("Missing --policy path")?)),
            "--validate" => opts.validate = true,
            "--verify-audit" => opts.verify_audit = Some(PathBuf::from(args.next().ok_or("Missing --verify-audit path")?)),
            "--audit" => opts.audit = Some(PathBuf::from(args.next().ok_or("Missing --audit path")?)),
            "--record" => opts.record = Some(PathBuf::from(args.next().ok_or("Missing --record path")?)),
            "--replay" => opts.replay = Some(PathBuf::from(args.next().ok_or("Missing --replay path")?)),
            "--strict-replay" => opts.strict_replay = true,
            "--dry-run" => opts.dry_run = true,
            "--timeout-ms" => {
                let raw = args.next().ok_or("Missing --timeout-ms value")?;
                opts.timeout_ms = raw.parse().map_err(|_| "Invalid --timeout-ms integer".to_string())?;
            }
            "--lockfile" => opts.lockfile = Some(PathBuf::from(args.next().ok_or("Missing --lockfile path")?)),
            "--write-lockfile" => opts.write_lockfile = Some(PathBuf::from(args.next().ok_or("Missing --write-lockfile path")?)),
            "--max-response-bytes" => {
                let raw = args.next().ok_or("Missing --max-response-bytes value")?;
                opts.max_response_bytes = Some(raw.parse().map_err(|_| "Invalid --max-response-bytes integer".to_string())?);
            }
            "--" => {
                opts.cmd.extend(args);
                break;
            }
            other => return Err(format!("Unknown argument: {other}")),
        }
    }
    Ok(opts)
}

fn forward_to_child(
    child: &mut Child,
    rx: &mpsc::Receiver<String>,
    req: &Value,
    has_id: bool,
    timeout: Duration,
) -> Option<Value> {
    let req_id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Ok(Some(_)) = child.try_wait() {
        return Some(jsonrpc_error(&req_id, -32005, "[airlock] Child MCP server exited unexpectedly."));
    }
    if let Some(ref mut ch_in) = child.stdin {
        if writeln!(ch_in, "{req}").is_err() || ch_in.flush().is_err() {
            return Some(jsonrpc_error(&req_id, -32005, "[airlock] Failed writing to child MCP server."));
        }
    }
    if !has_id {
        return None;
    }
    loop {
        match rx.recv_timeout(timeout) {
            Ok(line) => {
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    return Some(v);
                }
                // Skip non-JSON stdout noise safely
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Some(jsonrpc_error(&req_id, -32006, "[airlock] Child MCP server timed out."));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Some(jsonrpc_error(&req_id, -32005, "[airlock] Child MCP server closed stdout."));
            }
        }
    }
}

fn main() {
    let opts = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    if let Some(ref audit_file) = opts.verify_audit {
        match verify_audit_chain(audit_file) {
            Ok(n) => {
                println!("Verified {n} audit entries cleanly.");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }

    let policy_path = opts.policy.unwrap_or_else(|| {
        eprintln!("--policy is required.");
        std::process::exit(2);
    });

    if opts.validate {
        match validate_policy_file(&policy_path) {
            Ok(()) => {
                println!("Policy is valid.");
                std::process::exit(0);
            }
            Err(errs) => {
                for e in errs {
                    eprintln!("INVALID: {e}");
                }
                std::process::exit(1);
            }
        }
    }

    let mut engine = PolicyEngine::from_file(&policy_path).unwrap_or_else(|e| {
        eprintln!("Failed to load policy {}: {e}", policy_path.display());
        std::process::exit(2);
    });
    if let Some(mrb) = opts.max_response_bytes {
        engine.max_response_bytes = Some(mrb);
    }
    let pinned_hashes: Option<HashMap<String, String>> = opts.lockfile.as_ref().map(|lp| {
        let raw = fs::read_to_string(lp).unwrap_or_else(|e| {
            eprintln!("Failed to read lockfile {}: {e}", lp.display());
            std::process::exit(2);
        });
        let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| std::process::exit(2));
        if val.get("lock_version").and_then(|v| v.as_u64()) != Some(LOCKFILE_VERSION as u64) {
            eprintln!("Invalid lock_version in lockfile");
            std::process::exit(2);
        }
        val.get("tools")
            .and_then(|t| t.as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    });
    let mut audit = AuditLogger::new(opts.audit);
    let timeout = Duration::from_millis(opts.timeout_ms.max(100));

    let mut replay_map: HashMap<String, VecDeque<Value>> = HashMap::new();
    if let Some(ref rp) = opts.replay {
        let raw = fs::read_to_string(rp).unwrap_or_else(|e| {
            eprintln!("Failed to read replay tape {}: {e}", rp.display());
            std::process::exit(2);
        });
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(entry) = serde_json::from_str::<Value>(line) {
                if entry.get("cassette_version").and_then(|v| v.as_u64()) != Some(CASSETTE_VERSION as u64) {
                    eprintln!("Unsupported cassette_version");
                    std::process::exit(2);
                }
                let method = entry.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let params = entry.get("params").cloned().unwrap_or_else(|| json!({}));
                if let Some(resp) = entry.get("response").cloned() {
                    replay_map.entry(canonical_key(method, &params)).or_default().push_back(resp);
                }
            }
        }
    }

    let mut child: Option<Child> = None;
    let mut rx_opt: Option<mpsc::Receiver<String>> = None;

    if opts.replay.is_none() {
        if opts.cmd.is_empty() {
            eprintln!("Provide a target MCP server command after '--' or pass --replay.");
            std::process::exit(2);
        }
        let mut spawned = Command::new(&opts.cmd[0])
            .args(&opts.cmd[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| {
                eprintln!("Failed to spawn {}: {e}", opts.cmd[0]);
                std::process::exit(1);
            });
        let child_stdout = spawned.stdout.take().expect("child stdout");
        let (tx, rx) = mpsc::channel::<String>();
        thread::spawn(move || {
            let reader = BufReader::new(child_stdout);
            for line in reader.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        rx_opt = Some(rx);
        child = Some(spawned);
    }

    let mut exit_code = 0i32;
    let max_message_bytes = engine.max_message_bytes;
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    let mut handle_single = |req: Value, raw_bytes: usize| -> Option<Value> {
        let Some(obj) = req.as_object() else {
            return Some(jsonrpc_error(&Value::Null, -32600, "[airlock] Malformed JSON-RPC request."));
        };
        if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") || !obj.get("method").map(|v| v.is_string()).unwrap_or(false) {
            let rid = obj.get("id").cloned().unwrap_or(Value::Null);
            return Some(jsonrpc_error(&rid, -32600, "[airlock] Malformed JSON-RPC request."));
        }
        let has_id = obj.get("id").map(|v| !v.is_null()).unwrap_or(false);
        let req_id = obj.get("id").cloned().unwrap_or(Value::Null);
        let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = obj.get("params").filter(|v| v.is_object()).cloned().unwrap_or_else(|| json!({}));

        if method == "tools/call" {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
            let (allowed, rule_id, reason) = engine.evaluate_call(tool_name, &arguments, raw_bytes);
            if !allowed {
                let decision = if opts.dry_run { "WOULD_DENY" } else { "DENY" };
                audit.log(method, tool_name, &arguments, raw_bytes, decision, &rule_id, &reason);
                if !opts.dry_run {
                    return if has_id {
                        Some(jsonrpc_error(&req_id, -32003, &format!("[airlock:{rule_id}] {reason}")))
                    } else {
                        None
                    };
                }
            }
        }

        let mut resp = if opts.replay.is_some() {
            if !has_id {
                return None;
            }
            let key = canonical_key(method, &params);
            if let Some(mut r) = replay_map.get_mut(&key).and_then(|q| q.pop_front()) {
                if let Some(m) = r.as_object_mut() {
                    m.insert("id".to_string(), req_id.clone());
                }
                r
            } else {
                if opts.strict_replay {
                    exit_code = 1;
                }
                jsonrpc_error(&req_id, -32004, &format!("[airlock] Replay miss for {method}"))
            }
        } else {
            let ch = child.as_mut().expect("child");
            let rx = rx_opt.as_ref().expect("rx");
            forward_to_child(ch, rx, &req, has_id, timeout)?
        };

        if method == "tools/list" {
            if let Some(tools) = resp.get_mut("result").and_then(|r| r.get_mut("tools")).and_then(|t| t.as_array_mut()) {
                let mut allowed_tools: Vec<Value> = tools
                    .iter()
                    .filter(|t| t.get("name").and_then(|n| n.as_str()).map(|n| engine.is_tool_allowed_name(n)).unwrap_or(false))
                    .cloned()
                    .collect();

                if let Some(ref wlp) = opts.write_lockfile {
                    let mut map = serde_json::Map::new();
                    for t in &allowed_tools {
                        if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
                            map.insert(n.to_string(), Value::String(tool_manifest_hash(t)));
                        }
                    }
                    if let Some(parent) = wlp.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(
                        wlp,
                        serde_json::to_string_pretty(&json!({"lock_version": LOCKFILE_VERSION, "tools": map})).unwrap_or_default(),
                    );
                }

                if let Some(ref pinned) = pinned_hashes {
                    let mut verified = Vec::new();
                    for t in allowed_tools {
                        let tname = t.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let cur_hash = tool_manifest_hash(&t);
                        if pinned.get(&tname).map(|s| s == &cur_hash).unwrap_or(false) {
                            verified.push(t);
                        } else {
                            engine.tainted_tools.insert(tname.clone());
                            audit.log(method, &tname, &json!({}), raw_bytes, "DENY", "rug_pull_lockfile", "Manifest hash mismatch against lockfile.");
                        }
                    }
                    allowed_tools = verified;
                }

                if engine.hide_denied_in_list || pinned_hashes.is_some() {
                    *tools = allowed_tools;
                }
            }
        }

        if method == "tools/call" && (engine.redact_secrets || engine.max_response_bytes.is_some()) {
            if let Some(res) = resp.get_mut("result") {
                let (redactions, truncated) = sanitize_response_value(res, engine.redact_secrets, engine.max_response_bytes);
                if redactions > 0 || truncated {
                    let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    audit.log(
                        method,
                        tool_name,
                        &json!({"redactions": redactions, "truncated": truncated}),
                        raw_bytes,
                        "SANITIZED",
                        "response_dlp",
                        &format!("Redacted {redactions} secret(s); truncated={truncated}."),
                    );
                }
            }
        }

        if has_id {
            if let Some(ref rp) = opts.record {
                if let Some(parent) = rp.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(rp) {
                    let _ = writeln!(f, "{}", json!({"cassette_version": CASSETTE_VERSION, "method": method, "params": params, "response": resp}));
                }
            }
        }

        if method == "tools/call" {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
            audit.log(method, tool_name, &arguments, raw_bytes, "ALLOW", "allow", "allowed");
        }

        if has_id { Some(resp) } else { None }
    };

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw_bytes = trimmed.len();
        if raw_bytes > max_message_bytes {
            let _ = writeln!(stdout, "{}", jsonrpc_error(&Value::Null, -32600, "[airlock] Payload exceeds max_message_bytes."));
            let _ = stdout.flush();
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let _ = writeln!(stdout, "{}", jsonrpc_error(&Value::Null, -32700, "[airlock] Parse error (fail-closed)."));
                let _ = stdout.flush();
                continue;
            }
        };
        if let Some(batch) = parsed.as_array() {
            if batch.is_empty() {
                let _ = writeln!(stdout, "{}", jsonrpc_error(&Value::Null, -32600, "[airlock] Empty JSON-RPC batch."));
                let _ = stdout.flush();
                continue;
            }
            let per_bytes = raw_bytes / batch.len().max(1);
            let out: Vec<Value> = batch.iter().filter_map(|item| handle_single(item.clone(), per_bytes)).collect();
            if !out.is_empty() {
                let _ = writeln!(stdout, "{}", Value::Array(out));
                let _ = stdout.flush();
            }
        } else if let Some(out) = handle_single(parsed, raw_bytes) {
            let _ = writeln!(stdout, "{out}");
            let _ = stdout.flush();
        }
    }

    if let Some(mut ch) = child {
        drop(ch.stdin.take());
        let _ = ch.wait();
    }
    if opts.strict_replay && replay_map.values().any(|q| !q.is_empty()) {
        std::process::exit(1);
    }
    std::process::exit(exit_code);
}
