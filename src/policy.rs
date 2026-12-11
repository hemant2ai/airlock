use regex::RegexBuilder;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const POLICY_VERSION: u32 = 1;
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 1_048_576;

#[derive(Debug, Deserialize)]
pub struct ArgRule {
    pub tool: Option<String>,
    pub pointer: String,
    #[serde(rename = "type")]
    pub field_type: Option<String>,
    #[serde(default)]
    pub required: bool,
    pub allowed_roots: Option<Vec<String>>,
    pub deny_regex: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PolicyConfig {
    pub version: u32,
    #[serde(default = "default_deny")]
    pub default: String,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default = "default_true")]
    pub hide_denied_in_list: bool,
    #[serde(default)]
    pub arg_rules: Vec<ArgRule>,
    #[serde(default)]
    pub max_calls_per_tool: HashMap<String, usize>,
    pub max_bytes_per_session: Option<usize>,
    pub max_message_bytes: Option<usize>,
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
    pub max_response_bytes: Option<usize>,
    #[serde(default)]
    pub tool_cost_usd: HashMap<String, f64>,
    pub max_session_cost_usd: Option<f64>,
}

fn default_deny() -> String {
    "deny".to_string()
}

fn default_true() -> bool {
    true
}

fn url_decode_twice(input: &str) -> String {
    let decode_once = |s: &str| -> String {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let first = decode_once(input);
    decode_once(&first)
}

pub fn canonicalize_path_input(raw: &str, base_dir: &Path) -> PathBuf {
    let decoded = url_decode_twice(raw)
        .replace('\0', "")
        .replace('．', ".")
        .replace('／', "/")
        .replace('＼', "\\");
    let expanded = if decoded == "~" || decoded.starts_with("~/") || decoded.starts_with("~\\") {
        let home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        if decoded.len() > 2 {
            home.join(&decoded[2..])
        } else {
            home
        }
    } else {
        PathBuf::from(&decoded)
    };

    let joined = if expanded.is_absolute() {
        expanded
    } else {
        base_dir.join(expanded)
    };

    // Lexical normalization of . and ..
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                }
            }
            c => parts.push(c),
        }
    }
    let lexical: PathBuf = parts.iter().collect();

    // Resolve symlinks on deepest existing ancestor
    let mut existing = lexical.as_path();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) {
            suffix.push(name.to_os_string());
            existing = parent;
        } else {
            break;
        }
    }
    let mut resolved = fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for seg in suffix.into_iter().rev() {
        resolved.push(seg);
    }
    resolved
}

pub fn resolve_json_pointer<'a>(doc: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer.is_empty() {
        return Some(doc);
    }
    doc.pointer(pointer)
}

pub fn validate_policy_file(path: &Path) -> Result<(), Vec<String>> {
    let raw = fs::read_to_string(path).map_err(|e| vec![format!("Cannot read policy: {e}")])?;
    let cfg: PolicyConfig = serde_json::from_str(&raw).map_err(|e| vec![format!("Invalid JSON/schema: {e}")])?;
    let mut errs = Vec::new();
    if cfg.version != POLICY_VERSION {
        errs.push(format!("Unsupported 'version': {} (expected {POLICY_VERSION})", cfg.version));
    }
    if cfg.default != "allow" && cfg.default != "deny" {
        errs.push("'default' must be 'allow' or 'deny'".to_string());
    }
    for (i, r) in cfg.arg_rules.iter().enumerate() {
        if !r.pointer.is_empty() && !r.pointer.starts_with('/') {
            errs.push(format!("arg_rules[{i}].pointer must be '' or start with '/'"));
        }
        if let Some(ref pat) = r.deny_regex {
            if let Err(e) = RegexBuilder::new(pat).case_insensitive(true).build() {
                errs.push(format!("arg_rules[{i}].deny_regex invalid: {e}"));
            }
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

pub struct CompiledArgRule {
    tool: Option<String>,
    pointer: String,
    field_type: Option<String>,
    required: bool,
    allowed_roots: Option<Vec<PathBuf>>,
    deny_regex: Option<regex::Regex>,
    reason: Option<String>,
}

pub struct PolicyEngine {
    default_action: String,
    allow_tools: HashSet<String>,
    deny_tools: HashSet<String>,
    pub hide_denied_in_list: bool,
    arg_rules: Vec<CompiledArgRule>,
    max_calls_per_tool: HashMap<String, usize>,
    max_bytes_per_session: Option<usize>,
    pub max_message_bytes: usize,
    pub redact_secrets: bool,
    pub max_response_bytes: Option<usize>,
    pub tainted_tools: HashSet<String>,
    tool_costs: HashMap<String, f64>,
    max_session_cost: Option<f64>,
    base_dir: PathBuf,
    tool_counts: HashMap<String, usize>,
    session_bytes: usize,
    session_cost: f64,
}

impl PolicyEngine {
    pub fn from_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let raw = fs::read_to_string(path)?;
        let cfg: PolicyConfig = serde_json::from_str(&raw)?;
        if cfg.version != POLICY_VERSION {
            return Err(format!("Unsupported policy version: {}", cfg.version).into());
        }
        let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let base_dir = abs.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
        Self::from_config(cfg, base_dir)
    }

    pub fn from_config(cfg: PolicyConfig, base_dir: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let mut compiled = Vec::with_capacity(cfg.arg_rules.len());
        for r in cfg.arg_rules {
            let rx = match r.deny_regex {
                Some(ref pat) => Some(RegexBuilder::new(pat).case_insensitive(true).build()?),
                None => None,
            };
            let roots = r.allowed_roots.map(|list| {
                list.into_iter()
                    .map(|p| canonicalize_path_input(&p, &base_dir))
                    .collect()
            });
            compiled.push(CompiledArgRule {
                tool: r.tool,
                pointer: r.pointer,
                field_type: r.field_type,
                required: r.required,
                allowed_roots: roots,
                deny_regex: rx,
                reason: r.reason,
            });
        }
        Ok(Self {
            default_action: cfg.default,
            allow_tools: cfg.allow_tools.into_iter().collect(),
            deny_tools: cfg.deny_tools.into_iter().collect(),
            hide_denied_in_list: cfg.hide_denied_in_list,
            arg_rules: compiled,
            max_calls_per_tool: cfg.max_calls_per_tool,
            max_bytes_per_session: cfg.max_bytes_per_session,
            max_message_bytes: cfg.max_message_bytes.unwrap_or(DEFAULT_MAX_MESSAGE_BYTES),
            redact_secrets: cfg.redact_secrets,
            max_response_bytes: cfg.max_response_bytes,
            tainted_tools: HashSet::new(),
            tool_costs: cfg.tool_cost_usd,
            max_session_cost: cfg.max_session_cost_usd,
            base_dir,
            tool_counts: HashMap::new(),
            session_bytes: 0,
            session_cost: 0.0,
        })
    }

    pub fn is_tool_allowed_name(&self, name: &str) -> bool {
        if name.is_empty() || self.deny_tools.contains(name) || self.tainted_tools.contains(name) {
            return false;
        }
        if self.allow_tools.contains(name) {
            return true;
        }
        if !self.allow_tools.is_empty() {
            return false;
        }
        self.default_action == "allow"
    }

    pub fn evaluate_call(&mut self, tool_name: &str, arguments: &Value, msg_bytes: usize) -> (bool, String, String) {
        if self.tainted_tools.contains(tool_name) {
            return (
                false,
                "rug_pull_lockfile".to_string(),
                format!("Tool '{tool_name}' failed lockfile manifest verification (possible rug pull)."),
            );
        }
        if !self.is_tool_allowed_name(tool_name) {
            return (
                false,
                "tool_allowlist".to_string(),
                format!("Tool '{tool_name}' is not allowed by policy."),
            );
        }
        if !arguments.is_object() {
            return (
                false,
                "malformed_arguments".to_string(),
                "Tool arguments must be a JSON object.".to_string(),
            );
        }

        for (idx, rule) in self.arg_rules.iter().enumerate() {
            if let Some(ref target) = rule.tool {
                if target != tool_name {
                    continue;
                }
            }
            let Some(val) = resolve_json_pointer(arguments, &rule.pointer) else {
                if rule.required {
                    return (
                        false,
                        format!("arg_rule[{idx}]:missing"),
                        format!("Required field '{}' is missing.", rule.pointer),
                    );
                }
                continue;
            };
            if rule.field_type.as_deref() == Some("string") && !val.is_string() {
                return (
                    false,
                    format!("arg_rule[{idx}]:type"),
                    format!("Field '{}' must be a string.", rule.pointer),
                );
            }
            if let Some(s) = val.as_str() {
                let norm = url_decode_twice(s);
                let check_target = if let Some(ref roots) = rule.allowed_roots {
                    let resolved = canonicalize_path_input(s, &self.base_dir);
                    if !roots.iter().any(|root| resolved.starts_with(root)) {
                        return (
                            false,
                            format!("arg_rule[{idx}]:allowed_roots"),
                            format!("Path '{s}' resolves outside allowed roots for '{tool_name}'."),
                        );
                    }
                    resolved.to_string_lossy().replace('\\', "/")
                } else {
                    norm.clone()
                };
                if let Some(ref rx) = rule.deny_regex {
                    if rx.is_match(&check_target) || rx.is_match(&norm) {
                        let msg = rule
                            .reason
                            .clone()
                            .unwrap_or_else(|| format!("Matched deny pattern at '{}'.", rule.pointer));
                        return (false, format!("arg_rule[{idx}]:deny_regex"), msg);
                    }
                }
            }
        }

        let next_count = self.tool_counts.get(tool_name).copied().unwrap_or(0) + 1;
        if let Some(&cap) = self.max_calls_per_tool.get(tool_name) {
            if next_count > cap {
                return (
                    false,
                    "rate_cap".to_string(),
                    format!("Call cap reached for '{tool_name}' ({cap}/session)."),
                );
            }
        }

        if let Some(max_bytes) = self.max_bytes_per_session {
            if self.session_bytes + msg_bytes > max_bytes {
                return (
                    false,
                    "byte_budget".to_string(),
                    format!("Session byte budget ({max_bytes} bytes) exceeded."),
                );
            }
        }

        let cost = self.tool_costs.get(tool_name).copied().unwrap_or(0.0);
        if let Some(max_cost) = self.max_session_cost {
            if self.session_cost + cost > max_cost + 1e-9 {
                return (
                    false,
                    "cost_budget".to_string(),
                    format!("Session budget cap (${max_cost:.4}) exceeded."),
                );
            }
        }

        self.tool_counts.insert(tool_name.to_string(), next_count);
        self.session_bytes += msg_bytes;
        self.session_cost += cost;
        (true, "allow".to_string(), "allowed".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fail_closed_typed_pointer_and_path_traversal() {
        let mut engine = PolicyEngine::from_file(Path::new("policy.json")).expect("load policy.json");
        assert!(!engine.is_tool_allowed_name("delete_db"));
        assert!(!engine.is_tool_allowed_name("unknown_tool"));

        // Path traversal & encoded traversal blocked
        let (ok1, r1, _) = engine.evaluate_call("read_file", &json!({"path": "../secret.txt"}), 64);
        assert!(!ok1 && r1.contains("allowed_roots"));

        let (ok2, _, _) = engine.evaluate_call("read_file", &json!({"path": "..%2f..%2fetc/passwd"}), 64);
        assert!(!ok2);

        // Unexpected type fails closed
        let (ok3, r3, _) = engine.evaluate_call("read_file", &json!({"path": 12345}), 64);
        assert!(!ok3 && r3.contains("type"));

        // Safe relative path allowed
        let (ok4, _, _) = engine.evaluate_call("read_file", &json!({"path": "README.md"}), 64);
        assert!(ok4);

        // Rate cap enforced
        assert!(engine.evaluate_call("run_shell", &json!({"cmd": "ls"}), 32).0);
        assert!(engine.evaluate_call("run_shell", &json!({"cmd": "pwd"}), 32).0);
        let (ok5, r5, _) = engine.evaluate_call("run_shell", &json!({"cmd": "whoami"}), 32);
        assert!(!ok5 && r5 == "rate_cap");
    }
}
