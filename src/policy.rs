use regex::RegexBuilder;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct DenyArgRule {
    pub pattern: String,
    #[serde(default = "default_reason")]
    pub reason: String,
}

fn default_reason() -> String {
    "Matched denied argument pattern".to_string()
}

#[derive(Debug, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_action")]
    pub default: String,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default = "default_true")]
    pub hide_denied_in_list: bool,
    #[serde(default)]
    pub deny_arg_patterns: Vec<DenyArgRule>,
    #[serde(default)]
    pub max_calls_per_tool: HashMap<String, usize>,
    #[serde(default)]
    pub tool_cost_usd: HashMap<String, f64>,
    pub max_session_cost_usd: Option<f64>,
}

fn default_action() -> String {
    "allow".to_string()
}

fn default_true() -> bool {
    true
}

pub struct CompiledRule {
    pub regex: regex::Regex,
    pub reason: String,
}

pub struct PolicyEngine {
    default_action: String,
    allow_tools: HashSet<String>,
    deny_tools: HashSet<String>,
    pub hide_denied_in_list: bool,
    deny_arg_patterns: Vec<CompiledRule>,
    max_calls_per_tool: HashMap<String, usize>,
    tool_costs: HashMap<String, f64>,
    max_session_cost: Option<f64>,
    tool_counts: HashMap<String, usize>,
    session_cost: f64,
}

impl PolicyEngine {
    pub fn from_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let raw = fs::read_to_string(path)?;
        let cfg: PolicyConfig = serde_json::from_str(&raw)?;
        Self::from_config(cfg)
    }

    pub fn from_config(cfg: PolicyConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let mut compiled = Vec::with_capacity(cfg.deny_arg_patterns.len());
        for rule in cfg.deny_arg_patterns {
            let rx = RegexBuilder::new(&rule.pattern).case_insensitive(true).build()?;
            compiled.push(CompiledRule {
                regex: rx,
                reason: rule.reason,
            });
        }
        Ok(Self {
            default_action: cfg.default,
            allow_tools: cfg.allow_tools.into_iter().collect(),
            deny_tools: cfg.deny_tools.into_iter().collect(),
            hide_denied_in_list: cfg.hide_denied_in_list,
            deny_arg_patterns: compiled,
            max_calls_per_tool: cfg.max_calls_per_tool,
            tool_costs: cfg.tool_cost_usd,
            max_session_cost: cfg.max_session_cost_usd,
            tool_counts: HashMap::new(),
            session_cost: 0.0,
        })
    }

    pub fn is_tool_allowed_name(&self, name: &str) -> bool {
        if self.deny_tools.contains(name) {
            return false;
        }
        if !self.allow_tools.is_empty() && !self.allow_tools.contains(name) {
            return false;
        }
        self.default_action == "allow" || self.allow_tools.contains(name)
    }

    pub fn evaluate_call(&mut self, tool_name: &str, arguments: &Value) -> (bool, String, f64) {
        if !self.is_tool_allowed_name(tool_name) {
            return (false, format!("Tool '{tool_name}' is denied by policy."), 0.0);
        }

        let arg_str = serde_json::to_string(arguments).unwrap_or_default();
        for rule in &self.deny_arg_patterns {
            if rule.regex.is_match(&arg_str) {
                return (false, format!("Blocked by argument rule: {}", rule.reason), 0.0);
            }
        }

        let next_count = self.tool_counts.get(tool_name).copied().unwrap_or(0) + 1;
        if let Some(&cap) = self.max_calls_per_tool.get(tool_name) {
            if next_count > cap {
                return (
                    false,
                    format!("Rate cap exceeded for '{tool_name}' ({cap} max calls/session)."),
                    0.0,
                );
            }
        }

        let cost = self.tool_costs.get(tool_name).copied().unwrap_or(0.0);
        if let Some(max_cost) = self.max_session_cost {
            if self.session_cost + cost > max_cost + 1e-9 {
                return (false, format!("Session budget cap (${max_cost:.4}) exceeded."), 0.0);
            }
        }

        self.tool_counts.insert(tool_name.to_string(), next_count);
        self.session_cost += cost;
        (true, "allowed".to_string(), cost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policy_blocks_dangerous_args_and_caps_rate() {
        let mut engine = PolicyEngine::from_file(Path::new("policy.json")).expect("load policy.json");
        assert!(!engine.is_tool_allowed_name("delete_db"));
        assert!(engine.is_tool_allowed_name("read_file"));

        let (ok1, _, _) = engine.evaluate_call("run_shell", &json!({"cmd": "rm -rf /"}));
        assert!(!ok1);

        let (ok2, _, _) = engine.evaluate_call("read_file", &json!({"path": ".env"}));
        assert!(!ok2);

        let (ok3, _, _) = engine.evaluate_call("run_shell", &json!({"cmd": "ls"}));
        let (ok4, _, _) = engine.evaluate_call("run_shell", &json!({"cmd": "pwd"}));
        let (ok5, reason5, _) = engine.evaluate_call("run_shell", &json!({"cmd": "whoami"}));
        assert!(ok3 && ok4 && !ok5);
        assert!(reason5.contains("Rate cap exceeded"));
    }
}
