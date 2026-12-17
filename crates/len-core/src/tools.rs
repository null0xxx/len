use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::patch::sha256_bytes;
use crate::policy::{CorePolicy, ExecutionMode, WorkspaceState};

pub const ALL_TOOL_NAMES: [&str; 10] = [
    "check_invariants",
    "delete_file",
    "edit_file",
    "glob",
    "grep",
    "list_dir",
    "read_file",
    "run_command",
    "shadow_diff",
    "write_file",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ToolKind {
    ReadOnly,
    Mutating,
    Probe,
    ActorCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalArgs {
    pub canonical_json: String,
    pub hash: [u8; 32],
    pub target: Option<String>,
    pub valid_object: bool,
}

#[must_use]
pub fn classify_tool_kind(name: &str) -> Option<ToolKind> {
    match name {
        "glob" | "grep" | "list_dir" | "read_file" | "shadow_diff" => Some(ToolKind::ReadOnly),
        "delete_file" | "edit_file" | "write_file" => Some(ToolKind::Mutating),
        "check_invariants" => Some(ToolKind::Probe),
        "run_command" => Some(ToolKind::ActorCommand),
        _ => None,
    }
}

pub fn is_tool_permitted(policy: &CorePolicy, name: &str) -> Result<ToolKind, &'static str> {
    if !policy.tools_enabled {
        return Err("tools_disabled");
    }
    let Some(kind) = classify_tool_kind(name) else {
        return Err("unknown_tool");
    };
    match kind {
        ToolKind::ReadOnly => Ok(kind),
        ToolKind::Mutating | ToolKind::ActorCommand => {
            if policy.execution_mode == ExecutionMode::ReadOnly {
                return Err("read_only_mode");
            }
            if !policy.workspace_state.allows_writes() {
                return Err(match policy.workspace_state {
                    WorkspaceState::GovernedUninitialized => "governed_uninitialized",
                    WorkspaceState::LiveDiverged => "live_diverged",
                    _ => "workspace_read_only",
                });
            }
            Ok(kind)
        }
        ToolKind::Probe => {
            if policy.execution_mode == ExecutionMode::ReadOnly {
                return Err("read_only_mode");
            }
            if !policy.workspace_state.is_governed() {
                return Err("governed_workspace_required");
            }
            Ok(kind)
        }
    }
}

/// Deterministic sorted OpenAI tool schemas for all 10 tools using canonical `BTreeMap` keys.
#[must_use]
pub fn all_tool_schemas() -> Vec<Value> {
    ALL_TOOL_NAMES
        .iter()
        .filter_map(|name| build_tool_schema(name))
        .collect()
}

/// Deterministic sorted OpenAI tool schemas filtered once at session creation for `policy`.
///
/// Law I.2 requires the returned list to stay immutable for the entire session lifetime.
#[must_use]
pub fn session_tool_schemas(policy: &CorePolicy) -> Vec<Value> {
    if !policy.tools_enabled {
        return Vec::new();
    }
    ALL_TOOL_NAMES
        .iter()
        .filter(|name| is_tool_permitted(policy, name).is_ok())
        .filter_map(|name| build_tool_schema(name))
        .collect()
}

#[must_use]
pub fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(obj) => {
            let sorted: BTreeMap<String, Value> = obj
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json_value(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

#[must_use]
pub fn canonicalize_tool_args(raw: &str) -> CanonicalArgs {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        let canonical = "{}".to_string();
        return CanonicalArgs {
            hash: sha256_bytes(canonical.as_bytes()),
            canonical_json: canonical,
            target: None,
            valid_object: true,
        };
    }

    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
        let sorted: BTreeMap<String, Value> = map
            .iter()
            .map(|(k, v)| (k.clone(), canonicalize_json_value(v)))
            .collect();
        let canonical_json = serde_json::to_string(&sorted).unwrap_or_else(|_| "{}".to_string());
        let target = extract_target(&sorted);
        return CanonicalArgs {
            hash: sha256_bytes(canonical_json.as_bytes()),
            canonical_json,
            target,
            valid_object: true,
        };
    }

    let canonical_json = malformed_args_wire_json(raw);
    CanonicalArgs {
        hash: sha256_bytes(raw.as_bytes()),
        canonical_json,
        target: None,
        valid_object: false,
    }
}

#[must_use]
pub fn malformed_args_wire_json(raw: &str) -> String {
    let truncated = truncate_chars(raw, 256);
    let mut map = BTreeMap::new();
    map.insert("_invalid_json".to_string(), Value::String(truncated));
    serde_json::to_string(&map).unwrap_or_else(|_| "{\"_invalid_json\":\"\"}".to_string())
}

fn extract_target(obj: &BTreeMap<String, Value>) -> Option<String> {
    for key in ["path", "command", "query", "pattern"] {
        if let Some(Value::String(s)) = obj.get(key) {
            return Some(s.clone());
        }
    }
    None
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn obj_value(entries: BTreeMap<String, Value>) -> Value {
    let mut map = serde_json::Map::new();
    for (k, v) in entries {
        map.insert(k, v);
    }
    Value::Object(map)
}

fn prop_string(desc: &str) -> Value {
    let mut m = BTreeMap::new();
    m.insert("description".to_string(), Value::String(desc.to_string()));
    m.insert("type".to_string(), Value::String("string".to_string()));
    obj_value(m)
}

fn prop_bool(desc: &str) -> Value {
    let mut m = BTreeMap::new();
    m.insert("description".to_string(), Value::String(desc.to_string()));
    m.insert("type".to_string(), Value::String("boolean".to_string()));
    obj_value(m)
}

fn prop_int(desc: &str, min: i64, max: Option<i64>) -> Value {
    let mut m = BTreeMap::new();
    m.insert("description".to_string(), Value::String(desc.to_string()));
    if let Some(mx) = max {
        m.insert("maximum".to_string(), Value::from(mx));
    }
    m.insert("minimum".to_string(), Value::from(min));
    m.insert("type".to_string(), Value::String("integer".to_string()));
    obj_value(m)
}

fn wrap_tool(
    name: &str,
    description: &str,
    properties: BTreeMap<String, Value>,
    required: &[&str],
) -> Value {
    let mut params = BTreeMap::new();
    params.insert("additionalProperties".to_string(), Value::Bool(false));
    params.insert("properties".to_string(), obj_value(properties));
    if !required.is_empty() {
        params.insert(
            "required".to_string(),
            Value::Array(
                required
                    .iter()
                    .map(|r| Value::String((*r).to_string()))
                    .collect(),
            ),
        );
    }
    params.insert("type".to_string(), Value::String("object".to_string()));

    let mut func = BTreeMap::new();
    func.insert(
        "description".to_string(),
        Value::String(description.to_string()),
    );
    func.insert("name".to_string(), Value::String(name.to_string()));
    func.insert("parameters".to_string(), obj_value(params));

    let mut outer = BTreeMap::new();
    outer.insert("function".to_string(), obj_value(func));
    outer.insert("type".to_string(), Value::String("function".to_string()));
    obj_value(outer)
}

fn build_tool_schema(name: &str) -> Option<Value> {
    match name {
        "check_invariants" => Some(wrap_tool(
            "check_invariants",
            "Run governed repository invariant probes against the shadow workspace.",
            BTreeMap::new(),
            &[],
        )),
        "delete_file" => {
            let mut p = BTreeMap::new();
            p.insert(
                "path".to_string(),
                prop_string("Workspace-relative file path to delete in the shadow workspace."),
            );
            Some(wrap_tool(
                "delete_file",
                "Delete a regular file inside the shadow workspace.",
                p,
                &["path"],
            ))
        }
        "edit_file" => {
            let mut hunk_props = BTreeMap::new();
            hunk_props.insert(
                "new_text".to_string(),
                prop_string("Replacement text for the exact match."),
            );
            hunk_props.insert(
                "old_text".to_string(),
                prop_string("Exact existing text to locate and replace."),
            );
            let mut hunk_schema = BTreeMap::new();
            hunk_schema.insert("additionalProperties".to_string(), Value::Bool(false));
            hunk_schema.insert("properties".to_string(), obj_value(hunk_props));
            hunk_schema.insert(
                "required".to_string(),
                Value::Array(vec![
                    Value::String("old_text".to_string()),
                    Value::String("new_text".to_string()),
                ]),
            );
            hunk_schema.insert("type".to_string(), Value::String("object".to_string()));

            let mut edits_prop = BTreeMap::new();
            edits_prop.insert(
                "description".to_string(),
                Value::String(
                    "Ordered list of exact-match edit hunks applied atomically.".to_string(),
                ),
            );
            edits_prop.insert("items".to_string(), obj_value(hunk_schema));
            edits_prop.insert("minItems".to_string(), Value::from(1));
            edits_prop.insert("type".to_string(), Value::String("array".to_string()));

            let mut p = BTreeMap::new();
            p.insert("edits".to_string(), obj_value(edits_prop));
            p.insert(
                "expected_sha256".to_string(),
                prop_string("Optional expected SHA-256 hex digest before editing."),
            );
            p.insert(
                "path".to_string(),
                prop_string("Workspace-relative path to the text file."),
            );
            Some(wrap_tool(
                "edit_file",
                "Apply atomic multi-hunk exact-match edits to a text file in the shadow workspace.",
                p,
                &["path", "edits"],
            ))
        }
        "glob" => {
            let mut p = BTreeMap::new();
            p.insert(
                "max_results".to_string(),
                prop_int(
                    "Maximum matching paths to return (default 200).",
                    1,
                    Some(500),
                ),
            );
            p.insert(
                "path".to_string(),
                prop_string("Optional workspace-relative root directory (default '.')."),
            );
            p.insert(
                "pattern".to_string(),
                prop_string("Glob pattern (e.g., '**/*.rs')."),
            );
            Some(wrap_tool(
                "glob",
                "Find workspace files matching a glob pattern.",
                p,
                &["pattern"],
            ))
        }
        "grep" => {
            let mut p = BTreeMap::new();
            p.insert(
                "max_matches".to_string(),
                prop_int(
                    "Maximum matching lines to return (default 50).",
                    1,
                    Some(200),
                ),
            );
            p.insert(
                "path".to_string(),
                prop_string("Optional workspace-relative file or directory (default '.')."),
            );
            p.insert(
                "query".to_string(),
                prop_string("Non-empty search pattern or literal text."),
            );
            p.insert(
                "regex".to_string(),
                prop_bool("Interpret query as a regular expression (default false)."),
            );
            Some(wrap_tool(
                "grep",
                "Search workspace text files for a plain-text substring or regular expression.",
                p,
                &["query"],
            ))
        }
        "list_dir" => {
            let mut p = BTreeMap::new();
            p.insert(
                "path".to_string(),
                prop_string("Workspace-relative directory path (default '.')."),
            );
            p.insert(
                "show_hidden".to_string(),
                prop_bool("Include dotfiles (default false)."),
            );
            Some(wrap_tool(
                "list_dir",
                "List files and subdirectories in a workspace-relative directory.",
                p,
                &[],
            ))
        }
        "read_file" => {
            let mut p = BTreeMap::new();
            p.insert(
                "max_lines".to_string(),
                prop_int("Maximum lines to return (default 200).", 1, Some(500)),
            );
            p.insert(
                "path".to_string(),
                prop_string("Workspace-relative file path."),
            );
            p.insert(
                "start_line".to_string(),
                prop_int("1-based starting line number (default 1).", 1, None),
            );
            Some(wrap_tool(
                "read_file",
                "Read a UTF-8 text file inside the workspace with streaming line pagination.",
                p,
                &["path"],
            ))
        }
        "run_command" => {
            let mut p = BTreeMap::new();
            p.insert(
                "command".to_string(),
                prop_string("Shell command to execute."),
            );
            p.insert(
                "cwd".to_string(),
                prop_string("Optional workspace-relative working directory (default '.')."),
            );
            p.insert(
                "timeout_secs".to_string(),
                prop_int(
                    "Optional execution timeout in seconds (1..=1800).",
                    1,
                    Some(1800),
                ),
            );
            Some(wrap_tool(
                "run_command",
                "Execute a command over the shadow workspace.",
                p,
                &["command"],
            ))
        }
        "shadow_diff" => {
            let mut p = BTreeMap::new();
            p.insert(
                "path".to_string(),
                prop_string("Optional workspace-relative path filter."),
            );
            Some(wrap_tool(
                "shadow_diff",
                "Show pending modifications in the shadow workspace relative to baseline.",
                p,
                &[],
            ))
        }
        "write_file" => {
            let mut p = BTreeMap::new();
            p.insert(
                "content".to_string(),
                prop_string("Full UTF-8 file content to write."),
            );
            p.insert(
                "expected_sha256".to_string(),
                prop_string("Optional expected SHA-256 hex digest before overwriting."),
            );
            p.insert(
                "path".to_string(),
                prop_string("Workspace-relative file path."),
            );
            Some(wrap_tool(
                "write_file",
                "Create or overwrite a UTF-8 file inside the shadow workspace.",
                p,
                &["path", "content"],
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ten_schemas_are_sorted_and_byte_deterministic() {
        let schemas = all_tool_schemas();
        assert_eq!(schemas.len(), 10);
        let names: Vec<&str> = schemas
            .iter()
            .map(|s| s["function"]["name"].as_str().unwrap())
            .collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        assert_eq!(names, ALL_TOOL_NAMES);

        let serialized_a = serde_json::to_string(&schemas).unwrap();
        let serialized_b = serde_json::to_string(&all_tool_schemas()).unwrap();
        assert_eq!(serialized_a, serialized_b);
    }

    #[test]
    fn canonicalizer_normalizes_key_order_and_invalid_json() {
        let a = canonicalize_tool_args(r#"{"b": 2, "a": {"z": 1, "m": 3}, "path": "src/lib.rs"}"#);
        let b = canonicalize_tool_args(r#"{"path":"src/lib.rs","a":{"m":3,"z":1},"b":2}"#);
        assert!(a.valid_object);
        assert_eq!(a.canonical_json, b.canonical_json);
        assert_eq!(a.hash, b.hash);
        assert_eq!(a.target.as_deref(), Some("src/lib.rs"));

        let bad = canonicalize_tool_args("{not valid json");
        assert!(!bad.valid_object);
        assert!(bad.canonical_json.contains("_invalid_json"));
        let reparsed: Value = serde_json::from_str(&bad.canonical_json).unwrap();
        assert_eq!(reparsed["_invalid_json"], "{not valid json");

        let non_obj = canonicalize_tool_args("[1, 2, 3]");
        assert!(!non_obj.valid_object);
        assert!(non_obj.canonical_json.contains("_invalid_json"));
    }

    #[test]
    fn tool_permissions_enforce_mode_and_workspace_state() {
        let mut policy = CorePolicy {
            execution_mode: ExecutionMode::ReadOnly,
            ..Default::default()
        };
        assert!(is_tool_permitted(&policy, "read_file").is_ok());
        assert_eq!(
            is_tool_permitted(&policy, "write_file"),
            Err("read_only_mode")
        );
        assert_eq!(
            is_tool_permitted(&policy, "run_command"),
            Err("read_only_mode")
        );

        policy.execution_mode = ExecutionMode::Ask;
        policy.workspace_state = WorkspaceState::GovernedUninitialized;
        assert!(is_tool_permitted(&policy, "read_file").is_ok());
        assert_eq!(
            is_tool_permitted(&policy, "edit_file"),
            Err("governed_uninitialized")
        );

        policy.workspace_state = WorkspaceState::Unmanaged;
        assert_eq!(
            is_tool_permitted(&policy, "check_invariants"),
            Err("governed_workspace_required")
        );

        policy.workspace_state = WorkspaceState::Governed;
        assert!(is_tool_permitted(&policy, "check_invariants").is_ok());
    }

    #[test]
    fn whitespace_padded_tool_names_are_rejected() {
        let policy = CorePolicy {
            execution_mode: ExecutionMode::Ask,
            workspace_state: WorkspaceState::Governed,
            ..Default::default()
        };
        for padded in [
            " read_file",
            "read_file ",
            "\twrite_file",
            "check_invariants\n",
        ] {
            assert_eq!(classify_tool_kind(padded), None);
            assert_eq!(is_tool_permitted(&policy, padded), Err("unknown_tool"));
        }
    }

    #[test]
    fn run_command_schema_shape_neutrality_and_readonly_exclusion() {
        let schema = build_tool_schema("run_command").expect("run_command schema must exist");
        let serialized = serde_json::to_string(&schema).unwrap();
        assert!(
            !serialized.to_ascii_lowercase().contains("confined"),
            "run_command schema must use neutral descriptions: {serialized}"
        );

        let params = &schema["function"]["parameters"];
        assert_eq!(params["additionalProperties"], Value::Bool(false));
        assert_eq!(
            params["required"],
            Value::Array(vec![Value::from("command")])
        );

        let props = params["properties"].as_object().unwrap();
        let keys: Vec<&str> = props.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["command", "cwd", "timeout_secs"]);

        assert_eq!(props["command"]["type"], "string");
        assert_eq!(props["cwd"]["type"], "string");
        assert_eq!(
            props["cwd"]["description"],
            "Optional workspace-relative working directory (default '.')."
        );
        assert_eq!(props["timeout_secs"]["type"], "integer");
        assert_eq!(props["timeout_secs"]["minimum"], 1);
        assert_eq!(props["timeout_secs"]["maximum"], 1800);
        assert_eq!(
            props["timeout_secs"]["description"],
            "Optional execution timeout in seconds (1..=1800)."
        );

        let ro_policy = CorePolicy {
            execution_mode: ExecutionMode::ReadOnly,
            ..Default::default()
        };
        let ro_schemas = session_tool_schemas(&ro_policy);
        assert!(
            !ro_schemas
                .iter()
                .any(|s| s["function"]["name"] == "run_command")
        );
        assert_eq!(
            is_tool_permitted(&ro_policy, "run_command"),
            Err("read_only_mode")
        );

        let ask_policy = CorePolicy {
            execution_mode: ExecutionMode::Ask,
            workspace_state: WorkspaceState::Unmanaged,
            ..Default::default()
        };
        let ask_schemas = session_tool_schemas(&ask_policy);
        assert!(
            ask_schemas
                .iter()
                .any(|s| s["function"]["name"] == "run_command")
        );
    }
}
