use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::ToolsConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolExecution {
    pub call_id: String,
    pub name: String,
    pub args_summary: String,
    pub ok: bool,
    pub output_for_api: String,
    pub preview: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ToolRegistry {
    workspace_root: PathBuf,
    cfg: ToolsConfig,
}

impl ToolRegistry {
    pub fn new(workspace_root: PathBuf, cfg: ToolsConfig) -> Self {
        Self {
            workspace_root,
            cfg,
        }
    }

    pub fn tool_names(&self) -> &'static [&'static str] {
        &["list_dir", "read_file", "search_text"]
    }

    /// Compact OpenAI function tool schemas — intentionally lean to keep prompt tokens low.
    pub fn openai_schemas(&self) -> Vec<Value> {
        vec![
            json!({
                "type": "function",
                "function": {
                    "name": "list_dir",
                    "description": "List files and subdirectories in a workspace-relative directory.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Workspace-relative directory path (default '.')."
                            },
                            "show_hidden": {
                                "type": "boolean",
                                "description": "Include dotfiles (default false)."
                            }
                        },
                        "additionalProperties": false
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read a UTF-8 text file inside the workspace.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Workspace-relative file path."
                            },
                            "start_line": {
                                "type": "integer",
                                "minimum": 1,
                                "description": "1-based starting line (default 1)."
                            },
                            "max_lines": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 500,
                                "description": "Maximum lines to return (default 200)."
                            }
                        },
                        "required": ["path"],
                        "additionalProperties": false
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "search_text",
                    "description": "Search for a plain-text substring across UTF-8 workspace files.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Non-empty text to search for."
                            },
                            "path": {
                                "type": "string",
                                "description": "Optional workspace-relative subdirectory or file (default '.')."
                            },
                            "max_matches": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 100,
                                "description": "Maximum matching lines to return."
                            }
                        },
                        "required": ["query"],
                        "additionalProperties": false
                    }
                }
            }),
        ]
    }

    pub fn execute(&self, call_id: &str, name: &str, raw_arguments: &str) -> ToolExecution {
        let started = Instant::now();
        let trimmed_name = name.trim();
        let args_value = parse_arguments(raw_arguments);

        let (ok, payload, args_summary, preview) = match args_value {
            Err(err_msg) => {
                let err_json = json!({
                    "ok": false,
                    "error": "invalid_arguments",
                    "message": err_msg,
                });
                (
                    false,
                    err_json.to_string(),
                    truncate_single_line(raw_arguments, 60),
                    format!("invalid arguments: {err_msg}"),
                )
            }
            Ok(args) => match trimmed_name {
                "list_dir" => self.run_list_dir(&args),
                "read_file" => self.run_read_file(&args),
                "search_text" => self.run_search_text(&args),
                other => {
                    let msg = format!(
                        "unknown tool '{other}'; available tools: {}",
                        self.tool_names().join(", ")
                    );
                    let err_json = json!({
                        "ok": false,
                        "error": "unknown_tool",
                        "message": msg,
                    });
                    (false, err_json.to_string(), compact_args(&args), msg)
                }
            },
        };

        ToolExecution {
            call_id: call_id.to_string(),
            name: trimmed_name.to_string(),
            args_summary,
            ok,
            output_for_api: payload,
            preview,
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }

    fn run_list_dir(
        &self,
        args: &serde_json::Map<String, Value>,
    ) -> (bool, String, String, String) {
        if let Err(msg) = check_allowed_keys(args, &["path", "show_hidden"]) {
            return err_result("invalid_arguments", &msg, compact_args(args));
        }

        let rel_str = match args.get("path") {
            None | Some(Value::Null) => ".".to_string(),
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(Value::String(_)) => ".".to_string(),
            Some(_) => {
                return err_result(
                    "invalid_arguments",
                    "'path' must be a string",
                    compact_args(args),
                );
            }
        };

        let show_hidden = match args.get("show_hidden") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return err_result(
                    "invalid_arguments",
                    "'show_hidden' must be a boolean",
                    compact_args(args),
                );
            }
        };

        let summary = if show_hidden {
            format!("path=\"{rel_str}\", show_hidden=true")
        } else {
            format!("path=\"{rel_str}\"")
        };

        let resolved = match self.resolve_scoped_path(&rel_str) {
            Ok(p) => p,
            Err((code, msg)) => return err_result(code, &msg, summary),
        };

        if !resolved.is_dir() {
            return err_result(
                "not_a_directory",
                &format!("path is not a directory: {rel_str}"),
                summary,
            );
        }

        let read_dir = match fs::read_dir(&resolved) {
            Ok(rd) => rd,
            Err(e) => {
                return err_result(
                    "io_error",
                    &format!("failed to list directory '{rel_str}': {e}"),
                    summary,
                );
            }
        };

        let mut rows: Vec<(String, &'static str, Option<u64>)> = Vec::new();
        for entry_res in read_dir {
            let Ok(entry) = entry_res else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            if !show_hidden && name.starts_with('.') {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let kind = if meta.is_dir() {
                "dir"
            } else if meta.is_file() {
                "file"
            } else {
                "other"
            };
            let size = if meta.is_file() {
                Some(meta.len())
            } else {
                None
            };
            rows.push((name, kind, size));
        }

        // Directories first, then alphabetical
        rows.sort_by(|a, b| {
            let a_dir = a.1 != "dir";
            let b_dir = b.1 != "dir";
            a_dir.cmp(&b_dir).then_with(|| a.0.cmp(&b.0))
        });

        let total_seen = rows.len();
        let truncated = total_seen > self.cfg.max_dir_entries;
        rows.truncate(self.cfg.max_dir_entries);

        let entries_json: Vec<Value> = rows
            .iter()
            .map(|(name, kind, size)| {
                if let Some(bytes) = size {
                    json!({ "name": name, "kind": kind, "bytes": bytes })
                } else {
                    json!({ "name": name, "kind": kind })
                }
            })
            .collect();

        let display_path = self.relative_display(&resolved);
        let preview_names: Vec<String> = rows
            .iter()
            .take(6)
            .map(|(name, kind, _)| {
                if *kind == "dir" {
                    format!("{name}/")
                } else {
                    name.clone()
                }
            })
            .collect();
        let preview = if rows.is_empty() {
            "empty directory".to_string()
        } else if rows.len() > 6 {
            format!(
                "{} entries ({}, +{} more)",
                total_seen,
                preview_names.join(", "),
                total_seen - 6
            )
        } else {
            format!("{} entries ({})", total_seen, preview_names.join(", "))
        };

        let out = json!({
            "ok": true,
            "path": display_path,
            "entries": entries_json,
            "total": total_seen,
            "truncated": truncated,
        });
        (true, out.to_string(), summary, preview)
    }

    fn run_read_file(
        &self,
        args: &serde_json::Map<String, Value>,
    ) -> (bool, String, String, String) {
        if let Err(msg) = check_allowed_keys(args, &["path", "start_line", "max_lines"]) {
            return err_result("invalid_arguments", &msg, compact_args(args));
        }

        let rel_str = match args.get("path") {
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(Value::String(_)) => {
                return err_result(
                    "invalid_arguments",
                    "'path' must not be empty",
                    compact_args(args),
                );
            }
            _ => {
                return err_result(
                    "invalid_arguments",
                    "missing required string argument 'path'",
                    compact_args(args),
                );
            }
        };

        let start_line: usize = match args.get("start_line") {
            None | Some(Value::Null) => 1,
            Some(v) => match v.as_u64() {
                Some(n) if n >= 1 => n as usize,
                _ => {
                    return err_result(
                        "invalid_arguments",
                        "'start_line' must be an integer >= 1",
                        format!("path=\"{rel_str}\""),
                    );
                }
            },
        };

        let max_lines: usize = match args.get("max_lines") {
            None | Some(Value::Null) => 200,
            Some(v) => match v.as_u64() {
                Some(n) if (1..=500).contains(&n) => n as usize,
                _ => {
                    return err_result(
                        "invalid_arguments",
                        "'max_lines' must be an integer in 1..=500",
                        format!("path=\"{rel_str}\""),
                    );
                }
            },
        };

        let summary = if start_line > 1 || args.contains_key("max_lines") {
            format!("path=\"{rel_str}\", lines={start_line}..+{max_lines}")
        } else {
            format!("path=\"{rel_str}\"")
        };

        let resolved = match self.resolve_scoped_path(&rel_str) {
            Ok(p) => p,
            Err((code, msg)) => return err_result(code, &msg, summary),
        };

        if resolved.is_dir() {
            return err_result(
                "is_a_directory",
                &format!("path is a directory, use list_dir instead: {rel_str}"),
                summary,
            );
        }

        let file = match fs::File::open(&resolved) {
            Ok(f) => f,
            Err(e) => {
                return err_result(
                    "io_error",
                    &format!("failed to open '{rel_str}': {e}"),
                    summary,
                );
            }
        };

        // Read up to max_read_bytes + 1 to detect byte truncation cleanly
        let cap = self.cfg.max_read_bytes;
        let mut raw = Vec::new();
        if let Err(e) = file.take((cap + 1) as u64).read_to_end(&mut raw) {
            return err_result(
                "io_error",
                &format!("failed to read '{rel_str}': {e}"),
                summary,
            );
        }

        let byte_truncated = raw.len() > cap;
        if byte_truncated {
            raw.truncate(cap);
            // Trim back any trailing incomplete UTF-8 sequence when sliced at cap
            while !raw.is_empty() && std::str::from_utf8(&raw).is_err() {
                raw.pop();
                if cap.saturating_sub(raw.len()) >= 4 {
                    break;
                }
            }
        }

        if raw.contains(&0) {
            return err_result(
                "binary_file",
                &format!("refusing to read binary file: {rel_str}"),
                summary,
            );
        }

        let text = match String::from_utf8(raw) {
            Ok(s) => s,
            Err(_) => {
                return err_result(
                    "invalid_utf8",
                    &format!("file is not valid UTF-8 text: {rel_str}"),
                    summary,
                );
            }
        };

        let all_lines: Vec<&str> = text.lines().collect();
        let total_lines = all_lines.len();
        let start_idx = start_line.saturating_sub(1).min(total_lines);
        let end_idx = (start_idx + max_lines).min(total_lines);
        let slice = &all_lines[start_idx..end_idx];
        let content = slice.join("\n");
        let truncated = byte_truncated || end_idx < total_lines;
        let display_path = self.relative_display(&resolved);

        let preview = if slice.is_empty() {
            format!("0 lines (total {total_lines})")
        } else {
            let first_line = truncate_single_line(slice[0], 64);
            format!(
                "{} line{} · \"{}\"",
                slice.len(),
                if slice.len() == 1 { "" } else { "s" },
                first_line
            )
        };

        let out = json!({
            "ok": true,
            "path": display_path,
            "start_line": if slice.is_empty() { start_line } else { start_idx + 1 },
            "end_line": end_idx,
            "total_lines": total_lines,
            "truncated": truncated,
            "content": content,
        });
        (true, out.to_string(), summary, preview)
    }

    fn run_search_text(
        &self,
        args: &serde_json::Map<String, Value>,
    ) -> (bool, String, String, String) {
        if let Err(msg) = check_allowed_keys(args, &["query", "path", "max_matches"]) {
            return err_result("invalid_arguments", &msg, compact_args(args));
        }

        let query = match args.get("query") {
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            _ => {
                return err_result(
                    "invalid_arguments",
                    "missing required non-empty string argument 'query'",
                    compact_args(args),
                );
            }
        };

        let rel_str = match args.get("path") {
            None | Some(Value::Null) => ".".to_string(),
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(Value::String(_)) => ".".to_string(),
            Some(_) => {
                return err_result(
                    "invalid_arguments",
                    "'path' must be a string",
                    format!("query=\"{}\"", truncate_single_line(&query, 32)),
                );
            }
        };

        let max_matches = match args.get("max_matches") {
            None | Some(Value::Null) => self.cfg.max_search_matches,
            Some(v) => match v.as_u64() {
                Some(n) if (1..=100).contains(&n) => (n as usize).min(self.cfg.max_search_matches),
                _ => {
                    return err_result(
                        "invalid_arguments",
                        "'max_matches' must be an integer in 1..=100",
                        format!("query=\"{}\"", truncate_single_line(&query, 32)),
                    );
                }
            },
        };

        let summary = if rel_str == "." {
            format!("query=\"{}\"", truncate_single_line(&query, 40))
        } else {
            format!(
                "query=\"{}\", path=\"{rel_str}\"",
                truncate_single_line(&query, 32)
            )
        };

        let resolved = match self.resolve_scoped_path(&rel_str) {
            Ok(p) => p,
            Err((code, msg)) => return err_result(code, &msg, summary),
        };

        let mut matches: Vec<Value> = Vec::new();
        let mut truncated = false;
        let mut files_scanned = 0usize;
        let max_files = 500usize;

        let mut stack = vec![resolved];
        while let Some(current) = stack.pop() {
            if matches.len() >= max_matches {
                truncated = true;
                break;
            }
            if current.is_file() {
                if files_scanned >= max_files {
                    truncated = true;
                    break;
                }
                files_scanned += 1;
                if let Ok(meta) = fs::metadata(&current) {
                    if meta.len() > (self.cfg.max_read_bytes as u64) * 4 {
                        continue;
                    }
                }
                let Ok(bytes) = fs::read(&current) else {
                    continue;
                };
                if bytes.contains(&0) {
                    continue;
                }
                let Ok(text) = String::from_utf8(bytes) else {
                    continue;
                };
                let rel_display = self.relative_display(&current);
                for (idx, line) in text.lines().enumerate() {
                    if line.contains(&query) {
                        matches.push(json!({
                            "path": rel_display,
                            "line": idx + 1,
                            "text": truncate_single_line(line, 180),
                        }));
                        if matches.len() >= max_matches {
                            truncated = true;
                            break;
                        }
                    }
                }
            } else if current.is_dir() {
                let Ok(rd) = fs::read_dir(&current) else {
                    continue;
                };
                let mut children: Vec<PathBuf> = Vec::new();
                for entry_res in rd {
                    let Ok(entry) = entry_res else { continue };
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if matches!(
                        name_str.as_ref(),
                        ".git" | "target" | "node_modules" | ".venv"
                    ) {
                        continue;
                    }
                    let child = entry.path();
                    // Never follow symlinks escaping workspace
                    if let Ok(canon) = fs::canonicalize(&child) {
                        if canon.starts_with(&self.workspace_root) {
                            children.push(canon);
                        }
                    }
                }
                children.sort();
                children.reverse();
                stack.extend(children);
            }
        }

        let preview = if matches.is_empty() {
            format!("0 matches across {files_scanned} files")
        } else {
            format!(
                "{} match{} across {} file{}",
                matches.len(),
                if matches.len() == 1 { "" } else { "es" },
                files_scanned,
                if files_scanned == 1 { "" } else { "s" }
            )
        };

        let out = json!({
            "ok": true,
            "query": query,
            "matches": matches,
            "files_scanned": files_scanned,
            "truncated": truncated,
        });
        (true, out.to_string(), summary, preview)
    }

    /// Resolve `raw_path` strictly within `self.workspace_root`, preventing traversal and symlink escapes.
    fn resolve_scoped_path(&self, raw_path: &str) -> Result<PathBuf, (&'static str, String)> {
        if raw_path.contains('\0') {
            return Err(("invalid_arguments", "path contains NUL byte".to_string()));
        }
        let req = Path::new(raw_path);
        let candidate = if req.is_absolute() {
            req.to_path_buf()
        } else {
            self.workspace_root.join(req)
        };

        // Fast lexical check for obvious escapes before hitting filesystem
        let normalized = lexical_normalize(&candidate);
        if !normalized.starts_with(&self.workspace_root) {
            return Err((
                "path_outside_workspace",
                format!(
                    "path '{raw_path}' escapes workspace '{}'",
                    self.workspace_root.display()
                ),
            ));
        }

        match fs::canonicalize(&candidate) {
            Ok(canon) => {
                if !canon.starts_with(&self.workspace_root) {
                    return Err((
                        "path_outside_workspace",
                        format!(
                            "path '{raw_path}' resolves outside workspace '{}'",
                            self.workspace_root.display()
                        ),
                    ));
                }
                Ok(canon)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Verify the nearest existing ancestor is also inside workspace (blocks symlink escape to missing target)
                let mut probe = candidate.as_path();
                while let Some(parent) = probe.parent() {
                    if parent.exists() {
                        if let Ok(canon_parent) = fs::canonicalize(parent) {
                            if !canon_parent.starts_with(&self.workspace_root) {
                                return Err((
                                    "path_outside_workspace",
                                    format!(
                                        "path '{raw_path}' traverses outside workspace '{}'",
                                        self.workspace_root.display()
                                    ),
                                ));
                            }
                        }
                        break;
                    }
                    probe = parent;
                }
                Err(("not_found", format!("path does not exist: {raw_path}")))
            }
            Err(err) => Err((
                "io_error",
                format!("cannot access path '{raw_path}': {err}"),
            )),
        }
    }

    fn relative_display(&self, canonical: &Path) -> String {
        match canonical.strip_prefix(&self.workspace_root) {
            Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
            Ok(rel) => rel.to_string_lossy().into_owned(),
            Err(_) => canonical.to_string_lossy().into_owned(),
        }
    }
}

fn parse_arguments(raw: &str) -> Result<serde_json::Map<String, Value>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(serde_json::Map::new());
    }
    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("malformed JSON arguments: {e}"))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err("tool arguments must be a JSON object".to_string()),
    }
}

fn check_allowed_keys(
    args: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "unexpected argument '{key}'; allowed: {}",
                allowed.join(", ")
            ));
        }
    }
    Ok(())
}

fn err_result(code: &str, msg: &str, summary: String) -> (bool, String, String, String) {
    let out = json!({
        "ok": false,
        "error": code,
        "message": msg,
    });
    (false, out.to_string(), summary, format!("{code}: {msg}"))
}

fn compact_args(args: &serde_json::Map<String, Value>) -> String {
    if args.is_empty() {
        return String::new();
    }
    let s = Value::Object(args.clone()).to_string();
    truncate_single_line(&s, 60)
}

fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let single: String = s
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let count = single.chars().count();
    if count <= max_chars {
        single
    } else {
        let mut out: String = single.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("len-tools-test-{tag}-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(fs::canonicalize(dir).unwrap())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn list_read_and_search_within_workspace() {
        let tmp = TempDir::new("basic");
        fs::create_dir_all(tmp.0.join("nested")).unwrap();
        fs::write(
            tmp.0.join("manifest.txt"),
            "PRIMARY=ALAZANI-1\nNEXT=nested/data.txt\n",
        )
        .unwrap();
        fs::write(
            tmp.0.join("nested/data.txt"),
            "ქართული ტექსტი\nCODE=USHGULI-2\n",
        )
        .unwrap();

        let reg = ToolRegistry::new(tmp.0.clone(), ToolsConfig::default());

        let ls = reg.execute("call_1", "list_dir", "{}");
        assert!(ls.ok);
        let ls_val: Value = serde_json::from_str(&ls.output_for_api).unwrap();
        assert_eq!(ls_val["total"], 2);

        let rf = reg.execute("call_2", "read_file", r#"{"path":"nested/data.txt"}"#);
        assert!(rf.ok);
        let rf_val: Value = serde_json::from_str(&rf.output_for_api).unwrap();
        assert!(
            rf_val["content"]
                .as_str()
                .unwrap()
                .contains("ქართული ტექსტი")
        );
        assert!(rf_val["content"].as_str().unwrap().contains("USHGULI-2"));

        let st = reg.execute("call_3", "search_text", r#"{"query":"USHGULI"}"#);
        assert!(st.ok);
        let st_val: Value = serde_json::from_str(&st.output_for_api).unwrap();
        assert_eq!(st_val["matches"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn rejects_missing_invalid_unknown_and_traversal() {
        let tmp = TempDir::new("errors");
        let outside = TempDir::new("outside");
        fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
        symlink(outside.0.join("secret.txt"), tmp.0.join("link.txt")).unwrap();

        let reg = ToolRegistry::new(tmp.0.clone(), ToolsConfig::default());

        // Missing file
        let missing = reg.execute("c1", "read_file", r#"{"path":"nope.txt"}"#);
        assert!(!missing.ok);
        assert!(missing.output_for_api.contains("not_found"));

        // Invalid JSON arguments
        let bad_json = reg.execute("c2", "read_file", "{not-json");
        assert!(!bad_json.ok);
        assert!(bad_json.output_for_api.contains("invalid_arguments"));

        // Missing required argument
        let missing_arg = reg.execute("c3", "read_file", "{}");
        assert!(!missing_arg.ok);
        assert!(missing_arg.output_for_api.contains("invalid_arguments"));

        // Unknown tool
        let unknown = reg.execute("c4", "run_shell", r#"{"cmd":"ls"}"#);
        assert!(!unknown.ok);
        assert!(unknown.output_for_api.contains("unknown_tool"));

        // Parent traversal escape
        let esc = reg.execute("c5", "read_file", r#"{"path":"../../etc/hostname"}"#);
        assert!(!esc.ok);
        assert!(esc.output_for_api.contains("path_outside_workspace"));

        // Symlink escape
        let sym = reg.execute("c6", "read_file", r#"{"path":"link.txt"}"#);
        assert!(!sym.ok);
        assert!(sym.output_for_api.contains("path_outside_workspace"));
    }
}
