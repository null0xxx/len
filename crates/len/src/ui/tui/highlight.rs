//! Zero-dependency line-stateful lexical syntax highlighter for streaming code blocks.

use ratatui::style::Style;
use ratatui::text::Span;

use super::theme::Theme;

/// Supported languages for line-stateful lexical highlighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Rust,
    Python,
    JsTs,
    Go,
    Cpp,
    Shell,
    Sql,
    Json,
    Toml,
    Yaml,
    Diff,
    HtmlCss,
    Plain,
}

impl Language {
    /// Resolve a Markdown code fence tag (e.g., `"rust"`, `"ts"`, `"bash"`) to a [`Language`].
    #[must_use]
    pub fn from_fence_info(info: &str) -> Self {
        let tag = info
            .split(|c: char| c.is_whitespace() || c == ',' || c == '{')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match tag.as_str() {
            "rs" | "rust" => Self::Rust,
            "py" | "python" | "python3" => Self::Python,
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "javascript" | "typescript" => Self::JsTs,
            "go" | "golang" => Self::Go,
            "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "hh" | "c++" => Self::Cpp,
            "sh" | "bash" | "zsh" | "shell" | "fish" | "console" => Self::Shell,
            "sql" | "postgres" | "sqlite" => Self::Sql,
            "json" | "jsonc" | "jsonl" => Self::Json,
            "toml" => Self::Toml,
            "yaml" | "yml" => Self::Yaml,
            "diff" | "patch" => Self::Diff,
            "html" | "htm" | "xml" | "svg" | "css" | "scss" => Self::HtmlCss,
            _ => Self::Plain,
        }
    }
}

/// Persistent cross-line lexer state allowing O(1)-per-line streaming highlighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HighlightLineState {
    #[default]
    Normal,
    BlockComment {
        depth: u8,
    },
    HtmlComment,
    TripleDoubleQuote,
    TripleSingleQuote,
    BacktickString,
    RustRawString {
        hashes: u8,
    },
}

#[derive(Debug, Clone, Copy)]
struct LangProfile {
    c_block_comment: bool,
    nested_block_comment: bool,
    slash_slash_comment: bool,
    hash_comment: bool,
    dash_dash_comment: bool,
    case_insensitive_kw: bool,
    backtick_multiline: bool,
    triple_quotes: bool,
    raw_rust_strings: bool,
    html_xml: bool,
    key_value_style: bool,
}

impl Language {
    const fn profile(self) -> LangProfile {
        match self {
            Self::Rust => LangProfile {
                c_block_comment: true,
                nested_block_comment: true,
                slash_slash_comment: true,
                hash_comment: false,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: true,
                html_xml: false,
                key_value_style: false,
            },
            Self::Python => LangProfile {
                c_block_comment: false,
                nested_block_comment: false,
                slash_slash_comment: false,
                hash_comment: true,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: true,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: false,
            },
            Self::JsTs | Self::Go => LangProfile {
                c_block_comment: true,
                nested_block_comment: false,
                slash_slash_comment: true,
                hash_comment: false,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: true,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: false,
            },
            Self::Cpp => LangProfile {
                c_block_comment: true,
                nested_block_comment: false,
                slash_slash_comment: true,
                hash_comment: false,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: false,
            },
            Self::Shell => LangProfile {
                c_block_comment: false,
                nested_block_comment: false,
                slash_slash_comment: false,
                hash_comment: true,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: false,
            },
            Self::Sql => LangProfile {
                c_block_comment: true,
                nested_block_comment: false,
                slash_slash_comment: false,
                hash_comment: false,
                dash_dash_comment: true,
                case_insensitive_kw: true,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: false,
            },
            Self::Json => LangProfile {
                c_block_comment: true,
                nested_block_comment: false,
                slash_slash_comment: true,
                hash_comment: false,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: true,
            },
            Self::Toml => LangProfile {
                c_block_comment: false,
                nested_block_comment: false,
                slash_slash_comment: false,
                hash_comment: true,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: true,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: true,
            },
            Self::Yaml => LangProfile {
                c_block_comment: false,
                nested_block_comment: false,
                slash_slash_comment: false,
                hash_comment: true,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: true,
            },
            Self::HtmlCss => LangProfile {
                c_block_comment: true,
                nested_block_comment: false,
                slash_slash_comment: false,
                hash_comment: false,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: true,
                key_value_style: false,
            },
            Self::Diff | Self::Plain => LangProfile {
                c_block_comment: false,
                nested_block_comment: false,
                slash_slash_comment: false,
                hash_comment: false,
                dash_dash_comment: false,
                case_insensitive_kw: false,
                backtick_multiline: false,
                triple_quotes: false,
                raw_rust_strings: false,
                html_xml: false,
                key_value_style: false,
            },
        }
    }
}

/// Highlight a single line given `state_in`, returning `(spans, state_out)`.
#[must_use]
pub fn highlight_line(
    line: &str,
    lang: Language,
    mut state: HighlightLineState,
    theme: &Theme,
) -> (Vec<Span<'static>>, HighlightLineState) {
    if line.is_empty() {
        return (Vec::new(), state);
    }
    if lang == Language::Diff {
        return (highlight_diff_line(line, theme), HighlightLineState::Normal);
    }
    if lang == Language::Plain {
        return (
            vec![Span::styled(line.to_string(), theme.assistant_body)],
            HighlightLineState::Normal,
        );
    }

    let prof = lang.profile();
    let mut out = SpanMerger::default();
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        match state {
            HighlightLineState::BlockComment { mut depth } => {
                let start = i;
                while i < bytes.len() {
                    if prof.nested_block_comment && bytes[i..].starts_with(b"/*") {
                        depth = depth.saturating_add(1);
                        i += 2;
                    } else if bytes[i..].starts_with(b"*/") {
                        i += 2;
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            state = HighlightLineState::Normal;
                            break;
                        }
                    } else {
                        i = next_char_boundary(line, i);
                    }
                }
                if depth > 0 {
                    state = HighlightLineState::BlockComment { depth };
                }
                out.push(&line[start..i], theme.syn_comment);
                continue;
            }
            HighlightLineState::HtmlComment => {
                let start = i;
                if let Some(rel) = line[i..].find("-->") {
                    i += rel + 3;
                    state = HighlightLineState::Normal;
                } else {
                    i = bytes.len();
                }
                out.push(&line[start..i], theme.syn_comment);
                continue;
            }
            HighlightLineState::TripleDoubleQuote => {
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i = next_char_boundary(line, i + 1);
                    } else if bytes[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        state = HighlightLineState::Normal;
                        break;
                    } else {
                        i = next_char_boundary(line, i);
                    }
                }
                out.push(&line[start..i], theme.syn_string);
                continue;
            }
            HighlightLineState::TripleSingleQuote => {
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i = next_char_boundary(line, i + 1);
                    } else if bytes[i..].starts_with(b"'''") {
                        i += 3;
                        state = HighlightLineState::Normal;
                        break;
                    } else {
                        i = next_char_boundary(line, i);
                    }
                }
                out.push(&line[start..i], theme.syn_string);
                continue;
            }
            HighlightLineState::BacktickString => {
                let start = i;
                while i < bytes.len() {
                    if lang == Language::JsTs && bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i = next_char_boundary(line, i + 1);
                    } else if bytes[i] == b'`' {
                        i += 1;
                        state = HighlightLineState::Normal;
                        break;
                    } else {
                        i = next_char_boundary(line, i);
                    }
                }
                out.push(&line[start..i], theme.syn_string);
                continue;
            }
            HighlightLineState::RustRawString { hashes } => {
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'"' && count_hashes(&bytes[i + 1..]) >= hashes as usize {
                        i += 1 + hashes as usize;
                        state = HighlightLineState::Normal;
                        break;
                    }
                    i = next_char_boundary(line, i);
                }
                out.push(&line[start..i], theme.syn_string);
                continue;
            }
            HighlightLineState::Normal => {}
        }

        // Normal state dispatch
        let b = bytes[i];
        if prof.html_xml && bytes[i..].starts_with(b"<!--") {
            let start = i;
            i += 4;
            state = HighlightLineState::HtmlComment;
            out.push(&line[start..i], theme.syn_comment);
            continue;
        }
        if prof.c_block_comment && bytes[i..].starts_with(b"/*") {
            let start = i;
            i += 2;
            state = HighlightLineState::BlockComment { depth: 1 };
            out.push(&line[start..i], theme.syn_comment);
            continue;
        }
        if (prof.slash_slash_comment && bytes[i..].starts_with(b"//"))
            || (prof.dash_dash_comment && bytes[i..].starts_with(b"--"))
            || (prof.hash_comment && b == b'#')
        {
            out.push(&line[i..], theme.syn_comment);
            break;
        }
        if prof.triple_quotes && bytes[i..].starts_with(b"\"\"\"") {
            let start = i;
            i += 3;
            state = HighlightLineState::TripleDoubleQuote;
            out.push(&line[start..i], theme.syn_string);
            continue;
        }
        if prof.triple_quotes && bytes[i..].starts_with(b"'''") {
            let start = i;
            i += 3;
            state = HighlightLineState::TripleSingleQuote;
            out.push(&line[start..i], theme.syn_string);
            continue;
        }
        if prof.backtick_multiline && b == b'`' {
            let start = i;
            i += 1;
            state = HighlightLineState::BacktickString;
            out.push(&line[start..i], theme.syn_string);
            continue;
        }
        if prof.raw_rust_strings
            && let Some((prefix_len, hashes)) = match_rust_raw_string_start(&bytes[i..])
        {
            let start = i;
            i += prefix_len;
            state = HighlightLineState::RustRawString { hashes };
            out.push(&line[start..i], theme.syn_string);
            continue;
        }
        if lang == Language::Toml && b == b'[' && line[..i].trim().is_empty() {
            let start = i;
            if let Some(close) = line[i..].find(']') {
                i += close + 1;
                if bytes.get(i) == Some(&b']') {
                    i += 1;
                }
                out.push(&line[start..i], theme.syn_type);
                continue;
            }
        }
        if lang == Language::Cpp && b == b'#' && line[..i].trim().is_empty() {
            out.push(&line[i..], theme.syn_attr);
            break;
        }
        if lang == Language::Rust && bytes[i..].starts_with(b"#[") {
            let start = i;
            i += 2;
            let mut brackets = 1usize;
            while i < bytes.len() && brackets > 0 {
                match bytes[i] {
                    b'[' => brackets += 1,
                    b']' => brackets -= 1,
                    _ => {}
                }
                i = next_char_boundary(line, i);
            }
            out.push(&line[start..i], theme.syn_attr);
            continue;
        }
        if b == b'"' {
            let start = i;
            i = scan_single_line_string(line, i + 1, b'"', true);
            let style = if prof.key_value_style && is_followed_by_colon(&bytes[i..]) {
                theme.syn_function
            } else {
                theme.syn_string
            };
            out.push(&line[start..i], style);
            continue;
        }
        if b == b'\'' {
            if lang == Language::Rust && is_rust_lifetime(&bytes[i..]) {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_continue(bytes[i]) {
                    i += 1;
                }
                out.push(&line[start..i], theme.syn_type);
                continue;
            }
            let start = i;
            let allow_backslash = lang != Language::Sql;
            i = scan_single_line_string(line, i + 1, b'\'', allow_backslash);
            out.push(&line[start..i], theme.syn_string);
            continue;
        }
        if prof.html_xml && b == b'<' {
            let start = i;
            i += 1;
            if bytes.get(i) == Some(&b'/') {
                i += 1;
            }
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
            {
                i += 1;
            }
            out.push(&line[start..i], theme.syn_keyword);
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_hexdigit()
                    || matches!(bytes[i], b'_' | b'.' | b'x' | b'X' | b'b' | b'o'))
            {
                i += 1;
            }
            out.push(&line[start..i], theme.syn_number);
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            while i < bytes.len() && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            let style = classify_ident(
                ident,
                lang,
                prof.case_insensitive_kw,
                prof.key_value_style,
                &bytes[i..],
                theme,
            );
            out.push(ident, style);
            continue;
        }
        if b.is_ascii_punctuation() {
            let start = i;
            i += 1;
            out.push(&line[start..i], theme.syn_operator);
            continue;
        }

        let start = i;
        i = next_char_boundary(line, i);
        out.push(&line[start..i], theme.assistant_body);
    }

    (out.finish(), state)
}

/// Semantic style for a single unified-diff line.
#[must_use]
pub fn diff_line_style(line: &str, theme: &Theme) -> Style {
    if line.starts_with("+++")
        || line.starts_with("---")
        || line.starts_with("diff ")
        || line.starts_with("index ")
        || line.starts_with("~~~")
    {
        theme.diff_header
    } else if line.starts_with("@@") {
        theme.diff_hunk
    } else if line.starts_with('+') {
        theme.diff_add
    } else if line.starts_with('-') {
        theme.diff_del
    } else {
        theme.diff_context
    }
}

fn highlight_diff_line(line: &str, theme: &Theme) -> Vec<Span<'static>> {
    vec![Span::styled(line.to_string(), diff_line_style(line, theme))]
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    s[idx..]
        .chars()
        .next()
        .map_or(s.len(), |c| idx + c.len_utf8())
}

fn count_hashes(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|&&b| b == b'#').count()
}

fn match_rust_raw_string_start(bytes: &[u8]) -> Option<(usize, u8)> {
    let offset = if bytes.starts_with(b"br") || bytes.starts_with(b"rb") {
        2
    } else if bytes.starts_with(b"r") {
        1
    } else {
        return None;
    };
    let hashes = count_hashes(&bytes[offset..]);
    if hashes <= 16 && bytes.get(offset + hashes) == Some(&b'"') {
        Some((offset + hashes + 1, hashes as u8))
    } else {
        None
    }
}

fn scan_single_line_string(line: &str, mut i: usize, quote: u8, allow_backslash: bool) -> usize {
    let bytes = line.as_bytes();
    while i < bytes.len() {
        if allow_backslash && bytes[i] == b'\\' && i + 1 < bytes.len() {
            i = next_char_boundary(line, i + 1);
            continue;
        }
        if bytes[i] == quote {
            if !allow_backslash && bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i = next_char_boundary(line, i);
    }
    i
}

fn is_rust_lifetime(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes[0] != b'\'' {
        return false;
    }
    if bytes[1] == b'\\' || bytes.get(2) == Some(&b'\'') {
        return false;
    }
    is_ident_start(bytes[1])
}

fn is_followed_by_colon(after: &[u8]) -> bool {
    let mut i = 0usize;
    while i < after.len() && after[i].is_ascii_whitespace() {
        i += 1;
    }
    matches!(after.get(i), Some(b':' | b'='))
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn classify_ident(
    ident: &str,
    lang: Language,
    case_insensitive_kw: bool,
    key_value_style: bool,
    after: &[u8],
    theme: &Theme,
) -> Style {
    if key_value_style && is_followed_by_colon(after) {
        return theme.syn_function;
    }
    let matched_kw = if case_insensitive_kw {
        let up = ident.to_ascii_uppercase();
        is_keyword(up.as_str(), lang)
    } else {
        is_keyword(ident, lang)
    };
    if matched_kw {
        return theme.syn_keyword;
    }
    if is_builtin_type(ident, lang) {
        return theme.syn_type;
    }
    if after.first() == Some(&b'!') && lang == Language::Rust {
        return theme.syn_attr;
    }
    let mut j = 0usize;
    while j < after.len() && after[j] == b' ' {
        j += 1;
    }
    if after.get(j) == Some(&b'(') {
        return theme.syn_function;
    }
    theme.assistant_body
}

fn is_keyword(word: &str, lang: Language) -> bool {
    match lang {
        Language::Rust => matches!(
            word,
            "as" | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "dyn"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
        ),
        Language::Python => matches!(
            word,
            "False"
                | "None"
                | "True"
                | "and"
                | "as"
                | "assert"
                | "async"
                | "await"
                | "break"
                | "class"
                | "continue"
                | "def"
                | "del"
                | "elif"
                | "else"
                | "except"
                | "finally"
                | "for"
                | "from"
                | "global"
                | "if"
                | "import"
                | "in"
                | "is"
                | "lambda"
                | "nonlocal"
                | "not"
                | "or"
                | "pass"
                | "raise"
                | "return"
                | "try"
                | "while"
                | "with"
                | "yield"
        ),
        Language::JsTs => matches!(
            word,
            "as" | "async"
                | "await"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "false"
                | "finally"
                | "for"
                | "from"
                | "function"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "instanceof"
                | "interface"
                | "let"
                | "new"
                | "null"
                | "of"
                | "return"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "type"
                | "typeof"
                | "undefined"
                | "var"
                | "void"
                | "while"
        ),
        Language::Go => matches!(
            word,
            "break"
                | "case"
                | "chan"
                | "const"
                | "continue"
                | "default"
                | "defer"
                | "else"
                | "fallthrough"
                | "false"
                | "for"
                | "func"
                | "go"
                | "goto"
                | "if"
                | "import"
                | "interface"
                | "map"
                | "nil"
                | "package"
                | "range"
                | "return"
                | "select"
                | "struct"
                | "switch"
                | "true"
                | "type"
                | "var"
        ),
        Language::Cpp => matches!(
            word,
            "auto"
                | "bool"
                | "break"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "constexpr"
                | "continue"
                | "default"
                | "delete"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "float"
                | "for"
                | "if"
                | "inline"
                | "int"
                | "long"
                | "namespace"
                | "new"
                | "nullptr"
                | "private"
                | "protected"
                | "public"
                | "return"
                | "short"
                | "signed"
                | "sizeof"
                | "static"
                | "struct"
                | "switch"
                | "template"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typedef"
                | "typename"
                | "unsigned"
                | "using"
                | "virtual"
                | "void"
                | "volatile"
                | "while"
        ),
        Language::Shell => matches!(
            word,
            "if" | "then"
                | "else"
                | "elif"
                | "fi"
                | "case"
                | "esac"
                | "for"
                | "while"
                | "until"
                | "do"
                | "done"
                | "in"
                | "function"
                | "local"
                | "export"
                | "readonly"
                | "return"
                | "exit"
                | "exec"
                | "true"
                | "false"
        ),
        Language::Sql => matches!(
            word,
            "SELECT"
                | "FROM"
                | "WHERE"
                | "INSERT"
                | "INTO"
                | "VALUES"
                | "UPDATE"
                | "SET"
                | "DELETE"
                | "CREATE"
                | "TABLE"
                | "DROP"
                | "ALTER"
                | "JOIN"
                | "LEFT"
                | "RIGHT"
                | "INNER"
                | "ON"
                | "AS"
                | "AND"
                | "OR"
                | "NOT"
                | "NULL"
                | "IS"
                | "IN"
                | "ORDER"
                | "BY"
                | "GROUP"
                | "HAVING"
                | "LIMIT"
                | "OFFSET"
                | "BEGIN"
                | "COMMIT"
                | "ROLLBACK"
                | "PRIMARY"
                | "KEY"
                | "UNIQUE"
                | "INDEX"
                | "IF"
                | "EXISTS"
                | "PRAGMA"
        ),
        Language::Json | Language::Toml | Language::Yaml => {
            matches!(word, "true" | "false" | "null" | "yes" | "no")
        }
        Language::HtmlCss | Language::Diff | Language::Plain => false,
    }
}

fn is_builtin_type(word: &str, lang: Language) -> bool {
    match lang {
        Language::Rust => {
            matches!(
                word,
                "bool"
                    | "char"
                    | "str"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "f32"
                    | "f64"
                    | "String"
                    | "Vec"
                    | "Option"
                    | "Result"
                    | "Box"
                    | "Arc"
                    | "BTreeMap"
                    | "BTreeSet"
            ) || word.starts_with(|c: char| c.is_ascii_uppercase())
        }
        Language::Go => matches!(
            word,
            "bool"
                | "byte"
                | "error"
                | "float32"
                | "float64"
                | "int"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "rune"
                | "string"
                | "uint"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "uintptr"
                | "any"
        ),
        Language::Python | Language::JsTs | Language::Cpp => {
            word.starts_with(|c: char| c.is_ascii_uppercase())
        }
        _ => false,
    }
}

#[derive(Default)]
struct SpanMerger {
    spans: Vec<Span<'static>>,
}

impl SpanMerger {
    fn push(&mut self, text: &str, style: Style) {
        if text.is_empty() {
            return;
        }
        if let Some(last) = self.spans.last_mut()
            && last.style == style
        {
            let mut combined = last.content.to_string();
            combined.push_str(text);
            last.content = combined.into();
            return;
        }
        self.spans.push(Span::styled(text.to_string(), style));
    }

    fn finish(self) -> Vec<Span<'static>> {
        self.spans
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tui::theme::{ColorDepth, ThemePolarity};

    #[test]
    fn multiline_block_comment_and_triple_quote_states_carry_across_lines() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);

        // Rust nested block comments across 3 lines
        let (s1, st1) = highlight_line(
            "/* outer /* inner",
            Language::Rust,
            Default::default(),
            &theme,
        );
        assert_eq!(st1, HighlightLineState::BlockComment { depth: 2 });
        assert_eq!(s1[0].style, theme.syn_comment);

        let (s2, st2) = highlight_line("still comment */ still outer", Language::Rust, st1, &theme);
        assert_eq!(st2, HighlightLineState::BlockComment { depth: 1 });
        assert_eq!(s2[0].style, theme.syn_comment);

        let (s3, st3) = highlight_line("end */ let x = 1;", Language::Rust, st2, &theme);
        assert_eq!(st3, HighlightLineState::Normal);
        assert_eq!(s3[0].style, theme.syn_comment);
        assert!(
            s3.iter()
                .any(|sp| sp.content == "let" && sp.style == theme.syn_keyword)
        );

        // Python multiline triple-quoted docstring
        let (_p1, pst1) = highlight_line(
            "x = \"\"\"hello",
            Language::Python,
            Default::default(),
            &theme,
        );
        assert_eq!(pst1, HighlightLineState::TripleDoubleQuote);
        let (p2, pst2) = highlight_line("world\"\"\" + 1", Language::Python, pst1, &theme);
        assert_eq!(pst2, HighlightLineState::Normal);
        assert_eq!(p2[0].style, theme.syn_string);
        assert!(
            p2.iter()
                .any(|sp| sp.content == "1" && sp.style == theme.syn_number)
        );
    }

    #[test]
    fn rust_lifetimes_and_raw_strings_and_all_languages_highlight_cleanly() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let (spans, st) = highlight_line(
            "fn foo<'a>(s: &'a str) -> &str { r#\"raw\"# }",
            Language::Rust,
            Default::default(),
            &theme,
        );
        assert_eq!(st, HighlightLineState::Normal);
        assert!(
            spans
                .iter()
                .any(|sp| sp.content == "fn" && sp.style == theme.syn_keyword)
        );
        assert!(
            spans
                .iter()
                .any(|sp| sp.content == "'a" && sp.style == theme.syn_type)
        );
        assert!(
            spans
                .iter()
                .any(|sp| sp.content == "r#\"raw\"#" && sp.style == theme.syn_string)
        );

        for tag in [
            "rust", "python", "ts", "go", "cpp", "bash", "sql", "json", "toml", "yaml", "diff",
            "html", "css",
        ] {
            assert_ne!(Language::from_fence_info(tag), Language::Plain);
        }

        let (diff_add, _) = highlight_line("+added", Language::Diff, Default::default(), &theme);
        assert_eq!(diff_add[0].style, theme.diff_add);
        let (diff_del, _) = highlight_line("-removed", Language::Diff, Default::default(), &theme);
        assert_eq!(diff_del[0].style, theme.diff_del);
    }
}
