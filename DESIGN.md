# `len` — Original Design Note

## Purpose & Scope

`len` is a standalone, native Rust terminal client built from scratch for a single local inference backend: the live **Basalt** server (`http://127.0.0.1:8002/v1`) serving `qwen4-uncensored`.

It intentionally replaces a ~4.1 GB JS/Bun/OmO multi-provider launcher stack that injected ~17k prompt tokens of third-party instructions on a three-sentence query. `len` has zero external providers, zero cloud keys, zero telemetry, zero MCP servers, and zero hidden agent instruction files. Every request sends only:

1. the user's editable Markdown system prompt (`/var/lib/basalt/config/len/system.md`),
2. the active conversation messages, and
3. the active local tool schemas (unless disabled with `--no-tools`).

## Design Reference Notes (Qualities Observed vs. Original Direction)

Brief inspection of the existing local OmO/Senpi TUI highlighted four ergonomics worth matching in quality while redesigning completely from first principles:

- **Clear visual separation** between transcript history, active input composer, and live session telemetry.
- **Responsive narrow-terminal elision** so status bars and paths degrade cleanly instead of wrapping or corrupting layout.
- **Immediate tool and generation feedback** showing what tool is running, its arguments, and how long/how many tokens a turn consumed.
- **Predictable keyboard control** (`Esc` to stop streaming, `Ctrl+C`/`Ctrl+D` to cancel/clear/exit, `/` commands).

Unlike OmO's scrolling-stdout tips banner and multi-provider chrome, `len` uses an original **Basalt & Amber** full-screen Ratatui architecture:

1. **Slim Top Masthead (1 row)**: Left shows `◆ len`, live Basalt health badge (`● Ready` / `◐ Loading N%` / `○ Offline`), and model ID (`qwen4-uncensored`). Right shows workspace tail, context window gauge (`used/131k · %`), and active reasoning mode (`think:medium`), eliding gracefully at narrow widths (`< 72` cols).
2. **Readable Transcript Canvas**: Left-accented blocks (`▎`) in Warm Amber for user messages and Slate Teal for `len` responses. Streaming markdown parser handles headings, bold/italic, inline code, fenced code blocks, and bullet lists with Unicode-width-aware wrapping. Optional reasoning (`reasoning_content`) renders in a dimmed indented lane (`┆`) toggleable via `Ctrl+T`. Executed workspace tools render as compact bordered cards showing tool name, arguments, live state, duration, and expandable output (`Ctrl+E`). Each completed turn displays exact API usage (`in / cached / out`, `tok/s`, wall time).
3. **Framed Multi-Line Composer (3–7 rows)**: Rounded border highlighting amber when ready and teal while streaming/running tools (with inline activity spinner and `Esc to stop` title). Built on grapheme-cluster cursor editing (`unicode-segmentation`) and terminal cell-width layout (`unicode-width`) so Georgian (`ქართული`) and other multi-byte UTF-8 scripts render, wrap, and edit accurately without byte-slicing corruption.
4. **Compact Action Footer (1 row)** + **Modal Help/Settings Sheet (`?`, `/help`, `/settings`)**: Always shows exact NVMe paths for `config.toml` and `system.md`, active sampling settings, and keyboard shortcuts.

## Protocol & Basalt Integration

Verified directly against Basalt's OpenAI-compatible server implementation and live `/health`, `/v1/models`, and `/props`:

- **Loopback enforcement**: Rejects non-loopback endpoints (`127.0.0.1`, `localhost`, `::1` only) and configures `reqwest` with `no_proxy()` and no TLS stack.
- **Health & first load**: Probes `GET /health` (`status`, `loaded`, `loading`, `percent`, `max_context`, `model`) and waits gracefully with cancellation when Basalt reports `loading: true`.
- **Streaming OpenAI Chat Completions**: Sends `stream: true` and `stream_options: { include_usage: true }` (plus `return_progress: true` when streaming). Reads raw SSE bytes line-by-line so multi-byte UTF-8 characters (e.g., 3-byte Georgian letters) split across TCP frames decode cleanly. Extracts `delta.content`, `delta.reasoning_content`, fragmented `delta.tool_calls` merged by `index`, `timings` from the finish chunk, and `usage` (including `prompt_tokens_details.cached_tokens`) from the usage chunk.
- **Configurable Basalt-verified parameters**: `max_tokens`, `temperature`, `top_p`, `top_k`, `min_p`, `presence_penalty`, `frequency_penalty`, `repetition_penalty`, `seed`, and `reasoning_effort` (`off`, `low`, `medium`, `high`, `xhigh`). Unsupported samplers are omitted.
- **Cancellation**: Dropping the HTTP response stream closes the loopback connection, triggering Basalt's immediate server-side engine cancellation.

## Workspace-Scoped Tool Loop

`len` ships three lean, read-only local tools scoped strictly to the canonical workspace root (blocking `..` traversal and symlink escapes):

- `list_dir` — bounded directory listing with entry kinds and byte sizes.
- `read_file` — bounded UTF-8 file read with optional `start_line` and `max_lines`.
- `search_text` — bounded plain-text substring search across workspace UTF-8 files.

Every tool call retains its exact `tool_call_id`, validates the tool name and JSON arguments, executes locally, returns a `role: "tool"` result (including clear structured errors for missing files, invalid arguments, path escapes, or unknown tools), and loops sequentially up to `max_tool_rounds` (default `8`).

## Configuration & Context Policy

- **Config file (NVMe)**: `/var/lib/basalt/config/len/config.toml`
- **System prompt (NVMe)**: `/var/lib/basalt/config/len/system.md`
- Both are created with lean defaults on first run if missing, never overwritten if present, and reloaded for every new invocation or interactive `/new` conversation.
- **Context consistency**: Tracks live `max_context` (from `/health`, `131072` on the deployed instance) and enforces `context_policy` (`"trim"` or `"error"`). Trimming removes oldest complete user/assistant/tool turn groups atomically so a `role: "tool"` message is never orphaned from its assistant `tool_calls`.
