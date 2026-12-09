# `len`

Standalone native Rust terminal client dedicated to local Basalt inference (`http://127.0.0.1:8002/v1`, model `qwen4-uncensored`).

## Prerequisites

- Rust toolchain (`cargo`, edition 2024)
- A running local Basalt OpenAI-compatible server on loopback (default `http://127.0.0.1:8002/v1`, model `qwen4-uncensored`, no API key required)

`len` enforces local `http://` loopback endpoints (`127.0.0.1`, `localhost`, `::1`), sends no API keys, and uses no external providers or telemetry.

## Build & Install

```bash
cargo build --release
# Resulting standalone executable: target/release/len
```

## Configuration & System Prompt

Default paths (auto-created on first run if absent, never overwritten, and reloaded on every launch or interactive `/new`):

- Editable TOML config: `/var/lib/basalt/config/len/config.toml` (override with `--config <FILE>` or `LEN_CONFIG`)
- Editable Markdown system prompt: `/var/lib/basalt/config/len/system.md` (override with `--system-prompt <FILE>` or `LEN_SYSTEM_PROMPT`)

## Usage

```bash
# Interactive TUI
len

# One-shot plain-text reply (stdout = answer, stderr = usage & tool trace)
len -p "Explain NVMe SSD in three short sentences."

# Piped stdin
echo "Summarize Cargo.toml" | len

# Structured JSON output (reply, usage, cached tokens, timings, tools)
len -p "Inspect workspace files" --json

# Diagnostics
len health
len status
len config
len --help
```

## Interactive Keybindings & Slash Commands

- `Enter`: send message / run slash command
- `Shift+Enter`, `Alt+Enter`, `Ctrl+J`: insert newline
- `Esc`: cancel in-flight generation/tool or close overlay
- `Ctrl+C`: cancel in-flight request, clear non-empty input, or exit when empty
- `Ctrl+D`: exit when idle with empty composer
- `Ctrl+T`: fold / unfold reasoning
- `Ctrl+E` (when composer empty) / `Ctrl+O`: expand / collapse tool JSON output
- `Ctrl+R`: cycle reasoning effort (`off`, `low`, `medium`, `xhigh`)
- `Ctrl+L` / `/new`: start fresh conversation and reload `config.toml` & `system.md`
- `PgUp` / `PgDn` / Mouse wheel: scroll transcript (`End` jumps back to bottom)
- `/help`, `/settings`, `/health`, `/tools`, `/reasoning <level>`, `/quit`

## Local Workspace Tools

Scoped strictly to the chosen workspace (`--workspace` / `-C`, defaulting to current directory), blocking parent traversal and symlink escapes:

- `list_dir`
- `read_file`
- `search_text`
