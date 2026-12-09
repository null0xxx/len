use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::config::{
    DEFAULT_BASE_URL, DEFAULT_CONFIG_PATH, DEFAULT_MODEL, DEFAULT_SYSTEM_PROMPT_PATH,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReasoningChoice {
    Off,
    Low,
    Medium,
    High,
    Xhigh,
}

impl ReasoningChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "len",
    version,
    about = "Standalone local terminal client for Basalt (qwen4-uncensored)",
    after_help = format!(
        "Local NVMe files (auto-created on first run, never overwritten):\n  Config:        {DEFAULT_CONFIG_PATH}\n  System prompt: {DEFAULT_SYSTEM_PROMPT_PATH}\n\nDefaults:\n  Endpoint:      {DEFAULT_BASE_URL} (loopback only, no API key)\n  Model:         {DEFAULT_MODEL}\n\nExamples:\n  len                                  Launch interactive TUI\n  len -p \"Explain NVMe SSD briefly\"    One-shot plain-text reply\n  echo \"Summarize\" | len               Piped stdin one-shot reply\n  len -p \"Inspect files\" --json        Structured JSON reply with usage & tools\n  len status                           Show Basalt health, paths, and settings"
    )
)]
pub struct Cli {
    /// One-shot prompt text (switches to plain-text mode; use '-' to read stdin)
    #[arg(short = 'p', long = "prompt", value_name = "TEXT")]
    pub prompt: Option<String>,

    /// Positional prompt text (same as --prompt)
    #[arg(value_name = "PROMPT")]
    pub positional_prompt: Vec<String>,

    /// Workspace directory scoped for local tools (default: current directory)
    #[arg(short = 'C', long = "workspace", value_name = "DIR")]
    pub workspace: Option<PathBuf>,

    /// Override TOML config path (or set LEN_CONFIG)
    #[arg(long = "config", env = "LEN_CONFIG", value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Override Markdown system prompt path (or set LEN_SYSTEM_PROMPT)
    #[arg(long = "system-prompt", env = "LEN_SYSTEM_PROMPT", value_name = "FILE")]
    pub system_prompt: Option<PathBuf>,

    /// Override local Basalt OpenAI-compatible base URL (loopback only)
    #[arg(long = "base-url", value_name = "URL")]
    pub base_url: Option<String>,

    /// Override model ID (default: qwen4-uncensored)
    #[arg(long = "model", value_name = "MODEL")]
    pub model: Option<String>,

    /// Disable local workspace tools for this run
    #[arg(long = "no-tools")]
    pub no_tools: bool,

    /// Disable SSE streaming and wait for full JSON completion
    #[arg(long = "no-stream")]
    pub no_stream: bool,

    /// Override reasoning effort (off, low, medium, high, xhigh)
    #[arg(long = "reasoning", value_enum)]
    pub reasoning: Option<ReasoningChoice>,

    /// Override maximum completion tokens (0 = Basalt remaining context)
    #[arg(long = "max-tokens", value_name = "N")]
    pub max_tokens: Option<u32>,

    /// Override sampling temperature (>= 0.0)
    #[arg(long = "temperature", value_name = "FLOAT")]
    pub temperature: Option<f64>,

    /// Emit structured JSON output in one-shot mode (reply, usage, timings, tools)
    #[arg(long = "json")]
    pub json: bool,

    /// Suppress stderr usage & tool trace lines in one-shot plain-text mode
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Probe the local Basalt /health and /v1/models endpoints
    Health,
    /// Show Basalt health, active config/system prompt paths, workspace, and settings
    Status,
    /// Print effective configuration and active system prompt
    Config,
}

impl Cli {
    pub fn explicit_prompt(&self) -> Option<String> {
        if let Some(p) = &self.prompt {
            return Some(p.clone());
        }
        if !self.positional_prompt.is_empty() {
            return Some(self.positional_prompt.join(" "));
        }
        None
    }
}
