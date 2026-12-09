use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::cli::Cli;

pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8002/v1";
pub const DEFAULT_MODEL: &str = "qwen4-uncensored";
pub const DEFAULT_CONFIG_PATH: &str = "/var/lib/basalt/config/len/config.toml";
pub const DEFAULT_SYSTEM_PROMPT_PATH: &str = "/var/lib/basalt/config/len/system.md";

pub const DEFAULT_SYSTEM_PROMPT: &str = "\
You are len, a concise, accurate local assistant running on Qwen4 via Basalt.
Answer directly in the user's language without filler.
When workspace tools are available and needed to inspect files or directories, use them instead of guessing, and report exact observed values.
";

pub const DEFAULT_CONFIG_TOML: &str = "\
# len — standalone local Basalt terminal client configuration
# Edits take effect on every new `len` launch and every `/new` conversation.

base_url = \"http://127.0.0.1:8002/v1\"
model = \"qwen4-uncensored\"
system_prompt_path = \"/var/lib/basalt/config/len/system.md\"
stream = true

[generation]
# Only parameters verified on the deployed Basalt /v1/chat/completions path.
# Comment out a sampling field to inherit Basalt's model default (/props).
max_tokens = 4096
# temperature = 1.0
# top_p = 0.95
# top_k = 20
# min_p = 0.0
# presence_penalty = 0.0
# frequency_penalty = 0.0
# repetition_penalty = 1.0
# seed = 42
# Supported values: \"off\", \"low\", \"medium\", \"high\", \"xhigh\"
reasoning_effort = \"medium\"

[context]
fallback_max_context = 131072
reserve_tokens = 4096
# Behavior when conversation nears context limit: \"trim\" or \"error\"
policy = \"trim\"

[tools]
enabled = true
max_rounds = 8
max_read_bytes = 65536
max_dir_entries = 200
max_search_matches = 50

[ui]
show_thinking = true
expand_tools = false
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContextPolicy {
    Trim,
    Error,
}

impl Default for ContextPolicy {
    fn default() -> Self {
        Self::Trim
    }
}

impl ContextPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trim => "trim",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GenerationConfig {
    /// Maximum tokens to generate per completion; 0 or None uses remaining context.
    pub max_tokens: Option<u32>,
    pub temperature: Option<f64>,
    pub top_p: Option<f64>,
    pub top_k: Option<i32>,
    pub min_p: Option<f64>,
    pub presence_penalty: Option<f64>,
    pub frequency_penalty: Option<f64>,
    pub repetition_penalty: Option<f64>,
    pub seed: Option<i64>,
    /// Reasoning effort: off, low, medium, high, xhigh.
    pub reasoning_effort: Option<String>,
}

impl Default for GenerationConfig {
    fn default() -> Self {
        Self {
            max_tokens: Some(4096),
            temperature: None,
            top_p: None,
            top_k: None,
            min_p: None,
            presence_penalty: None,
            frequency_penalty: None,
            repetition_penalty: None,
            seed: None,
            reasoning_effort: Some("medium".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ContextConfig {
    pub fallback_max_context: u32,
    pub reserve_tokens: u32,
    pub policy: ContextPolicy,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            fallback_max_context: 131_072,
            reserve_tokens: 4096,
            policy: ContextPolicy::Trim,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolsConfig {
    pub enabled: bool,
    pub max_rounds: usize,
    pub max_read_bytes: usize,
    pub max_dir_entries: usize,
    pub max_search_matches: usize,
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_rounds: 8,
            max_read_bytes: 65_536,
            max_dir_entries: 200,
            max_search_matches: 50,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    pub show_thinking: bool,
    pub expand_tools: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            show_thinking: true,
            expand_tools: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub base_url: String,
    pub model: String,
    pub system_prompt_path: PathBuf,
    pub stream: bool,
    pub generation: GenerationConfig,
    pub context: ContextConfig,
    pub tools: ToolsConfig,
    pub ui: UiConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            model: DEFAULT_MODEL.to_string(),
            system_prompt_path: PathBuf::from(DEFAULT_SYSTEM_PROMPT_PATH),
            stream: true,
            generation: GenerationConfig::default(),
            context: ContextConfig::default(),
            tools: ToolsConfig::default(),
            ui: UiConfig::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub config: Config,
    pub config_path: PathBuf,
    pub system_prompt_path: PathBuf,
    pub system_prompt: String,
    pub workspace: PathBuf,
}

impl RuntimeConfig {
    pub fn load(cli: &Cli) -> Result<Self, String> {
        let explicit_config = cli.config.is_some();
        let config_path = cli
            .config
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));

        if !config_path.exists() {
            if explicit_config {
                return Err(format!("config file not found: {}", config_path.display()));
            }
            write_default_if_missing(&config_path, DEFAULT_CONFIG_TOML)?;
        }

        let raw_toml = fs::read_to_string(&config_path)
            .map_err(|e| format!("failed to read config {}: {e}", config_path.display()))?;
        let mut config: Config = toml::from_str(&raw_toml)
            .map_err(|e| format!("invalid TOML in {}: {e}", config_path.display()))?;

        // Apply CLI overrides
        if let Some(url) = &cli.base_url {
            config.base_url = url.clone();
        }
        if let Some(model) = &cli.model {
            config.model = model.clone();
        }
        if cli.no_tools {
            config.tools.enabled = false;
        }
        if cli.no_stream {
            config.stream = false;
        }
        if let Some(reasoning) = cli.reasoning {
            config.generation.reasoning_effort = Some(reasoning.as_str().to_string());
        }
        if let Some(max_tokens) = cli.max_tokens {
            config.generation.max_tokens = if max_tokens == 0 {
                None
            } else {
                Some(max_tokens)
            };
        }
        if let Some(temp) = cli.temperature {
            config.generation.temperature = Some(temp);
        }

        let explicit_prompt = cli.system_prompt.is_some();
        let system_prompt_path = cli
            .system_prompt
            .clone()
            .unwrap_or_else(|| config.system_prompt_path.clone());

        if !system_prompt_path.exists() {
            if explicit_prompt || system_prompt_path != Path::new(DEFAULT_SYSTEM_PROMPT_PATH) {
                return Err(format!(
                    "system prompt file not found: {}",
                    system_prompt_path.display()
                ));
            }
            write_default_if_missing(&system_prompt_path, DEFAULT_SYSTEM_PROMPT)?;
        }

        let system_prompt = fs::read_to_string(&system_prompt_path).map_err(|e| {
            format!(
                "failed to read system prompt {}: {e}",
                system_prompt_path.display()
            )
        })?;

        config.system_prompt_path = system_prompt_path.clone();
        validate_config(&config)?;

        let workspace_raw = match &cli.workspace {
            Some(dir) => dir.clone(),
            None => std::env::current_dir()
                .map_err(|e| format!("failed to determine current directory: {e}"))?,
        };
        let workspace = fs::canonicalize(&workspace_raw).map_err(|e| {
            format!(
                "workspace directory is not accessible ({}): {e}",
                workspace_raw.display()
            )
        })?;
        if !workspace.is_dir() {
            return Err(format!(
                "workspace path is not a directory: {}",
                workspace.display()
            ));
        }

        Ok(Self {
            config,
            config_path,
            system_prompt_path,
            system_prompt: system_prompt.trim().to_string(),
            workspace,
        })
    }

    /// Reload config.toml and system.md from disk for a fresh conversation,
    /// preserving the current workspace and explicit runtime overrides if desired.
    pub fn reload_for_new_conversation(
        &self,
        cli_overrides: &ReloadOverrides,
    ) -> Result<Self, String> {
        let raw_toml = fs::read_to_string(&self.config_path)
            .map_err(|e| format!("failed to read config {}: {e}", self.config_path.display()))?;
        let mut config: Config = toml::from_str(&raw_toml)
            .map_err(|e| format!("invalid TOML in {}: {e}", self.config_path.display()))?;

        if let Some(url) = &cli_overrides.base_url {
            config.base_url = url.clone();
        }
        if let Some(model) = &cli_overrides.model {
            config.model = model.clone();
        }
        if cli_overrides.no_tools {
            config.tools.enabled = false;
        }
        if cli_overrides.no_stream {
            config.stream = false;
        }
        if let Some(reasoning) = &cli_overrides.reasoning {
            config.generation.reasoning_effort = Some(reasoning.clone());
        }
        if let Some(max_tokens) = cli_overrides.max_tokens {
            config.generation.max_tokens = if max_tokens == 0 {
                None
            } else {
                Some(max_tokens)
            };
        }
        if let Some(temp) = cli_overrides.temperature {
            config.generation.temperature = Some(temp);
        }

        let prompt_path = cli_overrides
            .system_prompt
            .clone()
            .unwrap_or_else(|| config.system_prompt_path.clone());
        let system_prompt = fs::read_to_string(&prompt_path).map_err(|e| {
            format!(
                "failed to read system prompt {}: {e}",
                prompt_path.display()
            )
        })?;

        config.system_prompt_path = prompt_path.clone();
        validate_config(&config)?;

        Ok(Self {
            config,
            config_path: self.config_path.clone(),
            system_prompt_path: prompt_path,
            system_prompt: system_prompt.trim().to_string(),
            workspace: self.workspace.clone(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReloadOverrides {
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub system_prompt: Option<PathBuf>,
    pub no_tools: bool,
    pub no_stream: bool,
    pub reasoning: Option<String>,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f64>,
}

impl From<&Cli> for ReloadOverrides {
    fn from(cli: &Cli) -> Self {
        Self {
            base_url: cli.base_url.clone(),
            model: cli.model.clone(),
            system_prompt: cli.system_prompt.clone(),
            no_tools: cli.no_tools,
            no_stream: cli.no_stream,
            reasoning: cli.reasoning.map(|r| r.as_str().to_string()),
            max_tokens: cli.max_tokens,
            temperature: cli.temperature,
        }
    }
}

fn write_default_if_missing(path: &Path, contents: &str) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    fs::write(path, contents)
        .map_err(|e| format!("failed to create default file {}: {e}", path.display()))
}

pub fn validate_loopback_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw).map_err(|e| format!("invalid base_url '{raw}': {e}"))?;
    if parsed.scheme() != "http" {
        return Err(format!(
            "len only supports local http:// Basalt endpoints (got '{}')",
            parsed.scheme()
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("base_url '{raw}' is missing a host"))?;
    let is_loopback = if host.eq_ignore_ascii_case("localhost") {
        true
    } else {
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        trimmed
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    };
    if !is_loopback {
        return Err(format!(
            "len is dedicated to local Basalt inference only; refusing non-loopback host '{host}'"
        ));
    }
    Ok(parsed)
}

pub fn validate_config(cfg: &Config) -> Result<(), String> {
    validate_loopback_url(&cfg.base_url)?;
    if cfg.model.trim().is_empty() {
        return Err("model must not be empty".to_string());
    }
    if let Some(t) = cfg.generation.temperature {
        if !t.is_finite() || t < 0.0 {
            return Err(format!("temperature must be finite and >= 0.0 (got {t})"));
        }
    }
    if let Some(p) = cfg.generation.top_p {
        if !p.is_finite() || p <= 0.0 || p > 1.0 {
            return Err(format!("top_p must be in (0.0, 1.0] (got {p})"));
        }
    }
    if let Some(k) = cfg.generation.top_k {
        if k < -1 {
            return Err(format!("top_k must be >= -1 (got {k})"));
        }
    }
    if let Some(mp) = cfg.generation.min_p {
        if !mp.is_finite() || !(0.0..=1.0).contains(&mp) {
            return Err(format!("min_p must be in [0.0, 1.0] (got {mp})"));
        }
    }
    if let Some(rp) = cfg.generation.repetition_penalty {
        if !rp.is_finite() || rp <= 0.0 {
            return Err(format!("repetition_penalty must be > 0.0 (got {rp})"));
        }
    }
    if let Some(pp) = cfg.generation.presence_penalty {
        if !pp.is_finite() {
            return Err(format!("presence_penalty must be finite (got {pp})"));
        }
    }
    if let Some(fp) = cfg.generation.frequency_penalty {
        if !fp.is_finite() {
            return Err(format!("frequency_penalty must be finite (got {fp})"));
        }
    }
    if let Some(eff) = &cfg.generation.reasoning_effort {
        let lower = eff.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "off" | "low" | "medium" | "high" | "xhigh") {
            return Err(format!(
                "reasoning_effort must be one of off, low, medium, high, xhigh (got '{eff}')"
            ));
        }
    }
    if cfg.context.fallback_max_context < 1024 {
        return Err("context.fallback_max_context must be >= 1024".to_string());
    }
    if cfg.tools.max_rounds == 0 || cfg.tools.max_rounds > 32 {
        return Err(format!(
            "tools.max_rounds must be in 1..=32 (got {})",
            cfg.tools.max_rounds
        ));
    }
    if cfg.tools.max_read_bytes < 256 || cfg.tools.max_read_bytes > 1_048_576 {
        return Err(format!(
            "tools.max_read_bytes must be in 256..=1048576 (got {})",
            cfg.tools.max_read_bytes
        ));
    }
    if cfg.tools.max_dir_entries == 0 || cfg.tools.max_dir_entries > 2000 {
        return Err(format!(
            "tools.max_dir_entries must be in 1..=2000 (got {})",
            cfg.tools.max_dir_entries
        ));
    }
    Ok(())
}

/// Derive root server URL (e.g. `http://127.0.0.1:8002`) from an OpenAI base URL (`http://127.0.0.1:8002/v1`).
pub fn server_origin(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    trimmed.strip_suffix("/v1").unwrap_or(trimmed).to_string()
}

pub fn chat_completions_url(base_url: &str) -> String {
    format!("{}/chat/completions", base_url.trim_end_matches('/'))
}

pub fn models_url(base_url: &str) -> String {
    format!("{}/models", base_url.trim_end_matches('/'))
}

pub fn health_url(base_url: &str) -> String {
    format!("{}/health", server_origin(base_url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_toml_parses_and_validates() {
        let cfg: Config = toml::from_str(DEFAULT_CONFIG_TOML).expect("default TOML must parse");
        validate_config(&cfg).expect("default config must validate");
        assert_eq!(cfg.base_url, DEFAULT_BASE_URL);
        assert_eq!(cfg.model, DEFAULT_MODEL);
        assert_eq!(cfg.generation.max_tokens, Some(4096));
        assert_eq!(cfg.generation.reasoning_effort.as_deref(), Some("medium"));
    }

    #[test]
    fn loopback_enforcement_rejects_remote_endpoints() {
        assert!(validate_loopback_url("http://127.0.0.1:8002/v1").is_ok());
        assert!(validate_loopback_url("http://localhost:8002/v1").is_ok());
        assert!(validate_loopback_url("http://[::1]:8002/v1").is_ok());
        assert!(validate_loopback_url("https://api.openai.com/v1").is_err());
        assert!(validate_loopback_url("http://192.168.1.10:8002/v1").is_err());
        assert!(validate_loopback_url("https://127.0.0.1:8002/v1").is_err());
    }

    #[test]
    fn invalid_sampling_rejected() {
        let mut cfg = Config::default();
        cfg.generation.top_p = Some(1.5);
        assert!(validate_config(&cfg).is_err());

        let mut cfg2 = Config::default();
        cfg2.generation.reasoning_effort = Some("ultra".to_string());
        assert!(validate_config(&cfg2).is_err());
    }

    #[test]
    fn endpoint_urls_join_cleanly() {
        assert_eq!(
            chat_completions_url("http://127.0.0.1:8002/v1/"),
            "http://127.0.0.1:8002/v1/chat/completions"
        );
        assert_eq!(
            health_url("http://127.0.0.1:8002/v1"),
            "http://127.0.0.1:8002/health"
        );
        assert_eq!(
            models_url("http://127.0.0.1:8002/v1"),
            "http://127.0.0.1:8002/v1/models"
        );
    }
}
