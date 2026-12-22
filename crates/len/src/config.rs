//! Read-only XDG runtime configuration and explicit init writer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use len_core::{
    ActorSandboxMode, CorePolicy, DEFAULT_SYSTEM_PROMPT, ExecutionMode, MAX_CONFIG_FILE_BYTES,
    MAX_ROUNDS_CEILING, MAX_TOOL_CALLS_PER_ROUND, MAX_TOOL_CALLS_PER_TURN,
    MAX_TOOL_CALLS_PER_TURN_CEILING, NetworkPolicy, ReasoningHistoryPolicy, ThinkMode,
    WorkspaceState,
};
use lenrek::kernel::{CONFIG_FILE, STORE_DIR, matches_prefix, normalize_rel_path};
use rustix::fd::AsFd;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fdatasync, fstat, fsync, openat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::provider::wire::is_reserved_extra_body_key;
use crate::store::{
    StoreError, ensure_secure_dir_0700, open_existing_dir_checked, open_secure_file_0600,
    read_fd_bounded, write_all_fd, write_atomic_0600,
};
use crate::workspace::actor::{
    ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS, DEFAULT_ACTOR_MAX_COMMAND_TIMEOUT_SECS,
    is_denied_actor_env_key, is_valid_posix_env_name, validate_actor_allow_entry,
};
use crate::workspace::{ActorSandboxPolicy, DEFAULT_COMMAND_TIMEOUT_SECS};

pub const MAX_EXTRA_BODY_KEYS: usize = 32;
pub const MAX_EXTRA_BODY_DEPTH: usize = 4;
pub const MAX_EXTRA_BODY_JSON_BYTES: usize = 16 * 1024;
pub const MIN_PROVIDER_CONNECT_TIMEOUT_SECS: u64 = 1;
pub const MAX_PROVIDER_CONNECT_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_PROVIDER_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const MIN_PROVIDER_EVENT_TIMEOUT_SECS: u64 = 5;
pub const MAX_PROVIDER_EVENT_TIMEOUT_SECS: u64 = 3600;
pub const DEFAULT_PROVIDER_FIRST_EVENT_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_PROVIDER_STREAM_IDLE_TIMEOUT_SECS: u64 = 90;

pub const CONFIG_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080/v1";

pub const STARTER_CONFIG_TOML: &str = r#"# len - sovereign local LLM terminal and coding agent configuration
schema_version = 1

# OpenAI-compatible local server base URL
base_url = "http://127.0.0.1:8080/v1"

# Leave unset for automatic model discovery via GET /v1/models
# model = ""

# Allowed network scope: "loopback" (default) or "private"
network_policy = "loopback"

# Stream responses over SSE when enabled
stream = true

# Default execution mode: "read-only", "shadow", "ask", or "auto"
execution_mode = "ask"

# Explicit host-only read-only toolchain paths exposed to confined run_command
actor_read_allow = []

# [sandbox]
# mode = "confined" # "confined", "networked", "host", or "system" (live system, no sandbox)
# read_allow = []
# rw_allow = []
# env_allow = []
# ro_workspace_mounts = [".git"]
# max_command_timeout_secs = 600

# [provider]
# connect_timeout_secs = 10
# first_event_timeout_secs = 300
# stream_idle_timeout_secs = 90

[generation]
max_tokens = 8192
# temperature = 1.0
# top_p = 0.95
# think_mode = "tagged"
# reasoning_history = "current_turn"
# [generation.extra_body]

[context]
fallback_max_context = 131072
reserve_tokens = 4096
auto_compact = true
compact_high_watermark_pct = 85
compact_low_watermark_pct = 55

[tools]
enabled = true
max_rounds = 16
# max_tool_calls_per_round = 16
# max_tool_calls_per_turn = 32
max_read_bytes = 65536
max_dir_entries = 200
max_search_matches = 50
default_command_timeout_secs = 120

[ui]
show_thinking = true
expand_tools = false
dump_on_exit = false
mouse = true
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    pub config_path: PathBuf,
    pub system_prompt_path: PathBuf,
    pub overwrote: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidEnvPath {
        var: &'static str,
        detail: String,
    },
    NotFound {
        path: PathBuf,
    },
    FileTooLarge {
        path: PathBuf,
        size: u64,
        limit: usize,
    },
    InvalidFileType {
        path: PathBuf,
        detail: String,
    },
    PermissionError {
        path: PathBuf,
        detail: String,
    },
    Io {
        path: Option<PathBuf>,
        detail: String,
    },
    TomlParse {
        path: PathBuf,
        detail: String,
    },
    Validation {
        detail: String,
    },
    AlreadyExists {
        path: PathBuf,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnvPath { var, detail } => {
                write!(f, "invalid environment path for {var}: {detail}")
            }
            Self::NotFound { path } => {
                write!(f, "configuration file not found: {}", path.display())
            }
            Self::FileTooLarge { path, size, limit } => write!(
                f,
                "file {} exceeds maximum size ({size} bytes > {limit} bytes)",
                path.display()
            ),
            Self::InvalidFileType { path, detail } => {
                write!(f, "invalid file type at {}: {detail}", path.display())
            }
            Self::PermissionError { path, detail } => {
                write!(f, "unsafe permissions at {}: {detail}", path.display())
            }
            Self::Io {
                path: Some(path),
                detail,
            } => write!(f, "I/O error at {}: {detail}", path.display()),
            Self::Io { path: None, detail } => write!(f, "I/O error: {detail}"),
            Self::TomlParse { path, detail } => {
                write!(f, "invalid TOML in {}: {detail}", path.display())
            }
            Self::Validation { detail } => write!(f, "invalid configuration: {detail}"),
            Self::AlreadyExists { path } => {
                write!(
                    f,
                    "file already exists: {} (use --force to overwrite)",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdgDirs {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl XdgDirs {
    pub fn resolve() -> Result<Self, ConfigError> {
        Self::resolve_with_env(|key| {
            std::env::var_os(key).map(|v| v.to_string_lossy().into_owned())
        })
    }

    pub fn resolve_with_env<F>(mut lookup: F) -> Result<Self, ConfigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let cfg_raw = lookup("XDG_CONFIG_HOME");
        let data_raw = lookup("XDG_DATA_HOME");
        let cache_raw = lookup("XDG_CACHE_HOME");
        let state_raw = lookup("XDG_STATE_HOME");

        let mut home_cache: Option<Result<PathBuf, ConfigError>> = None;
        let mut resolve_home = || -> Result<PathBuf, ConfigError> {
            if let Some(res) = &home_cache {
                return res.clone();
            }
            let res = match lookup("HOME") {
                Some(raw) if is_valid_abs_env_path(&raw) => Ok(PathBuf::from(raw)),
                Some(raw) => Err(ConfigError::InvalidEnvPath {
                    var: "HOME",
                    detail: format!("must be an absolute non-empty path (got '{raw}')"),
                }),
                None => Err(ConfigError::InvalidEnvPath {
                    var: "HOME",
                    detail: "HOME is unset and no absolute XDG_* override was provided".to_string(),
                }),
            };
            home_cache = Some(res.clone());
            res
        };

        let config_home = match cfg_raw {
            Some(raw) if is_valid_abs_env_path(&raw) => PathBuf::from(raw),
            _ => resolve_home()?.join(".config"),
        };
        let data_home = match data_raw {
            Some(raw) if is_valid_abs_env_path(&raw) => PathBuf::from(raw),
            _ => resolve_home()?.join(".local").join("share"),
        };
        let cache_home = match cache_raw {
            Some(raw) if is_valid_abs_env_path(&raw) => PathBuf::from(raw),
            _ => resolve_home()?.join(".cache"),
        };
        let state_home = match state_raw {
            Some(raw) if is_valid_abs_env_path(&raw) => PathBuf::from(raw),
            _ => resolve_home()?.join(".local").join("state"),
        };

        Ok(Self {
            config_dir: config_home.join("len"),
            data_dir: data_home.join("len"),
            cache_dir: cache_home.join("len"),
            state_dir: state_home.join("len"),
        })
    }

    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    #[must_use]
    pub fn system_prompt_file(&self) -> PathBuf {
        self.config_dir.join("system.md")
    }

    #[must_use]
    pub fn to_store_paths(&self) -> crate::store::StorePaths {
        crate::store::StorePaths::new(
            self.data_dir.clone(),
            self.cache_dir.clone(),
            self.state_dir.clone(),
        )
    }
}

fn is_valid_abs_env_path(raw: &str) -> bool {
    !raw.is_empty() && !raw.contains('\0') && Path::new(raw).is_absolute()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    BuiltIn,
    File(PathBuf),
}

impl ConfigSource {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::BuiltIn => "built-in",
            Self::File(path) => path.to_str().unwrap_or("file"),
        }
    }
}

const fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

fn default_base_url() -> String {
    DEFAULT_BASE_URL.to_string()
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GenerationConfig {
    pub max_tokens: Option<u32>,
    pub temperature: Option<f64>,
    pub top_p: Option<f64>,
    pub top_k: Option<i32>,
    pub min_p: Option<f64>,
    pub presence_penalty: Option<f64>,
    pub frequency_penalty: Option<f64>,
    pub repetition_penalty: Option<f64>,
    pub seed: Option<i64>,
    pub reasoning_effort: Option<String>,
    pub enable_thinking: Option<bool>,
    pub think_mode: ThinkMode,
    pub reasoning_history: ReasoningHistoryPolicy,
    pub extra_body: BTreeMap<String, toml::Value>,
}

impl Default for GenerationConfig {
    fn default() -> Self {
        Self {
            max_tokens: Some(8192),
            temperature: None,
            top_p: None,
            top_k: None,
            min_p: None,
            presence_penalty: None,
            frequency_penalty: None,
            repetition_penalty: None,
            seed: None,
            reasoning_effort: None,
            enable_thinking: None,
            think_mode: ThinkMode::Tagged,
            reasoning_history: ReasoningHistoryPolicy::CurrentTurn,
            extra_body: BTreeMap::new(),
        }
    }
}

impl GenerationConfig {
    /// Validate and convert `[generation].extra_body` to JSON values honoring Law I.3 caps.
    pub fn validated_extra_body(&self) -> Result<BTreeMap<String, serde_json::Value>, ConfigError> {
        if self.extra_body.len() > MAX_EXTRA_BODY_KEYS {
            return Err(ConfigError::Validation {
                detail: format!(
                    "generation.extra_body supports at most {MAX_EXTRA_BODY_KEYS} top-level keys (got {})",
                    self.extra_body.len()
                ),
            });
        }
        let mut out = BTreeMap::new();
        for (key, value) in &self.extra_body {
            if is_reserved_extra_body_key(key) {
                return Err(ConfigError::Validation {
                    detail: format!("generation.extra_body must not define reserved key `{key}`"),
                });
            }
            let converted = toml_value_to_json(value, 1, key)?;
            out.insert(key.clone(), converted);
        }
        let serialized = serde_json::to_vec(&out).map_err(|e| ConfigError::Validation {
            detail: format!("generation.extra_body JSON serialization failed: {e}"),
        })?;
        if serialized.len() > MAX_EXTRA_BODY_JSON_BYTES {
            return Err(ConfigError::Validation {
                detail: format!(
                    "generation.extra_body serialized JSON exceeds {MAX_EXTRA_BODY_JSON_BYTES} bytes (got {})",
                    serialized.len()
                ),
            });
        }
        Ok(out)
    }
}

fn toml_value_to_json(
    value: &toml::Value,
    depth: usize,
    key_ctx: &str,
) -> Result<serde_json::Value, ConfigError> {
    if depth > MAX_EXTRA_BODY_DEPTH {
        return Err(ConfigError::Validation {
            detail: format!(
                "generation.extra_body entry `{key_ctx}` exceeds max nesting depth {MAX_EXTRA_BODY_DEPTH}"
            ),
        });
    }
    match value {
        toml::Value::String(s) => Ok(serde_json::Value::String(s.clone())),
        toml::Value::Integer(i) => Ok(serde_json::Value::Number((*i).into())),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .ok_or_else(|| ConfigError::Validation {
                detail: format!(
                    "generation.extra_body entry `{key_ctx}` contains non-finite float `{f}`"
                ),
            }),
        toml::Value::Boolean(b) => Ok(serde_json::Value::Bool(*b)),
        toml::Value::Datetime(_) => Err(ConfigError::Validation {
            detail: format!(
                "generation.extra_body entry `{key_ctx}` contains unsupported TOML Datetime"
            ),
        }),
        toml::Value::Array(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                arr.push(toml_value_to_json(item, depth + 1, key_ctx)?);
            }
            Ok(serde_json::Value::Array(arr))
        }
        toml::Value::Table(tbl) => {
            let mut obj = serde_json::Map::with_capacity(tbl.len());
            for (k, v) in tbl {
                obj.insert(k.clone(), toml_value_to_json(v, depth + 1, key_ctx)?);
            }
            Ok(serde_json::Value::Object(obj))
        }
    }
}

fn default_ro_workspace_mounts() -> Vec<String> {
    vec![".git".to_string()]
}

const fn default_sandbox_max_command_timeout_secs() -> u64 {
    DEFAULT_ACTOR_MAX_COMMAND_TIMEOUT_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    pub mode: ActorSandboxMode,
    pub read_allow: Vec<PathBuf>,
    pub rw_allow: Vec<PathBuf>,
    pub env_allow: Vec<String>,
    #[serde(default = "default_ro_workspace_mounts")]
    pub ro_workspace_mounts: Vec<String>,
    #[serde(default = "default_sandbox_max_command_timeout_secs")]
    pub max_command_timeout_secs: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: ActorSandboxMode::Confined,
            read_allow: Vec::new(),
            rw_allow: Vec::new(),
            env_allow: Vec::new(),
            ro_workspace_mounts: default_ro_workspace_mounts(),
            max_command_timeout_secs: DEFAULT_ACTOR_MAX_COMMAND_TIMEOUT_SECS,
        }
    }
}

const fn default_provider_connect_timeout_secs() -> u64 {
    DEFAULT_PROVIDER_CONNECT_TIMEOUT_SECS
}

const fn default_provider_first_event_timeout_secs() -> u64 {
    DEFAULT_PROVIDER_FIRST_EVENT_TIMEOUT_SECS
}

const fn default_provider_stream_idle_timeout_secs() -> u64 {
    DEFAULT_PROVIDER_STREAM_IDLE_TIMEOUT_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderSection {
    #[serde(default = "default_provider_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_provider_first_event_timeout_secs")]
    pub first_event_timeout_secs: u64,
    #[serde(default = "default_provider_stream_idle_timeout_secs")]
    pub stream_idle_timeout_secs: u64,
}

impl Default for ProviderSection {
    fn default() -> Self {
        Self {
            connect_timeout_secs: DEFAULT_PROVIDER_CONNECT_TIMEOUT_SECS,
            first_event_timeout_secs: DEFAULT_PROVIDER_FIRST_EVENT_TIMEOUT_SECS,
            stream_idle_timeout_secs: DEFAULT_PROVIDER_STREAM_IDLE_TIMEOUT_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextConfig {
    pub fallback_max_context: u32,
    pub reserve_tokens: u32,
    pub auto_compact: bool,
    pub compact_high_watermark_pct: u8,
    pub compact_low_watermark_pct: u8,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            fallback_max_context: 131_072,
            reserve_tokens: 4096,
            auto_compact: true,
            compact_high_watermark_pct: 85,
            compact_low_watermark_pct: 55,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolsConfig {
    pub enabled: bool,
    pub max_rounds: usize,
    pub max_tool_calls_per_round: usize,
    pub max_tool_calls_per_turn: usize,
    pub max_read_bytes: usize,
    pub max_dir_entries: usize,
    pub max_search_matches: usize,
    pub default_command_timeout_secs: u64,
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_rounds: 16,
            max_tool_calls_per_round: MAX_TOOL_CALLS_PER_ROUND,
            max_tool_calls_per_turn: MAX_TOOL_CALLS_PER_TURN,
            max_read_bytes: 65_536,
            max_dir_entries: 200,
            max_search_matches: 50,
            default_command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UiConfig {
    pub show_thinking: bool,
    pub expand_tools: bool,
    pub dump_on_exit: bool,
    pub mouse: bool,
    pub theme: Option<String>,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            show_thinking: true,
            expand_tools: false,
            dump_on_exit: false,
            mouse: true,
            theme: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    pub model: Option<String>,
    pub network_policy: NetworkPolicy,
    pub allow_plaintext_auth: bool,
    pub system_prompt_path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub stream: bool,
    pub execution_mode: ExecutionMode,
    pub actor_read_allow: Vec<PathBuf>,
    pub sandbox: SandboxConfig,
    pub provider: ProviderSection,
    pub generation: GenerationConfig,
    pub context: ContextConfig,
    pub tools: ToolsConfig,
    pub ui: UiConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            base_url: DEFAULT_BASE_URL.to_string(),
            model: None,
            network_policy: NetworkPolicy::Loopback,
            allow_plaintext_auth: false,
            system_prompt_path: None,
            stream: true,
            execution_mode: ExecutionMode::Ask,
            actor_read_allow: Vec::new(),
            sandbox: SandboxConfig::default(),
            provider: ProviderSection::default(),
            generation: GenerationConfig::default(),
            context: ContextConfig::default(),
            tools: ToolsConfig::default(),
            ui: UiConfig::default(),
        }
    }
}

impl AppConfig {
    pub fn from_toml_str(raw: &str, path: &Path) -> Result<Self, ConfigError> {
        let mut cfg: Self = toml::from_str(raw).map_err(|e| ConfigError::TomlParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        cfg.normalize();
        validate_config(&cfg)?;
        Ok(cfg)
    }

    pub fn normalize(&mut self) {
        self.model = self
            .model
            .take()
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty());
    }

    /// Deduplicated merge of `[sandbox].read_allow` and legacy top-level `actor_read_allow`,
    /// preserving first-seen order.
    #[must_use]
    pub fn effective_read_allow(&self) -> Vec<PathBuf> {
        let mut merged =
            Vec::with_capacity(self.sandbox.read_allow.len() + self.actor_read_allow.len());
        for path in self
            .sandbox
            .read_allow
            .iter()
            .chain(self.actor_read_allow.iter())
        {
            if !merged.contains(path) {
                merged.push(path.clone());
            }
        }
        merged
    }

    #[must_use]
    pub fn to_core_policy(
        &self,
        system_prompt: &str,
        workspace_state: WorkspaceState,
    ) -> CorePolicy {
        CorePolicy {
            system_prompt: system_prompt.to_string(),
            model: self.model.clone().unwrap_or_default(),
            execution_mode: self.execution_mode,
            actor_sandbox_mode: self.sandbox.mode,
            network_policy: self.network_policy,
            reasoning_history: self.generation.reasoning_history,
            think_mode: self.generation.think_mode,
            workspace_state,
            tools_enabled: self.tools.enabled,
            max_context: self.context.fallback_max_context,
            reserve_tokens: self.context.reserve_tokens,
            desired_max_tokens: self.generation.max_tokens,
            max_rounds: self.tools.max_rounds,
            max_tool_calls_per_round: self.tools.max_tool_calls_per_round,
            max_tool_calls_per_turn: self.tools.max_tool_calls_per_turn,
            compact_high_watermark_pct: self.context.compact_high_watermark_pct,
            compact_low_watermark_pct: self.context.compact_low_watermark_pct,
            auto_compact: self.context.auto_compact,
            disabled_fields: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConfigLoadOptions {
    pub config_path: Option<PathBuf>,
    pub system_prompt_path: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub execution_mode: Option<ExecutionMode>,
    pub actor_sandbox_mode: Option<ActorSandboxMode>,
    pub allow_private_network: bool,
    pub no_tools: bool,
    pub no_stream: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeConfig {
    pub config: AppConfig,
    pub source: ConfigSource,
    pub config_path: PathBuf,
    pub system_prompt_source: ConfigSource,
    pub system_prompt_path: PathBuf,
    pub system_prompt: String,
    pub xdg: XdgDirs,
    pub workspace: PathBuf,
}

impl RuntimeConfig {
    #[must_use]
    pub fn to_core_policy(&self, workspace_state: WorkspaceState) -> CorePolicy {
        self.config
            .to_core_policy(&self.system_prompt, workspace_state)
    }

    pub fn load(opts: &ConfigLoadOptions) -> Result<Self, ConfigError> {
        Self::load_with_env(opts, |key| {
            std::env::var_os(key).map(|v| v.to_string_lossy().into_owned())
        })
    }

    pub fn load_with_env<F>(opts: &ConfigLoadOptions, mut env: F) -> Result<Self, ConfigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let xdg = XdgDirs::resolve_with_env(&mut env)?;
        let env_config = env("LEN_CONFIG")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let explicit_config = opts.config_path.is_some() || env_config.is_some();
        let config_path = opts
            .config_path
            .clone()
            .or(env_config)
            .unwrap_or_else(|| xdg.config_file());

        let (mut config, source) =
            match read_bounded_regular_file(&config_path, MAX_CONFIG_FILE_BYTES)? {
                Some(raw_toml) => {
                    let parsed = AppConfig::from_toml_str(&raw_toml, &config_path)?;
                    (parsed, ConfigSource::File(config_path.clone()))
                }
                None => {
                    if explicit_config {
                        return Err(ConfigError::NotFound { path: config_path });
                    }
                    (AppConfig::default(), ConfigSource::BuiltIn)
                }
            };

        if let Some(url) = &opts.base_url {
            config.base_url = url.clone();
        }
        if let Some(model) = &opts.model {
            config.model = Some(model.clone());
        }
        if let Some(mode) = opts.execution_mode {
            config.execution_mode = mode;
        }
        if let Some(sandbox_mode) = opts.actor_sandbox_mode {
            config.sandbox.mode = sandbox_mode;
        }
        if opts.allow_private_network {
            config.network_policy = NetworkPolicy::Private;
        }
        if opts.no_tools {
            config.tools.enabled = false;
        }
        if opts.no_stream {
            config.stream = false;
        }
        config.normalize();
        validate_config(&config)?;

        let explicit_prompt_path = opts
            .system_prompt_path
            .clone()
            .or_else(|| config.system_prompt_path.clone());
        let (system_prompt_path, explicit_prompt) = match explicit_prompt_path {
            Some(p) => (p, true),
            None => (xdg.system_prompt_file(), false),
        };

        let (system_prompt, system_prompt_source) =
            match read_bounded_regular_file(&system_prompt_path, MAX_CONFIG_FILE_BYTES)? {
                Some(raw) => (
                    raw.trim().to_string(),
                    ConfigSource::File(system_prompt_path.clone()),
                ),
                None => {
                    if explicit_prompt {
                        return Err(ConfigError::NotFound {
                            path: system_prompt_path,
                        });
                    }
                    (DEFAULT_SYSTEM_PROMPT.to_string(), ConfigSource::BuiltIn)
                }
            };

        let workspace = match &opts.workspace {
            Some(ws) => ws.clone(),
            None => std::env::current_dir().map_err(|e| ConfigError::Io {
                path: None,
                detail: format!("failed to determine current directory: {e}"),
            })?,
        };

        Ok(Self {
            config,
            source,
            config_path,
            system_prompt_source,
            system_prompt_path,
            system_prompt,
            xdg,
            workspace,
        })
    }

    /// Construct the single-source-of-truth [`ActorSandboxPolicy`] from merged trusted config.
    #[must_use]
    pub fn effective_actor_sandbox_policy(&self) -> ActorSandboxPolicy {
        ActorSandboxPolicy {
            mode: self.config.sandbox.mode,
            read_allow: self.config.effective_read_allow(),
            rw_allow: self.config.sandbox.rw_allow.clone(),
            env_allow: self.config.sandbox.env_allow.clone(),
            ro_workspace_mounts: self.config.sandbox.ro_workspace_mounts.clone(),
            max_command_timeout_secs: self.config.sandbox.max_command_timeout_secs,
            cargo_home: None,
        }
    }
}

pub fn init_config(xdg: &XdgDirs, force: bool) -> Result<InitReport, ConfigError> {
    write_starter_config(&xdg.config_dir, force)
}

pub fn write_starter_config(config_dir: &Path, force: bool) -> Result<InitReport, ConfigError> {
    let dir_fd = ensure_secure_dir_0700(config_dir).map_err(map_store_err)?;
    let config_path = config_dir.join("config.toml");
    let system_prompt_path = config_dir.join("system.md");
    let system_content = format!("{DEFAULT_SYSTEM_PROMPT}\n");

    let cfg_exists = check_existing_regular_target(&dir_fd, "config.toml", &config_path)?;
    let sys_exists = check_existing_regular_target(&dir_fd, "system.md", &system_prompt_path)?;
    let any_exists = cfg_exists || sys_exists;

    if !force && any_exists {
        let existing = if cfg_exists {
            config_path
        } else {
            system_prompt_path
        };
        return Err(ConfigError::AlreadyExists { path: existing });
    }

    if !force {
        write_excl_0600(
            &dir_fd,
            "config.toml",
            &config_path,
            STARTER_CONFIG_TOML.as_bytes(),
        )?;
        if let Err(err) = write_excl_0600(
            &dir_fd,
            "system.md",
            &system_prompt_path,
            system_content.as_bytes(),
        ) {
            let _ = unlinkat(&dir_fd, "config.toml", AtFlags::empty());
            return Err(err);
        }
        fsync(&dir_fd).map_err(|e| io_err_from_errno(config_dir, e))?;
        return Ok(InitReport {
            config_path,
            system_prompt_path,
            overwrote: false,
        });
    }

    write_atomic_0600(
        &dir_fd,
        config_dir,
        "config.toml",
        ".len-init",
        STARTER_CONFIG_TOML.as_bytes(),
    )
    .map_err(map_store_err)?;
    write_atomic_0600(
        &dir_fd,
        config_dir,
        "system.md",
        ".len-init",
        system_content.as_bytes(),
    )
    .map_err(map_store_err)?;

    Ok(InitReport {
        config_path,
        system_prompt_path,
        overwrote: any_exists,
    })
}

fn map_store_err(err: StoreError) -> ConfigError {
    match err {
        StoreError::InvalidPath { detail, .. } => ConfigError::Validation { detail },
        StoreError::NotFound { path } => ConfigError::NotFound { path },
        StoreError::FileTooLarge { path, size, limit } => {
            ConfigError::FileTooLarge { path, size, limit }
        }
        StoreError::InvalidFileType { path, detail } => {
            ConfigError::InvalidFileType { path, detail }
        }
        StoreError::PermissionError { path, detail } => {
            ConfigError::PermissionError { path, detail }
        }
        StoreError::AlreadyExists { path } => ConfigError::AlreadyExists { path },
        StoreError::Io { path, detail } => ConfigError::Io { path, detail },
        other => ConfigError::Io {
            path: None,
            detail: other.to_string(),
        },
    }
}

fn io_err_from_errno(path: &Path, err: Errno) -> ConfigError {
    ConfigError::Io {
        path: Some(path.to_path_buf()),
        detail: std::io::Error::from_raw_os_error(err.raw_os_error()).to_string(),
    }
}

fn check_existing_regular_target(
    dir_fd: &impl AsFd,
    leaf: &str,
    full_path: &Path,
) -> Result<bool, ConfigError> {
    match statat(dir_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
                return Err(ConfigError::InvalidFileType {
                    path: full_path.to_path_buf(),
                    detail: "existing target is not a regular file (symlink or directory refused)"
                        .to_string(),
                });
            }
            if st.st_uid != getuid().as_raw() {
                return Err(ConfigError::PermissionError {
                    path: full_path.to_path_buf(),
                    detail: "existing target is not owned by current user".to_string(),
                });
            }
            Ok(true)
        }
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(io_err_from_errno(full_path, e)),
    }
}

fn write_excl_0600(
    dir_fd: &impl AsFd,
    leaf: &str,
    full_path: &Path,
    bytes: &[u8],
) -> Result<(), ConfigError> {
    let fd = open_secure_file_0600(
        dir_fd,
        leaf,
        full_path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
    )
    .map_err(map_store_err)?;
    write_all_fd(&fd, full_path, bytes).map_err(map_store_err)?;
    fdatasync(&fd).map_err(|e| io_err_from_errno(full_path, e))
}

/// Strictly read-only bounded file read using `O_NOFOLLOW` + `O_NONBLOCK` + `fstat(RegularFile)`.
///
/// Checks `st_size` before reading and enforces `max_bytes` during streaming read so a large
/// or growing file cannot trigger unbounded allocation.
fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> Result<Option<String>, ConfigError> {
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(ConfigError::Validation {
            detail: format!(
                "configuration file path '{}' must be an absolute path without NUL bytes",
                path.display()
            ),
        });
    }
    for comp in path.components() {
        if matches!(
            comp,
            std::path::Component::ParentDir | std::path::Component::CurDir
        ) {
            return Err(ConfigError::Validation {
                detail: format!(
                    "configuration file path '{}' must not contain '.' or '..' segments",
                    path.display()
                ),
            });
        }
    }
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(ConfigError::Validation {
            detail: format!(
                "configuration file path '{}' must have a parent directory",
                path.display()
            ),
        });
    };
    let Some(leaf) = path.file_name().filter(|s| !s.is_empty()) else {
        return Err(ConfigError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected a regular file path, not a directory".to_string(),
        });
    };

    let Some(dir_fd) = open_existing_dir_checked(parent, false).map_err(map_store_err)? else {
        return Ok(None);
    };

    let fd = match openat(
        &dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(ConfigError::InvalidFileType {
                path: path.to_path_buf(),
                detail: "symbolic links are rejected (O_NOFOLLOW)".to_string(),
            });
        }
        Err(Errno::ISDIR) => {
            return Err(ConfigError::InvalidFileType {
                path: path.to_path_buf(),
                detail: "expected a regular file, found directory".to_string(),
            });
        }
        Err(Errno::NXIO) => {
            return Err(ConfigError::InvalidFileType {
                path: path.to_path_buf(),
                detail: "expected a regular file, found special file".to_string(),
            });
        }
        Err(e) => return Err(io_err_from_errno(path, e)),
    };

    let st = fstat(&fd).map_err(|e| io_err_from_errno(path, e))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
        return Err(ConfigError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected a regular file".to_string(),
        });
    }
    let uid = getuid().as_raw();
    if st.st_uid != uid && st.st_uid != 0 {
        return Err(ConfigError::PermissionError {
            path: path.to_path_buf(),
            detail: "configuration file is not owned by current user or root".to_string(),
        });
    }
    if (st.st_mode & 0o002) != 0 || (st.st_uid == 0 && uid != 0 && (st.st_mode & 0o022) != 0) {
        return Err(ConfigError::PermissionError {
            path: path.to_path_buf(),
            detail: format!(
                "configuration file has unsafe permissions ({:#o})",
                st.st_mode & 0o777
            ),
        });
    }

    let out = read_fd_bounded(&fd, path, max_bytes).map_err(map_store_err)?;
    let text = String::from_utf8(out).map_err(|e| ConfigError::Validation {
        detail: format!("file {} is not valid UTF-8: {e}", path.display()),
    })?;
    Ok(Some(text))
}

pub fn validate_config(cfg: &AppConfig) -> Result<(), ConfigError> {
    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::Validation {
            detail: format!(
                "unsupported schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
                cfg.schema_version
            ),
        });
    }

    validate_base_url(&cfg.base_url, cfg.network_policy)?;

    for path in &cfg.actor_read_allow {
        validate_actor_allow_entry(path).map_err(|detail| ConfigError::Validation {
            detail: format!("actor_read_allow: {detail}"),
        })?;
    }

    validate_sandbox_config(&cfg.sandbox)?;
    validate_provider_section(&cfg.provider)?;
    validate_generation_config(&cfg.generation)?;
    validate_context_config(&cfg.context)?;
    validate_tools_config(&cfg.tools, &cfg.sandbox)?;
    Ok(())
}

fn validate_ro_workspace_mount_entry(raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') {
        return Err(ConfigError::Validation {
            detail: format!(
                "sandbox.ro_workspace_mounts entry `{raw}` must be a non-empty relative path"
            ),
        });
    }
    let rel = normalize_rel_path(raw).map_err(|e| ConfigError::Validation {
        detail: format!("sandbox.ro_workspace_mounts entry `{raw}` is invalid: {e}"),
    })?;
    if rel.is_empty()
        || rel == "."
        || rel == CONFIG_FILE
        || matches_prefix(&rel, CONFIG_FILE)
        || rel
            .split('/')
            .any(|seg| seg == STORE_DIR || seg == "." || seg == "..")
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "sandbox.ro_workspace_mounts entry `{raw}` is forbidden (`{CONFIG_FILE}` / `{STORE_DIR}` / traversal disallowed)"
            ),
        });
    }
    Ok(())
}

fn validate_sandbox_config(sandbox: &SandboxConfig) -> Result<(), ConfigError> {
    for path in &sandbox.read_allow {
        validate_actor_allow_entry(path).map_err(|detail| ConfigError::Validation {
            detail: format!("sandbox.read_allow: {detail}"),
        })?;
    }
    for path in &sandbox.rw_allow {
        validate_actor_allow_entry(path).map_err(|detail| ConfigError::Validation {
            detail: format!("sandbox.rw_allow: {detail}"),
        })?;
    }
    for name in &sandbox.env_allow {
        if !is_valid_posix_env_name(name) {
            return Err(ConfigError::Validation {
                detail: format!(
                    "sandbox.env_allow entry `{name}` must be a valid ASCII POSIX env name `[A-Za-z_][A-Za-z0-9_]*`"
                ),
            });
        }
        if is_denied_actor_env_key(name) {
            return Err(ConfigError::Validation {
                detail: format!(
                    "sandbox.env_allow entry `{name}` is forbidden by credential deny-list"
                ),
            });
        }
    }
    for mount in &sandbox.ro_workspace_mounts {
        validate_ro_workspace_mount_entry(mount)?;
    }
    if sandbox.max_command_timeout_secs < 1
        || sandbox.max_command_timeout_secs > ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "sandbox.max_command_timeout_secs must be in 1..={ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS} (got {})",
                sandbox.max_command_timeout_secs
            ),
        });
    }
    Ok(())
}

fn validate_provider_section(provider: &ProviderSection) -> Result<(), ConfigError> {
    if provider.connect_timeout_secs < MIN_PROVIDER_CONNECT_TIMEOUT_SECS
        || provider.connect_timeout_secs > MAX_PROVIDER_CONNECT_TIMEOUT_SECS
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "provider.connect_timeout_secs must be in {MIN_PROVIDER_CONNECT_TIMEOUT_SECS}..={MAX_PROVIDER_CONNECT_TIMEOUT_SECS} (got {})",
                provider.connect_timeout_secs
            ),
        });
    }
    if provider.first_event_timeout_secs < MIN_PROVIDER_EVENT_TIMEOUT_SECS
        || provider.first_event_timeout_secs > MAX_PROVIDER_EVENT_TIMEOUT_SECS
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "provider.first_event_timeout_secs must be in {MIN_PROVIDER_EVENT_TIMEOUT_SECS}..={MAX_PROVIDER_EVENT_TIMEOUT_SECS} (got {})",
                provider.first_event_timeout_secs
            ),
        });
    }
    if provider.stream_idle_timeout_secs < MIN_PROVIDER_EVENT_TIMEOUT_SECS
        || provider.stream_idle_timeout_secs > MAX_PROVIDER_EVENT_TIMEOUT_SECS
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "provider.stream_idle_timeout_secs must be in {MIN_PROVIDER_EVENT_TIMEOUT_SECS}..={MAX_PROVIDER_EVENT_TIMEOUT_SECS} (got {})",
                provider.stream_idle_timeout_secs
            ),
        });
    }
    Ok(())
}

fn validate_generation_config(generation: &GenerationConfig) -> Result<(), ConfigError> {
    if let Some(t) = generation.temperature
        && (!t.is_finite() || t < 0.0)
    {
        return Err(ConfigError::Validation {
            detail: format!("generation.temperature must be finite and >= 0.0 (got {t})"),
        });
    }
    if let Some(p) = generation.top_p
        && (!p.is_finite() || p <= 0.0 || p > 1.0)
    {
        return Err(ConfigError::Validation {
            detail: format!("generation.top_p must be in (0.0, 1.0] (got {p})"),
        });
    }
    if let Some(k) = generation.top_k
        && k < -1
    {
        return Err(ConfigError::Validation {
            detail: format!("generation.top_k must be >= -1 (got {k})"),
        });
    }
    if let Some(mp) = generation.min_p
        && (!mp.is_finite() || !(0.0..=1.0).contains(&mp))
    {
        return Err(ConfigError::Validation {
            detail: format!("generation.min_p must be in [0.0, 1.0] (got {mp})"),
        });
    }
    if let Some(rp) = generation.repetition_penalty
        && (!rp.is_finite() || rp <= 0.0)
    {
        return Err(ConfigError::Validation {
            detail: format!("generation.repetition_penalty must be > 0.0 (got {rp})"),
        });
    }
    for (name, val) in [
        ("generation.presence_penalty", generation.presence_penalty),
        ("generation.frequency_penalty", generation.frequency_penalty),
    ] {
        if let Some(v) = val
            && !v.is_finite()
        {
            return Err(ConfigError::Validation {
                detail: format!("{name} must be finite (got {v})"),
            });
        }
    }
    if let Some(eff) = &generation.reasoning_effort {
        let lower = eff.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "off" | "low" | "medium" | "high" | "xhigh") {
            return Err(ConfigError::Validation {
                detail: format!(
                    "generation.reasoning_effort must be off, low, medium, high, or xhigh (got '{eff}')"
                ),
            });
        }
    }
    generation.validated_extra_body()?;
    Ok(())
}

fn validate_context_config(context: &ContextConfig) -> Result<(), ConfigError> {
    if context.fallback_max_context < 256 {
        return Err(ConfigError::Validation {
            detail: format!(
                "context.fallback_max_context must be >= 256 (got {})",
                context.fallback_max_context
            ),
        });
    }
    if !(1..=99).contains(&context.compact_high_watermark_pct) {
        return Err(ConfigError::Validation {
            detail: format!(
                "context.compact_high_watermark_pct must be in 1..=99 (got {})",
                context.compact_high_watermark_pct
            ),
        });
    }
    if context.compact_low_watermark_pct == 0
        || context.compact_low_watermark_pct > context.compact_high_watermark_pct
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "context.compact_low_watermark_pct ({}) must be in 1..={}",
                context.compact_low_watermark_pct, context.compact_high_watermark_pct
            ),
        });
    }
    Ok(())
}

fn validate_tools_config(tools: &ToolsConfig, sandbox: &SandboxConfig) -> Result<(), ConfigError> {
    for (name, val, min, max) in [
        ("tools.max_rounds", tools.max_rounds, 1, MAX_ROUNDS_CEILING),
        (
            "tools.max_tool_calls_per_round",
            tools.max_tool_calls_per_round,
            1,
            MAX_TOOL_CALLS_PER_ROUND,
        ),
        (
            "tools.max_tool_calls_per_turn",
            tools.max_tool_calls_per_turn,
            tools.max_tool_calls_per_round,
            MAX_TOOL_CALLS_PER_TURN_CEILING,
        ),
        (
            "tools.max_read_bytes",
            tools.max_read_bytes,
            256,
            MAX_CONFIG_FILE_BYTES,
        ),
        ("tools.max_dir_entries", tools.max_dir_entries, 1, 2000),
        (
            "tools.max_search_matches",
            tools.max_search_matches,
            1,
            1000,
        ),
    ] {
        if val < min || val > max {
            return Err(ConfigError::Validation {
                detail: format!("{name} must be in {min}..={max} (got {val})"),
            });
        }
    }
    if tools.default_command_timeout_secs < 1
        || tools.default_command_timeout_secs > sandbox.max_command_timeout_secs
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "tools.default_command_timeout_secs must be in 1..={} (got {})",
                sandbox.max_command_timeout_secs, tools.default_command_timeout_secs
            ),
        });
    }
    Ok(())
}

pub fn validate_base_url(raw: &str, policy: NetworkPolicy) -> Result<Url, ConfigError> {
    let raw_trimmed = raw.trim();
    if raw_trimmed.is_empty() {
        return Err(ConfigError::Validation {
            detail: "base_url must not be empty".to_string(),
        });
    }

    if let Some(rest) = raw_trimmed.strip_prefix("unix://") {
        let sock = rest.trim();
        if sock.is_empty() || sock.contains('\0') {
            return Err(ConfigError::Validation {
                detail: format!("unix base_url '{raw}' is missing socket path"),
            });
        }
        return Url::parse(raw_trimmed).map_err(|e| ConfigError::Validation {
            detail: format!("invalid base_url '{raw}': {e}"),
        });
    }

    if let Some(rest) = raw_trimmed.strip_prefix("http+unix://") {
        let encoded_sock = match rest.find(['/', '?', '#']) {
            Some(idx) => &rest[..idx],
            None => rest,
        };
        if encoded_sock.is_empty() || encoded_sock.contains('\0') {
            return Err(ConfigError::Validation {
                detail: format!("http+unix base_url '{raw}' is missing socket authority"),
            });
        }
        let parsed = Url::parse(raw_trimmed).map_err(|e| ConfigError::Validation {
            detail: format!("invalid base_url '{raw}': {e}"),
        })?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(ConfigError::Validation {
                detail: format!(
                    "base_url '{raw}' must not contain credentials, query, or fragment"
                ),
            });
        }
        return Ok(parsed);
    }

    let parsed = Url::parse(raw_trimmed).map_err(|e| ConfigError::Validation {
        detail: format!("invalid base_url '{raw}': {e}"),
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConfigError::Validation {
            detail: format!("embedded credentials in base_url '{raw}' are forbidden"),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::Validation {
            detail: format!("base_url '{raw}' must not contain query parameters or fragments"),
        });
    }

    match parsed.scheme() {
        "http" => {}
        "https" => {
            if !cfg!(feature = "tls") {
                return Err(ConfigError::Validation {
                    detail: "https base_url requires building with the optional 'tls' feature"
                        .to_string(),
                });
            }
        }
        other => {
            return Err(ConfigError::Validation {
                detail: format!(
                    "unsupported base_url scheme '{other}' (expected http, https, unix, or http+unix)"
                ),
            });
        }
    }

    let host = parsed.host_str().ok_or_else(|| ConfigError::Validation {
        detail: format!("base_url '{raw}' is missing a host"),
    })?;
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !is_ip_permitted_by_policy(ip, policy) {
            return Err(ConfigError::Validation {
                detail: format!(
                    "base_url host '{host}' is refused under network_policy '{}'",
                    policy.as_str()
                ),
            });
        }
    } else if policy == NetworkPolicy::Loopback
        && !crate::provider::network::is_localhost_domain(host)
    {
        return Err(ConfigError::Validation {
            detail: format!(
                "non-loopback hostname '{host}' is refused under network_policy 'loopback'"
            ),
        });
    }

    Ok(parsed)
}

fn is_ip_permitted_by_policy(ip: IpAddr, policy: NetworkPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_permitted(v4, policy),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ipv4_permitted(mapped, policy);
            }
            match policy {
                NetworkPolicy::Loopback => v6.is_loopback(),
                NetworkPolicy::Private => {
                    v6.is_loopback() || is_ipv6_ula(v6) || is_ipv6_link_local(v6)
                }
            }
        }
    }
}

const fn is_ipv4_permitted(v4: Ipv4Addr, policy: NetworkPolicy) -> bool {
    match policy {
        NetworkPolicy::Loopback => v4.is_loopback(),
        NetworkPolicy::Private => v4.is_loopback() || v4.is_private() || is_ipv4_rfc6598(v4),
    }
}

const fn is_ipv4_rfc6598(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0b1100_0000) == 64
}

const fn is_ipv6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

const fn is_ipv6_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn env_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: BTreeMap<&str, &str> = pairs.iter().copied().collect();
        move |key: &str| map.get(key).map(|v| (*v).to_string())
    }

    #[test]
    fn xdg_dirs_ignore_empty_and_relative_vars_falling_back_to_home() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let abs_cache = tmp.path().join("custom_cache");

        let xdg = XdgDirs::resolve_with_env(env_from(&[
            ("HOME", home.to_str().unwrap()),
            ("XDG_CONFIG_HOME", ""),
            ("XDG_DATA_HOME", "relative/data"),
            ("XDG_CACHE_HOME", abs_cache.to_str().unwrap()),
            ("XDG_STATE_HOME", "  "),
        ]))
        .expect("valid HOME fallback should succeed");

        assert_eq!(xdg.config_dir, home.join(".config").join("len"));
        assert_eq!(xdg.data_dir, home.join(".local").join("share").join("len"));
        assert_eq!(xdg.cache_dir, abs_cache.join("len"));
        assert_eq!(xdg.state_dir, home.join(".local").join("state").join("len"));
        let store_paths = xdg.to_store_paths();
        assert_eq!(store_paths.data_dir, xdg.data_dir);
        assert_eq!(store_paths.cache_dir, xdg.cache_dir);
        assert_eq!(store_paths.state_dir, xdg.state_dir);
    }

    #[test]
    fn load_without_config_is_strictly_read_only_and_uses_generic_defaults() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let workspace = tmp.path().join("ws");
        std::fs::create_dir_all(&workspace).unwrap();

        let runtime = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(workspace.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .expect("load without config file should succeed from compiled-in defaults");

        assert_eq!(runtime.source, ConfigSource::BuiltIn);
        assert_eq!(runtime.config.schema_version, 1);
        assert_eq!(runtime.config.base_url, "http://127.0.0.1:8080/v1");
        assert_eq!(runtime.config.model, None);
        assert_eq!(
            runtime.config.network_policy,
            len_core::NetworkPolicy::Loopback
        );
        assert!(runtime.config.actor_read_allow.is_empty());
        assert_eq!(runtime.system_prompt, len_core::DEFAULT_SYSTEM_PROMPT);
        assert!(!home.exists(), "load must never create $HOME or XDG dirs");
    }

    #[test]
    fn load_validates_schema_version_unknown_fields_and_url_policy() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let cfg_dir = home.join(".config").join("len");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        // Unknown top-level key rejected
        std::fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\nunknown_key = true\n",
        )
        .unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::TomlParse { .. }));

        // Unknown nested key rejected
        std::fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\n[tools]\nbogus = 1\n",
        )
        .unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::TomlParse { .. }));

        // Unsupported schema_version rejected
        std::fs::write(cfg_dir.join("config.toml"), "schema_version = 2\n").unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Validation { .. }));

        // Public IP rejected even under private policy
        std::fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\nnetwork_policy = \"private\"\nbase_url = \"http://8.8.8.8:8080/v1\"\n",
        )
        .unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Validation { .. }));

        // Private IP rejected under loopback policy, allowed under private policy
        std::fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\nnetwork_policy = \"loopback\"\nbase_url = \"http://192.168.1.50:8080/v1\"\n",
        )
        .unwrap();
        assert!(
            RuntimeConfig::load_with_env(
                &ConfigLoadOptions {
                    workspace: Some(ws.clone()),
                    ..Default::default()
                },
                env_from(&[("HOME", home.to_str().unwrap())]),
            )
            .is_err()
        );

        std::fs::write(
            cfg_dir.join("config.toml"),
            "schema_version = 1\nnetwork_policy = \"private\"\nbase_url = \"http://192.168.1.50:8080/v1\"\nactor_read_allow = [\"/usr/bin\"]\n",
        )
        .unwrap();
        let loaded = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .expect("private IP should pass under private policy");
        assert!(matches!(loaded.source, ConfigSource::File(_)));
        assert_eq!(
            loaded.config.actor_read_allow,
            vec![PathBuf::from("/usr/bin")]
        );
    }

    #[test]
    fn load_enforces_one_mib_cap_o_nofollow_and_regular_file_checks() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let cfg_dir = home.join(".config").join("len");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        // > 1 MiB config file fails closed
        let oversized = vec![b'#'; len_core::MAX_CONFIG_FILE_BYTES + 1];
        std::fs::write(cfg_dir.join("config.toml"), oversized).unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::FileTooLarge { .. }));

        // Valid config + > 1 MiB system.md fails closed
        std::fs::write(cfg_dir.join("config.toml"), "schema_version = 1\n").unwrap();
        let oversized_prompt = vec![b'a'; len_core::MAX_CONFIG_FILE_BYTES + 1];
        std::fs::write(cfg_dir.join("system.md"), oversized_prompt).unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::FileTooLarge { .. }));

        // Symlinked config.toml fails closed via O_NOFOLLOW
        std::fs::remove_file(cfg_dir.join("system.md")).unwrap();
        std::fs::remove_file(cfg_dir.join("config.toml")).unwrap();
        let target = tmp.path().join("real.toml");
        std::fs::write(&target, "schema_version = 1\n").unwrap();
        symlink(&target, cfg_dir.join("config.toml")).unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidFileType { .. } | ConfigError::Io { .. }
        ));

        // Directory masquerading as config.toml fails closed
        std::fs::remove_file(cfg_dir.join("config.toml")).unwrap();
        std::fs::create_dir(cfg_dir.join("config.toml")).unwrap();
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidFileType { .. }));

        // Missing explicit config path fails closed
        let err = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                config_path: Some(tmp.path().join("nonexistent.toml")),
                workspace: Some(ws),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::NotFound { .. }));
    }

    #[test]
    fn app_config_projects_all_fields_onto_core_policy() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let cfg_dir = home.join(".config").join("len");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        std::fs::write(
            cfg_dir.join("config.toml"),
            r#"
schema_version = 1
base_url = "http://127.0.0.1:9000/v1"
model = "local-coder"
network_policy = "private"
execution_mode = "shadow"

[generation]
max_tokens = 2048
think_mode = "prefilled"
reasoning_history = "preserve_all"

[context]
fallback_max_context = 65536
reserve_tokens = 2048
auto_compact = false
compact_high_watermark_pct = 80
compact_low_watermark_pct = 50

[tools]
enabled = false
max_rounds = 12
max_tool_calls_per_round = 8
max_tool_calls_per_turn = 16
"#,
        )
        .unwrap();
        std::fs::write(cfg_dir.join("system.md"), "Custom local prompt.\n").unwrap();

        let runtime = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap();

        let policy = runtime.to_core_policy(len_core::WorkspaceState::Governed);
        assert_eq!(policy.system_prompt, "Custom local prompt.");
        assert_eq!(policy.model, "local-coder");
        assert_eq!(policy.execution_mode, len_core::ExecutionMode::Shadow);
        assert_eq!(policy.network_policy, len_core::NetworkPolicy::Private);
        assert_eq!(
            policy.reasoning_history,
            len_core::ReasoningHistoryPolicy::PreserveAll
        );
        assert_eq!(policy.think_mode, len_core::ThinkMode::Prefilled);
        assert_eq!(policy.workspace_state, len_core::WorkspaceState::Governed);
        assert!(!policy.tools_enabled);
        assert_eq!(policy.max_context, 65_536);
        assert_eq!(policy.reserve_tokens, 2048);
        assert_eq!(policy.desired_max_tokens, Some(2048));
        assert_eq!(policy.max_rounds, 12);
        assert_eq!(policy.max_tool_calls_per_round, 8);
        assert_eq!(policy.max_tool_calls_per_turn, 16);
        assert_eq!(policy.compact_high_watermark_pct, 80);
        assert_eq!(policy.compact_low_watermark_pct, 50);
        assert!(!policy.auto_compact);
        assert!(policy.disabled_fields.is_empty());
    }

    #[test]
    fn init_config_creates_0700_0600_files_enforces_excl_and_supports_force_overwrite() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let xdg = XdgDirs::resolve_with_env(env_from(&[("HOME", home.to_str().unwrap())])).unwrap();

        let report = init_config(&xdg, false).expect("fresh init_config must succeed");
        assert_eq!(report.config_path, xdg.config_file());
        assert_eq!(report.system_prompt_path, xdg.system_prompt_file());
        assert!(!report.overwrote);

        let dir_mode = std::fs::metadata(&xdg.config_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let cfg_mode = std::fs::metadata(&report.config_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let sys_mode = std::fs::metadata(&report.system_prompt_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(cfg_mode, 0o600);
        assert_eq!(sys_mode, 0o600);

        // Written starter config must parse and validate cleanly and load back via RuntimeConfig
        let starter_raw = std::fs::read_to_string(&report.config_path).unwrap();
        assert!(starter_raw.contains("schema_version = 1"));
        assert!(starter_raw.contains("base_url = \"http://127.0.0.1:8080/v1\""));
        assert!(starter_raw.contains("# model = \"\""));
        assert!(starter_raw.contains("network_policy = \"loopback\""));
        let parsed = AppConfig::from_toml_str(&starter_raw, &report.config_path).unwrap();
        assert_eq!(parsed, AppConfig::default());
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.model, None);
        assert_eq!(parsed.generation.max_tokens, Some(8192));
        assert_eq!(parsed.tools.max_rounds, 16);
        assert_eq!(parsed.tools.default_command_timeout_secs, 120);

        // Second init without force must fail and preserve existing customized contents
        std::fs::write(
            &report.config_path,
            "schema_version = 1\nmodel = \"keep-me\"\n",
        )
        .unwrap();
        let err = init_config(&xdg, false).unwrap_err();
        assert!(matches!(err, ConfigError::AlreadyExists { .. }));
        assert!(
            std::fs::read_to_string(&report.config_path)
                .unwrap()
                .contains("keep-me")
        );

        // Force overwrite replaces atomically while preserving 0600 mode
        let forced = init_config(&xdg, true).expect("force init_config must overwrite");
        assert!(forced.overwrote);
        let cfg_mode_after = std::fs::metadata(&forced.config_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cfg_mode_after, 0o600);
        assert!(
            !std::fs::read_to_string(&forced.config_path)
                .unwrap()
                .contains("keep-me")
        );

        // Force overwrite must refuse symlinked config.toml target
        std::fs::remove_file(&forced.config_path).unwrap();
        let decoy = tmp.path().join("decoy.toml");
        std::fs::write(&decoy, "unchanged").unwrap();
        symlink(&decoy, &forced.config_path).unwrap();
        let err = init_config(&xdg, true).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidFileType { .. }));
        assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "unchanged");
    }

    #[test]
    fn len_config_env_empty_model_normalization_and_standalone_system_md() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let cfg_dir = home.join(".config").join("len");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        // Standalone system.md without config.toml loads file prompt + built-in config
        std::fs::write(cfg_dir.join("system.md"), "Standalone prompt").unwrap();
        let rt = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap();
        assert_eq!(rt.source, ConfigSource::BuiltIn);
        assert!(matches!(rt.system_prompt_source, ConfigSource::File(_)));
        assert_eq!(rt.system_prompt, "Standalone prompt");

        // LEN_CONFIG points to custom file with model = "" -> normalized to None
        let custom_cfg = tmp.path().join("custom.toml");
        std::fs::write(&custom_cfg, "schema_version = 1\nmodel = \"  \"\n").unwrap();
        let rt2 = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws),
                ..Default::default()
            },
            env_from(&[
                ("HOME", home.to_str().unwrap()),
                ("LEN_CONFIG", custom_cfg.to_str().unwrap()),
            ]),
        )
        .unwrap();
        assert_eq!(rt2.source, ConfigSource::File(custom_cfg));
        assert_eq!(rt2.config.model, None);
    }

    #[test]
    fn validation_rejects_unset_home_invalid_sampling_and_unsafe_init_dir_mode() {
        use std::os::unix::fs::PermissionsExt;

        let err = XdgDirs::resolve_with_env(env_from(&[("HOME", "relative/home")])).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidEnvPath { var: "HOME", .. }
        ));

        let tmp = TempDir::new().unwrap();
        for bad_toml in [
            "schema_version = 1\n[generation]\ntop_p = 1.5\n",
            "schema_version = 1\n[generation]\nreasoning_effort = \"ultra\"\n",
            "schema_version = 1\nactor_read_allow = [\"relative/toolchain\"]\n",
            "schema_version = 1\n[context]\ncompact_low_watermark_pct = 90\n",
            "schema_version = 1\n[tools]\nmax_rounds = 0\n",
            "schema_version = 1\n[tools]\ndefault_command_timeout_secs = 0\n",
            "schema_version = 1\n[tools]\ndefault_command_timeout_secs = 601\n",
        ] {
            let err = AppConfig::from_toml_str(bad_toml, Path::new("/tmp/test.toml")).unwrap_err();
            assert!(matches!(err, ConfigError::Validation { .. }));
        }

        // Unsafe 0755 config_dir rejected by init_config
        let unsafe_dir = tmp.path().join("unsafe_cfg");
        std::fs::create_dir_all(&unsafe_dir).unwrap();
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = write_starter_config(&unsafe_dir, false).unwrap_err();
        assert!(matches!(err, ConfigError::PermissionError { .. }));

        // CLI allow_private_network + base_url override succeeds
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let rt = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws),
                base_url: Some("http://10.0.0.5:8080/v1".to_string()),
                allow_private_network: true,
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap();
        assert_eq!(rt.config.network_policy, NetworkPolicy::Private);
        assert_eq!(rt.config.base_url, "http://10.0.0.5:8080/v1");
    }

    #[test]
    fn validate_base_url_rejects_empty_unix_and_mentions_http_unix() {
        for bad in ["unix://", "http+unix://", "http+unix:///tmp/len.sock"] {
            let err = validate_base_url(bad, NetworkPolicy::Loopback).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation { .. }),
                "expected Validation error for '{bad}', got {err:?}"
            );
        }

        assert!(
            validate_base_url("  http://sub.localhost:8080/v1 ", NetworkPolicy::Loopback).is_ok()
        );
        assert!(validate_base_url("http://localhost.:8080/v1", NetworkPolicy::Loopback).is_ok());
        for bad_http in [
            "http://user:pass@127.0.0.1:8080/v1",
            "http://127.0.0.1:8080/v1?q=1",
            "http://127.0.0.1:8080/v1#frag",
        ] {
            assert!(
                matches!(
                    validate_base_url(bad_http, NetworkPolicy::Loopback).unwrap_err(),
                    ConfigError::Validation { .. }
                ),
                "expected rejection for '{bad_http}'"
            );
        }

        let tilde_ok = AppConfig::from_toml_str(
            "schema_version = 1\nactor_read_allow = [\"~/.cargo/bin\"]\n",
            Path::new("/tmp/test.toml"),
        );
        assert!(tilde_ok.is_ok(), "tilde actor_read_allow must succeed");
        let parent_bad = AppConfig::from_toml_str(
            "schema_version = 1\nactor_read_allow = [\"/usr/../etc\", \"~/../.ssh\"]\n",
            Path::new("/tmp/test.toml"),
        );
        assert!(matches!(
            parent_bad.unwrap_err(),
            ConfigError::Validation { .. }
        ));

        assert!(validate_base_url("unix:///tmp/len.sock", NetworkPolicy::Loopback).is_ok());
        assert!(
            validate_base_url("http+unix://%2Ftmp%2Flen.sock", NetworkPolicy::Loopback).is_ok()
        );

        let scheme_err =
            validate_base_url("ftp://127.0.0.1/file", NetworkPolicy::Loopback).unwrap_err();
        let msg = scheme_err.to_string();
        assert!(
            msg.contains("http+unix"),
            "scheme error should mention http+unix, got: {msg}"
        );
    }

    #[test]
    fn init_config_rejects_parent_dir_and_non_sticky_world_writable_ancestor_while_allowing_0755_parent()
     {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();

        let parent_dir_path = tmp.path().join("sub").join("..").join("cfg");
        let err = write_starter_config(&parent_dir_path, false).unwrap_err();
        assert!(matches!(err, ConfigError::Validation { .. }));

        let world_parent = tmp.path().join("world_parent");
        std::fs::create_dir(&world_parent).unwrap();
        std::fs::set_permissions(&world_parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = write_starter_config(&world_parent.join("len"), false).unwrap_err();
        assert!(
            matches!(err, ConfigError::PermissionError { .. }),
            "non-sticky 0777 ancestor must fail closed, got {err:?}"
        );

        let sticky_parent = tmp.path().join("sticky_parent");
        std::fs::create_dir(&sticky_parent).unwrap();
        std::fs::set_permissions(&sticky_parent, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let ok_parent = sticky_parent.join("user_parent");
        std::fs::create_dir(&ok_parent).unwrap();
        std::fs::set_permissions(&ok_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let rep = write_starter_config(&ok_parent.join("len"), false)
            .expect("0755 user-owned parent under 1777 sticky parent must succeed");
        assert!(rep.config_path.exists());
    }

    #[test]
    fn load_rejects_symlinked_and_world_writable_config_ancestors_without_creating_missing_parent()
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let real_cfg_dir = tmp.path().join("real_cfg");
        std::fs::create_dir_all(&real_cfg_dir).unwrap();
        std::fs::write(real_cfg_dir.join("config.toml"), "schema_version = 1\n").unwrap();

        // Symlinked config parent directory for default XDG config_dir must be rejected
        let home_sym = tmp.path().join("home_sym");
        std::fs::create_dir_all(home_sym.join(".config")).unwrap();
        symlink(&real_cfg_dir, home_sym.join(".config").join("len")).unwrap();
        let err_sym = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", home_sym.to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(
            matches!(err_sym, ConfigError::InvalidFileType { .. }),
            "symlinked config parent dir must fail closed, got {err_sym:?}"
        );

        // Symlinked ancestor directory for explicit config_path must be rejected
        let sym_ancestor = tmp.path().join("sym_ancestor");
        symlink(&real_cfg_dir, &sym_ancestor).unwrap();
        let err_explicit_sym = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                config_path: Some(sym_ancestor.join("config.toml")),
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", tmp.path().join("home_ok").to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(
            matches!(err_explicit_sym, ConfigError::InvalidFileType { .. }),
            "symlinked ancestor in explicit config_path must fail closed, got {err_explicit_sym:?}"
        );

        // Non-sticky 0777 ancestor directory must fail closed with PermissionError
        let world_ancestor = tmp.path().join("world_cfg_ancestor");
        let nested_cfg_dir = world_ancestor.join("nested");
        std::fs::create_dir_all(&nested_cfg_dir).unwrap();
        std::fs::write(nested_cfg_dir.join("config.toml"), "schema_version = 1\n").unwrap();
        std::fs::set_permissions(&world_ancestor, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err_world = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                config_path: Some(nested_cfg_dir.join("config.toml")),
                workspace: Some(ws.clone()),
                ..Default::default()
            },
            env_from(&[("HOME", tmp.path().join("home_ok").to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(
            matches!(err_world, ConfigError::PermissionError { .. }),
            "non-sticky 0777 ancestor must fail closed, got {err_world:?}"
        );
        std::fs::set_permissions(&world_ancestor, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Missing explicit parent directory returns NotFound without creating parent
        let missing_parent = tmp.path().join("no_such_parent");
        let err_missing = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                config_path: Some(missing_parent.join("config.toml")),
                workspace: Some(ws),
                ..Default::default()
            },
            env_from(&[("HOME", tmp.path().join("home_ok").to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(matches!(err_missing, ConfigError::NotFound { .. }));
        assert!(!missing_parent.exists());

        // World-writable 0666 config.toml or system.md must be rejected with PermissionError
        let perm_dir = tmp.path().join("perm_file_dir");
        std::fs::create_dir_all(&perm_dir).unwrap();
        std::fs::set_permissions(&perm_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bad_cfg = perm_dir.join("config.toml");
        std::fs::write(&bad_cfg, "schema_version = 1\n").unwrap();
        std::fs::set_permissions(&bad_cfg, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err_mode_cfg = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                config_path: Some(bad_cfg.clone()),
                workspace: None,
                ..Default::default()
            },
            env_from(&[("HOME", tmp.path().join("home_ok").to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(
            matches!(err_mode_cfg, ConfigError::PermissionError { .. }),
            "0666 config.toml must be rejected, got {err_mode_cfg:?}"
        );

        std::fs::set_permissions(&bad_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        let bad_sys = perm_dir.join("system.md");
        std::fs::write(&bad_sys, "prompt\n").unwrap();
        std::fs::set_permissions(&bad_sys, std::fs::Permissions::from_mode(0o666)).unwrap();
        let cfg_with_bad_sys = format!(
            "schema_version = 1\nsystem_prompt_path = \"{}\"\n",
            bad_sys.display()
        );
        std::fs::write(&bad_cfg, cfg_with_bad_sys).unwrap();
        let err_mode_sys = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                config_path: Some(bad_cfg),
                workspace: None,
                ..Default::default()
            },
            env_from(&[("HOME", tmp.path().join("home_ok").to_str().unwrap())]),
        )
        .unwrap_err();
        assert!(
            matches!(err_mode_sys, ConfigError::PermissionError { .. }),
            "0666 system.md must be rejected, got {err_mode_sys:?}"
        );
    }

    #[test]
    fn sandbox_provider_tools_extra_body_and_cli_override_rules() {
        let valid_toml = r#"
schema_version = 1
actor_read_allow = ["/opt/legacy", "~/shared"]

[sandbox]
mode = "networked"
read_allow = ["~/shared", "/opt/toolchains"]
rw_allow = ["~/.cache/build", "/var/cache/build"]
env_allow = ["RUSTFLAGS", "CARGO_TERM_COLOR"]
ro_workspace_mounts = [".git", "target/cache"]
max_command_timeout_secs = 1800

[provider]
connect_timeout_secs = 15
first_event_timeout_secs = 600
stream_idle_timeout_secs = 120

[generation]
temperature = 0.2

[generation.extra_body]
min_p = 0.05
repeat_penalty = 1.15
nested = { a = { b = { c = 42 } } }

[tools]
max_rounds = 64
max_tool_calls_per_turn = 128
default_command_timeout_secs = 1200
"#;
        let cfg = AppConfig::from_toml_str(valid_toml, Path::new("valid.toml")).unwrap();
        assert_eq!(cfg.sandbox.mode, ActorSandboxMode::Networked);
        assert_eq!(
            cfg.effective_read_allow(),
            vec![
                PathBuf::from("~/shared"),
                PathBuf::from("/opt/toolchains"),
                PathBuf::from("/opt/legacy"),
            ]
        );
        assert_eq!(cfg.provider.connect_timeout_secs, 15);
        assert_eq!(cfg.provider.first_event_timeout_secs, 600);
        assert_eq!(cfg.provider.stream_idle_timeout_secs, 120);
        assert_eq!(cfg.tools.max_rounds, 64);
        assert_eq!(cfg.tools.max_tool_calls_per_turn, 128);
        assert_eq!(cfg.tools.default_command_timeout_secs, 1200);
        assert_eq!(
            cfg.to_core_policy("sys", WorkspaceState::Governed)
                .actor_sandbox_mode,
            ActorSandboxMode::Networked
        );

        let extra = cfg.generation.validated_extra_body().unwrap();
        assert_eq!(extra.get("min_p"), Some(&serde_json::json!(0.05)));
        assert_eq!(extra.get("repeat_penalty"), Some(&serde_json::json!(1.15)));
        assert_eq!(
            extra.get("nested"),
            Some(&serde_json::json!({ "a": { "b": { "c": 42 } } }))
        );

        // Out-of-bounds [tools] vs sandbox.max_command_timeout_secs and updated ceilings
        for bad in [
            "schema_version = 1\n[sandbox]\nmax_command_timeout_secs = 1800\n[tools]\ndefault_command_timeout_secs = 1801\n",
            "schema_version = 1\n[sandbox]\nmax_command_timeout_secs = 0\n",
            "schema_version = 1\n[sandbox]\nmax_command_timeout_secs = 1801\n",
            "schema_version = 1\n[tools]\nmax_rounds = 65\n",
            "schema_version = 1\n[tools]\nmax_tool_calls_per_turn = 129\n",
            // [provider] bounds
            "schema_version = 1\n[provider]\nconnect_timeout_secs = 0\n",
            "schema_version = 1\n[provider]\nconnect_timeout_secs = 121\n",
            "schema_version = 1\n[provider]\nfirst_event_timeout_secs = 4\n",
            "schema_version = 1\n[provider]\nfirst_event_timeout_secs = 3601\n",
            "schema_version = 1\n[provider]\nstream_idle_timeout_secs = 4\n",
            "schema_version = 1\n[provider]\nstream_idle_timeout_secs = 3601\n",
            // [sandbox] read_allow / rw_allow strict lexical rules
            "schema_version = 1\n[sandbox]\nread_allow = [\"~\"]\n",
            "schema_version = 1\n[sandbox]\nread_allow = [\"~/\"]\n",
            "schema_version = 1\n[sandbox]\nread_allow = [\"~//sub\"]\n",
            "schema_version = 1\n[sandbox]\nread_allow = [\"/\"]\n",
            "schema_version = 1\n[sandbox]\nrw_allow = [\"rel/path\"]\n",
            "schema_version = 1\n[sandbox]\nrw_allow = [\"\"]\n",
            "schema_version = 1\n[sandbox]\nrw_allow = [\"/a/../b\"]\n",
            "schema_version = 1\n[sandbox]\nrw_allow = [\"/a/./b\"]\n",
            // [sandbox] env_allow strict rules
            "schema_version = 1\n[sandbox]\nenv_allow = [\"LEN_API_KEY\"]\n",
            "schema_version = 1\n[sandbox]\nenv_allow = [\"MY_SECRET_TOKEN\"]\n",
            "schema_version = 1\n[sandbox]\nenv_allow = [\"1BAD\"]\n",
            "schema_version = 1\n[sandbox]\nenv_allow = [\"BAD-NAME\"]\n",
            // [sandbox] ro_workspace_mounts strict rules
            "schema_version = 1\n[sandbox]\nro_workspace_mounts = [\"/etc\"]\n",
            "schema_version = 1\n[sandbox]\nro_workspace_mounts = [\"..\"]\n",
            "schema_version = 1\n[sandbox]\nro_workspace_mounts = [\".\"]\n",
            "schema_version = 1\n[sandbox]\nro_workspace_mounts = [\"\"]\n",
            "schema_version = 1\n[sandbox]\nro_workspace_mounts = [\".lenrek\"]\n",
            "schema_version = 1\n[sandbox]\nro_workspace_mounts = [\"sub/.lenrek/data\"]\n",
            "schema_version = 1\n[sandbox]\nro_workspace_mounts = [\"lenrek.toml\"]\n",
            // [generation.extra_body] reserved keys, Datetime, NaN/Inf, depth > 4
            "schema_version = 1\n[generation.extra_body]\nmessages = []\n",
            "schema_version = 1\n[generation.extra_body]\ntools = []\n",
            "schema_version = 1\n[generation.extra_body]\nstream = false\n",
            "schema_version = 1\n[generation.extra_body]\nmodel = \"bad\"\n",
            "schema_version = 1\n[generation.extra_body]\nts = 2026-12-17T00:00:00Z\n",
            "schema_version = 1\n[generation.extra_body]\nbad_float = nan\n",
            "schema_version = 1\n[generation.extra_body]\nbad_inf = inf\n",
            "schema_version = 1\n[generation.extra_body]\nnested = { a = { b = { c = { d = 1 } } } }\n",
        ] {
            let err = AppConfig::from_toml_str(bad, Path::new("bad.toml")).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation { .. }),
                "expected Validation error for:\n{bad}\ngot: {err:?}"
            );
        }

        // > 32 top-level extra_body keys rejected
        let mut too_many = String::from("schema_version = 1\n[generation.extra_body]\n");
        for i in 0..33 {
            too_many.push_str(&format!("k{i} = {i}\n"));
        }
        assert!(matches!(
            AppConfig::from_toml_str(&too_many, Path::new("many.toml")),
            Err(ConfigError::Validation { .. })
        ));

        // > 16 KiB serialized JSON rejected
        let mut too_big = String::from("schema_version = 1\n[generation.extra_body]\n");
        too_big.push_str(&format!("big = \"{}\"\n", "x".repeat(16 * 1024)));
        assert!(matches!(
            AppConfig::from_toml_str(&too_big, Path::new("big.toml")),
            Err(ConfigError::Validation { .. })
        ));

        // ConfigLoadOptions::actor_sandbox_mode precedence overrides config file and populates policy
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let xdg = XdgDirs::resolve_with_env(env_from(&[("HOME", home.to_str().unwrap())])).unwrap();
        ensure_secure_dir_0700(&xdg.config_dir).unwrap();
        let cfg_file = xdg.config_file();
        std::fs::write(
            &cfg_file,
            b"schema_version = 1\n[sandbox]\nmode = \"confined\"\nread_allow = [\"/opt/r\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let rt = RuntimeConfig::load_with_env(
            &ConfigLoadOptions {
                workspace: Some(ws),
                actor_sandbox_mode: Some(ActorSandboxMode::Host),
                ..Default::default()
            },
            env_from(&[("HOME", home.to_str().unwrap())]),
        )
        .unwrap();
        assert_eq!(rt.config.sandbox.mode, ActorSandboxMode::Host);
        let policy = rt.effective_actor_sandbox_policy();
        assert_eq!(policy.mode, ActorSandboxMode::Host);
        assert_eq!(policy.read_allow, vec![PathBuf::from("/opt/r")]);
    }
}
