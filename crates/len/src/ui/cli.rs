//! Clap CLI surface, subcommands, replay verifier, and frozen exit codes.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand as ClapSubcommand, ValueEnum, error::ErrorKind};
use len_core::{
    ActorSandboxMode, ApiMessage, CoreEffect, CoreInput, CorePolicy, Engine, ExecutionMode,
    GovernanceKind, OpId, ReasoningHistoryPolicy, StreamDelta, ToolKind, TurnOutcome,
    WorkspaceState,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::config::{ConfigLoadOptions, InitReport, RuntimeConfig, XdgDirs, init_config};
use crate::engine::{DriverConfig, EngineDriver, UiCommand, UiEvent, provider_config_from_runtime};
use crate::provider::{
    LlmTransport, LocalHttpProvider, ProviderTransportError, ReplayMockProvider, ReplayTurn,
    api_key_from_env,
};
use crate::store::flight::{DEFAULT_FLIGHT_MAX_BYTES, FlightConfig, FlightMode};
use crate::store::gc::{GcPolicy, GcReport, run_gc};
use crate::store::index::{SearchHit, SessionSummary};
use crate::store::jsonl::{ForkTarget, RecordKind};
use crate::store::{SessionStore, StoreError, XdgJsonlStore};
use crate::ui::oneshot::{
    DoctorOptions, JSON_SCHEMA_VERSION, OneshotRunOptions, OutputFormat, StdinComposeOptions,
    config_error_exit_code, load_and_prepend_includes, read_and_compose_prompt, run_doctor,
    run_oneshot, safe_open_regular_read, sanitize_tty_line, write_stdout_bytes,
    write_stdout_json_line,
};
use crate::ui::tui::run_tui;
use crate::ui::tui::sanitize::sanitize_strip_ansi;
use crate::update::{
    CurlReleaseTransport, ReleaseTransport, UpdateOptions, UpdateReport, UpdateStatus, run_update,
};
use crate::workspace::inspect_workspace;

pub const EXIT_OK: u8 = 0;
pub const EXIT_RUNTIME: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_GATE: u8 = 3;
pub const EXIT_SIGINT: u8 = 130;
pub const EXIT_SIGPIPE: u8 = 141;
pub const EXIT_SIGTERM: u8 = 143;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliExecutionMode {
    ReadOnly,
    Shadow,
    Ask,
    Auto,
}

impl From<CliExecutionMode> for ExecutionMode {
    fn from(value: CliExecutionMode) -> Self {
        match value {
            CliExecutionMode::ReadOnly => Self::ReadOnly,
            CliExecutionMode::Shadow => Self::Shadow,
            CliExecutionMode::Ask => Self::Ask,
            CliExecutionMode::Auto => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ActorSandboxArg {
    Confined,
    Networked,
    Host,
    System,
}

impl From<ActorSandboxArg> for ActorSandboxMode {
    fn from(value: ActorSandboxArg) -> Self {
        match value {
            ActorSandboxArg::Confined => Self::Confined,
            ActorSandboxArg::Networked => Self::Networked,
            ActorSandboxArg::Host => Self::Host,
            ActorSandboxArg::System => Self::System,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliLogMode {
    Diagnostic,
    Replay,
}

impl From<CliLogMode> for FlightMode {
    fn from(value: CliLogMode) -> Self {
        match value {
            CliLogMode::Diagnostic => Self::Diagnostic,
            CliLogMode::Replay => Self::Replay,
        }
    }
}

/// Sovereign law-driven local LLM terminal and coding agent.
///
/// Intentionally defines NO top-level positional prompt argument so typos such as
/// `len healht` fail closed with exit code `2` instead of running as a prompt.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "len",
    version,
    about = "Sovereign law-driven local LLM terminal and coding agent"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Subcommand>,

    #[arg(
        short = 'p',
        long = "prompt",
        global = true,
        conflicts_with = "prompt_file"
    )]
    pub prompt: Option<String>,

    #[arg(long = "prompt-file", global = true, conflicts_with = "prompt")]
    pub prompt_file: Option<PathBuf>,

    #[arg(long = "no-stdin", global = true)]
    pub no_stdin: bool,

    #[arg(long = "truncate-stdin", global = true)]
    pub truncate_stdin: bool,

    #[arg(long = "mode", value_enum, global = true)]
    pub mode: Option<CliExecutionMode>,

    #[arg(long = "actor-sandbox", value_enum, global = true)]
    pub actor_sandbox: Option<ActorSandboxArg>,

    #[arg(long = "include", global = true, value_name = "PATH")]
    pub include: Vec<PathBuf>,

    /// Allow shell commands for this fresh confined Ask session. Keep final review.
    #[arg(long, global = true)]
    pub approve_commands: bool,

    #[arg(long = "trust-law", global = true)]
    pub trust_law: bool,

    #[arg(long = "allow-private-network", global = true)]
    pub allow_private_network: bool,

    #[arg(long = "config", global = true)]
    pub config: Option<PathBuf>,

    #[arg(long = "system-prompt", global = true)]
    pub system_prompt: Option<PathBuf>,

    #[arg(long = "workspace", global = true)]
    pub workspace: Option<PathBuf>,

    #[arg(long = "base-url", global = true)]
    pub base_url: Option<String>,

    #[arg(long = "model", global = true)]
    pub model: Option<String>,

    #[arg(long = "no-tools", global = true)]
    pub no_tools: bool,

    #[arg(long = "no-stream", global = true)]
    pub no_stream: bool,

    #[arg(
        long = "ephemeral",
        global = true,
        conflicts_with_all = ["resume", "continue_session"]
    )]
    pub ephemeral: bool,

    #[arg(long = "resume", global = true, conflicts_with = "continue_session")]
    pub resume: Option<String>,

    #[arg(long = "continue", global = true)]
    pub continue_session: bool,

    #[arg(long = "log-file", global = true)]
    pub log_file: Option<PathBuf>,

    #[arg(long = "log-mode", value_enum, global = true)]
    pub log_mode: Option<CliLogMode>,

    #[arg(long = "log-sse", global = true)]
    pub log_sse: bool,

    #[arg(long = "json", global = true, conflicts_with = "stream_json")]
    pub json: bool,

    #[arg(long = "stream-json", global = true, conflicts_with = "json")]
    pub stream_json: bool,

    #[arg(short = 'q', long = "quiet", global = true)]
    pub quiet: bool,
}

impl Cli {
    #[must_use]
    pub fn output_format(&self) -> OutputFormat {
        if self.stream_json {
            OutputFormat::StreamJson
        } else if self.json {
            OutputFormat::Json
        } else {
            OutputFormat::Plain
        }
    }
}

#[derive(Debug, Clone, ClapSubcommand)]
pub enum Subcommand {
    /// Probe configured local LLM server connectivity (/v1/models + /health) read-only.
    Health,
    /// Inspect offline workspace state and effective session configuration read-only.
    Status,
    /// Print effective redacted configuration and prompt sources read-only.
    Config,
    /// Run strictly read-only environment, sandbox, XDG, and workspace audit.
    Doctor,
    /// List, search, inspect, fork, or rewind saved sessions.
    Sessions {
        #[command(subcommand)]
        action: SessionsCommand,
    },
    /// Revert the last committed workspace step (honors CAS drift fail-closed exit 3).
    Revert {
        #[arg(long = "force")]
        force: bool,
    },
    /// Initialize starter XDG configuration files (never writes workspace dotfiles).
    Init {
        #[arg(long = "force")]
        force: bool,
    },
    /// Run lock-safe bounded garbage collection over XDG undo, cache, and optional old sessions.
    Gc(GcArgs),
    /// Deterministically replay a FlightRecorder replay log through len_core::Engine and ReplayMockProvider.
    Replay { path: PathBuf },
    /// Explicitly check for or install an official Linux x86_64 release update.
    Update(UpdateArgs),
}

#[derive(Debug, Clone, ClapSubcommand)]
pub enum SessionsCommand {
    /// List saved sessions read-only.
    List {
        #[arg(long = "limit", default_value_t = 50)]
        limit: usize,
    },
    /// Search saved sessions read-only.
    Search {
        query: String,
        #[arg(long = "limit", default_value_t = 50)]
        limit: usize,
    },
    /// Show full session metadata and turns read-only.
    Show { id: String },
    /// Fork an existing session into a new self-contained JSONL file.
    Fork {
        id: String,
        #[arg(long = "at-turn", conflicts_with = "at_record")]
        at_turn: Option<usize>,
        #[arg(long = "at-record", conflicts_with = "at_turn")]
        at_record: Option<String>,
    },
    /// Append a rewind HEAD pointer inside an existing session.
    Rewind {
        id: String,
        target_id: String,
        #[arg(long = "reason")]
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, Args)]
pub struct GcArgs {
    #[arg(long = "sessions-older-than-days")]
    pub sessions_older_than_days: Option<u64>,
    #[arg(long = "max-undo-age-days")]
    pub max_undo_age_days: Option<u64>,
    #[arg(long = "max-undo-total-mb")]
    pub max_undo_total_mb: Option<u64>,
    #[arg(long = "max-cache-mb")]
    pub max_cache_mb: Option<u64>,
    #[arg(long = "max-undo-turns")]
    pub max_undo_turns: Option<usize>,
}

/// Arguments for explicit manual self-update (`len update`).
#[derive(Debug, Clone, Args)]
pub struct UpdateArgs {
    /// Check whether a newer release is available without modifying the binary.
    #[arg(long = "check")]
    pub check: bool,
    /// Target release tag (e.g. v1.0.0 or 1.0.0). Defaults to latest upstream release.
    #[arg(long = "version", value_name = "TAG")]
    pub version: Option<String>,
    /// Reinstall even when the target version matches or is older than the current version.
    #[arg(long = "force")]
    pub force: bool,
    /// Install directory override (absolute path). Defaults to parent directory of current executable.
    #[arg(long = "install-dir", value_name = "DIR")]
    pub install_dir: Option<PathBuf>,
}

/// Parse CLI arguments from an arbitrary iterator.
pub fn parse_cli_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    Cli::try_parse_from(args)
}

/// Detect whether raw argv (prior to `--`) requested `--json` or `--stream-json`.
#[must_use]
pub fn detect_raw_output_format(raw_args: &[OsString]) -> OutputFormat {
    let mut format = OutputFormat::Plain;
    for arg in raw_args.iter().skip(1) {
        if arg == "--" {
            break;
        }
        if arg == "--stream-json" {
            format = OutputFormat::StreamJson;
        } else if arg == "--json" && format != OutputFormat::StreamJson {
            format = OutputFormat::Json;
        }
    }
    format
}

/// Handle a `clap::Error` caught in `main.rs`, ensuring `--json`/`--stream-json` emit valid
/// `schema_version: 1` JSON on stdout and usage errors exit `2`.
pub fn handle_clap_error(raw_args: &[OsString], err: clap::Error) -> ExitCode {
    let format = detect_raw_output_format(raw_args);
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    match err.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            let cmd_name = if err.kind() == ErrorKind::DisplayVersion {
                "version"
            } else {
                "help"
            };
            match format {
                OutputFormat::Json => {
                    let payload = json!({
                        "schema_version": JSON_SCHEMA_VERSION,
                        "ok": true,
                        "command": cmd_name,
                        "output": err.to_string(),
                        "exit_code": EXIT_OK,
                    });
                    if let Err(exit) = write_stdout_json_line(&mut stdout, &payload) {
                        return ExitCode::from(exit);
                    }
                }
                OutputFormat::StreamJson => {
                    let payload = json!({
                        "schema_version": JSON_SCHEMA_VERSION,
                        "event": cmd_name,
                        "ok": true,
                        "output": err.to_string(),
                        "exit_code": EXIT_OK,
                    });
                    if let Err(exit) = write_stdout_json_line(&mut stdout, &payload) {
                        return ExitCode::from(exit);
                    }
                }
                OutputFormat::Plain => {
                    if let Err(exit) = write_stdout_bytes(&mut stdout, err.to_string().as_bytes()) {
                        return ExitCode::from(exit);
                    }
                }
            }
            ExitCode::from(EXIT_OK)
        }
        _ => {
            let exit = emit_cli_error(
                format,
                "cli_usage",
                &err.to_string(),
                EXIT_USAGE,
                false,
                &mut stdout,
                &mut stderr,
            );
            ExitCode::from(exit)
        }
    }
}

/// Emit a formatted CLI error to stdout (under `--json`/`--stream-json`) or stderr (plain).
pub fn emit_raw_cli_error(raw_args: &[OsString], code: &str, message: &str, exit_code: u8) -> u8 {
    let format = detect_raw_output_format(raw_args);
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    emit_cli_error(
        format,
        code,
        message,
        exit_code,
        exit_code == EXIT_GATE,
        &mut stdout,
        &mut stderr,
    )
}

fn emit_cli_error<WOut: Write, WErr: Write>(
    format: OutputFormat,
    code: &str,
    message: &str,
    exit_code: u8,
    is_gate_error: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    emit_cli_error_with_tty(
        format,
        code,
        message,
        exit_code,
        is_gate_error,
        io::stderr().is_terminal(),
        stdout,
        stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_cli_error_with_tty<WOut: Write, WErr: Write>(
    format: OutputFormat,
    code: &str,
    message: &str,
    exit_code: u8,
    is_gate_error: bool,
    stderr_is_tty: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    match format {
        OutputFormat::Json => {
            let payload = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "ok": false,
                "exit_code": exit_code,
                "error": {
                    "code": code,
                    "message": message,
                    "is_gate_error": is_gate_error,
                },
            });
            if let Err(exit) = write_stdout_json_line(stdout, &payload) {
                return exit;
            }
        }
        OutputFormat::StreamJson => {
            return emit_stream_json_error(code, message, exit_code, is_gate_error, stdout);
        }
        OutputFormat::Plain => {
            let code_s = sanitize_tty_line(code, stderr_is_tty);
            let msg = sanitize_tty_line(message, stderr_is_tty);
            let _ = writeln!(stderr, "error ({code_s}): {msg}");
        }
    }
    exit_code
}

fn emit_stream_json_error<WOut: Write>(
    code: &str,
    message: &str,
    exit_code: u8,
    is_gate_error: bool,
    stdout: &mut WOut,
) -> u8 {
    let payload = json!({
        "schema_version": JSON_SCHEMA_VERSION,
        "event": "error",
        "ok": false,
        "exit_code": exit_code,
        "code": code,
        "message": message,
        "is_gate_error": is_gate_error,
    });
    match write_stdout_json_line(stdout, &payload) {
        Ok(()) => exit_code,
        Err(exit) => exit,
    }
}

fn emit_json_success<WOut: Write>(
    format: OutputFormat,
    command: &str,
    payload_fields: Value,
    stdout: &mut WOut,
) -> u8 {
    let mut map = match payload_fields {
        Value::Object(m) => m,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("data".to_string(), other);
            m
        }
    };
    map.insert(
        "schema_version".to_string(),
        Value::from(JSON_SCHEMA_VERSION),
    );
    map.insert("ok".to_string(), Value::Bool(true));
    map.insert("exit_code".to_string(), Value::from(EXIT_OK));
    match format {
        OutputFormat::Json => {
            map.insert("command".to_string(), Value::String(command.to_string()));
        }
        OutputFormat::StreamJson => {
            map.insert("event".to_string(), Value::String(command.to_string()));
        }
        OutputFormat::Plain => {}
    }
    match write_stdout_json_line(stdout, &Value::Object(map)) {
        Ok(()) => EXIT_OK,
        Err(exit) => exit,
    }
}

enum CliExit {
    Code(u8),
    Raw(ExitCode),
}

impl CliExit {
    fn into_exit_code(self) -> ExitCode {
        match self {
            Self::Code(c) => ExitCode::from(c),
            Self::Raw(e) => e,
        }
    }

    #[cfg(test)]
    fn unwrap_code(self) -> u8 {
        match self {
            Self::Code(c) => c,
            Self::Raw(_) => panic!("expected numeric exit code"),
        }
    }
}

/// Main async CLI dispatcher called after synchronous trampoline and Tokio runtime initialization.
pub async fn run_cli(cli: Cli) -> ExitCode {
    run_cli_with_update_transport(cli, Arc::new(CurlReleaseTransport::new()))
        .await
        .into_exit_code()
}

async fn run_cli_with_update_transport<T: ReleaseTransport + Send + Sync + 'static>(
    cli: Cli,
    update_transport: Arc<T>,
) -> CliExit {
    let format = cli.output_format();

    if cli.approve_commands && cli.command.is_some() {
        return CliExit::Code(emit_cli_error(
            format,
            "invalid_arguments",
            "--approve-commands requires a fresh interactive Ask session",
            EXIT_USAGE,
            false,
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
        ));
    }
    if !cli.include.is_empty() && cli.command.is_some() {
        let mut stdout = io::stdout().lock();
        let mut stderr = io::stderr().lock();
        let code = emit_cli_error(
            format,
            "invalid_arguments",
            "--include cannot be used with subcommands; provide a prompt via -p/--prompt-file or piped stdin",
            EXIT_USAGE,
            false,
            &mut stdout,
            &mut stderr,
        );
        return CliExit::Code(code);
    }

    if let Some(Subcommand::Init { force }) = cli.command {
        return CliExit::Code(run_init(format, force));
    }
    if let Some(Subcommand::Gc(ref args)) = cli.command {
        return CliExit::Code(run_gc_cmd(format, args).await);
    }
    if let Some(Subcommand::Update(ref args)) = cli.command {
        return CliExit::Code(run_update_cmd_with_transport(format, args, update_transport).await);
    }

    let runtime = match load_runtime_from_cli(&cli) {
        Ok(rt) => rt,
        Err((exit, code, msg)) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            let out_code = emit_cli_error(
                format,
                code,
                &msg,
                exit,
                exit == EXIT_GATE,
                &mut stdout,
                &mut stderr,
            );
            return CliExit::Code(out_code);
        }
    };

    match &cli.command {
        Some(Subcommand::Health) => CliExit::Code(run_health(&cli, &runtime).await),
        Some(Subcommand::Status) => CliExit::Code(run_status(&cli, &runtime)),
        Some(Subcommand::Config) => CliExit::Code(run_config(&cli, &runtime)),
        Some(Subcommand::Doctor) => CliExit::Code(run_doctor_cmd(&cli, &runtime).await),
        Some(Subcommand::Sessions { action }) => {
            CliExit::Code(run_sessions(&cli, &runtime, action).await)
        }
        Some(Subcommand::Revert { force }) => {
            CliExit::Code(run_revert(&cli, runtime, *force).await)
        }
        Some(Subcommand::Replay { path }) => CliExit::Code(run_replay(&cli, &runtime, path).await),
        Some(Subcommand::Init { .. } | Subcommand::Gc(_) | Subcommand::Update(_)) => {
            unreachable!()
        }
        None => CliExit::Raw(run_default_launch(cli, runtime).await),
    }
}

fn load_runtime_from_cli(cli: &Cli) -> Result<RuntimeConfig, (u8, &'static str, String)> {
    let config_path = match &cli.config {
        Some(p) => Some(resolve_cli_path(p).map_err(|e| (EXIT_USAGE, "invalid_path", e))?),
        None => None,
    };
    let system_prompt_path = match &cli.system_prompt {
        Some(p) => Some(resolve_cli_path(p).map_err(|e| (EXIT_USAGE, "invalid_path", e))?),
        None => None,
    };
    let workspace = match &cli.workspace {
        Some(p) => Some(resolve_cli_path(p).map_err(|e| (EXIT_USAGE, "invalid_path", e))?),
        None => None,
    };

    let opts = ConfigLoadOptions {
        config_path,
        system_prompt_path,
        workspace,
        base_url: cli.base_url.clone(),
        model: cli.model.clone(),
        execution_mode: cli.mode.map(ExecutionMode::from),
        actor_sandbox_mode: cli.actor_sandbox.map(ActorSandboxMode::from),
        allow_private_network: cli.allow_private_network,
        no_tools: cli.no_tools,
        no_stream: cli.no_stream,
    };
    RuntimeConfig::load(&opts).map_err(|err| {
        (
            config_error_exit_code(&err),
            "config_error",
            err.to_string(),
        )
    })
}

fn resolve_cli_path(raw: &Path) -> Result<PathBuf, String> {
    if raw.as_os_str().is_empty() {
        return Err("path must not be empty".to_string());
    }
    if raw.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(format!("path '{}' contains NUL byte", raw.display()));
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| format!("failed to determine current directory: {e}"))?;
        cwd.join(raw)
    };
    normalize_lexical_abs(&joined)
}

fn normalize_lexical_abs(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("path '{}' must be absolute", path.display()));
    }
    let mut stack: Vec<OsString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::ParentDir => {
                stack.pop();
            }
            Component::Prefix(_) => {
                return Err(format!("unsupported path prefix in '{}'", path.display()));
            }
        }
    }
    let mut out = PathBuf::from("/");
    for seg in stack {
        out.push(seg);
    }
    Ok(out)
}

fn build_driver_config(
    cli: &Cli,
    runtime: &RuntimeConfig,
) -> Result<DriverConfig, (u8, &'static str, String)> {
    let flight = match &cli.log_file {
        Some(path) => {
            let abs = resolve_cli_path(path).map_err(|e| (EXIT_USAGE, "invalid_log_path", e))?;
            let mut fc = FlightConfig::new(abs);
            if let Some(mode) = cli.log_mode {
                fc.mode = FlightMode::from(mode);
            }
            fc.log_sse = cli.log_sse;
            Some(fc)
        }
        None => None,
    };

    let resume_session_id = if let Some(ref sid) = cli.resume {
        Some(sid.clone())
    } else if cli.continue_session {
        let store = XdgJsonlStore::new(runtime.xdg.to_store_paths());
        let latest = find_latest_session_id(&store, Some(&runtime.workspace))
            .map_err(|e| (EXIT_RUNTIME, "session_lookup_error", e))?;
        match latest {
            Some(sid) => Some(sid),
            None => {
                return Err((
                    EXIT_USAGE,
                    "session_not_found",
                    "no saved sessions found to continue".to_string(),
                ));
            }
        }
    } else {
        None
    };

    Ok(DriverConfig {
        trust_law: cli.trust_law,
        ephemeral: cli.ephemeral,
        resume_session_id,
        flight,
        ..DriverConfig::default()
    })
}

fn find_latest_session_id(
    store: &dyn SessionStore,
    preferred_workspace: Option<&Path>,
) -> Result<Option<String>, String> {
    let summaries = list_sessions_readonly(store, usize::MAX).map_err(|e| e.to_string())?;
    if summaries.is_empty() {
        return Ok(None);
    }
    if let Some(ws) = preferred_workspace {
        let canon_ws = std::fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
        let canon_str = canon_ws.to_string_lossy();
        if let Some(matched) = summaries
            .iter()
            .find(|s| s.workspace_root.as_deref() == Some(canon_str.as_ref()))
        {
            return Ok(Some(matched.session_id.clone()));
        }
    }
    Ok(summaries.first().map(|s| s.session_id.clone()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchTarget {
    ConflictingFlags,
    Tui,
    Oneshot,
    MissingPrompt,
}

fn select_launch_target(
    has_prompt_arg: bool,
    has_prompt_file: bool,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    no_stdin: bool,
    output_format: OutputFormat,
) -> LaunchTarget {
    if has_prompt_arg && has_prompt_file {
        return LaunchTarget::ConflictingFlags;
    }
    if has_prompt_arg || has_prompt_file {
        return LaunchTarget::Oneshot;
    }
    if stdin_is_tty && stdout_is_tty && output_format == OutputFormat::Plain {
        return LaunchTarget::Tui;
    }
    if stdin_is_tty || no_stdin {
        return LaunchTarget::MissingPrompt;
    }
    LaunchTarget::Oneshot
}

fn reject_include_on_tui_launch(
    include_count: usize,
    target: LaunchTarget,
) -> Result<(), (u8, &'static str, &'static str)> {
    if include_count > 0 && target == LaunchTarget::Tui {
        return Err((
            EXIT_USAGE,
            "invalid_arguments",
            "--include requires a prompt (-p/--prompt-file or piped stdin) and cannot be used when launching interactive TUI",
        ));
    }
    Ok(())
}

/// Whether commands and edits would reach the live files of the current folder.
fn acts_live(runtime: &RuntimeConfig) -> bool {
    runtime.config.sandbox.mode == ActorSandboxMode::System
        && matches!(
            runtime.config.execution_mode,
            ExecutionMode::Ask | ExecutionMode::Auto
        )
        && crate::workspace::allows_system_access(&runtime.workspace)
}

async fn run_default_launch(cli: Cli, mut runtime: RuntimeConfig) -> ExitCode {
    let format = cli.output_format();
    let stdin_is_tty = io::stdin().is_terminal();
    let stdout_is_tty = io::stdout().is_terminal();
    let stderr_is_tty = io::stderr().is_terminal();

    let target = select_launch_target(
        cli.prompt.is_some(),
        cli.prompt_file.is_some(),
        stdin_is_tty,
        stdout_is_tty,
        cli.no_stdin,
        format,
    );
    if cli.approve_commands
        && (target != LaunchTarget::Tui
            || cli.resume.is_some()
            || cli.continue_session
            || runtime.config.execution_mode != ExecutionMode::Ask
            || runtime.config.sandbox.mode != ActorSandboxMode::Confined
            || !runtime.config.tools.enabled)
    {
        return ExitCode::from(emit_cli_error(
            format,
            "invalid_arguments",
            "--approve-commands requires a fresh interactive Ask session with tools enabled and confined sandbox",
            EXIT_USAGE,
            false,
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
        ));
    }
    // An explicit folder or session already answers where to work.
    if target == LaunchTarget::Tui
        && cli.workspace.is_none()
        && cli.resume.is_none()
        && !cli.continue_session
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let choice = super::launch::choose_folder(
            &runtime.workspace,
            home.as_deref(),
            acts_live(&runtime),
            &mut io::stdin().lock(),
            &mut io::stdout().lock(),
        );
        match choice {
            Ok(super::launch::Launch::Open(folder)) => runtime.workspace = folder,
            Ok(super::launch::Launch::Quit) => return ExitCode::from(EXIT_OK),
            Err(e) => {
                return ExitCode::from(emit_cli_error(
                    format,
                    "launch_folder",
                    &format!("cannot choose a project folder: {e}"),
                    EXIT_RUNTIME,
                    false,
                    &mut io::stdout().lock(),
                    &mut io::stderr().lock(),
                ));
            }
        }
    }
    let mut driver_config = match build_driver_config(&cli, &runtime) {
        Ok(dc) => dc,
        Err((exit, code, msg)) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return ExitCode::from(emit_cli_error(
                format,
                code,
                &msg,
                exit,
                exit == EXIT_GATE,
                &mut stdout,
                &mut stderr,
            ));
        }
    };

    match target {
        LaunchTarget::ConflictingFlags => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return ExitCode::from(emit_cli_error(
                format,
                "conflicting_flags",
                "cannot pass both --prompt and --prompt-file",
                EXIT_USAGE,
                false,
                &mut stdout,
                &mut stderr,
            ));
        }
        LaunchTarget::MissingPrompt => {
            let msg = if stdin_is_tty {
                "no prompt or subcommand provided (pass -p/--prompt-file, pipe stdin, or invoke interactively on a TTY)"
            } else {
                "no prompt provided (stdin disabled with --no-stdin)"
            };
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return ExitCode::from(emit_cli_error(
                format,
                "missing_prompt",
                msg,
                EXIT_USAGE,
                false,
                &mut stdout,
                &mut stderr,
            ));
        }
        LaunchTarget::Tui => {
            if let Err((exit, code, msg)) =
                reject_include_on_tui_launch(cli.include.len(), LaunchTarget::Tui)
            {
                let mut stdout = io::stdout().lock();
                let mut stderr = io::stderr().lock();
                return ExitCode::from(emit_cli_error(
                    format,
                    code,
                    msg,
                    exit,
                    false,
                    &mut stdout,
                    &mut stderr,
                ));
            }
            // Interactive probes always require the current law preview.
            driver_config.trust_law = false;
            driver_config.approve_commands = cli.approve_commands;
            return match run_tui(runtime, driver_config).await {
                Ok(code) => code,
                Err(err) => {
                    let mut stdout = io::stdout().lock();
                    let mut stderr = io::stderr().lock();
                    let exit = emit_cli_error_with_tty(
                        format,
                        err.code(),
                        &err.to_string(),
                        err.exit_code(),
                        err.is_gate_error(),
                        stderr_is_tty,
                        &mut stdout,
                        &mut stderr,
                    );
                    ExitCode::from(exit)
                }
            };
        }
        LaunchTarget::Oneshot => {}
    }

    let explicit_prompt = match (&cli.prompt, &cli.prompt_file) {
        (Some(p), None) => Some(p.clone()),
        (None, Some(path)) => match read_prompt_file_safe(path) {
            Ok(text) => Some(text),
            Err((exit, code, msg)) => {
                let mut stdout = io::stdout().lock();
                let mut stderr = io::stderr().lock();
                return ExitCode::from(emit_cli_error(
                    format,
                    code,
                    &msg,
                    exit,
                    false,
                    &mut stdout,
                    &mut stderr,
                ));
            }
        },
        (None, None) => None,
        (Some(_), Some(_)) => unreachable!("handled by select_launch_target"),
    };

    let compose_opts = StdinComposeOptions {
        no_stdin: cli.no_stdin || stdin_is_tty,
        truncate_stdin: cli.truncate_stdin,
    };
    let composed = if compose_opts.no_stdin {
        read_and_compose_prompt(explicit_prompt.as_deref(), io::empty(), &compose_opts)
    } else {
        read_and_compose_prompt(
            explicit_prompt.as_deref(),
            io::stdin().lock(),
            &compose_opts,
        )
    };

    let composed = match composed {
        Ok(c) => c,
        Err(err) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return ExitCode::from(emit_cli_error(
                format,
                &err.code,
                &err.message,
                err.exit_code,
                err.is_gate_error,
                &mut stdout,
                &mut stderr,
            ));
        }
    };

    let prompt_with_includes =
        match load_and_prepend_includes(&runtime.workspace, &cli.include, &composed.prompt) {
            Ok(p) => p,
            Err(err) => {
                let mut stdout = io::stdout().lock();
                let mut stderr = io::stderr().lock();
                return ExitCode::from(emit_cli_error(
                    format,
                    &err.code,
                    &err.message,
                    err.exit_code,
                    err.is_gate_error,
                    &mut stdout,
                    &mut stderr,
                ));
            }
        };

    let oneshot_opts = OneshotRunOptions {
        prompt: prompt_with_includes,
        execution_mode: runtime.config.execution_mode,
        mode_explicit: cli.mode.is_some(),
        output_format: format,
        quiet: cli.quiet,
        stdin_is_tty,
        stdout_is_tty,
        stderr_is_tty,
        stdin_truncated: composed.stdin_truncated,
        probe_on_start: true,
        install_signal_handlers: true,
    };

    ExitCode::from(run_oneshot(runtime, driver_config, oneshot_opts).await)
}

fn read_prompt_file_safe(path: &Path) -> Result<String, (u8, &'static str, String)> {
    let abs = resolve_cli_path(path).map_err(|e| (EXIT_USAGE, "invalid_path", e))?;
    let bytes = safe_open_regular_read(&abs, len_core::MAX_CONFIG_FILE_BYTES)?;
    if bytes.contains(&0) {
        return Err((
            EXIT_USAGE,
            "prompt_file_nul_byte",
            format!("prompt file {} must not contain NUL bytes", abs.display()),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|e| {
        (
            EXIT_USAGE,
            "prompt_file_invalid_utf8",
            format!("prompt file {} is not valid UTF-8: {e}", abs.display()),
        )
    })?;
    if text.trim().is_empty() {
        return Err((
            EXIT_USAGE,
            "empty_prompt",
            format!("prompt file {} must not be empty", abs.display()),
        ));
    }
    Ok(text)
}

// ---------------------------------------------------------------------------
// Subcommands: health, status, config, doctor
// ---------------------------------------------------------------------------

async fn run_health(cli: &Cli, runtime: &RuntimeConfig) -> u8 {
    let format = cli.output_format();
    let stdout_is_tty = io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let cfg = provider_config_from_runtime(runtime, "health-probe");
    let provider = match LocalHttpProvider::new(cfg) {
        Ok(p) => p,
        Err(err) => {
            let (exit, code) = map_provider_err(&err);
            return emit_cli_error(
                format,
                code,
                &err.to_string(),
                exit,
                exit == EXIT_GATE,
                &mut stdout,
                &mut stderr,
            );
        }
    };

    let cancel = CancellationToken::new();
    match provider.probe(&cancel).await {
        Ok(report) => {
            let models_json: Vec<Value> = report
                .models
                .iter()
                .map(|m| {
                    json!({
                        "id": m.id,
                        "context_length": m.context_length,
                        "loaded": m.loaded,
                        "status": format!("{:?}", m.status).to_lowercase(),
                    })
                })
                .collect();
            match format {
                OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
                    format,
                    "health",
                    json!({
                        "online": true,
                        "base_url": runtime.config.base_url,
                        "network_policy": runtime.config.network_policy.as_str(),
                        "selected_model": report.selected_model,
                        "selected_model_loaded": report.selected_model_loaded,
                        "context_length": report.context_length,
                        "models": models_json,
                        "health": {
                            "available": report.health.available,
                            "supported": report.health.supported,
                            "loading": report.health.loading,
                            "status_text": report.health.status_text,
                            "slots_idle": report.health.slots_idle,
                            "slots_processing": report.health.slots_processing,
                        },
                    }),
                    &mut stdout,
                ),
                OutputFormat::Plain => {
                    let mut out = format!(
                        "online: {} (policy={})\nmodels ({}):\n",
                        sanitize_tty_line(&runtime.config.base_url, stdout_is_tty),
                        runtime.config.network_policy.as_str(),
                        report.models.len()
                    );
                    for m in &report.models {
                        let ctx = m
                            .context_length
                            .map_or_else(|| "unknown".to_string(), |c| c.to_string());
                        let loaded = match m.loaded {
                            Some(true) => "loaded",
                            Some(false) => "unloaded",
                            None => "unknown",
                        };
                        out.push_str(&format!(
                            "  - {} (ctx={}, status={})\n",
                            sanitize_tty_line(&m.id, stdout_is_tty),
                            ctx,
                            loaded
                        ));
                    }
                    if let Some(ref sel) = report.selected_model {
                        out.push_str(&format!(
                            "selected_model: {}\n",
                            sanitize_tty_line(sel, stdout_is_tty)
                        ));
                    }
                    if let Err(exit) = write_stdout_bytes(&mut stdout, out.as_bytes()) {
                        return exit;
                    }
                    EXIT_OK
                }
            }
        }
        Err(err) => {
            let (exit, code) = map_provider_err(&err);
            emit_cli_error(
                format,
                code,
                &err.to_string(),
                exit,
                exit == EXIT_GATE,
                &mut stdout,
                &mut stderr,
            )
        }
    }
}

fn map_provider_err(err: &ProviderTransportError) -> (u8, &'static str) {
    match err {
        ProviderTransportError::NetworkPolicyDenied { .. } => (EXIT_GATE, "network_policy_denied"),
        ProviderTransportError::PlaintextAuthRefused(_) => (EXIT_GATE, "plaintext_auth_refused"),
        ProviderTransportError::TlsFeatureDisabled(_) => (EXIT_GATE, "tls_feature_disabled"),
        ProviderTransportError::InvalidEndpoint(_) => (EXIT_USAGE, "invalid_endpoint"),
        ProviderTransportError::Cancelled => (EXIT_SIGINT, "cancelled"),
        _ => (EXIT_RUNTIME, "server_unreachable"),
    }
}

fn build_status_json_payload(
    runtime: &RuntimeConfig,
    insp: &crate::workspace::WorkspaceInspection,
    session_count: usize,
) -> Value {
    json!({
        "workspace": insp,
        "config_source": runtime.source.as_str(),
        "config_path": runtime.config_path,
        "system_prompt_source": runtime.system_prompt_source.as_str(),
        "system_prompt_path": runtime.system_prompt_path,
        "execution_mode": runtime.config.execution_mode.as_str(),
        "actor_sandbox_mode": runtime.config.sandbox.mode.as_str(),
        "base_url": runtime.config.base_url,
        "model": runtime.config.model,
        "network_policy": runtime.config.network_policy.as_str(),
        "session_count": session_count,
    })
}

fn run_status(cli: &Cli, runtime: &RuntimeConfig) -> u8 {
    let format = cli.output_format();
    let stdout_is_tty = io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let insp = match inspect_workspace(&runtime.workspace) {
        Ok(i) => i,
        Err(err) => {
            return emit_cli_error(
                format,
                err.code(),
                &err.to_string(),
                if err.is_gate_error() {
                    EXIT_GATE
                } else {
                    EXIT_RUNTIME
                },
                err.is_gate_error(),
                &mut stdout,
                &mut stderr,
            );
        }
    };

    let store = XdgJsonlStore::new(runtime.xdg.to_store_paths());
    let session_count = store.list_session_ids().map_or(0, |ids| ids.len());

    match format {
        OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
            format,
            "status",
            build_status_json_payload(runtime, &insp, session_count),
            &mut stdout,
        ),
        OutputFormat::Plain => {
            let mut out = format!(
                "workspace: {} ({})\nconfig: {} ({})\nexecution_mode: {}\nactor_sandbox_mode: {}\nbase_url: {} (policy={})\nmodel: {}\nsessions: {}\n",
                insp.state.as_str(),
                sanitize_tty_line(&insp.root.display().to_string(), stdout_is_tty),
                sanitize_tty_line(runtime.source.as_str(), stdout_is_tty),
                sanitize_tty_line(&runtime.config_path.display().to_string(), stdout_is_tty),
                runtime.config.execution_mode.as_str(),
                runtime.config.sandbox.mode.as_str(),
                sanitize_tty_line(&runtime.config.base_url, stdout_is_tty),
                runtime.config.network_policy.as_str(),
                runtime.config.model.as_deref().map_or_else(
                    || "auto-discover".to_string(),
                    |s| sanitize_tty_line(s, stdout_is_tty)
                ),
                session_count
            );
            if let Some(ref head) = insp.head_hash {
                out.push_str(&format!(
                    "head_hash: {}\n",
                    sanitize_tty_line(head, stdout_is_tty)
                ));
            }
            if let Some(energy) = insp.energy {
                out.push_str(&format!("energy: {energy}\n"));
            }
            if let Some(ref detail) = insp.detail {
                out.push_str(&format!(
                    "detail: {}\n",
                    sanitize_tty_line(detail, stdout_is_tty)
                ));
            }
            if let Err(exit) = write_stdout_bytes(&mut stdout, out.as_bytes()) {
                return exit;
            }
            EXIT_OK
        }
    }
}

fn run_config(cli: &Cli, runtime: &RuntimeConfig) -> u8 {
    let format = cli.output_format();
    let stdout_is_tty = io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    let api_key_configured = api_key_from_env().is_some();
    write_config_report(
        format,
        runtime,
        api_key_configured,
        stdout_is_tty,
        &mut stdout,
    )
}

fn write_config_report<WOut: Write>(
    format: OutputFormat,
    runtime: &RuntimeConfig,
    api_key_configured: bool,
    stdout_is_tty: bool,
    stdout: &mut WOut,
) -> u8 {
    let api_key_display = if api_key_configured {
        "[REDACTED]"
    } else {
        "unset"
    };

    match format {
        OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
            format,
            "config",
            json!({
                "config_source": runtime.source.as_str(),
                "config_path": runtime.config_path,
                "system_prompt_source": runtime.system_prompt_source.as_str(),
                "system_prompt_path": runtime.system_prompt_path,
                "api_key_configured": api_key_configured,
                "api_key": api_key_display,
                "xdg": {
                    "config_dir": runtime.xdg.config_dir,
                    "data_dir": runtime.xdg.data_dir,
                    "cache_dir": runtime.xdg.cache_dir,
                    "state_dir": runtime.xdg.state_dir,
                },
                "workspace": runtime.workspace,
                "config": runtime.config,
                "system_prompt": runtime.system_prompt,
            }),
            stdout,
        ),
        OutputFormat::Plain => {
            let toml_repr =
                toml::to_string_pretty(&runtime.config).unwrap_or_else(|e| format!("<error: {e}>"));
            let out = format!(
                "config_source: {} ({})\nsystem_prompt_source: {} ({})\napi_key: {}\nworkspace: {}\n\n{}",
                sanitize_tty_line(runtime.source.as_str(), stdout_is_tty),
                sanitize_tty_line(&runtime.config_path.display().to_string(), stdout_is_tty),
                sanitize_tty_line(runtime.system_prompt_source.as_str(), stdout_is_tty),
                sanitize_tty_line(
                    &runtime.system_prompt_path.display().to_string(),
                    stdout_is_tty
                ),
                api_key_display,
                sanitize_tty_line(&runtime.workspace.display().to_string(), stdout_is_tty),
                if stdout_is_tty {
                    sanitize_strip_ansi(&toml_repr)
                } else {
                    toml_repr
                }
            );
            if let Err(exit) = write_stdout_bytes(stdout, out.as_bytes()) {
                return exit;
            }
            EXIT_OK
        }
    }
}

async fn run_doctor_cmd(cli: &Cli, runtime: &RuntimeConfig) -> u8 {
    let format = cli.output_format();
    let stdout_is_tty = io::stdout().is_terminal();
    let opts = DoctorOptions {
        output_format: format,
        stdout_is_tty,
        exe_path: std::env::current_exe().ok(),
    };
    let mut stdout = io::stdout().lock();
    run_doctor(runtime, opts, &mut stdout).await
}

// ---------------------------------------------------------------------------
// Subcommand: sessions (read-only list/search/show, write fork/rewind)
// ---------------------------------------------------------------------------

async fn run_sessions(cli: &Cli, runtime: &RuntimeConfig, action: &SessionsCommand) -> u8 {
    let format = cli.output_format();
    let stdout_is_tty = io::stdout().is_terminal();
    let stderr_is_tty = io::stderr().is_terminal();
    let store = XdgJsonlStore::new(runtime.xdg.to_store_paths());
    let action_owned = action.clone();

    let res =
        tokio::task::spawn_blocking(move || execute_sessions_action(&store, &action_owned)).await;

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let outcome = match res {
        Ok(r) => r,
        Err(err) => {
            return emit_cli_error(
                format,
                "task_join_error",
                &format!("sessions task failed: {err}"),
                EXIT_RUNTIME,
                false,
                &mut stdout,
                &mut stderr,
            );
        }
    };

    emit_sessions_outcome(
        outcome,
        format,
        stdout_is_tty,
        stderr_is_tty,
        &mut stdout,
        &mut stderr,
    )
}

fn emit_sessions_outcome<WOut: Write, WErr: Write>(
    outcome: Result<SessionActionOutput, (u8, &'static str, String)>,
    format: OutputFormat,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    match outcome {
        Ok(out) => write_session_action_output(&out, format, stdout_is_tty, stdout),
        Err((exit, code, msg)) => emit_cli_error_with_tty(
            format,
            code,
            &msg,
            exit,
            exit == EXIT_GATE,
            stderr_is_tty,
            stdout,
            stderr,
        ),
    }
}

fn write_session_action_output<WOut: Write>(
    outcome: &SessionActionOutput,
    format: OutputFormat,
    stdout_is_tty: bool,
    stdout: &mut WOut,
) -> u8 {
    let san_body = |s: &str| {
        if stdout_is_tty {
            sanitize_strip_ansi(s)
        } else {
            s.to_string()
        }
    };

    match outcome {
        SessionActionOutput::List(sessions) => match format {
            OutputFormat::Json | OutputFormat::StreamJson => {
                let items: Vec<Value> = sessions
                    .iter()
                    .map(|s| {
                        json!({
                            "session_id": s.session_id,
                            "workspace_root": s.workspace_root,
                            "model": s.model,
                            "created_ts": s.created_ts,
                            "updated_ts": s.updated_ts,
                            "turn_count": s.turn_count,
                            "title": s.title,
                            "forked_from": s.forked_from,
                        })
                    })
                    .collect();
                emit_json_success(
                    format,
                    "sessions.list",
                    json!({ "sessions": items }),
                    stdout,
                )
            }
            OutputFormat::Plain => {
                let mut out = String::new();
                if sessions.is_empty() {
                    out.push_str("no sessions found\n");
                } else {
                    for s in sessions {
                        out.push_str(&format!(
                            "{}  turns={}  updated={}  {}\n",
                            sanitize_tty_line(&s.session_id, stdout_is_tty),
                            s.turn_count,
                            sanitize_tty_line(&s.updated_ts, stdout_is_tty),
                            sanitize_tty_line(&s.title, stdout_is_tty)
                        ));
                    }
                }
                if let Err(exit) = write_stdout_bytes(stdout, out.as_bytes()) {
                    return exit;
                }
                EXIT_OK
            }
        },
        SessionActionOutput::Search { query, hits } => match format {
            OutputFormat::Json | OutputFormat::StreamJson => {
                let items: Vec<Value> = hits
                    .iter()
                    .map(|h| {
                        json!({
                            "session_id": h.session_id,
                            "seq": h.seq,
                            "role": h.role,
                            "snippet": h.snippet,
                            "title": h.title,
                            "model": h.model,
                            "updated_ts": h.updated_ts,
                        })
                    })
                    .collect();
                emit_json_success(
                    format,
                    "sessions.search",
                    json!({ "query": query, "hits": items }),
                    stdout,
                )
            }
            OutputFormat::Plain => {
                let mut out = String::new();
                if hits.is_empty() {
                    out.push_str("no matching sessions found\n");
                } else {
                    for h in hits {
                        out.push_str(&format!(
                            "{} seq={} [{}] {}\n",
                            sanitize_tty_line(&h.session_id, stdout_is_tty),
                            h.seq,
                            sanitize_tty_line(&h.role, stdout_is_tty),
                            sanitize_tty_line(&h.snippet, stdout_is_tty)
                        ));
                    }
                }
                if let Err(exit) = write_stdout_bytes(stdout, out.as_bytes()) {
                    return exit;
                }
                EXIT_OK
            }
        },
        SessionActionOutput::Show(detail) => match format {
            OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
                format,
                "sessions.show",
                serde_json::to_value(detail).unwrap_or(Value::Null),
                stdout,
            ),
            OutputFormat::Plain => {
                let mut out = format!(
                    "session: {}\nworkspace: {}\nmodel: {}\nrecords: {} (active={})\n",
                    sanitize_tty_line(&detail.session_id, stdout_is_tty),
                    detail.workspace_root.as_deref().map_or_else(
                        || "none".to_string(),
                        |s| sanitize_tty_line(s, stdout_is_tty)
                    ),
                    detail.model.as_deref().map_or_else(
                        || "none".to_string(),
                        |s| sanitize_tty_line(s, stdout_is_tty)
                    ),
                    detail.total_records,
                    detail.active_records
                );
                for t in &detail.turns {
                    out.push_str(&format!(
                        "\n--- turn {} (record {}) ---\nuser: {}\n",
                        t.turn_id,
                        sanitize_tty_line(&t.record_id, stdout_is_tty),
                        san_body(&t.user_prompt)
                    ));
                    if !t.assistant_content.is_empty() {
                        out.push_str(&format!("assistant: {}\n", san_body(&t.assistant_content)));
                    }
                    if let Some(ref oc) = t.outcome {
                        out.push_str(&format!(
                            "outcome: {}\n",
                            sanitize_tty_line(oc, stdout_is_tty)
                        ));
                    }
                }
                if let Err(exit) = write_stdout_bytes(stdout, out.as_bytes()) {
                    return exit;
                }
                EXIT_OK
            }
        },
        SessionActionOutput::Fork {
            source_id,
            new_session_id,
            file_path,
            records_written,
        } => match format {
            OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
                format,
                "sessions.fork",
                json!({
                    "source_session_id": source_id,
                    "session_id": new_session_id,
                    "file_path": file_path,
                    "records_written": records_written,
                }),
                stdout,
            ),
            OutputFormat::Plain => {
                let msg = format!(
                    "forked {} -> {} ({records_written} records) at {}\n",
                    sanitize_tty_line(source_id, stdout_is_tty),
                    sanitize_tty_line(new_session_id, stdout_is_tty),
                    sanitize_tty_line(&file_path.display().to_string(), stdout_is_tty)
                );
                if let Err(exit) = write_stdout_bytes(stdout, msg.as_bytes()) {
                    return exit;
                }
                EXIT_OK
            }
        },
        SessionActionOutput::Rewind {
            session_id,
            target_id,
            head_record_id,
            seq,
        } => match format {
            OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
                format,
                "sessions.rewind",
                json!({
                    "session_id": session_id,
                    "target_id": target_id,
                    "head_record_id": head_record_id,
                    "seq": seq,
                }),
                stdout,
            ),
            OutputFormat::Plain => {
                let msg = format!(
                    "rewound {} -> target {} (head={}, seq={seq})\n",
                    sanitize_tty_line(session_id, stdout_is_tty),
                    sanitize_tty_line(target_id, stdout_is_tty),
                    sanitize_tty_line(head_record_id, stdout_is_tty),
                );
                if let Err(exit) = write_stdout_bytes(stdout, msg.as_bytes()) {
                    return exit;
                }
                EXIT_OK
            }
        },
    }
}

#[derive(Debug, Clone, Serialize)]
struct SessionTurnView {
    turn_id: u64,
    record_id: String,
    seq: u64,
    user_prompt: String,
    assistant_content: String,
    tool_calls: usize,
    outcome: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct SessionDetailView {
    session_id: String,
    workspace_root: Option<String>,
    model: Option<String>,
    forked_from: Option<String>,
    total_records: usize,
    active_records: usize,
    turns: Vec<SessionTurnView>,
}

enum SessionActionOutput {
    List(Vec<SessionSummary>),
    Search {
        query: String,
        hits: Vec<SearchHit>,
    },
    Show(SessionDetailView),
    Fork {
        source_id: String,
        new_session_id: String,
        file_path: PathBuf,
        records_written: usize,
    },
    Rewind {
        session_id: String,
        target_id: String,
        head_record_id: String,
        seq: u64,
    },
}

fn map_store_error_cli(err: &StoreError) -> (u8, &'static str) {
    match err {
        StoreError::InvalidPath { .. }
        | StoreError::ForkTargetNotFound { .. }
        | StoreError::SessionNotFound { .. }
        | StoreError::NotFound { .. } => {
            let code = match err {
                StoreError::SessionNotFound { .. } | StoreError::NotFound { .. } => {
                    "session_not_found"
                }
                _ => "invalid_session_arg",
            };
            (EXIT_USAGE, code)
        }
        StoreError::SessionLocked { .. } => (EXIT_GATE, "session_locked"),
        StoreError::PermissionError { .. } | StoreError::InvalidFileType { .. } => {
            (EXIT_GATE, "unsafe_session_file")
        }
        StoreError::Corruption { .. } => (EXIT_RUNTIME, "session_corrupt"),
        _ => (EXIT_RUNTIME, "store_error"),
    }
}

fn execute_sessions_action(
    store: &dyn SessionStore,
    action: &SessionsCommand,
) -> Result<SessionActionOutput, (u8, &'static str, String)> {
    match action {
        SessionsCommand::List { limit } => {
            let list = list_sessions_readonly(store, *limit).map_err(|e| {
                (
                    map_store_error_cli(&e).0,
                    map_store_error_cli(&e).1,
                    e.to_string(),
                )
            })?;
            Ok(SessionActionOutput::List(list))
        }
        SessionsCommand::Search { query, limit } => {
            let hits = search_sessions_readonly(store, query, *limit).map_err(|e| {
                (
                    map_store_error_cli(&e).0,
                    map_store_error_cli(&e).1,
                    e.to_string(),
                )
            })?;
            Ok(SessionActionOutput::Search {
                query: query.clone(),
                hits,
            })
        }
        SessionsCommand::Show { id } => {
            let parsed = store.load_readonly(id).map_err(|e| {
                let (ex, cd) = map_store_error_cli(&e);
                (ex, cd, e.to_string())
            })?;
            let active = parsed.active_branch();
            let mut workspace_root = None;
            let mut model = None;
            let mut forked_from = None;
            let mut turns = Vec::new();
            for rec in &active {
                match &rec.kind {
                    RecordKind::SessionStart {
                        workspace_root: wr,
                        model: m,
                        forked_from: ff,
                        ..
                    } => {
                        workspace_root = wr.clone();
                        model = m.clone();
                        forked_from = ff.as_ref().map(|f| f.source_session_id.clone());
                    }
                    RecordKind::MetaUpdate {
                        model: m,
                        workspace_root: wr,
                    } => {
                        if m.is_some() {
                            model = m.clone();
                        }
                        if wr.is_some() {
                            workspace_root = wr.clone();
                        }
                    }
                    RecordKind::Turn { turn } => {
                        let assistant_content = turn
                            .rounds
                            .iter()
                            .filter(|r| !r.content.is_empty())
                            .map(|r| r.content.as_str())
                            .collect::<Vec<_>>()
                            .join("\n");
                        let tool_calls = turn.rounds.iter().map(|r| r.tools.len()).sum();
                        turns.push(SessionTurnView {
                            turn_id: turn.id.as_u64(),
                            record_id: rec.id.clone(),
                            seq: rec.seq,
                            user_prompt: turn.user_prompt.clone(),
                            assistant_content,
                            tool_calls,
                            outcome: turn.outcome.map(|o| format!("{o:?}").to_lowercase()),
                        });
                    }
                    _ => {}
                }
            }
            Ok(SessionActionOutput::Show(SessionDetailView {
                session_id: id.clone(),
                workspace_root,
                model,
                forked_from,
                total_records: parsed.records.len(),
                active_records: active.len(),
                turns,
            }))
        }
        SessionsCommand::Fork {
            id,
            at_turn,
            at_record,
        } => {
            let target = match (at_turn, at_record) {
                (Some(0), _) => {
                    return Err((
                        EXIT_USAGE,
                        "invalid_turn",
                        "--at-turn must be >= 1".to_string(),
                    ));
                }
                (Some(turn_num), None) => {
                    let parsed = store.load_readonly(id).map_err(|e| {
                        let (ex, cd) = map_store_error_cli(&e);
                        (ex, cd, e.to_string())
                    })?;
                    let target_rec_id = parsed
                        .active_branch()
                        .into_iter()
                        .find_map(|rec| match &rec.kind {
                            RecordKind::Turn { turn } if turn.id.as_u64() == *turn_num as u64 => {
                                Some(rec.id.clone())
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            (
                                EXIT_USAGE,
                                "fork_target_not_found",
                                format!("turn {turn_num} not found in session {id}"),
                            )
                        })?;
                    ForkTarget::Id(target_rec_id)
                }
                (None, Some(rec_id)) => ForkTarget::Id(rec_id.clone()),
                (None, None) => ForkTarget::Latest,
                (Some(_), Some(_)) => {
                    return Err((
                        EXIT_USAGE,
                        "conflicting_flags",
                        "cannot pass both --at-turn and --at-record".to_string(),
                    ));
                }
            };
            let fork_res = store.fork_session(id, target).map_err(|e| {
                let (ex, cd) = map_store_error_cli(&e);
                (ex, cd, e.to_string())
            })?;
            Ok(SessionActionOutput::Fork {
                source_id: id.clone(),
                new_session_id: fork_res.session_id,
                file_path: fork_res.file_path,
                records_written: fork_res.records_written,
            })
        }
        SessionsCommand::Rewind {
            id,
            target_id,
            reason,
        } => {
            let mut handle = store.open_session(id).map_err(|e| {
                let (ex, cd) = map_store_error_cli(&e);
                (ex, cd, e.to_string())
            })?;
            let env = handle.rewind_to(target_id, reason.clone()).map_err(|e| {
                let (ex, cd) = map_store_error_cli(&e);
                (ex, cd, e.to_string())
            })?;
            Ok(SessionActionOutput::Rewind {
                session_id: id.clone(),
                target_id: target_id.clone(),
                head_record_id: env.id,
                seq: env.seq,
            })
        }
    }
}

fn list_sessions_readonly(
    store: &dyn SessionStore,
    limit: usize,
) -> Result<Vec<SessionSummary>, StoreError> {
    let ids = store.list_session_ids()?;
    let mut out = Vec::new();
    for sid in ids {
        let Ok(parsed) = store.load_readonly(&sid) else {
            continue;
        };
        let active = parsed.active_branch();
        let mut workspace_root = None;
        let mut model = None;
        let mut forked_from = None;
        let mut created_ts = active.first().map_or_else(String::new, |r| r.ts.clone());
        let updated_ts = active.last().map_or_else(String::new, |r| r.ts.clone());
        let mut turn_count = 0u64;
        let mut title = String::new();
        for rec in &active {
            match &rec.kind {
                RecordKind::SessionStart {
                    workspace_root: wr,
                    model: m,
                    forked_from: ff,
                    ..
                } => {
                    workspace_root = wr.clone();
                    model = m.clone();
                    forked_from = ff.as_ref().map(|f| f.source_session_id.clone());
                    if created_ts.is_empty() {
                        created_ts = rec.ts.clone();
                    }
                }
                RecordKind::MetaUpdate {
                    model: m,
                    workspace_root: wr,
                } => {
                    if m.is_some() {
                        model = m.clone();
                    }
                    if wr.is_some() {
                        workspace_root = wr.clone();
                    }
                }
                RecordKind::Turn { turn } => {
                    turn_count += 1;
                    let p = turn.user_prompt.trim();
                    if title.is_empty() && !p.is_empty() {
                        title = p.chars().take(120).collect();
                    }
                }
                _ => {}
            }
        }
        out.push(SessionSummary {
            session_id: sid,
            workspace_root,
            model,
            created_ts,
            updated_ts,
            turn_count,
            title,
            forked_from,
        });
    }
    out.sort_by(|a, b| {
        b.updated_ts
            .cmp(&a.updated_ts)
            .then_with(|| b.session_id.cmp(&a.session_id))
    });
    out.truncate(limit);
    Ok(out)
}

fn search_sessions_readonly(
    store: &dyn SessionStore,
    query: &str,
    limit: usize,
) -> Result<Vec<SearchHit>, StoreError> {
    let q_lower = query.trim().to_ascii_lowercase();
    if q_lower.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let ids = store.list_session_ids()?;
    let mut hits = Vec::new();
    for sid in ids {
        let Ok(parsed) = store.load_readonly(&sid) else {
            continue;
        };
        let active = parsed.active_branch();
        let mut model = None;
        let mut title = String::new();
        let updated_ts = active.last().map_or_else(String::new, |r| r.ts.clone());
        for rec in &active {
            match &rec.kind {
                RecordKind::SessionStart { model: m, .. } => model = m.clone(),
                RecordKind::MetaUpdate { model: m, .. } if m.is_some() => model = m.clone(),
                RecordKind::Turn { turn } if title.is_empty() => {
                    let p = turn.user_prompt.trim();
                    if !p.is_empty() {
                        title = p.chars().take(120).collect();
                    }
                }
                _ => {}
            }
        }
        for rec in &active {
            if let RecordKind::Turn { turn } = &rec.kind {
                if turn.user_prompt.to_ascii_lowercase().contains(&q_lower) {
                    hits.push(SearchHit {
                        session_id: sid.clone(),
                        seq: rec.seq,
                        role: "user".to_string(),
                        snippet: turn.user_prompt.chars().take(120).collect(),
                        title: title.clone(),
                        model: model.clone(),
                        updated_ts: updated_ts.clone(),
                    });
                }
                for round in &turn.rounds {
                    if round.content.to_ascii_lowercase().contains(&q_lower) {
                        hits.push(SearchHit {
                            session_id: sid.clone(),
                            seq: rec.seq,
                            role: "assistant".to_string(),
                            snippet: round.content.chars().take(120).collect(),
                            title: title.clone(),
                            model: model.clone(),
                            updated_ts: updated_ts.clone(),
                        });
                    }
                }
            }
        }
    }
    hits.sort_by(|a, b| {
        b.updated_ts
            .cmp(&a.updated_ts)
            .then_with(|| b.session_id.cmp(&a.session_id))
            .then_with(|| b.seq.cmp(&a.seq))
    });
    hits.truncate(limit);
    Ok(hits)
}

// ---------------------------------------------------------------------------
// Subcommands: revert, init, gc
// ---------------------------------------------------------------------------

async fn run_revert(cli: &Cli, runtime: RuntimeConfig, force: bool) -> u8 {
    let format = cli.output_format();
    let stdout_is_tty = io::stdout().is_terminal();

    let driver_cfg = DriverConfig {
        trust_law: cli.trust_law,
        ephemeral: true,
        auto_probe_on_start: false,
        ..DriverConfig::default()
    };

    let driver = match EngineDriver::from_runtime_offline(runtime, driver_cfg).await {
        Ok(d) => d,
        Err(err) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return emit_cli_error(
                format,
                err.code(),
                &err.to_string(),
                err.exit_code(),
                err.is_gate_error(),
                &mut stdout,
                &mut stderr,
            );
        }
    };

    let mut session = driver.spawn();
    if session.send(UiCommand::RequestRevert).await.is_err() {
        let _ = session.shutdown().await;
        let mut stdout = io::stdout().lock();
        let mut stderr = io::stderr().lock();
        return emit_cli_error(
            format,
            "driver_closed",
            "engine driver closed before revert",
            EXIT_RUNTIME,
            false,
            &mut stdout,
            &mut stderr,
        );
    }

    let mut committed = None;
    let mut err_out: Option<(u8, String, String, bool)> = None;

    while let Some(ev) = session.recv().await {
        match ev {
            UiEvent::RevertApprovalRequested(view) => {
                if !force
                    && let Some(ref detail) = view.detail
                    && !detail.cas_drifted_paths.is_empty()
                {
                    let drifted = detail.cas_drifted_paths.join(", ");
                    err_out = Some((
                        EXIT_GATE,
                        "cas_conflict".to_string(),
                        format!("CAS conflict: live file(s) changed since commit: {drifted}"),
                        true,
                    ));
                    let _ = session
                        .send(UiCommand::RevertDecision {
                            confirm_id: view.confirm_id,
                            approved: false,
                            force: false,
                        })
                        .await;
                    break;
                }
                if session
                    .send(UiCommand::RevertDecision {
                        confirm_id: view.confirm_id,
                        approved: true,
                        force,
                    })
                    .await
                    .is_err()
                {
                    err_out = Some((
                        EXIT_RUNTIME,
                        "driver_closed".to_string(),
                        "engine driver closed during revert confirmation".to_string(),
                        false,
                    ));
                    break;
                }
            }
            UiEvent::RevertCommitted { outcome, .. } => {
                committed = Some(outcome);
                break;
            }
            UiEvent::Error {
                message,
                code,
                is_gate_error,
            } => {
                let exit = if is_gate_error {
                    EXIT_GATE
                } else {
                    EXIT_RUNTIME
                };
                err_out = Some((
                    exit,
                    code.unwrap_or_else(|| "revert_error".to_string()),
                    message,
                    is_gate_error,
                ));
                break;
            }
            _ => {}
        }
    }

    let _ = session.shutdown().await;
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    if let Some((exit, code, msg, is_gate)) = err_out {
        return emit_cli_error(format, &code, &msg, exit, is_gate, &mut stdout, &mut stderr);
    }
    let Some(outcome) = committed else {
        return emit_cli_error(
            format,
            "revert_incomplete",
            "revert did not complete",
            EXIT_RUNTIME,
            false,
            &mut stdout,
            &mut stderr,
        );
    };

    match format {
        OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
            format,
            "revert",
            json!({
                "reverted_head": outcome.reverted_head,
                "new_head": outcome.new_head,
                "changed_files": outcome.changed_files,
            }),
            &mut stdout,
        ),
        OutputFormat::Plain => {
            let msg = format!(
                "reverted {} -> {} ({} file(s))\n",
                sanitize_tty_line(&outcome.reverted_head, stdout_is_tty),
                outcome.new_head.as_deref().map_or_else(
                    || "none".to_string(),
                    |s| sanitize_tty_line(s, stdout_is_tty)
                ),
                outcome.changed_files
            );
            if let Err(exit) = write_stdout_bytes(&mut stdout, msg.as_bytes()) {
                return exit;
            }
            EXIT_OK
        }
    }
}

fn run_init(format: OutputFormat, force: bool) -> u8 {
    let stdout_is_tty = io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    let xdg = match XdgDirs::resolve() {
        Ok(x) => x,
        Err(err) => {
            return emit_cli_error(
                format,
                "xdg_error",
                &err.to_string(),
                config_error_exit_code(&err),
                false,
                &mut stdout,
                &mut stderr,
            );
        }
    };

    run_init_with_xdg(&xdg, format, force, stdout_is_tty, &mut stdout, &mut stderr)
}

fn run_init_with_xdg<WOut: Write, WErr: Write>(
    xdg: &XdgDirs,
    format: OutputFormat,
    force: bool,
    stdout_is_tty: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    match init_config(xdg, force) {
        Ok(report) => write_init_report(&report, format, stdout_is_tty, stdout),
        Err(err) => emit_cli_error(
            format,
            "init_error",
            &err.to_string(),
            config_error_exit_code(&err),
            false,
            stdout,
            stderr,
        ),
    }
}

fn write_init_report<WOut: Write>(
    report: &InitReport,
    format: OutputFormat,
    stdout_is_tty: bool,
    stdout: &mut WOut,
) -> u8 {
    match format {
        OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
            format,
            "init",
            json!({
                "config_path": report.config_path,
                "system_prompt_path": report.system_prompt_path,
                "overwrote": report.overwrote,
            }),
            stdout,
        ),
        OutputFormat::Plain => {
            let verb = if report.overwrote {
                "reinitialized"
            } else {
                "initialized"
            };
            let msg = format!(
                "{verb} config at {}\n{verb} system prompt at {}\n",
                sanitize_tty_line(&report.config_path.display().to_string(), stdout_is_tty),
                sanitize_tty_line(
                    &report.system_prompt_path.display().to_string(),
                    stdout_is_tty
                )
            );
            if let Err(exit) = write_stdout_bytes(stdout, msg.as_bytes()) {
                return exit;
            }
            EXIT_OK
        }
    }
}

async fn run_gc_cmd(format: OutputFormat, args: &GcArgs) -> u8 {
    let xdg = match XdgDirs::resolve() {
        Ok(x) => x,
        Err(err) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return emit_cli_error(
                format,
                "xdg_error",
                &err.to_string(),
                config_error_exit_code(&err),
                false,
                &mut stdout,
                &mut stderr,
            );
        }
    };

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_gc_with_xdg(&xdg, format, args, &mut stdout, &mut stderr).await
}

async fn run_gc_with_xdg<WOut: Write, WErr: Write>(
    xdg: &XdgDirs,
    format: OutputFormat,
    args: &GcArgs,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    let mut policy = GcPolicy::default();
    if let Some(days) = args.sessions_older_than_days {
        policy.sessions_older_than = Some(Duration::from_secs(days.saturating_mul(86_400)));
    }
    if let Some(days) = args.max_undo_age_days {
        policy.max_undo_age = Duration::from_secs(days.saturating_mul(86_400));
    }
    if let Some(mb) = args.max_undo_total_mb {
        policy.max_undo_total_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(mb) = args.max_cache_mb {
        policy.max_cache_bytes = mb.saturating_mul(1024 * 1024);
    }
    if let Some(turns) = args.max_undo_turns {
        policy.max_undo_turns_per_session = turns;
    }

    let paths = xdg.to_store_paths();
    let res = tokio::task::spawn_blocking(move || run_gc(&paths, &policy)).await;

    let report: GcReport = match res {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            return emit_cli_error(
                format,
                "gc_error",
                &err.to_string(),
                EXIT_RUNTIME,
                false,
                stdout,
                stderr,
            );
        }
        Err(err) => {
            return emit_cli_error(
                format,
                "gc_task_error",
                &format!("gc task failed: {err}"),
                EXIT_RUNTIME,
                false,
                stdout,
                stderr,
            );
        }
    };

    match format {
        OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
            format,
            "gc",
            json!({
                "skipped_contended": report.skipped_contended,
                "skipped_locked_sessions": report.skipped_locked_sessions,
                "removed_undo_turns": report.removed_undo_turns,
                "removed_undo_objects": report.removed_undo_objects,
                "preserved_grace_objects": report.preserved_grace_objects,
                "removed_cache_entries": report.removed_cache_entries,
                "removed_sessions": report.removed_sessions,
                "bytes_reclaimed": report.bytes_reclaimed,
            }),
            stdout,
        ),
        OutputFormat::Plain => {
            let msg = format!(
                "gc complete: contended={} locked_sessions={} removed_undo_turns={} removed_undo_objects={} preserved_grace_objects={} removed_cache_entries={} removed_sessions={} bytes_reclaimed={}\n",
                report.skipped_contended,
                report.skipped_locked_sessions,
                report.removed_undo_turns,
                report.removed_undo_objects,
                report.preserved_grace_objects,
                report.removed_cache_entries,
                report.removed_sessions,
                report.bytes_reclaimed
            );
            if let Err(exit) = write_stdout_bytes(stdout, msg.as_bytes()) {
                return exit;
            }
            EXIT_OK
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand: update (Explicit manual self-update)
// ---------------------------------------------------------------------------

fn update_options_from_args(args: &UpdateArgs) -> UpdateOptions {
    UpdateOptions {
        check: args.check,
        version: args.version.clone(),
        force: args.force,
        // Pass raw --install-dir directly so update.rs enforces absolute path and rejects `.`/`..`.
        install_dir: args.install_dir.clone(),
        current_version: None,
        current_exe_override: None,
    }
}

async fn run_update_cmd_with_transport<T: ReleaseTransport + Send + Sync + 'static>(
    format: OutputFormat,
    args: &UpdateArgs,
    transport: Arc<T>,
) -> u8 {
    let opts = update_options_from_args(args);
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let stdout_is_tty = stdout.is_terminal();
    let stderr_is_tty = stderr.is_terminal();
    run_update_with_transport(
        opts,
        format,
        stdout_is_tty,
        stderr_is_tty,
        transport,
        &mut stdout,
        &mut stderr,
    )
    .await
}

async fn run_update_with_transport<T, WOut, WErr>(
    opts: UpdateOptions,
    format: OutputFormat,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    transport: Arc<T>,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    T: ReleaseTransport + Send + Sync + 'static,
    WOut: Write,
    WErr: Write,
{
    if format == OutputFormat::StreamJson {
        return emit_stream_json_error(
            UPDATE_UNSUPPORTED_STREAM_JSON_CODE,
            UPDATE_UNSUPPORTED_STREAM_JSON_MSG,
            EXIT_USAGE,
            false,
            stdout,
        );
    }
    let outcome = execute_update_blocking(opts, transport).await;
    emit_update_outcome(
        outcome,
        format,
        stdout_is_tty,
        stderr_is_tty,
        stdout,
        stderr,
    )
}

const UPDATE_UNSUPPORTED_STREAM_JSON_CODE: &str = "unsupported_flag";
const UPDATE_UNSUPPORTED_STREAM_JSON_MSG: &str = "len update does not support --stream-json";

async fn execute_update_blocking<T: ReleaseTransport + Send + Sync + 'static>(
    opts: UpdateOptions,
    transport: Arc<T>,
) -> Result<UpdateReport, (u8, &'static str, String, bool)> {
    match tokio::task::spawn_blocking(move || run_update(&opts, transport.as_ref())).await {
        Ok(Ok(report)) => Ok(report),
        Ok(Err(err)) => {
            let exit = err.exit_code();
            let code = err.code();
            let is_gate_error = err.is_gate_error();
            Err((exit, code, err.message, is_gate_error))
        }
        Err(err) => Err((
            EXIT_RUNTIME,
            "task_join_error",
            format!("update task failed: {err}"),
            false,
        )),
    }
}

fn emit_update_outcome<WOut: Write, WErr: Write>(
    outcome: Result<UpdateReport, (u8, &'static str, String, bool)>,
    format: OutputFormat,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    match outcome {
        Ok(report) => write_update_report(&report, format, stdout_is_tty, stdout),
        Err((exit, code, msg, is_gate_error)) => emit_cli_error_with_tty(
            format,
            code,
            &msg,
            exit,
            is_gate_error,
            stderr_is_tty,
            stdout,
            stderr,
        ),
    }
}

fn write_update_report<WOut: Write>(
    report: &UpdateReport,
    format: OutputFormat,
    stdout_is_tty: bool,
    stdout: &mut WOut,
) -> u8 {
    match format {
        OutputFormat::Json => {
            let fields = json!({
                "status": report.status,
                "current_version": report.current_version,
                "target_version": report.target_version,
                "target_path": report.target_path.to_string_lossy(),
                "sha256": report.sha256,
                "checked_only": report.checked_only,
                "installed": report.installed,
            });
            emit_json_success(format, "update", fields, stdout)
        }
        OutputFormat::StreamJson => emit_stream_json_error(
            UPDATE_UNSUPPORTED_STREAM_JSON_CODE,
            UPDATE_UNSUPPORTED_STREAM_JSON_MSG,
            EXIT_USAGE,
            false,
            stdout,
        ),
        OutputFormat::Plain => {
            let current_ver = sanitize_tty_line(&report.current_version.tag(), stdout_is_tty);
            let target_ver = sanitize_tty_line(&report.target_version.tag(), stdout_is_tty);
            let target_path =
                sanitize_tty_line(&report.target_path.display().to_string(), stdout_is_tty);
            let msg = match report.status {
                UpdateStatus::UpToDate => format!(
                    "len is already up to date ({current_ver} at {target_path}; target={target_ver})\n"
                ),
                UpdateStatus::UpdateAvailable => {
                    format!(
                        "update available: {current_ver} -> {target_ver} (target={target_path})\n"
                    )
                }
                UpdateStatus::Updated => match &report.sha256 {
                    Some(digest) => {
                        let clean_sha = sanitize_tty_line(digest, stdout_is_tty);
                        format!(
                            "updated len: {current_ver} -> {target_ver} at {target_path} (sha256={clean_sha})\n"
                        )
                    }
                    None => {
                        format!("updated len: {current_ver} -> {target_ver} at {target_path}\n")
                    }
                },
            };
            if let Err(exit) = write_stdout_bytes(stdout, msg.as_bytes()) {
                return exit;
            }
            EXIT_OK
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand: replay <path> (Deterministic FlightRecorder verification)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ReplayVerificationReport {
    pub verified: bool,
    pub path: PathBuf,
    pub inputs_replayed: usize,
    pub effects_verified: usize,
    pub completions_verified: usize,
    pub turns_replayed: usize,
    pub tool_calls_replayed: usize,
    pub final_phase: String,
    pub mismatch_detail: Option<String>,
}

struct ReplayStep {
    seq: u64,
    input: CoreInput,
    expected_effects: Vec<CoreEffect>,
}

async fn run_replay(cli: &Cli, runtime: &RuntimeConfig, path: &Path) -> u8 {
    let format = cli.output_format();

    let abs_path = match resolve_cli_path(path) {
        Ok(p) => p,
        Err(msg) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return emit_cli_error(
                format,
                "invalid_path",
                &msg,
                EXIT_USAGE,
                false,
                &mut stdout,
                &mut stderr,
            );
        }
    };

    let bytes = match safe_open_regular_read(&abs_path, DEFAULT_FLIGHT_MAX_BYTES as usize) {
        Ok(b) => b,
        Err((exit, code, msg)) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return emit_cli_error(format, code, &msg, exit, false, &mut stdout, &mut stderr);
        }
    };

    let base_policy = runtime.to_core_policy(WorkspaceState::Unmanaged);
    let report = match verify_flight_replay_bytes(&abs_path, &bytes, &base_policy).await {
        Ok(r) => r,
        Err((exit, code, msg)) => {
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return emit_cli_error(format, code, &msg, exit, false, &mut stdout, &mut stderr);
        }
    };

    let stdout_is_tty = io::stdout().is_terminal();
    let stderr_is_tty = io::stderr().is_terminal();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    write_replay_result(
        &report,
        format,
        stdout_is_tty,
        stderr_is_tty,
        &mut stdout,
        &mut stderr,
    )
}

fn write_replay_result<WOut: Write, WErr: Write>(
    report: &ReplayVerificationReport,
    format: OutputFormat,
    stdout_is_tty: bool,
    stderr_is_tty: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    if !report.verified {
        let detail = report
            .mismatch_detail
            .as_deref()
            .unwrap_or("deterministic replay verification mismatch");
        return emit_cli_error_with_tty(
            format,
            "replay_mismatch",
            detail,
            EXIT_GATE,
            true,
            stderr_is_tty,
            stdout,
            stderr,
        );
    }

    match format {
        OutputFormat::Json | OutputFormat::StreamJson => emit_json_success(
            format,
            "replay",
            serde_json::to_value(report).unwrap_or(Value::Null),
            stdout,
        ),
        OutputFormat::Plain => {
            let path_s = sanitize_tty_line(&report.path.display().to_string(), stdout_is_tty);
            let msg = format!(
                "replay verified: {path_s} (inputs={}, effects={}, completions={}, turns={}, tools={}, phase={})\n",
                report.inputs_replayed,
                report.effects_verified,
                report.completions_verified,
                report.turns_replayed,
                report.tool_calls_replayed,
                report.final_phase
            );
            if let Err(exit) = write_stdout_bytes(stdout, msg.as_bytes()) {
                return exit;
            }
            EXIT_OK
        }
    }
}

pub async fn verify_flight_replay_bytes(
    path: &Path,
    bytes: &[u8],
    base_policy: &CorePolicy,
) -> Result<ReplayVerificationReport, (u8, &'static str, String)> {
    let text = std::str::from_utf8(bytes).map_err(|e| {
        (
            EXIT_USAGE,
            "replay_invalid_utf8",
            format!("replay log {} is not valid UTF-8: {e}", path.display()),
        )
    })?;

    let steps = parse_replay_steps(text)?;
    let policy = infer_replay_policy(base_policy, &steps);
    let mock_provider = build_replay_mock_provider(&steps);

    let mut engine = Engine::new(policy);
    let mut now_ms: u64 = 1_000;
    let mut effects_verified = 0usize;
    let mut completions_verified = 0usize;
    let mut tool_calls_replayed = 0usize;
    let mut mismatch_detail: Option<String> = None;

    let cancel = CancellationToken::new();
    for (idx, step) in steps.iter().enumerate() {
        now_ms = now_ms.saturating_add(10);
        if matches!(step.input, CoreInput::ToolFinished { .. }) {
            tool_calls_replayed += 1;
        }
        let actual_effects = engine.step(now_ms, step.input.clone());

        for eff in &actual_effects {
            if let CoreEffect::StartCompletion {
                messages, tools, ..
            } = eff
            {
                let req = crate::provider::CompletionRequest::new(messages.clone(), tools.clone());
                let mut noop_sink = |_delta: StreamDelta| {};
                let _ = mock_provider
                    .chat_completion(req, &mut noop_sink, &cancel)
                    .await;
                completions_verified += 1;
            }
        }

        if actual_effects != step.expected_effects {
            mismatch_detail = Some(format!(
                "step {} (seq={}) effect mismatch: expected {:?}, got {:?}",
                idx + 1,
                step.seq,
                step.expected_effects,
                actual_effects
            ));
            break;
        }
        effects_verified += actual_effects.len();
    }

    Ok(ReplayVerificationReport {
        verified: mismatch_detail.is_none(),
        path: path.to_path_buf(),
        inputs_replayed: steps.len(),
        effects_verified,
        completions_verified,
        turns_replayed: engine.turns().len(),
        tool_calls_replayed,
        final_phase: format!("{:?}", engine.phase()),
        mismatch_detail,
    })
}

fn parse_replay_steps(text: &str) -> Result<Vec<ReplayStep>, (u8, &'static str, String)> {
    let mut steps: Vec<ReplayStep> = Vec::new();
    for (line_idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            (
                EXIT_USAGE,
                "replay_parse_error",
                format!("invalid JSON at line {}: {e}", line_idx + 1),
            )
        })?;
        let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
        let seq = val.get("seq").and_then(Value::as_u64).unwrap_or(0);
        match kind {
            "replay_input" => {
                let payload = val.get("payload").cloned().ok_or_else(|| {
                    (
                        EXIT_USAGE,
                        "replay_parse_error",
                        format!("missing payload for replay_input at line {}", line_idx + 1),
                    )
                })?;
                let input: CoreInput = serde_json::from_value(payload).map_err(|e| {
                    (
                        EXIT_USAGE,
                        "replay_parse_error",
                        format!("invalid CoreInput at line {}: {e}", line_idx + 1),
                    )
                })?;
                steps.push(ReplayStep {
                    seq,
                    input,
                    expected_effects: Vec::new(),
                });
            }
            "replay_effect" => {
                let payload = val.get("payload").cloned().ok_or_else(|| {
                    (
                        EXIT_USAGE,
                        "replay_parse_error",
                        format!("missing payload for replay_effect at line {}", line_idx + 1),
                    )
                })?;
                let eff: CoreEffect = serde_json::from_value(payload).map_err(|e| {
                    (
                        EXIT_USAGE,
                        "replay_parse_error",
                        format!("invalid CoreEffect at line {}: {e}", line_idx + 1),
                    )
                })?;
                let Some(last) = steps.last_mut() else {
                    return Err((
                        EXIT_USAGE,
                        "replay_parse_error",
                        format!(
                            "replay_effect at line {} appeared before any replay_input",
                            line_idx + 1
                        ),
                    ));
                };
                // Older flight logs used DiscardProposal for both defer and reject.
                // Only the explicit Reject input disambiguates that legacy spelling.
                // Keep the recorded ID, ordering and exact replay comparison intact.
                let eff = match (&last.input, eff) {
                    (
                        CoreInput::ProposalDecision {
                            decision: len_core::ProposalUserDecision::Reject,
                            ..
                        },
                        CoreEffect::DiscardProposal { proposal_id },
                    ) => CoreEffect::RejectProposal { proposal_id },
                    (_, effect) => effect,
                };
                last.expected_effects.push(eff);
            }
            _ => {}
        }
    }

    if steps.is_empty() {
        return Err((
            EXIT_USAGE,
            "replay_empty",
            "flight log contains no replay_input events (was it recorded with --log-mode replay?)"
                .to_string(),
        ));
    }
    Ok(steps)
}

fn infer_replay_policy(base: &CorePolicy, steps: &[ReplayStep]) -> CorePolicy {
    let mut policy = base.clone();
    let mut has_mutating = false;
    let mut has_probe = false;

    'outer: for step in steps {
        for eff in &step.expected_effects {
            if let CoreEffect::StartCompletion {
                messages, tools, ..
            } = eff
            {
                if let Some(sys) = messages.first()
                    && sys.role == "system"
                    && let Some(ref c) = sys.content
                {
                    policy.system_prompt.clone_from(c);
                } else {
                    policy.system_prompt.clear();
                }
                policy.tools_enabled = !tools.is_empty();
                if policy.tools_enabled {
                    for t in tools {
                        if let Some(name) = t.pointer("/function/name").and_then(Value::as_str) {
                            match len_core::classify_tool_kind(name) {
                                Some(ToolKind::Mutating | ToolKind::ActorCommand) => {
                                    has_mutating = true;
                                }
                                Some(ToolKind::Probe) => has_probe = true,
                                _ => {}
                            }
                        }
                    }
                    if has_probe {
                        policy.workspace_state = WorkspaceState::Governed;
                    }
                    if !has_mutating && !has_probe {
                        policy.execution_mode = ExecutionMode::ReadOnly;
                    } else if policy.execution_mode == ExecutionMode::ReadOnly {
                        policy.execution_mode = ExecutionMode::Ask;
                    }
                }
                break 'outer;
            }
        }
    }

    if steps.iter().any(|s| {
        matches!(s.input, CoreInput::LawAuthNeeded { .. })
            || s.expected_effects
                .iter()
                .any(|e| matches!(e, CoreEffect::RequestLawApproval { .. }))
    }) {
        policy.workspace_state = WorkspaceState::Governed;
    }

    let mut shadow_active = false;
    let mut saw_shadow_turn_finish = false;
    let mut saw_turn_end_stage = false;
    let mut saw_auto_commit = false;
    let mut saw_ask_prompt = false;

    for step in steps {
        match &step.input {
            CoreInput::ToolFinished {
                shadow_id: Some(_), ..
            } => {
                shadow_active = true;
            }
            CoreInput::CompletionFinished { .. } => {
                let emitted_turn_finished = step
                    .expected_effects
                    .iter()
                    .any(|e| matches!(e, CoreEffect::TurnFinished { .. }));
                let emitted_stage = step
                    .expected_effects
                    .iter()
                    .any(|e| matches!(e, CoreEffect::StageGovernance { .. }));
                if (has_mutating || has_probe)
                    && shadow_active
                    && emitted_turn_finished
                    && !emitted_stage
                {
                    saw_shadow_turn_finish = true;
                }
            }
            CoreInput::ProposalStaged {
                needs_confirm,
                energy_before,
                energy_after,
                ..
            } => {
                if !needs_confirm
                    && step
                        .expected_effects
                        .iter()
                        .any(|e| matches!(e, CoreEffect::CommitProposal { .. }))
                {
                    saw_auto_commit = true;
                    if energy_before == energy_after {
                        policy.workspace_state = WorkspaceState::Unmanaged;
                    }
                } else if step
                    .expected_effects
                    .iter()
                    .any(|e| matches!(e, CoreEffect::RequestProposalApproval { .. }))
                {
                    saw_ask_prompt = true;
                }
            }
            CoreInput::ProposalCommitted { .. }
            | CoreInput::RequestDiscard
            | CoreInput::RevertCommitted { .. }
            | CoreInput::NewSession => {
                shadow_active = false;
            }
            _ => {}
        }

        if step.expected_effects.iter().any(|e| {
            matches!(
                e,
                CoreEffect::StageGovernance {
                    kind: GovernanceKind::TurnEnd,
                    ..
                }
            )
        }) {
            saw_turn_end_stage = true;
        }
    }

    let has_mutating_exec = steps.iter().any(|s| {
        s.expected_effects.iter().any(|e| {
            matches!(
                e,
                CoreEffect::ExecuteTool { name, .. }
                    if matches!(
                        len_core::classify_tool_kind(name),
                        Some(ToolKind::Mutating | ToolKind::ActorCommand | ToolKind::Probe)
                    )
            )
        })
    });

    if saw_auto_commit {
        policy.execution_mode = ExecutionMode::Auto;
    } else if saw_shadow_turn_finish && !saw_turn_end_stage {
        policy.execution_mode = ExecutionMode::Shadow;
    } else if saw_ask_prompt
        || saw_turn_end_stage
        || (policy.execution_mode == ExecutionMode::ReadOnly && has_mutating_exec)
    {
        policy.execution_mode = ExecutionMode::Ask;
    }

    policy.reasoning_history = infer_reasoning_history_policy(policy.reasoning_history, steps);

    policy
}

fn infer_reasoning_history_policy(
    base: ReasoningHistoryPolicy,
    steps: &[ReplayStep],
) -> ReasoningHistoryPolicy {
    let mut active_turns: Vec<Vec<bool>> = Vec::new();
    let mut active_completion_op: Option<OpId> = None;
    let mut current_turn_has_executed_tool = false;
    let mut reasoning_downgraded = false;

    let mut saw_prior_turn_preserved = false;
    let mut saw_prior_turn_omitted = false;
    let mut saw_same_turn_preserved = false;
    let mut saw_same_turn_omitted = false;

    for step in steps {
        match &step.input {
            CoreInput::SubmitUserPrompt { .. } => {
                let busy_notice = step.expected_effects.iter().any(|eff| {
                    matches!(
                        eff,
                        CoreEffect::EmitNotice { message } if message.starts_with("engine is busy")
                    )
                });
                if !busy_notice {
                    active_turns.push(Vec::new());
                    current_turn_has_executed_tool = false;
                }
            }
            CoreInput::CompletionFinished { op_id, outcome } => {
                if active_completion_op == Some(*op_id) {
                    active_completion_op = None;
                    if let Some(cur) = active_turns.last_mut() {
                        cur.push(!outcome.reasoning_content.is_empty());
                    }
                    let exec_calls = outcome.executable_tool_calls();
                    if !exec_calls.is_empty() && outcome.finish_reason != "length" {
                        let all_tools_sync_failed = step
                            .expected_effects
                            .iter()
                            .any(|eff| matches!(eff, CoreEffect::StartCompletion { .. }));
                        let first_tool_sync_failed = step
                            .expected_effects
                            .iter()
                            .find_map(|eff| match eff {
                                CoreEffect::ExecuteTool { call_id, .. } => Some(call_id),
                                _ => None,
                            })
                            .is_some_and(|first_id| {
                                !exec_calls[0].id.trim().is_empty() && first_id != &exec_calls[0].id
                            });
                        if all_tools_sync_failed || first_tool_sync_failed {
                            current_turn_has_executed_tool = true;
                        }
                    }
                }
            }
            CoreInput::ToolFinished { .. } => {
                current_turn_has_executed_tool = true;
            }
            _ => {}
        }

        for eff in &step.expected_effects {
            match eff {
                CoreEffect::SessionReset { .. } => {
                    active_turns.clear();
                    active_completion_op = None;
                    current_turn_has_executed_tool = false;
                }
                CoreEffect::EmitNotice { message }
                    if message.contains("downgraded reasoning_history to omit") =>
                {
                    reasoning_downgraded = true;
                }
                CoreEffect::StartCompletion {
                    op_id,
                    round,
                    messages,
                    ..
                } => {
                    active_completion_op = Some(*op_id);
                    if !reasoning_downgraded && let Some(current_turn) = active_turns.last() {
                        let current_round_count = round.saturating_sub(1);
                        let assistant_msgs: Vec<&ApiMessage> =
                            messages.iter().filter(|m| m.role == "assistant").collect();
                        if current_turn.len() == current_round_count
                            && assistant_msgs.len() >= current_round_count
                        {
                            let prior_assistant_count = assistant_msgs.len() - current_round_count;
                            for (msg, &had_reasoning) in assistant_msgs[prior_assistant_count..]
                                .iter()
                                .zip(current_turn.iter())
                            {
                                if had_reasoning {
                                    if msg.reasoning_content.is_some() {
                                        saw_same_turn_preserved = true;
                                    } else {
                                        saw_same_turn_omitted = true;
                                    }
                                }
                            }

                            let prior_rounds: Vec<bool> = active_turns
                                [..active_turns.len().saturating_sub(1)]
                                .iter()
                                .flat_map(|t| t.iter().copied())
                                .collect();
                            if prior_rounds.len() >= prior_assistant_count {
                                let suffix_start = prior_rounds.len() - prior_assistant_count;
                                for (msg, &had_reasoning) in assistant_msgs[..prior_assistant_count]
                                    .iter()
                                    .zip(prior_rounds[suffix_start..].iter())
                                {
                                    if had_reasoning {
                                        if msg.reasoning_content.is_some() {
                                            saw_prior_turn_preserved = true;
                                        } else {
                                            saw_prior_turn_omitted = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                CoreEffect::TurnFinished { outcome, .. } => {
                    if matches!(
                        outcome,
                        TurnOutcome::Cancelled
                            | TurnOutcome::ContextOverflow
                            | TurnOutcome::ProviderError
                    ) && !current_turn_has_executed_tool
                    {
                        active_turns.pop();
                    }
                    active_completion_op = None;
                    current_turn_has_executed_tool = false;
                }
                _ => {}
            }
        }
    }

    if saw_prior_turn_preserved {
        ReasoningHistoryPolicy::PreserveAll
    } else if saw_same_turn_omitted {
        ReasoningHistoryPolicy::Omit
    } else if (saw_same_turn_preserved && base == ReasoningHistoryPolicy::Omit)
        || (saw_prior_turn_omitted && base == ReasoningHistoryPolicy::PreserveAll)
    {
        ReasoningHistoryPolicy::CurrentTurn
    } else {
        base
    }
}

fn build_replay_mock_provider(steps: &[ReplayStep]) -> ReplayMockProvider {
    let provider = ReplayMockProvider::new("replay-verifier");
    let mut deltas_by_op: BTreeMap<OpId, Vec<StreamDelta>> = BTreeMap::new();

    for step in steps {
        match &step.input {
            CoreInput::CompletionDelta { op_id, delta } => {
                deltas_by_op.entry(*op_id).or_default().push(delta.clone());
            }
            CoreInput::CompletionFinished { op_id, outcome } => {
                let deltas = deltas_by_op.remove(op_id).unwrap_or_default();
                provider.enqueue_turn(ReplayTurn::DeltasAndOutcome {
                    deltas,
                    outcome: outcome.clone(),
                });
            }
            CoreInput::CompletionFailed { op_id, error, .. } => {
                deltas_by_op.remove(op_id);
                provider.enqueue_turn(ReplayTurn::Error(ProviderTransportError::Protocol(
                    error.clone(),
                )));
            }
            _ => {}
        }
    }

    provider
}

#[cfg(test)]
mod tests {
    use super::*;
    use len_core::CompletionOutcome;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    use crate::provider::ReplayMockProvider;
    use crate::store::flight::{FlightConfig, FlightMode};
    use crate::workspace::InMemoryWorkspace;

    struct FailingWriter {
        kind: io::ErrorKind,
    }

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.kind, "simulated write error"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.kind, "simulated flush error"))
        }
    }

    #[test]
    fn cli_rejects_top_level_positional_prompt_and_typos_with_exit_2_and_json_error() {
        // Typo subcommand like `len healht` must fail with clap error (never run as prompt!)
        let err = parse_cli_from(["len", "healht"]).unwrap_err();
        assert_eq!(err.exit_code(), EXIT_USAGE as i32);

        // Stray positional string `len "hello"` must fail with exit 2
        let err2 = parse_cli_from(["len", "hello"]).unwrap_err();
        assert_eq!(err2.exit_code(), EXIT_USAGE as i32);

        // With --json in raw argv, handle_clap_error emits valid schema_version: 1 JSON
        let raw = vec![
            OsString::from("len"),
            OsString::from("healht"),
            OsString::from("--json"),
        ];
        assert_eq!(detect_raw_output_format(&raw), OutputFormat::Json);
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let exit = emit_cli_error(
            detect_raw_output_format(&raw),
            "cli_usage",
            &err.to_string(),
            EXIT_USAGE,
            false,
            &mut out,
            &mut err_buf,
        );
        assert_eq!(exit, EXIT_USAGE);
        let val: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(val["schema_version"], 1);
        assert_eq!(val["ok"], false);
        assert_eq!(val["exit_code"], 2);
    }

    #[test]
    fn cli_parses_all_subcommands_and_global_flags_uniformly() {
        for sub in [
            vec!["len", "health"],
            vec!["len", "status"],
            vec!["len", "config"],
            vec!["len", "doctor"],
            vec!["len", "sessions", "list", "--limit", "10"],
            vec!["len", "sessions", "search", "foo", "--limit", "5"],
            vec!["len", "sessions", "show", "01JTEST"],
            vec!["len", "sessions", "fork", "01JTEST", "--at-turn", "2"],
            vec![
                "len", "sessions", "rewind", "01JTEST", "01JREC", "--reason", "retry",
            ],
            vec!["len", "revert", "--force"],
            vec!["len", "init", "--force"],
            vec!["len", "gc", "--sessions-older-than-days", "30"],
            vec!["len", "replay", "trace.jsonl"],
            vec!["len", "update", "--check"],
            vec![
                "len",
                "update",
                "--version",
                "v1.2.3",
                "--force",
                "--install-dir",
                "/tmp/bin",
            ],
        ] {
            parse_cli_from(sub.clone()).unwrap_or_else(|e| panic!("failed on {sub:?}: {e}"));
        }

        // Global flags across subcommands
        let cli = parse_cli_from([
            "len",
            "status",
            "--json",
            "--mode",
            "shadow",
            "--trust-law",
            "--allow-private-network",
            "--log-file",
            "/tmp/flight.jsonl",
            "--log-mode",
            "replay",
            "--log-sse",
            "--quiet",
        ])
        .unwrap();
        assert!(cli.json);
        assert_eq!(cli.mode, Some(CliExecutionMode::Shadow));
        assert!(cli.trust_law);
        assert!(cli.allow_private_network);
        assert_eq!(cli.log_file, Some(PathBuf::from("/tmp/flight.jsonl")));
        assert_eq!(cli.log_mode, Some(CliLogMode::Replay));
        assert!(cli.log_sse);
        assert!(cli.quiet);

        // --stream-json and --json conflict cleanly
        assert!(parse_cli_from(["len", "status", "--json", "--stream-json"]).is_err());
        // --resume and --continue conflict cleanly
        assert!(parse_cli_from(["len", "--resume", "abc", "--continue"]).is_err());
        // --ephemeral and --resume conflict cleanly
        assert!(parse_cli_from(["len", "--ephemeral", "--resume", "abc"]).is_err());
    }

    #[test]
    fn prompt_file_rejects_symlinks_oversized_nul_and_invalid_utf8() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("real.txt");
        std::fs::write(&target, "real prompt").unwrap();
        let link = tmp.path().join("link.txt");
        symlink(&target, &link).unwrap();

        let (exit_sym, code_sym, _) = read_prompt_file_safe(&link).unwrap_err();
        assert_eq!(exit_sym, EXIT_USAGE);
        assert_eq!(code_sym, "symlink_refused");

        let nul_file = tmp.path().join("nul.txt");
        std::fs::write(&nul_file, b"abc\x00def").unwrap();
        let (exit_nul, code_nul, _) = read_prompt_file_safe(&nul_file).unwrap_err();
        assert_eq!(exit_nul, EXIT_USAGE);
        assert_eq!(code_nul, "prompt_file_nul_byte");

        let bad_utf8 = tmp.path().join("bad.bin");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        let (exit_u8, code_u8, _) = read_prompt_file_safe(&bad_utf8).unwrap_err();
        assert_eq!(exit_u8, EXIT_USAGE);
        assert_eq!(code_u8, "prompt_file_invalid_utf8");

        let big = tmp.path().join("big.txt");
        std::fs::write(&big, vec![b'a'; len_core::MAX_CONFIG_FILE_BYTES + 1]).unwrap();
        let (exit_big, _, _) = read_prompt_file_safe(&big).unwrap_err();
        assert_eq!(exit_big, EXIT_USAGE);

        let ok_text = read_prompt_file_safe(&target).unwrap();
        assert_eq!(ok_text, "real prompt");
    }

    #[test]
    fn legacy_flight_rejection_keeps_proposal_identity_and_distinguishes_defer() {
        use len_core::{ConfirmId, ProposalId, ProposalUserDecision};
        let proposal_id = ProposalId::new(42);
        let discard = CoreEffect::DiscardProposal { proposal_id };
        for decision in [
            ProposalUserDecision::Reject,
            ProposalUserDecision::Defer,
            ProposalUserDecision::Approve,
        ] {
            let input = CoreInput::ProposalDecision {
                confirm_id: ConfirmId::new(8),
                decision,
                feedback: None,
            };
            let log = format!(
                "{}\n{}",
                json!({"kind":"replay_input","payload":input}),
                json!({"kind":"replay_effect","payload":discard})
            );
            let steps = parse_replay_steps(&log).unwrap();
            let expected = if decision == ProposalUserDecision::Reject {
                CoreEffect::RejectProposal { proposal_id }
            } else {
                discard.clone()
            };
            assert_eq!(steps[0].expected_effects, [expected]);
        }
    }

    #[tokio::test]
    async fn flight_replay_verification_succeeds_on_recorded_log_and_detects_tampering() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("logs").join("replay.jsonl");
        let provider = Arc::new(ReplayMockProvider::new("sess-rec").push_turn(
            ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("replayed response".to_string())],
                outcome: CompletionOutcome {
                    content: "replayed response".to_string(),
                    reasoning_content: String::new(),
                    tool_calls: Vec::new(),
                    finish_reason: "stop".to_string(),
                    usage: None,
                    timings: None,
                    wall_ms: 0,
                },
            },
        ));
        let ws = Box::new(InMemoryWorkspace::new(
            WorkspaceState::Unmanaged,
            ExecutionMode::ReadOnly,
        ));
        let mut fc = FlightConfig::new(&log_path);
        fc.mode = FlightMode::Replay;

        let driver = EngineDriver::with_adapters(
            CorePolicy {
                model: "test-model".to_string(),
                execution_mode: ExecutionMode::ReadOnly,
                ..CorePolicy::default()
            },
            provider,
            ws,
            Arc::new(crate::store::EphemeralStore::new()),
            None,
            DriverConfig {
                flight: Some(fc),
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let mut session = driver.spawn();
        session
            .send(UiCommand::SubmitPrompt {
                prompt: "hello replay".to_string(),
            })
            .await
            .unwrap();
        while let Some(ev) = session.recv().await {
            if matches!(ev, UiEvent::TurnFinished { .. }) {
                break;
            }
        }
        session.shutdown().await.unwrap();

        let bytes = std::fs::read(&log_path).unwrap();
        let report = verify_flight_replay_bytes(&log_path, &bytes, &CorePolicy::default())
            .await
            .unwrap();
        assert!(report.verified, "{report:?}");
        assert!(report.inputs_replayed >= 3);
        assert!(report.effects_verified >= 3);
        assert_eq!(report.completions_verified, 1);
        assert_eq!(report.turns_replayed, 1);

        // Tamper a recorded effect -> verification must fail deterministically!
        let disk_str = String::from_utf8(bytes).unwrap();
        let tampered = disk_str.replacen("replayed response", "TAMPERED", 1);
        let bad_report =
            verify_flight_replay_bytes(&log_path, tampered.as_bytes(), &CorePolicy::default())
                .await
                .unwrap();
        assert!(!bad_report.verified);
        assert!(bad_report.mismatch_detail.is_some());

        // Empty / diagnostic-only log must fail with EXIT_USAGE (2)
        let empty_err = verify_flight_replay_bytes(
            &log_path,
            b"{\"kind\":\"diagnostic\"}\n",
            &CorePolicy::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(empty_err.0, EXIT_USAGE);
    }

    #[tokio::test]
    async fn flight_replay_infers_shadow_ask_auto_and_readonly_base_policies_accurately() {
        use len_core::{ApiFunctionCall, ApiToolCall, ProposalUserDecision};

        async fn record_mode_log(
            mode: ExecutionMode,
            run_tool: bool,
            commit_in_shadow: bool,
        ) -> Vec<u8> {
            let tmp = TempDir::new().unwrap();
            let log_path = tmp.path().join("logs").join("flight.jsonl");
            let mut fc = FlightConfig::new(&log_path);
            fc.mode = FlightMode::Replay;

            let mut provider = ReplayMockProvider::new("sess-mode-rec");
            if run_tool {
                provider = provider.push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: CompletionOutcome {
                        content: String::new(),
                        reasoning_content: String::new(),
                        tool_calls: vec![ApiToolCall {
                            id: "tc1".to_string(),
                            kind: "function".to_string(),
                            function: ApiFunctionCall {
                                name: "write_file".to_string(),
                                arguments: json!({"path":"a.txt","content":"v1\n"}).to_string(),
                            },
                        }],
                        finish_reason: "tool_calls".to_string(),
                        usage: None,
                        timings: None,
                        wall_ms: 0,
                    },
                });
            }
            provider = provider.push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("done".to_string())],
                outcome: CompletionOutcome {
                    content: "done".to_string(),
                    reasoning_content: String::new(),
                    tool_calls: Vec::new(),
                    finish_reason: "stop".to_string(),
                    usage: None,
                    timings: None,
                    wall_ms: 0,
                },
            });

            let ws = Box::new(InMemoryWorkspace::new(WorkspaceState::Unmanaged, mode));
            let drv = EngineDriver::with_adapters(
                CorePolicy {
                    model: "test-model".to_string(),
                    execution_mode: mode,
                    ..CorePolicy::default()
                },
                Arc::new(provider),
                ws,
                Arc::new(crate::store::EphemeralStore::new()),
                None,
                DriverConfig {
                    flight: Some(fc),
                    ..DriverConfig::default()
                },
            )
            .await
            .unwrap();

            let mut session = drv.spawn();
            session
                .send(UiCommand::SubmitPrompt {
                    prompt: "go".to_string(),
                })
                .await
                .unwrap();

            let mut saw_turn_finished = false;
            while let Some(ev) = session.recv().await {
                match ev {
                    UiEvent::ProposalApprovalRequested(view) => {
                        let decision = if mode == ExecutionMode::Shadow {
                            ProposalUserDecision::Defer
                        } else {
                            ProposalUserDecision::Approve
                        };
                        session
                            .send(UiCommand::ProposalDecision {
                                confirm_id: view.confirm_id,
                                decision,
                                feedback: None,
                            })
                            .await
                            .unwrap();
                        if mode == ExecutionMode::Shadow {
                            break;
                        }
                    }
                    UiEvent::TurnFinished { .. } => {
                        saw_turn_finished = true;
                        if mode == ExecutionMode::Shadow && commit_in_shadow {
                            session
                                .send(UiCommand::CommitShadow {
                                    message: "shadow".to_string(),
                                })
                                .await
                                .unwrap();
                        } else {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            assert!(saw_turn_finished);
            session.shutdown().await.unwrap();
            std::fs::read(&log_path).unwrap()
        }

        let readonly_base = CorePolicy {
            execution_mode: ExecutionMode::ReadOnly,
            ..CorePolicy::default()
        };

        // 1. Shadow mode WITH RequestCommit -> ProposalStaged -> RequestProposalApproval (from ReadOnly, Ask, and Auto bases)
        let shadow_with_commit = record_mode_log(ExecutionMode::Shadow, true, true).await;
        for base_mode in [
            ExecutionMode::ReadOnly,
            ExecutionMode::Ask,
            ExecutionMode::Auto,
        ] {
            let base = CorePolicy {
                execution_mode: base_mode,
                ..CorePolicy::default()
            };
            let steps =
                parse_replay_steps(std::str::from_utf8(&shadow_with_commit).unwrap()).unwrap();
            assert_eq!(
                infer_replay_policy(&base, &steps).execution_mode,
                ExecutionMode::Shadow
            );
            let rep =
                verify_flight_replay_bytes(Path::new("shadow.jsonl"), &shadow_with_commit, &base)
                    .await
                    .unwrap();
            assert!(
                rep.verified,
                "shadow replay failed for base={base_mode:?}: {rep:?}"
            );
        }

        // 2. Shadow mode WITHOUT RequestCommit
        let shadow_no_commit = record_mode_log(ExecutionMode::Shadow, true, false).await;
        let rep_sh2 = verify_flight_replay_bytes(
            Path::new("shadow2.jsonl"),
            &shadow_no_commit,
            &readonly_base,
        )
        .await
        .unwrap();
        assert!(rep_sh2.verified, "{rep_sh2:?}");

        // 3. Ask mode when NO mutating tool actually ran, verified against ReadOnly base policy!
        let ask_no_tools_used = record_mode_log(ExecutionMode::Ask, false, false).await;
        let steps_ask_unused =
            parse_replay_steps(std::str::from_utf8(&ask_no_tools_used).unwrap()).unwrap();
        assert_eq!(
            infer_replay_policy(&readonly_base, &steps_ask_unused).execution_mode,
            ExecutionMode::Ask
        );
        let rep_ask_unused = verify_flight_replay_bytes(
            Path::new("ask-unused.jsonl"),
            &ask_no_tools_used,
            &readonly_base,
        )
        .await
        .unwrap();
        assert!(rep_ask_unused.verified, "{rep_ask_unused:?}");

        // 4. Ask mode WITH mutating tool executed (even against Auto or ReadOnly base)
        let ask_with_tool = record_mode_log(ExecutionMode::Ask, true, false).await;
        for base_mode in [ExecutionMode::ReadOnly, ExecutionMode::Auto] {
            let base = CorePolicy {
                execution_mode: base_mode,
                ..CorePolicy::default()
            };
            let rep = verify_flight_replay_bytes(Path::new("ask.jsonl"), &ask_with_tool, &base)
                .await
                .unwrap();
            assert!(
                rep.verified,
                "ask replay failed for base={base_mode:?}: {rep:?}"
            );
        }

        // 5. Auto mode WITH mutating tool auto-committed (even against ReadOnly base)
        let auto_with_tool = record_mode_log(ExecutionMode::Auto, true, false).await;
        let rep_auto =
            verify_flight_replay_bytes(Path::new("auto.jsonl"), &auto_with_tool, &readonly_base)
                .await
                .unwrap();
        assert!(rep_auto.verified, "{rep_auto:?}");

        // 6. ReadOnly mode verified against Auto base
        let ro_log = record_mode_log(ExecutionMode::ReadOnly, false, false).await;
        let auto_base = CorePolicy {
            execution_mode: ExecutionMode::Auto,
            ..CorePolicy::default()
        };
        let rep_ro = verify_flight_replay_bytes(Path::new("ro.jsonl"), &ro_log, &auto_base)
            .await
            .unwrap();
        assert!(rep_ro.verified, "{rep_ro:?}");
    }

    #[test]
    fn search_sessions_readonly_orders_newest_first_before_truncating_to_limit() {
        use crate::store::EphemeralStore;
        use crate::store::jsonl::SessionMeta;
        use len_core::{Turn, TurnId};

        let store = EphemeralStore::new();
        for idx in 0..3usize {
            let mut h = store
                .create_session(SessionMeta {
                    workspace_root: None,
                    model: Some("m".to_string()),
                    system_prompt: String::new(),
                    forked_from: None,
                })
                .unwrap();
            // Sleep 2ms so ULIDs are strictly monotonic across creations
            std::thread::sleep(Duration::from_millis(2));
            let turn = Turn {
                id: TurnId::new(1),
                rev: 1,
                user_prompt: format!("needle match #{idx}"),
                rounds: Vec::new(),
                outcome: Some(len_core::TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 100 + idx as u64,
                finished_at_ms: Some(1000 + idx as u64),
            };
            h.append(RecordKind::Turn { turn }).unwrap();
        }

        // Verify empty query / limit 0 return empty
        assert!(
            search_sessions_readonly(&store, "   ", 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            search_sessions_readonly(&store, "needle", 0)
                .unwrap()
                .is_empty()
        );

        let all = list_sessions_readonly(&store, 10).unwrap();
        assert_eq!(all.len(), 3);
        let hits = search_sessions_readonly(&store, "needle", 2).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].session_id, all[0].session_id);
        assert_eq!(hits[1].session_id, all[1].session_id);

        // Deterministic check of full (updated_ts, session_id, seq) descending sort key
        use crate::store::SessionHandle;
        use crate::store::jsonl::{ForkResult, ParsedSession, RECORD_VERSION, RecordEnvelope};
        struct MockSearchStore {
            sessions: BTreeMap<String, Vec<RecordEnvelope>>,
        }
        impl SessionStore for MockSearchStore {
            fn create_session(
                &self,
                _meta: SessionMeta,
            ) -> Result<Box<dyn SessionHandle>, StoreError> {
                unreachable!()
            }
            fn open_session(
                &self,
                _session_id: &str,
            ) -> Result<Box<dyn SessionHandle>, StoreError> {
                unreachable!()
            }
            fn load_readonly(&self, session_id: &str) -> Result<ParsedSession, StoreError> {
                Ok(ParsedSession {
                    records: self.sessions.get(session_id).cloned().unwrap_or_default(),
                    valid_end_offset: 0,
                    torn_tail: None,
                })
            }
            fn fork_session(
                &self,
                _source_session_id: &str,
                _target: ForkTarget,
            ) -> Result<ForkResult, StoreError> {
                unreachable!()
            }
            fn list_session_ids(&self) -> Result<Vec<String>, StoreError> {
                Ok(self.sessions.keys().cloned().collect())
            }
        }
        let mk_turn =
            |seq: u64, id: &str, parent: Option<&str>, ts: &str, prompt: &str| RecordEnvelope {
                v: RECORD_VERSION,
                seq,
                id: id.to_string(),
                parent_id: parent.map(str::to_string),
                ts: ts.to_string(),
                crc32c: 0,
                kind: RecordKind::Turn {
                    turn: Turn {
                        id: TurnId::new(seq),
                        rev: 1,
                        user_prompt: prompt.to_string(),
                        rounds: Vec::new(),
                        outcome: Some(len_core::TurnOutcome::Completed),
                        outcome_detail: None,
                        started_at_ms: 100,
                        finished_at_ms: Some(200),
                    },
                },
            };
        let mut sessions = BTreeMap::new();
        // Oldest ULID ("01J01") has newest updated_ts ("2026-04-01") and 2 matching turns
        sessions.insert(
            "01J01".to_string(),
            vec![
                mk_turn(2, "r2", None, "2026-01-01T00:00:00Z", "needle old-first"),
                mk_turn(
                    3,
                    "r3",
                    Some("r2"),
                    "2026-04-01T00:00:00Z",
                    "needle old-second",
                ),
            ],
        );
        // Middle ULID ("01J02") and Newest ULID ("01J03") share the same updated_ts ("2026-03-01")
        sessions.insert(
            "01J02".to_string(),
            vec![mk_turn(2, "r2", None, "2026-03-01T00:00:00Z", "needle mid")],
        );
        sessions.insert(
            "01J03".to_string(),
            vec![mk_turn(2, "r2", None, "2026-03-01T00:00:00Z", "needle new")],
        );
        let mock = MockSearchStore { sessions };
        let sorted_hits = search_sessions_readonly(&mock, "needle", 3).unwrap();
        let got: Vec<(&str, u64)> = sorted_hits
            .iter()
            .map(|h| (h.session_id.as_str(), h.seq))
            .collect();
        assert_eq!(got, vec![("01J01", 3), ("01J01", 2), ("01J03", 2)]);
    }

    #[test]
    fn sessions_init_and_replay_error_plain_tty_outputs_sanitize_controls_and_bidi() {
        let dirty_osc = "\x1b]52;c;dGVzdA==\x07";
        let dirty_csi = "\x1b[31m";
        let dirty_bidi = "\u{202e}";
        let payload = format!("id{dirty_osc}{dirty_csi}{dirty_bidi}\nline2");

        // 1. sessions list
        let list_out = SessionActionOutput::List(vec![SessionSummary {
            session_id: payload.clone(),
            workspace_root: None,
            model: None,
            created_ts: payload.clone(),
            updated_ts: payload.clone(),
            turn_count: 1,
            title: payload.clone(),
            forked_from: None,
        }]);
        let mut buf_list = Vec::new();
        assert_eq!(
            write_session_action_output(&list_out, OutputFormat::Plain, true, &mut buf_list),
            EXIT_OK
        );
        let s_list = String::from_utf8(buf_list).unwrap();
        assert!(
            !s_list.contains('\x1b') && !s_list.contains('\x07') && !s_list.contains('\u{202e}')
        );
        assert_eq!(
            s_list.lines().count(),
            1,
            "single-line list entry must escape \\n: {s_list:?}"
        );

        // 2. sessions search
        let search_out = SessionActionOutput::Search {
            query: "q".to_string(),
            hits: vec![SearchHit {
                session_id: payload.clone(),
                seq: 1,
                role: payload.clone(),
                snippet: payload.clone(),
                title: payload.clone(),
                model: None,
                updated_ts: payload.clone(),
            }],
        };
        let mut buf_search = Vec::new();
        assert_eq!(
            write_session_action_output(&search_out, OutputFormat::Plain, true, &mut buf_search),
            EXIT_OK
        );
        let s_search = String::from_utf8(buf_search).unwrap();
        assert!(
            !s_search.contains('\x1b')
                && !s_search.contains('\x07')
                && !s_search.contains('\u{202e}')
        );
        assert_eq!(s_search.lines().count(), 1);

        // 3. sessions show
        let show_out = SessionActionOutput::Show(SessionDetailView {
            session_id: payload.clone(),
            workspace_root: Some(payload.clone()),
            model: Some(payload.clone()),
            forked_from: None,
            total_records: 1,
            active_records: 1,
            turns: vec![SessionTurnView {
                turn_id: 1,
                record_id: payload.clone(),
                seq: 1,
                user_prompt: format!("hi{dirty_osc}{dirty_bidi}"),
                assistant_content: format!("ok{dirty_csi}{dirty_bidi}"),
                tool_calls: 0,
                outcome: Some(payload.clone()),
            }],
        });
        let mut buf_show = Vec::new();
        assert_eq!(
            write_session_action_output(&show_out, OutputFormat::Plain, true, &mut buf_show),
            EXIT_OK
        );
        let s_show = String::from_utf8(buf_show).unwrap();
        assert!(
            !s_show.contains('\x1b') && !s_show.contains('\x07') && !s_show.contains('\u{202e}')
        );
        assert!(
            s_show.contains("\\x0a"),
            "show headers must escape \\n: {s_show:?}"
        );

        // 4. sessions fork & rewind
        let fork_out = SessionActionOutput::Fork {
            source_id: payload.clone(),
            new_session_id: payload.clone(),
            file_path: PathBuf::from(format!("/tmp/{payload}.jsonl")),
            records_written: 2,
        };
        let mut buf_fork = Vec::new();
        assert_eq!(
            write_session_action_output(&fork_out, OutputFormat::Plain, true, &mut buf_fork),
            EXIT_OK
        );
        let s_fork = String::from_utf8(buf_fork).unwrap();
        assert!(
            !s_fork.contains('\x1b') && !s_fork.contains('\x07') && !s_fork.contains('\u{202e}')
        );
        assert_eq!(s_fork.lines().count(), 1);

        let rewind_out = SessionActionOutput::Rewind {
            session_id: payload.clone(),
            target_id: payload.clone(),
            head_record_id: payload.clone(),
            seq: 3,
        };
        let mut buf_rewind = Vec::new();
        assert_eq!(
            write_session_action_output(&rewind_out, OutputFormat::Plain, true, &mut buf_rewind),
            EXIT_OK
        );
        let s_rewind = String::from_utf8(buf_rewind).unwrap();
        assert!(
            !s_rewind.contains('\x1b')
                && !s_rewind.contains('\x07')
                && !s_rewind.contains('\u{202e}')
        );
        assert_eq!(s_rewind.lines().count(), 1);

        // 5. init Plain TTY output
        let init_rep = InitReport {
            config_path: PathBuf::from(format!("/tmp/{payload}/config.toml")),
            system_prompt_path: PathBuf::from(format!("/tmp/{payload}/system.md")),
            overwrote: false,
        };
        let mut buf_init = Vec::new();
        assert_eq!(
            write_init_report(&init_rep, OutputFormat::Plain, true, &mut buf_init),
            EXIT_OK
        );
        let s_init = String::from_utf8(buf_init).unwrap();
        assert!(
            !s_init.contains('\x1b') && !s_init.contains('\x07') && !s_init.contains('\u{202e}')
        );
        assert_eq!(s_init.lines().count(), 2);

        // 6. replay_mismatch routes through emit_cli_error uniformly for Json, StreamJson, and Plain TTY stderr
        let bad_replay = ReplayVerificationReport {
            verified: false,
            path: PathBuf::from("/tmp/trace.jsonl"),
            inputs_replayed: 1,
            effects_verified: 0,
            completions_verified: 0,
            turns_replayed: 0,
            tool_calls_replayed: 0,
            final_phase: "Idle".to_string(),
            mismatch_detail: Some(format!("mismatch {dirty_osc}{dirty_bidi}")),
        };
        let mut r_json_out = Vec::new();
        let mut r_json_err = Vec::new();
        assert_eq!(
            write_replay_result(
                &bad_replay,
                OutputFormat::Json,
                false,
                false,
                &mut r_json_out,
                &mut r_json_err,
            ),
            EXIT_GATE
        );
        let v_json: Value = serde_json::from_slice(&r_json_out).unwrap();
        assert_eq!(v_json["schema_version"], 1);
        assert_eq!(v_json["ok"], false);
        assert_eq!(v_json["exit_code"], EXIT_GATE);
        assert_eq!(v_json["error"]["code"], "replay_mismatch");
        assert_eq!(v_json["error"]["is_gate_error"], true);

        let mut r_stream_out = Vec::new();
        let mut r_stream_err = Vec::new();
        assert_eq!(
            write_replay_result(
                &bad_replay,
                OutputFormat::StreamJson,
                false,
                false,
                &mut r_stream_out,
                &mut r_stream_err,
            ),
            EXIT_GATE
        );
        let v_stream: Value = serde_json::from_slice(&r_stream_out).unwrap();
        assert_eq!(v_stream["schema_version"], 1);
        assert_eq!(v_stream["event"], "error");
        assert_eq!(v_stream["ok"], false);
        assert_eq!(v_stream["exit_code"], EXIT_GATE);
        assert_eq!(v_stream["code"], "replay_mismatch");
        assert_eq!(v_stream["is_gate_error"], true);

        let mut r_plain_out = Vec::new();
        let mut r_plain_err = Vec::new();
        assert_eq!(
            write_replay_result(
                &bad_replay,
                OutputFormat::Plain,
                true,
                true,
                &mut r_plain_out,
                &mut r_plain_err,
            ),
            EXIT_GATE
        );
        let s_plain_err = String::from_utf8(r_plain_err).unwrap();
        assert!(
            !s_plain_err.contains('\x1b')
                && !s_plain_err.contains('\x07')
                && !s_plain_err.contains('\u{202e}')
        );
        assert!(s_plain_err.contains("error (replay_mismatch):"));
    }

    #[test]
    fn detect_raw_output_format_tolerates_non_utf8_os_args() {
        use std::os::unix::ffi::OsStringExt;
        let args = vec![
            OsString::from("len"),
            OsString::from_vec(vec![0xff, 0xfe]),
            OsString::from("--json"),
        ];
        assert_eq!(detect_raw_output_format(&args), OutputFormat::Json);
    }

    #[tokio::test]
    async fn flight_replay_infers_preserve_all_and_omit_reasoning_history_policies() {
        use len_core::{ApiFunctionCall, ApiToolCall, ProviderError};

        async fn record_reasoning_log(
            policy_mode: ReasoningHistoryPolicy,
            multi_round_turn1: bool,
            two_turns: bool,
            trigger_422_on_turn2: bool,
        ) -> Vec<u8> {
            let tmp = TempDir::new().unwrap();
            let log_path = tmp.path().join("logs").join("reasoning-replay.jsonl");
            let mut fc = FlightConfig::new(&log_path);
            fc.mode = FlightMode::Replay;

            let mut provider = ReplayMockProvider::new("sess-reasoning-rec");
            if multi_round_turn1 {
                provider = provider.push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: CompletionOutcome {
                        content: String::new(),
                        reasoning_content: "round 1 reasoning".to_string(),
                        tool_calls: vec![ApiToolCall {
                            id: "tc_r1".to_string(),
                            kind: "function".to_string(),
                            function: ApiFunctionCall {
                                name: "list_dir".to_string(),
                                arguments: json!({"path":"."}).to_string(),
                            },
                        }],
                        finish_reason: "tool_calls".to_string(),
                        usage: None,
                        timings: None,
                        wall_ms: 0,
                    },
                });
            }
            provider = provider.push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("turn 1 answer".to_string())],
                outcome: CompletionOutcome {
                    content: "turn 1 answer".to_string(),
                    reasoning_content: "turn 1 reasoning".to_string(),
                    tool_calls: Vec::new(),
                    finish_reason: "stop".to_string(),
                    usage: None,
                    timings: None,
                    wall_ms: 0,
                },
            });

            if two_turns {
                if trigger_422_on_turn2 {
                    provider = provider.push_turn(ReplayTurn::Error(
                        ProviderTransportError::Protocol(ProviderError::HttpStatus {
                            status: 422,
                            message: "unprocessable".to_string(),
                            body: r#"{"error":{"message":"Extra inputs are not permitted: reasoning_content"}}"#
                                .to_string(),
                        }),
                    ));
                }
                provider = provider.push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("turn 2 answer".to_string())],
                    outcome: CompletionOutcome {
                        content: "turn 2 answer".to_string(),
                        reasoning_content: "turn 2 reasoning".to_string(),
                        tool_calls: Vec::new(),
                        finish_reason: "stop".to_string(),
                        usage: None,
                        timings: None,
                        wall_ms: 0,
                    },
                });
            }

            let ws = Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            ));
            let drv = EngineDriver::with_adapters(
                CorePolicy {
                    model: "test-model".to_string(),
                    execution_mode: ExecutionMode::ReadOnly,
                    reasoning_history: policy_mode,
                    ..CorePolicy::default()
                },
                Arc::new(provider),
                ws,
                Arc::new(crate::store::EphemeralStore::new()),
                None,
                DriverConfig {
                    flight: Some(fc),
                    ..DriverConfig::default()
                },
            )
            .await
            .unwrap();

            let mut session = drv.spawn();
            let turn_count = if two_turns { 2 } else { 1 };
            for idx in 1..=turn_count {
                session
                    .send(UiCommand::SubmitPrompt {
                        prompt: format!("prompt {idx}"),
                    })
                    .await
                    .unwrap();
                while let Some(ev) = session.recv().await {
                    if matches!(ev, UiEvent::TurnFinished { .. }) {
                        break;
                    }
                }
            }
            session.shutdown().await.unwrap();
            std::fs::read(&log_path).unwrap()
        }

        // 1. PreserveAll recorded across two turns verifies cleanly from CurrentTurn & Omit bases
        let preserve_log =
            record_reasoning_log(ReasoningHistoryPolicy::PreserveAll, false, true, false).await;
        let preserve_steps =
            parse_replay_steps(std::str::from_utf8(&preserve_log).unwrap()).unwrap();
        for base_hist in [
            ReasoningHistoryPolicy::CurrentTurn,
            ReasoningHistoryPolicy::Omit,
            ReasoningHistoryPolicy::PreserveAll,
        ] {
            let base = CorePolicy {
                reasoning_history: base_hist,
                ..CorePolicy::default()
            };
            assert_eq!(
                infer_replay_policy(&base, &preserve_steps).reasoning_history,
                ReasoningHistoryPolicy::PreserveAll,
                "failed to infer PreserveAll from base={base_hist:?}"
            );
            let rep =
                verify_flight_replay_bytes(Path::new("preserve-all.jsonl"), &preserve_log, &base)
                    .await
                    .unwrap();
            assert!(
                rep.verified,
                "PreserveAll replay failed from {base_hist:?}: {rep:?}"
            );
        }

        // 2. Omit recorded within multi-round turn verifies cleanly from CurrentTurn & PreserveAll bases
        let omit_log = record_reasoning_log(ReasoningHistoryPolicy::Omit, true, false, false).await;
        let omit_steps = parse_replay_steps(std::str::from_utf8(&omit_log).unwrap()).unwrap();
        for base_hist in [
            ReasoningHistoryPolicy::CurrentTurn,
            ReasoningHistoryPolicy::PreserveAll,
            ReasoningHistoryPolicy::Omit,
        ] {
            let base = CorePolicy {
                reasoning_history: base_hist,
                ..CorePolicy::default()
            };
            assert_eq!(
                infer_replay_policy(&base, &omit_steps).reasoning_history,
                ReasoningHistoryPolicy::Omit,
                "failed to infer Omit from base={base_hist:?}"
            );
            let rep = verify_flight_replay_bytes(Path::new("omit.jsonl"), &omit_log, &base)
                .await
                .unwrap();
            assert!(
                rep.verified,
                "Omit replay failed from {base_hist:?}: {rep:?}"
            );
        }

        // 3. CurrentTurn (multi-round turn 1 + turn 2) verifies cleanly even from Omit & PreserveAll bases
        let current_log =
            record_reasoning_log(ReasoningHistoryPolicy::CurrentTurn, true, true, false).await;
        let current_steps = parse_replay_steps(std::str::from_utf8(&current_log).unwrap()).unwrap();
        for base_hist in [
            ReasoningHistoryPolicy::CurrentTurn,
            ReasoningHistoryPolicy::PreserveAll,
            ReasoningHistoryPolicy::Omit,
        ] {
            let base = CorePolicy {
                reasoning_history: base_hist,
                ..CorePolicy::default()
            };
            assert_eq!(
                infer_replay_policy(&base, &current_steps).reasoning_history,
                ReasoningHistoryPolicy::CurrentTurn,
                "failed to infer CurrentTurn from base={base_hist:?}"
            );
            let rep = verify_flight_replay_bytes(Path::new("current.jsonl"), &current_log, &base)
                .await
                .unwrap();
            assert!(
                rep.verified,
                "CurrentTurn replay failed from {base_hist:?}: {rep:?}"
            );
        }

        // 4. PreserveAll + mid-session HTTP 422 downgrade still infers initial PreserveAll and replays
        let downgrade_log =
            record_reasoning_log(ReasoningHistoryPolicy::PreserveAll, false, true, true).await;
        let downgrade_steps =
            parse_replay_steps(std::str::from_utf8(&downgrade_log).unwrap()).unwrap();
        let default_base = CorePolicy::default();
        assert_eq!(
            infer_replay_policy(&default_base, &downgrade_steps).reasoning_history,
            ReasoningHistoryPolicy::PreserveAll
        );
        let rep_dg =
            verify_flight_replay_bytes(Path::new("downgrade.jsonl"), &downgrade_log, &default_base)
                .await
                .unwrap();
        assert!(rep_dg.verified, "422 downgrade replay failed: {rep_dg:?}");
    }

    #[test]
    fn run_sessions_gate_error_emits_is_gate_error_true_in_json_and_stream_json() {
        use crate::store::jsonl::SessionMeta;

        let tmp = TempDir::new().unwrap();
        let xdg = crate::config::XdgDirs {
            config_dir: tmp.path().join("cfg"),
            data_dir: tmp.path().join("data"),
            cache_dir: tmp.path().join("cache"),
            state_dir: tmp.path().join("state"),
        };
        let store = XdgJsonlStore::new(xdg.to_store_paths());
        let handle = store
            .create_session(SessionMeta {
                workspace_root: None,
                model: None,
                system_prompt: String::new(),
                forked_from: None,
            })
            .unwrap();
        let sid = handle.session_id().to_string();

        // Locking session causes rewind to return StoreError::SessionLocked -> EXIT_GATE (3)
        let action = SessionsCommand::Rewind {
            id: sid,
            target_id: "01JTARGET".to_string(),
            reason: None,
        };
        let err_outcome = match execute_sessions_action(&store, &action) {
            Err(e) => e,
            Ok(_) => panic!("expected EXIT_GATE session_locked error"),
        };
        assert!(
            matches!(err_outcome, (EXIT_GATE, "session_locked", _)),
            "expected EXIT_GATE session_locked, got {err_outcome:?}"
        );

        let mut json_out = Vec::new();
        let mut json_err = Vec::new();
        let exit_json = emit_sessions_outcome(
            Err(err_outcome.clone()),
            OutputFormat::Json,
            false,
            false,
            &mut json_out,
            &mut json_err,
        );
        assert_eq!(exit_json, EXIT_GATE);
        let parsed_json: Value = serde_json::from_slice(&json_out).unwrap();
        assert_eq!(parsed_json["schema_version"], 1);
        assert_eq!(parsed_json["ok"], false);
        assert_eq!(parsed_json["exit_code"], EXIT_GATE);
        assert_eq!(parsed_json["error"]["code"], "session_locked");
        assert_eq!(parsed_json["error"]["is_gate_error"], true);

        let mut stream_out = Vec::new();
        let mut stream_err = Vec::new();
        let exit_stream = emit_sessions_outcome(
            Err(err_outcome),
            OutputFormat::StreamJson,
            false,
            false,
            &mut stream_out,
            &mut stream_err,
        );
        assert_eq!(exit_stream, EXIT_GATE);
        let parsed_stream: Value = serde_json::from_slice(&stream_out).unwrap();
        assert_eq!(parsed_stream["schema_version"], 1);
        assert_eq!(parsed_stream["event"], "error");
        assert_eq!(parsed_stream["ok"], false);
        assert_eq!(parsed_stream["exit_code"], EXIT_GATE);
        assert_eq!(parsed_stream["code"], "session_locked");
        assert_eq!(parsed_stream["is_gate_error"], true);

        drop(handle);
    }

    #[test]
    fn cli_stdout_write_errors_return_exit_runtime_for_non_broken_pipe_and_141_for_broken_pipe() {
        // 1. emit_json_success must return EXIT_RUNTIME (1) on non-BrokenPipe, EXIT_SIGPIPE (141) on BrokenPipe
        for fmt in [OutputFormat::Json, OutputFormat::StreamJson] {
            let mut fail_w = FailingWriter {
                kind: io::ErrorKind::StorageFull,
            };
            assert_eq!(
                emit_json_success(fmt, "status", json!({"ok_field": 1}), &mut fail_w),
                EXIT_RUNTIME
            );
            let mut pipe_w = FailingWriter {
                kind: io::ErrorKind::BrokenPipe,
            };
            assert_eq!(
                emit_json_success(fmt, "status", json!({"ok_field": 1}), &mut pipe_w),
                EXIT_SIGPIPE
            );
        }

        // 2. emit_cli_error must return EXIT_RUNTIME (1) on non-BrokenPipe stdout error, EXIT_SIGPIPE on BrokenPipe
        let mut err_buf = Vec::new();
        let mut fail_w = FailingWriter {
            kind: io::ErrorKind::Other,
        };
        assert_eq!(
            emit_cli_error(
                OutputFormat::Json,
                "cli_usage",
                "bad flag",
                EXIT_USAGE,
                false,
                &mut fail_w,
                &mut err_buf,
            ),
            EXIT_RUNTIME
        );
        let mut pipe_w = FailingWriter {
            kind: io::ErrorKind::BrokenPipe,
        };
        assert_eq!(
            emit_cli_error(
                OutputFormat::StreamJson,
                "cli_usage",
                "bad flag",
                EXIT_USAGE,
                false,
                &mut pipe_w,
                &mut err_buf,
            ),
            EXIT_SIGPIPE
        );

        // 3. Plain stdout helpers return EXIT_RUNTIME on non-BrokenPipe, never EXIT_OK
        let mut fail_plain = FailingWriter {
            kind: io::ErrorKind::PermissionDenied,
        };
        assert_eq!(
            write_session_action_output(
                &SessionActionOutput::List(Vec::new()),
                OutputFormat::Plain,
                false,
                &mut fail_plain,
            ),
            EXIT_RUNTIME
        );
        let init_rep = InitReport {
            config_path: PathBuf::from("/tmp/cfg.toml"),
            system_prompt_path: PathBuf::from("/tmp/sys.md"),
            overwrote: false,
        };
        assert_eq!(
            write_init_report(&init_rep, OutputFormat::Plain, false, &mut fail_plain),
            EXIT_RUNTIME
        );
    }

    #[test]
    fn select_launch_target_routes_tui_missing_prompt_oneshot_and_conflicts() {
        // 1. TTY stdin + TTY stdout + Plain + no prompt -> Tui
        assert_eq!(
            select_launch_target(false, false, true, true, false, OutputFormat::Plain),
            LaunchTarget::Tui
        );
        assert_eq!(
            select_launch_target(false, false, true, true, true, OutputFormat::Plain),
            LaunchTarget::Tui
        );

        // 2. TTY + --json / --stream-json + no prompt -> MissingPrompt (exit 2)
        for fmt in [OutputFormat::Json, OutputFormat::StreamJson] {
            assert_eq!(
                select_launch_target(false, false, true, true, false, fmt),
                LaunchTarget::MissingPrompt
            );
            let mut out = Vec::new();
            let mut err = Vec::new();
            let exit = emit_cli_error(
                fmt,
                "missing_prompt",
                "no prompt",
                EXIT_USAGE,
                false,
                &mut out,
                &mut err,
            );
            assert_eq!(exit, EXIT_USAGE);
        }

        // 3. TTY stdin + non-TTY stdout + no prompt -> MissingPrompt (exit 2)
        for fmt in [
            OutputFormat::Plain,
            OutputFormat::Json,
            OutputFormat::StreamJson,
        ] {
            assert_eq!(
                select_launch_target(false, false, true, false, false, fmt),
                LaunchTarget::MissingPrompt
            );
        }

        // 4. Non-TTY stdin + --no-stdin + no prompt -> MissingPrompt (exit 2)
        assert_eq!(
            select_launch_target(false, false, false, false, true, OutputFormat::Plain),
            LaunchTarget::MissingPrompt
        );
        assert_eq!(
            select_launch_target(false, false, false, true, true, OutputFormat::Json),
            LaunchTarget::MissingPrompt
        );

        // 5. Explicit -p / --prompt-file or piped stdin -> Oneshot
        for (stdin_tty, stdout_tty, no_stdin, fmt) in [
            (true, true, false, OutputFormat::Plain),
            (true, false, true, OutputFormat::Json),
            (false, false, true, OutputFormat::StreamJson),
        ] {
            assert_eq!(
                select_launch_target(true, false, stdin_tty, stdout_tty, no_stdin, fmt),
                LaunchTarget::Oneshot
            );
            assert_eq!(
                select_launch_target(false, true, stdin_tty, stdout_tty, no_stdin, fmt),
                LaunchTarget::Oneshot
            );
        }
        for fmt in [
            OutputFormat::Plain,
            OutputFormat::Json,
            OutputFormat::StreamJson,
        ] {
            assert_eq!(
                select_launch_target(false, false, false, false, false, fmt),
                LaunchTarget::Oneshot
            );
            assert_eq!(
                select_launch_target(false, false, false, true, false, fmt),
                LaunchTarget::Oneshot
            );
        }

        // 6. Conflicting -p and --prompt-file -> ConflictingFlags
        assert_eq!(
            select_launch_target(true, true, true, true, false, OutputFormat::Plain),
            LaunchTarget::ConflictingFlags
        );
    }

    #[test]
    fn resolve_cli_path_rejects_empty_and_preserves_dot_segments() {
        assert!(resolve_cli_path(Path::new("")).is_err());
        assert!(resolve_cli_path(Path::new("a\0b")).is_err());
        let resolved = resolve_cli_path(Path::new("logs/../out.jsonl")).unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.ends_with("out.jsonl"));
    }

    #[test]
    fn provider_store_and_config_error_exit_codes_match_law_iv_3() {
        assert_eq!(
            map_provider_err(&ProviderTransportError::TlsFeatureDisabled(
                "no tls".to_string()
            )),
            (EXIT_GATE, "tls_feature_disabled")
        );
        assert_eq!(
            map_provider_err(&ProviderTransportError::NetworkPolicyDenied {
                host: "8.8.8.8".to_string(),
                detail: "public refused".to_string(),
            }),
            (EXIT_GATE, "network_policy_denied")
        );
        assert_eq!(
            map_provider_err(&ProviderTransportError::InvalidEndpoint("bad".to_string())),
            (EXIT_USAGE, "invalid_endpoint")
        );

        assert_eq!(
            map_store_error_cli(&StoreError::SessionNotFound {
                session_id: "01JNONE".to_string()
            }),
            (EXIT_USAGE, "session_not_found")
        );
        assert_eq!(
            map_store_error_cli(&StoreError::NotFound {
                path: PathBuf::from("/tmp/none")
            }),
            (EXIT_USAGE, "session_not_found")
        );
        assert_eq!(
            map_store_error_cli(&StoreError::SessionLocked {
                session_id: "01JLOCK".to_string()
            }),
            (EXIT_GATE, "session_locked")
        );
    }

    #[tokio::test]
    async fn subcommands_health_status_config_init_gc_and_offline_revert_work() {
        let tmp = crate::private_tempdir();
        let xdg = XdgDirs {
            config_dir: tmp.path().join("cfg"),
            data_dir: tmp.path().join("data"),
            cache_dir: tmp.path().join("cache"),
            state_dir: tmp.path().join("state"),
        };
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let mut rt = RuntimeConfig {
            config: crate::config::AppConfig::default(),
            source: crate::config::ConfigSource::BuiltIn,
            config_path: xdg.config_file(),
            system_prompt_source: crate::config::ConfigSource::BuiltIn,
            system_prompt_path: xdg.system_prompt_file(),
            system_prompt: "generic".to_string(),
            xdg: xdg.clone(),
            workspace: ws.clone(),
        };

        // config redaction report
        let mut cfg_out = Vec::new();
        let cfg_code = write_config_report(OutputFormat::Json, &rt, true, false, &mut cfg_out);
        assert_eq!(cfg_code, EXIT_OK);
        let cfg_json: Value = serde_json::from_slice(&cfg_out).unwrap();
        assert_eq!(cfg_json["api_key"], "[REDACTED]");
        assert_eq!(cfg_json["api_key_configured"], true);

        // init + duplicate init error
        let mut init_out = Vec::new();
        let mut init_err = Vec::new();
        assert_eq!(
            run_init_with_xdg(
                &xdg,
                OutputFormat::Json,
                false,
                false,
                &mut init_out,
                &mut init_err
            ),
            EXIT_OK
        );
        assert_eq!(
            run_init_with_xdg(
                &xdg,
                OutputFormat::Json,
                false,
                false,
                &mut Vec::new(),
                &mut Vec::new()
            ),
            EXIT_USAGE
        );

        // gc on empty isolated XDG dirs
        let mut gc_out = Vec::new();
        let mut gc_err = Vec::new();
        let gc_args = GcArgs {
            sessions_older_than_days: None,
            max_undo_age_days: None,
            max_undo_total_mb: None,
            max_cache_mb: None,
            max_undo_turns: None,
        };
        let gc_code =
            run_gc_with_xdg(&xdg, OutputFormat::Json, &gc_args, &mut gc_out, &mut gc_err).await;
        assert_eq!(gc_code, EXIT_OK);
        assert!(!gc_out.is_empty());

        // run_status on Unmanaged workspace
        let cli_status = parse_cli_from(["len", "status", "--json"]).unwrap();
        assert_eq!(run_status(&cli_status, &rt), EXIT_OK);

        // Reserve an unserved loopback port so no local service can affect health.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        rt.config.base_url = format!("https://{}/v1", socket.local_addr().unwrap());
        let cli_health = parse_cli_from(["len", "health", "--json"]).unwrap();
        // The default build rejects HTTPS before connecting. With TLS enabled,
        // the endpoint is allowed but the connection must fail at runtime.
        let expected = if cfg!(feature = "tls") {
            EXIT_RUNTIME
        } else {
            EXIT_GATE
        };
        assert_eq!(run_health(&cli_health, &rt).await, expected);

        // Offline revert must reach NothingToRevert regardless of provider support.
        let cli_revert = parse_cli_from(["len", "revert", "--json"]).unwrap();
        let revert_code = run_revert(&cli_revert, rt, false).await;
        assert_eq!(revert_code, EXIT_GATE);
    }

    #[test]
    fn update_subcommand_parses_all_flags_and_conflicts() {
        let bare = parse_cli_from(["len", "update"]).expect("len update");
        assert_eq!(bare.output_format(), OutputFormat::Plain);
        match bare.command {
            Some(Subcommand::Update(args)) => {
                assert!(!args.check);
                assert_eq!(args.version, None);
                assert!(!args.force);
                assert_eq!(args.install_dir, None);
            }
            other => panic!("expected Subcommand::Update, got {other:?}"),
        }

        let checked = parse_cli_from(["len", "update", "--check"]).expect("len update --check");
        match checked.command {
            Some(Subcommand::Update(args)) => {
                assert!(args.check);
                assert_eq!(args.version, None);
                assert!(!args.force);
                assert_eq!(args.install_dir, None);
            }
            other => panic!("expected Subcommand::Update, got {other:?}"),
        }

        let full = parse_cli_from([
            "len",
            "update",
            "--version",
            "v1.2.3",
            "--force",
            "--install-dir",
            "/tmp/x",
        ])
        .expect("len update with all flags");
        match full.command {
            Some(Subcommand::Update(args)) => {
                assert!(!args.check);
                assert_eq!(args.version.as_deref(), Some("v1.2.3"));
                assert!(args.force);
                assert_eq!(args.install_dir, Some(PathBuf::from("/tmp/x")));
            }
            other => panic!("expected Subcommand::Update, got {other:?}"),
        }

        let json_cli = parse_cli_from(["len", "update", "--json"]).expect("len update --json");
        assert_eq!(json_cli.output_format(), OutputFormat::Json);
        assert!(matches!(json_cli.command, Some(Subcommand::Update(_))));

        let stream_cli =
            parse_cli_from(["len", "update", "--stream-json"]).expect("len update --stream-json");
        assert_eq!(stream_cli.output_format(), OutputFormat::StreamJson);
        assert!(matches!(stream_cli.command, Some(Subcommand::Update(_))));

        let rel = parse_cli_from(["len", "update", "--install-dir", "rel/../x"])
            .expect("raw relative install-dir parses for update.rs validation");
        match rel.command {
            Some(Subcommand::Update(args)) => {
                assert_eq!(args.install_dir, Some(PathBuf::from("rel/../x")));
            }
            other => panic!("expected Subcommand::Update, got {other:?}"),
        }

        let conflict = parse_cli_from(["len", "update", "--json", "--stream-json"]).unwrap_err();
        assert_eq!(conflict.exit_code(), i32::from(EXIT_USAGE));

        // Option values matching subcommand names (e.g. `-p update`, `-p status`) must parse as
        // the option value rather than being hijacked as a subcommand.
        let prompt_update = parse_cli_from([
            "len",
            "--mode",
            "auto",
            "--no-stdin",
            "-p",
            "update",
            "--json",
        ])
        .expect("-p update must parse as prompt");
        assert!(prompt_update.command.is_none());
        assert_eq!(prompt_update.prompt.as_deref(), Some("update"));
        assert!(prompt_update.json);

        let prompt_status = parse_cli_from(["len", "-p", "status"]).expect("-p status");
        assert!(prompt_status.command.is_none());
        assert_eq!(prompt_status.prompt.as_deref(), Some("status"));

        let global_before_sub = parse_cli_from(["len", "--mode", "auto", "update", "--check"])
            .expect("global before sub");
        assert!(matches!(
            global_before_sub.command,
            Some(Subcommand::Update(UpdateArgs { check: true, .. }))
        ));
        assert_eq!(global_before_sub.mode, Some(CliExecutionMode::Auto));

        let help_err = parse_cli_from(["len", "update", "--help"]).unwrap_err();
        assert_eq!(help_err.kind(), ErrorKind::DisplayHelp);
        let help_text = help_err.to_string();
        for flag in ["--check", "--version", "--force", "--install-dir"] {
            assert!(
                help_text.contains(flag),
                "help output missing {flag}: {help_text}"
            );
        }
    }

    #[tokio::test]
    async fn update_rejects_stream_json_before_transport_with_exit_usage_and_schema_v1_error() {
        use crate::update::{MockReleaseTransport, UpdateOptions};
        use std::sync::atomic::Ordering;

        let transport = Arc::new(MockReleaseTransport::default());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_update_with_transport(
            UpdateOptions::default(),
            OutputFormat::StreamJson,
            false,
            false,
            Arc::clone(&transport),
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(exit, EXIT_USAGE);
        assert_eq!(transport.calls.resolve_latest_tag.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.download_asset.load(Ordering::SeqCst), 0);
        assert!(err.is_empty());

        let parsed: Value = serde_json::from_slice(&out).expect("valid stream-json error");
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["event"], "error");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["exit_code"], EXIT_USAGE);
        assert_eq!(parsed["code"], "unsupported_flag");
        assert_eq!(parsed["is_gate_error"], false);
        assert!(
            parsed["message"]
                .as_str()
                .unwrap_or("")
                .contains("--stream-json")
        );

        let mut pipe_w = FailingWriter {
            kind: io::ErrorKind::BrokenPipe,
        };
        let mut pipe_err = Vec::new();
        assert_eq!(
            run_update_with_transport(
                UpdateOptions::default(),
                OutputFormat::StreamJson,
                false,
                false,
                Arc::clone(&transport),
                &mut pipe_w,
                &mut pipe_err,
            )
            .await,
            EXIT_SIGPIPE
        );
        let mut full_w = FailingWriter {
            kind: io::ErrorKind::StorageFull,
        };
        let mut full_err = Vec::new();
        assert_eq!(
            run_update_with_transport(
                UpdateOptions::default(),
                OutputFormat::StreamJson,
                false,
                false,
                Arc::clone(&transport),
                &mut full_w,
                &mut full_err,
            )
            .await,
            EXIT_RUNTIME
        );
        assert_eq!(transport.calls.resolve_latest_tag.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.download_asset.load(Ordering::SeqCst), 0);
    }

    fn make_cli_test_elf64_x86_64_binary(stdout_bytes: &[u8]) -> Vec<u8> {
        let header_size: usize = 64;
        let phdr_size: usize = 56;
        let code_offset: usize = header_size + phdr_size;
        let vaddr: u64 = 0x400_000;
        let entry: u64 = vaddr + code_offset as u64;

        let mut code = Vec::with_capacity(36);
        code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1 (sys_write)
        code.extend_from_slice(&[0xbf, 0x01, 0x00, 0x00, 0x00]); // mov edi, 1 (stdout)
        code.extend_from_slice(&[0x48, 0x8d, 0x35]); // lea rsi, [rip + 19]
        code.extend_from_slice(&19i32.to_le_bytes());
        code.push(0xba); // mov edx, msg_len
        code.extend_from_slice(&(stdout_bytes.len() as u32).to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x05]); // syscall
        code.extend_from_slice(&[0xb8, 0x3c, 0x00, 0x00, 0x00]); // mov eax, 60 (sys_exit)
        code.extend_from_slice(&[0xbf, 0x00, 0x00, 0x00, 0x00]); // mov edi, 0
        code.extend_from_slice(&[0x0f, 0x05]); // syscall
        assert_eq!(code.len(), 36);

        let total_len = code_offset + code.len() + stdout_bytes.len();
        let mut buf = vec![0u8; header_size + phdr_size];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&0x003eu16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&entry.to_le_bytes());
        buf[32..40].copy_from_slice(&(header_size as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&(header_size as u16).to_le_bytes());
        buf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&1u16.to_le_bytes());

        let p = header_size;
        buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes());
        buf[p + 32..p + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[p + 40..p + 48].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        buf.extend_from_slice(&code);
        buf.extend_from_slice(stdout_bytes);
        buf
    }

    #[tokio::test]
    async fn update_json_envelopes_emit_schema_v1_success_and_exit_codes_0_1_2_3() {
        use crate::update::{
            MockReleaseTransport, SemVer, UpdateError, UpdateErrorKind, UpdateOptions,
        };
        use sha2::{Digest, Sha256};

        let tmp = TempDir::new().unwrap();
        let install_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&install_dir).unwrap();
        let expected_target = install_dir.join("len");

        // 1. up_to_date
        let mut out = Vec::new();
        let mut err = Vec::new();
        let t_same = Arc::new(MockReleaseTransport {
            latest_tag: Ok("v1.0.0".to_string()),
            ..Default::default()
        });
        let exit_same = run_update_with_transport(
            UpdateOptions {
                install_dir: Some(install_dir.clone()),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            OutputFormat::Json,
            false,
            false,
            t_same,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(exit_same, EXIT_OK);
        assert!(err.is_empty());
        let v_same: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v_same["schema_version"], 1);
        assert_eq!(v_same["ok"], true);
        assert_eq!(v_same["exit_code"], 0);
        assert_eq!(v_same["command"], "update");
        assert_eq!(v_same["status"], "up_to_date");
        assert_eq!(v_same["current_version"], "v1.0.0");
        assert_eq!(v_same["target_version"], "v1.0.0");
        assert_eq!(
            v_same["target_path"],
            expected_target.to_string_lossy().as_ref()
        );
        assert!(v_same["sha256"].is_null());
        assert_eq!(v_same["checked_only"], false);
        assert_eq!(v_same["installed"], false);

        // 2. update_available (--check)
        out.clear();
        err.clear();
        let t_avail = Arc::new(MockReleaseTransport {
            latest_tag: Ok("v1.2.0".to_string()),
            ..Default::default()
        });
        let exit_avail = run_update_with_transport(
            UpdateOptions {
                check: true,
                install_dir: Some(install_dir.clone()),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            OutputFormat::Json,
            false,
            false,
            t_avail,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(exit_avail, EXIT_OK);
        assert!(err.is_empty());
        let v_avail: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v_avail["schema_version"], 1);
        assert_eq!(v_avail["ok"], true);
        assert_eq!(v_avail["exit_code"], 0);
        assert_eq!(v_avail["command"], "update");
        assert_eq!(v_avail["status"], "update_available");
        assert_eq!(v_avail["current_version"], "v1.0.0");
        assert_eq!(v_avail["target_version"], "v1.2.0");
        assert_eq!(
            v_avail["target_path"],
            expected_target.to_string_lossy().as_ref()
        );
        assert!(v_avail["sha256"].is_null());
        assert_eq!(v_avail["checked_only"], true);
        assert_eq!(v_avail["installed"], false);

        // 3. updated (atomic install via MockReleaseTransport)
        let bin = make_cli_test_elf64_x86_64_binary(b"len 2.0.0\n");
        let expected_sha = format!("{:x}", Sha256::digest(&bin));
        out.clear();
        err.clear();
        let t_install = Arc::new(MockReleaseTransport::with_valid_release("v2.0.0", bin));
        let exit_install = run_update_with_transport(
            UpdateOptions {
                install_dir: Some(install_dir.clone()),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            OutputFormat::Json,
            false,
            false,
            t_install,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(exit_install, EXIT_OK);
        assert!(err.is_empty());
        let v_install: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v_install["schema_version"], 1);
        assert_eq!(v_install["ok"], true);
        assert_eq!(v_install["exit_code"], 0);
        assert_eq!(v_install["command"], "update");
        assert_eq!(v_install["status"], "updated");
        assert_eq!(v_install["current_version"], "v1.0.0");
        assert_eq!(v_install["target_version"], "v2.0.0");
        assert_eq!(
            v_install["target_path"],
            expected_target.to_string_lossy().as_ref()
        );
        assert_eq!(v_install["sha256"], expected_sha);
        assert_eq!(v_install["checked_only"], false);
        assert_eq!(v_install["installed"], true);
        assert!(expected_target.exists());

        // 4. Error envelopes for EXIT_USAGE (2), EXIT_GATE (3), EXIT_RUNTIME (1)
        let sym_target = tmp.path().join("sym_len");
        symlink(&expected_target, &sym_target).unwrap();

        let err_cases = vec![
            (
                UpdateOptions {
                    install_dir: Some(PathBuf::from("")),
                    current_version: Some(SemVer::new(1, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport::default(),
                EXIT_USAGE,
                "invalid_install_dir",
                false,
            ),
            (
                UpdateOptions {
                    install_dir: Some(PathBuf::from("relative/bin")),
                    current_version: Some(SemVer::new(1, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport::default(),
                EXIT_USAGE,
                "invalid_install_dir",
                false,
            ),
            (
                UpdateOptions {
                    version: Some("v1.0.0-rc1".to_string()),
                    install_dir: Some(install_dir.clone()),
                    current_version: Some(SemVer::new(1, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport::default(),
                EXIT_USAGE,
                "invalid_version",
                false,
            ),
            (
                UpdateOptions {
                    version: Some("v1.0.0".to_string()),
                    install_dir: Some(install_dir.clone()),
                    current_version: Some(SemVer::new(2, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport::default(),
                EXIT_GATE,
                "downgrade_refused",
                true,
            ),
            (
                UpdateOptions {
                    current_exe_override: Some(sym_target),
                    current_version: Some(SemVer::new(1, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport {
                    latest_tag: Ok("v2.0.0".to_string()),
                    ..Default::default()
                },
                EXIT_GATE,
                "target_symlink_refused",
                true,
            ),
            (
                UpdateOptions {
                    install_dir: Some(install_dir.clone()),
                    current_version: Some(SemVer::new(1, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport {
                    latest_tag: Ok("v2.0.0".to_string()),
                    checksums: Ok(format!("{}  len-v2.0.0-linux-x86_64\n", "0".repeat(64))),
                    asset_bytes: Ok(make_cli_test_elf64_x86_64_binary(b"len 2.0.0\n")),
                    ..Default::default()
                },
                EXIT_GATE,
                "checksum_mismatch",
                true,
            ),
            (
                UpdateOptions {
                    install_dir: Some(install_dir.clone()),
                    current_version: Some(SemVer::new(1, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport {
                    latest_tag: Err(UpdateError::new(
                        UpdateErrorKind::Transport,
                        "network unreachable",
                    )),
                    ..Default::default()
                },
                EXIT_RUNTIME,
                "transport_error",
                false,
            ),
            (
                UpdateOptions {
                    install_dir: Some(install_dir),
                    current_version: Some(SemVer::new(1, 0, 0)),
                    ..Default::default()
                },
                MockReleaseTransport {
                    latest_tag: Err(UpdateError::new(
                        UpdateErrorKind::CurlNotFound,
                        "curl missing",
                    )),
                    ..Default::default()
                },
                EXIT_RUNTIME,
                "curl_not_found",
                false,
            ),
        ];

        for (opts, transport, expected_exit, expected_code, expected_gate) in err_cases {
            out.clear();
            err.clear();
            let got_exit = run_update_with_transport(
                opts,
                OutputFormat::Json,
                false,
                false,
                Arc::new(transport),
                &mut out,
                &mut err,
            )
            .await;
            assert_eq!(got_exit, expected_exit, "code={expected_code}");
            assert!(err.is_empty());
            let v_err: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(v_err["schema_version"], 1);
            assert_eq!(v_err["ok"], false);
            assert_eq!(v_err["exit_code"], expected_exit);
            assert_eq!(v_err["error"]["code"], expected_code);
            assert_eq!(v_err["error"]["is_gate_error"], expected_gate);
        }
    }

    #[tokio::test]
    async fn update_plain_tty_sanitizes_controls_bidi_and_preserves_sigpipe_exit() {
        use crate::update::{
            MockReleaseTransport, SemVer, UpdateError, UpdateErrorKind, UpdateOptions,
        };

        let dirty_osc = "\x1b]52;c;dGVzdA==\x07";
        let dirty_csi = "\x1b[31m";
        let dirty_bidi = "\u{202e}";

        let tmp = TempDir::new().unwrap();
        let dirty_dir = tmp
            .path()
            .join(format!("bin_{dirty_osc}{dirty_csi}{dirty_bidi}_end"));
        std::fs::create_dir_all(&dirty_dir).unwrap();

        // 1. Plain TTY up_to_date sanitizes dirty path
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit_same = run_update_with_transport(
            UpdateOptions {
                install_dir: Some(dirty_dir.clone()),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            OutputFormat::Plain,
            true,
            true,
            Arc::new(MockReleaseTransport {
                latest_tag: Ok("v1.0.0".to_string()),
                ..Default::default()
            }),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(exit_same, EXIT_OK);
        assert!(err.is_empty());
        let s_same = String::from_utf8(out.clone()).unwrap();
        assert!(
            !s_same.contains('\x1b') && !s_same.contains('\x07') && !s_same.contains('\u{202e}')
        );
        assert_eq!(s_same.lines().count(), 1);
        assert!(s_same.contains("up to date"));

        // 2. Plain TTY update_available sanitizes dirty path
        out.clear();
        err.clear();
        let exit_avail = run_update_with_transport(
            UpdateOptions {
                check: true,
                install_dir: Some(dirty_dir.clone()),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            OutputFormat::Plain,
            true,
            true,
            Arc::new(MockReleaseTransport {
                latest_tag: Ok("v1.3.0".to_string()),
                ..Default::default()
            }),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(exit_avail, EXIT_OK);
        let s_avail = String::from_utf8(out.clone()).unwrap();
        assert!(
            !s_avail.contains('\x1b') && !s_avail.contains('\x07') && !s_avail.contains('\u{202e}')
        );
        assert_eq!(s_avail.lines().count(), 1);
        assert!(s_avail.contains("update available"));

        // 3. Plain TTY updated sanitizes dirty path + includes sha256
        out.clear();
        err.clear();
        let bin = make_cli_test_elf64_x86_64_binary(b"len 2.0.0\n");
        let exit_updated = run_update_with_transport(
            UpdateOptions {
                install_dir: Some(dirty_dir.clone()),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            OutputFormat::Plain,
            true,
            true,
            Arc::new(MockReleaseTransport::with_valid_release("v2.0.0", bin)),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(exit_updated, EXIT_OK);
        let s_updated = String::from_utf8(out.clone()).unwrap();
        assert!(
            !s_updated.contains('\x1b')
                && !s_updated.contains('\x07')
                && !s_updated.contains('\u{202e}')
        );
        assert_eq!(s_updated.lines().count(), 1);
        assert!(s_updated.contains("updated len:"));
        assert!(s_updated.contains("sha256="));

        // 4. Plain TTY stderr sanitizes hostile OSC/CSI/BiDi/newline in transport errors
        out.clear();
        err.clear();
        let exit_err = run_update_with_transport(
            UpdateOptions {
                install_dir: Some(dirty_dir),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            OutputFormat::Plain,
            true,
            true,
            Arc::new(MockReleaseTransport {
                latest_tag: Err(UpdateError::new(
                    UpdateErrorKind::Transport,
                    format!("curl failed {dirty_osc}{dirty_csi}{dirty_bidi}\ninjected line"),
                )),
                ..Default::default()
            }),
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(exit_err, EXIT_RUNTIME);
        assert!(out.is_empty());
        let s_err = String::from_utf8(err).unwrap();
        assert!(!s_err.contains('\x1b') && !s_err.contains('\x07') && !s_err.contains('\u{202e}'));
        assert_eq!(s_err.lines().count(), 1);
        assert!(s_err.contains("error (transport_error):"));

        // 5. BrokenPipe -> EXIT_SIGPIPE (141) and other write error -> EXIT_RUNTIME (1)
        let sample_report = UpdateReport {
            status: UpdateStatus::UpToDate,
            current_version: SemVer::new(1, 0, 0),
            target_version: SemVer::new(1, 0, 0),
            target_path: PathBuf::from("/tmp/len"),
            sha256: None,
            checked_only: false,
            installed: false,
        };
        let mut stream_direct_out = Vec::new();
        assert_eq!(
            write_update_report(
                &sample_report,
                OutputFormat::StreamJson,
                false,
                &mut stream_direct_out
            ),
            EXIT_USAGE
        );
        let stream_direct_val: Value = serde_json::from_slice(&stream_direct_out).unwrap();
        assert_eq!(stream_direct_val["schema_version"], 1);
        assert_eq!(stream_direct_val["code"], "unsupported_flag");

        for fmt in [
            OutputFormat::Plain,
            OutputFormat::Json,
            OutputFormat::StreamJson,
        ] {
            let mut pipe_w = FailingWriter {
                kind: io::ErrorKind::BrokenPipe,
            };
            assert_eq!(
                write_update_report(&sample_report, fmt, false, &mut pipe_w),
                EXIT_SIGPIPE
            );
            let mut full_w = FailingWriter {
                kind: io::ErrorKind::StorageFull,
            };
            assert_eq!(
                write_update_report(&sample_report, fmt, false, &mut full_w),
                EXIT_RUNTIME
            );
        }
    }

    #[tokio::test]
    async fn run_cli_dispatches_update_before_load_runtime_and_preserves_raw_install_dir() {
        use crate::update::MockReleaseTransport;

        let tmp = TempDir::new().unwrap();
        let install_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&install_dir).unwrap();
        let sub_dir = install_dir.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();

        // Control check: the same broken --config fails `status` inside load_runtime_from_cli.
        let cli_status = parse_cli_from([
            "len",
            "--config",
            "/nonexistent/len_broken_config.toml",
            "status",
            "--json",
        ])
        .unwrap();
        let code_status =
            run_cli_with_update_transport(cli_status, Arc::new(MockReleaseTransport::default()))
                .await
                .unwrap_code();
        assert_eq!(code_status, EXIT_USAGE);

        // 1. Broken --config, missing --system-prompt, and nonexistent --workspace still succeed
        // because Subcommand::Update dispatches BEFORE load_runtime_from_cli.
        let cli_ok = parse_cli_from([
            "len",
            "--config",
            "/nonexistent/len_broken_config.toml",
            "--system-prompt",
            "/nonexistent/len_broken_system.md",
            "--workspace",
            "/nonexistent/len_missing_workspace",
            "update",
            "--check",
            "--install-dir",
            install_dir.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        let code_ok = run_cli_with_update_transport(
            cli_ok,
            Arc::new(MockReleaseTransport {
                latest_tag: Ok(format!("v{}", env!("CARGO_PKG_VERSION"))),
                ..Default::default()
            }),
        )
        .await
        .unwrap_code();
        assert_eq!(code_ok, EXIT_OK);
        assert!(!tmp.path().join(".len").exists());
        assert!(!tmp.path().join(".lenrek").exists());

        // 2. --install-dir with `..` segment is passed raw (without resolve_cli_path) and rejected
        // by update.rs with EXIT_USAGE (2), NOT normalized into `install_dir`!
        let dotdot_arg = format!("{}/sub/..", install_dir.display());
        let cli_dotdot = parse_cli_from([
            "len",
            "--config",
            "/nonexistent/len_broken_config.toml",
            "update",
            "--check",
            "--install-dir",
            &dotdot_arg,
            "--json",
        ])
        .unwrap();
        let code_dotdot = run_cli_with_update_transport(
            cli_dotdot,
            Arc::new(MockReleaseTransport {
                latest_tag: Ok(format!("v{}", env!("CARGO_PKG_VERSION"))),
                ..Default::default()
            }),
        )
        .await
        .unwrap_code();
        assert_eq!(code_dotdot, EXIT_USAGE);

        // 3. --stream-json rejected cleanly before config load or transport invocation
        let cli_stream = parse_cli_from([
            "len",
            "--config",
            "/nonexistent/len_broken_config.toml",
            "update",
            "--stream-json",
        ])
        .unwrap();
        let code_stream =
            run_cli_with_update_transport(cli_stream, Arc::new(MockReleaseTransport::default()))
                .await
                .unwrap_code();
        assert_eq!(code_stream, EXIT_USAGE);
    }

    #[tokio::test]
    async fn actor_sandbox_flag_status_payload_and_include_fail_closed_rules() {
        use crate::update::MockReleaseTransport;

        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let inc = ws.join("notes.txt");
        std::fs::write(&inc, "context\n").unwrap();

        // 1. --actor-sandbox overrides runtime sandbox mode and populates status JSON payload
        for (flag, expected) in [
            ("confined", ActorSandboxMode::Confined),
            ("networked", ActorSandboxMode::Networked),
            ("host", ActorSandboxMode::Host),
            ("system", ActorSandboxMode::System),
        ] {
            let cli = parse_cli_from([
                "len",
                "--workspace",
                ws.to_str().unwrap(),
                "--actor-sandbox",
                flag,
                "status",
            ])
            .unwrap();
            let rt = load_runtime_from_cli(&cli).unwrap();
            assert_eq!(rt.config.sandbox.mode, expected);
            let insp = inspect_workspace(&rt.workspace).unwrap();
            let payload = build_status_json_payload(&rt, &insp, 0);
            assert_eq!(payload["actor_sandbox_mode"], expected.as_str());
        }

        // 2. --include rejected fail-closed (EXIT_USAGE=2) on EVERY subcommand
        let subcommand_args: [&[&str]; 10] = [
            &["health"],
            &["status"],
            &["config"],
            &["doctor"],
            &["sessions", "list"],
            &["revert"],
            &["init"],
            &["gc"],
            &["replay", "trace.jsonl"],
            &["update", "--check"],
        ];
        for args in subcommand_args {
            let mut argv = vec!["len", "--include", inc.to_str().unwrap()];
            argv.extend_from_slice(args);
            let cli = parse_cli_from(argv).unwrap();
            let code =
                run_cli_with_update_transport(cli, Arc::new(MockReleaseTransport::default()))
                    .await
                    .unwrap_code();
            assert_eq!(
                code, EXIT_USAGE,
                "--include with subcommand `{args:?}` must exit {EXIT_USAGE}"
            );
        }

        // 3. --include rejected on TUI launch (no prompt/stdin), allowed on Oneshot target
        assert!(matches!(
            reject_include_on_tui_launch(1, LaunchTarget::Tui),
            Err((EXIT_USAGE, "invalid_arguments", _))
        ));
        assert!(reject_include_on_tui_launch(1, LaunchTarget::Oneshot).is_ok());
        assert!(reject_include_on_tui_launch(0, LaunchTarget::Tui).is_ok());

        // 4. Multiple --include paths parsed in order and loaded with prompt
        let cli_prompt = parse_cli_from([
            "len",
            "--workspace",
            ws.to_str().unwrap(),
            "--include",
            "notes.txt",
            "--include",
            inc.to_str().unwrap(),
            "-p",
            "run prompt",
        ])
        .unwrap();
        assert_eq!(cli_prompt.include.len(), 2);
        let merged = load_and_prepend_includes(&ws, &cli_prompt.include, "run prompt").unwrap();
        assert!(merged.ends_with("\n\nrun prompt"));
        assert_eq!(merged.matches("<included_file ").count(), 2);
    }
}
