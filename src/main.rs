mod api;
mod cli;
mod config;
mod editor;
mod markdown;
mod oneshot;
mod session;
mod tools;
mod tui;

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use clap::Parser;

use crate::api::BasaltClient;
use crate::cli::{Cli, Command};
use crate::config::{ReloadOverrides, RuntimeConfig};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match RuntimeConfig::load(&cli) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("len: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(cmd) = &cli.command {
        let code = match cmd {
            Command::Health => run_health_cmd(&runtime).await,
            Command::Status => run_status_cmd(&runtime).await,
            Command::Config => run_config_cmd(&runtime),
        };
        return ExitCode::from(code as u8);
    }

    let explicit = cli.explicit_prompt();
    let stdin_is_tty = io::stdin().is_terminal();
    let stdout_is_tty = io::stdout().is_terminal();

    let code = if explicit.is_some() || !stdin_is_tty || !stdout_is_tty {
        oneshot::run_oneshot(&cli, &runtime, explicit).await
    } else {
        let overrides = ReloadOverrides::from(&cli);
        tui::run_tui(runtime, overrides).await
    };

    ExitCode::from(code as u8)
}

async fn run_health_cmd(runtime: &RuntimeConfig) -> i32 {
    let client = match BasaltClient::new(&runtime.config.base_url) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("len: {e}");
            return 2;
        }
    };

    match client.check_health().await {
        Ok(h) => {
            println!("status:      {}", h.status);
            println!(
                "model:       {}",
                h.model.as_deref().unwrap_or(&runtime.config.model)
            );
            println!("loaded:      {}", h.loaded);
            if h.loading {
                match h.percent {
                    Some(p) => println!("loading:     true ({p:.1}%)"),
                    None => println!("loading:     true"),
                }
            }
            if let Some(ctx) = h.max_context {
                println!("max_context: {ctx}");
            }
            if let Some(svc) = h.service {
                println!("service:     {svc}");
            }
            if let Ok(models) = client.list_models().await {
                let desc: Vec<String> = models
                    .into_iter()
                    .map(|m| match (m.status, m.n_ctx) {
                        (Some(st), Some(ctx)) => format!("{} ({st}, n_ctx={ctx})", m.id),
                        (Some(st), None) => format!("{} ({st})", m.id),
                        (None, Some(ctx)) => format!("{} (n_ctx={ctx})", m.id),
                        (None, None) => m.id,
                    })
                    .collect();
                if !desc.is_empty() {
                    println!("v1/models:   {}", desc.join(", "));
                }
            }
            0
        }
        Err(e) => {
            eprintln!("len: {e}");
            1
        }
    }
}

async fn run_status_cmd(runtime: &RuntimeConfig) -> i32 {
    println!(
        "len {} (native local Basalt client)",
        env!("CARGO_PKG_VERSION")
    );
    println!("endpoint:      {}", runtime.config.base_url);
    println!("model:         {}", runtime.config.model);
    println!("workspace:     {}", runtime.workspace.display());
    println!("config_path:   {}", runtime.config_path.display());
    println!("system_prompt: {}", runtime.system_prompt_path.display());
    println!(
        "tools:         {} (max_rounds={})",
        if runtime.config.tools.enabled {
            "enabled [list_dir, read_file, search_text]"
        } else {
            "disabled"
        },
        runtime.config.tools.max_rounds
    );
    println!(
        "generation:    stream={} max_tokens={} reasoning={}",
        runtime.config.stream,
        runtime
            .config
            .generation
            .max_tokens
            .map(|n| n.to_string())
            .unwrap_or_else(|| "context".to_string()),
        runtime
            .config
            .generation
            .reasoning_effort
            .as_deref()
            .unwrap_or("xhigh")
    );
    println!(
        "context:       fallback_max={} reserve={} policy={}",
        runtime.config.context.fallback_max_context,
        runtime.config.context.reserve_tokens,
        runtime.config.context.policy.as_str()
    );
    println!("---");
    run_health_cmd(runtime).await
}

fn run_config_cmd(runtime: &RuntimeConfig) -> i32 {
    println!("# Config file:        {}", runtime.config_path.display());
    println!(
        "# System prompt file: {}",
        runtime.system_prompt_path.display()
    );
    println!();
    match toml::to_string_pretty(&runtime.config) {
        Ok(s) => print!("{s}"),
        Err(e) => {
            eprintln!("len: failed to serialize config: {e}");
            return 1;
        }
    }
    println!("\n# System prompt contents:");
    if runtime.system_prompt.is_empty() {
        println!("(empty)");
    } else {
        println!("{}", runtime.system_prompt);
    }
    0
}
