use std::io::{self, IsTerminal, Read, Write};

use serde_json::json;
use tokio::sync::watch;

use crate::api::{ApiError, BasaltClient};
use crate::cli::Cli;
use crate::config::RuntimeConfig;
use crate::session::{Session, SessionError, TurnEvent};
use crate::tools::ToolRegistry;

pub async fn run_oneshot(cli: &Cli, runtime: &RuntimeConfig, prompt_arg: Option<String>) -> i32 {
    let prompt = match resolve_prompt(prompt_arg) {
        Ok(p) if !p.trim().is_empty() => p,
        Ok(_) => {
            eprintln!("len: empty prompt provided.");
            return 2;
        }
        Err(e) => {
            eprintln!("len: {e}");
            return 2;
        }
    };

    let client = match BasaltClient::new(&runtime.config.base_url) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("len: {e}");
            return 2;
        }
    };

    let tools = ToolRegistry::new(runtime.workspace.clone(), runtime.config.tools.clone());
    let mut session = Session::new(
        runtime.system_prompt.clone(),
        runtime.config.context.fallback_max_context,
    );

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let sig_tx = cancel_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = sig_tx.send(true);
        }
    });

    let stream_stdout = !cli.json && runtime.config.stream;
    let quiet = cli.quiet || cli.json;
    let mut printed_any_stdout = false;
    let mut last_char_newline = false;
    let mut loading_announced = false;

    let result = session
        .run_turn(
            &client,
            &runtime.config,
            &tools,
            prompt,
            |ev| match ev {
                TurnEvent::ModelLoading { percent } => {
                    if !quiet && !loading_announced {
                        loading_announced = true;
                        match percent {
                            Some(p) => eprintln!("[len] Basalt is loading model ({p:.0}%)…"),
                            None => eprintln!("[len] Basalt is loading model…"),
                        }
                    }
                }
                TurnEvent::ContentDelta(chunk) => {
                    if stream_stdout {
                        let mut out = io::stdout().lock();
                        let _ = out.write_all(chunk.as_bytes());
                        let _ = out.flush();
                        printed_any_stdout = true;
                        last_char_newline = chunk.ends_with('\n');
                    }
                }
                TurnEvent::ToolFinished(exec) => {
                    if !quiet {
                        let state = if exec.ok { "ok" } else { "error" };
                        eprintln!(
                            "[tool] {}({}) -> {} ({}ms): {}",
                            exec.name, exec.args_summary, state, exec.duration_ms, exec.preview
                        );
                    }
                }
                TurnEvent::ContextTrimmed {
                    dropped_turns,
                    dropped_messages,
                } => {
                    if !quiet {
                        eprintln!(
                            "[len] trimmed {dropped_turns} older turn(s) ({dropped_messages} messages) to stay within context window"
                        );
                    }
                }
                TurnEvent::RoundNotice(msg) => {
                    if !quiet {
                        eprintln!("[len] {msg}");
                    }
                }
                _ => {}
            },
            &mut cancel_rx,
        )
        .await;

    match result {
        Ok(turn) => {
            if cli.json {
                let doc = json!({
                    "model": runtime.config.model,
                    "base_url": runtime.config.base_url,
                    "workspace": runtime.workspace.display().to_string(),
                    "reply": turn.reply,
                    "reasoning": turn.reasoning,
                    "finish_reason": turn.finish_reason,
                    "trimmed_turns": turn.trimmed_turns,
                    "tools": turn.tool_executions,
                    "usage": {
                        "prompt_tokens": turn.metrics.prompt_tokens,
                        "cached_tokens": turn.metrics.cached_tokens,
                        "completion_tokens": turn.metrics.completion_tokens,
                        "total_prompt_tokens_all_rounds": turn.metrics.total_prompt_tokens_all_rounds,
                        "total_cached_tokens_all_rounds": turn.metrics.total_cached_tokens_all_rounds,
                        "total_completion_tokens_all_rounds": turn.metrics.total_completion_tokens_all_rounds,
                        "max_context": turn.metrics.max_context,
                        "tok_per_sec": turn.metrics.tok_per_sec,
                        "wall_ms": turn.metrics.wall_ms,
                        "rounds": turn.metrics.rounds,
                    }
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
                return 0;
            }

            if !printed_any_stdout {
                print!("{}", turn.reply);
                last_char_newline = turn.reply.ends_with('\n');
            }
            if !last_char_newline {
                println!();
            }

            if !quiet {
                let m = &turn.metrics;
                let pct = if m.max_context > 0 {
                    (m.prompt_tokens as f64 / m.max_context as f64) * 100.0
                } else {
                    0.0
                };
                let speed_part = match m.tok_per_sec {
                    Some(tps) => format!(" speed={tps:.1} tok/s"),
                    None => String::new(),
                };
                let rounds_part = if m.rounds > 1 {
                    format!(
                        " rounds={} sum_in={} (cached={}) sum_out={}",
                        m.rounds,
                        m.total_prompt_tokens_all_rounds,
                        m.total_cached_tokens_all_rounds,
                        m.total_completion_tokens_all_rounds
                    )
                } else {
                    String::new()
                };
                eprintln!(
                    "[len] model={} in={} (cached={}) out={} ctx={}/{} ({:.2}%){}{} wall={:.2}s",
                    runtime.config.model,
                    m.prompt_tokens,
                    m.cached_tokens,
                    m.completion_tokens,
                    m.prompt_tokens,
                    m.max_context,
                    pct,
                    rounds_part,
                    speed_part,
                    (m.wall_ms as f64) / 1000.0
                );
            }
            0
        }
        Err(SessionError::Api(ApiError::Cancelled)) => {
            if printed_any_stdout && !last_char_newline {
                println!();
            }
            eprintln!("len: cancelled.");
            130
        }
        Err(err) => {
            if printed_any_stdout && !last_char_newline {
                println!();
            }
            eprintln!("len: {err}");
            1
        }
    }
}

fn resolve_prompt(explicit: Option<String>) -> Result<String, String> {
    match explicit {
        Some(p) if p == "-" => read_stdin(),
        Some(p) => Ok(p),
        None => {
            if !io::stdin().is_terminal() {
                read_stdin()
            } else {
                Err("no prompt provided".to_string())
            }
        }
    }
}

fn read_stdin() -> Result<String, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin as UTF-8: {e}"))?;
    Ok(buf)
}
