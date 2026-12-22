//! The `system` tier: Law III.5 on real files and real processes.
use super::*;
use len::workspace::{SystemCommandRunner, SystemWorkspace, UnmanagedStorageRoots, open_workspace};
use len_core::ActorSandboxMode;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

struct Machine {
    _tmp: TempDir,
    home: PathBuf,
}

impl Machine {
    /// A whole home directory, with `len`'s own storage inside the workspace.
    fn new() -> Self {
        let tmp = private_tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir_all(home.join(".config/len")).unwrap();
        fs::write(home.join(".config/len/config.toml"), "schema_version = 1\n").unwrap();
        Self { _tmp: tmp, home }
    }

    fn config(&self, mode: ExecutionMode) -> WorkspaceConfig {
        let mut config = WorkspaceConfig {
            execution_mode: mode,
            unmanaged_roots: Some(UnmanagedStorageRoots {
                home: Some(self.home.clone()),
                ..Default::default()
            }),
            protected_dirs: vec![
                self.home.join(".config/len"),
                self.home.join(".local/share/len"),
            ],
            ..Default::default()
        };
        config.actor_sandbox.mode = ActorSandboxMode::System;
        config
    }

    fn open(&self, mode: ExecutionMode) -> SystemWorkspace {
        SystemWorkspace::open_with_runner(
            &self.home,
            self.config(mode),
            SystemCommandRunner::via(len_bin()),
        )
        .unwrap()
    }
}

fn call(ws: &mut dyn Workspace, tool: &str, args: Value) -> (bool, Value) {
    call_with(ws, tool, args, &ToolContext::default())
}

fn call_with(
    ws: &mut dyn Workspace,
    tool: &str,
    args: Value,
    ctx: &ToolContext<'_>,
) -> (bool, Value) {
    let result = ws.execute_tool(tool, &args.to_string(), ctx);
    let output = serde_json::from_str(&result.output_for_api).unwrap();
    (result.ok, output)
}

fn run(ws: &mut dyn Workspace, command: &str) -> Value {
    call(ws, "run_command", json!({ "command": command })).1
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn commands_act_on_the_live_system_from_a_home_directory() {
    let machine = Machine::new();
    let mut ws = machine.open(ExecutionMode::Auto);
    let out = run(
        &mut ws,
        "mkdir -p tool/.venv && echo kept > tool/.venv/marker && pwd && grep NoNewPrivs /proc/self/status",
    );
    assert_eq!(out["exit_code"], 0, "{out}");
    let stdout = out["stdout"].as_str().unwrap();
    assert!(stdout.contains(machine.home.to_str().unwrap()), "{out}");
    assert!(stdout.contains("NoNewPrivs:\t0"), "{out}");
    // A shadow would have dropped this directory from publication.
    assert_eq!(
        fs::read_to_string(machine.home.join("tool/.venv/marker")).unwrap(),
        "kept\n"
    );
    let out = call(
        &mut ws,
        "run_command",
        json!({ "command": "ls -A", "cwd": "tool" }),
    )
    .1;
    assert_eq!(out["stdout"], ".venv\n");
    assert!(ws.active_shadow_id().is_none());
    assert!(!machine.home.join(".cache/len").exists());
}

#[test]
fn the_trampoline_leaves_the_terminal_so_a_password_prompt_cannot_reach_it() {
    // Run it on a fresh terminal. A command that could open `/dev/tty` would say so.
    let terminal = "import os,sys,pty\n\
        pid,fd=pty.fork()\n\
        if pid==0: os.execv(sys.argv[1],sys.argv[1:])\n\
        out=b''\n\
        while True:\n\
        \x20try: chunk=os.read(fd,4096)\n\
        \x20except OSError: break\n\
        \x20if not chunk: break\n\
        \x20out+=chunk\n\
        sys.stdout.write(out.decode())";
    let probe = "if (: </dev/tty) 2>/dev/null; then echo has-tty; else echo no-tty; fi";
    let run = |shell: &str| {
        let out = Command::new("python3")
            .args(["-c", terminal, "/bin/sh", "-c", shell, len_bin(), probe])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    assert_eq!(run("eval \"$1\""), "has-tty");
    assert_eq!(
        run("\"$0\" --internal-len-system-exec $$ \"$1\"; true"),
        "no-tty"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headless_system_access_works_in_a_home_directory_without_leaking_secrets() {
    let command =
        "echo key=[$SERVICE_API_KEY$LEN_API_KEY] plain=$PLAIN home=$HOME > \"$HOME/seen\"";
    let args = json!({ "command": command }).to_string();
    let srv = spawn_mock_server(move |method, path, turn_idx| {
        let args = args.clone();
        chat_mock_reply(method, path, turn_idx, "m", move |turn| {
            if turn == 0 {
                MockHttpReply::sse(&[
                    &sse_tool_call_chunk(&[("run", "run_command", &args)]),
                    "data: [DONE]",
                ])
            } else {
                MockHttpReply::sse(&[&sse_text_chunk("done"), "data: [DONE]"])
            }
        })
    })
    .await;
    let xdg = IsolatedXdg::new();
    let mut cmd = xdg.command();
    cmd.args(["-p", "go", "--mode", "auto", "--actor-sandbox", "system"])
        .args(["--json", "--base-url", &srv.base_url, "--workspace"])
        .arg(&xdg.home)
        .env("SERVICE_API_KEY", "leaked")
        .env("LEN_API_KEY", "leaked")
        .env("PLAIN", "visible")
        .stdin(Stdio::null());
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["actor_sandbox_mode"], "system");
    assert_eq!(
        fs::read_to_string(xdg.home.join("seen")).unwrap(),
        format!("key=[] plain=visible home={}\n", xdg.home.display())
    );
}

#[test]
fn timeout_and_cancellation_kill_every_process_of_the_command() {
    let machine = Machine::new();
    let mut config = machine.config(ExecutionMode::Auto);
    config.actor_sandbox.max_command_timeout_secs = 1;
    let mut ws = SystemWorkspace::open_with_runner(
        &machine.home,
        config,
        SystemCommandRunner::via(len_bin()),
    )
    .unwrap();
    let command = "echo started; (sleep 2; echo late > survivor) & sleep 30";
    let started = Instant::now();
    let out = run(&mut ws, command);
    assert_eq!(
        (&out["timed_out"], &out["exit_code"]),
        (&json!(true), &json!(124))
    );
    assert_eq!(out["stdout"], "started\n");
    assert!(started.elapsed() < Duration::from_secs(5));

    let (reader, writer) = std::io::pipe().unwrap();
    let mut ws = machine.open(ExecutionMode::Auto);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(writer);
    });
    let (_, out) = call_with(
        &mut ws,
        "run_command",
        json!({ "command": command }),
        &ToolContext {
            cancel_fd: Some(reader.as_fd()),
            ..Default::default()
        },
    );
    assert_eq!(out["cancelled"], true);
    std::thread::sleep(Duration::from_millis(2300));
    assert!(!machine.home.join("survivor").exists());
}

#[test]
fn a_background_process_neither_blocks_the_command_nor_dies_with_it() {
    let machine = Machine::new();
    let mut ws = machine.open(ExecutionMode::Auto);
    let started = Instant::now();
    let out = run(&mut ws, "(sleep 1; echo done > service) & echo ready");
    assert_eq!(out["stdout"], "ready\n");
    assert!(started.elapsed() < Duration::from_millis(900));
    std::thread::sleep(Duration::from_millis(1300));
    assert!(machine.home.join("service").exists());
}

#[test]
fn large_output_keeps_both_ends_and_exit_status_survives() {
    let machine = Machine::new();
    let mut ws = machine.open(ExecutionMode::Auto);
    let out = run(
        &mut ws,
        "echo first; head -c 3000000 /dev/zero | tr '\\0' x; echo last; exit 7",
    );
    let stdout = out["stdout"].as_str().unwrap();
    assert!(stdout.starts_with("first\n") && stdout.ends_with("last\n"));
    assert!(stdout.contains("bytes omitted") && stdout.len() < 40_000);
    assert_eq!(out["exit_code"], 7);
}

#[test]
fn ask_mode_needs_consent_for_each_command_and_each_exact_change() {
    let machine = Machine::new();
    let file = machine.home.join("notes.txt");
    fs::write(&file, "one\n").unwrap();
    let mut ws = machine.open(ExecutionMode::Ask);
    let (ok, out) = call(&mut ws, "run_command", json!({ "command": "touch ran" }));
    assert_eq!((ok, &out["error"]), (false, &json!("approval_required")));
    assert!(ws.take_change_preview().is_none());

    let edit = json!({ "path": "notes.txt", "content": "two\n" });
    let (ok, out) = call(&mut ws, "write_file", edit.clone());
    assert_eq!((ok, &out["error"]), (false, &json!("approval_required")));
    let first = ws.take_change_preview().unwrap();
    assert_eq!(first.path, "notes.txt");
    assert!(first.diff.contains("-one") && first.diff.contains("+two"));

    // The file changes while the question is on screen. The old answer no longer counts.
    fs::write(&file, "someone else\n").unwrap();
    let approve = |digest: &str, ws: &mut SystemWorkspace| {
        call_with(
            ws,
            "write_file",
            edit.clone(),
            &ToolContext {
                approved_change: Some(digest),
                ..Default::default()
            },
        )
    };
    assert!(!approve(&first.digest, &mut ws).0);
    assert_eq!(fs::read_to_string(&file).unwrap(), "someone else\n");
    let second = ws.take_change_preview().unwrap();
    assert!(second.diff.contains("-someone else"));
    assert!(approve(&second.digest, &mut ws).0);
    assert_eq!(fs::read_to_string(&file).unwrap(), "two\n");

    // Consent to edits says nothing about commands.
    let (ok, _) = call_with(
        &mut ws,
        "run_command",
        json!({ "command": "touch ran" }),
        &ToolContext {
            edits_approved: true,
            ..Default::default()
        },
    );
    assert!(!ok && !machine.home.join("ran").exists());
}

#[test]
fn edits_keep_permissions_and_each_one_can_be_undone() {
    let machine = Machine::new();
    let secret = machine.home.join("secret.env");
    let script = machine.home.join("run.sh");
    for (path, mode) in [(&secret, 0o600), (&script, 0o750)] {
        fs::write(path, "old\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    let mut ws = machine.open(ExecutionMode::Auto);
    let old_new = json!([{ "old_text": "old", "new_text": "new" }]);
    for path in ["secret.env", "run.sh"] {
        let (ok, out) = call(
            &mut ws,
            "edit_file",
            json!({ "path": path, "edits": old_new }),
        );
        assert!(ok, "{out}");
    }
    assert!(call(&mut ws, "delete_file", json!({ "path": "secret.env" })).0);
    assert!(
        call(
            &mut ws,
            "write_file",
            json!({ "path": "a/b/new.txt", "content": "x" })
        )
        .0
    );
    assert_eq!(mode_of(&script), 0o750);
    assert!(!secret.exists());

    // A new process finds the same history.
    let mut ws = machine.open(ExecutionMode::Ask);
    let mut undo = || {
        let plan = ws.stage_revert().unwrap();
        assert!(plan.cas_drifted_paths.is_empty());
        ws.commit_revert(&plan.expected_head, false).unwrap();
    };
    undo();
    assert!(!machine.home.join("a/b/new.txt").exists());
    undo();
    assert_eq!(fs::read_to_string(&secret).unwrap(), "new\n");
    assert_eq!(mode_of(&secret), 0o600);
    undo();
    assert_eq!(fs::read_to_string(&script).unwrap(), "old\n");
    assert_eq!(mode_of(&script), 0o750);
    undo();
    assert_eq!(fs::read_to_string(&secret).unwrap(), "old\n");
    assert_eq!(mode_of(&secret), 0o600);
    assert!(ws.stage_revert().is_err());
}

#[test]
fn undo_refuses_to_overwrite_later_changes_without_force() {
    let machine = Machine::new();
    let file = machine.home.join("f.txt");
    fs::write(&file, "original\n").unwrap();
    let mut ws = machine.open(ExecutionMode::Auto);
    assert!(
        call(
            &mut ws,
            "write_file",
            json!({ "path": "f.txt", "content": "len\n" })
        )
        .0
    );
    run(&mut ws, "echo user > f.txt");
    // The model has not seen the new content either.
    let (ok, out) = call(
        &mut ws,
        "write_file",
        json!({ "path": "f.txt", "content": "again\n" }),
    );
    assert_eq!((ok, &out["error"]), (false, &json!("stale_file_read")));

    let plan = ws.stage_revert().unwrap();
    assert_eq!(plan.cas_drifted_paths, ["f.txt"]);
    assert!(ws.commit_revert(&plan.expected_head, false).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "user\n");
    ws.commit_revert(&plan.expected_head, true).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "original\n");
}

#[test]
fn file_tools_never_touch_repositories_links_or_len_itself() {
    let machine = Machine::new();
    let home = &machine.home;
    fs::create_dir_all(home.join("repo/.git")).unwrap();
    fs::write(home.join("target.txt"), "target\n").unwrap();
    std::os::unix::fs::symlink("target.txt", home.join("link.txt")).unwrap();
    let mut ws = machine.open(ExecutionMode::Auto);
    for path in [
        "repo/.git/config",
        ".lenrek/HEAD",
        "link.txt",
        ".config/len/config.toml",
        ".local/share/len/undo/x",
        "lenrek.toml",
        "../outside.txt",
    ] {
        let (ok, out) = call(
            &mut ws,
            "write_file",
            json!({ "path": path, "content": "x" }),
        );
        assert!(!ok, "{path}: {out}");
    }
    assert_eq!(
        fs::read_to_string(home.join("target.txt")).unwrap(),
        "target\n"
    );
    assert_eq!(
        fs::read_to_string(home.join(".config/len/config.toml")).unwrap(),
        "schema_version = 1\n"
    );
}

#[test]
fn a_governed_folder_never_gets_system_access() {
    let machine = Machine::new();
    let project = machine.home.join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(project.join("src/lib.rs"), "safe\n").unwrap();
    let mut before = machine.open(ExecutionMode::Auto);
    assert!(
        call(
            &mut before,
            "write_file",
            json!({ "path": "project/src/a", "content": "1" })
        )
        .0
    );
    // The project becomes governed while this workspace is open.
    fs::write(project.join("lenrek.toml"), "[law]\n").unwrap();

    for dir in [&project, &project.join("src")] {
        let config = machine.config(ExecutionMode::Auto);
        assert!(SystemWorkspace::open(dir, config.clone()).is_err());
        let opened = open_workspace(dir, config).unwrap();
        assert_eq!(opened.actor_sandbox_mode(), ActorSandboxMode::Networked);
        assert!(opened.reopen_with_tier(ActorSandboxMode::System).is_err());
    }
    for (tool, args) in [
        (
            "write_file",
            json!({ "path": "project/src/lib.rs", "content": "x" }),
        ),
        (
            "write_file",
            json!({ "path": "project/new/deep.txt", "content": "x" }),
        ),
        ("delete_file", json!({ "path": "project/src/lib.rs" })),
        ("delete_file", json!({ "path": "project/lenrek.toml" })),
        (
            "run_command",
            json!({ "command": "touch ran", "cwd": "project/src" }),
        ),
    ] {
        let (ok, out) = call(&mut before, tool, args);
        assert!(
            !ok && out["message"].as_str().unwrap().contains("governed"),
            "{out}"
        );
    }
    let plan = before.stage_revert().unwrap();
    assert!(before.commit_revert(&plan.expected_head, true).is_err());
    assert_eq!(fs::read_to_string(project.join("src/a")).unwrap(), "1");
    assert!(!project.join("src/ran").exists() && !project.join("new").exists());
}

#[test]
fn modes_without_live_changes_stay_that_way() {
    let machine = Machine::new();
    for mode in [ExecutionMode::ReadOnly, ExecutionMode::Shadow] {
        let mut ws = machine.open(mode);
        let everything = ToolContext {
            command_approved: true,
            edits_approved: true,
            ..Default::default()
        };
        for (tool, args) in [
            ("run_command", json!({ "command": "touch ran" })),
            ("write_file", json!({ "path": "wrote", "content": "x" })),
        ] {
            assert!(
                !call_with(&mut ws, tool, args, &everything).0,
                "{mode:?} {tool}"
            );
        }
    }
    assert!(!machine.home.join("ran").exists() && !machine.home.join("wrote").exists());
}
