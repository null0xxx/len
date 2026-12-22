//! Cross-check verified snapshots on private, single-writer fixtures.
use super::*;
use lenrek::kernel::{
    Confirmation, Entry, LenrekError, diff, hash_blob, hash_law, hash_world, project,
};
use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;
use std::time::Instant;

struct Tools {
    cli: PathBuf,
    script: PathBuf,
    python: PathBuf,
}

fn trusted(path: &Path, owner: u32, executable: bool) -> bool {
    path.is_absolute()
        && path
            .canonicalize()
            .is_ok_and(|p| p.as_os_str() == path.as_os_str())
        && is_trusted_owned_file(path, owner)
        && fs::metadata(path)
            .is_ok_and(|m| m.mode() & 0o6400 == 0o400 && (!executable || m.mode() & 0o100 != 0))
        && path.ancestors().skip(1).all(|dir| {
            fs::metadata(dir).is_ok_and(|m| {
                (m.uid() == owner || m.uid() == 0)
                    && (m.mode() & 0o022 == 0 || (m.uid() == 0 && m.mode() & 0o1000 != 0))
            })
        })
}

impl Tools {
    fn select(cli: Option<OsString>, script: Option<OsString>) -> Result<Self, &'static str> {
        let cli = PathBuf::from(cli.ok_or("missing LENREK_BIN")?);
        let script = PathBuf::from(script.ok_or("missing LENREK_VERIFY_PY")?);
        let uid = getuid().as_raw();
        if !trusted(&cli, uid, true) {
            return Err("untrusted or non-executable LENREK_BIN");
        }
        if !trusted(&script, uid, false) || cli == script || cli.parent() != script.parent() {
            return Err("untrusted or mismatched LENREK_VERIFY_PY");
        }
        if !fs::metadata(cli.parent().unwrap())
            .is_ok_and(|m| m.uid() == uid && m.mode() & 0o777 == 0o700)
        {
            return Err("expected private tool directory");
        }
        let python =
            fs::canonicalize("/usr/bin/python3").map_err(|_| "missing /usr/bin/python3")?;
        if !trusted(&python, 0, true) {
            return Err("untrusted Python runtime");
        }
        Ok(Self {
            cli,
            script,
            python,
        })
    }

    fn prepare(id: &str) -> Option<Self> {
        match Self::select(
            std::env::var_os("LENREK_BIN"),
            std::env::var_os("LENREK_VERIFY_PY"),
        ) {
            Ok(t) => Some(t),
            Err(e) if !sandbox_required() => {
                eprintln!("SKIPPING {id} external checks: {e}");
                None
            }
            Err(e) => panic!("{id}: {e}"),
        }
    }

    fn command(&self, ws: &Path) -> Command {
        let mut c = Command::new(&self.cli);
        c.current_dir(ws).env_clear().env("PATH", "/usr/bin:/bin");
        c
    }
}

const CAP: u64 = 65536;
fn capture(stream: impl Read + Send + 'static) -> std::thread::JoinHandle<io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        stream.take(CAP + 1).read_to_end(&mut buf)?;
        Ok(buf)
    })
}

fn bounded(cmd: &mut Command, input: &[u8], timeout: Duration) -> io::Result<Output> {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let group = Pid::from_raw(child.id() as i32).unwrap();
    let stdout = capture(child.stdout.take().unwrap());
    let stderr = capture(child.stderr.take().unwrap());
    let deadline = Instant::now() + timeout;
    let result = child.stdin.take().unwrap().write_all(input).and_then(|_| {
        loop {
            if let Some(status) = child.try_wait()? {
                break Ok(status);
            }
            if Instant::now() >= deadline {
                break Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    if result.is_err() {
        let _ = rustix::process::kill_process_group(group, Signal::KILL);
    }
    child.wait()?;
    let stdout = stdout.join().unwrap();
    let stderr = stderr.join().unwrap();
    let out = Output {
        status: result?,
        stdout: stdout?,
        stderr: stderr?,
    };
    if out.stdout.len() as u64 > CAP || out.stderr.len() as u64 > CAP {
        return Err(io::Error::other("output limit exceeded"));
    }
    Ok(out)
}

fn run(id: &str, cmd: &mut Command, input: &[u8]) -> Output {
    bounded(cmd, input, Duration::from_secs(45))
        .unwrap_or_else(|e| panic!("{id} {:?}: {e}", cmd.get_program()))
}

#[derive(Debug, PartialEq)]
enum Item {
    Dir,
    File(Vec<u8>, u32),
    Link(PathBuf),
}
type Snapshot = BTreeMap<PathBuf, Item>;
fn snapshot(ws: &Path) -> Snapshot {
    fn visit(root: &Path, path: &Path, map: &mut Snapshot) {
        let meta = path.symlink_metadata().unwrap();
        let item = if meta.is_symlink() {
            Item::Link(path.read_link().unwrap())
        } else if meta.is_file() {
            Item::File(fs::read(path).unwrap(), meta.mode() & 0o111)
        } else {
            assert!(meta.is_dir());
            for entry in path.read_dir().unwrap() {
                visit(root, &entry.unwrap().path(), map)
            }
            Item::Dir
        };
        map.insert(path.strip_prefix(root).unwrap().to_owned(), item);
    }
    let mut map = Snapshot::new();
    visit(ws, ws, &mut map);
    assert!(!map.contains_key(Path::new(".lenrek/WAL")));
    let marker = ws.parent().unwrap().join("probe_canary.marker");
    match marker.symlink_metadata() {
        Ok(_) => visit(ws.parent().unwrap(), &marker, &mut map),
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
    }
    map
}

fn observe<T>(id: &str, tool: &str, ws: &Path, f: impl FnOnce() -> T) -> T {
    let before = snapshot(ws);
    let result = f();
    assert_eq!(
        snapshot(ws),
        before,
        "{id} {tool} changed workspace or probe canary"
    );
    result
}

fn exact(out: &Output, code: i32, stdout: &str, stderr: &str) -> bool {
    out.status.code() == Some(code)
        && out.stdout == stdout.as_bytes()
        && out.stderr == stderr.as_bytes()
}

fn external(id: &str, tools: &Tools, ws: &Path, summary: Option<&str>) {
    let mut cli = tools.command(ws);
    cli.arg("verify");
    let mut py = Command::new(&tools.python);
    py.env_clear()
        .current_dir(ws)
        .arg("-I")
        .arg(&tools.script)
        .arg(ws);
    for (tool, cmd, drift) in [
        (
            "lenrek",
            &mut cli,
            "TAMPERED: live workspace diverged from HEAD (L: 0, W: 1)\n  [W] ~ state\n",
        ),
        (
            "verify.py",
            &mut py,
            "TAMPERED: live workspace diverged from HEAD\n",
        ),
    ] {
        let out = observe(id, tool, ws, || run(id, cmd, b""));
        let (code, stdout, stderr) = match summary {
            Some(s) => (0, s, ""),
            None => (1, "", drift),
        };
        assert!(
            exact(&out, code, stdout, stderr),
            "{id} {tool}: expected {code} {stdout:?} {stderr:?}, observed {out:?}"
        );
    }
    eprintln!("LEN_EVIDENCE {id}");
}

#[derive(Clone)]
struct State {
    world: Tree,
    protected: Tree,
    metrics: Metrics,
    kind: StepKind,
}

fn file(content: &str) -> Entry {
    Entry::File {
        sha256: hash_blob(content.as_bytes()),
        exec: false,
    }
}

impl State {
    fn genesis(law: &str, energy: u64, passed: &[&str]) -> Self {
        Self {
            world: Tree::new(),
            protected: Tree::from([("lenrek.toml".into(), file(law))]),
            metrics: Metrics {
                energy,
                passed: passed.iter().map(|s| s.to_string()).collect(),
            },
            kind: StepKind::Genesis,
        }
    }
}

fn checkpoint(
    id: &str,
    ws: &Path,
    tools: Option<&Tools>,
    states: &[&State],
    known: &[&str],
) -> String {
    let (_, _, _, chain, verified) =
        observe(id, "Rust", ws, || load_verified_snapshot(ws)).unwrap();
    assert_eq!(chain.len(), states.len(), "{id}");
    let base = verified.baseline();
    let mut previous = Tree::new();
    let mut parent = None;
    let mut before = None;
    let mut w = hash_world(&Tree::new()).unwrap();
    let mut l = hash_law(&Tree::new()).unwrap();
    for (i, (state, node)) in states.iter().zip(&chain).enumerate() {
        let mut tree = state.world.clone();
        tree.extend(state.protected.clone());
        assert_eq!(
            project(&tree, &base.law().law),
            (state.world.clone(), state.protected.clone())
        );
        assert_eq!(node.kind, state.kind, "{id}");
        assert_eq!(node.parent, parent);
        assert_eq!(
            node.confirmation,
            if state.kind == StepKind::World {
                Confirmation::None
            } else {
                Confirmation::LawAmend
            }
        );
        assert_eq!(node.before, before);
        assert_eq!(node.after, state.metrics);
        assert_eq!(node.delta, diff(&previous, &tree));
        assert_eq!(node.w1, w);
        assert_eq!(node.l1, l);
        w = hash_world(&state.world).unwrap();
        l = hash_law(&state.protected).unwrap();
        assert_eq!(node.w2, w);
        assert_eq!(node.l2, l);
        if let Some(hash) = known.get(i) {
            assert_eq!(&node.node_hash, hash)
        }
        parent = Some(node.node_hash.clone());
        before = Some(state.metrics.clone());
        previous = tree;
    }
    assert_eq!(base.tree(), &previous);
    assert_eq!(base.world_hash(), w);
    assert_eq!(base.law_hash(), l);
    let head = parent.unwrap();
    assert_eq!(base.head().node_hash, head);
    if let Some(t) = tools {
        external(
            id,
            t,
            ws,
            Some(&format!(
                "VERIFIED {} nodes HEAD={} W={} L={}\n",
                chain.len(),
                &head[..12],
                &w[..12],
                &l[..12]
            )),
        );
    }
    head
}

#[derive(Clone, Copy)]
pub(super) enum Case {
    Readonly,
    PtyGenesis,
    PtyLaw,
    WorldGenesis,
    World,
}
pub(super) fn existing(ws: &Path, law: &str, case: Case) {
    use Case::*;
    let (id, mut g) = match case {
        Readonly => ("readonly_g", State::genesis(law, 0, &["canary"])),
        PtyGenesis | PtyLaw => (
            if matches!(case, PtyLaw) {
                "pty_law"
            } else {
                "pty_g"
            },
            State::genesis(law, 0, &["v-is-1"]),
        ),
        WorldGenesis | World => (
            if matches!(case, World) {
                "world_a"
            } else {
                "world_g"
            },
            State::genesis(law, 10, &[]),
        ),
    };
    let (ordinary, bytes, protected, test) = match case {
        Readonly => (
            "src/lib.rs",
            "pub fn answer() -> i32 { 42 }\n",
            "tests/spec.rs",
            "// protected test\n",
        ),
        PtyGenesis | PtyLaw => (
            "src/lib.rs",
            "pub const V: i32 = 1;\n",
            "tests/check.rs",
            "pub const CHECK: i32 = 1;\n",
        ),
        WorldGenesis | World => (
            "src/greeting.txt",
            "pending\n",
            "tests/locked.txt",
            "protected\n",
        ),
    };
    g.world.insert(ordinary.into(), file(bytes));
    g.protected.insert(protected.into(), file(test));
    let mut next = g.clone();
    let mut states = vec![&g];
    match case {
        PtyLaw => {
            next.kind = StepKind::Law;
            next.protected.insert(
                "lenrek.toml".into(),
                file(&format!("{law}# amended law v2\n")),
            );
            next.protected.insert(
                protected.into(),
                file(&format!(
                    "{}// FINAL_SENTINEL\n",
                    "// abcdefghijklm\n".repeat(4096)
                )),
            );
            states.push(&next);
        }
        World => {
            next.kind = StepKind::World;
            next.metrics = Metrics {
                energy: 0,
                passed: vec!["greeting-present".into()],
            };
            next.world.insert(ordinary.into(), file("hello world\n"));
            states.push(&next);
        }
        _ => {}
    }
    let tools = Tools::prepare(id);
    let head = checkpoint(id, ws, tools.as_ref(), &states, &[]);
    // Retain optional Python-only verification for developers with a trusted
    // sibling checkout. The required path always uses both pinned tools.
    if tools.is_none()
        && !sandbox_required()
        && let Some(script) = resolve_external_verify_py_from(
            &repo_root(),
            std::env::var_os("LENREK_VERIFY_PY").as_deref(),
            getuid().as_raw(),
        )
    {
        let out = observe(id, "optional Python", ws, || {
            run(
                id,
                Command::new("/usr/bin/python3")
                    .env_clear()
                    .arg("-I")
                    .arg(script)
                    .arg(ws),
                b"",
            )
        });
        let last = states.last().unwrap();
        let line = format!(
            "VERIFIED {} nodes HEAD={} W={} L={}\n",
            states.len(),
            &head[..12],
            &hash_world(&last.world).unwrap()[..12],
            &hash_law(&last.protected).unwrap()[..12]
        );
        assert!(exact(&out, 0, &line, ""), "{id}: {out:?}");
    }
}

fn json_result(id: &str, out: Output, error: Option<&str>) -> Value {
    let code = if error.is_some() { 3 } else { 0 };
    assert_eq!(out.status.code(), Some(code), "{id}: {out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["exit_code"], code);
    assert_eq!(v["ok"], error.is_none());
    if let Some(expected) = error {
        assert_eq!(v["error"]["code"], expected, "{id}: {v}");
        assert_eq!(v["error"]["is_gate_error"], true);
    }
    v
}

async fn candidate(ws: &Path, content: &'static str, error: Option<&str>) -> Value {
    let server = spawn_mock_server(move |method, path, turn| {
        chat_mock_reply(method, path, turn, "m", |t| {
            if t == 0 {
                let args = json!({"path":"state","content":content}).to_string();
                MockHttpReply::sse(&[
                    &sse_tool_call_chunk(&[("change", "write_file", &args)]),
                    "data: [DONE]",
                ])
            } else {
                MockHttpReply::sse(&[&sse_text_chunk("Changed state."), "data: [DONE]"])
            }
        })
    })
    .await;
    let xdg = IsolatedXdg::new();
    let mut cmd = xdg.command();
    cmd.arg("--workspace")
        .arg(ws)
        .arg("--base-url")
        .arg(&server.base_url)
        .args([
            "--mode",
            "auto",
            "--trust-law",
            "--no-stdin",
            "-p",
            "Update state",
            "--json",
        ]);
    let out = tokio::task::spawn_blocking(move || run("Len candidate", &mut cmd, b""))
        .await
        .unwrap();
    json_result("Len candidate", out, error)
}

fn revert(ws: &Path, expected: Option<(&str, &str)>) {
    let xdg = IsolatedXdg::new();
    let out = run(
        "Len revert",
        xdg.command()
            .arg("--workspace")
            .arg(ws)
            .args(["revert", "--json"]),
        b"",
    );
    if let Some((head, parent)) = expected {
        let v = json_result("pop", out, None);
        assert_eq!(v["command"], "revert");
        assert_eq!(v["reverted_head"], head);
        assert_eq!(v["new_head"], parent);
        assert_eq!(v["changed_files"], 1);
    } else {
        let v = json_result("Genesis revert", out, Some("rejected"));
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("cannot revert Genesis")
        );
    }
}

fn amend(t: &Tools, ws: &Path) {
    for (change, answer, reason) in [
        (
            "echo new > tests/check; echo mixed > state",
            "",
            Some("LawStep cannot modify"),
        ),
        (
            "echo new > tests/check",
            "n\n",
            Some("law execution declined"),
        ),
        ("echo new > tests/check", "y\n", None),
    ] {
        let before = snapshot(ws);
        let out = run(
            "amend",
            t.command(ws).args(["amend", "--", "sh", "-c", change]),
            answer.as_bytes(),
        );
        if let Some(msg) = reason {
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(msg),
                "{out:?}"
            );
            assert_eq!(snapshot(ws), before);
        } else {
            assert!(out.status.success(), "{out:?}");
        }
    }
}

async fn history(stacked: bool) {
    let prefix = if stacked { "stack" } else { "fork" };
    let Some(t) = Tools::prepare(prefix) else {
        return;
    };
    if !sandbox_ready() {
        return;
    }
    let dir = private_tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let ws = &root.join("repo");
    let canary = root.join("probe_canary.marker");
    fs::create_dir(&canary).unwrap();
    let law = format!(
        r#"[law]
protect = ["tests"]
collapse = "auto"
rw_allow = ["{0}"]
[[invariant]]
name = "guard"
weight = 1
cmd = ["sh","-c","echo probe >> '{0}/hits' && grep -qx guard state"]
[[invariant]]
name = "target"
weight = 10
cmd = ["grep","-qx","target","state"]
"#,
        canary.display()
    );
    let mut g = State::genesis(&law, 10, &["guard"]);
    g.world.insert("state".into(), file("guard\n"));
    g.world.insert(
        "link".into(),
        Entry::Symlink {
            target: "state".into(),
        },
    );
    g.protected.insert(
        "tests/check".into(),
        Entry::File {
            sha256: hash_blob(b"old\n"),
            exec: true,
        },
    );
    let mut a = g.clone();
    a.kind = StepKind::World;
    a.world.insert("state".into(), file("guard\ntarget\n"));
    a.metrics = Metrics {
        energy: 0,
        passed: vec!["guard".into(), "target".into()],
    };
    let mut law_step = if stacked { a.clone() } else { g.clone() };
    law_step.kind = StepKind::Law;
    law_step.protected.insert(
        "tests/check".into(),
        Entry::File {
            sha256: hash_blob(b"new\n"),
            exec: true,
        },
    );

    fs::create_dir_all(ws.join("tests")).unwrap();
    fs::write(ws.join("lenrek.toml"), law).unwrap();
    fs::write(ws.join("state"), "guard\n").unwrap();
    symlink("state", ws.join("link")).unwrap();
    fs::write(ws.join("tests/check"), "old\n").unwrap();
    fs::set_permissions(ws.join("tests/check"), fs::Permissions::from_mode(0o755)).unwrap();
    let out = run("init", t.command(ws).arg("init"), b"y\n");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(fs::read(canary.join("hits")).unwrap(), b"probe\n");
    let check = |id: &str, states: &[&State], known: &[&str]| {
        checkpoint(&format!("{prefix}_{id}"), ws, Some(&t), states, known)
    };
    let genesis = check("g", &[&g], &[]);
    let unchanged = || {
        let (_, _, _, chain, verified) = load_verified_snapshot(ws).unwrap();
        (
            chain.last().unwrap().node_hash.clone(),
            verified.baseline().tree().clone(),
        )
    };
    let before = unchanged();
    let regression = candidate(ws, "target\n", Some("governance_inadmissible")).await;
    assert!(
        regression["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Pareto regression on `guard`"),
        "{regression}"
    );
    assert_eq!(unchanged(), before);
    let commit = candidate(ws, "guard\ntarget\n", None).await;
    let world = check("a", &[&g, &a], &[&genesis]);
    assert_eq!(commit["committed"]["head_hash"], world);
    assert_eq!(commit["committed"]["energy"], 0);
    assert_eq!(commit["committed"]["changed_files"], 1);
    let before = unchanged();
    candidate(
        ws,
        "guard\ntarget\nextra\n",
        Some("zero_to_zero_confirmation_required"),
    )
    .await;
    assert_eq!(unchanged(), before);

    if stacked {
        let mut stale = GovernedWorkspace::open(ws, WorkspaceConfig::default()).unwrap();
        let staged = stale.stage_revert().unwrap();
        assert_eq!(staged.expected_head, world);
        amend(&t, ws);
        let b = check("b", &[&g, &a, &law_step], &[&genesis, &world]);
        observe("stale approval", "Len", ws, || {
            assert!(matches!(
                stale.commit_revert(&staged.expected_head, false),
                Err(WorkspaceError::CasConflict(_))
            ));
        });
        revert(ws, Some((&b, &world)));
        check("pop_b", &[&g, &a], &[&genesis, &world]);
    }
    revert(ws, Some((&world, &genesis)));
    check("pop_a", &[&g], &[&genesis]);
    if !stacked {
        amend(&t, ws);
        let c = check("c", &[&g, &law_step], &[&genesis]);
        revert(ws, Some((&c, &genesis)));
        check("pop_c", &[&g], &[&genesis]);
    }
    observe("Genesis", "Len", ws, || revert(ws, None));
    fs::write(ws.join("state"), "drift\n").unwrap();
    observe("drift", "Rust", ws, || {
        assert!(matches!(
            load_verified_snapshot(ws),
            Err(LenrekError::LiveDiverged { .. })
        ))
    });
    external(&format!("{prefix}_drift"), &t, ws, None);
}

#[tokio::test]
async fn fork() {
    history(false).await
}
#[tokio::test]
async fn stack() {
    history(true).await
}

#[test]
fn reject_bad_tools() {
    let tmp = private_tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let cli = root.join("lenrek");
    let script = root.join("verify.py");
    let select = || Tools::select(Some(cli.clone().into()), Some(script.clone().into()));
    assert!(Tools::select(None, None).is_err());
    assert!(select().is_err());
    fs::write(&cli, b"").unwrap();
    fs::write(&script, b"").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        select(),
        Err("untrusted or non-executable LENREK_BIN")
    ));
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Tools::select(Some(cli.clone().into_os_string()), None).is_err());
    fs::set_permissions(&script, fs::Permissions::from_mode(0o664)).unwrap();
    assert!(matches!(
        select(),
        Err("untrusted or mismatched LENREK_VERIFY_PY")
    ));
    assert!(!trusted(Path::new("verify.py"), getuid().as_raw(), false));
}

#[test]
fn reject_bad_observers() {
    let expected = "VERIFIED 1 nodes HEAD=111111111111 W=222222222222 L=333333333333\n";
    let mut out = run("fixture", &mut Command::new("/usr/bin/true"), b"");
    for malformed in [
        expected.trim().into(),
        format!("{expected}\n"),
        format!("extra\n{expected}"),
        expected.replace("1 nodes", "2 nodes"),
        expected.replace('1', "0"),
        expected.replace('2', "0"),
        expected.replace('3', "0"),
    ] {
        out.stdout = malformed.into_bytes();
        assert!(!exact(&out, 0, expected, ""));
    }
    let mut failed = run("fixture", &mut Command::new("/usr/bin/false"), b"");
    failed.stdout = expected.as_bytes().to_vec();
    assert!(!exact(&failed, 0, expected, ""));
    assert_eq!(
        bounded(
            Command::new("/usr/bin/sleep").arg("5"),
            b"",
            Duration::from_millis(20)
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::TimedOut
    );
}

pub(super) fn verify_interactive(ws: &Path, law: &str, grant: bool, applied: bool) {
    let id = match (grant, applied) {
        (true, false) => "session_g",
        (true, true) => "session_a",
        (false, false) => "ask_g",
        (false, true) => "ask_a",
    };
    let mut genesis = State::genesis(law, 10, &[]);
    genesis.world.insert("value.txt".into(), file("before\n"));
    let mut world = genesis.clone();
    world.kind = StepKind::World;
    world.metrics = Metrics {
        energy: 0,
        passed: vec!["changed".into()],
    };
    world.world.insert("value.txt".into(), file("after\n"));
    let mut states = vec![&genesis];
    if applied {
        states.push(&world);
    }
    let tools = Tools::prepare(id);
    checkpoint(id, ws, tools.as_ref(), &states, &[]);
}
