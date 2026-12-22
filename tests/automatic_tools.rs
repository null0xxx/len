//! Interactive Ask, including a positive control for command prompts.
use super::*;

const CALLS: &[(&str, &str, &str)] = &[
    ("ls", "list_dir", r#"{"path":"."}"#),
    ("find", "glob", r#"{"pattern":"**/*.txt"}"#),
    ("search", "grep", r#"{"query":"before"}"#),
    (
        "create",
        "write_file",
        r#"{"path":"scratch","content":"seed"}"#,
    ),
    (
        "first",
        "run_command",
        r#"{"command":"printf one >> scratch && cat scratch"}"#,
    ),
    ("old", "check_invariants", "{}"),
    (
        "update",
        "edit_file",
        r#"{"path":"value.txt","edits":[{"old_text":"before","new_text":"after"}]}"#,
    ),
    (
        "second",
        "run_command",
        r#"{"command":"printf two >> scratch && cat scratch"}"#,
    ),
    ("read", "read_file", r#"{"path":"scratch"}"#),
    ("remove", "delete_file", r#"{"path":"scratch"}"#),
    ("new", "check_invariants", "{}"),
    ("diff", "shadow_diff", "{}"),
];

const DRIVER: &str = r#"
import fcntl, os, pty, select, struct, subprocess, sys, termios, time
from pathlib import Path
binary, workspace, url, law, grant = sys.argv[1:]
root = Path(workspace)
marker = root.parent / "probes" / "log"
head = root / ".lenrek/HEAD"
value = root / "value.txt"
initial = head.read_bytes()
def snapshot():
    return [(p, p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes())
            for p in (head, value, root / "lenrek.toml")]
before = snapshot()
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 35, 120, 0, 0))
args = [binary, "--workspace", workspace, "--base-url", url, "--mode", "ask"]
if grant == "yes":
    args.append("--approve-commands")
proc = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
os.close(slave)
init_screen(35, 120)
counts = [0,0,0]
active = [False]*3
def wait(label, done, pending=True):
    end = time.monotonic()+15
    while time.monotonic() < end:
        if pending:
            assert snapshot() == before and not (root/"scratch").exists(), "premature publication"
        if done():
            return
        if select.select([master], [], [], 0.05)[0]:
            try:
                draw(os.read(master, 16384))
                for i,title in enumerate((cmd,trust,review)):
                    shown = title in screen()
                    counts[i] += int(shown and not active[i])
                    active[i] = shown
            except OSError:
                break
    raise AssertionError((label, screen()[-3000:]))
cmd = "Confirm Confined Command"
trust = "Law Authorization Required"
review = "Approval Workspace"
try:
    wait("ready", lambda: "Connected to local inference server" in screen())
    os.write(master, b"update value\r")
    if grant == "no":
        wait(cmd, lambda: cmd in screen())
        os.write(master, b"y")
    wait(trust, lambda: trust in screen() and law in screen())
    assert not marker.exists()
    os.write(master, b"y")
    if grant == "no":
        wait(cmd, lambda: counts[0] == 2)
        assert marker.read_text() == "before\n"
        os.write(master, b"y")
    wait(review, lambda: review in screen())
    assert marker.read_text() == "before\nafter\nafter\n"

    assert counts == [0 if grant == "yes" else 2, 1, 1], counts
    os.write(master, b"y")
    wait("commit", lambda: head.read_bytes() != initial and value.read_bytes()==b"after\n", False)
    wait("folded exploration", lambda: "Explored · 3 reads" in screen() and
         "invariants failed" in screen() and "invariants passed" in screen(), False)
    if grant == "yes":
        os.write(master, b"\x14")
        wait("expanded results", lambda: "seedonetwo" in screen(), False)
        os.write(master, b"\x1b[5~")
        wait("expanded exploration", lambda: "Explored · 3 reads" not in screen() and
             "list_dir" in screen(), False)
        os.write(master, b"\x14")
        wait("refolded exploration", lambda: "Explored · 3 reads" in screen(), False)
    os.write(master, b"/quit\r")
    assert proc.wait(timeout=10) == 0
    print("grant",grant,"command/law/review",counts)
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    os.close(master)
"#;

async fn scenario(grant: bool) {
    let tmp = private_tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let ws = root.join("project");
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("value.txt"), "before\n").unwrap();
    let law = format!(
        r#"[law]
rw_allow = ["{0}/probes"]
[[invariant]]
name = "changed"
cmd = ["sh","-c","grep -qx after value.txt; result=$?; cat value.txt >> '{0}/probes/log'; exit $result"]
weight = 10
"#,
        root.display()
    );
    fs::create_dir(root.join("probes")).unwrap();
    init_governed_repo(&ws, &law, 10, vec![]);
    governed_checks::verify_interactive(&ws, &law, grant, false);
    let (_, _, _, chain, _) = load_verified_snapshot(&ws).unwrap();
    let srv = spawn_mock_server(|method, path, i| {
        chat_mock_reply(method, path, i, "m", |round| {
            if round == 0 {
                MockHttpReply::sse(&[&sse_tool_call_chunk(CALLS), "data: [DONE]"])
            } else {
                MockHttpReply::sse(&[&sse_text_chunk("Value updated."), "data: [DONE]"])
            }
        })
    })
    .await;
    let xdg = IsolatedXdg::new();
    let mut py = xdg.command_for("python3");
    py.arg("-c")
        .arg(format!("{}\n{DRIVER}", include_str!("pty_screen.py")))
        .arg(len_bin())
        .arg(&ws)
        .arg(&srv.base_url)
        .arg(&chain[0].l2)
        .arg(if grant { "yes" } else { "no" });
    let output = tokio::task::spawn_blocking(move || py.output().unwrap())
        .await
        .unwrap();
    eprintln!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = srv.recorded_completions.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let results: Vec<_> = requests[1]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .collect();
    assert_eq!(results.len(), CALLS.len());
    for (result, (id, _, _)) in results.iter().zip(CALLS) {
        assert_eq!(result["tool_call_id"], *id);
        let body: Value = serde_json::from_str(result["content"].as_str().unwrap()).unwrap();
        assert_eq!(body["ok"], true, "{id} {body}");
        match *id {
            "ls" => assert_eq!(body["entries"][1]["name"], "value.txt"),
            "find" => assert_eq!(body["matches"], json!(["value.txt"])),
            "search" => assert_eq!(body["matches"][0]["text"], "before"),
            "create" => assert_eq!(body["bytes"], 4),
            "first" => assert_eq!(body["stdout"], "seedone"),
            "old" => assert_eq!(body["energy_after"], 10),
            "update" => assert_eq!(body["hunks_applied"], 1),
            "second" => assert_eq!(body["stdout"], "seedonetwo"),
            "read" => assert_eq!(body["content"], "seedonetwo"),
            "remove" => assert_eq!(body["deleted"], true),
            "new" => assert_eq!(body["energy_after"], 0),
            "diff" => {
                assert_eq!(body["changed_count"], 1);
                assert_eq!(body["changes"][0]["path"], "value.txt");
            }
            _ => panic!("unexpected call {id}"),
        }
    }
    governed_checks::verify_interactive(&ws, &law, grant, true);
    let (_, _, _, final_chain, _) = load_verified_snapshot(&ws).unwrap();
    assert_eq!(final_chain.len(), 2);
    let node = &final_chain[1];
    eprintln!(
        "grant={grant} completed={CALLS:?} probes=3 HEAD={} -> {}",
        chain[0].node_hash, node.node_hash
    );
    assert_eq!(node.kind, StepKind::World);
    assert_eq!(node.parent.as_ref(), Some(&chain[0].node_hash));
    assert_eq!(node.l2, chain[0].l2);
    assert_eq!(node.after.energy, 0);
    assert_eq!(node.delta.len(), 1);
    assert_eq!(node.delta[0].path, "value.txt");
    assert_eq!(fs::read(ws.join("value.txt")).unwrap(), b"after\n");
    assert_eq!(
        fs::read(root.join("probes/log")).unwrap(),
        b"before\nafter\nafter\n"
    );
}

#[tokio::test]
async fn all_ten_tools_in_interactive_ask() {
    scenario(true).await;
    scenario(false).await;
    eprintln!("LEN_EVIDENCE automatic_tools");
}

#[test]
fn session_grant_rejects_noninteractive_launch_before_any_operation() {
    let xdg = IsolatedXdg::new();
    for args in [
        vec!["-p", "hello"],
        vec!["--continue"],
        vec!["--resume", "not-a-session"],
        vec!["--mode", "auto"],
        vec!["--no-tools"],
        vec!["--actor-sandbox", "networked"],
        vec!["init"],
    ] {
        let out = xdg
            .command_for(len_bin())
            .args(["--json", "--approve-commands"])
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?} {out:?}");
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["error"]["code"], "invalid_arguments");
    }
}

#[test]
fn offline_draft_survives_resize_failed_editor_and_reconnect() {
    let tmp = private_tempdir().unwrap();
    let xdg = IsolatedXdg::new();
    let driver = r#"
import fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
requests = []
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        requests.append(self.path)
        body = b'{"data":[{"id":"m"}]}' if self.path.endswith("/models") else b'{}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

# Reserve a port without listening until the user requests a reconnect.
server = HTTPServer(("127.0.0.1", 0), Handler, bind_and_activate=False)
server.server_bind()
master, slave = pty.openpty()
initial = termios.tcgetattr(slave)
def size(w,h):
    init_screen(h,w)
    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",h,w,0,0))
size(40,12)
args = [sys.argv[1],"--ephemeral","--workspace",sys.argv[2],
        "--base-url","http://127.0.0.1:%s/v1" % server.server_port]
proc = subprocess.Popen(args,stdin=slave,stdout=slave,stderr=slave,start_new_session=True)
def wait(*labels):
    end = time.monotonic()+10
    while time.monotonic()<end:
        if all(label in screen() for label in labels):
            return
        if select.select([master],[],[],.05)[0]:
            draw(os.read(master,32768))
        assert proc.poll() is None, screen()
    raise AssertionError((labels,screen()))
try:
    draft="ქართული ტექსტი"
    wait("unreachable","/reconnect","Ctrl+R")
    os.write(master,b"\x1b[200~"+draft.encode()+b"\x1b[201~")
    wait(draft)
    for w,h in [(59,13),(60,12),(40,12)]:
        size(w,h)
        proc.send_signal(signal.SIGWINCH)
        wait("Offline","/reconnect",draft)
    os.write(master,b"\x05")
    wait("$EDITOR error",draft)
    assert not termios.tcgetattr(slave)[3] & termios.ICANON
    server.server_activate()
    threading.Thread(target=server.serve_forever,daemon=True).start()
    os.write(master,b"\x12")
    wait("Connected to local inference server",draft)
    assert requests.count("/v1/models")==1,requests
    os.write(master,b"\x15/quit\r")
    assert proc.wait(timeout=10)==0
    assert termios.tcgetattr(slave)==initial
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    os.close(master)
    os.close(slave)
    server.server_close()
"#;
    let output = xdg
        .command_for("python3")
        .env("VISUAL", tmp.path().join("absent-editor"))
        .env("NO_COLOR", "1")
        .arg("-c")
        .arg(format!("{}\n{driver}", include_str!("pty_screen.py")))
        .arg(len_bin())
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
