//! Runs an approved command on the live system for [`super::SystemWorkspace`].
//!
//! The child re-enters this binary first ([`exec_detached`]) to leave the terminal's session.
//! That keeps password prompts away from the interface and gives the command its own process
//! group, which timeout and cancellation kill as a whole.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use lenrek::sandbox::{CAPTURE_HEAD_BYTES, CAPTURE_TAIL_BYTES, CapturedStream, ConfinedOutput};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::process::{
    Pid, PidfdFlags, Signal, getppid, kill_process, kill_process_group, pidfd_open,
    set_parent_process_death_signal, setsid, test_kill_process_group,
};

use super::WorkspaceError;
use super::actor::is_denied_actor_env_key;

pub const SYSTEM_EXEC_ARG: &str = "--internal-len-system-exec";
/// Output still in flight when the command exits. A background process may hold the pipes open.
const DRAIN_AFTER_EXIT: Duration = Duration::from_millis(250);
/// A command running as another user cannot be killed. Do not wait for it longer than this.
const KILL_WAIT: Duration = Duration::from_secs(2);
/// Used only where the kernel cannot report the exit through a pidfd.
const EXIT_POLL: Duration = Duration::from_millis(25);

/// Trampoline body, entered from `main` while the process is still single-threaded.
/// `args` holds the parent's process id and the shell command.
pub fn exec_detached(args: &[String]) -> i32 {
    let [parent, command] = args else {
        eprintln!("{SYSTEM_EXEC_ARG}: expected a parent id and a command");
        return 2;
    };
    let prepared = setsid()
        .and_then(|_| set_parent_process_death_signal(Some(Signal::KILL)))
        .map_err(|e| e.to_string());
    if let Err(e) = prepared {
        eprintln!("{SYSTEM_EXEC_ARG}: {e}");
        return 126;
    }
    // The death signal does not fire for a parent that was already gone.
    if getppid().map(|p| p.as_raw_nonzero().to_string()) != Some(parent.clone()) {
        return 126;
    }
    let error = Command::new("/bin/sh").arg("-c").arg(command).exec();
    eprintln!("/bin/sh: {error}");
    127
}

pub(super) struct SystemCommand<'a> {
    pub command: &'a str,
    pub cwd: &'a Path,
    pub timeout: Duration,
    pub cancel_fd: Option<BorrowedFd<'a>>,
}

#[derive(Debug, Clone)]
pub struct SystemCommandRunner {
    len_binary: PathBuf,
}

impl Default for SystemCommandRunner {
    fn default() -> Self {
        Self::via("/proc/self/exe")
    }
}

impl SystemCommandRunner {
    /// Use `len_binary` as the trampoline. Tests run inside another binary.
    #[must_use]
    pub fn via(len_binary: impl Into<PathBuf>) -> Self {
        Self {
            len_binary: len_binary.into(),
        }
    }

    pub(super) fn run(&self, req: &SystemCommand<'_>) -> Result<ConfinedOutput, WorkspaceError> {
        let io_err = |e: io::Error| WorkspaceError::Sandbox(format!("run command: {e}"));
        let mut cmd = Command::new(&self.len_binary);
        cmd.arg(SYSTEM_EXEC_ARG)
            .arg(std::process::id().to_string())
            .arg(req.command)
            .current_dir(req.cwd)
            .env("PWD", req.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, _) in std::env::vars_os() {
            if key.to_str().is_none_or(is_denied_actor_env_key) {
                cmd.env_remove(key);
            }
        }
        let mut child = Running(cmd.spawn().map_err(io_err)?);
        supervise(&mut child, req).map_err(io_err)
    }
}

/// Kills the command's process group if supervision ends before the command does.
struct Running(Child);

impl Running {
    fn kill(&mut self) {
        // Until it is reaped the child's id cannot be reused. The group exists only after
        // `setsid`, so signal the child itself as well.
        let pid = Pid::from_child(&self.0);
        let _ = kill_process_group(pid, Signal::KILL);
        let _ = kill_process(pid, Signal::KILL);
    }
}

impl Running {
    /// The exit status, or `None` if the command survived the signal.
    fn wait_after_kill(&mut self) -> io::Result<Option<ExitStatus>> {
        let give_up = Instant::now() + KILL_WAIT;
        loop {
            match self.0.try_wait()? {
                None if Instant::now() < give_up => std::thread::sleep(EXIT_POLL),
                status => return Ok(status),
            }
        }
    }

    /// Whether any process of the command's group is left. Killed ones vanish shortly.
    fn group_survives(&self) -> bool {
        let group = Pid::from_child(&self.0);
        (0..10).all(|_| {
            let exists = test_kill_process_group(group) != Err(Errno::SRCH);
            if exists {
                std::thread::sleep(EXIT_POLL);
            }
            exists
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            self.kill();
            let _ = self.wait_after_kill();
        }
    }
}

fn supervise(running: &mut Running, req: &SystemCommand<'_>) -> io::Result<ConfinedOutput> {
    let mut stdout = Capture::new(running.0.stdout.take())?;
    let mut stderr = Capture::new(running.0.stderr.take())?;
    let pidfd = pidfd_open(Pid::from_child(&running.0), PidfdFlags::empty()).ok();
    let deadline = Instant::now() + req.timeout;
    let mut exited: Option<(ExitStatus, Instant)> = None;
    let (mut timed_out, mut cancelled) = (false, false);

    loop {
        if exited.is_none()
            && let Some(status) = running.0.try_wait()?
        {
            exited = Some((status, Instant::now() + DRAIN_AFTER_EXIT));
        }
        let now = Instant::now();
        let until = match exited {
            Some(_) if !stdout.is_open() && !stderr.is_open() => break,
            Some((_, drained)) if now >= drained => break,
            Some((_, drained)) => drained,
            None if now >= deadline => {
                timed_out = true;
                break;
            }
            None if pidfd.is_none() => deadline.min(now + EXIT_POLL),
            None => deadline,
        };

        let mut fds = Vec::with_capacity(4);
        fds.extend(stdout.poll_fd());
        fds.extend(stderr.poll_fd());
        if exited.is_none() {
            fds.extend(pidfd.as_ref().map(|fd| PollFd::new(fd, PollFlags::IN)));
        }
        let cancel_at = req.cancel_fd.filter(|_| exited.is_none()).map(|fd| {
            fds.push(PollFd::from_borrowed_fd(fd, PollFlags::IN));
            fds.len() - 1
        });
        let wait = until.saturating_duration_since(now);
        let wait = Timespec {
            tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: wait.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&wait)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        let cancel = cancel_at.is_some_and(|i| !fds[i].revents().is_empty());
        drop(fds);
        stdout.read_available()?;
        stderr.read_available()?;
        if cancel {
            cancelled = true;
            break;
        }
    }

    let status = match exited {
        Some((status, _)) => {
            if stdout.is_open() || stderr.is_open() {
                stderr.note(
                    "len: a background process still writes to this output, which is now closed. \
                     Redirect its output to a file to keep it running.",
                );
            }
            Some(status)
        }
        None => {
            running.kill();
            let status = running.wait_after_kill()?;
            stdout.read_available()?;
            stderr.read_available()?;
            if status.is_none() || running.group_survives() {
                stderr.note(
                    "len: part of this command could not be stopped and may still be running, \
                     for example because it runs as another user.",
                );
            }
            status
        }
    };
    let exit_code = if timed_out {
        124
    } else {
        // Shells report death by signal as 128 plus its number.
        status.map_or(128 + Signal::KILL.as_raw(), |status| {
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
        })
    };
    Ok(ConfinedOutput {
        exit_code,
        timed_out,
        cancelled,
        stdout: stdout.finish(),
        stderr: stderr.finish(),
    })
}

/// The beginning and end of one output stream, with a count of what was dropped between.
struct Capture<R> {
    pipe: Option<R>,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total: u64,
}

impl<R: io::Read + AsFd> Capture<R> {
    fn new(pipe: Option<R>) -> io::Result<Self> {
        if let Some(pipe) = &pipe {
            fcntl_setfl(pipe, fcntl_getfl(pipe)? | OFlags::NONBLOCK)?;
        }
        Ok(Self {
            pipe,
            head: Vec::new(),
            tail: VecDeque::new(),
            total: 0,
        })
    }

    const fn is_open(&self) -> bool {
        self.pipe.is_some()
    }

    fn poll_fd(&self) -> Option<PollFd<'_>> {
        self.pipe
            .as_ref()
            .map(|pipe| PollFd::new(pipe, PollFlags::IN))
    }

    /// Read what is ready, but return regularly so an endless writer cannot delay a timeout.
    fn read_available(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 16 * 1024];
        for _ in 0..16 {
            let Some(pipe) = self.pipe.as_mut() else {
                break;
            };
            match pipe.read(&mut buf) {
                Ok(0) => self.pipe = None,
                Ok(n) => self.push(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Add a line of our own, after whatever the command wrote.
    fn note(&mut self, text: &str) {
        let last = self.tail.back().or(self.head.last());
        if last.is_some_and(|byte| *byte != b'\n') {
            self.push(b"\n");
        }
        self.push(text.as_bytes());
        self.push(b"\n");
    }

    fn push(&mut self, chunk: &[u8]) {
        self.total += chunk.len() as u64;
        let (head, rest) = chunk.split_at(chunk.len().min(CAPTURE_HEAD_BYTES - self.head.len()));
        self.head.extend_from_slice(head);
        self.tail.extend(rest);
        let excess = self.tail.len().saturating_sub(CAPTURE_TAIL_BYTES);
        self.tail.drain(..excess);
    }

    fn finish(self) -> CapturedStream {
        let kept = (self.head.len() + self.tail.len()) as u64;
        CapturedStream {
            truncated: self.total > kept,
            head: self.head,
            tail: self.tail.into(),
            total_bytes: self.total,
        }
    }
}
