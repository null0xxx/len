#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::process::ExitCode;

use len::ui::cli::{
    EXIT_RUNTIME, EXIT_USAGE, emit_raw_cli_error, handle_clap_error, parse_cli_from, run_cli,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrampolineKind {
    Exec,
    Init,
    System,
}

impl TrampolineKind {
    const fn flag(self) -> &'static str {
        match self {
            Self::Exec => "--internal-lenrek-exec",
            Self::Init => "--internal-lenrek-init",
            Self::System => len::workspace::SYSTEM_EXEC_ARG,
        }
    }
}

fn detect_trampoline_kind(args: &[OsString]) -> Option<TrampolineKind> {
    match args.get(1).map(OsString::as_os_str) {
        Some(arg) if arg == TrampolineKind::Exec.flag() => Some(TrampolineKind::Exec),
        Some(arg) if arg == TrampolineKind::Init.flag() => Some(TrampolineKind::Init),
        Some(arg) if arg == TrampolineKind::System.flag() => Some(TrampolineKind::System),
        _ => None,
    }
}

fn collect_trampoline_args(args: &[OsString]) -> Result<Vec<String>, ()> {
    args.iter()
        .skip(2)
        .cloned()
        .map(|arg| arg.into_string().map_err(|_| ()))
        .collect()
}

fn i32_to_exit_code_byte(code: i32) -> u8 {
    u8::try_from(code).unwrap_or(EXIT_RUNTIME)
}

fn dispatch_trampoline_with<FExec, FInit>(
    args: &[OsString],
    exec_fn: FExec,
    init_fn: FInit,
) -> Option<u8>
where
    FExec: FnOnce(&[String]) -> i32,
    FInit: FnOnce(&[String]) -> i32,
{
    let kind = detect_trampoline_kind(args)?;
    let Ok(tail) = collect_trampoline_args(args) else {
        eprintln!("{}: non-UTF-8 argument", kind.flag());
        return Some(EXIT_USAGE);
    };
    let code = match kind {
        TrampolineKind::Exec => exec_fn(&tail),
        TrampolineKind::Init => init_fn(&tail),
        TrampolineKind::System => len::workspace::exec_detached(&tail),
    };
    Some(i32_to_exit_code_byte(code))
}

fn main() -> ExitCode {
    // Law IV.1 sync trampoline: inspect argv[1] BEFORE creating any Tokio runtime,
    // loading config, or parsing CLI flags so PR_SET_PDEATHSIG and sandbox setup
    // execute single-threaded.
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(code) = dispatch_trampoline_with(
        &raw_args,
        lenrek::sandbox::exec_child,
        lenrek::sandbox::exec_init,
    ) {
        return ExitCode::from(code);
    }

    let cli = match parse_cli_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => return handle_clap_error(&raw_args, err),
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let code = emit_raw_cli_error(
                &raw_args,
                "runtime_init",
                &format!("failed to initialize async runtime: {err}"),
                EXIT_RUNTIME,
            );
            return ExitCode::from(code);
        }
    };

    rt.block_on(run_cli(cli))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    #[test]
    fn trampoline_detects_exec_and_init_before_tokio_or_clap() {
        assert_eq!(TrampolineKind::Exec.flag(), "--internal-lenrek-exec");
        assert_eq!(TrampolineKind::Init.flag(), "--internal-lenrek-init");
        // Non-UTF-8 argv[0] still detects --internal-lenrek-exec at argv[1]
        let args_exec = vec![
            OsString::from_vec(vec![0xff, b'l', b'e', b'n']),
            OsString::from("--internal-lenrek-exec"),
            OsString::from("--spec-fd"),
            OsString::from("4"),
        ];
        assert_eq!(
            detect_trampoline_kind(&args_exec),
            Some(TrampolineKind::Exec)
        );
        let mut exec_called = false;
        let mut init_called = false;
        let code = dispatch_trampoline_with(
            &args_exec,
            |tail| {
                exec_called = true;
                assert_eq!(tail, ["--spec-fd", "4"]);
                42
            },
            |_| {
                init_called = true;
                0
            },
        );
        assert_eq!(code, Some(42));
        assert!(exec_called);
        assert!(!init_called);

        // --internal-lenrek-init dispatches exclusively to init_fn and clamps out-of-range exit codes
        let args_init = vec![
            OsString::from("len"),
            OsString::from("--internal-lenrek-init"),
            OsString::from("arg1"),
        ];
        assert_eq!(
            detect_trampoline_kind(&args_init),
            Some(TrampolineKind::Init)
        );
        let mut exec_called2 = false;
        let mut init_called2 = false;
        let code2 = dispatch_trampoline_with(
            &args_init,
            |_| {
                exec_called2 = true;
                0
            },
            |tail| {
                init_called2 = true;
                assert_eq!(tail, ["arg1"]);
                -1
            },
        );
        assert_eq!(code2, Some(EXIT_RUNTIME));
        assert!(!exec_called2);
        assert!(init_called2);
        assert_eq!(i32_to_exit_code_byte(256), EXIT_RUNTIME);
        assert_eq!(i32_to_exit_code_byte(0), 0);
    }

    #[test]
    fn trampoline_tolerates_non_utf8_os_args_and_rejects_non_utf8_trampoline_tail() {
        // Non-UTF-8 argv[1] or argv[2] on normal CLI invocation must NOT trigger trampoline or panic
        let non_utf8_argv1 = vec![
            OsString::from("len"),
            OsString::from_vec(vec![0xff, 0xfe]),
            OsString::from("--internal-lenrek-exec"),
        ];
        assert_eq!(detect_trampoline_kind(&non_utf8_argv1), None);
        assert_eq!(
            dispatch_trampoline_with(&non_utf8_argv1, |_| unreachable!(), |_| unreachable!()),
            None
        );

        // --internal-lenrek-exec at argv[2] (e.g. -p value) must NOT trigger trampoline
        let flag_as_value = vec![
            OsString::from("len"),
            OsString::from("-p"),
            OsString::from("--internal-lenrek-exec"),
        ];
        assert_eq!(detect_trampoline_kind(&flag_as_value), None);

        // Non-UTF-8 path passed to --prompt-file proceeds cleanly past trampoline into clap
        let non_utf8_path =
            OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff, b'.', b't']);
        let cli_args = vec![
            OsString::from("len"),
            OsString::from("--prompt-file"),
            non_utf8_path.clone(),
        ];
        assert_eq!(
            dispatch_trampoline_with(&cli_args, |_| unreachable!(), |_| unreachable!()),
            None
        );
        let parsed = parse_cli_from(&cli_args).expect("clap accepts non-UTF-8 PathBuf");
        assert_eq!(parsed.prompt_file, Some(PathBuf::from(non_utf8_path)));

        // Non-UTF-8 tail during trampoline fails closed with EXIT_USAGE without invoking sandbox
        let bad_tail = vec![
            OsString::from("len"),
            OsString::from("--internal-lenrek-exec"),
            OsString::from_vec(vec![0x80, 0x81]),
        ];
        let invoked = std::cell::Cell::new(false);
        let exit = dispatch_trampoline_with(
            &bad_tail,
            |_| {
                invoked.set(true);
                0
            },
            |_| {
                invoked.set(true);
                0
            },
        );
        assert_eq!(exit, Some(EXIT_USAGE));
        assert!(!invoked.get());
    }
}
