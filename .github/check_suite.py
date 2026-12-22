"""Compare Cargo discovery, unfiltered execution and completed Linux scenarios."""

import argparse
from collections import Counter
import os
from pathlib import Path
import re
import subprocess
import shutil
import sys
import tempfile
import tomllib


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inventory(log, discovery):
    targets = {}
    current = None
    finished = set()
    summary = False
    for line in log.splitlines():
        heading = re.fullmatch(r"\s+(Running .+ \(.+\)|Doc-tests .+)", line)
        if heading:
            summary = False
            current = heading[1]
            require(current not in targets, f"duplicate target {current}")
            targets[current] = set()
            continue
        # Concurrent writes to stdout can split progress lines. libtest emits
        # the complete list after every worker has finished with --show-output.
        if not discovery and line == "successes:":
            summary = True
            targets[current].clear()
            continue
        if not discovery and not summary:
            continue
        case = re.fullmatch(r"(.+): test" if discovery else r"    (.+)", line)
        if case:
            require(current is not None, f"unattributed test {line}")
            require(case[1] not in targets[current], f"duplicate {line}")
            targets[current].add(case[1])
        if not discovery and line.startswith("test result:"):
            require(current is not None and current not in finished, f"unexpected result {line}")
            finished.add(current)
            summary = False
            require(line.startswith(f"test result: ok. {len(targets[current])} passed;"),
                    f"count mismatch for {current}")
            require(re.fullmatch(
                r"test result: ok\. \d+ passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;.*",
                line,
            ), line)
    if not discovery:
        require(finished == targets.keys(), "missing test result")
    require(any(targets.values()), "empty test inventory")
    return targets


def reconcile(expected, output):
    actual = inventory(output, False)
    require(actual.keys() == expected.keys(), f"target mismatch {actual.keys() ^ expected.keys()}")
    for target, cases in expected.items():
        require(actual[target] == cases, f"{target} mismatch {actual[target] ^ cases}")
    require(not re.search(r"(?im)^skipping\b", output), "skipped required scenario")
    seen = Counter(re.findall(r"(?m)^LEN_EVIDENCE (\S+)$", output))
    missing = Counter(REQUIRED) - seen
    extra = seen - Counter(REQUIRED)
    require(not missing and not extra, f"missing {missing}, duplicate or unexpected {extra}")


def cargo(option, mask):
    # No log input or reuse across attempts. Keep stderr and stdout ordered by target.
    result = subprocess.run(
        ["cargo", "test", "--locked", "--workspace", "--no-fail-fast", "--", option],
        env={**os.environ, "CARGO_TERM_COLOR": "never", "LENREK_REQUIRED": "1"},
        umask=mask, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    return result.stdout


def expect_rejection(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError(f"{fn.__name__} accepted invalid evidence")


def self_test():
    header = "    Running tests/example.rs (target/example)\n"
    expected = inventory(header + "case: test\n", True)
    output = (header + "test case ... interleaved output\nok\nsuccesses:\n    case\n"
              "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n")
    marks = [f"LEN_EVIDENCE {name}\n" for name in sorted(REQUIRED)]
    complete = output + "".join(marks)
    reconcile(expected, complete)
    expect_rejection(reconcile, expected, output + "".join(marks[1:]))
    expect_rejection(reconcile, expected, complete + marks[0])
    expect_rejection(reconcile, expected, complete + "SKIPPING unavailable operation\n")
    expect_rejection(reconcile, expected, complete.replace("1 passed", "0 passed"))
    expect_rejection(reconcile, expected, complete.replace("0 ignored", "1 ignored"))
    expect_rejection(reconcile, expected, complete.replace("    case", "    other"))


def clean_revision():
    require(not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"]),
            "mandatory verification requires a clean checkout")
    return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()


def run_suite(attempts, pin):
    revision = clean_revision()
    expected = inventory(cargo("--list", 0o022), True)
    require(all(cases or target.startswith("Doc-tests ") for target, cases in expected.items()),
            "unexpected empty test target")
    count = sum(map(len, expected.values()))
    for mask in (0o002, 0o022):
        for attempt in range(1, attempts + 1):
            label = f"HEAD={revision} lenrek={pin} umask={mask:04o} attempt={attempt}"
            print(f"Running {label}", flush=True)
            output = cargo("--show-output", mask)
            try:
                reconcile(expected, output)
            except ValueError:
                print(output, file=sys.stderr)
                raise
            require(clean_revision() == revision, "checkout changed during validation")
            print(f"PASS {label} tests={count} checkpoints={len(REQUIRED)}", flush=True)
            print("Completed", *sorted(REQUIRED), flush=True)


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="two consecutive passes per mask")
    parser.add_argument("--self-test", action="store_true", help="only exercise rejection paths")
    return parser.parse_args()


REQUIRED = {
    "session_g", "session_a", "ask_g", "ask_a",
    "rejected_delta", "switched_modes", "automatic_tools", "kernel_actor", "cross_mount", "confined_command", "head_drift", "governed_headless",
    "pty_amend", "world_step", "actor_modes", "ro_git", "untrusted_policy",
    "fork_g", "fork_a", "fork_pop_a", "fork_c", "fork_pop_c", "fork_drift",
    "stack_g", "stack_a", "stack_b", "stack_pop_b", "stack_pop_a", "stack_drift",
    "readonly_g", "pty_g", "pty_law", "world_g", "world_a",
}
UPSTREAM = "https://github.com/null0xxx/lenrek.git"


def check_pin(dep, sources):
    rev = dep["rev"]
    require(dep["git"] == UPSTREAM and re.fullmatch("[0-9a-f]{40}", rev),
            "expected immutable upstream Lenrek revision")
    require(sources == [f"git+{UPSTREAM}?rev={rev}#{rev}"], "Cargo.lock Lenrek mismatch")
    return rev


def selected_revision():
    manifest = tomllib.loads(Path("Cargo.toml").read_text())
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    return check_pin(manifest["workspace"]["dependencies"]["lenrek"],
                     [p.get("source") for p in lock["package"] if p["name"] == "lenrek"])


def check_checkout(rev, actual):
    require(actual == rev, f"expected Lenrek {rev}, got {actual}")


def prepare_tools(root, rev):
    require(not root.is_relative_to(Path.cwd()), "temporary tools must be outside Len")
    source = root / "source"
    subprocess.run(["git", "init", "-q", source], check=True)
    subprocess.run(["git", "fetch", "--depth=1", "--no-tags", UPSTREAM, rev],
                   cwd=source, check=True)
    subprocess.run(["git", "checkout", "--detach", "FETCH_HEAD"], cwd=source, check=True)
    check_checkout(rev, subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=source, text=True).strip())
    target = root / "build"
    subprocess.run(["cargo", "build", "--locked", "--target-dir", target],
                   cwd=source, check=True)
    cli, script = root / "lenrek", root / "verify.py"
    for src, dst, mode in ((target / "debug/lenrek", cli, 0o700),
                           (source / "verify.py", script, 0o600)):
        require(src.is_file() and not src.is_symlink(), f"invalid tool {src}")
        shutil.copyfile(src, dst)
        dst.chmod(mode)
    os.environ.update(LENREK_BIN=str(cli), LENREK_VERIFY_PY=str(script),
                      PATH=str(root) + os.pathsep + os.environ["PATH"])
    return cli


def check_workspace(cli):
    result = subprocess.check_output([cli, "status", "--trust-law"], text=True)
    print(result)
    require("EQUILIBRIUM (E=0)" in result.splitlines(), "Len equilibrium failed")
    subprocess.run(["cargo", "run", "--locked", "-p", "len", "--", "doctor"], check=True)
    for path in (Path(".lenrek"), Path(".len"), cli.parent / "source/.lenrek"):
        require(not os.path.lexists(path), f"unexpected workspace state {path}")


if __name__ == "__main__":
    args = options()
    self_test()
    rev = selected_revision()
    expect_rejection(check_checkout, rev, "wrong revision")
    expect_rejection(check_pin, {"git": UPSTREAM, "rev": rev}, ["git+unexpected"])
    if not args.self_test:
        clean_revision()
        os.umask(0o022)
        with tempfile.TemporaryDirectory(prefix="pinned-lenrek-") as temp:
            binary = prepare_tools(Path(temp).resolve(), rev)
            run_suite(2 if args.local else 1, rev)
            check_workspace(binary)
