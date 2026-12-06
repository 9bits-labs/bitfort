//! End-to-end coverage for `bitfort run --redact` (docs/SPEC.md §7): each output stream of the
//! child that is not a terminal reaches the caller with every value replaced by
//! `[REDACTED:KEY]`, and nothing else about `run` changes.
//!
//! Driven through the real binary, because the redaction sits between a child process and the
//! caller's streams, which a unit test cannot see.

mod common;

use std::fs;
use std::io::Read;
use std::process::Stdio;
use std::time::Duration;

use common::*;
use predicates::prelude::*;

const SECRET: &str = "sk-live-12345";

/// A project whose vault holds `API_KEY`, a value long enough to redact.
fn project_with_secret() -> Fixture {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["set", &format!("API_KEY={SECRET}")])
        .assert()
        .success();
    f
}

#[test]
fn a_value_in_piped_stdout_and_stderr_is_replaced() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .args(["run", "--redact", "--", "sh", "-c"])
        .arg("echo \"out $API_KEY\"; echo \"err $API_KEY\" >&2")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("out [REDACTED:API_KEY]")
                .and(predicate::str::contains(SECRET).not()),
        )
        .stderr(
            predicate::str::contains("err [REDACTED:API_KEY]")
                .and(predicate::str::contains(SECRET).not()),
        );

    // Without the flag the child's output is passed on byte for byte.
    bf(f.dir.path(), &f.id)
        .args(["run", "--", "printenv", "API_KEY"])
        .assert()
        .success()
        .stdout(format!("{SECRET}\n"));
}

#[test]
fn the_exit_code_is_the_childs() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .args([
            "run",
            "--redact",
            "--",
            "sh",
            "-c",
            "echo \"$API_KEY\"; exit 7",
        ])
        .assert()
        .code(7)
        .stdout("[REDACTED:API_KEY]\n");
}

/// The child writes when it likes, so a value can reach bitfort in two reads.
#[test]
fn a_value_written_in_two_parts_is_replaced() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .args(["run", "--redact", "--", "sh", "-c"])
        .arg(
            "printf %s \"$(echo \"$API_KEY\" | cut -c1-4)\"; sleep 0.3; \
             printf '%s\\n' \"$(echo \"$API_KEY\" | cut -c5-)\"",
        )
        .assert()
        .success()
        .stdout("[REDACTED:API_KEY]\n");
}

/// The values `scan` looks for: a value shorter than 8 bytes stays, and so does a key in
/// `.bitfort/scan-ignore`. Both keys are named, so nobody takes them for redacted; the ignore
/// file is tracked and unsigned, so anyone who can push can add a key to it.
#[test]
fn short_and_ignored_values_stay_and_both_keys_are_named() {
    let f = project_with_secret();
    for kv in ["PORT=3000", "PUBLIC_URL=https://example.com"] {
        bf(f.dir.path(), &f.id).args(["set", kv]).assert().success();
    }
    fs::write(f.dir.path().join(".bitfort/scan-ignore"), "PUBLIC_URL\n").unwrap();

    bf(f.dir.path(), &f.id)
        .args(["run", "--redact", "--", "sh", "-c"])
        .arg("echo \"$PORT $PUBLIC_URL $API_KEY\"")
        .assert()
        .success()
        .stdout("3000 https://example.com [REDACTED:API_KEY]\n")
        .stderr(
            predicate::str::contains("warning: not redacted, shorter than 8 bytes: PORT").and(
                predicate::str::contains(
                    "warning: not redacted, listed in .bitfort/scan-ignore: PUBLIC_URL",
                ),
            ),
        );
}

/// A terminal stream is left as it is, with a warning that names it; the piped stream next to
/// it is still redacted.
#[test]
fn a_terminal_stream_is_left_unchanged_and_named() {
    let f = project_with_secret();
    let (master, slave) = open_pty();
    let mut child = raw_bf(f.dir.path(), &f.id)
        .args(["run", "--redact", "--", "sh", "-c"])
        .arg("echo \"tty $API_KEY\"; echo \"pipe $API_KEY\" >&2")
        .stdin(Stdio::null())
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Read the terminal while the child runs, so a full terminal buffer cannot block it.
    let seen = read_until(&mut fs::File::from(master), SECRET, Duration::from_secs(20));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(child.wait().unwrap().success());
    drop(slave);

    assert!(
        seen.contains(&format!("tty {SECRET}")),
        "terminal: {seen:?}"
    );
    assert!(
        stderr.contains("warning: stdout is a terminal, so `--redact` leaves it unchanged"),
        "{stderr}"
    );
    assert!(stderr.contains("pipe [REDACTED:API_KEY]"), "{stderr}");
    assert!(!stderr.contains(SECRET), "{stderr}");
}

/// The pipes do not change how a signal reaches the child or what `run` returns: `kill` on
/// bitfort still ends the child, and the code is 128 + SIGTERM.
#[test]
fn a_signal_to_bitfort_still_reaches_the_child() {
    let f = project_with_secret();
    let mut child = raw_bf(f.dir.path(), &f.id)
        .args([
            "run",
            "--redact",
            "--",
            "sh",
            "-c",
            "echo ready; exec sleep 30",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = child.stdout.take().unwrap();
    let mut first = [0u8; 6];
    out.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"ready\n");

    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let status = exit_within(&mut child, Duration::from_secs(10));
    assert_eq!(status.code(), Some(128 + libc::SIGTERM));
}

/// A reader that goes away (`| head`) ends bitfort's copy, not bitfort: the child gets the
/// broken pipe on its next write, as it would with no bitfort between, and its exit code still
/// comes back. With the default SIGPIPE, the write would kill bitfort and leave the child
/// running with every secret.
#[test]
fn a_closed_reader_breaks_the_childs_pipe_not_bitfort() {
    let f = project_with_secret();
    let mut child = raw_bf(f.dir.path(), &f.id)
        .args(["run", "--redact", "--", "sh", "-c"])
        .arg("yes \"$API_KEY\"; echo \"yes-exit $?\" >&2; exit 3")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0u8; 19];
    child.stdout.take().unwrap().read_exact(&mut first).unwrap();
    assert_eq!(&first, b"[REDACTED:API_KEY]\n");

    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(3), "{stderr}");
    assert!(stderr.contains("yes-exit 141"), "{stderr}");
    // A reader that goes away is an ordinary end of a pipeline, not something to warn about.
    assert!(!stderr.contains("could not pass on"), "{stderr}");
}

/// Any other failed write is named: the child only sees a broken pipe, which would hide the
/// cause. An unconnected datagram socket as stdout fails every write (ENOTCONN or
/// EDESTADDRREQ); std treats EBADF on stdout as success, so a read-only file would not do.
#[test]
fn another_write_failure_is_named() {
    let f = project_with_secret();
    let socket = std::os::unix::net::UnixDatagram::unbound().unwrap();
    let output = raw_bf(f.dir.path(), &f.id)
        .args(["run", "--redact", "--", "sh", "-c", "echo \"$API_KEY\""])
        .stdin(Stdio::null())
        .stdout(Stdio::from(std::os::fd::OwnedFd::from(socket)))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning: could not pass on the child's output"),
        "{stderr}"
    );
    assert!(!stderr.contains(SECRET), "{stderr}");
}

/// bitfort ignores SIGPIPE while it redacts, and `exec` keeps an ignored signal ignored. The
/// child must start with the default, or a pipeline inside it would stop dying on a closed
/// reader.
#[test]
fn the_child_starts_with_the_default_sigpipe() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .args([
            "run",
            "--redact",
            "--",
            "sh",
            "-c",
            "kill -PIPE $$; echo survived",
        ])
        .assert()
        .code(128 + libc::SIGPIPE)
        .stdout(predicate::str::contains("survived").not());
}

/// The child can exit while a process it started still holds the output open, and `run`
/// waits for that output. A signal aimed at bitfort in that time still reaches the child's
/// group. Were forwarding to stop when the child exits, bitfort would ignore the signal
/// (signal-hook does not put the default action back) and wait for the background process
/// while it holds the values.
#[test]
fn a_signal_while_the_output_drains_still_reaches_the_group() {
    let f = project_with_secret();
    let mut child = raw_bf(f.dir.path(), &f.id)
        .args([
            "run",
            "--redact",
            "--",
            "sh",
            "-c",
            "sleep 30 & echo started",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut first = [0u8; 8];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut first)
        .unwrap();
    assert_eq!(&first, b"started\n");
    // Let the shell exit, so only the background `sleep` holds the output.
    std::thread::sleep(Duration::from_millis(500));

    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    exit_within(&mut child, Duration::from_secs(10));
}
