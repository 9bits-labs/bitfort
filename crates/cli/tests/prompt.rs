//! The hidden prompt of `bitfort set KEY` and the questions around it, on a terminal of their own.

mod common;

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use bitfort_core::Identity;
use common::{bf, init_project, raw_bf, read_until, with_identity};

const KEY: &str = "-----BEGIN PRIVATE KEY-----\nLINEone\nLINEtwo\n-----END PRIVATE KEY-----\n";

/// Run `cmd` on a new controlling terminal. Each of `turns` waits for its text and then sends its
/// input. Returns what the terminal showed.
fn session(cmd: std::process::Command, turns: &[(&str, &[u8])]) -> String {
    let (mut child, mut master) = common::spawn_on_controlling_terminal(cmd);
    let mut seen = String::new();
    for (wait, input) in turns {
        seen += &read_until(&mut master, wait, Duration::from_secs(10));
        assert!(seen.contains(wait), "never showed {wait:?}: {seen}");
        master.write_all(input).unwrap();
    }
    // `[end]` or the closed terminal ends the read.
    seen += &read_until(&mut master, "[end]", Duration::from_secs(10));
    let _ = child.kill();
    drop(master);
    child.wait().unwrap();
    seen
}

/// `bitfort <args>` in a shell that then prints whether the terminal echoes, and `[end]`.
fn in_shell(dir: &Path, id: &Identity, args: &str, turns: &[(&str, &[u8])]) -> String {
    let mut sh = with_identity("sh", dir, id);
    sh.arg("-c").arg(format!(
        "trap : INT; '{}' {args}; echo \"exit $?\"; stty -a | tr ' ;' '\\n\\n' | \
         grep -x -e echo -e -echo; echo '[end]'",
        assert_cmd::cargo::cargo_bin("bitfort").display()
    ));
    session(sh, turns)
}

fn value(dir: &Path, id: &Identity, key: &str) -> Option<String> {
    let out = raw_bf(dir, id).args(["get", key]).output().unwrap();
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap())
}

/// Regression: the prompt stored the first line, and the shell ran the others and saved them in
/// its history. `cat` stands in for the shell: it shows any line that is left for it.
#[test]
fn a_paste_of_several_lines_leaves_nothing_for_the_shell() {
    let bracketed = format!("\x1b[200~{}\x1b[201~", KEY.replace('\n', "\r"));
    for paste in [KEY, bracketed.as_str()] {
        let f = init_project();
        let mut sh = with_identity("sh", f.dir.path(), &f.id);
        sh.arg("-c").arg(format!(
            "'{}' set PEM; echo '[done]'; exec cat",
            assert_cmd::cargo::cargo_bin("bitfort").display()
        ));
        let seen = session(
            sh,
            &[
                ("Value for PEM: ", paste.as_bytes()),
                ("[done]", b"next\n"),
                ("next", b"[end]\n"),
            ],
        );
        assert!(seen.contains("more than one line"), "{seen}");
        assert!(!seen.contains("LINE") && !seen.contains("-----"), "{seen}");
        assert_eq!(value(f.dir.path(), &f.id, "PEM"), None);
    }
}

#[test]
fn one_line_is_stored_typed_or_pasted() {
    let f = init_project();
    for (key, input, want) in [
        ("TYPED", "s3cret\r", "s3cret\n"),
        ("PASTED", "\x1b[200~s3cret\r\x1b[201~", "s3cret\n"),
    ] {
        let mut cmd = raw_bf(f.dir.path(), &f.id);
        cmd.args(["set", key]);
        let seen = session(cmd, &[(&format!("Value for {key}: "), input.as_bytes())]);
        assert!(!seen.contains("s3cret"), "the value was shown: {seen}");
        assert_eq!(value(f.dir.path(), &f.id, key).as_deref(), Some(want));
    }
}

/// Regression: Enter at the prompt replaced a secret with an empty value.
#[test]
fn an_empty_answer_changes_nothing() {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=old"])
        .assert()
        .success();
    let mut cmd = raw_bf(f.dir.path(), &f.id);
    cmd.args(["set", "API_KEY"]);
    let seen = session(cmd, &[("[y/N]", b"y\n"), ("Value for API_KEY: ", b"\r")]);
    assert!(seen.contains("nothing changed"), "{seen}");
    assert!(seen.contains("bitfort set API_KEY="), "{seen}");
    assert_eq!(
        value(f.dir.path(), &f.id, "API_KEY").as_deref(),
        Some("old\n")
    );
    // The way to store an empty value on purpose.
    bf(f.dir.path(), &f.id)
        .args(["--yes", "set", "API_KEY="])
        .assert()
        .success();
    assert_eq!(value(f.dir.path(), &f.id, "API_KEY").as_deref(), Some("\n"));
}

/// Regression: Ctrl-C ended the process with the echo still off.
#[test]
fn ctrl_c_puts_the_echo_back() {
    let f = init_project();
    let seen = in_shell(
        f.dir.path(),
        &f.id,
        "set K",
        &[("Value for K: ", b"abc\x03")],
    );
    assert!(seen.contains("exit 130"), "{seen}");
    assert!(seen.lines().any(|l| l.trim() == "echo"), "{seen}");
}

/// Regression: the hint left out `--env`, so the command it gave stored a production value in the
/// default environment, for the members of that one to read.
#[test]
fn a_hint_keeps_the_environment_and_the_folder() {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    let dir = f.dir.path().to_str().unwrap();
    for (input, want) in [(KEY.as_bytes(), "set PEM < <FILE>"), (b"\r", "set PEM=")] {
        let mut cmd = raw_bf(f.dir.path(), &f.id);
        cmd.args(["--env", "production", "--dir", dir, "set", "PEM"]);
        let seen = session(cmd, &[("Value for PEM: ", input)]);
        let hint = seen.split("bitfort --env production --dir ").nth(1);
        assert!(hint.is_some_and(|rest| rest.contains(want)), "{seen}");
    }
    bf(f.dir.path(), &f.id)
        .args(["--env", "production", "set", "K=v"])
        .assert()
        .success();
    for args in [&["set", "K=w"][..], &["unset", "K"]] {
        bf(f.dir.path(), &f.id)
            .args(["--env", "production"])
            .args(args)
            .assert()
            .code(1)
            .stderr(predicates::str::contains(format!(
                "bitfort --env production {} K",
                args[0]
            )));
    }
}
