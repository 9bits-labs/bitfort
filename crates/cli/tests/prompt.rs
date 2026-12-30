//! The hidden prompt of `bitfort set KEY` and the questions around it, on a terminal of their own.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use crate::common::{self, bf, init_project, raw_bf, read_until, with_identity};
use bitfort_core::Identity;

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

/// Shell commands that print the exit code before them, whether the terminal echoes, and `[end]`.
const REPORT: &str = "echo \"exit $?\"; stty -a | tr ' ;' '\\n\\n' | \
     grep -x -e echo -e -echo; echo '[end]'";

/// `bitfort <args>` in a shell that then runs [`REPORT`].
fn in_shell(dir: &Path, id: &Identity, args: &str, turns: &[(&str, &[u8])]) -> String {
    let mut sh = with_identity("sh", dir, id);
    sh.arg("-c").arg(format!(
        "trap : INT; '{}' {args}; {REPORT}",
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
        // From a terminal that marks no paste, with the line end of Windows.
        ("CRLF", "s3cret\r\n", "s3cret\n"),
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

/// Regression: a signal from outside, such as `kill`, ended the process with the echo still off
/// and bracketed paste still on.
#[test]
fn a_signal_puts_the_echo_back() {
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
        let f = init_project();
        let mut sh = with_identity("sh", f.dir.path(), &f.id);
        // The inner shell prints the process id that `exec` gives to bitfort.
        sh.arg("-c").arg(format!(
            "trap : INT QUIT; sh -c 'echo \"pid $$.\"; exec \"$0\" set K' '{}'; {REPORT}",
            assert_cmd::cargo::cargo_bin("bitfort").display()
        ));
        let (mut child, mut master) = common::spawn_on_controlling_terminal(sh);
        let seen = read_until(&mut master, "Value for K: ", Duration::from_secs(10));
        let pid = seen
            .split_once("pid ")
            .and_then(|(_, rest)| rest.split_once('.')?.0.parse().ok())
            .unwrap_or_else(|| panic!("no process id: {seen}"));
        master.write_all(b"abc").unwrap();
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
        let seen = read_until(&mut master, "[end]", Duration::from_secs(10));
        drop(master);
        child.wait().unwrap();
        assert!(seen.contains(&format!("exit {}", 128 + signal)), "{seen}");
        assert!(seen.lines().any(|l| l.trim() == "echo"), "{seen}");
        assert!(
            seen.contains("\x1b[?2004l"),
            "paste is still marked: {seen:?}"
        );
    }
}

/// The wizard, with Enter at each question. The rollback warning comes only when the commit that
/// answers it is declined.
#[test]
fn init_leads_from_the_import_to_the_next_steps() {
    for (answer, committed) in [(&b"\r"[..], true), (b"n\r", false)] {
        let dir = tempfile::tempdir().unwrap();
        common::git(dir.path(), &["init", "-q"]);
        std::fs::write(dir.path().join(".env"), "A=1\nB=2\n").unwrap();
        let mut cmd = raw_bf(dir.path(), &Identity::generate().unwrap());
        // The commit that `init` makes needs a git identity, and a CI runner has none.
        cmd.arg("init")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@e.com");
        let seen = session(
            cmd,
            &[
                ("Your name?", b"ada\r"),
                ("First environment?", b"\r"),
                ("Found .env", b"\r"),
                ("Commit .bitfort", answer),
            ],
        );
        for text in [
            "2 secrets into 'development'",
            "'development' is ready",
            "only one maintainer",
            "check the import, then delete .env",
            "BITFORT_ANCHOR",
        ] {
            assert!(seen.contains(text), "no {text:?}: {seen}");
        }
        assert_eq!(seen.contains("rollback protection"), !committed, "{seen}");
        let command = "git add .bitfort .gitignore AGENTS.md && git commit";
        assert_eq!(seen.contains(command), !committed, "{seen}");
        let tracked = common::git_try(
            dir.path(),
            &["ls-files", "--error-unmatch", ".gitignore", "AGENTS.md"],
        );
        assert_eq!(tracked, committed, "{seen}");
    }
}

/// One key from each side, which neither flag can give. An answer that is no side is asked again,
/// and Ctrl-C after the first answer writes nothing.
#[test]
fn resolve_asks_for_each_key_that_both_sides_changed() {
    let conflicted = || {
        let f = common::init_git_project();
        let set = |f: &common::Fixture, secret: &str| {
            bf(f.dir.path(), &f.id)
                .args(["set", secret])
                .assert()
                .success();
        };
        common::make_vault_conflict(&f, "BOTH_A=main-value-a", |f| {
            set(f, "BOTH_A=feature-value-a");
            set(f, "BOTH_B=feature-value-b");
        });
        // The helper edits one key on `main`; the second one goes in before the merge.
        common::git(f.dir.path(), &["merge", "--abort"]);
        set(&f, "BOTH_B=main-value-b");
        common::git_commit_all(f.dir.path(), "second edit");
        assert!(!common::git_try(f.dir.path(), &["merge", "feature"]));
        f
    };
    let resolve = |f: &common::Fixture, turns: &[(&str, &[u8])]| {
        let mut cmd = raw_bf(f.dir.path(), &f.id);
        cmd.arg("resolve");
        session(cmd, turns)
    };

    let f = conflicted();
    let seen = resolve(
        &f,
        &[
            ("BOTH_A (changed on both sides)?", b"x\r"),
            ("BOTH_A (changed on both sides)?", b"t\r"),
            ("BOTH_B (changed on both sides)?", b"ours\r"),
        ],
    );
    assert!(seen.contains("signed by "), "{seen}");
    assert!(seen.contains("2 conflicts settled"), "{seen}");
    assert!(seen.contains("git add "), "{seen}");
    assert!(!seen.contains("-value-"), "a value was shown: {seen}");
    for (key, want) in [
        ("BOTH_A", "feature-value-a\n"),
        ("BOTH_B", "main-value-b\n"),
    ] {
        assert_eq!(value(f.dir.path(), &f.id, key).as_deref(), Some(want));
    }

    let f = conflicted();
    let vault = bitfort_core::Project::discover(f.dir.path())
        .unwrap()
        .vault_path("development");
    let before = std::fs::read(&vault).unwrap();
    resolve(
        &f,
        &[
            ("BOTH_A (changed on both sides)?", b"t\r"),
            ("BOTH_B (changed on both sides)?", b"\x03"),
        ],
    );
    assert_eq!(std::fs::read(&vault).unwrap(), before);
}

/// Regression: a command that waited at a question wrote what it had read before it. A secret that
/// another terminal set in that time was lost, and after a `member rm` the vault was encrypted to
/// the removed member again.
#[test]
fn a_change_made_while_a_question_waits_is_kept() {
    let conflicted = || {
        let f = common::init_git_project();
        common::make_vault_conflict(&f, "K=main-value", |f| {
            bf(f.dir.path(), &f.id)
                .args(["set", "K=feature-value"])
                .assert()
                .success();
        });
        f
    };
    let resolve_first: &[&[&str]] = &[&["resolve", "--ours"], &["set", "LATER=v"]];
    for (f, args, question, answer, meanwhile) in [
        (
            conflicted(),
            "resolve",
            "K (changed on both sides)?",
            &b"o\r"[..],
            resolve_first,
        ),
        (
            common::init_git_project(),
            "set NEW",
            "Value for NEW: ",
            b"typed\r",
            &[&["set", "LATER=v"]],
        ),
    ] {
        let dir = f.dir.path();
        let mut cmd = raw_bf(dir, &f.id);
        cmd.args(args.split(' '));
        let (mut child, mut master) = common::spawn_on_controlling_terminal(cmd);
        let shown = read_until(&mut master, question, Duration::from_secs(10));
        assert!(shown.contains(question), "{shown}");
        for other in meanwhile {
            bf(dir, &f.id).args(*other).assert().success();
        }
        let vault = common::vault_path(dir, "development");
        let before = std::fs::read(&vault).unwrap();
        master.write_all(answer).unwrap();
        let seen = read_until(
            &mut master,
            "Run this command again",
            Duration::from_secs(10),
        );
        assert!(seen.contains("wrote nothing"), "{args}: {seen}");
        drop(master);
        assert!(!child.wait().unwrap().success());
        assert_eq!(std::fs::read(&vault).unwrap(), before, "{args}");
        assert_eq!(value(dir, &f.id, "LATER").as_deref(), Some("v\n"));
    }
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
    let elsewhere = tempfile::tempdir().unwrap();
    for (input, want) in [(KEY.as_bytes(), "set PEM < <FILE>"), (b"\r", "set PEM=")] {
        let mut cmd = raw_bf(elsewhere.path(), &f.id);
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

/// Regression: the hint left out the role and the name, so the command it gave added a maintainer
/// as a plain member.
#[test]
fn the_hint_of_member_add_keeps_the_role_and_the_name() {
    let f = init_project();
    let mut cmd = raw_bf(f.dir.path(), &f.id);
    cmd.args(["member", "add", "-", "--maintainer", "--name=-team lead"]);
    let seen = session(cmd, &[]);
    assert!(
        seen.contains("bitfort member add - --maintainer --name='-team lead' < <FILE>"),
        "{seen}"
    );
}

/// Regression: the byte of Ctrl-C in a marked paste ended the prompt, and lines that came after a
/// pause were left for the shell.
#[test]
fn a_paste_with_a_ctrl_c_byte_leaves_nothing_for_the_shell() {
    let f = init_project();
    let mut sh = with_identity("sh", f.dir.path(), &f.id);
    sh.arg("-c").arg(format!(
        "trap : INT; '{}' set PEM; echo '[done]'; exec cat",
        assert_cmd::cargo::cargo_bin("bitfort").display()
    ));
    let (mut child, mut master) = common::spawn_on_controlling_terminal(sh);
    let wait = Duration::from_secs(10);
    let mut seen = read_until(&mut master, "Value for PEM: ", wait);
    master.write_all(b"\x1b[200~a\x03LINEtwo\r").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    master.write_all(b"LINEthree\r\x1b[201~").unwrap();
    seen += &read_until(&mut master, "[done]", wait);
    master.write_all(b"[end]\n").unwrap();
    seen += &read_until(&mut master, "[end]", wait);
    let _ = child.kill();
    drop(master);
    child.wait().unwrap();
    assert!(seen.contains("[end]") && !seen.contains("LINE"), "{seen}");
    assert_eq!(value(f.dir.path(), &f.id, "PEM"), None);
}

/// Regression: a value pasted at the overwrite question was shown, and the shell ran the lines
/// after the first.
#[test]
fn a_paste_at_the_overwrite_question_is_not_shown_and_leaves_nothing() {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "PEM=old"])
        .assert()
        .success();
    let bracketed = format!("\x1b[200~{}\x1b[201~", KEY.replace('\n', "\r"));
    for (paste, says) in [
        (KEY, "more than one line"),
        (&bracketed, "more than one line"),
        ("LINEonly\r", "aborted."),
    ] {
        let mut sh = with_identity("sh", f.dir.path(), &f.id);
        sh.arg("-c").arg(format!(
            "'{}' set PEM; echo '[done]'; exec cat",
            assert_cmd::cargo::cargo_bin("bitfort").display()
        ));
        let seen = session(
            sh,
            &[
                ("[y/N]", paste.as_bytes()),
                ("[done]", b"next\n"),
                ("next", b"[end]\n"),
            ],
        );
        assert!(seen.contains(says), "{seen}");
        assert!(!seen.contains("LINE") && !seen.contains("-----"), "{seen}");
        assert_eq!(value(f.dir.path(), &f.id, "PEM").as_deref(), Some("old\n"));
    }
}
