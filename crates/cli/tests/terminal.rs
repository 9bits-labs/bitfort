//! What a person at a terminal is told: the next step, the nearest name, and the look of an error
//! when only one of the two output streams is a terminal.

mod common;

use std::process::Stdio;

use bitfort_core::Identity;
use common::{
    bf, git_commit_all, init_git_project, init_project, invite_for, json_ok, on_terminal, open_pty,
    raw_bf, read_until,
};
use predicates::prelude::*;

/// Regression: `status` said "all set" to someone who cannot open the vault.
#[test]
fn status_tells_a_person_with_no_access_how_to_get_it() {
    let f = init_git_project();
    let status = |id: &Identity| {
        let mut cmd = raw_bf(f.dir.path(), id);
        cmd.arg("status");
        on_terminal(cmd)
    };
    let (code, seen) = status(&Identity::generate().unwrap());
    assert_eq!(code, 0, "{seen}");
    for text in [
        "you are not a member",
        "send the invite that `bitfort keygen` prints",
        "not checked for an older vault encrypted again",
    ] {
        assert!(seen.contains(text), "no {text:?}: {seen}");
    }
    assert!(!seen.contains("all set"), "{seen}");
    let (_, seen) = status(&f.id);
    assert!(seen.contains("all set"), "{seen}");
}

/// The key of an agent cannot be added with an invite, so it gets other advice than a person.
#[test]
fn status_does_not_send_an_agent_to_keygen() {
    let f = init_git_project();
    let agent = Identity::generate().unwrap();
    bf(f.dir.path(), &agent)
        .env_remove("BITFORT_SIGN_IDENTITY")
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("--env"))
        .stdout(predicate::str::contains("keygen").not())
        .stdout(predicate::str::contains("all set").not());
}

#[test]
fn a_read_by_someone_who_is_not_a_member_names_the_environment_and_the_way_in() {
    let f = init_project();
    for args in [&["list"][..], &["get", "K"], &["run", "--", "true"]] {
        bf(f.dir.path(), &Identity::generate().unwrap())
            .args(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(
                "you are not a member of 'development'",
            ))
            .stderr(predicate::str::contains("bitfort keygen"));
    }
}

#[test]
fn a_missing_name_gives_the_nearest_one_and_no_command() {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=k"])
        .assert()
        .success();
    for (args, near) in [
        (&["get", "api_key"][..], "API_KEY"),
        (&["--yes", "unset", "API_KYE"], "API_KEY"),
        (&["--env", "develop", "list"], "development"),
    ] {
        bf(f.dir.path(), &f.id)
            .args(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(format!("did you mean `{near}`?")))
            .stderr(predicate::str::contains("try").not());
    }
    bf(f.dir.path(), &f.id)
        .args(["get", "STRIPE"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("did you mean").not());
}

#[test]
fn an_invite_goes_through_a_pipe() {
    let f = init_project();
    let bob = Identity::generate().unwrap();
    let out = raw_bf(f.dir.path(), &bob)
        .args(["keygen", "--invite", "--name", "bob"])
        .output()
        .unwrap();
    let invite = String::from_utf8(out.stdout).unwrap();
    assert_eq!(invite, format!("{}\n", invite_for(&bob, "bob")));

    let (start, end) = invite.split_at(1000);
    bf(f.dir.path(), &f.id)
        .args(["member", "add", "-"])
        .write_stdin(format!("{start}\r\n{end}"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Added bob as member"));
    bf(f.dir.path(), &f.id)
        .args(["member", "add", "-"])
        .write_stdin(start)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("the invite is not complete"));
}

#[test]
fn list_all_shows_a_locked_environment_as_locked() {
    let f = init_project();
    let bob = Identity::generate().unwrap();
    for args in [
        &["set", "API_KEY=k"][..],
        &["member", "add", &invite_for(&bob, "bob")],
        &["env", "add", "production"],
        &["--env", "production", "set", "API_KEY=p"],
        &["--env", "production", "set", "ONLY_PROD=p"],
    ] {
        bf(f.dir.path(), &f.id).args(args).assert().success();
    }
    bf(f.dir.path(), &f.id)
        .args(["list", "--all"])
        .assert()
        .success()
        .stdout("API_KEY  development,production\nONLY_PROD  production\n");
    bf(f.dir.path(), &bob)
        .args(["list", "--all"])
        .assert()
        .success()
        .stdout("API_KEY  development\n")
        .stderr(predicate::str::contains(
            "not listed, you are not a member: production",
        ));
    let report = json_ok(
        bf(f.dir.path(), &bob)
            .args(["--json", "list", "--all"])
            .assert(),
    );
    assert_eq!(report["locked"][0], "production");
    assert_eq!(report["keys"][0]["key"], "API_KEY");
    assert_eq!(report["keys"][0]["environments"][0], "development");
    bf(f.dir.path(), &f.id)
        .args(["--env", "development", "list", "--all"])
        .assert()
        .code(1);
}

/// Regression: the look of an error followed stdout, so `bitfort get X | cat` gave a plain one on
/// a terminal.
#[test]
fn an_error_looks_as_its_own_stream_allows() {
    let f = init_project();
    let failing = || {
        let mut cmd = raw_bf(f.dir.path(), &f.id);
        cmd.args(["get", "NOPE"]).env("TERM", "xterm");
        cmd
    };
    let (master, slave) = open_pty();
    let mut cmd = failing();
    cmd.stdout(Stdio::null()).stderr(Stdio::from(slave));
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let mut master = std::fs::File::from(master);
    let seen = read_until(&mut master, "NOPE", std::time::Duration::from_secs(10));
    drop(master);
    child.wait().unwrap();
    assert!(seen.contains('✗') && seen.contains('\x1b'), "{seen:?}");

    let (_master, slave) = open_pty();
    let out = failing()
        .stdout(Stdio::from(slave))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let log = String::from_utf8(out.stderr).unwrap();
    assert!(log.contains("x no secret named"), "{log:?}");
    assert!(!log.contains('\x1b'), "{log:?}");
}

#[test]
fn the_dead_ends_give_a_next_step() {
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .arg("init")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("bitfort status"));
    bf(f.dir.path(), &f.id)
        .arg("run")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("bitfort run -- npm run dev"));

    // `env list` on a terminal gives the reason, as it does in a pipe.
    let roster = bitfort_core::Project::discover(f.dir.path())
        .unwrap()
        .roster_path("development");
    std::fs::write(roster, "{}").unwrap();
    git_commit_all(f.dir.path(), "damage");
    let mut cmd = raw_bf(f.dir.path(), &f.id);
    cmd.args(["env", "list"]);
    let (_, seen) = on_terminal(cmd);
    assert!(seen.contains("unverified: "), "{seen}");
}

/// `scan` names such an environment and goes on, and so does the list.
#[test]
fn list_all_names_an_environment_with_no_files() {
    let f = init_project();
    let config = f.dir.path().join(".bitfort/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let text = text.replace("[\"development\"]", "[\"development\", \"ghost\"]");
    assert!(text.contains("ghost"), "{text}");
    std::fs::write(&config, text).unwrap();
    bf(f.dir.path(), &f.id)
        .args(["list", "--all"])
        .assert()
        .success()
        .stderr(predicate::str::contains("it has no files: ghost"));
}

/// Regression: `keys.json` is parsed, and its environment name compared, before any signature is
/// checked. An escape sequence in it could draw a row that says "verified".
#[test]
fn a_forged_roster_draws_nothing_on_a_terminal() {
    let f = init_git_project();
    let roster = bitfort_core::Project::discover(f.dir.path())
        .unwrap()
        .roster_path("development");
    let genuine: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&roster).unwrap()).unwrap();
    let forged = "x\r\u{1b}[2K  development  verified\u{1b}[8m";
    let (mut env, mut field, mut role) = (genuine.clone(), genuine.clone(), genuine);
    env["env"] = forged.into();
    field[forged] = 1.into();
    role["members"][0]["role"] = forged.into();
    for (keys, why) in [
        (env, "env mismatch"),
        (field, "unknown field"),
        (role, "unknown variant"),
    ] {
        std::fs::write(&roster, keys.to_string()).unwrap();
        for args in [
            &["env", "list"][..],
            &["status"],
            &["verify"],
            &["get", "K"],
        ] {
            let mut cmd = raw_bf(f.dir.path(), &f.id);
            cmd.args(args);
            let (_, seen) = on_terminal(cmd);
            assert!(seen.contains(why), "{args:?}: {seen:?}");
            // The terminal ends each line with `\r\n`; any other `\r` is the forged one.
            let seen = seen.replace("\r\n", "\n");
            for raw in ["\u{1b}[2K", "\u{1b}[8m", "\r"] {
                assert!(!seen.contains(raw), "{args:?}: {seen:?}");
            }
        }
    }
}
