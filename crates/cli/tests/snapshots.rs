//! Snapshots of what people and scripts read: the files that `init`, `member add` and `set`
//! write into the tree, and the output of the read commands, piped and on a terminal. A change
//! to any of them fails here until its snapshot in `tests/snapshots/` changes in the same
//! commit, so a change of format or wording is a diff that a reviewer reads.
//!
//! After an intended change, run `INSTA_UPDATE=always cargo test -p bitfort --test suite snapshots::`
//! and read the diff of the `.snap` files. Where `CI` is set, insta writes no file and a
//! difference fails the test.

use std::fs;
use std::path::Path;

use crate::common::{self, bf, git, git_commit_all, invite_for, json_ok, on_terminal, raw_bf};
use crate::upgrade::older_project;
use bitfort_core::Identity;
use tempfile::TempDir;

/// The format-vector identities of `crates/core/src/vault.rs`, whose secret keys are published
/// there. With them the keys and the anchor are the same in each run; times, signatures, digests
/// and the project id still change, and [`settings`] replaces those.
fn ada() -> Identity {
    Identity::from_secret_strings(
        "AGE-SECRET-KEY-PQ-1NL4HWTNZXYX527LXEFGQ9YD6Q9MTKK86DMXDQCP2HXJVVTGZPZWQ48H5T6",
        "l65v1wJvkVmayp0xCu1ZJSQK6J2Al4wk8GKYHMt8IG8=",
    )
    .unwrap()
}

fn bob() -> Identity {
    Identity::from_secret_strings(
        "AGE-SECRET-KEY-PQ-1RLF7WMKHUJ8NHUMYYEJLM686NWSWCU5NNFD3ZWTL7EQ950ZREQAQS3W69P",
        "0VeeF+Y6m4h6tKTKalUScvCgTVLgu2qvdT74QqlEUZU=",
    )
    .unwrap()
}

/// ada's project, committed: roster v2 with bob as a member, and two secrets.
fn project() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    for args in [
        vec!["init", "--name", "ada"],
        vec!["member", "add", &invite_for(&bob(), "bob")],
        vec!["set", "DATABASE_URL=postgres://localhost/app"],
        vec!["set", "API_KEY=k1"],
    ] {
        bf(dir.path(), &ada()).args(args).assert().success();
    }
    git_commit_all(dir.path(), "init");
    dir
}

/// What a script sees from `bitfort <args>`: stdout, stderr and the exit code.
fn piped(dir: &Path, id: &Identity, args: &[&str]) -> String {
    let out = raw_bf(dir, id).args(args).output().unwrap();
    format!(
        "$ bitfort {}\n--- stdout\n{}--- stderr\n{}--- exit {}\n",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        out.status.code().unwrap()
    )
}

/// What a person sees from `bitfort <args>` on a terminal, and the exit code.
fn terminal(dir: &Path, id: &Identity, args: &[&str]) -> String {
    let mut cmd = raw_bf(dir, id);
    cmd.args(args);
    let (code, seen) = on_terminal(cmd);
    format!("$ bitfort {}\n{seen}--- exit {code}\n", args.join(" "))
}

/// Filters for what changes from run to run, for a terminal's line ends, and for the escape
/// byte, which a snapshot file shows as `␛`.
fn settings() -> insta::Settings {
    let mut s = insta::Settings::clone_current();
    s.set_prepend_module_to_snapshot(false);
    s.set_omit_expression(true);
    s.add_filter(&ada().enc_pubkey(), "[ada enc_pubkey]");
    s.add_filter(&bob().enc_pubkey(), "[bob enc_pubkey]");
    s.add_filter(
        r#""signature": "[A-Za-z0-9+/]{86}==""#,
        r#""signature": "[signature]""#,
    );
    s.add_filter(
        r#""signature": "[A-Za-z0-9+/]{100}[A-Za-z0-9+/]*=""#,
        r#""signature": "[post-quantum signature]""#,
    );
    s.add_filter(r"bfinvite3:[A-Za-z0-9+/=]+", "[invite]");
    s.add_filter(r"\b[0-9a-f]{64}\b", "[digest]");
    // Not after a colon: an anchor and a key fingerprint have as many digits as a project id.
    s.add_filter(r"(^|[^:\w])[0-9a-f]{32}\b", "${1}[project id]");
    s.add_filter(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", "[time]");
    s.add_filter(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC", "[minute]");
    s.add_filter("\r\n", "\n");
    s.add_filter("\x1b", "␛");
    s
}

#[test]
fn files_in_the_tree() {
    let dir = project();
    let (root, env) = (
        dir.path(),
        dir.path().join(".bitfort/environments/development"),
    );
    // The ciphertext changes in each run; its armor is what keeps a conflict readable as text
    // (docs/SPEC.md §4.5).
    let vault = fs::read_to_string(env.join("vault.enc")).unwrap();
    let mut lines = vault.lines();
    let armor = format!("{}\n{}", lines.next().unwrap(), lines.last().unwrap());
    settings().bind(|| {
        for (name, path) in [
            ("gitignore", root.join(".gitignore")),
            ("agents_md", root.join("AGENTS.md")),
            ("config_toml", root.join(".bitfort/config.toml")),
            ("keys_json", env.join("keys.json")),
            ("chain_json", env.join("chain.json")),
        ] {
            insta::assert_snapshot!(name, fs::read_to_string(path).unwrap());
        }
        insta::assert_snapshot!("vault_enc_armor", armor);
    });
}

#[test]
fn read_commands_piped() {
    let dir = project();
    let (ada, d) = (ada(), dir.path());
    settings().bind(|| {
        for (name, args) in [
            ("status", &["status"][..]),
            ("verify", &["verify"]),
            ("member_list", &["member", "list"]),
            ("env_list", &["env", "list"]),
            ("list", &["list"]),
            ("anchor", &["anchor"]),
            ("export_dotenv", &["export"]),
            ("export_shell", &["export", "--format", "shell"]),
            ("export_json", &["export", "--format", "json"]),
        ] {
            insta::assert_snapshot!(name, piped(d, &ada, args));
        }
    });
}

#[test]
fn json_reports() {
    let dir = project();
    let (ada, d) = (ada(), dir.path());
    settings().bind(|| {
        for (name, args) in [
            ("status_json", &["--json", "status"][..]),
            ("verify_json", &["--json", "verify"]),
            ("member_list_json", &["--json", "member", "list"]),
            ("env_list_json", &["--json", "env", "list"]),
            ("list_json", &["--json", "list"]),
            ("anchor_json", &["--json", "anchor"]),
        ] {
            // Scripts parse these, so the snapshot holds the parsed value, one field a line.
            let report = json_ok(bf(d, &ada).args(args).assert());
            insta::assert_snapshot!(name, serde_json::to_string_pretty(&report).unwrap());
        }
    });
}

#[test]
fn refusals() {
    let dir = project();
    let (ada, bob, d) = (ada(), bob(), dir.path());
    let outsider = Identity::generate().unwrap();
    let invite = invite_for(&outsider, "eve");
    settings().bind(|| {
        for (name, id, args) in [
            ("get_a_missing_key", &ada, &["get", "MISSING"][..]),
            (
                "set_an_existing_key_without_yes",
                &ada,
                &["set", "API_KEY=k2"],
            ),
            ("member_rm_without_yes", &ada, &["member", "rm", "bob"]),
            ("member_add_as_a_member", &bob, &["member", "add", &invite]),
            ("get_as_an_outsider", &outsider, &["get", "API_KEY"]),
        ] {
            insta::assert_snapshot!(name, piped(d, id, args));
        }
    });
}

#[test]
fn read_commands_on_a_terminal() {
    let dir = project();
    let (ada, d) = (ada(), dir.path());
    settings().bind(|| {
        for (name, args) in [
            ("status_terminal", &["status"][..]),
            ("verify_terminal", &["verify"]),
            ("member_list_terminal", &["member", "list"]),
            ("env_list_terminal", &["env", "list"]),
            ("list_terminal", &["list"]),
        ] {
            insta::assert_snapshot!(name, terminal(d, &ada, args));
        }
    });
}

/// Each write command in turn on one project. Piped, the texts are the ones that scripts match
/// (e2e.rs, team.rs, vault_ops.rs).
#[test]
fn write_commands_on_a_terminal() {
    let dir = project();
    let (ada, d) = (ada(), dir.path());
    fs::write(d.join("more.env"), "ONE=1\nAPI_KEY=k3\n").unwrap();
    let invite = invite_for(&Identity::generate().unwrap(), "eve");
    let mut seen = String::new();
    for args in [
        &["set", "TOKEN=t"][..],
        &["--yes", "set", "TOKEN=u"],
        &["--yes", "unset", "TOKEN"],
        &["import", "more.env"],
        &["import", "more.env", "--delete-source"],
        &["member", "add", &invite],
        &["--yes", "member", "rm", "eve"],
        &["rotate"],
        &["env", "add", "staging"],
        &["list", "--all"],
    ] {
        seen += &terminal(d, &ada, args);
        seen.push('\n');
    }
    settings().bind(|| insta::assert_snapshot!("write_commands_terminal", seen));
}

/// The upgrade of a project from before 0.7: what the commands say before it, the upgrade, and the
/// post-quantum key of a member who was there already.
#[test]
fn an_upgrade_to_two_signatures() {
    let dir = older_project(&ada(), "ada");
    let (ada, bob, d) = (ada(), bob(), dir.path());
    bf(d, &ada)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    git_commit_all(d, "a project of 0.6");
    let invite = invite_for(&bob, "bob");
    let mut before = String::new();
    for args in [&["verify"][..], &["--json", "verify"], &["status"]] {
        before += &piped(d, &ada, args);
    }
    let upgrade = piped(d, &ada, &["rotate", "--upgrade"]);
    let on_a_terminal = terminal(d, &ada, &["--yes", "rotate", "--upgrade"]);
    git_commit_all(d, "upgrade");
    let mut after = String::new();
    for (id, args) in [
        (&ada, &["--yes", "rotate", "--upgrade"][..]),
        (&bob, &["set", "API_KEY=k1"]),
        (&bob, &["keygen"]),
        (&ada, &["member", "add", &invite]),
        (&ada, &["--yes", "member", "add", &invite]),
        (&ada, &["member", "list"]),
    ] {
        after += &piped(d, id, args);
    }
    settings().bind(|| {
        insta::assert_snapshot!("upgrade_before", before);
        insta::assert_snapshot!("upgrade_without_yes", upgrade);
        insta::assert_snapshot!("upgrade_terminal", on_a_terminal);
        insta::assert_snapshot!("upgrade_after", after);
    });
}

/// `member rm` with one environment, then with others that hold the member, hold the name with
/// another key, and do not verify.
#[test]
fn member_rm_and_the_other_environments() {
    let dir = project();
    let (ada, d) = (ada(), dir.path());
    let remove = ["--yes", "member", "rm", "bob"];
    let reset = || git(d, &["checkout", "-q", "."]);
    settings().bind(|| {
        insta::assert_snapshot!("member_rm_one_environment", piped(d, &ada, &remove));
        reset();
        insta::assert_snapshot!(
            "member_rm_one_environment_terminal",
            terminal(d, &ada, &remove)
        );
        reset();

        let namesake = invite_for(&Identity::generate().unwrap(), "bob");
        for (env, invite) in [
            ("production", invite_for(&bob(), "bob")),
            ("qa", namesake),
            ("staging", invite_for(&bob(), "robert")),
        ] {
            for args in [
                &["env", "add", env][..],
                &["--env", env, "member", "add", &invite],
            ] {
                bf(d, &ada).args(args).assert().success();
            }
        }
        bf(d, &ada).args(["env", "add", "test"]).assert().success();
        let keys = common::project(d).roster_path("test");
        let roster = fs::read_to_string(&keys).unwrap();
        fs::write(&keys, roster.replace("\"ada\"", "\"eve\"")).unwrap();
        git_commit_all(d, "more environments");
        insta::assert_snapshot!("member_rm_other_environments", piped(d, &ada, &remove));
        reset();
        insta::assert_snapshot!(
            "member_rm_other_environments_terminal",
            terminal(d, &ada, &remove)
        );
    });
}

#[test]
fn the_help_page() {
    settings().bind(|| insta::assert_snapshot!("help", common::help_for(&[])));
}
