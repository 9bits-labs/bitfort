//! Compatibility of the vault format (docs/SPEC.md §4.6). `fixtures/0.3.1` is a project of the
//! throwaway test identities `ada` and `bob`, whose keys the format vectors in
//! `crates/core/src/vault.rs` publish. The released 0.3.1 wrote `vault-after-set.enc`: the vault
//! of the project after one more `bitfort set`. It wrote `bob-removed` too: the environment after
//! `bitfort member rm bob`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::common::{self, bf, copy_tree, git, git_commit_all, git_try, head};
use bitfort_core::Identity;
use predicates::prelude::*;
use tempfile::TempDir;

const AFTER_SET: &str = "vault-after-set.enc";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/0.3.1")
        .join(name)
}

pub fn ada() -> Identity {
    Identity::from_secret_strings(
        "AGE-SECRET-KEY-PQ-1NL4HWTNZXYX527LXEFGQ9YD6Q9MTKK86DMXDQCP2HXJVVTGZPZWQ48H5T6",
        "l65v1wJvkVmayp0xCu1ZJSQK6J2Al4wk8GKYHMt8IG8=",
    )
    .unwrap()
}

fn vault(dir: &Path) -> PathBuf {
    dir.join(".bitfort/environments/development/vault.enc")
}

/// Put the vault `name` of the fixture in the project at `dir`.
fn put(dir: &Path, name: &str) {
    fs::copy(fixture(name), vault(dir)).unwrap();
}

/// The project that 0.3.1 wrote, committed on `main`.
pub fn project() -> TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::create_dir_all(vault(dir).parent().unwrap()).unwrap();
    fs::copy(fixture("config.toml"), dir.join(".bitfort/config.toml")).unwrap();
    for name in ["keys.json", "chain.json"] {
        fs::copy(fixture(name), vault(dir).with_file_name(name)).unwrap();
    }
    put(dir, "vault.enc");
    git(dir, &["init", "-q", "-b", "main"]);
    git_commit_all(dir, "a project of 0.3.1");
    tmp
}

pub fn run(dir: &Path, args: &[&str]) {
    bf(dir, &ada()).args(args).assert().success();
}

/// `get` refuses an older vault put back, and names no commit to restore one from: the newer one
/// is not the team's.
fn refused_with_none_to_restore(dir: &Path) {
    bf(dir, &ada())
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("repeats an older version")
                .and(predicate::str::contains("git checkout").not())
                .and(predicate::str::contains("bitfort rotate")),
        );
}

pub fn refused(dir: &Path, commands: &[&[&str]], why: &str) {
    for args in commands {
        bf(dir, &ada())
            .args(*args)
            .assert()
            .failure()
            .stderr(predicate::str::contains(why));
    }
}

pub const COMMANDS: &[&[&str]] = &[
    &["get", "ADDED_LATER"],
    &["list"],
    &["run", "--", "true"],
    &["set", "OTHER=1"],
    &["rotate"],
    &["verify"],
];
const OLD_FORMAT: &str = "has the format of bitfort 0.3";

/// A project of 0.3.1 keeps working: every version it holds is read, and a new one by a teammate
/// who has not upgraded too, until a write.
#[test]
fn a_vault_of_0_3_1_is_read() {
    let tmp = project();
    let dir = tmp.path();
    run(dir, &["verify", "--strict"]);
    run(dir, &["list"]);
    put(dir, AFTER_SET);
    for committed in [false, true] {
        if committed {
            git_commit_all(dir, "set by 0.3.1");
        }
        bf(dir, &ada())
            .args(["get", "ADDED_LATER"])
            .assert()
            .success()
            .stdout("by-0.3.1\n");
        run(dir, &["verify", "--strict"]);
    }
}

/// The next write saves the newer format, and once that is committed no older one is accepted:
/// neither a new version, which a teammate on 0.3.1 or a copy from another branch gives, nor the
/// version before. Committed or not, `rotate` included.
#[test]
fn after_a_write_a_vault_of_0_3_1_is_refused() {
    let tmp = project();
    let dir = tmp.path();
    run(dir, &["set", "NEW=1"]);
    git_commit_all(dir, "the newer format");
    let newer = head(dir);
    let restore = format!("git checkout {} -- ", &newer[..12]);

    put(dir, AFTER_SET);
    refused(dir, COMMANDS, OLD_FORMAT);
    refused(dir, &[&["get", "NEW"]], &restore);
    bf(dir, &ada())
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(OLD_FORMAT).and(predicate::str::contains("0.4 or later")));
    let status = common::json_ok(bf(dir, &ada()).args(["status", "--json"]).assert());
    assert!(status.to_string().contains("old-format"), "{status}");
    git_commit_all(dir, "a vault of 0.3.1");
    refused(dir, COMMANDS, OLD_FORMAT);
    put(dir, "vault.enc");
    refused(dir, COMMANDS, OLD_FORMAT);

    // The way out that the refusal names.
    git(dir, &["checkout", &newer, "--", ".bitfort"]);
    run(dir, &["rotate"]);
    git_commit_all(dir, "restored");
    bf(dir, &ada())
        .args(["get", "NEW"])
        .assert()
        .success()
        .stdout("1\n");
    run(dir, &["verify", "--strict"]);
}

/// A branch where 0.3.1 wrote the vault meets one with the newer format: `resolve` refuses that
/// side, and merges it after `bitfort rotate` on its branch.
#[test]
fn resolve_merges_a_branch_of_0_3_1_after_rotate_there() {
    let tmp = project();
    let dir = tmp.path();
    git(dir, &["checkout", "-q", "-b", "older"]);
    put(dir, AFTER_SET);
    git_commit_all(dir, "set by 0.3.1");
    git(dir, &["checkout", "-q", "main"]);
    run(dir, &["set", "NEW=1"]);
    git_commit_all(dir, "the newer format");

    for (here, other) in [("main", "older"), ("older", "main")] {
        git(dir, &["checkout", "-q", here]);
        assert!(!git_try(dir, &["merge", "-q", other]));
        for why in [
            OLD_FORMAT,
            "`git merge --abort`",
            "check with `git log -- ",
            "Then run `bitfort rotate` and commit",
        ] {
            refused(dir, &[&["resolve"]], why);
        }
        git(dir, &["merge", "--abort"]);
    }
    // A commit of 0.3.1 that git replays: a rebase after `rotate` would replay it again.
    assert!(!git_try(dir, &["rebase", "-q", "main"]));
    for why in [
        OLD_FORMAT,
        "`git rebase --abort`",
        "check with `git log -- ",
        "with `git merge`",
    ] {
        refused(dir, &[&["resolve"]], why);
    }
    git(dir, &["rebase", "--abort"]);
    git(dir, &["checkout", "-q", "main"]);
    assert!(!git_try(dir, &["cherry-pick", "older"]));
    for why in [OLD_FORMAT, "`git reset --merge`"] {
        refused(dir, &[&["resolve"]], why);
    }
    git(dir, &["reset", "-q", "--merge"]);
    git(dir, &["checkout", "-q", "older"]);
    run(dir, &["rotate"]);
    git_commit_all(dir, "rotate");
    assert!(!git_try(dir, &["merge", "-q", "main"]));
    run(dir, &["resolve"]);
    git_commit_all(dir, "merge");
    for (key, value) in [("NEW", "1\n"), ("ADDED_LATER", "by-0.3.1\n")] {
        bf(dir, &ada())
            .args(["get", key])
            .assert()
            .success()
            .stdout(value);
    }
    run(dir, &["verify", "--strict"]);
}

/// Anyone who can push can encrypt a file to the roster. One in the newer format that no member
/// signed does not refuse the vault of a team that still has the older format.
#[test]
fn a_newer_vault_that_no_member_signed_does_not_count() {
    let tmp = project();
    let dir = tmp.path();
    let mallory = Identity::generate().unwrap();
    common::forge_vault(dir, "development", &mallory, &[("A", "b")]);
    git_commit_all(dir, "forged");
    refused(dir, &[&["get", "A"]], "not in roster v2");
    put(dir, AFTER_SET);
    git_commit_all(dir, "the vault of 0.3.1");
    run(dir, &["get", "ADDED_LATER"]);
}

/// Whoever can push can commit the vault of another environment here, and take it out again. It is
/// authentic and in the newer format, and it is not one of this environment.
#[test]
fn a_newer_vault_of_another_environment_does_not_count() {
    let tmp = project();
    let dir = tmp.path();
    run(dir, &["env", "add", "staging"]);
    git_commit_all(dir, "add staging");
    fs::copy(common::vault_path(dir, "staging"), vault(dir)).unwrap();
    git_commit_all(dir, "the vault of staging");
    git(dir, &["revert", "--no-edit", "HEAD"]);
    // A vault put back is an older version, and `rotate` keeps it, as for each such vault.
    refused_with_none_to_restore(dir);
    run(dir, &["rotate"]);
    run(dir, &["get", "API_KEY"]);
}

/// Put the files of the environment after 0.3.1 removed bob in the project at `dir`.
fn put_removal(dir: &Path) {
    for name in ["keys.json", "chain.json", "vault.enc"] {
        let from = fixture("bob-removed").join(name);
        fs::copy(from, vault(dir).with_file_name(name)).unwrap();
    }
}

fn set_by_bob(dir: &Path) {
    let bob = Identity::from_secret_strings(
        "AGE-SECRET-KEY-PQ-1RLF7WMKHUJ8NHUMYYEJLM686NWSWCU5NNFD3ZWTL7EQ950ZREQAQS3W69P",
        "0VeeF+Y6m4h6tKTKalUScvCgTVLgu2qvdT74QqlEUZU=",
    )
    .unwrap();
    bf(dir, &bob)
        .args(["set", "API_KEY=bobs", "--yes"])
        .assert()
        .success();
}

/// Only bob wrote the newer format, and 0.3.1 removed bob. The vault of the removal can be a copy
/// from a branch with another roster of its version, so every command refuses it. There is no newer
/// one to restore, so `rotate` signs it, with a warning, and after that the full rule holds.
#[test]
fn after_the_only_writer_of_the_newer_format_left_rotate_is_the_way_out() {
    let tmp = project();
    let dir = tmp.path();
    set_by_bob(dir);
    git_commit_all(dir, "bob writes the newer format");
    put_removal(dir);
    let refusing: Vec<_> = COMMANDS
        .iter()
        .copied()
        .filter(|args| args != &["rotate"])
        .collect();
    for committed in [false, true] {
        if committed {
            git_commit_all(dir, "0.3.1 removed bob");
        }
        refused(dir, &refusing, "signed by a member who has left");
        bf(dir, &ada())
            .args(["get", "API_KEY"])
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("Then run `bitfort rotate` and commit")
                    .and(predicate::str::contains("git checkout").not()),
            );
    }
    bf(dir, &ada())
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "in the newer format with `bitfort rotate`",
        ));

    bf(dir, &ada())
        .arg("rotate")
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "a copy from another branch can hold values",
        ));
    git_commit_all(dir, "rotate");
    bf(dir, &ada())
        .args(["get", "API_KEY"])
        .assert()
        .success()
        .stdout("sk-test-123\n");
    run(dir, &["verify", "--strict"]);
    put_removal(dir);
    refused(dir, COMMANDS, OLD_FORMAT);
}

/// A removed member can still write a vault for the roster they were in. The team keeps its own
/// values, and no format refusal names that vault as the one to restore.
#[test]
fn a_newer_vault_of_a_removed_member_does_not_replace_the_one_of_the_team() {
    let tmp = project();
    let dir = tmp.path();
    set_by_bob(dir);
    let bobs = fs::read(vault(dir)).unwrap();
    put_removal(dir);
    git_commit_all(dir, "0.3.1 removed bob");
    run(dir, &["get", "API_KEY"]);
    fs::write(vault(dir), &bobs).unwrap();
    git_commit_all(dir, "the vault of bob");
    git(dir, &["revert", "--no-edit", "HEAD"]);
    refused_with_none_to_restore(dir);
    run(dir, &["rotate"]);
    git_commit_all(dir, "rotate");
    let newer = head(dir);

    fs::write(vault(dir), &bobs).unwrap();
    git_commit_all(dir, "the vault of bob again");
    put_removal(dir);
    refused(dir, &[&["get", "API_KEY"], &["rotate"]], OLD_FORMAT);
    let restore = format!("git checkout {} -- ", &newer[..12]);
    refused(dir, &[&["get", "API_KEY"]], &restore);
    refused(dir, &[&["get", "API_KEY"]], "set such a value again");
}

/// Each environment and each branch has its own history.
#[test]
fn a_newer_vault_on_another_branch_does_not_count() {
    let tmp = project();
    let dir = tmp.path();
    let copy = tempfile::tempdir().unwrap();
    git(dir, &["checkout", "-q", "-b", "newer"]);
    run(dir, &["set", "NEW=1"]);
    git_commit_all(dir, "the newer format");
    git(dir, &["checkout", "-q", "main"]);
    put(dir, AFTER_SET);
    run(dir, &["get", "ADDED_LATER"]);
    // No git, so nothing shows a newer one: read, as without any history check.
    copy_tree(&dir.join(".bitfort"), &copy.path().join(".bitfort"));
    run(copy.path(), &["get", "ADDED_LATER"]);
}

/// Regression: `rotate` in one environment left a vault of 0.3 in another one, where a copy from
/// another branch is accepted, and no command said so.
#[test]
fn a_vault_of_0_3_1_left_in_another_environment_is_named() {
    let tmp = project();
    let dir = tmp.path();
    let left = "'development' still has a vault in the 0.3 format";
    let next = "then run `bitfort rotate` and commit";
    // `status` gives one next step, and one about a missing `.gitignore` rule comes first.
    fs::write(dir.join(".gitignore"), ".env*\n").unwrap();
    run(dir, &["env", "add", "staging"]);
    git_commit_all(dir, "a second environment");
    let rotate_staging = || {
        bf(dir, &ada())
            .args(["--env", "staging", "rotate"])
            .assert()
            .success()
    };
    let named = || predicate::str::contains(left).and(predicate::str::contains(next));
    rotate_staging().stdout(named());
    bf(dir, &ada())
        .arg("status")
        .assert()
        .success()
        .stdout(named());
    let status = common::json_ok(bf(dir, &ada()).args(["status", "--json"]).assert());
    assert!(status["next_step"].as_str().unwrap().starts_with(left));
    // The reads that a script runs stay silent.
    bf(dir, &ada()).arg("list").assert().success().stderr("");

    run(dir, &["rotate"]);
    git_commit_all(dir, "the newer format");
    rotate_staging().stdout(predicate::str::contains("0.3 format").not());
    bf(dir, &ada())
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("0.3 format").not());
}
