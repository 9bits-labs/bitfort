//! Compatibility of the trust anchor (docs/SPEC.md §4.6): bitfort 0.4 and older wrote 64 bits of it
//! to `config.toml`, and `rotate` and `env add` write 128. The project is the fixture of
//! `vault_format.rs`, whose anchor holder is `ada`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::common::{self, bf, git, git_commit_all, same_64_bits, short_form};
use crate::vault_format::{ada, project, refused, run, COMMANDS};
use predicates::prelude::*;

const SHORT: &str = "has the short form of the trust anchor";
const ANOTHER: &str = "names another project than the first one committed";

fn config_path(dir: &Path) -> PathBuf {
    dir.join(".bitfort/config.toml")
}

fn config(dir: &Path) -> String {
    fs::read_to_string(config_path(dir)).unwrap()
}

/// `text`, a `config.toml` of the older form, with `anchor` in the newer one.
fn with_anchor(text: &str, anchor: &str) -> String {
    text.replace("schema_version = 1", "schema_version = 2")
        .replace(&short_form(&ada().anchor()), anchor)
}

fn verify(dir: &Path, pin: &str) -> assert_cmd::assert::Assert {
    bf(dir, &ada())
        .env("BITFORT_ANCHOR", pin)
        .args(["verify", "--strict"])
        .assert()
}

/// The older form keeps working, and a write that does not touch `config.toml` keeps it. A pin of
/// 128 bits is compared in full with the keys that signed the first roster.
#[test]
fn a_short_anchor_is_read() {
    let tmp = project();
    let dir = tmp.path();
    let before = config(dir);
    let (full, short) = (ada().anchor(), short_form(&ada().anchor()));
    assert!(before.contains(&short), "{before}");
    let id = common::project(dir).load_config().unwrap().project_id;

    run(dir, &["set", "NEW=1"]);
    assert_eq!(config(dir), before);
    git_commit_all(dir, "set");
    for pin in [
        short.clone(),
        format!("{short}/{id}"),
        full.clone(),
        format!("{full}/{id}"),
    ] {
        verify(dir, &pin)
            .success()
            .stdout(predicate::str::contains("matches BITFORT_ANCHOR").and(
                predicate::str::contains("`bitfort rotate` writes the 128-bit one"),
            ));
    }
    for pin in [
        same_64_bits(&ada().anchor()),
        format!("{}/{id}", same_64_bits(&ada().anchor())),
    ] {
        verify(dir, &pin).failure().stderr(predicate::str::contains(
            "no maintainer matching the trust anchor",
        ));
    }
}

#[test]
fn rotate_and_env_add_write_the_full_anchor() {
    for args in [&["rotate"][..], &["env", "add", "staging"]] {
        let tmp = project();
        let dir = tmp.path();
        let full = ada().anchor();
        let notice = format!("The trust anchor now has 128 bits: {full}");
        bf(dir, &ada())
            .args(args)
            .assert()
            .success()
            .stdout(predicate::str::contains(&notice).and(predicate::str::contains("publish it")));
        let written = common::project(dir).load_config().unwrap();
        assert_eq!(written.schema_version, 2);
        assert_eq!(written.trust_anchor_fingerprint, full);
        run(dir, &["verify"]);
        git_commit_all(dir, "the full anchor");
        verify(dir, &full)
            .success()
            .stdout(predicate::str::contains("128-bit").not());
        // Said once.
        bf(dir, &ada())
            .arg("rotate")
            .assert()
            .success()
            .stdout(predicate::str::contains("128 bits").not());
    }
}

/// Once the history holds the full anchor, a `config.toml` with the short one is refused, whatever
/// the pin, and so is one whose anchor shares only the first 64 bits.
#[test]
fn a_short_anchor_put_back_is_refused() {
    let tmp = project();
    let dir = tmp.path();
    let before = config(dir);
    let id = common::project(dir).load_config().unwrap().project_id;
    run(dir, &["rotate"]);
    git_commit_all(dir, "the full anchor");
    let (after, moved) = (config(dir), common::head(dir));

    fs::write(config_path(dir), &before).unwrap();
    refused(dir, COMMANDS, SHORT);
    refused(dir, &[&["verify"]], &moved[..12]);
    git_commit_all(dir, "the short one again");
    refused(dir, COMMANDS, SHORT);
    let full = ada().anchor();
    for pin in [short_form(&full), full] {
        for pin in [pin.clone(), format!("{pin}/{id}")] {
            verify(dir, &pin)
                .failure()
                .stderr(predicate::str::contains(SHORT));
        }
    }

    fs::write(
        config_path(dir),
        with_anchor(&before, &same_64_bits(&ada().anchor())),
    )
    .unwrap();
    refused(dir, COMMANDS, ANOTHER);

    // The way out that the refusal names.
    fs::write(config_path(dir), after).unwrap();
    git_commit_all(dir, "restored");
    run(dir, &["verify", "--strict"]);
}

/// The refusal does not give the value in the repository, which this pin does not vouch for.
#[test]
fn a_short_pin_is_refused_after_the_move() {
    let tmp = project();
    let dir = tmp.path();
    run(dir, &["rotate"]);
    git_commit_all(dir, "the full anchor");
    let full = ada().anchor();
    let refusal = predicate::str::contains("the short form of a trust anchor");
    verify(dir, &short_form(&full))
        .failure()
        .stderr(refusal.and(predicate::str::contains(&full).not()));
}

/// Anyone who can push can commit an anchor that starts as the real one does. No roster is signed
/// for it, so after it is taken out neither form of the real one is refused.
#[test]
fn an_anchor_that_no_roster_is_signed_for_does_not_count() {
    let tmp = project();
    let dir = tmp.path();
    let before = config(dir);
    fs::write(
        config_path(dir),
        with_anchor(&before, &same_64_bits(&ada().anchor())),
    )
    .unwrap();
    git_commit_all(dir, "another anchor");
    refused(dir, COMMANDS, "no maintainer matching the trust anchor");
    fs::write(config_path(dir), before).unwrap();
    git_commit_all(dir, "taken out");
    run(dir, &["verify", "--strict"]);
    run(dir, &["rotate"]);
    git_commit_all(dir, "the full anchor");
    run(dir, &["verify", "--strict"]);
}

/// Regression: a branch made before the move was refused once the default branch held the full anchor.
#[test]
fn a_branch_from_before_the_move_keeps_the_short_anchor() {
    let tmp = project();
    let dir = tmp.path();
    git(dir, &["checkout", "-q", "-b", "feature"]);
    fs::write(dir.join("work"), "x").unwrap();
    git_commit_all(dir, "work");
    git(dir, &["checkout", "-q", "main"]);
    run(dir, &["rotate"]);
    git_commit_all(dir, "the full anchor");
    git(dir, &["checkout", "-q", "feature"]);
    run(dir, &["verify", "--strict"]);
    run(dir, &["list"]);
    git(dir, &["merge", "-q", "--no-edit", "main"]);
    run(dir, &["verify", "--strict"]);
    assert!(config(dir).contains(&ada().anchor()));
}

/// The history is that of HEAD, as for the vault.
#[test]
fn the_full_anchor_on_another_branch_does_not_count() {
    let tmp = project();
    let dir = tmp.path();
    git(dir, &["checkout", "-q", "-b", "wider"]);
    run(dir, &["rotate"]);
    git_commit_all(dir, "the full anchor");
    git(dir, &["checkout", "-q", "main"]);
    run(dir, &["verify", "--strict"]);
    git(dir, &["merge", "-q", "wider"]);
    run(dir, &["verify", "--strict"]);
    assert!(config(dir).contains(&ada().anchor()));
}

/// The anchor that `rotate` prints is the one a person publishes, so an environment that does not
/// verify stops it, as it stops `env add`. Once the anchor is written, `rotate` checks its own only.
#[test]
fn rotate_checks_every_environment_before_it_writes_the_full_anchor() {
    let tmp = project();
    let dir = tmp.path();
    let short = config(dir);
    run(dir, &["env", "add", "staging"]);
    let full = config(dir);
    let roster = dir.join(".bitfort/environments/staging/keys.json");
    let text = fs::read_to_string(&roster).unwrap();
    fs::write(
        &roster,
        text.replace("\"roster_version\": 1", "\"roster_version\": 2"),
    )
    .unwrap();
    let vault = dir.join(".bitfort/environments/development/vault.enc");
    let before = fs::read(&vault).unwrap();

    // Not listed in `config.toml` either: the files on disk count.
    fs::write(config_path(dir), &short).unwrap();
    bf(dir, &ada())
        .arg("rotate")
        .assert()
        .failure()
        .stdout("")
        .stderr(
            predicate::str::contains("roster verification failed for 'staging'").and(
                predicate::str::contains("refusing to write the 128-bit anchor"),
            ),
        );
    assert_eq!(config(dir), short);
    assert_eq!(fs::read(&vault).unwrap(), before);

    // A folder with a name that no environment can have hides what is in it.
    let odd = dir.join(".bitfort/environments/not a name");
    fs::create_dir(&odd).unwrap();
    bf(dir, &ada())
        .arg("rotate")
        .assert()
        .failure()
        .stderr(predicate::str::contains("is not an environment name"));
    assert_eq!(fs::read(&vault).unwrap(), before);

    fs::write(config_path(dir), full).unwrap();
    run(dir, &["rotate"]);
}
