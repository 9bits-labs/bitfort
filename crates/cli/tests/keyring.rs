//! The OS keyring path end to end (docs/SPEC.md §3.1): `init` stores a new identity in the
//! keyring, and `set`, `run`, `get` and `keygen` load it from there. Every other CLI test gives
//! the identity in the environment, so none of them reaches the keyring.
//!
//! Ignored by default, because it writes and then deletes the real `bitfort`/`identity` keyring
//! item, the item that holds a developer's own identity. `scripts/check-keyring.sh` runs it, and
//! says where that is safe.

mod common;

use std::path::Path;

use assert_cmd::Command;
use bitfort_core::{fingerprint_of, keystore};
use common::*;
use predicates::prelude::*;

/// A `bitfort` command in `dir` with no identity in its environment, so it goes to the keyring.
fn keyring_bf(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("bitfort").unwrap();
    cmd.current_dir(dir);
    for var in keystore::IDENTITY_VARS {
        cmd.env_remove(var);
    }
    cmd
}

/// Deletes the keyring item when the test ends, also when an assertion fails.
struct DeleteIdentity;

impl Drop for DeleteIdentity {
    fn drop(&mut self) {
        // There is no item to delete when `init` failed before it stored one.
        let _ = keystore::delete_identity();
    }
}

#[test]
#[ignore = "writes the real OS keyring item; CI runs it through scripts/check-keyring.sh"]
fn init_stores_the_identity_and_later_commands_load_it() {
    assert!(
        keystore::find_key().unwrap().is_none(),
        "an identity is already configured (environment or keyring), and this test would \
         replace it; run it on an account that has none"
    );
    // Only after the check: the item deleted at the end is the one this test makes.
    let _delete = DeleteIdentity;
    let dir = tempfile::tempdir().unwrap();

    keyring_bf(dir.path())
        .args(["init", "--name", "keyring-test"])
        .assert()
        .success();

    keyring_bf(dir.path())
        .args(["set", "API_KEY=from-the-keyring"])
        .assert()
        .success();
    keyring_bf(dir.path())
        .args(["run", "--", "printenv", "API_KEY"])
        .assert()
        .success()
        .stdout("from-the-keyring\n");
    keyring_bf(dir.path())
        .args(["get", "API_KEY"])
        .assert()
        .success()
        .stdout("from-the-keyring\n");
    // `keygen` loads the identity as the other commands do, and prints its public keys: they
    // must be those of the one member that `init` put in the roster. The test process does not
    // read the item itself, because on macOS the keychain may ask before another program reads
    // it.
    let roster = project(dir.path()).load_roster("development").unwrap();
    let [member] = roster.members.as_slice() else {
        panic!("init made a roster of {} members", roster.members.len());
    };
    keyring_bf(dir.path())
        .arg("keygen")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "using your existing local identity",
        ))
        .stdout(predicate::str::contains(fingerprint_of(&member.enc_pubkey)))
        .stdout(predicate::str::contains(member.sign_pubkey.as_str()));
}
