//! Compatibility of the roster format (docs/SPEC.md §4.6): 0.5 and older wrote schema 1, which has
//! no `kind`, `signed_at` or `signed_by`. The fixture of `vault_format.rs` is a project of schema 1.
//! The second half is about a roster of a schema that this build does not know, which still counts
//! in the history checks.

use std::fs;
use std::path::{Path, PathBuf};

use crate::common::{
    bf, clone, git_commit_all, head, invite_for, json_ok, project as opened, write_vault,
};
use crate::roster_fork::{copy, put, run as run_as, team};
use crate::vault_format::{ada, project, refused, run};
use bitfort_core::{git, Identity};
use predicates::prelude::*;
use serde_json::{json, Value};

const ENV: &str = "development";

fn file(dir: &Path, name: &str) -> PathBuf {
    opened(dir).env_dir(ENV).join(name)
}

fn read(dir: &Path, name: &str) -> Value {
    serde_json::from_slice(&fs::read(file(dir, name)).unwrap()).unwrap()
}

fn write(dir: &Path, name: &str, json: &Value) {
    fs::write(file(dir, name), serde_json::to_string_pretty(json).unwrap()).unwrap();
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let bits = (0..3).fold(0, |n, i| n << 8 | u32::from(*chunk.get(i).unwrap_or(&0)));
        for i in 0..4 {
            text.push(if i <= chunk.len() {
                DIGITS[(bits >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    text
}

/// `roster` with both signatures of `by`. Every string and number in it is one that `serde_json`
/// writes as RFC 8785 does, and its objects are sorted.
fn signed(mut roster: Value, by: &Identity) -> Value {
    roster.as_object_mut().unwrap().remove("signatures");
    let bytes = format!("bitfort-roster-v1\n{roster}");
    let entry = |key: String, signature: String| json!({ "signer": "nobody checks this", "sign_pubkey": key, "signature": signature });
    let mut signatures = vec![entry(
        by.sign_pubkey(),
        base64(&by.sign(bytes.as_bytes()).to_bytes()),
    )];
    if roster["schema_version"].as_u64() >= Some(3) {
        signatures.push(entry(by.pq_pubkey(), by.sign_pq(bytes.as_bytes())));
    }
    roster["signatures"] = signatures.into();
    roster
}

/// The next roster after the one in `dir` as a later build could write it, signed by `by`.
pub fn newer(dir: &Path, by: &Identity) -> Value {
    let current = opened(dir).load_roster(ENV).unwrap();
    signed(
        json!({
            "schema_version": 4,
            "project_id": current.project_id,
            "env": ENV,
            "roster_version": current.roster_version + 1,
            "prev_digest": current.digest().unwrap(),
            "seats": [{ "name": "in another form", "level": 7 }],
        }),
        by,
    )
}

/// Make `next` the roster of the project in `dir`, as a later build would.
pub fn supersede(dir: &Path, next: &Value) {
    let mut chain = read(dir, "chain.json");
    let current = read(dir, "keys.json");
    chain["rosters"].as_array_mut().unwrap().push(current);
    write(dir, "chain.json", &chain);
    write(dir, "keys.json", next);
}

/// A project of schema 1 works, its members show as `unknown`, and no command that signs no roster
/// converts it.
#[test]
fn a_roster_of_schema_1_is_read_and_kept() {
    let tmp = project();
    let dir = tmp.path();
    let before = fs::read(file(dir, "keys.json")).unwrap();
    let list = json_ok(bf(dir, &ada()).args(["--json", "member", "list"]).assert());
    assert_eq!(list["members"][0]["kind"], "unknown");
    assert_eq!(list["signed_at"], Value::Null);
    assert_eq!(list["signed_by"], Value::Null);
    run(dir, &["set", "NEW=1"]);
    run(dir, &["rotate"]);
    git_commit_all(dir, "set and rotate");
    assert_eq!(fs::read(file(dir, "keys.json")).unwrap(), before);
    bf(dir, &ada())
        .args(["verify", "--strict"])
        .assert()
        .success()
        .stdout(predicate::str::contains("signed by ada (unknown) for"));
}

/// The first change of the members writes schema 2. The rosters before it keep their bytes, and
/// with them their digests and signatures.
#[test]
fn a_member_change_writes_schema_2_after_the_rosters_of_schema_1() {
    for change in [
        &["member", "mark", "service", "bob"][..],
        &["member", "rm", "bob", "--yes"],
    ] {
        let tmp = project();
        let dir = tmp.path();
        let (last, chain) = (read(dir, "keys.json"), read(dir, "chain.json"));
        run(dir, change);
        git_commit_all(dir, "change the members");
        run(dir, &["verify", "--strict"]);

        let mut rosters = chain["rosters"].as_array().unwrap().clone();
        rosters.push(last);
        assert_eq!(read(dir, "chain.json")["rosters"], json!(rosters));
        assert_eq!(read(dir, "chain.json")["schema_version"], 1);
        let next = read(dir, "keys.json");
        assert_eq!(next["schema_version"], 2);
        assert_eq!(next["signed_by"], json!(ada().sign_pubkey()));
        assert_eq!(next["members"][0]["kind"], "unknown");
        let list = json_ok(bf(dir, &ada()).args(["--json", "member", "list"]).assert());
        assert_eq!(list["signed_by"], "ada");
        assert_eq!(list["signed_at"], next["signed_at"]);
    }
}

/// Even a maintainer cannot go back to the older schema, where nothing shows a kind or a signer.
#[test]
fn a_roster_of_schema_1_after_one_of_schema_2_is_refused() {
    let tmp = project();
    let dir = tmp.path();
    run(dir, &["member", "mark", "person", "ada"]);
    let digest = opened(dir).load_roster(ENV).unwrap().digest().unwrap();
    let mut old = read(dir, "chain.json")["rosters"][1].clone();
    old["roster_version"] = 4.into();
    old["prev_digest"] = digest.into();
    supersede(dir, &signed(old, &ada()));
    refused(
        dir,
        &[&["get", "API_KEY"], &["set", "A=1"], &["verify"]],
        "older than schema v2 of the roster before it",
    );
}

/// A roster of a later schema in the history refuses an older one put back, from `keys.json` or
/// from the chain of a squashed change, and says that this build is the older part.
#[test]
fn an_older_roster_put_back_over_one_of_an_unknown_schema_is_refused() {
    for squashed in [false, true] {
        let tmp = project();
        let dir = tmp.path();
        let before = copy(dir);
        // A record of the history from before is there, as in every clone that is in use.
        run(dir, &["verify", "--strict"]);
        supersede(dir, &newer(dir, &ada()));
        if squashed {
            // A maintainer who came with the newer roster signed the one after it.
            let stranger = Identity::generate().unwrap();
            let mut last = read(dir, "keys.json");
            last["roster_version"] = 4.into();
            last["prev_digest"] = "00".repeat(32).into();
            supersede(dir, &signed(last, &stranger));
        }
        git_commit_all(dir, "a later build");
        let commit = head(dir);
        let why = "unsupported roster schema v4";
        refused(dir, &[&["get", "API_KEY"]], why);

        put(before.path(), dir);
        git_commit_all(dir, "put the older roster back");
        let name = if squashed { "chain.json" } else { "keys.json" };
        for part in [
            "downgrade rejected",
            &format!("commit {} holds", git::short(&commit)),
            &format!(".bitfort/environments/{ENV}/{name}, and 'ada' signed it"),
            "this bitfort is older than the roster",
        ] {
            refused(
                dir,
                &[&["get", "API_KEY"], &["set", "A=1"], &["verify"]],
                part,
            );
        }
        let fresh = clone(dir, &[]);
        refused(fresh.path(), &[&["get", "API_KEY"]], "downgrade rejected");
    }
}

/// Anyone who can push can commit such a file, so one that no maintainer signed must not stop the
/// team.
#[test]
fn a_roster_of_an_unknown_schema_that_no_maintainer_signed_changes_nothing() {
    let tmp = project();
    let dir = tmp.path();
    let before = copy(dir);
    let mut unsigned = newer(dir, &ada());
    unsigned["signatures"] = json!([]);
    let mut huge = newer(dir, &Identity::generate().unwrap());
    huge["roster_version"] = u64::MAX.into();
    for roster in [unsigned, huge] {
        supersede(dir, &roster);
        git_commit_all(dir, "a file of an attacker");
        put(before.path(), dir);
        git_commit_all(dir, "put back");
        run(dir, &["get", "API_KEY"]);
        run(dir, &["verify", "--strict"]);
    }
}

/// The team removed mallory with a later build. Mallory signs a roster of the schema this build
/// knows, from the one before the removal: without the team's, it would verify and its vault too.
#[test]
fn a_fork_of_a_removed_maintainer_is_refused_against_an_unknown_schema() {
    let t = team();
    let dir = t.origin.path();
    let base = copy(dir);
    supersede(dir, &newer(dir, &t.alice));
    git_commit_all(dir, "remove mallory with a later build");

    run_as(base.path(), &t.mallory, &["member", "rm", "alice"]);
    run_as(base.path(), &t.mallory, &["set", "API_KEY=mallorys-value"]);
    put(base.path(), dir);
    git_commit_all(dir, "the fork of mallory");
    let fresh = clone(dir, &[]);
    for args in [&["get", "API_KEY"][..], &["verify", "--strict"]] {
        bf(fresh.path(), &t.bob)
            .args(args)
            .assert()
            .failure()
            .stdout(predicate::str::contains("mallorys-value").not())
            .stderr(
                predicate::str::contains("came first in this history")
                    .and(predicate::str::contains("'alice' signed it"))
                    .and(predicate::str::contains("schema v4")),
            );
    }
}

/// In schema 1 another maintainer could put their signature in the place of the real one, and
/// every check passed.
#[test]
fn a_signature_of_another_maintainer_does_not_replace_the_signer() {
    let t = team();
    let dir = t.origin.path();
    run_as(dir, &t.alice, &["member", "rm", "mallory"]);
    let genuine = read(dir, "keys.json");
    write(dir, "keys.json", &signed(genuine, &t.dave));
    for args in [&["get", "API_KEY"][..], &["verify"]] {
        bf(dir, &t.bob)
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("no valid signature"));
    }
}

/// The name of the signer is the one from before the change they signed: a roster can give its own
/// signer another name.
#[test]
fn the_signer_has_the_name_from_the_roster_before() {
    let t = team();
    let dir = t.origin.path();
    run_as(dir, &t.alice, &["member", "rm", "mallory"]);
    let mut roster = read(dir, "keys.json");
    assert_eq!(roster["members"][0]["name"], "alice");
    roster["members"][0]["name"] = "someone else".into();
    write(dir, "keys.json", &signed(roster, &t.alice));
    let list = json_ok(
        bf(dir, &t.alice)
            .args(["--json", "member", "list"])
            .assert(),
    );
    assert_eq!(list["members"][0]["name"], "someone else");
    assert_eq!(list["signed_by"], "alice");
}

/// A kind of a later build is shown, and a change of the members signs it again.
#[test]
fn a_kind_that_this_build_does_not_know_is_kept() {
    let tmp = project();
    let dir = tmp.path();
    run(dir, &["member", "mark", "agent", "bob"]);
    let mut roster = read(dir, "keys.json");
    roster["members"][1]["kind"] = "robot".into();
    write(dir, "keys.json", &signed(roster, &ada()));
    let roster = opened(dir).load_roster(ENV).unwrap();
    write_vault(dir, ENV, &roster, &ada(), &[]);
    let carol = invite_for(&Identity::generate().unwrap(), "carol");
    run(dir, &["member", "add", &carol]);
    bf(dir, &ada())
        .args(["member", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("  member      robot    bob\n"));
}
