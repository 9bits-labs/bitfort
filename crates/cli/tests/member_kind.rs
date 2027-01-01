//! What holds a member's key (docs/SPEC.md §4.3): who proposes it, who signs it, `member mark`
//! (§5.4), and where it shows. The identity of these tests comes from a variable, so `init` and
//! `keygen` propose `service`.

use std::path::Path;

use crate::common::*;
use bitfort_core::{Identity, Invite, Kind};
use predicates::prelude::*;
use serde_json::Value;

const ENV: &str = "development";

fn run(f: &Fixture, args: &[&str]) -> String {
    let out = bf(f.dir.path(), &f.id).args(args).assert().success();
    String::from_utf8(out.get_output().stdout.clone()).unwrap()
}

fn fails(f: &Fixture, args: &[&str], why: &str) {
    bf(f.dir.path(), &f.id)
        .args(args)
        .assert()
        .failure()
        .stderr(predicate::str::contains(why));
}

/// The kind of each member, as `name:kind`.
fn kinds(dir: &Path, env: &str) -> String {
    let roster = project(dir).load_roster(env).unwrap();
    let kinds: Vec<String> = roster
        .members
        .iter()
        .map(|m| format!("{}:{}", m.name, m.kind()))
        .collect();
    kinds.join(" ")
}

/// An invite for a new identity; `None` gives the form of 0.5.
fn invite(name: &str, kind: Option<&str>) -> String {
    let id = Identity::generate().unwrap();
    let mut invite = Invite::from_identity(&id, name, Kind::PERSON);
    if kind.is_none() {
        invite.pq_pubkey = None;
    }
    invite.kind = kind.map(|kind| Kind::try_from(kind.to_string()).unwrap());
    invite.encode().unwrap()
}

/// A project whose only member is `ada`, in a folder with no git.
fn adas() -> Fixture {
    let f = Fixture {
        dir: tempfile::tempdir().unwrap(),
        id: Identity::generate().unwrap(),
    };
    run(&f, &["init", "--name", "ada"]);
    f
}

/// The same, with `bob` and `ci` added as people.
fn team() -> Fixture {
    let f = adas();
    for name in ["bob", "ci"] {
        run(&f, &["member", "add", &invite(name, Some("person"))]);
    }
    f
}

fn first_member(dir: &Path) -> String {
    let all = kinds(dir, ENV);
    all.split(' ').next().unwrap().to_string()
}

#[test]
fn init_signs_the_kind_that_the_place_of_the_key_gives_or_the_one_it_is_told() {
    let id = Identity::generate().unwrap();
    for (args, kind, names_mark) in [
        (&["init", "--name", "ada"][..], "service", true),
        (
            &["init", "--name", "ada", "--kind", "person"],
            "person",
            false,
        ),
        (&["init", "--name", "ada", "--kind", "agent"], "agent", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let out = bf(dir.path(), &id).args(args).assert().success();
        let out = String::from_utf8(out.get_output().stdout.clone()).unwrap();
        assert!(out.contains(&format!("ada ({kind})")), "{out}");
        assert_eq!(out.contains("member mark <kind> ada"), names_mark, "{out}");
        assert_eq!(first_member(dir.path()), format!("ada:{kind}"));
    }
    let dir = tempfile::tempdir().unwrap();
    bf(dir.path(), &id)
        .args(["init", "--kind", "unknown"])
        .assert()
        .code(2);
}

#[test]
fn keygen_and_identity_new_propose_a_kind() {
    let id = Identity::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    for (args, kind) in [
        (&["keygen", "--invite"][..], "service"),
        (&["keygen", "--invite", "--kind", "person"], "person"),
        (&["identity", "new", "--json"], "service"),
        (&["identity", "new", "--json", "--kind", "agent"], "agent"),
    ] {
        let out = bf(dir.path(), &id).args(args).assert().success();
        let out = out.get_output().stdout.clone();
        let blob = match serde_json::from_slice::<Value>(&out) {
            Ok(json) => json["invite"].as_str().unwrap().to_string(),
            Err(_) => String::from_utf8(out).unwrap(),
        };
        assert!(blob.starts_with("bfinvite3:"), "{blob}");
        let invite = Invite::decode(&blob).unwrap();
        assert_eq!(invite.kind.unwrap().as_str(), kind, "{args:?}");
    }
}

#[test]
fn member_add_signs_the_kind_of_the_invite_or_the_one_it_is_told() {
    let f = adas();
    for (name, from, told, signed) in [
        ("a", Some("person"), None, "person"),
        ("b", Some("service"), None, "service"),
        ("c", Some("person"), Some("agent"), "agent"),
        ("d", None, None, "unknown"),
        ("e", None, Some("person"), "person"),
        ("f", Some("robot"), Some("agent"), "agent"),
    ] {
        let blob = invite(name, from);
        let mut args = vec!["member", "add", &blob];
        args.extend(told.iter().flat_map(|kind| ["--kind", kind]));
        let out = run(&f, &args);
        assert!(out.contains(&format!("marked as {signed}.")), "{out}");
        let asks = out.contains(&format!("member mark <kind> {name}"));
        assert_eq!(asks, signed == "unknown", "{out}");
        let all = kinds(f.dir.path(), ENV);
        assert!(all.ends_with(&format!("{name}:{signed}")), "{all}");
    }
    // A kind that no user can choose is for a maintainer to say.
    for kind in ["robot", "unknown"] {
        let blob = invite("g", Some(kind));
        fails(
            &f,
            &["member", "add", &blob],
            "Say what holds the key with `--kind`",
        );
    }
    let blob = invite("g", None);
    fails(
        &f,
        &["member", "add", &blob, "--kind", "unknown"],
        "unknown",
    );
    bf(f.dir.path(), &f.id)
        .args(["member", "add", "--agent", "g", "--kind", "agent"])
        .assert()
        .code(2);
    run(&f, &["member", "add", "--agent", "g"]);
    assert!(kinds(f.dir.path(), ENV).ends_with("g:agent"));
}

/// The first kind other than `person` and `unknown` counts, in the order of `env list`.
#[test]
fn env_add_takes_the_kind_of_the_anchor_holder_from_the_other_environments() {
    let f = adas();
    let dir = f.dir.path();
    let add = |env: &str, kind: &str| {
        let out = run(&f, &["env", "add", env]);
        assert!(out.contains(&format!("marked as {kind}.")), "{out}");
        assert_eq!(
            out.contains("member mark <kind>"),
            kind != "person",
            "{out}"
        );
        assert_eq!(kinds(dir, env), format!("ada:{kind}"));
    };
    add("one", "service");
    run(&f, &["member", "mark", "person", "ada"]);
    add("two", "service");
    run(&f, &["--env", "one", "member", "mark", "agent", "ada"]);
    add("three", "agent");
    for env in ["one", "two", "three"] {
        run(&f, &["--env", env, "member", "mark", "person", "ada"]);
    }
    add("four", "person");
}

#[test]
fn member_mark_changes_every_member_named_in_one_version() {
    let f = team();
    let dir = f.dir.path();
    run(&f, &["set", "A=1"]);
    assert_eq!(kinds(dir, ENV), "ada:service bob:person ci:person");
    let before = roster_version(dir, ENV);
    // The one that is a service already is not named, nor one name twice.
    let out = run(&f, &["member", "mark", "service", "ci", "ada", "ci"]);
    assert!(
        out.contains("Marked ci as service in 'development' (roster v4)."),
        "{out}"
    );
    assert_eq!(kinds(dir, ENV), "ada:service bob:person ci:service");
    assert_eq!(roster_version(dir, ENV), before + 1);
    // The last maintainer, who is also the one who runs it.
    run(&f, &["member", "mark", "agent", "ada", "bob"]);
    assert_eq!(kinds(dir, ENV), "ada:agent bob:agent ci:service");
    assert_eq!(roster_version(dir, ENV), before + 2);
    assert_eq!(run(&f, &["get", "A"]), "1\n");
}

#[test]
fn member_mark_writes_nothing_when_there_is_nothing_to_change() {
    let f = team();
    let files = || {
        files_under(f.dir.path())
            .into_iter()
            .map(|path| std::fs::read(path).unwrap())
    };
    let before: Vec<_> = files().collect();
    let out = run(&f, &["member", "mark", "person", "bob", "ci"]);
    assert!(out.contains("Nothing to change"), "{out}");
    // The right names change nothing beside a wrong one.
    fails(
        &f,
        &["member", "mark", "agent", "bob", "c"],
        "no member named 'c'",
    );
    fails(
        &f,
        &["member", "mark", "agent", "Bob"],
        "did you mean `bob`?",
    );
    assert!(files().eq(before));
    for args in [&["agent"][..], &["robot", "bob"], &["unknown", "bob"]] {
        bf(f.dir.path(), &f.id)
            .args(["member", "mark"])
            .args(args)
            .assert()
            .code(2);
    }
    let bob = Identity::generate().unwrap();
    run(&f, &["member", "add", &invite_for(&bob, "carol")]);
    bf(f.dir.path(), &bob)
        .args(["member", "mark", "agent", "bob"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only a maintainer"));
}

#[test]
fn member_mark_takes_a_name_that_starts_as_a_flag_does() {
    let f = adas();
    let out = run(&f, &["member", "add", &invite("-dash", None)]);
    assert!(out.contains("member mark <kind> -- -dash"), "{out}");
    run(&f, &["member", "mark", "agent", "--", "-dash"]);
    assert_eq!(kinds(f.dir.path(), ENV), "ada:service -dash:agent");
}

/// A crash can leave the new roster beside the old vault, which no command reads. The marks are
/// there, and saying so would hide that.
#[test]
fn member_mark_after_an_interrupted_change_names_rotate() {
    let f = team();
    let vault = vault_path(f.dir.path(), ENV);
    let old = std::fs::read(&vault).unwrap();
    run(&f, &["member", "mark", "agent", "bob"]);
    std::fs::write(&vault, old).unwrap();
    fails(&f, &["member", "mark", "agent", "bob"], "bitfort rotate");
    run(&f, &["rotate"]);
    run(&f, &["member", "mark", "agent", "bob"]);
}

/// Each line that names the signer of the vault has the kind right after the name, which can hold
/// a kind of its own.
#[test]
fn the_kind_of_the_signer_shows_beside_the_name() {
    let f = init_git_project();
    let dir = f.dir.path();
    let bot = Identity::generate().unwrap();
    let blob = Invite::from_identity(&bot, "ada (person)", Kind::AGENT);
    run(&f, &["member", "add", &blob.encode().unwrap()]);
    bf(dir, &bot).args(["set", "A=1"]).assert().success();
    for command in ["status", "verify"] {
        let out = run(&f, &[command]);
        assert!(out.contains("signed by ada (person) (agent) for"), "{out}");
        let json = json_ok(bf(dir, &f.id).args([command, "--json"]).assert()).to_string();
        assert!(json.contains(r#""written_by_kind":"agent""#), "{json}");
    }
    // The vault was written for this roster, so a later mark does not change what it shows.
    let listed = run(&f, &["member", "list"]);
    assert!(
        listed.contains("  member      agent    ada (person)\n"),
        "{listed}"
    );
}
