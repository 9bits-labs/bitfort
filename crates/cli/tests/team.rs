//! End-to-end tests for the team surface: environments (`env add/list`) and members
//! (`member add/rm/list`), including the rogue-roster, downgrade, and cross-environment
//! isolation cases. Driven through the real binary with `assert_cmd`.

use crate::common::{
    self, bf, copy_tree, git, git_command, git_commit_all, git_try, init_git_project, init_project,
    invite_for,
};
use bitfort_core::{clock, Identity, Invite, Kind, Member, Project, Role};
use predicates::prelude::*;

/// Regression: `rotate` wrote back the `config.toml` it had read at its start, so an environment
/// that another command added while it waited for the key was dropped with no message.
#[test]
fn rotate_keeps_an_environment_added_while_it_waits_for_the_key() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let f = init_project();
    let dir = f.dir.path();
    let key = dir.join("key");
    common::mkfifo(&key);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut rotate = common::raw_bf(dir, &f.id)
        .arg("rotate")
        .env_remove("BITFORT_IDENTITY")
        .env_remove("BITFORT_SIGN_IDENTITY")
        .env("BITFORT_IDENTITY_FILE", &key)
        .spawn()
        .unwrap();
    // Returns once `rotate` has the other end open.
    let mut pipe = std::fs::OpenOptions::new().write(true).open(&key).unwrap();
    bf(dir, &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    let (enc, sign) = (f.id.enc_secret(), f.id.sign_secret());
    write!(
        pipe,
        "BITFORT_IDENTITY={}\nBITFORT_SIGN_IDENTITY={}\n",
        enc.as_str(),
        sign.as_str()
    )
    .unwrap();
    drop(pipe);
    assert!(rotate.wait().unwrap().success());
    let config = common::project(dir).load_config().unwrap();
    assert_eq!(config.environments, ["development", "production"]);
    assert!(config.rotated_at.is_some());
}

#[test]
fn env_add_creates_a_verified_isolated_environment() {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Created environment 'production'"));

    // Both environments show up, both verify.
    bf(f.dir.path(), &f.id)
        .args(["env", "list"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("development (default)")
                .and(predicate::str::contains("production"))
                .and(predicate::str::contains("verified")),
        );

    // Secrets are per-environment: a value set in production is invisible to development.
    bf(f.dir.path(), &f.id)
        .args(["--env", "production", "set", "PROD_ONLY=p"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["set", "DEV_ONLY=d"])
        .assert()
        .success();

    bf(f.dir.path(), &f.id)
        .args(["--env", "production", "list"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("PROD_ONLY").and(predicate::str::contains("DEV_ONLY").not()),
        );
    bf(f.dir.path(), &f.id)
        .arg("list")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("DEV_ONLY").and(predicate::str::contains("PROD_ONLY").not()),
        );
}

#[test]
fn env_add_rejects_duplicate_and_bad_names() {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "development"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));

    bf(f.dir.path(), &f.id)
        .args(["env", "add", "../evil"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not a valid environment name"));
}

#[test]
fn env_add_requires_the_anchor_holder() {
    // A developer who is not the trust-anchor holder cannot mint a new environment,
    // because its v1 roster would not self-verify against the pinned anchor (§5.1).
    let f = init_project();
    let outsider = Identity::generate().unwrap();
    bf(f.dir.path(), &outsider)
        .args(["env", "add", "staging"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only the trust-anchor holder"));
}

#[test]
fn member_add_grants_the_new_member_vault_access() {
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    let invite = invite_for(&bob, "bob");

    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite])
        .assert()
        .success()
        .stdout(predicate::str::contains("Added bob as member"));

    bf(f.dir.path(), &f.id)
        .args(["member", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob"));

    // A secret set after the add is encrypted to the new roster, so bob can read it.
    bf(f.dir.path(), &f.id)
        .args(["set", "SHARED=top"])
        .assert()
        .success();
    bf(f.dir.path(), &bob)
        .args(["get", "SHARED"])
        .assert()
        .success()
        .stdout(predicate::str::contains("top"));
}

#[test]
fn member_add_with_a_malformed_key_leaves_the_roster_unchanged() {
    // A bad enc_pubkey must be rejected while re-encrypting the vault (which happens before
    // the roster is written), so the on-disk roster never gets ahead of the vault.
    let f = init_git_project();
    let mallory = Identity::generate().unwrap();
    let bad = Invite {
        name: "bad".into(),
        enc_pubkey: "age1this-is-not-a-valid-key".into(),
        sign_pubkey: mallory.sign_pubkey(),
        pq_pubkey: None,
        kind: Some(Kind::PERSON),
    };
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &bad.encode().unwrap()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid key material"));

    // Still v1: the failed add did not write a partial roster.
    let project = Project::discover(f.dir.path()).unwrap();
    assert_eq!(
        project.load_roster("development").unwrap().roster_version,
        1
    );
}

#[test]
fn member_add_needs_no_git_at_all() {
    // The predecessor is recorded in `chain.json`, not reconstructed from git history, so a
    // membership change works with no repository - and the result still verifies. This used
    // to refuse with "commit the current roster first".
    let f = init_project();
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();

    let project = Project::discover(f.dir.path()).unwrap();
    assert_eq!(
        project.load_roster("development").unwrap().roster_version,
        2
    );
    let chain = project.load_chain("development").unwrap();
    assert_eq!(chain.rosters.len(), 1, "v1 must be recorded as predecessor");
    assert_eq!(chain.rosters[0].roster_version, 1);

    let verified = project.verify_roster("development").unwrap();
    assert_eq!(verified.roster.roster_version, 2);
    // bob can decrypt, so the vault really was re-encrypted to the new roster.
    bf(f.dir.path(), &bob).arg("list").assert().success();
}

#[test]
fn member_add_is_maintainer_only() {
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    let carol = Identity::generate().unwrap();

    // alice adds bob as a plain member.
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();

    // bob (not a maintainer) cannot add carol.
    bf(f.dir.path(), &bob)
        .args(["member", "add", &invite_for(&carol, "carol")])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only a maintainer"));
}

#[test]
fn member_add_as_maintainer_can_then_manage() {
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    let carol = Identity::generate().unwrap();

    bf(f.dir.path(), &f.id)
        .args(["member", "add", "--maintainer", &invite_for(&bob, "bob")])
        .assert()
        .success()
        .stdout(predicate::str::contains("Added bob as maintainer"));
    git_commit_all(f.dir.path(), "add bob as maintainer");

    // bob is now a maintainer, so he can add carol.
    bf(f.dir.path(), &bob)
        .args(["member", "add", &invite_for(&carol, "carol")])
        .assert()
        .success();
}

#[test]
fn member_rm_revokes_vault_access() {
    let f = init_git_project();
    let bob = Identity::generate().unwrap();

    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "add bob");
    bf(f.dir.path(), &f.id)
        .args(["set", "S1=a"])
        .assert()
        .success();
    // Sanity: bob can read while a member.
    bf(f.dir.path(), &bob)
        .args(["get", "S1"])
        .assert()
        .success();

    // Removing a member is destructive; off a terminal it refuses without --yes, leaving
    // bob's access intact.
    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("bitfort member rm bob --yes"));
    bf(f.dir.path(), &bob)
        .args(["get", "S1"])
        .assert()
        .success();

    // Remove bob and re-encrypt without his key.
    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "-y"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed bob"));

    bf(f.dir.path(), &f.id)
        .args(["member", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob").not());

    // bob can no longer decrypt the re-encrypted vault.
    bf(f.dir.path(), &bob)
        .args(["get", "S1"])
        .assert()
        .failure();
}

/// `f` with bob in its default environment, and bob's identity.
fn with_bob(f: common::Fixture) -> (common::Fixture, Identity) {
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    (f, bob)
}

/// Add the environment `env` with `invite` in it.
fn env_with(f: &common::Fixture, env: &str, invite: &str) {
    for args in [
        &["env", "add", env][..],
        &["--env", env, "member", "add", invite],
    ] {
        bf(f.dir.path(), &f.id).args(args).assert().success();
    }
}

/// `member rm bob` in the default environment: it succeeds, and this is its stdout and stderr.
fn rm_bob(f: &common::Fixture) -> (String, String) {
    let done = bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    let out = done.get_output();
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    (text(&out.stdout), text(&out.stderr))
}

/// Regression: `member rm` changed one environment and said nothing about the others, so a
/// removed member kept them and nobody was told.
#[test]
fn member_rm_names_the_environment_where_the_member_stays() {
    let (f, bob) = with_bob(init_git_project());
    let dir = f.dir.path();
    let invite = invite_for(&bob, "bob");
    env_with(&f, "production", &invite);
    bf(dir, &f.id)
        .args(["env", "add", "staging"])
        .assert()
        .success();
    git_commit_all(dir, "environments");

    let (stdout, stderr) = rm_bob(&f);
    assert!(
        stdout.contains("bob is still a member of 'production', with the same key"),
        "{stdout}"
    );
    assert!(!stdout.contains("staging"), "{stdout}");
    assert_eq!(stderr, "");
    bf(dir, &bob)
        .args(["--env", "production", "list"])
        .assert()
        .success();

    // The printed command does what it says.
    bf(dir, &f.id)
        .args(["--env", "production", "member", "rm", "bob", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("still a member").not());
    bf(dir, &bob)
        .args(["--env", "production", "list"])
        .assert()
        .failure();
}

/// One key of the two is enough: the encryption key reads a vault, the signing key signs one.
#[test]
fn member_rm_matches_either_key_and_quotes_the_name_there() {
    let (f, bob) = with_bob(init_git_project());
    let dir = f.dir.path();
    let other = Identity::generate().unwrap();
    let half = |enc: &Identity, sign: &Identity, name: &str| {
        let mut invite = Invite::from_identity(enc, name, Kind::PERSON);
        invite.sign_pubkey = sign.sign_pubkey();
        invite.encode().unwrap()
    };
    env_with(&f, "reads", &half(&bob, &other, "Bob Smith"));
    env_with(&f, "signs", &half(&other, &bob, "x; touch pwned"));
    git_commit_all(dir, "environments");

    let (stdout, _) = rm_bob(&f);
    for line in [
        "bob is still a member of 'reads' as 'Bob Smith', with the same key: to remove them there, \
         run `bitfort --env reads member rm 'Bob Smith'`",
        "bob is still a member of 'signs' as 'x; touch pwned', with the same key: to remove them \
         there, run `bitfort --env signs member rm 'x; touch pwned'`",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line}\n{stdout}");
    }
}

/// The maintainer who runs the command can have the removed name elsewhere, and cannot remove
/// themselves there.
#[test]
fn member_rm_reports_a_namesake_but_not_the_one_who_runs_it() {
    let (f, _) = with_bob(init_git_project());
    let dir = f.dir.path();
    let second = Identity::generate().unwrap();
    env_with(&f, "production", &invite_for(&second, "BOB"));
    git_commit_all(dir, "environments");
    let (stdout, _) = rm_bob(&f);
    assert!(
        stdout.contains(
            "'production' has a member named BOB with another key: if it is the same person, \
             run `bitfort --env production member rm BOB`"
        ),
        "{stdout}"
    );
    assert!(!stdout.contains("still a member"), "{stdout}");

    // `second` is BOB in production, and removes a bob from development.
    git(dir, &["checkout", "-q", "."]);
    bf(dir, &f.id)
        .args([
            "member",
            "add",
            "--maintainer",
            &invite_for(&second, "second"),
        ])
        .assert()
        .success();
    git_commit_all(dir, "a second maintainer");
    bf(dir, &second)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("production").not());
}

/// An environment that cannot be checked is named, and the removal still succeeds.
#[test]
fn member_rm_names_each_environment_it_could_not_check() {
    let (f, bob) = with_bob(init_git_project());
    let dir = f.dir.path();
    let invite = invite_for(&bob, "bob");
    for env in ["gone", "production", "unlisted"] {
        env_with(&f, env, &invite);
    }
    let project = common::project(dir);
    let edit = |path: &std::path::Path, from: &str, to: &str| {
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.contains(from), "{text}");
        std::fs::write(path, text.replace(from, to)).unwrap();
    };
    edit(&project.roster_path("production"), "\"bob\"", "\"eve\"");
    edit(&dir.join(".bitfort/config.toml"), "    \"unlisted\",\n", "");
    std::fs::remove_dir_all(project.env_dir("gone")).unwrap();
    git_commit_all(dir, "environments");

    let (stdout, stderr) = rm_bob(&f);
    for line in [
        "warning: 'gone' was not checked for bob, because it has no files: to see the reason, run \
         `bitfort --env gone verify`",
        "warning: 'production' was not checked for bob, because its roster does not verify: to \
         see the reason, run `bitfort --env production verify`",
    ] {
        assert!(stderr.lines().any(|l| l == line), "{line}\n{stderr}");
    }
    let unlisted = "bob is still a member of 'unlisted', with the same key: to remove them there, \
                    add 'unlisted' to `environments` in .bitfort/config.toml, then run \
                    `bitfort --env unlisted member rm bob`";
    assert!(stdout.lines().any(|l| l == unlisted), "{stdout}");
    bf(dir, &bob).arg("list").assert().failure();

    // A folder with another name stops the listing of the disk, not of config.toml.
    git(dir, &["checkout", "-q", "."]);
    std::fs::create_dir(project.env_dir("Prod Copy")).unwrap();
    let (_, stderr) = rm_bob(&f);
    assert!(
        stderr.contains("only the environments in config.toml were checked for bob"),
        "{stderr}"
    );
    assert!(stderr.contains("Prod Copy"), "{stderr}");
    assert!(stderr.contains("'production' was not checked"), "{stderr}");
}

/// An older roster can be one from before the member came, so a missing witness is told there too,
/// and once when it is the same for both environments.
#[test]
fn member_rm_warns_when_nothing_witnesses_another_roster() {
    let (f, _) = with_bob(init_git_project());
    let dir = f.dir.path();
    git_commit_all(dir, "add bob");
    bf(dir, &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    let (_, stderr) = rm_bob(&f);
    assert!(
        stderr.contains("warning: in 'production', this roster has never been committed"),
        "{stderr}"
    );

    let (f, _) = with_bob(init_project());
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    let (_, stderr) = rm_bob(&f);
    assert_eq!(stderr.matches("warning:").count(), 1, "{stderr}");
}

#[test]
fn consecutive_member_changes_need_no_commit_between_them() {
    // Each amendment records its predecessor in `chain.json` as it goes, so a second change
    // does not have to wait for the first to be committed. The old design reconstructed the
    // chain from git history and refused here with "commit the current roster first".
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    let carol = Identity::generate().unwrap();

    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    // v2 is still uncommitted, and adding carol on top of it must work anyway.
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&carol, "carol")])
        .assert()
        .success();

    let project = Project::discover(f.dir.path()).unwrap();
    let verified = project.verify_roster("development").unwrap();
    assert_eq!(verified.roster.roster_version, 3);
    assert_eq!(verified.roster.members.len(), 3);
    let chain = project.load_chain("development").unwrap();
    assert_eq!(
        chain
            .rosters
            .iter()
            .map(|r| r.roster_version)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );

    // Nothing was committed on the user's behalf along the way.
    let log = std::process::Command::new("git")
        .arg("-C")
        .arg(f.dir.path())
        .args(["log", "--format=%s"])
        .output()
        .unwrap();
    let subjects = String::from_utf8_lossy(&log.stdout);
    assert!(
        !subjects.contains("roster: commit"),
        "no commit should be made for us; git log was:\n{subjects}"
    );
}

#[test]
fn member_rm_refuses_the_last_maintainer() {
    let f = init_git_project();
    // The initializer's display name comes from $USER; look it up from the roster.
    let project = Project::discover(f.dir.path()).unwrap();
    let roster = project.load_roster("development").unwrap();
    let alice = &roster.members[0].name;
    bf(f.dir.path(), &f.id)
        .args(["member", "rm", alice])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only maintainer"));
}

#[test]
fn rogue_self_added_maintainer_is_rejected() {
    // A repo-write attacker commits a v2 that self-adds mallory as maintainer, signed only
    // by mallory. The chain walk verifies v2 against v1's maintainers, so every path that
    // verifies must reject it.
    let f = init_git_project();
    let mallory = Identity::generate().unwrap();
    let project = Project::discover(f.dir.path()).unwrap();

    let current = project.load_roster("development").unwrap();
    let mut rogue = current.amend().unwrap();
    rogue.members.push(Member {
        name: "mallory".into(),
        enc_pubkey: mallory.enc_pubkey(),
        sign_pubkey: mallory.sign_pubkey(),
        pq_pubkey: Some(Some(mallory.pq_pubkey())),
        role: Role::Maintainer,
        kind: Some(Kind::PERSON),
        added_by: "mallory".into(),
        added_at: clock::now_rfc3339(),
    });
    rogue.sign(&mallory, "mallory").unwrap();
    // Write the chain entry too, so the attacker's v2 is as well-formed as it can be: only
    // the missing maintainer signature should reject it.
    let mut chain = project.load_chain("development").unwrap();
    chain.append(current).unwrap();
    project.save_chain("development", &chain).unwrap();
    project.save_roster("development", &rogue).unwrap();
    git_commit_all(f.dir.path(), "rogue v2");

    bf(f.dir.path(), &f.id)
        .args(["verify", "--strict"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("FAILED"));
    // And a write path refuses to act on it.
    bf(f.dir.path(), &f.id)
        .args(["set", "X=1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("refusing to set"));
}

#[test]
fn committed_downgrade_is_rejected_under_strict() {
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "v2 add bob");

    // Roll the working-tree roster back to the committed v1; history still holds v2.
    git(
        f.dir.path(),
        &[
            "checkout",
            "HEAD~1",
            "--",
            ".bitfort/environments/development/keys.json",
        ],
    );

    bf(f.dir.path(), &f.id)
        .args(["verify", "--strict"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("downgrade"));
}

/// A removed maintainer who can still push commits the roster from before the removal and a vault
/// they sign now, then more commits, all with old dates. A clone that had read the project before
/// the push forgot the newer roster and gave their value.
#[test]
fn a_downgrade_under_commits_with_old_dates_is_refused_in_a_clone_that_read_before() {
    let f = init_git_project();
    let dir = f.dir.path();
    let bob = Identity::generate().unwrap();
    bf(dir, &f.id).args(["set", "KEY=ours"]).assert().success();
    bf(dir, &f.id)
        .args(["member", "add", "--maintainer", "--yes"])
        .arg(invite_for(&bob, "bob"))
        .assert()
        .success();
    git_commit_all(dir, "bob joins");
    // Outside git, bob's own commands have no history that refuses the older roster.
    let bobs = tempfile::tempdir().unwrap();
    copy_tree(&dir.join(".bitfort"), &bobs.path().join(".bitfort"));
    bf(dir, &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    git_commit_all(dir, "bob is removed");
    bf(dir, &f.id)
        .args(["get", "KEY"])
        .assert()
        .success()
        .stdout("ours\n");

    bf(bobs.path(), &bob)
        .args(["set", "KEY=bobs", "--yes"])
        .assert()
        .success();
    copy_tree(&bobs.path().join(".bitfort"), &dir.join(".bitfort"));
    git(dir, &["add", "-A"]);
    // Git misreads the history behind seven such commits, and not behind six.
    for _ in 0..7 {
        let committed = git_command(dir)
            .env("GIT_COMMITTER_DATE", "1000000000 +0000")
            .args(["commit", "-q", "--allow-empty", "-m", "work"])
            .status()
            .unwrap();
        assert!(committed.success());
    }

    for args in [&["get", "KEY"][..], &["verify", "--strict"]] {
        bf(dir, &f.id)
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("downgrade"));
    }
}

#[test]
fn secrets_do_not_cross_environments_for_a_non_member() {
    // bob is a member of development only. He must not be able to decrypt production's
    // vault, whose recipient set is a different roster (least privilege, §4.1).
    let f = init_git_project();
    let bob = Identity::generate().unwrap();

    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();

    bf(f.dir.path(), &f.id)
        .args(["--env", "production", "set", "PROD_SECRET=p"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["set", "DEV_SECRET=d"])
        .assert()
        .success();

    // bob reads development fine but is locked out of production.
    bf(f.dir.path(), &bob)
        .args(["get", "DEV_SECRET"])
        .assert()
        .success()
        .stdout(predicate::str::contains("d"));
    bf(f.dir.path(), &bob)
        .args(["--env", "production", "get", "PROD_SECRET"])
        .assert()
        .failure();
}

#[test]
fn member_add_rejects_a_duplicate_encryption_key() {
    // Regression: only the *signing* key was checked for collisions, so one decryption key
    // could hold two seats under different names. `member rm` of one seat then re-encrypted
    // to the other, leaving the removed key still able to decrypt - a silent revocation
    // failure that `verify` and `status` both reported as healthy.
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    let second_key = Identity::generate().unwrap();

    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();

    // Same encryption key, a different signing key, a different name: previously accepted.
    let cloned_seat = bitfort_core::Invite {
        name: "bob-ci".into(),
        enc_pubkey: bob.enc_pubkey(),
        sign_pubkey: second_key.sign_pubkey(),
        pq_pubkey: None,
        kind: Some(Kind::PERSON),
    }
    .encode()
    .unwrap();

    bf(f.dir.path(), &f.id)
        .args(["member", "add", &cloned_seat])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("encryption key is already in")
                .and(predicate::str::contains("bob")),
        );

    // The roster did not advance, so removing bob really does revoke him.
    let project = Project::discover(f.dir.path()).unwrap();
    assert_eq!(
        project.load_roster("development").unwrap().roster_version,
        2
    );
    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "-y"])
        .assert()
        .success();
    bf(f.dir.path(), &bob).arg("list").assert().failure();
}

/// A branch forked before the roster moved on - a pull request checked out to review, say - is
/// checked against the default branch's history too, and its older roster is refused.
#[test]
fn a_branch_from_before_a_roster_change_is_refused() {
    let f = init_git_project();
    let first = String::from_utf8(
        git_command(f.dir.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "add bob");
    // Named here, so the test does not depend on the machine's `init.defaultBranch`.
    git(f.dir.path(), &["branch", "-M", "main"]);
    git(
        f.dir.path(),
        &["checkout", "-q", "-b", "review", first.trim()],
    );

    bf(f.dir.path(), &f.id)
        .arg("verify")
        .assert()
        .failure()
        .stderr(predicate::str::contains("downgrade rejected"));
}

#[test]
fn member_add_refuses_an_encryption_key_written_another_way() {
    // bech32 also accepts a key in uppercase. The duplicate check compares strings, so bob's
    // key in uppercase took a second seat, and `member rm bob` then left it able to decrypt.
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    let second_key = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();

    let uppercase_seat = bitfort_core::Invite {
        name: "bob-ci".into(),
        enc_pubkey: bob.enc_pubkey().to_uppercase(),
        sign_pubkey: second_key.sign_pubkey(),
        pq_pubkey: None,
        kind: Some(Kind::PERSON),
    }
    .encode()
    .unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &uppercase_seat])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invite enc_pubkey"));

    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "-y"])
        .assert()
        .success();
    bf(f.dir.path(), &bob).arg("list").assert().failure();
}

#[test]
fn member_add_refuses_an_x25519_key_from_the_release_candidate() {
    // An invite that bitfort 0.1.0-rc.1 printed carries an X25519-only key. This binary encrypts
    // to post-quantum keys only, so it names the key's origin instead of failing to parse it.
    // The key is the all-zero point, which also panicked `age` 0.11 with exit 101.
    let f = init_git_project();
    let old = bitfort_core::Invite {
        name: "old".into(),
        enc_pubkey: "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5cu47z".into(),
        sign_pubkey: Identity::generate().unwrap().sign_pubkey(),
        pq_pubkey: None,
        kind: Some(Kind::PERSON),
    }
    .encode()
    .unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &old])
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("invite enc_pubkey: an X25519 key from bitfort 0.1.0-rc.1")
                .and(predicate::str::contains("panicked").not()),
        );
    let project = Project::discover(f.dir.path()).unwrap();
    assert_eq!(
        project.load_roster("development").unwrap().roster_version,
        1
    );
}

#[test]
fn member_add_refuses_a_signing_key_that_can_never_sign() {
    // The identity point, once in its canonical encoding and once with the sign bit set, which
    // ed25519-dalek also decodes. Both were admitted, and neither can ever sign.
    let f = init_git_project();
    for sign_pubkey in [
        "ed25519:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "ed25519:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIA=",
    ] {
        let invite = bitfort_core::Invite {
            name: "weak".into(),
            enc_pubkey: Identity::generate().unwrap().enc_pubkey(),
            sign_pubkey: sign_pubkey.into(),
            pq_pubkey: None,
            kind: Some(Kind::PERSON),
        }
        .encode()
        .unwrap();
        bf(f.dir.path(), &f.id)
            .args(["member", "add", &invite])
            .assert()
            .failure()
            .stderr(predicate::str::contains("signing key"));
    }
    let project = Project::discover(f.dir.path()).unwrap();
    assert_eq!(
        project.load_roster("development").unwrap().roster_version,
        1
    );
}

#[test]
fn member_add_rejects_a_malformed_invite_before_writing_anything() {
    // An invite is untrusted text pasted from a chat message. A bad key must be caught
    // before the roster or the chain is touched, whichever order the write would use.
    let f = init_git_project();
    let mallory = Identity::generate().unwrap();
    let bad = bitfort_core::Invite {
        name: "bad".into(),
        enc_pubkey: "age1this-is-not-a-valid-key".into(),
        sign_pubkey: mallory.sign_pubkey(),
        pq_pubkey: None,
        kind: Some(Kind::PERSON),
    }
    .encode()
    .unwrap();

    bf(f.dir.path(), &f.id)
        .args(["member", "add", &bad])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invite enc_pubkey"));

    let project = Project::discover(f.dir.path()).unwrap();
    assert_eq!(
        project.load_roster("development").unwrap().roster_version,
        1
    );
    assert!(project
        .load_chain("development")
        .unwrap()
        .rosters
        .is_empty());
}

/// Regression: `config.toml` is unsigned, and the roster of an environment dropped from it was not
/// verified before the new one was written.
#[test]
fn env_add_verifies_an_environment_that_config_does_not_list() {
    let f = init_project();
    let dir = f.dir.path();
    let add = |env: &str| bf(dir, &f.id).args(["env", "add", env]).assert();
    add("production").success();
    let unlist = |env: &str| {
        common::project(dir)
            .update_config(|config| {
                config.environments.retain(|listed| listed != env);
                Ok(())
            })
            .unwrap()
    };
    unlist("production");
    add("staging").success();

    let keys = dir.join(".bitfort/environments/production/keys.json");
    let roster = std::fs::read_to_string(&keys).unwrap();
    let tampered = roster.replace("\"added_by\": \"", "\"added_by\": \"x");
    assert_ne!(tampered, roster);
    std::fs::write(&keys, tampered).unwrap();
    add("qa")
        .failure()
        .stderr(predicate::str::contains("'production'"));
    assert!(!dir.join(".bitfort/environments/qa").exists());
}

#[test]
fn env_add_refuses_to_clobber_an_existing_environment() {
    // Regression: `env add` trusted the `config.toml` list alone. A merge that dropped an
    // `environments` entry left the roster, chain, and vault on disk, and re-adding the name
    // wrote a fresh v1 over them: members lost access and every later command refused the
    // downgrade. Nothing warned, and there was no --force or `env rm`.
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["--env", "production", "set", "PROD_DB=secret"])
        .assert()
        .success();

    // Drop only the config entry, exactly as a bad merge resolution would.
    let config_path = f.dir.path().join(".bitfort/config.toml");
    let config = std::fs::read_to_string(&config_path).unwrap();
    let stripped = config.replace("\"production\",\n", "").replace(
        "environments = [\"development\", \"production\"]",
        "environments = [\"development\"]",
    );
    std::fs::write(&config_path, stripped).unwrap();

    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("already has files")
                .and(predicate::str::contains("restore the entry")),
        );

    // The vault is untouched: restoring the config entry recovers the secret.
    std::fs::write(&config_path, &config).unwrap();
    bf(f.dir.path(), &f.id)
        .args(["--env", "production", "get", "PROD_DB"])
        .assert()
        .success()
        .stdout(predicate::str::contains("secret"));
}

#[test]
fn a_roster_grows_past_one_recipient_with_no_license() {
    // The open CLI has no seat gate: a maintainer adds as many members as the team has, and
    // nothing asks for a license token.
    let f = init_git_project();
    for name in ["bob", "carol", "dave"] {
        let id = Identity::generate().unwrap();
        bf(f.dir.path(), &f.id)
            .args(["member", "add", &invite_for(&id, name)])
            .assert()
            .success();
        git_commit_all(f.dir.path(), name);
    }
    bf(f.dir.path(), &f.id)
        .args(["member", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("dave"));
}

/// Re-sign `development`'s roster with the initializer's name replaced by `forged`, so the
/// project looks like one written before the name rule existed.
fn rename_initializer(f: &common::Fixture, forged: &str) {
    let project = Project::discover(f.dir.path()).unwrap();
    let current = project.load_roster("development").unwrap();
    let mut next = current.amend().unwrap();
    next.members[0].name = forged.to_string();
    next.sign(&f.id, "maintainer").unwrap();
    let mut chain = project.load_chain("development").unwrap();
    chain.append(current).unwrap();
    project.save_chain("development", &chain).unwrap();
    project.save_roster("development", &next).unwrap();
}

/// A roster written before this rule can still hold a forged name, and a read path prints
/// what it finds. The display sanitizer keeps those bytes off the screen, and `env add`
/// refuses to copy such a name into a new signed roster.
#[test]
fn a_forged_name_in_an_older_roster_is_sanitized_and_stops_spreading() {
    let f = init_project();
    rename_initializer(&f, "ops\u{1b}[31m\nbf1:0000000000000000  maintainer  admin");

    // Piped, and with color forced, which restores anstream's pass-through.
    for force in ["0", "1"] {
        let out = bf(f.dir.path(), &f.id)
            .env("CLICOLOR_FORCE", force)
            .args(["member", "list"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        // The forged text still reads, but on the one row its member owns: the newline and
        // the escape are replacement markers, so no second row and no repainted terminal.
        assert_eq!(
            text.lines().count(),
            1,
            "the name printed as more than one row: {text:?}"
        );
        assert!(
            !text.lines().any(|l| l.starts_with("bf1:0000000000000000")),
            "forged row reached the consumer: {text:?}"
        );
        assert!(!text.contains('\u{1b}'), "escape byte printed: {text:?}");
        assert!(text.contains('\u{FFFD}'), "no replacement marker: {text:?}");
    }

    // `env add` reuses the holder's name for the new environment's roster.
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid member name"));
}

/// `member rm` takes a name, so two members whose names differ only in case read as one row
/// to the maintainer who revokes one of them.
#[test]
fn a_name_that_differs_only_in_case_is_refused() {
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "ci")])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "add ci");

    let mallory = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&mallory, "CI")])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

/// The display name comes from whoever mints the invite, travels inside the signed roster,
/// and is printed back by `member list`. A newline in it adds a row that reads as a member
/// nobody approved, and the roster signature then covers that forged text.
#[test]
fn a_name_that_would_forge_a_member_list_row_is_refused() {
    let f = init_project();
    let rogue = Identity::generate().unwrap();
    let forged_name = "ci\nbf1:0000000000000000  maintainer  ops";

    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&rogue, forged_name)])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid member name"));

    // The `--name` override reaches the roster by the same path, so it faces the same rule.
    bf(f.dir.path(), &f.id)
        .args([
            "member",
            "add",
            &invite_for(&rogue, "ci"),
            "--name",
            forged_name,
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid member name"));

    // Minting refuses it too, so a rejected name costs no identity.
    bf(f.dir.path(), &f.id)
        .args(["identity", "new", "--name", forged_name])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid member name"));

    // Nothing reached the roster: the initializer is still the only member.
    bf(f.dir.path(), &f.id)
        .args(["member", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("maintainer").count(1));
}

/// Editing `keys.json` needs no key, so a `member list` that prints an unverified roster shows
/// whatever the editor wrote, as a row nobody signed. It refuses instead, like every other
/// read path, and prints no member under either output format.
#[test]
fn member_list_refuses_a_roster_edited_without_a_signature() {
    let f = init_project();
    let project = Project::discover(f.dir.path()).unwrap();
    let mut roster = project.load_roster("development").unwrap();
    // No `sign`: the signature still covers the old name.
    roster.members[0].name = "forged".to_string();
    project.save_roster("development", &roster).unwrap();

    for args in [&["member", "list"][..], &["--json", "member", "list"]] {
        bf(f.dir.path(), &f.id)
            .args(args)
            .assert()
            .failure()
            .stdout("")
            .stderr(predicate::str::contains("refusing to list members"));
    }
}

/// Regression: with a damaged `MERGE_HEAD`, the other side of an open merge was not read, and a
/// roster from before the removal that it holds was accepted.
#[test]
fn an_open_merge_whose_other_side_is_unknown_is_refused() {
    let f = init_git_project();
    let dir = f.dir.path();
    let bob = Identity::generate().unwrap();
    let run = |args: &[&str]| bf(dir, &f.id).args(args).assert();
    run(&["--yes", "member", "add", &invite_for(&bob, "bob")]).success();
    run(&["set", "K=v"]).success();
    std::fs::write(dir.join("notes"), "a").unwrap();
    git_commit_all(dir, "start");
    git(dir, &["branch", "-M", "main"]);
    git(dir, &["checkout", "-q", "-b", "other"]);
    run(&["--yes", "member", "rm", "bob"]).success();
    std::fs::write(dir.join("notes"), "b").unwrap();
    git_commit_all(dir, "remove bob");
    git(dir, &["checkout", "-q", "main"]);
    std::fs::write(dir.join("notes"), "c").unwrap();
    git_commit_all(dir, "notes");
    assert!(!git_try(dir, &["merge", "other"]));
    git(dir, &["checkout", "HEAD", "--", ".bitfort"]);
    run(&["get", "K"])
        .failure()
        .stderr(predicate::str::contains("downgrade"));

    std::fs::write(dir.join(".git/MERGE_HEAD"), "").unwrap();
    run(&["get", "K"])
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("git reset --merge"));
    git(dir, &["reset", "-q", "--merge"]);
    run(&["get", "K"]).success().stdout("v\n");
}

/// Regression: whoever can push could change `default_env`, and a command with no `--env` then used
/// the other environment with no message.
#[test]
fn a_changed_default_environment_is_told_once() {
    let f = init_git_project();
    let dir = f.dir.path();
    let run = |args: &[&str]| bf(dir, &f.id).args(args).assert().success();
    run(&["env", "add", "production"]);
    run(&["--env", "production", "set", "K=prod"]);
    run(&["set", "K=dev"]);
    let use_default = |name: &str| {
        let project = common::project(dir);
        project
            .update_config(|config| {
                config.default_env = name.into();
                Ok(())
            })
            .unwrap();
        git_commit_all(dir, name);
    };
    let warned = predicate::str::contains("from 'development' to 'production'");
    run(&["get", "K"]).stdout("dev\n");

    use_default("production");
    run(&["--env", "development", "get", "K"])
        .stdout("dev\n")
        .stderr(warned.clone().not());
    run(&["get", "K"]).stdout("prod\n").stderr(warned.clone());
    run(&["get", "K"])
        .stdout("prod\n")
        .stderr(warned.clone().not());

    // Regression: the printed command shows the change from any folder, and it showed nothing in
    // another one than the project's.
    let elsewhere = tempfile::tempdir().unwrap();
    let below = dir.join("src");
    std::fs::create_dir(&below).unwrap();
    for (at, name) in [
        (dir, "development"),
        (&below, "production"),
        (elsewhere.path(), "development"),
    ] {
        use_default(name);
        let out = bf(at, &f.id)
            .args(["--dir", dir.to_str().unwrap(), "get", "K"])
            .output()
            .unwrap();
        let log = common::run_printed(&String::from_utf8(out.stderr).unwrap(), " log ", at);
        assert!(log.contains(&format!("+default_env = \"{name}\"")), "{log}");
    }

    // Regression: each new worktree of the clone started with nothing to compare with.
    use_default("production");
    let trees = tempfile::tempdir().unwrap();
    let tree = trees.path().join("tree");
    git(
        dir,
        &["worktree", "add", "-q", "--detach", tree.to_str().unwrap()],
    );
    let get = |at: &std::path::Path| bf(at, &f.id).args(["get", "K"]).assert().success();
    get(&tree).stderr(warned.clone());
    // Each one has its own value, so work in turn on two branches is not told as a change.
    get(dir).stderr(warned.clone());
    git(&tree, &["checkout", "-q", "HEAD~1"]);
    let back = predicate::str::contains("from 'production' to 'development'");
    get(&tree).stdout("dev\n").stderr(back.clone());
    for _ in 0..2 {
        get(dir)
            .stdout("prod\n")
            .stderr(warned.clone().or(back.clone()).not());
        get(&tree)
            .stdout("dev\n")
            .stderr(warned.clone().or(back.clone()).not());
    }

    // A clone that never ran a command has nothing to compare with.
    let clone = common::clone(dir, &[]);
    bf(clone.path(), &f.id)
        .args(["get", "K"])
        .assert()
        .success()
        .stdout("prod\n")
        .stderr(warned.not());
}
