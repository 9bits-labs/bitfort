//! `bitfort rotate --upgrade` and the anchor that it moves (docs/SPEC.md §4.6).
//!
//! alice began the project before 0.7 and holds its older anchor. bob, a maintainer of every
//! environment, upgrades it. Whoever forges Ed25519 signs as alice here with her own key, and has no
//! post-quantum key of hers. Each attack is committed, then taken out with a revert, after which the
//! project has to work as before.

use std::fs;
use std::path::{Path, PathBuf};

use crate::common::*;
use crate::roster_fork::{copy, run};
use crate::roster_format::{newer, supersede};
use bitfort_core::roster::{Kind, Member, Role, Roster};
use bitfort_core::{config, Config, Identity, Project};
use predicates::prelude::*;
use tempfile::TempDir;

const DEV: &str = "development";
const STAGING: &str = "staging";
/// Not a word that an anchor can show.
const FORGED: &str = "value-of-the-forger";
const CONFIG: &str = ".bitfort/config.toml";

struct Team {
    alice: Identity,
    bob: Identity,
    origin: TempDir,
}

/// A member of a roster from before 0.7.
fn older(id: &Identity, name: &str) -> Member {
    Member {
        pq_pubkey: None,
        ..member(id, name, Role::Maintainer)
    }
}

/// The roster v1 of `env` in the format before 0.7, signed by `by`.
fn older_v1(dir: &Path, env: &str, by: &Identity, members: Vec<Member>) -> Roster {
    let id = project(dir).load_config().unwrap().project_id;
    let mut roster = Roster::new_v1(id, env, members);
    roster.sign(by, "alice").unwrap();
    assert_eq!(roster.schema_version, 2);
    roster
}

/// A project that `alice`, with this name in the roster, began with bitfort 0.6, not committed.
pub fn older_project(alice: &Identity, name: &str) -> TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    git(dir, &["init", "-q", "-b", "main"]);
    let config = Config::new(config::generate_project_id().unwrap(), DEV, alice.anchor());
    let project = Project::init(dir, &config).unwrap();
    let v1 = older_v1(dir, DEV, alice, vec![older(alice, name)]);
    project.create_environment(DEV, &v1, alice).unwrap();
    tmp
}

fn add_bob(t: &Team, dir: &Path, env: &str) {
    let invite = invite_for(&t.bob, "bob");
    run(
        dir,
        &t.alice,
        &["--env", env, "member", "add", &invite, "--maintainer"],
    );
}

/// Two environments with both maintainers and a secret, all in the format before 0.7, committed.
fn team() -> Team {
    let [alice, bob] = std::array::from_fn(|_| Identity::generate().unwrap());
    let origin = older_project(&alice, "alice");
    let t = Team { alice, bob, origin };
    run(t.dir(), &t.alice, &["env", "add", STAGING]);
    for env in [DEV, STAGING] {
        add_bob(&t, t.dir(), env);
        run(t.dir(), &t.alice, &["--env", env, "set", "API_KEY=older"]);
    }
    git_commit_all(t.dir(), "a project of 0.6");
    t
}

impl Team {
    fn dir(&self) -> &Path {
        self.origin.path()
    }

    /// bob upgrades, changes the secret, and commits. Returns the commit of the upgrade.
    fn upgrade(&self) -> String {
        run(self.dir(), &self.bob, &["rotate", "--upgrade"]);
        git_commit_all(self.dir(), "upgrade");
        let commit = head(self.dir());
        for env in [DEV, STAGING] {
            run(
                self.dir(),
                &self.bob,
                &["--env", env, "set", "API_KEY=team"],
            );
        }
        git_commit_all(self.dir(), "a new value");
        commit
    }

    fn pin(&self) -> String {
        let id = project(self.dir()).load_config().unwrap().project_id;
        format!("{}/{id}", self.bob.dual_anchor())
    }

    /// Every environment gives the value of the team, here and in a new clone.
    fn works(&self) {
        let fresh = clone(self.dir(), &[]);
        for dir in [self.dir(), fresh.path()] {
            for env in [DEV, STAGING] {
                bf(dir, &self.alice)
                    .args(["--env", env, "get", "API_KEY"])
                    .assert()
                    .success()
                    .stdout("team\n");
                run(dir, &self.bob, &["--env", env, "verify", "--strict"]);
            }
        }
    }

    /// A read and a write refuse in `env` for `why`, here and in a new clone, and print no value.
    fn refuses(&self, env: &str, why: &str) {
        let fresh = clone(self.dir(), &[]);
        for dir in [self.dir(), fresh.path()] {
            refuses(dir, &self.bob, env, why);
        }
    }

    /// What a team does after a revert: the vault it puts back is one that a commit replaced.
    fn sign_again(&self) {
        for env in [DEV, STAGING] {
            run(self.dir(), &self.bob, &["--env", env, "rotate"]);
        }
        git_commit_all(self.dir(), "rotate");
    }

    /// Commit what `attack` leaves, check that `env` is refused for `why`, and revert.
    fn attacked(&self, env: &str, why: &str, attack: impl FnOnce()) {
        attack();
        git_commit_all(self.dir(), "an attack");
        self.refuses(env, why);
        git(self.dir(), &["revert", "--no-edit", "HEAD"]);
        self.sign_again();
        self.works();
    }
}

fn refuses(dir: &Path, by: &Identity, env: &str, why: &str) {
    for args in [&["get", "API_KEY"][..], &["set", "A=1"], &["verify"]] {
        bf(dir, by)
            .args(["--env", env])
            .args(args)
            .assert()
            .failure()
            .stdout(predicate::str::contains(FORGED).not())
            .stderr(predicate::str::contains(why));
    }
}

fn config(dir: &Path) -> String {
    fs::read_to_string(dir.join(CONFIG)).unwrap()
}

/// Put `file` of `commit` in the tree.
fn take(dir: &Path, commit: &str, file: &str) {
    git(dir, &["checkout", "-q", commit, "--", file]);
}

fn env_files(env: &str) -> [String; 3] {
    ["chain.json", "keys.json", "vault.enc"]
        .map(|name| format!(".bitfort/environments/{env}/{name}"))
}

/// Write an environment in the format before 0.7 whose roster v1 has the signature of `by` and whose
/// vault holds a value of the attacker.
fn plant(dir: &Path, env: &str, by: &Identity, mallory: &Identity) {
    let v1 = older_v1(
        dir,
        env,
        by,
        vec![older(by, "alice"), older(mallory, "mallory")],
    );
    let project = project(dir);
    if project.env_dir(env).exists() {
        fs::remove_dir_all(project.env_dir(env)).unwrap();
    }
    project.create_environment(env, &v1, by).unwrap();
    write_vault(dir, env, &v1, mallory, &[("API_KEY", FORGED)]);
}

/// Make `env` the default one, and name it in the list.
fn list_env(dir: &Path, env: &str) {
    project(dir)
        .update_config(|config| {
            config.default_env = env.into();
            if !config.has_env(env) {
                config.environments.push(env.into());
            }
            Ok(())
        })
        .unwrap();
}

/// Take `env` out of the tree and out of the list.
fn remove_env(dir: &Path, env: &str) {
    let project = project(dir);
    fs::remove_dir_all(project.env_dir(env)).unwrap();
    project
        .update_config(|config| {
            config.environments.retain(|listed| listed != env);
            Ok(())
        })
        .unwrap();
}

/// Put `anchor` in `config.toml`.
fn set_anchor(dir: &Path, anchor: &str) {
    project(dir)
        .update_config(|config| {
            config.set_anchor(anchor);
            Ok(())
        })
        .unwrap();
}

/// Do `change` in a clone that has no commit after `commit`, on a branch `name`, and begin to merge
/// that into `main`. The files stay those of `main`.
fn open_merge(dir: &Path, name: &str, commit: &str, change: impl FnOnce(&Path)) {
    let side = clone(dir, &[]);
    let side = side.path();
    git(side, &["checkout", "-q", "-b", name, commit]);
    git(side, &["remote", "remove", "origin"]);
    git(side, &["branch", "-q", "-D", "main"]);
    change(side);
    git_commit_all(side, name);
    let branch = format!("{name}:{name}");
    git(dir, &["fetch", "-q", side.to_str().unwrap(), &branch]);
    git(dir, &["merge", "-q", "--no-commit", "-s", "ours", name]);
}

/// The same with `keep` of the branch, committed.
fn merged(dir: &Path, name: &str, commit: &str, change: impl FnOnce(&Path), keep: &[&str]) {
    open_merge(dir, name, commit, change);
    for path in keep {
        take(dir, name, path);
    }
    git_commit_all(dir, "merge");
}

const NOT_MOVED: &str = "the project was upgraded to two signatures, and the environment";
const OLDER_FORM: &str = "has the trust anchor from before this project had two signatures";
const ONE_SIGNATURE: &str = "and the roster of 'development' has one";
const ANOTHER: &str = "names another project than the first one committed";

#[test]
fn an_upgrade_moves_every_environment_and_the_anchor() {
    let t = team();
    let (dir, before) = (t.dir(), head(t.dir()));
    bf(dir, &t.bob)
        .arg("verify")
        .assert()
        .success()
        .stderr(predicate::str::contains("has no post-quantum signatures"));
    let state = json_ok(
        bf(dir, &t.bob)
            .args(["--json", "verify", "--strict"])
            .assert(),
    );
    assert_eq!(state["post_quantum_signatures"], false);

    let anchor = t.bob.dual_anchor();
    bf(dir, &t.bob)
        .args(["rotate", "--upgrade", "--yes"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains(&anchor)
                .and(predicate::str::contains(t.alice.fingerprint()))
                .and(predicate::str::contains("vault signed by alice")),
        );
    let written = project(dir).load_config().unwrap();
    assert_eq!(written.schema_version, 3);
    assert_eq!(written.trust_anchor_fingerprint, anchor);
    // Before the commit too: the files count as the commit after HEAD.
    for committed in [false, true] {
        if committed {
            git_commit_all(dir, "upgrade");
        }
        for (env, who) in [(DEV, &t.alice), (STAGING, &t.bob)] {
            bf(dir, who)
                .args(["--env", env, "get", "API_KEY"])
                .assert()
                .success()
                .stdout("older\n");
            let args = ["--json", "--env", env, "verify", "--strict"];
            let state = json_ok(bf(dir, who).args(args).assert());
            assert_eq!(state["post_quantum_signatures"], true);
        }
    }
    for _ in 0..2 {
        bf(dir, &t.bob)
            .args(["rotate", "--upgrade", "--yes"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Nothing to upgrade"));
    }
    bf(dir, &t.alice)
        .args(["rotate", "--upgrade", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("has two signatures already"));

    // alice reads, and writes when the roster has her key.
    for args in [&["set", "A=1"][..], &["member", "rm", "bob", "--yes"]] {
        bf(dir, &t.alice)
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("bitfort keygen"));
    }
    let invite = invite_for(&t.alice, "whatever");
    bf(dir, &t.bob)
        .args(["member", "add", &invite])
        .assert()
        .failure()
        .stderr(predicate::str::contains(t.alice.dual_fingerprint()));
    bf(dir, &t.bob)
        .args(["--yes", "member", "add", &invite, "--kind", "agent"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "can only add their post-quantum key",
        ));
    run(dir, &t.bob, &["member", "add", &invite]);
    let alices = &project(dir).load_roster(DEV).unwrap().members[0];
    assert_eq!((&*alices.name, alices.role), ("alice", Role::Maintainer));
    assert_eq!(alices.fingerprint(), t.alice.dual_fingerprint());
    run(dir, &t.alice, &["set", "A=1"]);
    bf(dir, &t.bob)
        .args(["--yes", "member", "add", &invite])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already a member"));
    git_commit_all(dir, "the key of alice");

    // A new environment needs only the holder of the new anchor.
    bf(dir, &t.alice)
        .args(["env", "add", "qa"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only the trust-anchor holder"));
    run(dir, &t.bob, &["env", "add", "qa"]);
    git_commit_all(dir, "env add qa");
    let fresh = clone(dir, &[]);
    run(fresh.path(), &t.bob, &["--env", "qa", "verify", "--strict"]);

    // The older config, in the tree and committed, and the older pin.
    let upgraded = config(dir);
    take(dir, &before, CONFIG);
    refuses(dir, &t.bob, DEV, OLDER_FORM);
    git_commit_all(dir, "the older anchor again");
    t.refuses(DEV, OLDER_FORM);
    fs::write(dir.join(CONFIG), upgraded).unwrap();
    git_commit_all(dir, "restored");
    run(dir, &t.bob, &["verify", "--strict"]);
    for (pin, ok) in [
        (t.pin(), true),
        (anchor.clone(), true),
        (t.alice.anchor(), false),
        (short_form(&t.alice.anchor()), false),
        (t.alice.dual_anchor(), false),
    ] {
        let verify = bf(dir, &t.bob)
            .env("BITFORT_ANCHOR", &pin)
            .args(["verify", "--strict"])
            .assert();
        if ok {
            verify.success();
        } else {
            verify
                .failure()
                .stderr(predicate::str::contains("BITFORT_ANCHOR pins"));
        }
    }
}

#[test]
fn an_upgrade_is_refused_where_it_could_not_be_whole() {
    let t = team();
    let dir = t.dir();
    let refused = |dir: &Path, by: &Identity, args: &[&str], why: &str| {
        let before = files_under(&dir.join(".bitfort")).len();
        bf(dir, by)
            .args(["rotate", "--upgrade"])
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains(why));
        assert_eq!(files_under(&dir.join(".bitfort")).len(), before);
        assert_eq!(project(dir).load_config().unwrap().schema_version, 2);
    };
    refused(dir, &t.bob, &[], "rotate --upgrade --yes");
    refused(
        dir,
        &t.bob,
        &["--yes", "--env", DEV],
        "every environment at once",
    );
    let shallow = clone(dir, &["--depth", "1"]);
    refused(shallow.path(), &t.bob, &["--yes"], "fetch --unshallow");
    let carol = Identity::generate().unwrap();
    refused(dir, &carol, &["--yes"], "not a maintainer");
    run(dir, &t.alice, &["env", "add", "qa"]);
    refused(dir, &t.bob, &["--yes"], "not a maintainer of 'qa'");
}

/// Every place where the command can stop. The same person runs it again, and nobody else can.
#[test]
fn an_upgrade_that_stopped_is_finished_by_the_same_person() {
    let t = team();
    let dir = t.dir();
    run(dir, &t.bob, &["rotate", "--upgrade"]);
    let done = copy(dir);
    let mut files: Vec<PathBuf> = [DEV, STAGING]
        .iter()
        .flat_map(|env| env_files(env))
        .map(PathBuf::from)
        .collect();
    files.push(CONFIG.into());
    for stopped_after in 1..files.len() {
        git(dir, &["checkout", "-q", "HEAD", "--", ".bitfort"]);
        for file in &files[..stopped_after] {
            fs::copy(done.path().join(file), dir.join(file)).unwrap();
        }
        let vault_missing = stopped_after % 3 == 2;
        let env = if stopped_after <= 3 { DEV } else { STAGING };
        if vault_missing {
            for args in [&["get", "API_KEY"][..], &["set", "A=1"], &["rotate"]] {
                bf(dir, &t.bob)
                    .args(["--env", env])
                    .args(args)
                    .assert()
                    .failure()
                    .stderr(predicate::str::contains("rotate --upgrade"));
            }
        } else if stopped_after >= 3 {
            bf(dir, &t.bob)
                .args(["--env", DEV, "rotate"])
                .assert()
                .success()
                .stderr(predicate::str::contains("do not commit"));
            // Only the anchor over three keys makes the second signature count.
            bf(dir, &t.bob)
                .args(["verify", "--json"])
                .assert()
                .success()
                .stdout(predicate::str::contains(
                    "\"post_quantum_signatures\":false",
                ));
        }
        if vault_missing {
            // The repair itself refuses these too, and does not leave that to the command.
            let repair = |dir: &Path, by: &Identity| {
                let project = project(dir);
                let verified = project.verify_for_upgrade(env).unwrap();
                project.load_half_upgraded_vault(env, by, &verified)
            };
            assert!(repair(dir, &t.bob).unwrap().is_some());
            let refused = repair(dir, &t.alice).unwrap_err().to_string();
            assert!(refused.contains("another person started"), "{refused}");
            let shallow = clone(dir, &["--depth", "1"]);
            fs::remove_dir_all(shallow.path().join(".bitfort")).unwrap();
            copy_tree(&dir.join(".bitfort"), &shallow.path().join(".bitfort"));
            let refused = repair(shallow.path(), &t.bob).unwrap_err().to_string();
            assert!(refused.contains("shallow clone"), "{refused}");
        }
        if stopped_after >= 2 {
            bf(dir, &t.alice)
                .args(["rotate", "--upgrade", "--yes"])
                .assert()
                .failure()
                .stderr(predicate::str::contains("another person started"));
        }
        run(dir, &t.bob, &["rotate", "--upgrade"]);
        for env in [DEV, STAGING] {
            bf(dir, &t.alice)
                .args(["--env", env, "get", "API_KEY"])
                .assert()
                .success()
                .stdout("older\n");
        }
        run(dir, &t.bob, &["verify", "--strict"]);
    }
}

/// The repair of a stopped upgrade reads a vault with one signature, so it must not run where the
/// upgrade was finished: a forger can sign such a vault.
#[test]
fn an_older_vault_put_back_after_the_upgrade_is_not_repaired() {
    let t = team();
    let dir = t.dir();
    let before = head(dir);
    let upgraded = t.upgrade();
    let vault = format!(".bitfort/environments/{DEV}/vault.enc");
    let roster = project(dir).load_chain(DEV).unwrap().rosters.pop().unwrap();
    for forged in [false, true] {
        t.attacked(DEV, "has one signature", || {
            take(dir, &upgraded, ".bitfort");
            take(dir, &before, &vault);
            if forged {
                write_vault(dir, DEV, &roster, &t.alice, &[("API_KEY", FORGED)]);
            }
            bf(dir, &t.bob)
                .args(["rotate", "--upgrade", "--yes"])
                .assert()
                .failure()
                .stderr(predicate::str::contains("written after it"));
        });
    }
}

/// A `bf3:` anchor counts for nothing until its holder moved every
/// environment.
#[test]
fn a_new_anchor_without_the_whole_move_is_refused() {
    let t = team();
    let dir = t.dir();
    let mallory = Identity::generate().unwrap();
    // Before the upgrade, somebody with no seat: a value alone, and one with an environment of theirs.
    set_anchor(dir, &mallory.dual_anchor());
    git_commit_all(dir, "a value");
    t.refuses(DEV, ANOTHER);
    let id = project(dir).load_config().unwrap().project_id;
    let mut v1 = Roster::new_v1(id, "x", vec![member(&mallory, "mallory", Role::Maintainer)]);
    v1.sign(&mallory, "mallory").unwrap();
    project(dir).create_environment("x", &v1, &mallory).unwrap();
    list_env(dir, "x");
    git_commit_all(dir, "and an environment");
    refuses(dir, &mallory, "x", ANOTHER);
    git(dir, &["revert", "--no-edit", "HEAD~2..HEAD"]);

    // carol is a maintainer of staging only, and moves it.
    let carol = Identity::generate().unwrap();
    let invite = invite_for(&carol, "carol");
    let add = ["--env", STAGING, "member", "add", &invite, "--maintainer"];
    run(dir, &t.alice, &add);
    git_commit_all(dir, "carol in staging");
    let removed = tempfile::tempdir().unwrap();
    let folder = dir.join(".bitfort/environments").join(DEV);
    fs::rename(&folder, removed.path().join(DEV)).unwrap();
    project(dir)
        .update_config(|config| {
            config.default_env = STAGING.into();
            config.environments = vec![STAGING.into()];
            Ok(())
        })
        .unwrap();
    bf(dir, &carol)
        .args(["rotate", "--upgrade", "--yes"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("holds the environment 'development'")
                .and(predicate::str::contains("Only a person at a terminal")),
        );
    move_one(dir, STAGING, &carol, "carol");
    refuses(dir, &carol, STAGING, "'development' was not");
    git_commit_all(dir, "carol moves one environment");
    refuses(dir, &carol, STAGING, "'development' was not");
    // Taken out, the older anchor works: that commit did not show the whole move. In staging the
    // roster of a present maintainer counts, as each one does.
    git(dir, &["revert", "--no-edit", "HEAD"]);
    run(dir, &t.bob, &["rotate"]);
    t.refuses(STAGING, "downgrade rejected");
    git(dir, &["reset", "-q", "--hard", "HEAD~2"]);
    t.upgrade();
    t.works();
}

/// Upgrade `env` alone, as a changed build can.
fn move_one(dir: &Path, env: &str, by: &Identity, name: &str) {
    let project = project(dir);
    let verified = project.verify_roster(env).unwrap();
    let mut next = verified.roster.amend_to_two_signatures(by).unwrap();
    next.sign(by, name).unwrap();
    let vault = project.load_vault(env, by, &verified).unwrap();
    project
        .commit_amendment(env, &verified, &next, &vault, by)
        .unwrap();
    set_anchor(dir, &by.dual_anchor());
}

/// carol is a maintainer of development only. She signs a version 1 for a name that the team gives to
/// an environment later, moves development, and puts her version 1 in place of the team's.
#[test]
fn an_early_version_1_does_not_hide_a_later_environment() {
    const LATER: &str = "production";
    let [alice, carol] = std::array::from_fn(|_| Identity::generate().unwrap());
    let origin = older_project(&alice, "alice");
    let dir = origin.path();
    write_vault(
        dir,
        DEV,
        &project(dir).load_roster(DEV).unwrap(),
        &alice,
        &[("API_KEY", "older")],
    );
    let invite = invite_for(&carol, "carol");
    run(dir, &alice, &["member", "add", &invite, "--maintainer"]);
    git_commit_all(dir, "carol in development");

    let members = vec![
        member(&carol, "carol", Role::Maintainer),
        member(&alice, "alice", Role::Maintainer),
    ];
    let id = project(dir).load_config().unwrap().project_id;
    let mut v1 = Roster::new_v1(id, LATER, members);
    v1.sign(&carol, "carol").unwrap();
    project(dir).create_environment(LATER, &v1, &carol).unwrap();
    write_vault(dir, LATER, &v1, &carol, &[("API_KEY", FORGED)]);
    git_commit_all(dir, "early");
    let early = head(dir);
    fs::remove_dir_all(project(dir).env_dir(LATER)).unwrap();
    git_commit_all(dir, "out of sight");

    run(dir, &alice, &["env", "add", LATER]);
    run(dir, &alice, &["--env", LATER, "set", "API_KEY=of-the-team"]);
    git_commit_all(dir, "the environment of the team");

    move_one(dir, DEV, &carol, "carol");
    git_commit_all(dir, "carol moves development");
    refuses(dir, &alice, DEV, "'production' was not");
    take(dir, &early, &format!(".bitfort/environments/{LATER}"));
    git_commit_all(dir, "and takes the environment");
    refuses(dir, &alice, LATER, "'production' was not");

    git(dir, &["revert", "--no-edit", "HEAD~2..HEAD"]);
    run(dir, &alice, &["--env", LATER, "rotate"]);
    git_commit_all(dir, "rotate");
    bf(dir, &alice)
        .args(["--env", LATER, "get", "API_KEY"])
        .assert()
        .success()
        .stdout("of-the-team\n");
}

/// A later format can have more signatures than this one. A roster of it stops a downgrade.
#[test]
fn a_later_roster_with_a_third_signature_counts() {
    let t = team();
    let dir = t.dir();
    let good = t.upgrade();
    let mut next = newer(dir, &t.bob);
    next["signatures"].as_array_mut().unwrap().push(
        serde_json::json!({ "signer": "bob", "sign_pubkey": "ml-dsa-87:AAAA", "signature": "AAAA" }),
    );
    supersede(dir, &next);
    git_commit_all(dir, "a later release");
    take(dir, &good, ".bitfort");
    git_commit_all(dir, "put back");
    t.refuses(DEV, "downgrade rejected");
}

/// What one forged Ed25519 signature can put on top of an upgraded project.
#[test]
fn one_forged_signature_does_not_stop_an_upgraded_project() {
    let t = team();
    let dir = t.dir();
    t.upgrade();
    let mallory = Identity::generate().unwrap();
    // Version 1 again, by the holder of the older anchor, and by a new person with her two keys.
    t.attacked(DEV, ONE_SIGNATURE, || plant(dir, DEV, &t.alice, &mallory));

    // A high version, of the older schema and of the present one, with the keys of bob.
    let current = project(dir).load_roster(DEV).unwrap();
    for schema in [2, 3] {
        t.attacked(DEV, "needs 998 predecessor(s)", || {
            let mut high = current.clone();
            high.roster_version = 999;
            high.prev_digest = Some(current.digest().unwrap());
            if schema == 2 {
                high.schema_version = 2;
                high.members.iter_mut().for_each(|m| m.pq_pubkey = None);
            }
            high.sign(&t.bob, "bob").unwrap();
            // The forger has no post-quantum key of bob.
            high.signatures.truncate(1);
            project(dir).save_roster(DEV, &high).unwrap();
        });
    }
}

/// An environment merged from before the move stops the
/// commands. It never makes the older format valid again.
#[test]
fn a_merge_that_undoes_the_move_does_not_bring_back_the_older_format() {
    let mallory = Identity::generate().unwrap();
    for with_competitor in [false, true] {
        let t = team();
        let (dir, before) = (t.dir(), head(t.dir()));
        t.upgrade();
        let good = head(dir);
        let planted = [".bitfort/environments/x"];
        merged(
            dir,
            "side",
            &before,
            |side| {
                plant(side, "x", &t.alice, &mallory);
                if with_competitor {
                    // Another roster at the version of the upgrade.
                    run(side, &t.alice, &["member", "mark", "agent", "bob"]);
                }
            },
            &planted,
        );
        let why = if with_competitor {
            "neither came first"
        } else {
            NOT_MOVED
        };
        t.refuses(DEV, why);
        t.refuses(STAGING, NOT_MOVED);
        t.refuses(STAGING, "if your team did not make this environment");
        take(dir, &before, CONFIG);
        list_env(dir, "x");
        git_commit_all(dir, "the older anchor");
        t.refuses("x", OLDER_FORM);
        t.refuses(STAGING, OLDER_FORM);
        // Every environment again as before the upgrade.
        take(dir, &before, ".bitfort/environments");
        git_commit_all(dir, "all of the older format");
        t.refuses("x", OLDER_FORM);
        t.refuses(DEV, OLDER_FORM);

        // A revert leaves the merge in the history.
        take(dir, &good, ".bitfort");
        fs::remove_dir_all(dir.join(planted[0])).unwrap();
        git_commit_all(dir, "taken out");
        t.refuses(DEV, why);
        t.refuses(STAGING, NOT_MOVED);
        bf(dir, &t.alice)
            .env("BITFORT_ANCHOR", t.pin())
            .args(["--env", STAGING, "get", "API_KEY"])
            .assert()
            .success()
            .stdout("team\n");
        // The way out that always works.
        git(dir, &["reset", "-q", "--hard", &good]);
        t.works();
    }
}

/// The environment came with a pull request from before the upgrade, and bob is a maintainer in it.
/// `qa` was removed after the upgrade, so no one commit holds all of them.
#[test]
fn a_merged_environment_of_the_team_is_upgraded_later() {
    let t = team();
    let dir = t.dir();
    run(dir, &t.alice, &["env", "add", "qa"]);
    add_bob(&t, dir, "qa");
    git_commit_all(dir, "qa");
    let before = head(dir);
    t.upgrade();
    remove_env(dir, "qa");
    git_commit_all(dir, "remove qa");
    t.works();
    merged(
        dir,
        "late",
        &before,
        |side| {
            run(side, &t.alice, &["env", "add", "late"]);
            add_bob(&t, side, "late");
        },
        &[".bitfort/environments/late"],
    );
    project(dir).update_config(|c| c.add_env("late")).unwrap();
    git_commit_all(dir, "list it");
    t.refuses(DEV, NOT_MOVED);
    bf(dir, &t.bob)
        .args(["rotate", "--upgrade", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Only a person at a terminal can go on",
        ));

    let mut cmd = raw_bf(dir, &t.bob);
    cmd.args(["rotate", "--upgrade", "--yes"]);
    let (went_on, shown) = answered(cmd, "to go on", "late\n");
    assert!(went_on, "{shown}");
    assert!(
        shown.contains("came into this history after the upgrade"),
        "{shown}"
    );
    run(dir, &t.bob, &["verify", "--strict"]);
    git_commit_all(dir, "upgrade late");
    t.works();
    run(dir, &t.bob, &["--env", "late", "verify", "--strict"]);
}

/// Run `cmd` on a terminal, and type `answer` when it shows `question`. Gives whether it succeeded,
/// and what it showed.
fn answered(cmd: std::process::Command, question: &str, answer: &str) -> (bool, String) {
    use std::io::Write;
    use std::time::Duration;
    let (mut child, mut master) = spawn_on_controlling_terminal(cmd);
    let mut shown = read_until(&mut master, question, Duration::from_secs(20));
    master.write_all(answer.as_bytes()).unwrap();
    shown += &read_until(&mut master, "\u{0}", Duration::from_secs(20));
    (child.wait().unwrap().success(), shown)
}

/// `stop` was the answer that Enter gave, and it is also a name that an environment can have.
#[test]
fn only_the_typed_name_of_an_environment_left_behind_goes_on() {
    let t = team();
    let dir = t.dir();
    run(dir, &t.alice, &["env", "add", "stop"]);
    git_commit_all(dir, "stop");
    remove_env(dir, "stop");
    git_commit_all(dir, "remove stop");
    // The last one is the end of the input.
    for answer in ["\n", "y\n", "\u{4}"] {
        let mut cmd = raw_bf(dir, &t.bob);
        cmd.args(["rotate", "--upgrade", "--yes"]);
        let (went_on, shown) = answered(cmd, "to go on", answer);
        assert!(!went_on, "{answer:?}: {shown}");
        assert!(shown.contains("nothing changed"), "{answer:?}: {shown}");
        assert_eq!(git_out(dir, &["status", "--porcelain"]), "");
    }
}

/// An environment that nobody can restore: the pin takes the place of the history.
#[test]
fn an_environment_left_behind_needs_the_pin() {
    let t = team();
    let dir = t.dir();
    run(dir, &t.alice, &["env", "add", "old"]);
    git_commit_all(dir, "old, with alice alone");
    remove_env(dir, "old");
    git_commit_all(dir, "remove old");
    let mut cmd = raw_bf(dir, &t.bob);
    cmd.args(["rotate", "--upgrade", "--yes"]);
    let pin = t.pin();
    let (went_on, shown) = answered(cmd, "to go on", "old\n");
    assert!(went_on, "{shown}");
    assert!(shown.contains(&pin), "{shown}");
    git_commit_all(dir, "upgrade without old");
    t.refuses(DEV, "'old' was not");
    bf(dir, &t.bob)
        .env("BITFORT_ANCHOR", &pin)
        .args(["verify", "--strict"])
        .assert()
        .success();
}

/// A name that was used twice is one environment.
#[test]
fn a_name_used_twice_does_not_stop_the_upgrade() {
    let t = team();
    let dir = t.dir();
    for message in ["qa", "qa again"] {
        run(dir, &t.alice, &["env", "add", "qa"]);
        git_commit_all(dir, message);
        let shown = head(dir);
        remove_env(dir, "qa");
        git_commit_all(dir, "removed");
        if message == "qa" {
            // The team restores the first one, with bob in it, before the upgrade.
            take(dir, &shown, ".bitfort");
            run(dir, &t.alice, &["--env", "qa", "rotate"]);
            add_bob(&t, dir, "qa");
            git_commit_all(dir, "bob in qa");
            remove_env(dir, "qa");
            git_commit_all(dir, "removed again");
        }
    }
    let with_bob = git_out(dir, &["log", "--format=%H", "--grep=bob in qa"]);
    take(dir, with_bob.trim(), ".bitfort/environments/qa");
    project(dir).update_config(|c| c.add_env("qa")).unwrap();
    run(dir, &t.bob, &["--env", "qa", "rotate"]);
    t.upgrade();
    t.works();
}

/// bob holds the anchor and was removed from an environment that alice began. A version 1 of his own
/// competes with hers, which the older anchor signed.
#[test]
fn a_removed_upgrader_does_not_replace_an_environment() {
    let t = team();
    let dir = t.dir();
    t.upgrade();
    run(
        dir,
        &t.bob,
        &["member", "add", &invite_for(&t.alice, "alice"), "--yes"],
    );
    run(dir, &t.alice, &["member", "rm", "bob", "--yes"]);
    git_commit_all(dir, "bob is out");
    let members = vec![
        member(&t.bob, "bob", Role::Maintainer),
        member(&t.alice, "alice", Role::Maintainer),
    ];
    let mut v1 = Roster::new_v1(project(dir).load_config().unwrap().project_id, DEV, members);
    v1.sign(&t.bob, "bob").unwrap();
    fs::remove_dir_all(project(dir).env_dir(DEV)).unwrap();
    project(dir).create_environment(DEV, &v1, &t.bob).unwrap();
    write_vault(dir, DEV, &v1, &t.bob, &[("API_KEY", FORGED)]);
    git_commit_all(dir, "bob begins it again");
    refuses(dir, &t.alice, DEV, "came first in this history");
}

/// alice upgrades the files of `before`, outside the repository, where no history refuses it.
fn second_upgrade(t: &Team, before: &str) {
    let dir = t.dir();
    take(dir, before, ".bitfort");
    let outside = copy(dir);
    run(outside.path(), &t.alice, &["rotate", "--upgrade"]);
    fs::remove_dir_all(dir.join(".bitfort")).unwrap();
    copy_tree(&outside.path().join(".bitfort"), &dir.join(".bitfort"));
}

/// Two people upgrade on two branches: the first in the commit graph counts, and with no order
/// neither does.
#[test]
fn of_two_upgrades_the_first_one_counts() {
    let t = team();
    let (dir, before) = (t.dir(), head(t.dir()));
    t.upgrade();
    let good = head(dir);
    t.attacked(DEV, "came first in this history", || {
        second_upgrade(&t, &before)
    });
    merged(
        dir,
        "alices",
        &before,
        |side| run(side, &t.alice, &["rotate", "--upgrade"]),
        &[],
    );
    t.refuses(DEV, "neither came first");
    git(dir, &["reset", "-q", "--hard", &good]);
    t.works();
}

/// What an open merge brings in counts before it is committed.
#[test]
fn an_open_merge_counts_for_the_upgrade() {
    let t = team();
    let (dir, before) = (t.dir(), head(t.dir()));
    git(dir, &["checkout", "-q", "-b", "upgraded"]);
    t.upgrade();
    t.attacked(DEV, "came first in this history", || {
        second_upgrade(&t, &before)
    });
    git(dir, &["checkout", "-q", "main"]);
    fs::write(dir.join("README.md"), "text").unwrap();
    git_commit_all(dir, "main goes on");
    git(dir, &["merge", "-q", "--no-commit", "upgraded"]);
    for env in [DEV, STAGING] {
        bf(dir, &t.alice)
            .args(["--env", env, "get", "API_KEY"])
            .assert()
            .success()
            .stdout("team\n");
    }
    git_commit_all(dir, "merge");
    t.works();

    // An environment that did not move, before the commit of the merge that brings it in.
    open_merge(dir, "late", &before, |side| {
        run(side, &t.alice, &["env", "add", "late"]);
    });
    refuses(dir, &t.bob, DEV, NOT_MOVED);
    git(dir, &["merge", "--abort"]);
    t.works();
}

/// alice began this other project too, and bob upgraded it, so it has a whole move of its own.
#[test]
fn an_upgraded_project_of_the_same_person_does_not_replace_this_one() {
    let t = team();
    let dir = t.dir();
    let other = older_project(&t.alice, "alice");
    let other = other.path();
    add_bob(&t, other, DEV);
    git_commit_all(other, "another project of 0.6");
    let put = |message: &str| {
        fs::remove_dir_all(dir.join(".bitfort")).unwrap();
        copy_tree(&other.join(".bitfort"), &dir.join(".bitfort"));
        git_commit_all(dir, message);
    };
    put("the other project");
    run(other, &t.bob, &["rotate", "--upgrade"]);
    put("and its upgrade");
    t.refuses(DEV, ANOTHER);
}

/// A squash of the upgrade with later changes is a commit that shows the move, from `chain.json`.
#[test]
fn a_squashed_upgrade_shows_the_move() {
    let t = team();
    let (dir, before) = (t.dir(), head(t.dir()));
    t.upgrade();
    run(dir, &t.bob, &["member", "mark", "agent", "alice"]);
    git_commit_all(dir, "a later roster");
    git(dir, &["reset", "-q", "--soft", &before]);
    git(dir, &["commit", "-qm", "squashed"]);
    t.works();
    take(dir, &before, ".bitfort");
    refuses(dir, &t.bob, DEV, OLDER_FORM);
}

/// A roster of any other format that a maintainer signed on another branch competes with the one of
/// the upgrade, and an older one put back is a downgrade.
#[test]
fn an_older_roster_after_the_upgrade_is_refused() {
    let t = team();
    let (dir, before) = (t.dir(), head(t.dir()));
    t.upgrade();
    let good = head(dir);
    t.attacked(DEV, ONE_SIGNATURE, || {
        take(dir, &before, ".bitfort/environments")
    });
    for unknown in [false, true] {
        merged(
            dir,
            "side",
            &before,
            |side| {
                if unknown {
                    supersede(side, &newer(side, &t.alice));
                } else {
                    run(side, &t.alice, &["member", "mark", "agent", "bob"]);
                }
            },
            &[],
        );
        t.refuses(DEV, "neither came first");
        git(dir, &["reset", "-q", "--hard", &good]);
        git(dir, &["branch", "-q", "-D", "side"]);
        t.works();
    }
}

/// The form of 0.6 has no post-quantum key.
#[test]
fn an_invite_of_an_older_build_gives_a_member_who_reads() {
    let t = team();
    let dir = t.dir();
    t.upgrade();
    let carol = Identity::generate().unwrap();
    let mut invite = bitfort_core::Invite::from_identity(&carol, "carol", Kind::PERSON);
    invite.pq_pubkey = None;
    let blob = invite.encode().unwrap();
    bf(dir, &t.bob)
        .args(["member", "add", &blob])
        .assert()
        .success()
        .stdout(predicate::str::contains("has no post-quantum key"));
    run(dir, &carol, &["get", "API_KEY"]);
    bf(dir, &carol)
        .args(["set", "A=1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("post-quantum key"));
    run(
        dir,
        &t.bob,
        &["member", "add", &invite_for(&carol, "carol")],
    );
    run(dir, &carol, &["set", "A=1"]);
}

/// Nothing signs an invite, and the public keys are in `keys.json`. A roster with one post-quantum key
/// twice verifies nowhere, and once it is committed a revert is a downgrade.
#[test]
fn an_invite_with_the_post_quantum_key_of_another_member_is_refused() {
    let t = team();
    let dir = t.dir();
    t.upgrade();
    let carol = Identity::generate().unwrap();
    for (id, name) in [(&carol, "carol"), (&t.alice, "alice")] {
        let mut invite = bitfort_core::Invite::from_identity(id, name, Kind::PERSON);
        invite.pq_pubkey = Some(t.bob.pq_pubkey());
        bf(dir, &t.bob)
            .args(["member", "add", "--yes", &invite.encode().unwrap()])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "post-quantum key is already in 'development' as 'bob'",
            ));
        assert_eq!(git_out(dir, &["status", "--porcelain"]), "");
    }
    t.works();
}

/// Not a check: it writes the project that `scripts/check-heap-wipe.sh` upgrades, into the folder
/// OLDER_PROJECT, for the identity in the environment. No command makes that format now.
#[test]
#[ignore = "scripts/check-heap-wipe.sh runs it"]
fn write_a_project_in_the_older_format() {
    let Some(to) = std::env::var_os("OLDER_PROJECT") else {
        return;
    };
    let secret = |name| std::env::var(name).unwrap();
    let id = Identity::from_secret_strings(
        &secret("BITFORT_IDENTITY"),
        &secret("BITFORT_SIGN_IDENTITY"),
    )
    .unwrap();
    let project = older_project(&id, "alice");
    copy_tree(
        &project.path().join(".bitfort"),
        &Path::new(&to).join(".bitfort"),
    );
}

/// Someone with no key in the project writes a version 2 that makes them a maintainer, signs an
/// upgrade from it, and takes the environment out of the tree, where it would not verify.
#[test]
fn an_unsigned_roster_does_not_lead_to_a_new_anchor() {
    let [alice, mallory] = std::array::from_fn(|_| Identity::generate().unwrap());
    let origin = older_project(&alice, "alice");
    let dir = origin.path();
    git_commit_all(dir, "a project of 0.6");
    let opened = project(dir);
    let mut unsigned = opened.load_roster(DEV).unwrap().amend().unwrap();
    unsigned.members.push(older(&mallory, "mallory"));
    unsigned.sign(&mallory, "mallory").unwrap();
    unsigned.signatures.clear();
    let mut upgraded = unsigned.amend_to_two_signatures(&mallory).unwrap();
    upgraded.sign(&mallory, "mallory").unwrap();
    let mut chain = opened.load_chain(DEV).unwrap();
    chain.append(opened.load_roster(DEV).unwrap()).unwrap();
    chain.append(unsigned).unwrap();
    opened.save_roster(DEV, &upgraded).unwrap();
    fs::write(opened.chain_path(DEV), serde_json::to_vec(&chain).unwrap()).unwrap();
    set_anchor(dir, &mallory.dual_anchor());
    git_commit_all(dir, "an upgrade by someone else");

    let members = vec![
        member(&mallory, "mallory", Role::Maintainer),
        member(&alice, "alice", Role::Maintainer),
    ];
    let mut v1 = Roster::new_v1(opened.load_config().unwrap().project_id, "x", members);
    v1.sign(&mallory, "mallory").unwrap();
    fs::remove_dir_all(opened.env_dir(DEV)).unwrap();
    opened.create_environment("x", &v1, &mallory).unwrap();
    write_vault(dir, "x", &v1, &mallory, &[("API_KEY", FORGED)]);
    list_env(dir, "x");
    git_commit_all(dir, "an environment of someone else");
    refuses(dir, &alice, "x", ANOTHER);
}

/// Commit `roster` without its signatures as the first file that git lists of its content: it has the
/// digest of the signed one, and the name of its blob comes first.
fn commit_unsigned(dir: &Path, file: &str, roster: &Roster) {
    let mut unsigned = roster.clone();
    unsigned.signatures.clear();
    let mut bytes = serde_json::to_vec(&unsigned).unwrap();
    loop {
        bytes.push(b' ');
        fs::write(dir.join(file), &bytes).unwrap();
        if git_out(dir, &["hash-object", file]).starts_with("00") {
            break;
        }
    }
    git_commit_all(dir, "a copy without signatures");
}

/// A digest does not cover the signatures, so a copy that nobody signed has the one of the real
/// roster. It must hide neither the upgrade nor an environment that did not move.
#[test]
fn a_copy_without_signatures_hides_nothing() {
    let t = team();
    let (dir, before) = (t.dir(), head(t.dir()));
    t.upgrade();
    let good = head(dir);
    let mallory = Identity::generate().unwrap();
    let keys = ".bitfort/environments/development/keys.json";
    let upgraded = {
        let chain = project(dir).load_chain(DEV).unwrap();
        let first = chain.rosters.iter().find(|r| r.has_two_signatures());
        first
            .cloned()
            .unwrap_or_else(|| project(dir).load_roster(DEV).unwrap())
    };
    commit_unsigned(dir, keys, &upgraded);
    // An environment of the older format, by the holder of the older anchor.
    take(dir, &good, ".bitfort");
    take(dir, &before, CONFIG);
    plant(dir, "x", &t.alice, &mallory);
    list_env(dir, "x");
    git_commit_all(dir, "the older format");
    t.refuses("x", OLDER_FORM);
}
