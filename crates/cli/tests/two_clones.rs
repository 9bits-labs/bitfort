//! Two developers share one project through a bare remote, each in a clone of their own, and
//! move changes between them only with `git push` and `git pull`. A single repository cannot
//! show these flows: a clone that has not pulled a change yet, a merge of the vaults two clones
//! wrote, and a member removal that reaches the other clone only through git.

use std::path::{Path, PathBuf};

use crate::common::{
    bf, git, git_commit_all, git_try, head, invite_for, json_ok, on_terminal, raw_bf,
};
use bitfort_core::Identity;
use predicates::prelude::*;
use tempfile::TempDir;

const ENV: &str = "development";

/// A bare remote and two clones of it. ada made the project and added bob as a maintainer,
/// so either one can change the roster; bob cloned after that push. All three sit in a folder
/// whose name a shell would split, so a command `bitfort` prints for the user to paste has to
/// quote its paths.
struct Team {
    _root: TempDir,
    ada_dir: PathBuf,
    bob_dir: PathBuf,
    ada: Identity,
    bob: Identity,
}

impl Team {
    fn clones(&self) -> [(&Path, &Identity); 2] {
        [(&self.ada_dir, &self.ada), (&self.bob_dir, &self.bob)]
    }
}

fn team() -> Team {
    let root = tempfile::tempdir().unwrap();
    let base = root.path().join("it's a;team");
    std::fs::create_dir(&base).unwrap();
    let ada = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    git(&base, &["init", "-q", "--bare", "-b", "main", "remote.git"]);

    let ada_dir = base.join("ada");
    std::fs::create_dir(&ada_dir).unwrap();
    git(&ada_dir, &["init", "-q", "-b", "main"]);
    bf(&ada_dir, &ada).arg("init").assert().success();
    bf(&ada_dir, &ada)
        .args(["member", "add", "--maintainer", &invite_for(&bob, "bob")])
        .assert()
        .success();
    git_commit_all(&ada_dir, "init, add bob");
    git(&ada_dir, &["remote", "add", "origin", "../remote.git"]);
    git(&ada_dir, &["push", "-q", "-u", "origin", "main"]);

    git(&base, &["clone", "-q", "remote.git", "bob"]);
    Team {
        bob_dir: base.join("bob"),
        _root: root,
        ada_dir,
        ada,
        bob,
    }
}

/// `git pull` with a merge, whatever `pull.rebase` or `pull.ff` the machine sets. False when it
/// conflicts.
fn pull(dir: &Path) -> bool {
    git_try(dir, &["pull", "-q", "--no-rebase", "--ff", "--no-edit"])
}

fn push(dir: &Path) {
    git(dir, &["push", "-q"]);
}

/// `id` sets `key=value` in the clone at `dir` and commits it.
fn set_and_commit(dir: &Path, id: &Identity, key: &str, value: &str) {
    bf(dir, id)
        .args(["set", &format!("{key}={value}")])
        .assert()
        .success();
    git_commit_all(dir, &format!("set {key}"));
}

/// `id` adds `who` as a member in the clone at `dir`, without a commit.
fn add_member(dir: &Path, id: &Identity, who: &Identity, name: &str) {
    bf(dir, id)
        .args(["member", "add", &invite_for(who, name)])
        .assert()
        .success();
}

/// The way out bitfort names when a merge stops on a membership change, step by step. `refuse`
/// is a command that names it: `git merge --abort && git pull --rebase` in the merge, then
/// taking the remote's side of the environment folder in the rebase. Both of its refusals say
/// `why`, which in a rebase reads the sides the other way round. `redo` repeats the
/// clone's own change on that side. The rebase replays the clone's commit, so the one written
/// for the older roster never reaches the remote. The rebase step runs the command bitfort
/// printed inside the environment folder, from a folder outside the repository.
fn rebase_and_redo(dir: &Path, id: &Identity, refuse: &[&str], why: &str, redo: impl FnOnce()) {
    let env_dir = format!(".bitfort/environments/{ENV}");
    bf(dir, id)
        .args(refuse)
        .assert()
        .failure()
        .stderr(predicate::str::contains(why).and(predicate::str::contains(
            "git merge --abort && git pull --rebase",
        )));
    git(dir, &["merge", "--abort"]);
    assert!(
        !git_try(dir, &["pull", "-q", "--rebase"]),
        "the rebase stops on the same files"
    );
    bf(dir, id)
        .args(refuse)
        .assert()
        .failure()
        .stderr(
            predicate::str::contains(why).and(predicate::str::contains(format!(
                "git checkout HEAD -- '{env_dir}'"
            ))),
        );
    let inside = dir.join(&env_dir);
    let refused = bf(&inside, id).args(refuse).assert().failure();
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    let first = try_line(&stderr);
    assert!(first.starts_with("git -C '/"), "{first}");
    let elsewhere = tempfile::tempdir().unwrap();
    let ran = std::process::Command::new("sh")
        .args(["-c", first])
        .current_dir(elsewhere.path())
        .output()
        .unwrap();
    assert!(ran.status.success(), "{ran:?}");
    redo();
    git(dir, &["add", "-A"]);
    git(dir, &["-c", "core.editor=true", "rebase", "--continue"]);
}

/// The command that a refusal suggests.
fn try_line(stderr: &str) -> &str {
    stderr
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("> try"))
        .expect("a try line")
        .trim()
}

fn reads(dir: &Path, id: &Identity, key: &str, value: &str) {
    bf(dir, id)
        .args(["get", key])
        .assert()
        .success()
        .stdout(format!("{value}\n"));
}

fn cannot_read(dir: &Path, id: &Identity, key: &str) {
    bf(dir, id).args(["get", key]).assert().failure().stdout("");
}

fn members(dir: &Path, id: &Identity) -> String {
    let out = bf(dir, id).args(["member", "list"]).assert().success();
    String::from_utf8(out.get_output().stdout.clone()).unwrap()
}

/// The vault in each clone holds exactly `dotenv`, as `export` writes it.
fn both_export(t: &Team, dotenv: &'static str) {
    for (dir, id) in t.clones() {
        bf(dir, id).arg("export").assert().success().stdout(dotenv);
    }
}

/// Both clones hold the same commit, and the roster verifies there with anti-rollback enforced.
fn both_verify(t: &Team) {
    assert_eq!(head(&t.ada_dir), head(&t.bob_dir));
    for (dir, id) in t.clones() {
        bf(dir, id).args(["verify", "--strict"]).assert().success();
    }
}

#[test]
fn a_change_pushed_from_one_clone_is_read_in_the_other() {
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    let carol = Identity::generate().unwrap();

    set_and_commit(ada, &t.ada, "FROM_ADA", "a");
    push(ada);
    assert!(pull(bob));
    reads(bob, &t.bob, "FROM_ADA", "a");

    // bob is a maintainer, so his clone changes the roster too.
    add_member(bob, &t.bob, &carol, "carol");
    set_and_commit(bob, &t.bob, "FROM_BOB", "b");
    push(bob);
    assert!(pull(ada));

    assert!(members(ada, &t.ada).contains("carol"));
    reads(ada, &t.ada, "FROM_BOB", "b");
    reads(ada, &carol, "FROM_ADA", "a");
    both_verify(&t);
}

#[test]
fn a_member_removed_in_one_clone_loses_access_in_the_other_after_a_pull() {
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    let carol = Identity::generate().unwrap();
    add_member(ada, &t.ada, &carol, "carol");
    set_and_commit(ada, &t.ada, "SHARED", "s");
    push(ada);
    assert!(pull(bob));
    reads(bob, &carol, "SHARED", "s");

    bf(ada, &t.ada)
        .args(["member", "rm", "carol", "--yes"])
        .assert()
        .success();
    git_commit_all(ada, "remove carol");
    push(ada);

    // A fetch moves `origin/HEAD` to the newer roster. Until bob merges it, his clone refuses
    // the roster that still lists carol, so it cannot write a vault she can open.
    git(bob, &["fetch", "-q"]);
    for args in [["get", "SHARED"], ["set", "NEW=n"]] {
        bf(bob, &t.bob)
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("downgrade rejected"));
    }

    assert!(pull(bob));
    assert!(!members(bob, &t.bob).contains("carol"));
    cannot_read(bob, &carol, "SHARED");
    reads(bob, &t.bob, "SHARED", "s");
    both_verify(&t);
}

#[test]
fn a_set_written_before_a_pulled_removal_is_refused_and_done_again() {
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    let carol = Identity::generate().unwrap();
    add_member(ada, &t.ada, &carol, "carol");
    git_commit_all(ada, "add carol");
    push(ada);
    assert!(pull(bob));

    bf(ada, &t.ada)
        .args(["member", "rm", "carol", "--yes"])
        .assert()
        .success();
    git_commit_all(ada, "remove carol");
    push(ada);

    // bob has not pulled the removal, so his vault is encrypted to carol too.
    set_and_commit(bob, &t.bob, "LATE", "l");
    let stale = head(bob);
    assert!(
        !git_try(bob, &["push", "-q"]),
        "the remote moved on, so the push is refused"
    );
    assert!(!pull(bob), "both sides re-encrypted the vault");

    // A merge keeps bob's commit as a parent, so a push would give carol LATE through it.
    bf(bob, &t.bob).arg("resolve").assert().failure().stderr(
        predicate::str::contains("written for roster v3, but keys.json is v4")
            .and(predicate::str::contains("It is your commit"))
            .and(predicate::str::contains("Do not push it")),
    );
    rebase_and_redo(bob, &t.bob, &["resolve"], "It is your commit", || {
        bf(bob, &t.bob).args(["set", "LATE=l"]).assert().success();
    });
    push(bob);
    assert!(pull(ada));

    assert!(
        !git_try(ada, &["cat-file", "-e", &stale]),
        "the commit whose vault carol can open reached the other clone"
    );
    cannot_read(bob, &carol, "LATE");
    reads(ada, &t.ada, "LATE", "l");
    both_verify(&t);
}

#[test]
fn a_pulled_set_written_before_a_local_removal_is_named_as_the_remotes() {
    // The other way round: bob removed carol and has not pushed it, while ada set a value for
    // the roster that still lists her. The stale side is the remote's, and it is "theirs" in
    // the merge but "ours" in the rebase. The rebase applies bob's `keys.json` without a
    // conflict, so taking the remote's side has to take the whole folder, not only the vault.
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    let carol = Identity::generate().unwrap();
    add_member(ada, &t.ada, &carol, "carol");
    git_commit_all(ada, "add carol");
    push(ada);
    assert!(pull(bob));

    bf(bob, &t.bob)
        .args(["member", "rm", "carol", "--yes"])
        .assert()
        .success();
    git_commit_all(bob, "remove carol");
    set_and_commit(ada, &t.ada, "LATE", "l");
    push(ada);
    assert!(!pull(bob), "both sides re-encrypted the vault");

    bf(bob, &t.bob)
        .arg("resolve")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Do not push it").not());
    rebase_and_redo(bob, &t.bob, &["resolve"], "It came from the remote", || {
        bf(bob, &t.bob)
            .args(["member", "rm", "carol", "--yes"])
            .assert()
            .success();
    });
    push(bob);
    assert!(pull(ada));

    cannot_read(ada, &carol, "LATE");
    reads(ada, &t.ada, "LATE", "l");
    both_verify(&t);
}

#[test]
fn a_cherry_pick_written_before_a_removal_is_refused_without_rotate() {
    // Outside a merge or a rebase bitfort has no recipe to give, but `bitfort rotate`, the hint
    // for a vault behind its roster, cannot open a vault that holds conflict markers.
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    let carol = Identity::generate().unwrap();
    add_member(ada, &t.ada, &carol, "carol");
    git_commit_all(ada, "add carol");
    push(ada);
    assert!(pull(bob));
    git(bob, &["checkout", "-q", "-b", "feature"]);
    set_and_commit(bob, &t.bob, "LATE", "l");
    git(bob, &["checkout", "-q", "main"]);

    bf(ada, &t.ada)
        .args(["member", "rm", "carol", "--yes"])
        .assert()
        .success();
    git_commit_all(ada, "remove carol");
    push(ada);
    assert!(pull(bob));

    assert!(!git_try(bob, &["cherry-pick", "feature"]));
    bf(bob, &t.bob).arg("resolve").assert().failure().stderr(
        predicate::str::contains("written for roster v3, but keys.json is v4")
            .and(predicate::str::contains("Finish or abort the git command"))
            .and(predicate::str::contains("rotate").not()),
    );
    git(bob, &["cherry-pick", "--abort"]);
    both_verify(&t);
}

#[test]
fn sets_of_different_keys_in_both_clones_merge_after_a_pull() {
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    set_and_commit(ada, &t.ada, "FROM_ADA", "a");
    push(ada);
    set_and_commit(bob, &t.bob, "FROM_BOB", "b");

    assert!(!pull(bob), "both sides changed the vault");
    bf(bob, &t.bob).arg("resolve").assert().success();
    git_commit_all(bob, "merge");
    push(bob);
    assert!(pull(ada));

    both_export(&t, "FROM_ADA=a\nFROM_BOB=b\n");
    both_verify(&t);
}

#[test]
fn sets_of_different_keys_in_both_clones_merge_in_a_rebase() {
    // `pull --rebase` replays bob's commit on top of ada's, so git's "ours" is ada's side and
    // "theirs" is bob's: the reverse of a merge.
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    set_and_commit(ada, &t.ada, "FROM_ADA", "a");
    push(ada);
    set_and_commit(bob, &t.bob, "FROM_BOB", "b");

    assert!(!git_try(bob, &["pull", "-q", "--rebase"]));
    bf(bob, &t.bob).arg("resolve").assert().success();
    git(bob, &["add", "-A"]);
    git(bob, &["-c", "core.editor=true", "rebase", "--continue"]);
    push(bob);
    assert!(pull(ada));

    both_export(&t, "FROM_ADA=a\nFROM_BOB=b\n");
    both_verify(&t);
}

#[test]
fn the_same_key_set_in_both_clones_waits_for_a_choice() {
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    set_and_commit(ada, &t.ada, "API_KEY", "from-ada");
    push(ada);
    set_and_commit(bob, &t.bob, "API_KEY", "from-bob");
    assert!(!pull(bob));

    // Every command that opens the vault names the conflict, not the `<` it cannot decode.
    for args in [
        &["get", "API_KEY"][..],
        &["set", "OTHER=x"],
        &["run", "--", "true"],
        &["rotate"],
    ] {
        bf(bob, &t.bob).args(args).assert().failure().stderr(
            predicate::str::contains("holds git conflict markers")
                .and(predicate::str::contains("try  bitfort resolve")),
        );
    }
    bf(bob, &t.bob).arg("status").assert().stdout(
        predicate::str::contains("unresolved merge")
            .and(predicate::str::contains("run `bitfort resolve`")),
    );

    bf(bob, &t.bob).arg("resolve").assert().failure().stderr(
        predicate::str::contains("API_KEY")
            .and(predicate::str::contains("from-").not())
            .and(predicate::str::contains("--theirs")),
    );
    // In a merge, "theirs" is the side pulled in: ada's.
    bf(bob, &t.bob)
        .args(["resolve", "--theirs"])
        .assert()
        .success();
    git_commit_all(bob, "merge");
    push(bob);
    assert!(pull(ada));

    both_export(&t, "API_KEY=from-ada\n");
    both_verify(&t);
}

#[test]
fn member_adds_in_both_clones_collide_and_one_is_done_again() {
    // Both clones sign a roster at the same version, and git leaves conflict markers in it.
    // Only one of them can stay: the clone that pulls second rebases, keeps the other's roster
    // and vault, and adds its member again at the next version.
    let t = team();
    let (ada, bob) = (&t.ada_dir, &t.bob_dir);
    let carol = Identity::generate().unwrap();
    let dan = Identity::generate().unwrap();
    set_and_commit(ada, &t.ada, "SHARED", "s");
    push(ada);
    assert!(pull(bob));

    add_member(ada, &t.ada, &carol, "carol");
    git_commit_all(ada, "add carol");
    push(ada);
    add_member(bob, &t.bob, &dan, "dan");
    git_commit_all(bob, "add dan");

    assert!(!pull(bob), "both sides signed a new roster");
    // `verify` gives the way out under its `FAILED:` prefix, and on a terminal as every other
    // command does. Its JSON keeps the error alone.
    let markers = format!("\".bitfort/environments/{ENV}/keys.json\" holds git conflict markers");
    let first = "git merge --abort && git pull --rebase";
    bf(bob, &t.bob).arg("verify").assert().code(1).stderr(
        predicate::str::contains(format!("FAILED: {markers}: two membership changes met"))
            .and(predicate::str::contains(format!("\n  > try  {first}\n"))),
    );
    let mut on_tty = raw_bf(bob, &t.bob);
    on_tty.arg("verify");
    let (code, seen) = on_terminal(on_tty);
    assert_eq!(code, 1, "{seen}");
    assert!(
        seen.contains("two membership changes met")
            && seen.contains(first)
            && !seen.contains("FAILED:"),
        "{seen}"
    );
    let out = bf(bob, &t.bob).args(["--json", "verify"]).assert().code(1);
    let json: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(json["error"], markers.as_str());
    bf(bob, &t.bob)
        .arg("status")
        .assert()
        .stdout(predicate::str::contains(
            "two membership changes met, and bitfort cannot merge rosters",
        ));

    rebase_and_redo(
        bob,
        &t.bob,
        &["member", "list"],
        "two membership changes met",
        || {
            add_member(bob, &t.bob, &dan, "dan");
        },
    );
    push(bob);
    assert!(pull(ada));

    let list = members(ada, &t.ada);
    assert!(list.contains("carol") && list.contains("dan"), "{list}");
    reads(ada, &carol, "SHARED", "s");
    reads(ada, &dan, "SHARED", "s");
    both_verify(&t);
}

/// Both clones add a member, and bob's pull, a merge or a rebase, stops on the roster.
fn stopped_on_two_member_adds(pull: &[&str]) -> Team {
    let t = team();
    let [carol, dan] = [(); 2].map(|()| Identity::generate().unwrap());
    add_member(&t.ada_dir, &t.ada, &carol, "carol");
    git_commit_all(&t.ada_dir, "add carol");
    push(&t.ada_dir);
    add_member(&t.bob_dir, &t.bob, &dan, "dan");
    git_commit_all(&t.bob_dir, "add dan");
    assert!(!git_try(&t.bob_dir, pull));
    t
}

/// Regression: the next step of `status` left out the command that the other commands suggest, so
/// in a rebase it never said how to take the remote's side.
#[test]
fn status_gives_the_first_command_of_the_way_out() {
    for (pull, first) in [
        (
            &["pull", "-q", "--no-rebase", "--no-edit"][..],
            "Start with `git merge --abort && git pull --rebase`.".to_string(),
        ),
        (
            &["pull", "-q", "--rebase"],
            format!("Start with `git checkout HEAD -- '.bitfort/environments/{ENV}'`."),
        ),
    ] {
        let t = stopped_on_two_member_adds(pull);
        bf(&t.bob_dir, &t.bob)
            .arg("status")
            .assert()
            .success()
            .stdout(predicate::str::contains(&first));
        let mut on_tty = raw_bf(&t.bob_dir, &t.bob);
        on_tty.arg("status");
        let (_, seen) = on_terminal(on_tty);
        assert!(seen.contains(&first), "{seen}");
        let json = json_ok(bf(&t.bob_dir, &t.bob).args(["status", "--json"]).assert());
        let step = json["next_step"].as_str().unwrap();
        assert!(step.ends_with(&first), "{step}");
    }
}

/// Regression: after a refusal with `--dir`, the printed `git merge --abort` had no `-C`, so a
/// paste of it stopped the open merge of the repository the person was in.
#[test]
fn a_printed_undo_acts_on_the_repository_of_the_project() {
    let t = stopped_on_two_member_adds(&["pull", "-q", "--no-rebase", "--no-edit"]);
    let other = tempfile::tempdir().unwrap();
    let other = other.path();
    git(other, &["init", "-q", "-b", "main"]);
    std::fs::write(other.join("f"), "a").unwrap();
    git_commit_all(other, "a");
    git(other, &["tag", "first"]);
    for (branch, content) in [("side", "b"), ("main", "c")] {
        git(other, &["checkout", "-q", "-B", branch, "first"]);
        std::fs::write(other.join("f"), content).unwrap();
        git_commit_all(other, content);
    }
    assert!(!git_try(other, &["merge", "side"]));

    let refused = bf(other, &t.bob)
        .args(["--dir", t.bob_dir.to_str().unwrap(), "member", "list"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    let command = try_line(&stderr);
    std::process::Command::new("sh")
        .args(["-c", command])
        .current_dir(other)
        .output()
        .unwrap();
    assert!(other.join(".git/MERGE_HEAD").exists(), "{command}");
    assert!(!t.bob_dir.join(".git/MERGE_HEAD").exists(), "{command}");
}
