//! Two rosters that follow the same one, both signed by a maintainer of it (docs/SPEC.md §4.5).
//!
//! The attacker here was a maintainer, was removed, and can still push. From the roster before the
//! removal they sign one of their own, and commit it over the team's. Every signature in it is
//! good. Only the order of the commits shows that the team's came first.

use std::fs;
use std::path::Path;

use crate::common::*;
use bitfort_core::Identity;
use predicates::prelude::*;
use tempfile::TempDir;

const LATER: &str = "came first in this history";
const NO_ORDER: &str = "neither came first";

/// alice and dave are maintainers and bob is a member. mallory was a maintainer until roster v5.
pub struct Team {
    pub alice: Identity,
    pub mallory: Identity,
    pub dave: Identity,
    pub bob: Identity,
    /// The repository with roster v4, from before the removal, on `main`.
    pub origin: TempDir,
}

pub fn run(dir: &Path, by: &Identity, args: &[&str]) {
    bf(dir, by).arg("--yes").args(args).assert().success();
}

fn add(dir: &Path, by: &Identity, who: &Identity, name: &str) {
    run(dir, by, &["member", "add", &invite_for(who, name)]);
}

fn add_someone(dir: &Path, by: &Identity, name: &str) {
    add(dir, by, &Identity::generate().unwrap(), name);
}

fn add_maintainer(dir: &Path, by: &Identity, who: &Identity, name: &str) {
    let invite = invite_for(who, name);
    run(dir, by, &["member", "add", &invite, "--maintainer"]);
}

fn set(dir: &Path, by: &Identity, value: &str) {
    run(dir, by, &["set", &format!("API_KEY={value}")]);
}

fn repository() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    dir
}

pub fn team() -> Team {
    let [alice, mallory, dave, bob] = std::array::from_fn(|_| Identity::generate().unwrap());
    let origin = repository();
    let dir = origin.path();
    run(dir, &alice, &["init", "--no-agents-md", "--name", "alice"]);
    add_maintainer(dir, &alice, &mallory, "mallory");
    add_maintainer(dir, &alice, &dave, "dave");
    add(dir, &alice, &bob, "bob");
    set(dir, &alice, "first");
    git_commit_all(dir, "the team, roster v4");
    Team {
        alice,
        mallory,
        dave,
        bob,
        origin,
    }
}

impl Team {
    fn dir(&self) -> &Path {
        self.origin.path()
    }

    /// Roster v5, without mallory, and the secret changed.
    fn remove_mallory(&self) {
        run(self.dir(), &self.alice, &["member", "rm", "mallory"]);
        set(self.dir(), &self.alice, "team");
        git_commit_all(self.dir(), "remove mallory");
    }

    /// Roster v6, on v5.
    fn add_carol(&self) {
        add_someone(self.dir(), &self.alice, "carol");
        git_commit_all(self.dir(), "add carol");
    }

    /// Reads and writes refuse for `why`, in a new clone and in `kept`, which read the team's
    /// roster before.
    fn refused(&self, kept: &Path, why: &str) {
        let fresh = clone(self.dir(), &[]);
        follow(kept);
        for dir in [fresh.path(), kept] {
            refuses(dir, &self.bob, why);
        }
    }
}

/// The project in `dir`, in a folder with no history to check.
pub fn copy(dir: &Path) -> TempDir {
    let to = tempfile::tempdir().unwrap();
    copy_tree(&dir.join(".bitfort"), &to.path().join(".bitfort"));
    to
}

/// Put the environments in `from` in place of those in `dir`.
pub fn put(from: &Path, dir: &Path) {
    let environments = Path::new(".bitfort/environments");
    fs::remove_dir_all(dir.join(environments)).unwrap();
    copy_tree(&from.join(environments), &dir.join(environments));
}

/// Take what the remote's `main` holds now, whatever this clone held.
fn follow(dir: &Path) {
    git(dir, &["fetch", "-q"]);
    git(dir, &["reset", "-q", "--hard", "origin/main"]);
}

fn refuses(dir: &Path, id: &Identity, why: &str) {
    refuse(
        dir,
        id,
        why,
        &[&["get", "API_KEY"], &["verify", "--strict"]],
    );
}

fn refuse(dir: &Path, id: &Identity, why: &str, commands: &[&[&str]]) {
    for args in commands {
        bf(dir, id)
            .arg("--yes")
            .args(*args)
            .assert()
            .failure()
            .stdout(predicate::str::contains("mallorys-value").not())
            // It merges no roster, so no refusal of one names it as the way out.
            .stderr(
                predicate::str::contains(why)
                    .and(predicate::str::contains("`bitfort resolve`").not()),
            );
    }
}

fn reads(dir: &Path, id: &Identity, value: &str) {
    bf(dir, id)
        .args(["get", "API_KEY"])
        .assert()
        .success()
        .stdout(format!("{value}\n"));
    bf(dir, id).args(["verify", "--strict"]).assert().success();
}

/// The regression test of the defect: `verify --strict` passed and `run` gave the attacker's
/// value, for a fork at the version of the team's roster, at a higher one, and at a lower one.
#[test]
fn a_fork_of_a_removed_maintainer_is_refused_at_every_version() {
    let t = team();
    let base = copy(t.dir());
    t.remove_mallory();
    let kept = clone(t.dir(), &[]);
    reads(kept.path(), &t.bob, "team");
    let removal = head(t.dir());

    let eve = Identity::generate().unwrap();
    let same = copy(base.path());
    add_maintainer(same.path(), &t.mallory, &eve, "eve");
    set(same.path(), &t.mallory, "mallorys-value");
    let higher = copy(same.path());
    add_someone(higher.path(), &t.mallory, "x");
    let without_alice = copy(base.path());
    run(without_alice.path(), &t.mallory, &["member", "rm", "alice"]);
    set(without_alice.path(), &t.mallory, "mallorys-value");

    let forks = [&same, &higher, &without_alice];
    for fork in forks {
        put(fork.path(), t.dir());
        git_commit_all(t.dir(), "routine update");
        t.refused(kept.path(), LATER);
        let first = format!("commit {} holds it", &removal[..12]);
        refuses(kept.path(), &t.bob, &first);
        // Every command refuses alike.
        let others: [&[&str]; 7] = [
            &["run", "--", "printenv", "API_KEY"],
            &["export", "--format", "json"],
            &["list"],
            &["member", "list"],
            &["set", "OTHER=x"],
            &["rotate"],
            &["verify"],
        ];
        refuse(kept.path(), &t.bob, LATER, &others);
        git(t.dir(), &["reset", "-q", "--hard", &removal]);
    }
    // The team's roster is v6 now, so the forks at v5 are older than it.
    t.add_carol();
    for fork in forks {
        put(fork.path(), t.dir());
        git_commit_all(t.dir(), "routine update");
        t.refused(kept.path(), LATER);
        git(t.dir(), &["reset", "-q", "--hard", "HEAD~"]);
    }
    follow(kept.path());
    reads(kept.path(), &t.bob, "team");
}

/// A roster that alice signed and never used holds only honest signatures, and it still lists
/// mallory.
#[test]
fn an_unused_roster_of_an_honest_maintainer_is_refused() {
    let t = team();
    let unused = copy(t.dir());
    add_someone(unused.path(), &t.alice, "carol");
    t.remove_mallory();
    let kept = clone(t.dir(), &[]);
    put(unused.path(), t.dir());
    git_commit_all(t.dir(), "add carol");
    t.refused(kept.path(), LATER);
}

/// The identity that ran `init` can sign roster v1 again, so a fork can start there.
#[test]
fn a_fork_from_version_1_by_the_removed_founder_is_refused() {
    let [mallory, alice, bob, eve] = std::array::from_fn(|_| Identity::generate().unwrap());
    let origin = repository();
    let dir = origin.path();
    run(
        dir,
        &mallory,
        &["init", "--no-agents-md", "--name", "mallory"],
    );
    let start = copy(dir);
    add_maintainer(dir, &mallory, &alice, "alice");
    add(dir, &mallory, &bob, "bob");
    run(dir, &alice, &["member", "rm", "mallory"]);
    set(dir, &alice, "team");
    // One commit: only `chain.json` holds rosters v1 to v3.
    git_commit_all(dir, "the team");
    reads(dir, &bob, "team");

    add(start.path(), &mallory, &bob, "bob");
    add(start.path(), &mallory, &eve, "eve");
    set(start.path(), &mallory, "mallorys-value");
    put(start.path(), dir);
    git_commit_all(dir, "routine update");
    refuses(clone(dir, &[]).path(), &bob, LATER);
}

/// The team puts its own files back on top, and `rotate` makes the vault the newest one. A fork
/// that an honest maintainer went on from does not raise the lowest version accepted.
#[test]
fn a_fork_taken_out_again_needs_only_rotate() {
    for extended in [false, true] {
        let t = team();
        let fork = copy(t.dir());
        t.remove_mallory();
        let kept = clone(t.dir(), &[]);
        reads(kept.path(), &t.bob, "team");

        let eve = Identity::generate().unwrap();
        add_maintainer(fork.path(), &t.mallory, &eve, "eve");
        if extended {
            let carol = Identity::generate().unwrap();
            add(fork.path(), &t.dave, &carol, "carol");
        }
        put(fork.path(), t.dir());
        git_commit_all(t.dir(), "routine update");
        follow(kept.path());
        refuses(kept.path(), &t.bob, LATER);

        git(t.dir(), &["revert", "--no-edit", "HEAD"]);
        run(t.dir(), &t.alice, &["rotate"]);
        git_commit_all(t.dir(), "rotate");
        follow(kept.path());
        for dir in [clone(t.dir(), &[]).path(), kept.path()] {
            reads(dir, &t.bob, "team");
            bf(dir, &t.mallory)
                .args(["get", "API_KEY"])
                .assert()
                .failure();
        }
        t.add_carol();
        reads(t.dir(), &t.bob, "team");
    }
}

/// Git shows no order between the two sides of a merge, and whoever pushes chooses which parent is
/// the first. Both rosters are refused until the merge is taken off the branch.
#[test]
fn rosters_that_a_merge_joined_are_refused_until_the_merge_is_gone() {
    let t = team();
    let fork = copy(t.dir());
    run(fork.path(), &t.mallory, &["member", "rm", "alice"]);
    set(fork.path(), &t.mallory, "mallorys-value");
    let before = head(t.dir());
    t.remove_mallory();
    let removal = head(t.dir());
    let kept = clone(t.dir(), &[]);
    reads(kept.path(), &t.bob, "team");

    git(t.dir(), &["checkout", "-q", "-b", "side", &before]);
    put(fork.path(), t.dir());
    git_commit_all(t.dir(), "side");
    let side = head(t.dir());
    git(t.dir(), &["checkout", "-q", "main"]);
    git(t.dir(), &["branch", "-q", "-D", "side"]);

    for (first, second) in [(&removal, &side), (&side, &removal)] {
        // `-s ours` keeps the files of the first parent.
        git(t.dir(), &["reset", "-q", "--hard", first]);
        git(
            t.dir(),
            &["merge", "-q", "-s", "ours", "-m", "merge", second],
        );
        t.refused(kept.path(), NO_ORDER);
    }

    git(t.dir(), &["reset", "-q", "--hard", &removal]);
    follow(kept.path());
    reads(kept.path(), &t.bob, "team");
    t.add_carol();
    reads(t.dir(), &t.bob, "team");
}

/// Two maintainers changed the members at the same time, and one of them settled the merge by
/// keeping their own side whole, so no conflict markers are left.
#[test]
fn an_honest_merge_that_kept_one_of_two_member_changes_is_refused() {
    let t = team();
    let mate = clone(t.dir(), &[]);
    let dir = mate.path();
    t.remove_mallory();
    let carol = Identity::generate().unwrap();
    add(dir, &t.dave, &carol, "carol");
    git_commit_all(dir, "add carol");
    assert!(!git_try(dir, &["pull", "-q", "--no-rebase"]));
    git(dir, &["checkout", "--ours", "--", ".bitfort"]);
    git_commit_all(dir, "merge");
    refuses(dir, &t.dave, NO_ORDER);

    // The way out: the change is made again on the roster that is on the remote.
    follow(dir);
    add(dir, &t.dave, &carol, "carol");
    git_commit_all(dir, "add carol");
    reads(dir, &carol, "team");
    let list = bf(dir, &t.dave).args(["member", "list"]).assert().success();
    let list = String::from_utf8_lossy(&list.get_output().stdout).into_owned();
    assert!(!list.contains("mallory"), "{list}");
}

/// Start `git <args>`, which stops on the environment, and leave our `keys.json` there with no
/// markers: git leaves it so itself where it merges no file as text, and else someone takes it.
fn stop_with_our_roster(dir: &Path, binary: bool, args: &[&str]) {
    let driver = if binary {
        "merge.default=binary"
    } else {
        "merge.default=text"
    };
    assert!(!git_try(dir, &[&["-c", driver][..], args].concat()));
    if !binary {
        let [keys, chain] =
            ["keys", "chain"].map(|f| format!(".bitfort/environments/development/{f}.json"));
        git(dir, &["checkout", "-q", "--ours", "--", &keys, &chain]);
    }
}

/// The vault on disk does not give mallory the value that was set after the removal.
fn mallory_reads_no_team_value(dir: &Path, t: &Team) {
    bf(copy(dir).path(), &t.mallory)
        .args(["get", "API_KEY"])
        .assert()
        .stdout(predicate::str::contains("team").not());
}

/// Before the merge is committed it can still be aborted. `resolve` said that it had merged the
/// vault, and encrypted the value set after the removal to mallory.
#[test]
fn an_open_merge_of_two_member_changes_is_refused_before_the_commit() {
    for (binary, origin_head) in [(true, true), (false, false)] {
        let t = team();
        let mate = clone(t.dir(), &[]);
        let dir = mate.path();
        if !origin_head {
            // As in a repository that `git init` made. The local `main` is the default branch then,
            // and in the rebase it still names the commit that the rebase replaces.
            git(dir, &["remote", "set-head", "origin", "-d"]);
            git(dir, &["config", "remote.origin.followRemoteHEAD", "never"]);
        }
        t.remove_mallory();
        run(dir, &t.dave, &["member", "rm", "bob"]);
        git_commit_all(dir, "remove bob");

        stop_with_our_roster(dir, binary, &["pull", "-q", "--no-rebase"]);
        for why in [NO_ORDER, "git merge --abort && git pull --rebase"] {
            refuses(dir, &t.dave, why);
            refuse(
                dir,
                &t.dave,
                why,
                &[&["resolve"], &["set", "X=y"], &["rotate"]],
            );
        }
        mallory_reads_no_team_value(dir, &t);

        git(dir, &["merge", "--abort"]);
        assert!(!git_try(dir, &["pull", "-q", "--rebase"]));
        git(dir, &["checkout", "HEAD", "--", ".bitfort"]);
        run(dir, &t.dave, &["member", "rm", "bob"]);
        git(dir, &["add", ".bitfort"]);
        git(dir, &["-c", "core.editor=true", "rebase", "--continue"]);
        reads(dir, &t.dave, "team");
        mallory_reads_no_team_value(dir, &t);
    }
}

/// The commit that git replays or squashes never becomes part of the history, so no check after
/// `resolve` can see that its secrets went to a member whom its roster removed. Some commands
/// leave no record of that commit.
#[test]
fn resolve_refuses_the_secrets_of_a_replayed_commit_with_another_roster() {
    let t = team();
    let dir = t.dir();
    git(dir, &["checkout", "-q", "-b", "removal"]);
    t.remove_mallory();
    git(dir, &["checkout", "-q", "main"]);
    run(dir, &t.dave, &["member", "rm", "bob"]);
    git_commit_all(dir, "remove bob");

    // Git copies the message of a squashed commit byte by byte into the list that names it.
    let raw = dir.join(".git/raw");
    let tree = git_out(dir, &["rev-parse", "removal^{tree}"]);
    let parent = git_out(dir, &["rev-parse", "removal"]);
    let who = "t <t@example.invalid> 1700000000 +0000";
    let head = format!("tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n");
    fs::write(&raw, [head.as_bytes(), b"caf\xe9\n"].concat()).unwrap();
    let raw = git_out(dir, &["hash-object", "-t", "commit", "-w", ".git/raw"]);

    let unknown = "git does not record which commit";
    let no_commit = ["cherry-pick", "--no-commit", "removal"];
    let commands: [(&str, &[&str], [&str; 2]); 5] = [
        (
            "main",
            &["cherry-pick", "removal"],
            [NO_ORDER, "git reset --merge"],
        ),
        (
            "main",
            &["merge", "--squash", "removal"],
            [NO_ORDER, "git reset --merge"],
        ),
        (
            "main",
            &["merge", "--squash", &raw],
            [NO_ORDER, "git reset --merge"],
        ),
        ("main", &no_commit, [unknown, "git checkout HEAD -- "]),
        (
            "removal",
            &["rebase", "main"],
            [NO_ORDER, "git checkout HEAD -- "],
        ),
    ];
    for (branch, command, whys) in commands {
        for binary in [true, false] {
            git(dir, &["checkout", "-q", branch]);
            stop_with_our_roster(dir, binary, command);
            for why in whys {
                refuse(dir, &t.dave, why, &[&["resolve"]]);
            }
            mallory_reads_no_team_value(dir, &t);
            if command[0] == "rebase" {
                git(dir, &["rebase", "--abort"]);
            } else {
                git(dir, &["reset", "-q", "--merge"]);
                reads(dir, &t.dave, "first");
            }
        }
    }
}

/// Whoever can push can copy the vault of the removal beside another roster of the same version. No
/// key is necessary, and git marks no conflict in the roster. The vault opened there, and the next
/// `set` encrypted it to mallory.
#[test]
fn a_vault_copied_beside_another_roster_of_its_version_is_refused() {
    const VAULT: &str = ".bitfort/environments/development/vault.enc";
    const COPIED: &str = "written for another roster";
    let t = team();
    let dir = t.dir();
    git(dir, &["branch", "lifted"]);
    git(dir, &["checkout", "-q", "-b", "removal"]);
    t.remove_mallory();
    git(dir, &["checkout", "-q", "main"]);
    run(dir, &t.dave, &["member", "rm", "bob"]);
    git_commit_all(dir, "remove bob");
    let own = head(dir);

    git(dir, &["checkout", "removal", "--", VAULT]);
    refuses(dir, &t.dave, COPIED);
    git_commit_all(dir, "copied vault");
    refuses(dir, &t.dave, COPIED);
    refuse(dir, &t.dave, COPIED, &[&["set", "X=y"], &["rotate"]]);
    mallory_reads_no_team_value(dir, &t);
    // The way out in docs/troubleshooting.mdx.
    git(dir, &["revert", "--no-edit", "HEAD"]);
    bf(dir, &t.dave)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("repeats an older version")
                .and(predicate::str::contains("git checkout").not()),
        );
    run(dir, &t.dave, &["rotate"]);
    git_commit_all(dir, "rotate");
    reads(dir, &t.dave, "first");

    // On a commit that does not hold the roster of the removal, for a merge to bring in.
    git(dir, &["checkout", "-q", "lifted"]);
    git(dir, &["checkout", "removal", "--", VAULT]);
    git_commit_all(dir, "copied vault");
    git(dir, &["checkout", "-q", "main"]);
    git(dir, &["reset", "-q", "--hard", &own]);
    for command in [
        &["merge", "lifted"][..],
        &["merge", "--squash", "lifted"],
        &["cherry-pick", "lifted"],
    ] {
        assert!(!git_try(dir, command), "{command:?}");
        refuse(dir, &t.dave, COPIED, &[&["resolve"]]);
        mallory_reads_no_team_value(dir, &t);
        git(dir, &["reset", "-q", "--merge"]);
    }
    reads(dir, &t.dave, "first");
}

/// A change that is committed and not pushed, when the remote holds another one: refused before
/// any merge, since the default branch is read too.
#[test]
fn a_local_member_change_beside_one_on_the_remote_is_refused() {
    let t = team();
    let mate = clone(t.dir(), &[]);
    t.remove_mallory();
    add_someone(mate.path(), &t.dave, "carol");
    git_commit_all(mate.path(), "add carol");
    reads(mate.path(), &t.bob, "first");
    git(mate.path(), &["fetch", "-q"]);
    refuses(mate.path(), &t.bob, NO_ORDER);
    // No merge is open, so no way out of one is given.
    bf(mate.path(), &t.bob)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Do not commit").not());
}

/// A maintainer who expects to be removed could commit the next roster where nobody looks, so that
/// it comes before the removal. It counts as soon as it is there.
#[test]
fn a_next_roster_that_only_a_chain_holds_is_refused_at_once() {
    let t = team();
    let fork = copy(t.dir());
    for name in ["x", "y"] {
        add_someone(fork.path(), &t.mallory, name);
    }
    let env = "x/.bitfort/environments/development";
    fs::create_dir_all(t.dir().join(env)).unwrap();
    fs::copy(
        fork.path()
            .join(".bitfort/environments/development/chain.json"),
        t.dir().join(env).join("chain.json"),
    )
    .unwrap();
    git_commit_all(t.dir(), "docs");
    refuses(t.dir(), &t.alice, "downgrade rejected");
}

/// A cut history cannot show which roster came first, so the check that did not run is reported.
#[test]
fn a_shallow_clone_reports_that_the_order_is_not_known() {
    let t = team();
    let fork = copy(t.dir());
    t.remove_mallory();
    add_someone(fork.path(), &t.mallory, "eve");
    put(fork.path(), t.dir());
    git_commit_all(t.dir(), "routine update");
    for depth in ["1", "2"] {
        let cut = clone(t.dir(), &["--depth", depth]);
        bf(cut.path(), &t.bob)
            .args(["get", "API_KEY"])
            .assert()
            .stderr(predicate::str::contains("shallow clone"));
        bf(cut.path(), &t.bob)
            .args(["verify", "--strict"])
            .assert()
            .failure();
    }
}
