//! End-to-end coverage for vault origin authentication: a `vault.enc` is trusted only if a
//! member of the verified roster signed its payload. Driven through the real binary, because
//! the failure this guards against ends at `run` handing a forged value to a child process.

use std::fs;
use std::path::Path;

use crate::common::*;
use bitfort_core::{Identity, Role, Vault};
use predicates::prelude::*;

const ENV: &str = "development";

/// A committed project holding `API_KEY=bob-knows-this`, with bob a member. Returns bob's
/// identity and the vault as it stands while he can still read it.
fn project_with_bob(f: &Fixture) -> (Identity, String) {
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=bob-knows-this"])
        .assert()
        .success();
    let vault = fs::read_to_string(vault_path(f.dir.path(), ENV)).unwrap();
    (bob, vault)
}

#[test]
fn run_refuses_a_vault_no_member_signed() {
    // The reported attack: overwrite `vault.enc` with a payload that sets `LD_PRELOAD`, and
    // `bitfort run` injects it into every child. The roster verifies and the file decrypts;
    // only the payload signature separates it from a real vault.
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=real"])
        .assert()
        .success();

    let mallory = Identity::generate().unwrap();
    forge_vault(
        f.dir.path(),
        ENV,
        &mallory,
        &[("LD_PRELOAD", "/tmp/evil.so")],
    );

    bf(f.dir.path(), &f.id)
        .args(["run", "--", "printenv", "LD_PRELOAD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not in roster v"));
}

#[test]
fn run_refuses_a_vault_encrypted_to_a_key_outside_the_roster() {
    // A member may write the vault; that does not license them to choose who else can read
    // it. Here the payload is signed by the real maintainer and holds the real values - only
    // the ciphertext is addressed to one more key than the roster has members.
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=real"])
        .assert()
        .success();

    let outsider = Identity::generate().unwrap();
    let widened = roster_plus(f.dir.path(), ENV, &outsider, "outsider", Role::Member);
    write_vault(f.dir.path(), ENV, &widened, &f.id, &[("API_KEY", "real")]);

    bf(f.dir.path(), &f.id)
        .args(["run", "--", "printenv", "API_KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("does not list"));
}

#[test]
fn every_read_path_refuses_a_forged_vault() {
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=real"])
        .assert()
        .success();

    let mallory = Identity::generate().unwrap();
    forge_vault(f.dir.path(), ENV, &mallory, &[("API_KEY", "attacker")]);

    for args in [
        vec!["get", "API_KEY"],
        vec!["list"],
        vec!["export", "--force"],
    ] {
        bf(f.dir.path(), &f.id)
            .args(&args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("not in roster v"));
    }
}

/// Regression: the commands that a refusal or `status` prints had no `--env`, so for another
/// environment than the default one they acted on the default one: `rotate` signed that vault, and
/// `unset` removed a variable of the same name there.
#[test]
fn a_printed_command_acts_on_the_environment_it_is_about() {
    let f = init_git_project();
    let dir = f.dir.path();
    const PRODUCTION: &str = "production";
    let run = |args: &[&str]| bf(dir, &f.id).args(args).assert();
    let production = |args: &[&str]| {
        bf(dir, &f.id)
            .args(["--env", PRODUCTION])
            .args(args)
            .assert()
    };
    let names =
        |command: &str| predicate::str::contains(format!("bitfort --env production {command}"));
    run(&["env", "add", PRODUCTION])
        .success()
        .stdout(names("member add <invite>"));
    production(&["set", "K=old"]).success();
    git_commit_all(dir, "old");
    let older = fs::read(vault_path(dir, PRODUCTION)).unwrap();
    production(&["--yes", "set", "K=new"]).success();
    git_commit_all(dir, "new");
    production(&["status"])
        .success()
        .stdout(names("run -- <cmd>"));
    production(&["rotate"]).success().stdout(names("set`"));
    production(&["run"])
        .failure()
        .stderr(names("run -- npm run dev"));

    // Refused as a replay, also where the command checks every environment.
    fs::write(vault_path(dir, PRODUCTION), &older).unwrap();
    production(&["get", "K"]).failure().stderr(names("rotate"));
    run(&["list", "--all"]).failure().stderr(names("rotate"));
    production(&["status"]).success().stdout(names("rotate"));

    // A variable that no command writes.
    let roster = project(dir).load_roster(PRODUCTION).unwrap();
    write_vault(
        dir,
        PRODUCTION,
        &roster,
        &f.id,
        &[("LD_PRELOAD", "/tmp/a.so")],
    );
    production(&["status"])
        .success()
        .stdout(names("unset LD_PRELOAD"));
    production(&["export"])
        .failure()
        .stderr(names("unset LD_PRELOAD"));
    production(&["run", "--", "true"])
        .failure()
        .stderr(names("unset LD_PRELOAD"));

    // From a folder with no project the command needs the folder too, and it works as printed.
    let elsewhere = tempfile::tempdir().unwrap();
    let root = dir.canonicalize().unwrap();
    let refused = bf(elsewhere.path(), &f.id)
        .args(["--env", PRODUCTION, "--dir"])
        .arg(dir)
        .args(["run", "--", "true"])
        .assert()
        .failure();
    let shown = String::from_utf8(refused.get_output().stderr.clone()).unwrap();
    let command = shown
        .lines()
        .last()
        .unwrap()
        .split_once("bitfort ")
        .unwrap()
        .1;
    let root = format!("'{}'", root.display());
    assert_eq!(
        command,
        format!("--env production --dir {root} unset LD_PRELOAD")
    );
    let args = command.split(' ').map(|word| word.trim_matches('\''));
    bf(elsewhere.path(), &f.id)
        .args(args)
        .arg("--yes")
        .assert()
        .success();
    production(&["run", "--", "true"]).success();

    // The default environment needs no `--env`.
    run(&["status"])
        .success()
        .stdout(predicate::str::contains("`bitfort run -- <cmd>`"));
}

#[test]
fn a_write_path_refuses_a_forged_vault() {
    // `set` decrypts before it re-encrypts, so the forged payload must be refused there too
    // - otherwise the next write launders the attacker's values into a signed vault.
    let f = init_git_project();
    let mallory = Identity::generate().unwrap();
    forge_vault(
        f.dir.path(),
        ENV,
        &mallory,
        &[("LD_PRELOAD", "/tmp/evil.so")],
    );

    bf(f.dir.path(), &f.id)
        .args(["set", "K=v"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not in roster v"));
}

#[test]
fn status_separates_a_forged_vault_from_one_it_cannot_decrypt() {
    // A forged vault opens fine for a member, so reporting "the local identity can't decrypt
    // this vault" would name the wrong cause and hide tampering.
    let f = init_git_project();
    let mallory = Identity::generate().unwrap();
    forge_vault(
        f.dir.path(),
        ENV,
        &mallory,
        &[("LD_PRELOAD", "/tmp/evil.so")],
    );

    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("not in roster v"))
        .stdout(predicate::str::contains("can't decrypt this vault").not())
        .stdout(predicate::str::contains(
            "treat every value in it as compromised",
        ));
}

#[test]
fn a_vault_from_another_project_is_refused() {
    // A developer on two projects is a recipient of both, so a vault moved between them
    // decrypts cleanly and the signer is a key this roster knows. Only the payload's
    // `project_id` stops the replay.
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=real"])
        .assert()
        .success();

    let mut other_project = project(f.dir.path()).load_roster(ENV).unwrap();
    other_project.project_id = "some-other-project".into();

    let mut vault = Vault::new(ENV);
    vault.set("API_KEY", "from-the-other-project").unwrap();
    fs::write(
        vault_path(f.dir.path(), ENV),
        vault.encrypt(&other_project, &f.id).unwrap(),
    )
    .unwrap();

    bf(f.dir.path(), &f.id)
        .args(["list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("project mismatch"));
}

#[test]
fn a_vault_that_predates_a_revocation_is_refused() {
    // Restoring an older `vault.enc` is the cheapest attack left once forgery is closed: an
    // old payload stays validly signed for ever. Here it is the pre-removal vault, so reading
    // it would hand back the value the removed member knows and undo `member rm` + `rotate`.
    let f = init_git_project();
    let (_bob, pre_removal) = project_with_bob(&f);

    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=rotated-after-bob-left", "--yes"])
        .assert()
        .success();

    fs::write(vault_path(f.dir.path(), ENV), &pre_removal).unwrap();

    for args in [vec!["run", "--", "printenv", "API_KEY"], vec!["list"]] {
        bf(f.dir.path(), &f.id)
            .args(&args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("predates a membership change"));
    }

    // The gate CI runs must see it too, not only the command that would inject it.
    bf(f.dir.path(), &f.id)
        .arg("verify")
        .assert()
        .failure()
        .stderr(predicate::str::contains("refused by every read path"));

    // And the posture readout must not call it healthy.
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("refused by every read path"));

    // `rotate` is the one deliberate way back: it re-signs against the current roster.
    bf(f.dir.path(), &f.id)
        .arg("rotate")
        .assert()
        .success()
        .stderr(predicate::str::contains("check that it does not hold"));
    bf(f.dir.path(), &f.id)
        .args(["run", "--", "printenv", "API_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob-knows-this"));
}

/// Commit a vault holding `DB_PASSWORD=leaked`, with the project at `dir`, and return the file.
/// `git add -A` stages the whole repository, so `dir` can be a folder inside it.
fn commit_leaked(dir: &Path, id: &Identity) -> Vec<u8> {
    bf(dir, id)
        .args(["set", "DB_PASSWORD=leaked"])
        .assert()
        .success();
    git_commit_all(dir, "set the password");
    fs::read(vault_path(dir, ENV)).unwrap()
}

/// [`commit_leaked`], then a vault holding `DB_PASSWORD=changed`. Returns the first file: an
/// older version that a later commit replaced.
fn commit_leaked_then_changed(dir: &Path, id: &Identity) -> Vec<u8> {
    let leaked = commit_leaked(dir, id);
    bf(dir, id)
        .args(["set", "DB_PASSWORD=changed", "--yes"])
        .assert()
        .success();
    git_commit_all(dir, "change the leaked password");
    leaked
}

#[test]
fn a_vault_put_back_after_a_deletion_is_refused_with_rotate_as_the_repair() {
    // A vault that a later commit removed (a deletion, or a rename) and that is put back is
    // refused like any other repeat. No version after it would pass, so the refusal does not
    // offer one to restore: `git checkout <that commit> -- vault.enc` fails, since that commit
    // holds no file there. It points at `git log` and `rotate`, the repair.
    let f = init_git_project();
    let dir = f.dir.path();
    let leaked = commit_leaked(dir, &f.id);
    git(dir, &["rm", "-q", &vault_rel(dir, ENV)]);
    git(dir, &["commit", "-q", "-m", "remove the vault"]);
    fs::create_dir_all(vault_path(dir, ENV).parent().unwrap()).unwrap();
    fs::write(vault_path(dir, ENV), &leaked).unwrap();

    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("removed it"))
        .stderr(predicate::str::contains("git log"))
        .stderr(predicate::str::contains("git checkout").not())
        .stderr(predicate::str::contains("bitfort rotate"));
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("removed it"));
    bf(dir, &f.id)
        .args(["--json", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"removed_in\""));

    bf(dir, &f.id).arg("rotate").assert().success();
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("leaked"));
}

/// The first 12 characters of HEAD, as the refusal names a commit.
fn short_head(dir: &Path) -> String {
    short_head_of(dir, "HEAD")
}

/// The commit `rev` names, as the messages shorten it.
fn short_head_of(dir: &Path, rev: &str) -> String {
    let out = git_command(dir).args(["rev-parse", rev]).output().unwrap();
    String::from_utf8_lossy(&out.stdout)[..12].to_string()
}

/// Set `KEY=<value>` and commit.
fn set_and_commit(dir: &Path, id: &Identity, assignment: &str) {
    bf(dir, id)
        .args(["set", assignment, "--yes"])
        .assert()
        .success();
    git_commit_all(dir, assignment);
}

/// Rotate `DB_PASSWORD` to `changed` on a branch `rotate`, as a pull request does, and go back to
/// `main`. Returns the rotated vault.
fn rotate_on_a_branch(dir: &Path, id: &Identity) -> Vec<u8> {
    git(dir, &["branch", "-M", "main"]);
    git(dir, &["checkout", "-q", "-b", "rotate"]);
    set_and_commit(dir, id, "DB_PASSWORD=changed");
    let rotated = fs::read(vault_path(dir, ENV)).unwrap();
    git(dir, &["checkout", "-q", "main"]);
    rotated
}

/// Squash-merge the branch [`rotate_on_a_branch`] made, as a pull request is merged. Returns the
/// commit, as the messages shorten it.
fn squash_merge_rotate(dir: &Path) -> String {
    git(dir, &["merge", "-q", "--squash", "rotate"]);
    git(
        dir,
        &["commit", "-q", "-m", "rotate the password (squashed)"],
    );
    short_head(dir)
}

/// Commit `rotated` at the vault's path on a branch from `from`, or on an orphan branch, and
/// merge that branch into `main` with `-s ours`, which changes nothing there.
fn merge_a_decoy_with_ours(dir: &Path, rotated: &[u8], from: Option<&str>) {
    let (vault, rel) = (vault_path(dir, ENV), vault_rel(dir, ENV));
    match from {
        Some(from) => git(dir, &["checkout", "-q", "-b", "decoy", from]),
        None => {
            git(dir, &["checkout", "-q", "--orphan", "decoy"]);
            git(dir, &["rm", "-q", "-r", "-f", "."]);
        }
    }
    fs::create_dir_all(vault.parent().unwrap()).unwrap();
    fs::write(&vault, rotated).unwrap();
    git(dir, &["add", &rel]);
    git(dir, &["commit", "-q", "-m", "a decoy"]);
    git(dir, &["checkout", "-q", "-f", "main"]);
    git(
        dir,
        &[
            "merge",
            "-q",
            "-s",
            "ours",
            "--allow-unrelated-histories",
            "decoy",
            "-m",
            "merge the decoy",
        ],
    );
}

/// That the leaked vault put back after `rotation` is refused as a version that commit replaced,
/// by `get` and by `verify --strict`, and that restoring the rotation and re-signing it is the
/// way out.
fn assert_refused_until_rotate(dir: &Path, id: &Identity, rotation: &str) {
    bf(dir, id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains(format!(
            "commit {rotation} replaced it"
        )));
    bf(dir, id)
        .args(["verify", "--strict"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("repeats an older version"));
    git(dir, &["checkout", rotation, "--", &vault_rel(dir, ENV)]);
    bf(dir, id).arg("rotate").assert().success();
    bf(dir, id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
}

#[test]
fn the_restore_target_is_the_merge_that_kept_the_newer_vault() {
    // A (KEY=v0) is put back after B rotated KEY, on a line where a side branch changed
    // another key and kept KEY=v0. A merge M keeps B's vault. After a merge git lists the side
    // line first, but that line is not what the history ends with: restoring it would bring
    // back KEY=v0. The refusal names M, and restoring M reads the rotated value.
    for strategy in [vec!["--ours"], vec!["-s", "ours"]] {
        let f = init_git_project();
        let dir = f.dir.path();
        git(dir, &["branch", "-M", "main"]);
        set_and_commit(dir, &f.id, "KEY=v0");
        let first = fs::read(vault_path(dir, ENV)).unwrap();
        git(dir, &["branch", "feature"]);
        set_and_commit(dir, &f.id, "KEY=v1");
        git(dir, &["checkout", "-q", "feature"]);
        set_and_commit(dir, &f.id, "OTHER=foo");
        git(dir, &["checkout", "-q", "main"]);
        if strategy[0] == "-s" {
            git(
                dir,
                &["merge", "-q", "-s", "ours", "feature", "-m", "merge"],
            );
        } else {
            assert!(!git_try(dir, &["merge", "--no-edit", "feature"]));
            git(dir, &["checkout", "--ours", "--", &vault_rel(dir, ENV)]);
            git_commit_all(dir, "merge");
        }
        let merge = short_head(dir);
        fs::write(vault_path(dir, ENV), first).unwrap();

        bf(dir, &f.id)
            .args(["get", "KEY"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "commit {merge} holds a newer one"
            )));
        git(dir, &["checkout", &merge, "--", &vault_rel(dir, ENV)]);
        bf(dir, &f.id)
            .args(["get", "KEY"])
            .assert()
            .success()
            .stdout(predicate::str::contains("v1"));
    }
}

#[test]
fn a_deletion_after_a_merge_that_held_a_version_is_named_as_the_removal() {
    // M keeps the side's vault, D deletes the file, and the main line's vault is put back. M
    // holds a version, but D removed it, so no later version would pass: the refusal names D
    // as the removal and offers nothing to restore.
    let f = init_git_project();
    let dir = f.dir.path();
    git(dir, &["branch", "-M", "main"]);
    set_and_commit(dir, &f.id, "KEY=v0");
    git(dir, &["branch", "side"]);
    git(dir, &["checkout", "-q", "side"]);
    set_and_commit(dir, &f.id, "KEY=v1");
    git(dir, &["checkout", "-q", "main"]);
    set_and_commit(dir, &f.id, "KEY=v2");
    let main_line = fs::read(vault_path(dir, ENV)).unwrap();
    assert!(!git_try(dir, &["merge", "--no-edit", "side"]));
    git(dir, &["checkout", "--theirs", "--", &vault_rel(dir, ENV)]);
    git_commit_all(dir, "merge");
    git(dir, &["rm", "-q", &vault_rel(dir, ENV)]);
    git(dir, &["commit", "-q", "-m", "delete"]);
    let deletion = short_head(dir);
    fs::create_dir_all(vault_path(dir, ENV).parent().unwrap()).unwrap();
    fs::write(vault_path(dir, ENV), main_line).unwrap();

    bf(dir, &f.id)
        .args(["get", "KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(format!(
            "commit {deletion} removed it or replaced it with a file that is no vault, and no later \
             version would pass this check"
        )))
        .stderr(predicate::str::contains("git checkout").not());
}

#[test]
fn the_restore_command_works_from_a_folder_of_the_project() {
    // The restore command names the repository with `-C`, since git looks for it from the current
    // folder, and bitfort runs from any folder.
    let f = init_git_project();
    let dir = f.dir.path();
    let leaked = commit_leaked_then_changed(dir, &f.id);
    fs::write(vault_path(dir, ENV), leaked).unwrap();
    let nested = dir.join("src/deep");
    fs::create_dir_all(&nested).unwrap();

    let refused = bf(&nested, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("holds a newer one"));
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    let elsewhere = tempfile::tempdir().unwrap();
    run_printed(&stderr, " checkout ", elsewhere.path());
    bf(&nested, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
}

#[test]
fn a_vault_put_back_under_the_same_roster_is_refused() {
    // The same attack where the roster did not change: the older vault is authentic and
    // written for the current roster, so only git history shows that a later commit replaced
    // it. Anyone who can commit can do it, with no key; here it brings back a password that was
    // changed because it leaked.
    let f = init_git_project();
    let dir = f.dir.path();
    let leaked = commit_leaked_then_changed(dir, &f.id);

    // Copies the armor parser reads as the same file, but whose bytes no commit holds: the
    // check identifies a version by the age file inside the armor, not by the text.
    let mut trailing = leaked.clone();
    trailing.push(b'\n');
    let crlf = String::from_utf8(leaked.clone())
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    for copy in [trailing, crlf] {
        fs::write(vault_path(dir, ENV), &copy).unwrap();
        bf(dir, &f.id)
            .args(["get", "DB_PASSWORD"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("repeats an older version"));
    }

    // The exact old bytes, committed under an encoding rule: git stores them converted, so their
    // converted hash is one no other commit holds, while every checkout holds the old file.
    let vault = vault_path(dir, ENV);
    let relative = vault_rel(dir, ENV);
    fs::write(
        project(dir).root().join(".gitattributes"),
        format!("{relative} working-tree-encoding=CP037\n"),
    )
    .unwrap();
    fs::write(&vault, &leaked).unwrap();
    git_commit_all(dir, "an unrelated change");
    assert_eq!(fs::read(&vault).unwrap(), leaked);
    // While the rule applies, every command refuses, so no change is stored converted. Without
    // it, the history shows the repeat.
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("gitattributes rule"));
    git(project(dir).root(), &["rm", "-q", ".gitattributes"]);
    // Git trusts the vault file's stat data unless the file is as new as the index. Trusting it,
    // git reports no change, and the check for a file stored in another form refuses first;
    // this test is about the history. Writing the same bytes again makes the file newer, so git
    // reads it, reports the change, and the replay check is what refuses, on every run.
    fs::write(&vault, &leaked).unwrap();

    for args in [
        vec!["run", "--", "printenv", "DB_PASSWORD"],
        vec!["get", "DB_PASSWORD"],
        vec!["set", "NEW=1"],
    ] {
        bf(dir, &f.id)
            .args(&args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("repeats an older version"))
            .stdout(predicate::str::contains("leaked").not());
    }
    bf(dir, &f.id)
        .arg("verify")
        .assert()
        .failure()
        .stderr(predicate::str::contains("repeats an older version"));
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("repeats an older version"));

    // The commit that stored the old file converted holds no version, so it replaced the
    // newer one too: restoring that version is refused as well, and `rotate` is the repair.
    git(
        project(dir).root(),
        &["checkout", "-q", "HEAD~1", "--", &relative],
    );
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("a file that is no vault"));

    // `rotate` is the deliberate way to keep the older version, and it says what it re-signs.
    fs::write(&vault, &leaked).unwrap();
    bf(dir, &f.id)
        .arg("rotate")
        .assert()
        .success()
        .stderr(predicate::str::contains("repeats an older version"));
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("leaked"));
}

#[test]
fn a_copy_of_the_project_with_an_older_vault_is_refused() {
    // Regression: someone who can commit copies `.bitfort/` into a folder where bitfort runs,
    // with the vault from before a password changed. The copy's vault history starts with the
    // copy, so no commit there replaced that version: `get` in the folder printed the leaked
    // password, and `verify --strict` passed. While git tracks both, every command refuses in
    // both folders, and removing one is the repair.
    let f = init_git_project();
    let dir = f.dir.path();
    let leaked = commit_leaked_then_changed(dir, &f.id);
    let web = dir.join("web");
    copy_tree(&project(dir).root().join(".bitfort"), &web.join(".bitfort"));
    fs::write(vault_path(&web, ENV), leaked).unwrap();
    git_commit_all(dir, "a copy");

    for (at, args) in [
        (web.as_path(), vec!["get", "DB_PASSWORD"]),
        (&web, vec!["run", "--", "printenv", "DB_PASSWORD"]),
        (&web, vec!["verify", "--strict"]),
        (dir, vec!["get", "DB_PASSWORD"]),
    ] {
        bf(at, &f.id)
            .args(&args)
            .assert()
            .failure()
            .stdout(predicate::str::contains("leaked").not())
            .stderr(predicate::str::contains("same project id"));
    }

    git(project(dir).root(), &["rm", "-q", "-r", "web"]);
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
}

#[test]
fn the_copy_kept_after_its_original_is_removed_works() {
    // Two copies are refused while git tracks both, and removing either one is the repair.
    // Removing the original is a move of the project to the copy, not a deletion of its vault.
    let f = init_git_project();
    let dir = f.dir.path();
    commit_leaked_then_changed(dir, &f.id);
    let web = dir.join("web");
    copy_tree(&project(dir).root().join(".bitfort"), &web.join(".bitfort"));
    git_commit_all(dir, "a copy");
    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("same project id"));

    git(dir, &["rm", "-q", "-r", ".bitfort"]);
    git_commit_all(dir, "remove the original");
    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
    bf(&web, &f.id)
        .args(["verify", "--strict"])
        .assert()
        .success();
}

/// The project of `f` moved to `folder` and committed there, with `DB_PASSWORD` set, then
/// changed because it leaked. Returns the vault that holds the leaked value.
fn project_in_with_a_leak(f: &Fixture, folder: &str) -> Vec<u8> {
    let root = f.dir.path();
    fs::create_dir(root.join(folder)).unwrap();
    git(root, &["mv", ".bitfort", &format!("{folder}/.bitfort")]);
    git_commit_all(root, "move the project");
    commit_leaked_then_changed(&root.join(folder), &f.id)
}

#[test]
fn a_vault_put_back_in_the_commit_that_moves_the_project_is_refused() {
    // Regression: the vault's history was read at the project's own path only, and a commit
    // that moves the project folder starts that path's history. An older vault put back in the
    // same commit passed: `get` printed the leaked password and `verify --strict` passed.
    let f = init_git_project();
    let root = f.dir.path();
    let leaked = project_in_with_a_leak(&f, "app");
    let web = root.join("web");
    git(root, &["mv", "app", "web"]);
    fs::write(vault_path(&web, ENV), leaked).unwrap();
    git_commit_all(root, "move app to web");

    for args in [
        vec!["get", "DB_PASSWORD"],
        vec!["run", "--", "printenv", "DB_PASSWORD"],
        vec!["list"],
        vec!["export"],
        vec!["set", "NEW=1"],
        vec!["verify", "--strict"],
    ] {
        bf(&web, &f.id)
            .args(&args)
            .assert()
            .failure()
            .stdout(predicate::str::contains("leaked").not())
            .stderr(predicate::str::contains("repeats an older version"));
    }
    bf(&web, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("repeats an older version"));

    // The version the move undid passes at the new path, restored as the refusal says.
    let from = format!("app/.bitfort/environments/{ENV}/vault.enc");
    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "holds a newer one in another folder",
        ))
        .stderr(predicate::str::contains(format!(
            " cat-file blob '{}:{from}' > ",
            short_head_of(root, "HEAD~1")
        )));
    bf(&web, &f.id)
        .args(["--json", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("\"newer_at\":\"{from}\"")));
    let refused = bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    run_printed(&stderr, " cat-file blob ", &web);
    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
}

#[test]
fn a_submodule_put_in_place_of_the_project_with_an_older_vault_is_refused() {
    // Regression: the vault's history was read in the repository that holds the project only.
    // A commit that replaced the project folder with a submodule, whose repository holds the
    // older vault as its first version, started that history again: `get` in the submodule
    // printed the leaked password. The repository around it shows that a commit replaced it.
    let f = init_git_project();
    let root = f.dir.path();
    let leaked = project_in_with_a_leak(&f, "app");
    let app = root.join("app");
    let inner = tempfile::tempdir().unwrap();
    copy_tree(&app.join(".bitfort"), &inner.path().join(".bitfort"));
    fs::write(vault_path(inner.path(), ENV), leaked).unwrap();
    git(inner.path(), &["init", "-q"]);
    git_commit_all(inner.path(), "the project");
    git(root, &["rm", "-q", "-r", "app"]);
    git(
        root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            inner.path().to_str().unwrap(),
            "app",
        ],
    );
    git_commit_all(root, "app as a submodule");

    bf(&app, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains("repeats an older version"));
}

#[test]
fn a_project_folder_moved_as_it_was_passes() {
    // A move replaces no version: every command works at the new path, before and after the
    // next change.
    let f = init_git_project();
    let root = f.dir.path();
    project_in_with_a_leak(&f, "app");
    let web = root.join("web");
    git(root, &["mv", "app", "web"]);
    git_commit_all(root, "move app to web");

    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
    set_and_commit(&web, &f.id, "DB_PASSWORD=after-the-move");
    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("after-the-move"));
    bf(&web, &f.id)
        .args(["verify", "--strict"])
        .assert()
        .success();
}

/// The project of `f` committed in `folder` with git alone, as a pusher would, git keeping the
/// name as given: `DB_PASSWORD` set there, then changed because it leaked, then the folder moved
/// to `web/` with the older vault put back. The vaults are written at the root, so no command
/// runs in `folder`. Returns `web/`.
fn moved_out_of_with_an_older_vault(f: &Fixture, folder: &str) -> std::path::PathBuf {
    let root = f.dir.path();
    let versions: Vec<Vec<u8>> = ["leaked", "changed"]
        .iter()
        .map(|value| {
            bf(root, &f.id)
                .args(["set", &format!("DB_PASSWORD={value}"), "--yes"])
                .assert()
                .success();
            fs::read(vault_path(root, ENV)).unwrap()
        })
        .collect();
    let as_given = |args: &[&str]| {
        git(
            root,
            &[&["-c", "core.precomposeunicode=false"], args].concat(),
        );
    };
    let commit_all = |message: &str| {
        as_given(&["add", "-A"]);
        as_given(&["commit", "-q", "-m", message]);
    };
    fs::create_dir(root.join(folder)).unwrap();
    as_given(&["mv", ".bitfort", &format!("{folder}/.bitfort")]);
    for (version, message) in versions.iter().zip(["set the password", "change it"]) {
        fs::write(vault_path(&root.join(folder), ENV), version).unwrap();
        commit_all(message);
    }
    let web = root.join("web");
    as_given(&["mv", folder, "web"]);
    fs::write(vault_path(&web, ENV), &versions[0]).unwrap();
    commit_all("move the project to web");
    web
}

#[test]
fn a_vault_put_back_in_a_move_from_a_folder_with_a_newline_is_refused() {
    // Regression: the vault's history was read by path, and git cannot be asked about a path
    // with a newline in it by name, so the history in such a folder was not read: the older
    // vault put back as the project moves out of it was missed. Git reads it from the tree.
    let f = init_git_project();
    let root = f.dir.path();
    let web = moved_out_of_with_an_older_vault(&f, "x\ny");

    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains("repeats an older version"))
        // The path holds a control character, so no command names it.
        .stderr(predicate::str::contains(
            "Restore the newer one from git history.",
        ));

    let from = format!("HEAD~1:x\ny/.bitfort/environments/{ENV}/vault.enc");
    let newer = git_command(root)
        .args(["cat-file", "blob", &from])
        .output()
        .unwrap();
    assert!(newer.status.success(), "{newer:?}");
    fs::write(vault_path(&web, ENV), newer.stdout).unwrap();
    bf(&web, &f.id)
        .args(["verify", "--strict"])
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
}

#[test]
fn a_vault_put_back_in_a_move_from_a_decomposed_folder_name_is_refused() {
    // Regression: a commit made on Linux can hold a folder name decomposed (`e` and a combining
    // accent), and git on macOS composed the pathspec of that path, which then matched nothing:
    // the history there was not read, and the older vault put back as the project moves out of it
    // passed. The restore command it prints works there too.
    let f = init_git_project();
    let web = moved_out_of_with_an_older_vault(&f, "cafe\u{301}");

    let refused = bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains("repeats an older version"));
    let stderr = String::from_utf8_lossy(&refused.get_output().stderr).into_owned();
    run_printed(
        &stderr,
        " -c core.precomposeunicode=false cat-file blob ",
        &web,
    );
    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
}

#[test]
fn a_decoy_copy_of_the_rotated_vault_does_not_hide_the_rotation() {
    // Found in security review: a version counted as put back when an ancestor held it at any
    // path where a roster of the project was committed. A pusher who saw the rotated vault on a
    // pull request committed a copy of `keys.json` and of that vault in another folder, then
    // removed it; the rotation, squash-merged after, then replaced nothing, and the leaked
    // vault put back after it passed.
    let f = init_git_project();
    let dir = f.dir.path();
    let leaked = commit_leaked(dir, &f.id);
    let rotated = rotate_on_a_branch(dir, &f.id);

    let decoy = dir.join("decoy/.bitfort/environments").join(ENV);
    fs::create_dir_all(&decoy).unwrap();
    fs::copy(project(dir).roster_path(ENV), decoy.join("keys.json")).unwrap();
    fs::write(decoy.join("vault.enc"), rotated).unwrap();
    git_commit_all(dir, "a decoy");
    git(dir, &["rm", "-q", "-r", "decoy"]);
    git(dir, &["commit", "-q", "-m", "remove the decoy"]);
    squash_merge_rotate(dir);
    fs::write(vault_path(dir, ENV), leaked).unwrap();
    git_commit_all(dir, "put the leaked vault back");

    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains("repeats an older version"));
}

#[test]
fn a_rotated_vault_merged_first_from_another_line_does_not_hide_the_rotation() {
    // Found in the any-path work, reproduced with 0.2.2: a version that an ancestor held at the
    // vault's own path counted as put back, whatever line that ancestor was on. A pusher who saw
    // the rotated vault on a pull request committed it at that path on a branch that never held
    // the leaked vault (an orphan, or one forked before it) and merged that branch with `-s
    // ours`, which changes nothing on main. The rotation, squash-merged after it, then held a
    // version an ancestor held and replaced nothing, so the leaked vault put back passed `get`
    // and `verify --strict`. The merge left that line's copy of the rotated vault out, so the
    // rotation itself now reads as a version a merge replaced: it is refused as well, and
    // `rotate` is the repair.
    for orphan in [true, false] {
        let f = init_git_project();
        let dir = f.dir.path();
        let before_the_leak = short_head(dir);
        let leaked = commit_leaked(dir, &f.id);
        let rotated = rotate_on_a_branch(dir, &f.id);
        merge_a_decoy_with_ours(dir, &rotated, (!orphan).then_some(&before_the_leak));
        let rotation = squash_merge_rotate(dir);
        fs::write(vault_path(dir, ENV), leaked).unwrap();
        git_commit_all(dir, "put the leaked vault back");
        assert_refused_until_rotate(dir, &f.id, &rotation);
    }
}

#[test]
fn a_decoy_merged_while_the_vault_was_in_a_copy_folder_does_not_hide_the_rotation() {
    // Found in review of the test above: a pusher first moved the leaked vault into a copy of
    // the environment folder (`keys.json` and `vault.enc`, no `config.toml`), so the vault's
    // path held nothing when the decoy was merged with `-s ours`, then wrote the leaked vault
    // back at that path. The decoy's version counted as held before it, so the rotation
    // replaced nothing, and the leaked vault put back passed `get` and `verify --strict`. At the
    // rotation, the refusal named the leaked copy in the copy folder as the newer vault to
    // restore.
    let f = init_git_project();
    let dir = f.dir.path();
    let (vault, rel) = (vault_path(dir, ENV), vault_rel(dir, ENV));
    let leaked = commit_leaked(dir, &f.id);
    let rotated = rotate_on_a_branch(dir, &f.id);
    copy_tree(
        vault.parent().unwrap(),
        &dir.join("decoy").join(Path::new(&rel).parent().unwrap()),
    );
    git(dir, &["rm", "-q", &rel]);
    git_commit_all(dir, "copy the vault");
    merge_a_decoy_with_ours(dir, &rotated, None);
    fs::write(&vault, &leaked).unwrap();
    git_commit_all(dir, "write the vault back");
    let rotation = squash_merge_rotate(dir);
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(format!(
            "commit {rotation} replaced it"
        )))
        .stderr(predicate::str::contains("decoy").not());

    git(dir, &["rm", "-q", "-r", "decoy"]);
    fs::write(&vault, &leaked).unwrap();
    git_commit_all(dir, "put the leaked vault back");
    assert_refused_until_rotate(dir, &f.id, &rotation);
}

#[test]
fn a_committed_link_to_stdin_leaves_the_input_of_run_alone() {
    // Found in review: a copy's `config.toml` committed as a link to `/dev/fd/0` passed as a
    // regular file on macOS, where that names the file stdin comes from, and the copy check read
    // it: `bitfort run -- cat < file` printed nothing. A link is followed only to a file in the
    // work tree now.
    let f = init_git_project();
    let dir = f.dir.path();
    let copy = dir.join("x/.bitfort");
    fs::create_dir_all(&copy).unwrap();
    std::os::unix::fs::symlink("/dev/fd/0", copy.join("config.toml")).unwrap();
    git_commit_all(dir, "a link to stdin");
    let outside = tempfile::tempdir().unwrap();
    let input = outside.path().join("input.txt");
    fs::write(&input, "the input\n").unwrap();

    let out = raw_bf(dir, &f.id)
        .args(["run", "--", "cat"])
        .stdin(fs::File::open(&input).unwrap())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "the input\n");
}

#[test]
fn a_vault_that_is_a_link_to_a_pipe_is_refused_without_reading_it() {
    // Found while fixing the replay check for 0.2.1, older than it: a read follows a link, so a
    // `vault.enc` committed as a link to a pipe (or to `/dev/zero`) made every command that reads
    // the vault wait forever, for everyone who pulled it.
    let f = init_git_project();
    let dir = f.dir.path();
    let outside = tempfile::tempdir().unwrap();
    let pipe = outside.path().join("pipe");
    mkfifo(&pipe);
    let vault = vault_path(dir, ENV);
    fs::remove_file(&vault).unwrap();
    std::os::unix::fs::symlink(&pipe, &vault).unwrap();
    git_commit_all(dir, "vault.enc is a link");

    bf(dir, &f.id)
        .args(["get", "API_KEY"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .failure()
        .stderr(predicate::str::contains("is a symbolic link"));
}

/// Found with the released 0.2.0: the replay check ran only on a vault it could decrypt, so
/// `verify --strict` with no identity, a CI gate's usual state, or with one the vault is not
/// addressed to, passed an older vault put back, and `status` said all was set. The version is
/// the hash of the age file and needs no key.
#[test]
fn a_vault_put_back_is_refused_without_a_key_that_opens_it() {
    let f = init_git_project();
    let dir = f.dir.path();
    let leaked = commit_leaked_then_changed(dir, &f.id);
    fs::write(vault_path(dir, ENV), &leaked).unwrap();
    git_commit_all(dir, "put the leaked vault back");
    let refused = |verify: assert_cmd::assert::Assert, status: assert_cmd::assert::Assert| {
        verify
            .failure()
            .stderr(predicate::str::contains("repeats an older version"));
        status
            .success()
            .stdout(predicate::str::contains("repeats an older version"))
            .stdout(predicate::str::contains("all set").not());
    };

    let stranger = Identity::generate().unwrap();
    refused(
        bf(dir, &stranger).args(["verify", "--strict"]).assert(),
        bf(dir, &stranger).arg("status").assert(),
    );
    // No identity at all, with the keychain denied so that no identity loads from it.
    #[cfg(target_os = "macos")]
    refused(
        without_identity(dir, &["verify", "--strict"]),
        without_identity(dir, &["status"]),
    );
}

#[test]
fn resolve_refuses_a_side_that_repeats_an_older_version() {
    // `resolve` re-signs the merge at the current version, so a side that repeats an older
    // version, merged, would be trusted by every later read: `get` would print the password
    // that had been changed. Each side gets the replay check the file on disk gets.
    let f = init_git_project();
    let dir = f.dir.path();
    git(dir, &["branch", "-M", "main"]);
    let leaked = commit_leaked_then_changed(dir, &f.id);
    git(dir, &["branch", "attacker"]);
    git(dir, &["checkout", "-q", "attacker"]);
    fs::write(vault_path(dir, ENV), leaked).unwrap();
    git_commit_all(dir, "restore the vault");
    git(dir, &["checkout", "-q", "main"]);
    bf(dir, &f.id).args(["set", "KEY2=v"]).assert().success();
    git_commit_all(dir, "add a key");

    // A merge: the replayed side is theirs.
    assert!(!git_try(dir, &["merge", "--no-edit", "attacker"]));
    bf(dir, &f.id)
        .arg("resolve")
        .assert()
        .failure()
        .stderr(predicate::str::contains("their side"))
        .stderr(predicate::str::contains("repeats an older version"));
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .stdout(predicate::str::contains("leaked").not());
    git(dir, &["merge", "--abort"]);

    // A rebase onto the branch (what `git pull --rebase` does): the replayed side is ours.
    assert!(!git_try(dir, &["rebase", "attacker"]));
    bf(dir, &f.id)
        .arg("resolve")
        .assert()
        .failure()
        .stderr(predicate::str::contains("our side"))
        .stderr(predicate::str::contains("repeats an older version"));
    git(dir, &["rebase", "--abort"]);
}

/// Commits a vault whose `DB_PASSWORD` is `leaked`, then one that changes it. Returns the first
/// one's payload encrypted again, which no commit holds, and the second one's commit.
fn commit_changed_and_encrypt_leaked_again(dir: &Path, id: &Identity) -> (String, String) {
    let roster = project(dir).load_roster(ENV).unwrap();
    let (leaked, again) = encrypted_twice([&roster; 2], id, &[("DB_PASSWORD", "leaked")]);
    fs::write(vault_path(dir, ENV), leaked).unwrap();
    git_commit_all(dir, "the leaked password");
    set_and_commit(dir, id, "DB_PASSWORD=changed");
    (again, short_head(dir))
}

#[test]
fn an_older_vault_encrypted_again_is_refused() {
    // Someone who can open the vault, a read-only agent included, decrypts the vault of an older
    // commit and encrypts it to the same recipients: a new file with a member's signature on the
    // values from before the change. `get` printed the leaked password and `verify --strict`
    // passed.
    let f = init_git_project();
    let dir = f.dir.path();
    let (again, changed) = commit_changed_and_encrypt_leaked_again(dir, &f.id);
    let refused = format!("repeats an older version, encrypted again: commit {changed} holds");
    let assert_refused = || {
        for args in [
            vec!["run", "--", "printenv", "DB_PASSWORD"],
            vec!["get", "DB_PASSWORD"],
            vec!["set", "NEW=1"],
        ] {
            bf(dir, &f.id)
                .args(&args)
                .assert()
                .failure()
                .stdout(predicate::str::contains("leaked").not())
                .stderr(predicate::str::contains(&refused))
                .stderr(predicate::str::contains(format!(
                    "try  git checkout {changed} -- "
                )));
        }
        bf(dir, &f.id)
            .args(["verify", "--strict"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "repeats an older version, encrypted again - commit {changed} holds a newer one"
            )));
        bf(dir, &f.id)
            .arg("status")
            .assert()
            .stdout(predicate::str::contains("someone encrypted again"));
        let out = bf(dir, &f.id).args(["--json", "verify"]).output().unwrap();
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(json["vault"]["reason"], "replayed");
        assert_eq!(json["vault"]["encrypted_again"], true);
    };
    // In the work tree, and then committed, where the second read finds the comparison kept.
    fs::write(vault_path(dir, ENV), again).unwrap();
    assert_refused();
    git_commit_all(dir, "the leaked vault, encrypted again");
    assert_refused();

    // The way out that the refusal gives. With an identity the restored vault is read at once.
    // Without one, the replayed file counts as a newer version until `rotate` signs a new one.
    git(dir, &["checkout", &changed, "--", &vault_rel(dir, ENV)]);
    let reads_changed = || {
        bf(dir, &f.id)
            .args(["get", "DB_PASSWORD"])
            .assert()
            .success()
            .stdout(predicate::str::contains("changed"));
    };
    reads_changed();
    let stranger = Identity::generate().unwrap();
    bf(dir, &stranger)
        .arg("verify")
        .assert()
        .failure()
        .stderr(predicate::str::contains("repeats an older version - "));
    bf(dir, &f.id).arg("rotate").assert().success();
    git_commit_all(dir, "restore the vault");
    reads_changed();
    bf(dir, &stranger).arg("verify").assert().success();
}

#[test]
fn a_vault_of_an_older_roster_does_not_hide_an_older_vault_encrypted_again() {
    // The roster version a vault names cannot end the read of the history: whoever commits the
    // replayed vault chooses what is committed before it.
    let f = init_git_project();
    let dir = f.dir.path();
    let before_bob = fs::read(vault_path(dir, ENV)).unwrap();
    project_with_bob(&f);
    git_commit_all(dir, "add bob");
    let (again, changed) = commit_changed_and_encrypt_leaked_again(dir, &f.id);
    fs::write(vault_path(dir, ENV), before_bob).unwrap();
    git_commit_all(dir, "a vault of roster v1");
    fs::write(vault_path(dir, ENV), again).unwrap();
    git_commit_all(dir, "the leaked vault, encrypted again");

    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains(format!(
            "encrypted again: commit {changed} holds"
        )));
}

#[test]
fn rotate_keeps_an_older_vault_encrypted_again_with_a_warning() {
    let f = init_git_project();
    let dir = f.dir.path();
    let (again, _) = commit_changed_and_encrypt_leaked_again(dir, &f.id);
    fs::write(vault_path(dir, ENV), again).unwrap();
    bf(dir, &f.id)
        .arg("rotate")
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "repeats an older version, encrypted again",
        ));
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("leaked"));
}

#[test]
fn a_member_may_sign_older_values_again() {
    // In the second of the first `set` too: each vault is dated after the one it was changed from.
    let f = init_git_project();
    let dir = f.dir.path();
    commit_leaked_then_changed(dir, &f.id);
    set_and_commit(dir, &f.id, "DB_PASSWORD=leaked");
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("leaked"));
}

#[test]
fn a_read_that_opens_no_vault_says_what_it_did_not_check() {
    let f = init_git_project();
    let dir = f.dir.path();
    let (again, _) = commit_changed_and_encrypt_leaked_again(dir, &f.id);
    fs::write(vault_path(dir, ENV), again).unwrap();
    git_commit_all(dir, "the leaked vault, encrypted again");
    let not_checked = "; not checked for an older vault encrypted again";

    let stranger = Identity::generate().unwrap();
    bf(dir, &stranger)
        .args(["verify", "--strict"])
        .assert()
        .success()
        .stdout(predicate::str::contains(not_checked));
    let json = json_ok(bf(dir, &stranger).args(["--json", "verify"]).assert());
    assert_eq!(json["vault"]["encrypted_again_checked"], false);
    #[cfg(target_os = "macos")]
    without_identity(dir, &["verify", "--strict"])
        .success()
        .stdout(predicate::str::contains(not_checked));
}

#[test]
fn resolve_refuses_a_side_that_is_an_older_vault_encrypted_again() {
    let f = init_git_project();
    let dir = f.dir.path();
    git(dir, &["branch", "-M", "main"]);
    let (again, _) = commit_changed_and_encrypt_leaked_again(dir, &f.id);
    git(dir, &["checkout", "-q", "-b", "attacker"]);
    fs::write(vault_path(dir, ENV), again).unwrap();
    git_commit_all(dir, "the leaked vault, encrypted again");
    git(dir, &["checkout", "-q", "main"]);
    set_and_commit(dir, &f.id, "KEY2=v");

    assert!(!git_try(dir, &["merge", "--no-edit", "attacker"]));
    bf(dir, &f.id)
        .arg("resolve")
        .assert()
        .failure()
        .stderr(predicate::str::contains("their side"))
        .stderr(predicate::str::contains("encrypted again"));
}

#[test]
fn a_newer_vault_where_the_project_is_now_is_restored_with_a_checkout() {
    // The history is read at every path the project was in, its own path first: a newer
    // version where the project is now is restored with `git checkout`, not named as one in
    // another folder, though the paths it was in before (`.bitfort/` and `app/`) sort first.
    let f = init_git_project();
    let root = f.dir.path();
    fs::create_dir(root.join("app")).unwrap();
    git(root, &["mv", ".bitfort", "app/.bitfort"]);
    git_commit_all(root, "move the project to app");
    git(root, &["mv", "app", "web"]);
    git_commit_all(root, "move app to web");
    let web = root.join("web");
    let leaked = commit_leaked_then_changed(&web, &f.id);
    fs::write(vault_path(&web, ENV), leaked).unwrap();
    git_commit_all(root, "put the leaked vault back");

    bf(&web, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains("repeats an older version"))
        .stderr(predicate::str::contains("Restore the newer one with `git "))
        .stderr(predicate::str::contains("another folder").not());
}

#[test]
fn resolve_reads_the_history_of_the_commit_being_merged() {
    // Only the branch being merged holds the change that replaced its side: the branch changed
    // the password and then put the older vault back. The current branch never held either
    // version, so its history alone shows nothing replaced.
    let f = init_git_project();
    let dir = f.dir.path();
    git(dir, &["branch", "-M", "main"]);
    git(dir, &["checkout", "-q", "-b", "feature"]);
    let leaked = commit_leaked_then_changed(dir, &f.id);
    fs::write(vault_path(dir, ENV), leaked).unwrap();
    git_commit_all(dir, "put the leaked vault back");
    git(dir, &["checkout", "-q", "main"]);
    bf(dir, &f.id).args(["set", "KEY2=v"]).assert().success();
    git_commit_all(dir, "add a key");

    assert!(!git_try(dir, &["merge", "--no-edit", "feature"]));
    bf(dir, &f.id)
        .arg("resolve")
        .assert()
        .failure()
        .stderr(predicate::str::contains("their side"))
        .stderr(predicate::str::contains("repeats an older version"));
}

#[test]
fn resolve_still_merges_two_sides_that_hold_new_versions() {
    // The refusal is about a repeated version, not about a conflict: two branches that each
    // set a value hold bytes no commit held, and merge as before.
    let f = init_git_project();
    let dir = f.dir.path();
    git(dir, &["branch", "-M", "main"]);
    commit_leaked_then_changed(dir, &f.id);
    git(dir, &["branch", "feature"]);
    bf(dir, &f.id).args(["set", "MAIN_K=m"]).assert().success();
    git_commit_all(dir, "main edit");
    git(dir, &["checkout", "-q", "feature"]);
    bf(dir, &f.id).args(["set", "FEAT_K=f"]).assert().success();
    git_commit_all(dir, "feature edit");
    git(dir, &["checkout", "-q", "main"]);
    assert!(!git_try(dir, &["merge", "--no-edit", "feature"]));
    bf(dir, &f.id).arg("resolve").assert().success();
    bf(dir, &f.id)
        .args(["get", "FEAT_K"])
        .assert()
        .success()
        .stdout(predicate::str::contains("f"));
}

/// Whether the disk under the temp dir treats `a` and `A` as one name, as macOS does by default.
#[cfg(target_os = "macos")]
fn case_insensitive_disk(dir: &std::path::Path) -> bool {
    fs::write(dir.join("case-probe"), "").unwrap();
    let same = dir.join("CASE-PROBE").exists();
    fs::remove_file(dir.join("case-probe")).unwrap();
    same
}

#[cfg(target_os = "macos")]
#[test]
fn a_vault_tracked_under_another_case_is_refused() {
    // A commit that renames `vault.enc` to `VAULT.ENC` leaves the index with that spelling on a
    // case-insensitive disk, so every later commit records the vault there. History is read at
    // the spelling bitfort asks for, which holds none of them, so every command refuses. The check
    // of the names below `.bitfort` reports it; a case difference in a folder above is the
    // vault's own check (`a_project_folder_renamed_by_case_is_refused`).
    let f = init_git_project();
    let dir = f.dir.path();
    if !case_insensitive_disk(dir) {
        return;
    }
    commit_leaked_then_changed(dir, &f.id);
    let lower = vault_rel(dir, ENV);
    let upper = lower.replace("vault.enc", "VAULT.ENC");
    git(dir, &["mv", &lower, &upper]);
    git(dir, &["commit", "-q", "-m", "rename"]);

    for args in [
        vec!["get", "DB_PASSWORD"],
        vec!["set", "NEW=1"],
        vec!["verify"],
    ] {
        bf(dir, &f.id)
            .args(&args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("VAULT.ENC"))
            .stderr(predicate::str::contains("a file of another name on disk"));
    }

    // Renamed back, the spelling is no longer the problem. The rename commit deleted the file
    // at the name history is read at, so the vault now repeats a version that commit replaced:
    // `rotate` is the repair, and reads work after it.
    git(dir, &["mv", &upper, &lower]);
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("git mv").not())
        .stderr(predicate::str::contains("repeats an older version"));
    bf(dir, &f.id).arg("rotate").assert().success();
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));
}

#[cfg(target_os = "macos")]
#[test]
fn a_project_folder_renamed_by_case_is_refused() {
    // A commit that renames the project folder `App` to `app` leaves the index with that
    // spelling, while the folder is still opened as `App`: the refusal covers a case difference
    // in any component of the path, not only in the last four.
    let f = init_project();
    let root = f.dir.path().canonicalize().unwrap();
    if !case_insensitive_disk(&root) {
        return;
    }
    let app = root.join("App");
    fs::create_dir(&app).unwrap();
    bf(&app, &f.id).arg("init").assert().success();
    git(&root, &["init", "-q"]);
    git_commit_all(&root, "init");
    let leaked = commit_leaked_then_changed(&app, &f.id);

    // The attacker, in a clone, renames the folder by case and puts the older vault back. The
    // victim has an untracked file in `App`, so the pull leaves the folder named `App`.
    let upstream = tempfile::tempdir().unwrap();
    let clone = upstream.path().join("clone");
    git(&root, &["clone", "-q", ".", clone.to_str().unwrap()]);
    git(&clone, &["mv", "App", "app-tmp"]);
    git(&clone, &["mv", "app-tmp", "app"]);
    fs::write(vault_path(&clone.join("app"), ENV), leaked).unwrap();
    git_commit_all(&clone, "rename");
    fs::create_dir(app.join("node_modules")).unwrap();
    fs::write(app.join("node_modules/m.js"), "x").unwrap();
    fs::write(root.join(".gitignore"), "node_modules\n").unwrap();
    git_commit_all(&root, "ignore");
    git(
        &root,
        &[
            "pull",
            "-q",
            "--no-rebase",
            "--no-edit",
            clone.to_str().unwrap(),
            "HEAD",
        ],
    );
    let tracked = git_command(&root).arg("ls-files").output().unwrap();
    assert!(root.join("App").exists());
    assert!(String::from_utf8_lossy(&tracked.stdout).contains("app/.bitfort"));
    bf(&app, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains(" mv -- "));
}

#[cfg(target_os = "macos")]
#[test]
fn a_replayed_vault_is_refused_in_a_folder_with_a_decomposed_name() {
    // The project folder's name is stored decomposed (an `e` and a combining accent). Git
    // composes its arguments but not what `cat-file --batch` reads from stdin, so history is
    // read at the path as git spells it.
    let f = init_project();
    let root = f.dir.path().canonicalize().unwrap();
    let folder = root.join("cafe\u{301}");
    fs::create_dir(&folder).unwrap();
    bf(&folder, &f.id).arg("init").assert().success();
    git(&root, &["init", "-q"]);
    git_commit_all(&root, "init");
    let leaked = commit_leaked_then_changed(&folder, &f.id);
    fs::write(vault_path(&folder, ENV), leaked).unwrap();
    bf(&folder, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("repeats an older version"));
}

#[test]
fn a_vault_stored_converted_replaces_the_version_before_it() {
    // A `.gitattributes` rule that arrives between `bitfort set` and `git commit -a` makes git
    // store the new vault converted, so that commit holds no version of it. It replaces the
    // version before it, as a deletion does: after the rule is removed, the older vault put
    // back is refused instead of read.
    let f = init_git_project();
    let dir = f.dir.path();
    let leaked = commit_leaked(dir, &f.id);
    bf(dir, &f.id)
        .args(["set", "DB_PASSWORD=changed", "--yes"])
        .assert()
        .success();
    let root = project(dir).root().to_path_buf();
    fs::write(
        root.join(".gitattributes"),
        format!("{} working-tree-encoding=CP037\n", vault_rel(dir, ENV)),
    )
    .unwrap();
    git_commit_all(dir, "pull the rule and commit everything");
    git(&root, &["rm", "-q", ".gitattributes"]);
    git(&root, &["commit", "-q", "-m", "remove the rule"]);
    fs::write(vault_path(dir, ENV), leaked).unwrap();

    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leaked").not())
        .stderr(predicate::str::contains("repeats an older version"))
        .stderr(predicate::str::contains("git checkout").not());
    bf(dir, &f.id).arg("rotate").assert().success();
    bf(dir, &f.id)
        .args(["get", "DB_PASSWORD"])
        .assert()
        .success()
        .stdout(predicate::str::contains("leaked"));
}

#[test]
fn verify_passes_on_a_healthy_vault_and_fails_on_a_forged_one() {
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=real"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .arg("verify")
        .assert()
        .success()
        .stdout(predicate::str::contains("signed by"));

    let mallory = Identity::generate().unwrap();
    forge_vault(f.dir.path(), ENV, &mallory, &[("API_KEY", "attacker")]);
    bf(f.dir.path(), &f.id)
        .arg("verify")
        .assert()
        .failure()
        .stderr(predicate::str::contains("not in roster v"));
}

#[test]
fn a_member_cannot_remove_themselves() {
    // The re-encrypted vault must be signed by a member of the roster it is written for, and
    // a departing maintainer is not one. Refuse with the fix rather than failing at the write.
    let f = init_git_project();
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", "--maintainer", &invite_for(&bob, "bob")])
        .assert()
        .success();

    bf(f.dir.path(), &bob)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot remove themselves"));

    // Another maintainer can, and the vault stays readable afterwards.
    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id).arg("list").assert().success();
}

/// Build the state a crash inside a `member rm` leaves behind: `keys.json` at v3 without bob,
/// while `vault.enc` is still the v2 file he can read. An amendment publishes the roster
/// before the vault, so this is the only split a crash can produce. Returns bob's identity.
fn interrupted_removal(f: &Fixture) -> Identity {
    let (bob, vault_v2) = project_with_bob(f);

    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    // Roll only the vault back, the way a crash between the two renames would.
    fs::write(vault_path(f.dir.path(), ENV), vault_v2).unwrap();
    bob
}

/// The same crash, with the departing member as the last writer of the vault: bob runs `set`,
/// so the stale `vault.enc` carries *his* signature, and the new `keys.json` no longer lists
/// him. Returns bob's identity.
fn interrupted_removal_of_the_last_writer(f: &Fixture) -> Identity {
    let (bob, _) = project_with_bob(f);
    bf(f.dir.path(), &bob)
        .args(["set", "API_KEY=bob-wrote-this", "--yes"])
        .assert()
        .success();
    let bob_vault = fs::read_to_string(vault_path(f.dir.path(), ENV)).unwrap();

    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    fs::write(vault_path(f.dir.path(), ENV), bob_vault).unwrap();
    bob
}

/// Build the opposite split, which no write path produces: `keys.json` rolled back to the v2
/// that still lists bob, while the vault is the v3 written without him. Returns bob's
/// identity.
fn rolled_back_roster(f: &Fixture) -> Identity {
    let (bob, _) = project_with_bob(f);

    let project = project(f.dir.path());
    let roster_v2 = fs::read_to_string(project.roster_path(ENV)).unwrap();
    let chain_v2 = fs::read_to_string(project.chain_path(ENV)).unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    fs::write(project.roster_path(ENV), roster_v2).unwrap();
    fs::write(project.chain_path(ENV), chain_v2).unwrap();
    bob
}

#[test]
fn resolve_refuses_a_hand_written_conflict() {
    // `resolve` re-signs its output at the current version, so it is the laundering path
    // around every other refusal: an attacker who cannot overwrite `vault.enc` outright
    // writes it as a synthetic conflict whose other side is the pre-revocation file.
    //
    // The markers are no longer an input. A merge is resolved from what git recorded for the
    // path, so a file git has no unmerged entry for is refused before anything is decrypted,
    // and the attacker cannot choose either side or the ancestor.
    let f = init_git_project();
    let (_bob, pre_removal) = project_with_bob(&f);
    let path = vault_path(f.dir.path(), ENV);

    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=rotated-after-bob-left", "--yes"])
        .assert()
        .success();
    let current = fs::read_to_string(&path).unwrap();

    fs::write(
        &path,
        format!("<<<<<<< HEAD\n{current}=======\n{pre_removal}>>>>>>> attacker\n"),
    )
    .unwrap();

    bf(f.dir.path(), &f.id)
        .args(["resolve", "--theirs"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("git has no conflict for it")
                .and(predicate::str::contains("git checkout --merge")),
        );
}

#[test]
fn resolve_refuses_a_merged_side_from_another_roster_version() {
    // The same laundering attempt through a real merge, which is the one shape `resolve` will
    // still act on: a branch restores the pre-revocation vault and merges it back. Git records
    // both sides, so the sides are genuine - and the drift check is what refuses this one,
    // because that side was written for the roster that still listed bob.
    let f = init_git_project();
    let (_bob, pre_removal) = project_with_bob(&f);
    let path = vault_path(f.dir.path(), ENV);

    bf(f.dir.path(), &f.id)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    git(f.dir.path(), &["branch", "-M", "main"]);
    git_commit_all(f.dir.path(), "remove bob");

    // The branch puts the old vault back, touching nothing else - so only `vault.enc`
    // conflicts and the roster still verifies.
    git(f.dir.path(), &["checkout", "-q", "-b", "attacker"]);
    fs::write(&path, &pre_removal).unwrap();
    git_commit_all(f.dir.path(), "restore the old vault");

    git(f.dir.path(), &["checkout", "-q", "main"]);
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=rotated-after-bob-left", "--yes"])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "rotate the value");
    assert!(
        !git_try(f.dir.path(), &["merge", "--no-edit", "attacker"]),
        "the vault edits should have conflicted"
    );

    bf(f.dir.path(), &f.id)
        .args(["resolve", "--theirs"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("written for roster v"));
}

#[test]
fn an_interrupted_removal_is_repaired_by_rotate_and_keeps_the_member_out() {
    // The crash window the write order chooses: `keys.json` is already v3 without bob, and
    // `vault.enc` is still the v2 he can decrypt. Every read refuses it rather than serving a
    // vault written for a roster that is not the current one, and `rotate` - which the refusal
    // names - re-encrypts to the roster on disk, completing the removal.
    let f = init_git_project();
    let bob = interrupted_removal(&f);

    for args in [
        vec!["run", "--", "printenv", "API_KEY"],
        vec!["get", "API_KEY"],
        vec!["list"],
        vec!["set", "NEW=1"],
    ] {
        bf(f.dir.path(), &f.id)
            .args(&args)
            .assert()
            .failure()
            .stderr(predicate::str::contains("bitfort rotate"));
    }

    bf(f.dir.path(), &f.id).arg("rotate").assert().success();
    bf(f.dir.path(), &f.id).arg("list").assert().success();
    bf(f.dir.path(), &bob).arg("list").assert().failure();
}

#[test]
fn an_interrupted_removal_is_repaired_even_when_the_departing_member_wrote_the_vault() {
    // The sharp edge of publishing the roster before the vault: the stale file can be signed by
    // the very member the change removed. Authenticating it against the current roster would
    // call bob's authentic vault a forgery, and `rotate` - which has to read it to re-sign it -
    // would fail with the rest, leaving no repair at all. It is checked against the roster it
    // names instead, so the repair still runs and bob still loses access.
    let f = init_git_project();
    let bob = interrupted_removal_of_the_last_writer(&f);

    bf(f.dir.path(), &f.id)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("bitfort rotate"))
        .stderr(predicate::str::contains("not in roster v").not());

    bf(f.dir.path(), &f.id)
        .arg("rotate")
        .assert()
        .success()
        .stderr(predicate::str::contains("written by 'bob'"));

    bf(f.dir.path(), &f.id)
        .args(["get", "API_KEY"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob-wrote-this"));
    bf(f.dir.path(), &bob).arg("list").assert().failure();
}

#[test]
fn a_roster_older_than_the_vault_is_refused_by_every_command() {
    // `keys.json` rolled back to a version the vault has already moved past. No write path
    // produces this, so it is a rollback or a partial checkout, and the vault stamped for the
    // newer roster is the only local evidence of it - the git ceiling cannot see a downgrade
    // outside a repository or in a shallow clone. Reads refuse rather than serve values against
    // a roster that still lists a member the newer one removed, and every re-encryption refuses
    // too. `rotate` is no escape: it re-encrypts to the roster on disk.
    let f = init_git_project();
    let bob = rolled_back_roster(&f);

    let carol = Identity::generate().unwrap();
    for args in [
        vec!["run", "--", "printenv", "API_KEY"],
        vec!["get", "API_KEY"],
        vec!["list"],
        vec!["set", "NEW=1"],
        vec!["unset", "API_KEY", "--yes"],
        vec!["rotate"],
        vec!["member", "rm", "bob", "--yes"],
        vec!["member", "add", &invite_for(&carol, "carol")],
    ] {
        bf(f.dir.path(), &f.id)
            .args(&args)
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "keys.json is older than the vault",
            ));
    }

    // The gate CI runs must see it too, not only the commands.
    bf(f.dir.path(), &f.id).arg("verify").assert().failure();

    // Bob stays out throughout: nothing re-encrypted to the roster that still lists him.
    bf(f.dir.path(), &bob).arg("list").assert().failure();
}

#[test]
fn verify_fails_on_a_missing_vault_instead_of_blaming_the_identity() {
    let f = init_git_project();
    fs::remove_file(vault_path(f.dir.path(), ENV)).unwrap();

    bf(f.dir.path(), &f.id)
        .args(["verify", "--strict"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("vault.enc"))
        .stdout(predicate::str::contains("not checked").not());
}

#[test]
fn a_normal_vault_still_reads_after_a_membership_change() {
    // The other half of the guarantee: adding a member re-signs the vault for the new
    // roster, so both the old and the new member read it with no warning.
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=real"])
        .assert()
        .success();

    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();

    for id in [&f.id, &bob] {
        bf(f.dir.path(), id)
            .args(["run", "--", "printenv", "API_KEY"])
            .assert()
            .success()
            .stdout(predicate::str::contains("real"))
            .stderr(predicate::str::contains("did not finish").not());
    }
}

#[test]
fn a_merge_rule_on_a_signed_file_is_refused_wherever_it_is() {
    // Each file that git reads rules from, and each signed file. No merge is open, so the repair
    // is a commit. A rule that hides the diff only is accepted.
    let f = init_git_project();
    let dir = f.dir.path();
    let verify = || bf(dir, &f.id).args(["verify", "--strict"]).assert();
    fs::create_dir_all(dir.join(".git/info")).unwrap();
    for (file, pattern) in [
        (".gitattributes", "*"),
        (".gitattributes", ".bitfort/environments/*/keys.json"),
        (".bitfort/.gitattributes", "vault.enc"),
        (
            ".bitfort/environments/development/.gitattributes",
            "chain.json",
        ),
        (".git/info/attributes", "vault.enc"),
    ] {
        let rule = dir.join(file);
        fs::write(&rule, format!("{pattern} binary\n")).unwrap();
        verify().failure().stderr(
            predicate::str::contains("FAILED: a Git attributes rule gives .bitfort/environments/")
                .and(predicate::str::contains("Remove the rule, then commit.")),
        );
        fs::write(&rule, format!("{pattern} -diff\n")).unwrap();
        verify().success();
        fs::remove_file(&rule).unwrap();
    }
}

#[test]
fn a_gitattributes_rule_that_converts_the_signed_files_is_refused() {
    // A rule committed before a maintainer's next change has git store that change converted,
    // where history no longer shows it as a roster, so the older file it replaced could be put
    // back past the rollback check. Every command refuses while such a rule applies to the
    // signed files, so no change is written under it.
    let f = init_git_project();
    let dir = f.dir.path();
    bf(dir, &f.id).args(["set", "API_KEY=v"]).assert().success();
    let invite = invite_for(&Identity::generate().unwrap(), "carol");
    for rule in ["working-tree-encoding=CP037", "filter=lfs", "ident"] {
        fs::write(dir.join(".gitattributes"), format!(".bitfort/** {rule}\n")).unwrap();
        for args in [
            vec!["set", "API_KEY=w", "--yes"],
            vec!["get", "API_KEY"],
            vec!["member", "add", &invite],
        ] {
            bf(dir, &f.id).args(&args).assert().failure().stderr(
                predicate::str::contains("gitattributes rule")
                    .and(predicate::str::contains(
                        "x a Git attributes rule applies to the signed files of 'development'; \
                             refusing to",
                    ))
                    .and(predicate::str::contains("roster verification failed").not()),
            );
        }
    }
    fs::remove_file(dir.join(".gitattributes")).unwrap();
    bf(dir, &f.id).args(["get", "API_KEY"]).assert().success();
}

/// Regression: one branch moved the project folder and set a secret, the other rotated one. Git
/// stopped at the old path only, so `get` gave the value from before the rotation, and `resolve`
/// found nothing to resolve.
#[test]
fn a_merge_that_stopped_on_the_vault_in_the_old_folder_is_refused() {
    a_vault_stops_in_the_old_folder("merge", "moved", "main", "--theirs");
}

/// Regression: the message told the person to move the folder on the branch that had moved it, and
/// said that `git rm` gives up the changes of the other branch, which were their own.
#[test]
fn a_merge_of_a_branch_that_moved_the_folder_names_the_right_way_out() {
    a_vault_stops_in_the_old_folder("merge", "main", "moved", "--ours");
}

/// Regression: the steps ended in another rebase, which replays the older commit of the vault first
/// and stops in the same place again.
#[test]
fn a_rebase_that_stopped_on_the_vault_in_the_old_folder_names_a_merge() {
    a_vault_stops_in_the_old_folder("rebase", "main", "moved", "--ours");
}

/// `git <join> <other>` on `current`, where `moved` moved the folder and `main` rotated `K`. Then
/// the steps that the message gives, up to `resolve`, which finds the rotation on the side `rotated`.
fn a_vault_stops_in_the_old_folder(join: &str, current: &str, other: &str, rotated: &str) {
    let f = init_git_project();
    let dir = f.dir.path();
    let set = |at: &std::path::Path, secret: &str| {
        bf(at, &f.id)
            .args(["--yes", "set", secret])
            .assert()
            .success();
    };
    git(dir, &["branch", "-M", "main"]);
    set(dir, "K=leaked");
    git_commit_all(dir, "leaked");
    let sub = dir.join("sub");
    let move_folder = || {
        std::fs::create_dir_all(&sub).unwrap();
        git(dir, &["mv", ".bitfort", "sub/.bitfort"]);
    };
    git(dir, &["checkout", "-q", "-b", "moved"]);
    move_folder();
    set(&sub, "OTHER=v");
    git_commit_all(dir, "move the project");
    git(dir, &["checkout", "-q", "main"]);
    set(dir, "K=rotated");
    git_commit_all(dir, "rotate K");

    git(dir, &["checkout", "-q", current]);
    assert!(!git_try(dir, &[join, other]));
    for args in [&["get", "K"][..], &["set", "NEW=v"], &["resolve"]] {
        bf(&sub, &f.id)
            .args(args)
            .assert()
            .failure()
            .stdout("")
            .stderr(
                predicate::str::contains("\".bitfort/environments/development/vault.enc\"")
                    .and(predicate::str::contains(format!(" {join} --abort")))
                    .and(predicate::str::contains("`git merge`, not with a rebase"))
                    .and(predicate::str::contains(
                        "on the branch that did not move it",
                    ))
                    .and(predicate::str::contains(
                        "the changes made at the old path are then lost",
                    )),
            );
    }
    bf(&sub, &f.id)
        .arg("verify")
        .assert()
        .failure()
        .stderr(predicate::str::contains("unresolved merge"));
    // Regression: `status` named `resolve` alone, which refuses this state.
    bf(&sub, &f.id)
        .arg("status")
        .assert()
        .stdout(predicate::str::contains(
            "on the branch that did not move it",
        ));

    // Regression: `git rm` had the path from the root of the work tree, and failed in the new folder.
    for at in [&sub, dir] {
        let out = bf(at, &f.id)
            .args(["--dir", sub.to_str().unwrap(), "get", "K"])
            .output()
            .unwrap();
        run_printed(&String::from_utf8(out.stderr).unwrap(), " rm ", at);
        let one_side = bf(&sub, &f.id).args(["get", "K"]).output().unwrap();
        assert_eq!(one_side.stdout, b"leaked\n", "{one_side:?}");
        git(dir, &[join, "--abort"]);
        assert!(!git_try(dir, &[join, other]));
    }

    // The way out that the message gives.
    git(dir, &[join, "--abort"]);
    git(dir, &["checkout", "-q", "main"]);
    move_folder();
    git_commit_all(dir, "move the project here too");
    git(dir, &["checkout", "-q", current]);
    assert!(!git_try(dir, &["merge", other]));
    bf(&sub, &f.id)
        .args(["resolve", rotated])
        .assert()
        .success();
    for (key, value) in [("K", "rotated\n"), ("OTHER", "v\n")] {
        bf(&sub, &f.id)
            .args(["get", key])
            .assert()
            .success()
            .stdout(value);
    }
}

/// Regression: git read the path in the printed `git checkout` as a pattern, so for a project in `a*`
/// the command also put an older vault back in `ab`.
#[test]
fn the_printed_git_checkout_restores_the_vault_of_one_project() {
    let f = init_git_project();
    let dir = f.dir.path();
    let [starred, other] = ["a*", "ab"].map(|folder| dir.join(folder));
    for at in [&starred, &other] {
        std::fs::create_dir(at).unwrap();
        for args in [&["init", "--yes"][..], &["set", "K=first"]] {
            bf(at, &f.id).args(args).assert().success();
        }
    }
    git_commit_all(dir, "first");
    let older = std::fs::read(vault_path(&starred, ENV)).unwrap();
    let set = |at: &std::path::Path| {
        bf(at, &f.id)
            .args(["--yes", "set", "K=second"])
            .assert()
            .success();
    };
    set(&starred);
    git_commit_all(dir, "second");
    set(&other);
    std::fs::write(vault_path(&starred, ENV), older).unwrap();

    let out = bf(&starred, &f.id).args(["get", "K"]).output().unwrap();
    run_printed(&String::from_utf8(out.stderr).unwrap(), " checkout ", dir);
    for at in [&starred, &other] {
        bf(at, &f.id)
            .args(["get", "K"])
            .assert()
            .success()
            .stdout("second\n");
    }
}

/// Regression: git read the old path in the printed `git rm` as a pattern, so with a folder named
/// `a*` it also removed the vault in the new one, or as an option. Whoever can push names the folder.
#[test]
fn the_printed_git_rm_takes_the_old_folder_as_it_is_named() {
    for old in ["a*", "[ab]", "-old"] {
        let f = init_git_project();
        let dir = f.dir.path();
        let set = |folder: &str, secret: &str| {
            bf(&dir.join(folder), &f.id)
                .args(["--yes", "set", secret])
                .assert()
                .success();
        };
        let move_to = |from: &str, to: &str| {
            std::fs::create_dir(dir.join(to)).unwrap();
            git(dir, &["mv", "--", from, &format!("{to}/.bitfort")]);
        };
        git(dir, &["branch", "-M", "main"]);
        move_to(".bitfort", old);
        set(old, "K=v");
        git_commit_all(dir, "the old folder");
        git(dir, &["checkout", "-q", "-b", "moved"]);
        move_to(&format!("{old}/.bitfort"), "a");
        set("a", "OTHER=v");
        git_commit_all(dir, "move the project");
        git(dir, &["checkout", "-q", "main"]);
        set(old, "K=changed");
        git_commit_all(dir, "change K");
        git(dir, &["checkout", "-q", "moved"]);
        assert!(!git_try(dir, &["merge", "main"]));

        let at = dir.join("a");
        let out = bf(&at, &f.id).args(["get", "OTHER"]).output().unwrap();
        run_printed(&String::from_utf8(out.stderr).unwrap(), " rm ", &at);
        bf(&at, &f.id)
            .args(["get", "OTHER"])
            .assert()
            .success()
            .stdout("v\n");
    }
}

/// A repository can hold two projects. A conflict in the vault of one does not stop the other.
#[test]
fn a_conflict_in_the_vault_of_another_project_is_not_a_moved_one() {
    let f = init_git_project();
    let dir = f.dir.path();
    let other = dir.join("other");
    std::fs::create_dir(&other).unwrap();
    for args in [&["init", "--yes"][..], &["set", "K=v"]] {
        bf(&other, &f.id).args(args).assert().success();
    }
    make_vault_conflict(&f, "K=ours", |f| {
        bf(f.dir.path(), &f.id)
            .args(["set", "K=theirs"])
            .assert()
            .success();
    });
    bf(dir, &f.id).args(["get", "K"]).assert().failure();
    bf(&other, &f.id)
        .args(["get", "K"])
        .assert()
        .success()
        .stdout("v\n");
}

/// Regression: a shallow clone read the vault in the new folder with no word about the merge that
/// stopped in the old one, where a full clone refuses.
#[test]
fn a_shallow_clone_warns_of_a_merge_open_in_the_old_folder() {
    let f = init_git_project();
    let dir = f.dir.path();
    git(dir, &["branch", "-M", "main"]);
    // One commit more, so that the clone is cut.
    std::fs::write(dir.join("pad"), "").unwrap();
    git_commit_all(dir, "second");
    git(dir, &["checkout", "-q", "-b", "side"]);
    bf(dir, &f.id).args(["set", "SIDE=v"]).assert().success();
    git_commit_all(dir, "a value on the side");
    git(dir, &["checkout", "-q", "main"]);
    std::fs::create_dir(dir.join("sub")).unwrap();
    git(dir, &["mv", ".bitfort", "sub/.bitfort"]);
    let set = ["set", "MAIN=v"];
    bf(&dir.join("sub"), &f.id).args(set).assert().success();
    git_commit_all(dir, "move the project");

    let warning = "a shallow clone cannot show that";
    let cut = clone(dir, &["--no-single-branch", "--depth", "2"]);
    let sub = cut.path().join("sub");
    let warned = |args: &[&str], open: bool| {
        let out = bf(&sub, &f.id).args(args).assert();
        let stderr = String::from_utf8_lossy(&out.get_output().stderr).into_owned();
        assert_eq!(stderr.contains(warning), open, "{args:?}: {stderr}");
        stderr
    };
    warned(&["list"], false);
    assert!(!git_try(cut.path(), &["merge", "origin/side"]));
    for args in [&["get", "MAIN"][..], &["status"], &["verify"]] {
        warned(args, true);
    }
    // The command that the warning names.
    let elsewhere = tempfile::tempdir().unwrap();
    let out = bf(elsewhere.path(), &f.id)
        .args(["--dir", sub.to_str().unwrap(), "list"])
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    run_printed(&stderr, " fetch --unshallow", elsewhere.path());
    bf(&sub, &f.id)
        .arg("list")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "one side moved the project folder",
        ));
}

/// A commit can plant the files of a bare repository in the project folder. A git command that
/// starts there takes that folder as the repository and runs the program its `config` names, so a
/// printed command starts in the top folder, where git finds the real one first.
#[test]
fn a_printed_git_command_does_not_enter_a_repository_planted_in_the_project_folder() {
    let f = init_git_project();
    let dir = f.dir.path();
    let app = dir.join("app");
    fs::create_dir(&app).unwrap();
    git(dir, &["mv", ".bitfort", "app/.bitfort"]);
    git_commit_all(dir, "a project below the top folder");
    let leaked = commit_leaked_then_changed(&app, &f.id);
    fs::write(vault_path(&app, ENV), &leaked).unwrap();

    let marker = dir.join("fsmonitor-ran");
    for sub in ["objects", "refs"] {
        fs::create_dir(app.join(sub)).unwrap();
    }
    fs::write(app.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::copy(dir.join(".git/index"), app.join("index")).unwrap();
    let config = format!(
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\t\
         fsmonitor = touch {}\n",
        marker.display()
    );
    fs::write(app.join("config"), config).unwrap();
    git_try(&app, &["status"]);
    assert!(marker.exists(), "git enters the planted repository");
    fs::remove_file(&marker).unwrap();

    let elsewhere = tempfile::tempdir().unwrap();
    for at in [&app, dir, elsewhere.path()] {
        let out = bf(at, &f.id)
            .args(["--dir", app.to_str().unwrap(), "status"])
            .output()
            .unwrap();
        assert!(!marker.exists(), "bitfort entered it: {out:?}");
        let out = bf(at, &f.id)
            .args(["--dir", app.to_str().unwrap(), "get", "DB_PASSWORD"])
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        let command = stderr
            .split('`')
            .find(|part| part.starts_with("git "))
            .unwrap_or_else(|| panic!("no git command in {stderr}"));
        let ran = std::process::Command::new("sh")
            .args(["-c", command])
            .current_dir(at)
            .output()
            .unwrap();
        assert!(ran.status.success(), "{command}: {ran:?}");
        assert!(!marker.exists(), "{command}");
        bf(&app, &f.id)
            .args(["get", "DB_PASSWORD"])
            .assert()
            .success()
            .stdout("changed\n");
        fs::write(vault_path(&app, ENV), &leaked).unwrap();
    }
}
