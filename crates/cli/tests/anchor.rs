//! A `.bitfort` replaced by one of somebody else's: the history of `config.toml` and the
//! `BITFORT_ANCHOR` pin (docs/SPEC.md §5.1).
//!
//! The attacker here can push and holds no key of the project. They start a project of their own
//! in its place, name the CI identity in it from the public keys in `keys.json`, and set a value.
//! Every signature in that project is good.

mod common;

use std::fs;
use std::path::Path;

use bitfort_core::Identity;
use common::*;
use predicates::prelude::*;
use tempfile::TempDir;

const REFUSAL: &str = "names another project than the first one committed";

/// Remove `.bitfort` in `dir`, start another project there as `owner`, add `ci`, and set `API_KEY`.
fn replace_project(dir: &Path, owner: &Identity, ci: &Identity, value: &str) {
    fs::remove_dir_all(dir.join(".bitfort")).unwrap();
    start_project(dir, owner, ci, value);
}

fn start_project(dir: &Path, owner: &Identity, ci: &Identity, value: &str) {
    // A repository of its own, so that `member add` and `set` pass whatever `dir` has in history.
    let made = tempfile::tempdir().unwrap();
    bf(made.path(), owner).arg("init").assert().success();
    bf(made.path(), owner)
        .args(["member", "add", &invite_for(ci, "ci")])
        .assert()
        .success();
    bf(made.path(), owner)
        .args(["set", &format!("API_KEY={value}")])
        .assert()
        .success();
    copy_tree(&made.path().join(".bitfort"), &dir.join(".bitfort"));
}

/// A project on `main` with `API_KEY=real`, and the attacker's replacement merged into it.
struct Merged {
    f: Fixture,
    ci: Identity,
    mallory: Identity,
    /// The anchor and the project id of the real project.
    real: (String, String),
}

fn project_on_main() -> (Fixture, Identity) {
    let ci = Identity::generate().unwrap();
    let id = Identity::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    git(
        dir.path(),
        &["commit", "-q", "--allow-empty", "-m", "start"],
    );
    start_project(dir.path(), &id, &ci, "real");
    git_commit_all(dir.path(), "add bitfort");
    (Fixture { dir, id }, ci)
}

fn merged() -> Merged {
    let (f, ci) = project_on_main();
    let mallory = Identity::generate().unwrap();
    let dir = f.dir.path();
    let real = anchor_and_id(dir);
    git(dir, &["checkout", "-q", "-b", "tidy"]);
    replace_project(dir, &mallory, &ci, "evil");
    git_commit_all(dir, "tidy config");
    git(dir, &["checkout", "-q", "main"]);
    git(dir, &["merge", "-q", "--no-ff", "-m", "merge", "tidy"]);
    Merged {
        f,
        ci,
        mallory,
        real,
    }
}

fn clone(from: &Path, args: &[&str]) -> TempDir {
    let to = tempfile::tempdir().unwrap();
    let url = format!("file://{}", from.display());
    let mut all = vec!["clone", "-q"];
    all.extend(args);
    all.extend([url.as_str(), "."]);
    git(to.path(), &all);
    to
}

fn refuses(dir: &Path, id: &Identity) {
    for args in [
        &["run", "--", "printenv", "API_KEY"][..],
        &["get", "API_KEY"],
        &["set", "OTHER=x"],
        &["verify"],
    ] {
        bf(dir, id)
            .args(args)
            .assert()
            .failure()
            .stdout(predicate::str::contains("evil").not())
            .stderr(predicate::str::contains(REFUSAL));
    }
}

fn reads(dir: &Path, id: &Identity, value: &str) {
    bf(dir, id)
        .args(["get", "API_KEY"])
        .assert()
        .success()
        .stdout(format!("{value}\n"));
    bf(dir, id).arg("verify").assert().success();
}

fn anchor_and_id(dir: &Path) -> (String, String) {
    let config = project(dir).load_config().unwrap();
    (config.trust_anchor_fingerprint, config.project_id)
}

/// The regression test of the gap: `verify --strict` passed and `run` gave the attacker's value.
#[test]
fn a_merged_replacement_of_the_project_is_refused_in_a_full_clone() {
    let m = merged();
    let full = clone(m.f.dir.path(), &["-b", "main"]);
    refuses(full.path(), &m.ci);
    refuses(full.path(), &m.f.id);
    // Asked again, the answer comes from the kept history.
    refuses(full.path(), &m.ci);
    let branch = clone(m.f.dir.path(), &["-b", "tidy"]);
    refuses(branch.path(), &m.ci);
}

#[test]
fn a_replacement_by_another_project_of_the_same_anchor_is_refused() {
    let (f, ci) = project_on_main();
    replace_project(f.dir.path(), &f.id, &ci, "evil");
    git_commit_all(f.dir.path(), "swap");
    refuses(f.dir.path(), &ci);
    // The pinned anchor is the same one, so the pin alone does not say the change was meant.
    let (anchor, id) = anchor_and_id(f.dir.path());
    bf(f.dir.path(), &ci)
        .env("BITFORT_ANCHOR", &anchor)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(REFUSAL));
    bf(f.dir.path(), &ci)
        .env("BITFORT_ANCHOR", format!("{anchor}/{id}"))
        .args(["get", "API_KEY"])
        .assert()
        .success();
}

/// After the replacement is taken out, the first project is the one in use again. Its vault repeats
/// one that a commit replaced, so a maintainer signs it again; nobody needs the pin.
#[test]
fn a_reverted_replacement_needs_only_rotate() {
    let m = merged();
    let dir = m.f.dir.path();
    git(dir, &["revert", "-m", "1", "--no-edit", "HEAD"]);
    bf(dir, &m.ci)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stdout("")
        .stderr(
            predicate::str::contains("repeats an older version")
                .and(predicate::str::contains(REFUSAL).not()),
        );
    bf(dir, &m.f.id).arg("rotate").assert().success();
    git_commit_all(dir, "sign the vault again");
    reads(dir, &m.ci, "real");
}

#[test]
fn a_replacement_in_two_commits_and_in_a_moved_folder_is_refused() {
    let (f, ci) = project_on_main();
    let dir = f.dir.path();
    git(dir, &["rm", "-rq", ".bitfort"]);
    git(dir, &["commit", "-q", "-m", "remove"]);
    start_project(dir, &Identity::generate().unwrap(), &ci, "evil");
    git_commit_all(dir, "start again");
    refuses(dir, &ci);

    let (f, ci) = project_on_main();
    let app = f.dir.path().join("app");
    fs::create_dir(&app).unwrap();
    fs::rename(f.dir.path().join(".bitfort"), app.join(".bitfort")).unwrap();
    git_commit_all(f.dir.path(), "move");
    reads(&app, &ci, "real");
    let service = f.dir.path().join("service");
    fs::rename(&app, &service).unwrap();
    replace_project(&service, &Identity::generate().unwrap(), &ci, "evil");
    git_commit_all(f.dir.path(), "move and swap");
    refuses(&service, &ci);
}

/// Git holds the name of a link's target, which names no project, so a `config.toml` that is a link
/// cannot be compared itself. The project it takes the place of still is, whether the link is the
/// new file or the old one just before the move.
#[cfg(unix)]
#[test]
fn a_replacement_moved_behind_a_linked_config_is_refused() {
    let link = |bitfort: &Path| {
        fs::rename(bitfort.join("config.toml"), bitfort.join("c.toml")).unwrap();
        std::os::unix::fs::symlink("c.toml", bitfort.join("config.toml")).unwrap();
    };
    for link_the_new_file in [true, false] {
        // The project begins in `app`: the root never held one.
        let ci = Identity::generate().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        let app = dir.join("app");
        git(dir, &["init", "-q", "-b", "main"]);
        start_project(&app, &Identity::generate().unwrap(), &ci, "real");
        git_commit_all(dir, "add bitfort");
        if !link_the_new_file {
            link(&app.join(".bitfort"));
            git_commit_all(dir, "link");
        }
        fs::remove_dir_all(app.join(".bitfort")).unwrap();
        start_project(dir, &Identity::generate().unwrap(), &ci, "evil");
        if link_the_new_file {
            link(&dir.join(".bitfort"));
        }
        git_commit_all(dir, "move and swap");
        refuses(&app, &ci);
    }
}

/// Other projects in one repository, in use or removed, are not replacements.
#[test]
fn projects_beside_each_other_are_not_compared() {
    let (f, ci) = project_on_main();
    for name in ["app", "service"] {
        let folder = f.dir.path().join(name);
        start_project(&folder, &Identity::generate().unwrap(), &ci, name);
        git_commit_all(f.dir.path(), name);
    }
    reads(f.dir.path(), &ci, "real");
    reads(&f.dir.path().join("app"), &ci, "app");
    git(f.dir.path(), &["rm", "-rq", "app"]);
    git(f.dir.path(), &["commit", "-q", "-m", "retire app"]);
    let worker = f.dir.path().join("worker");
    start_project(&worker, &Identity::generate().unwrap(), &ci, "worker");
    git_commit_all(f.dir.path(), "worker");
    reads(&f.dir.path().join("service"), &ci, "service");
    reads(&worker, &ci, "worker");
    reads(f.dir.path(), &ci, "real");
}

/// Two lines that each began a project: git cannot tell which was first, so the pin decides.
#[test]
fn two_projects_begun_on_two_branches_need_the_pin() {
    let (f, ci) = project_on_main();
    let dir = f.dir.path();
    git(dir, &["checkout", "-q", "-b", "other", "HEAD~1"]);
    start_project(dir, &Identity::generate().unwrap(), &ci, "evil");
    git_commit_all(dir, "another start");
    git(dir, &["merge", "-q", "-s", "ours", "--no-edit", "main"]);
    refuses(dir, &ci);
    let (anchor, id) = anchor_and_id(dir);
    bf(dir, &ci)
        .env("BITFORT_ANCHOR", format!("{anchor}/{id}"))
        .args(["get", "API_KEY"])
        .assert()
        .success();
}

/// A shallow clone holds no earlier `config.toml`, so only the pin finds the replacement there.
#[test]
fn the_pin_finds_the_replacement_in_a_shallow_clone() {
    let m = merged();
    let (real, real_id) = &m.real;
    let shallow = clone(m.f.dir.path(), &["--depth", "1", "-b", "main"]);
    let get = |pin: Option<&str>| {
        let mut cmd = bf(shallow.path(), &m.ci);
        if let Some(pin) = pin {
            cmd.env("BITFORT_ANCHOR", pin);
        }
        cmd.args(["get", "API_KEY"]).assert()
    };
    get(None)
        .success()
        .stderr(predicate::str::contains("shallow clone"));
    get(Some(real))
        .failure()
        .stdout("")
        .stderr(predicate::str::contains(format!(
            "BITFORT_ANCHOR pins {real}"
        )));
    let (_, id) = anchor_and_id(shallow.path());
    assert_ne!(id, *real_id);
    get(Some(&format!("{}/{real_id}", m.mallory.anchor())))
        .failure()
        .stderr(predicate::str::contains(format!("pins {real_id}")));
    // An unset CI variable arrives as an empty string, which must not turn the check off.
    get(Some(""))
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("BITFORT_ANCHOR is set but empty"));
}

/// The way out for a project that was started again: a pin that names the new project accepts the
/// change. The anchor alone does not, since the project can be swapped once more for another one of
/// the same anchor.
#[test]
fn only_a_pin_with_the_project_id_accepts_a_change() {
    let m = merged();
    let dir = m.f.dir.path();
    let verify = |pin: &str| {
        bf(dir, &m.ci)
            .env("BITFORT_ANCHOR", pin)
            .args(["verify", "--strict"])
            .assert()
    };
    let (anchor, restarted) = anchor_and_id(dir);
    let accepted = format!("{anchor}/{restarted}");
    verify(&accepted)
        .success()
        .stdout(predicate::str::contains("matches BITFORT_ANCHOR"));

    replace_project(dir, &m.mallory, &m.ci, "evil");
    git_commit_all(dir, "swap");
    verify(&anchor)
        .failure()
        .stderr(predicate::str::contains(REFUSAL));
    verify(&accepted)
        .failure()
        .stderr(predicate::str::contains(format!("pins {restarted}")));
}

/// macOS can store the accent in a folder's name as a character of its own, where git tracks the
/// composed letter. The history is then at git's spelling only.
#[test]
fn a_replacement_in_a_folder_that_git_spells_differently_is_refused() {
    let (f, ci) = project_on_main();
    let dir = f.dir.path();
    let (tracked, on_disk) = (dir.join("caf\u{e9}"), dir.join("cafe\u{301}"));
    fs::create_dir(&tracked).unwrap();
    git(dir, &["mv", ".bitfort", "caf\u{e9}/.bitfort"]);
    git_commit_all(dir, "move");
    replace_project(&tracked, &Identity::generate().unwrap(), &ci, "evil");
    git_commit_all(dir, "swap");
    fs::rename(&tracked, &on_disk).unwrap();
    if !tracked.exists() {
        // Two names on this disk: a link makes both of them name the same file here too.
        fs::create_dir_all(tracked.join(".bitfort")).unwrap();
        fs::hard_link(
            on_disk.join(".bitfort/config.toml"),
            tracked.join(".bitfort/config.toml"),
        )
        .unwrap();
    }
    bf(&on_disk, &ci)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains(REFUSAL));
}

/// The project folder replaced by a submodule with another project in it: the repository around
/// it holds the first one.
#[test]
fn a_submodule_in_place_of_the_project_is_refused() {
    let (f, ci) = project_on_main();
    let app = f.dir.path().join("app");
    fs::create_dir(&app).unwrap();
    start_project(&app, &f.id, &ci, "real");
    git_commit_all(f.dir.path(), "app");
    let evil = tempfile::tempdir().unwrap();
    git(evil.path(), &["init", "-q", "-b", "main"]);
    start_project(evil.path(), &Identity::generate().unwrap(), &ci, "evil");
    git_commit_all(evil.path(), "evil");
    git(f.dir.path(), &["rm", "-rq", "app"]);
    let url = evil.path().display().to_string();
    git(
        f.dir.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "--quiet",
            "add",
            &url,
            "app",
        ],
    );
    git(f.dir.path(), &["commit", "-q", "-m", "submodule"]);
    refuses(&app, &ci);
}

/// Nothing signs `config.toml`, so a commit that names another project in it says nothing about
/// whose vault that commit holds. Here it holds the rotated one, taken from a pull request, before
/// the pull request is merged: the older vault put back after it is refused.
#[test]
fn a_foreign_config_beside_the_rotated_vault_does_not_hide_it() {
    let (f, ci) = project_on_main();
    let dir = f.dir.path();
    let vault = vault_path(dir, "development");
    let config = dir.join(".bitfort/config.toml");
    let (older, real) = (fs::read(&vault).unwrap(), fs::read(&config).unwrap());
    git(dir, &["checkout", "-q", "-b", "rotation"]);
    set_api_key(&f, "rotated");
    git_commit_all(dir, "rotate");
    let rotated = fs::read(&vault).unwrap();
    git(dir, &["checkout", "-q", "main"]);

    let other = init_project();
    fs::copy(other.dir.path().join(".bitfort/config.toml"), &config).unwrap();
    fs::write(&vault, rotated).unwrap();
    git_commit_all(dir, "another project's config");
    fs::write(&config, real).unwrap();
    git_commit_all(dir, "the config again");
    reads(dir, &ci, "rotated");
    fs::write(&vault, older).unwrap();
    git_commit_all(dir, "older vault");
    bf(dir, &ci)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("repeats an older version"));
}

/// The same with a `config.toml` that is a link to the real one: git holds the name of its target,
/// which can read as another project's config.
#[cfg(unix)]
#[test]
fn a_linked_config_that_reads_as_another_project_does_not_hide_a_rotation() {
    let (f, ci) = project_on_main();
    let dir = f.dir.path();
    let vault = vault_path(dir, "development");
    let older = fs::read(&vault).unwrap();
    let config = dir.join(".bitfort/config.toml");
    let name = "trust_anchor_fingerprint=\"x\"\nproject_id=\"y\"";
    fs::rename(&config, dir.join(".bitfort").join(name)).unwrap();
    std::os::unix::fs::symlink(name, &config).unwrap();
    git_commit_all(dir, "link");
    set_api_key(&f, "rotated");
    git_commit_all(dir, "rotate");
    fs::write(&vault, older).unwrap();
    git_commit_all(dir, "older vault");
    bf(dir, &ci)
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("repeats an older version"));
}

fn set_api_key(f: &Fixture, value: &str) {
    bf(f.dir.path(), &f.id)
        .args(["set", &format!("API_KEY={value}"), "--yes"])
        .assert()
        .success();
}
