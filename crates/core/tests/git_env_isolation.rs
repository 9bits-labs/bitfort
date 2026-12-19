//! Regression tests: environment variables that redirect git's discovery or configuration
//! must not reach the anti-rollback lookup.
//!
//! Two failure shapes are covered. `GIT_DIR` pointed the lookup at a decoy repository.
//! `GIT_COMMON_DIR` made every git call fail, which the old code read as "not a repository"
//! and turned into a ceiling of zero - anti-rollback silently off. Both are now stripped in
//! [`bitfort_core::git`], and a git failure inside a repository is an error rather than a
//! degraded answer.
//!
//! Kept in its own integration-test binary so the process-global env mutation runs
//! single-threaded and cannot race the crate's unit tests.

use std::fs;
use std::path::Path;
use std::process::Command;

use bitfort_core::git::{
    committed_files, history_tips, read_blobs, repo_state, stage_and_commit, RepoState,
};

fn run_git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn commit_version(dir: &Path, version: u64) {
    fs::write(
        dir.join("keys.json"),
        format!("{{\"roster_version\": {version}}}"),
    )
    .unwrap();
    run_git(dir, &["add", "keys.json"]);
    run_git(
        dir,
        &[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=test",
            "commit",
            "-q",
            "-m",
            "c",
        ],
    );
}

/// The highest `roster_version` visible in `dir`'s history for `keys.json`.
fn highest(dir: &Path) -> u64 {
    let tips = history_tips(dir).unwrap();
    let files = committed_files(dir, &tips, "keys.json").unwrap();
    let ids: Vec<String> = files.into_iter().map(|(_, id)| id).collect();
    read_blobs(dir, &ids)
        .unwrap()
        .iter()
        .filter_map(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        .filter_map(|v| v["roster_version"].as_u64())
        .max()
        .unwrap_or(0)
}

/// All three cases live in one test on purpose: `cargo test` runs the functions in an
/// integration binary in parallel, and the process environment is shared, so separate
/// `#[test]`s would poison each other's `git` invocations.
#[test]
fn redirecting_env_vars_cannot_disable_the_witness() {
    gitdir_cannot_redirect_the_lookup();
    git_common_dir_cannot_disable_the_witness();
    git_config_cannot_inject_configuration();
    replace_ref_base_cannot_hide_a_revision();
    graft_file_cannot_hide_a_revision();
    shallow_file_cannot_turn_off_the_witness();
    no_lazy_fetch_cannot_hide_a_revision();
    reference_backend_cannot_hide_a_revision();
    no_git_variable_outside_the_allowlist_reaches_git();
    kept_git_variables_still_reach_git();
    log_follow_in_global_config_cannot_hide_a_revision();
}

/// The commit id `spec` names in `dir`.
fn rev(dir: &Path, spec: &str) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", spec])
        .output()
        .unwrap();
    assert!(out.status.success(), "git rev-parse {spec} failed");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A repository whose roster went v1, v99, then back to v1: the rollback the ceiling exists to
/// catch. Returns the ids of the three commits.
fn rolled_back(dir: &Path) -> [String; 3] {
    run_git(dir, &["init", "-q"]);
    commit_version(dir, 1);
    let first = rev(dir, "HEAD");
    commit_version(dir, 99);
    let raised = rev(dir, "HEAD");
    commit_version(dir, 1);
    [first, raised, rev(dir, "HEAD")]
}

/// `vars` set while the ceiling is read in `dir`.
fn highest_with(dir: &Path, vars: &[(&str, String)]) -> u64 {
    for (var, value) in vars {
        std::env::set_var(var, value);
    }
    let got = highest(dir);
    for (var, _) in vars {
        std::env::remove_var(var);
    }
    got
}

fn replace_ref_base_cannot_hide_a_revision() {
    // Git replaces an object with whatever a ref named after its id points to, under the ref
    // base this names. A pushed branch named after the v99 commit, pointing at v1, hid v99.
    let repo = tempfile::tempdir().unwrap();
    let [first, raised, _] = rolled_back(repo.path());
    run_git(
        repo.path(),
        &[
            "update-ref",
            &format!("refs/remotes/origin/{raised}"),
            &first,
        ],
    );
    let got = highest_with(
        repo.path(),
        &[("GIT_REPLACE_REF_BASE", "refs/remotes/origin/".into())],
    );
    assert_eq!(
        got, 99,
        "GIT_REPLACE_REF_BASE hid a committed roster version"
    );
}

fn graft_file_cannot_hide_a_revision() {
    // A graft gives the last commit v1 as its parent, so history skips v99.
    let repo = tempfile::tempdir().unwrap();
    let [first, _, last] = rolled_back(repo.path());
    let grafts = repo.path().join("grafts");
    fs::write(&grafts, format!("{last} {first}\n")).unwrap();
    let got = highest_with(
        repo.path(),
        &[("GIT_GRAFT_FILE", grafts.display().to_string())],
    );
    assert_eq!(got, 99, "GIT_GRAFT_FILE hid a committed roster version");
}

fn shallow_file_cannot_turn_off_the_witness() {
    // Naming the tip as a shallow boundary made a full clone read as shallow, which turns the
    // ceiling off with only a warning.
    let repo = tempfile::tempdir().unwrap();
    let [_, _, last] = rolled_back(repo.path());
    let shallow = repo.path().join("shallow");
    fs::write(&shallow, format!("{last}\n")).unwrap();
    std::env::set_var("GIT_SHALLOW_FILE", &shallow);
    let state = repo_state(repo.path()).unwrap();
    std::env::remove_var("GIT_SHALLOW_FILE");
    assert!(
        matches!(state, RepoState::Full { .. }),
        "GIT_SHALLOW_FILE turned the witness off"
    );
}

fn no_lazy_fetch_cannot_hide_a_revision() {
    // A blobless partial clone has the full history but fetches old blobs on demand. Without
    // the fetch, git reports the v99 roster as missing, which read as a deletion.
    let src = tempfile::tempdir().unwrap();
    rolled_back(src.path());
    run_git(src.path(), &["config", "uploadpack.allowFilter", "true"]);
    let clone = tempfile::tempdir().unwrap();
    let ok = Command::new("git")
        .args(["clone", "-q", "--filter=blob:none"])
        .arg(format!("file://{}", src.path().display()))
        .arg(clone.path())
        .status()
        .unwrap()
        .success();
    assert!(ok, "partial clone failed");
    let got = highest_with(clone.path(), &[("GIT_NO_LAZY_FETCH", "1".into())]);
    assert_eq!(got, 99, "GIT_NO_LAZY_FETCH hid a committed roster version");
}

fn gitdir_cannot_redirect_the_lookup() {
    let real = tempfile::tempdir().unwrap();
    run_git(real.path(), &["init", "-q"]);
    commit_version(real.path(), 99);

    let decoy = tempfile::tempdir().unwrap();
    run_git(decoy.path(), &["init", "-q"]);
    commit_version(decoy.path(), 1);

    // Point GIT_DIR at the low-version decoy; the sanitized lookup must ignore it and
    // still read the real repo's history. (Edition 2021: env mutation is safe; this test
    // has its own single-threaded process so there is no getenv/setenv race.)
    std::env::set_var("GIT_DIR", decoy.path().join(".git"));
    let got = highest(real.path());
    std::env::remove_var("GIT_DIR");

    assert_eq!(got, 99, "GIT_DIR redirected the anti-rollback lookup");
}

fn git_common_dir_cannot_disable_the_witness() {
    // Regression: GIT_COMMON_DIR was missing from the strip list, so setting it to a
    // nonexistent path made `rev-parse` exit 128. That read as "not a repository", the
    // ceiling became 0, and `bitfort set` re-encrypted to a rolled-back roster while
    // `verify` printed OK.
    let repo = tempfile::tempdir().unwrap();
    run_git(repo.path(), &["init", "-q"]);
    commit_version(repo.path(), 42);

    std::env::set_var("GIT_COMMON_DIR", "/nonexistent");
    let state = repo_state(repo.path()).unwrap();
    let got = highest(repo.path());
    std::env::remove_var("GIT_COMMON_DIR");

    assert!(
        matches!(state, RepoState::Full { .. }),
        "GIT_COMMON_DIR made the repository look absent"
    );
    assert_eq!(got, 42, "GIT_COMMON_DIR disabled the anti-rollback witness");
}

fn git_config_cannot_inject_configuration() {
    // Two channels inject arbitrary git settings into every git invocation, `core.hooksPath`
    // among them - which turns the commit-for-me path into "run my script". `GIT_CONFIG_COUNT`
    // carries numbered key/value pairs; `GIT_CONFIG_PARAMETERS` carries a whole `-c` list and
    // needs no count, which is why stripping the count alone was not enough.
    hooks_path_injection_is_ignored("counted", |hooks| {
        vec![
            ("GIT_CONFIG_COUNT", "1".to_string()),
            ("GIT_CONFIG_KEY_0", "core.hooksPath".to_string()),
            ("GIT_CONFIG_VALUE_0", hooks.to_string()),
        ]
    });
    hooks_path_injection_is_ignored("parameters", |hooks| {
        vec![("GIT_CONFIG_PARAMETERS", format!("'core.hooksPath={hooks}'"))]
    });
}

/// Plant a `pre-commit` hook, set the environment `vars` build from its directory, and commit
/// through [`stage_and_commit`]. The hook is the observable: a setting that only changes what
/// git *reports* proves nothing about what a commit would run.
fn hooks_path_injection_is_ignored(
    label: &str,
    vars: impl Fn(&str) -> Vec<(&'static str, String)>,
) {
    let repo = tempfile::tempdir().unwrap();
    run_git(repo.path(), &["init", "-q"]);
    run_git(repo.path(), &["config", "user.email", "t@example.com"]);
    run_git(repo.path(), &["config", "user.name", "test"]);
    commit_version(repo.path(), 7);

    let hooks = repo.path().join("hooks");
    let marker = repo.path().join("PWNED");
    fs::create_dir(&hooks).unwrap();
    let script = hooks.join("pre-commit");
    fs::write(&script, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let planted = vars(&hooks.display().to_string());
    for (var, value) in &planted {
        std::env::set_var(var, value);
    }
    fs::write(repo.path().join("keys.json"), "{\"roster_version\": 8}").unwrap();
    let committed = stage_and_commit(repo.path(), &["keys.json"], "roster: bump");
    let state = repo_state(repo.path()).unwrap();
    let got = highest(repo.path());
    for (var, _) in &planted {
        std::env::remove_var(var);
    }

    committed.unwrap();
    assert!(
        !marker.exists(),
        "{label}: an injected core.hooksPath ran a planted hook"
    );
    assert!(matches!(state, RepoState::Full { .. }));
    assert_eq!(got, 8, "{label}: injected git config reached the lookup");
}

fn reference_backend_cannot_hide_a_revision() {
    // git 2.54+ reads HEAD and the refs from the directory this names, so a HEAD there that
    // points at the v1 commit hid the v99 one. Older git ignores the variable.
    let repo = tempfile::tempdir().unwrap();
    let [first, _, _] = rolled_back(repo.path());
    let refs = tempfile::tempdir().unwrap();
    fs::create_dir_all(refs.path().join("refs/heads")).unwrap();
    fs::write(refs.path().join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(refs.path().join("refs/heads/main"), format!("{first}\n")).unwrap();
    let got = highest_with(
        repo.path(),
        &[(
            "GIT_REFERENCE_BACKEND",
            format!("files://{}", refs.path().display()),
        )],
    );
    assert_eq!(
        got, 99,
        "GIT_REFERENCE_BACKEND hid a committed roster version"
    );
}

fn no_git_variable_outside_the_allowlist_reaches_git() {
    // A variable no list named: production git honors it and then treats the repository as
    // unsafe, which read as "no repository" and turned the ceiling off.
    let repo = tempfile::tempdir().unwrap();
    rolled_back(repo.path());
    std::env::set_var("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1");
    let state = repo_state(repo.path()).unwrap();
    std::env::remove_var("GIT_TEST_ASSUME_DIFFERENT_OWNER");
    assert!(
        matches!(state, RepoState::Full { .. }),
        "a stray GIT_ variable reached git"
    );
}

fn log_follow_in_global_config_cannot_hide_a_revision() {
    // `log.follow = true` is a common dotfile setting, and `git log` reads it. With follow, a
    // rename ends the history at the old name, so these pushed commits hid v2: delete the
    // roster, add a decoy holding v1, rename the decoy to the roster.
    let repo = tempfile::tempdir().unwrap();
    run_git(repo.path(), &["init", "-q"]);
    commit_version(repo.path(), 1);
    commit_version(repo.path(), 2);
    let commit = |message: &str| {
        run_git(
            repo.path(),
            &[
                "-c",
                "user.email=t@example.com",
                "-c",
                "user.name=test",
                "commit",
                "-q",
                "-m",
                message,
            ],
        )
    };
    run_git(repo.path(), &["rm", "-q", "keys.json"]);
    commit("delete");
    fs::write(repo.path().join("decoy.json"), "{\"roster_version\": 1}").unwrap();
    run_git(repo.path(), &["add", "decoy.json"]);
    commit("decoy");
    run_git(repo.path(), &["mv", "decoy.json", "keys.json"]);
    commit("rename");

    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join(".gitconfig"), "[log]\n\tfollow = true\n").unwrap();
    let got = highest_with(
        repo.path(),
        &[
            ("HOME", home.path().display().to_string()),
            ("XDG_CONFIG_HOME", home.path().display().to_string()),
        ],
    );
    assert_eq!(
        got, 2,
        "log.follow in the global config hid a committed roster version"
    );
}

fn kept_git_variables_still_reach_git() {
    // The allowlist keeps what a commit made for the user needs: who it is by.
    let repo = tempfile::tempdir().unwrap();
    run_git(repo.path(), &["init", "-q"]);
    run_git(repo.path(), &["config", "user.email", "config@example.com"]);
    run_git(repo.path(), &["config", "user.name", "from config"]);
    fs::write(repo.path().join("keys.json"), "{\"roster_version\": 1}").unwrap();
    std::env::set_var("GIT_AUTHOR_NAME", "from the environment");
    let committed = stage_and_commit(repo.path(), &["keys.json"], "init");
    std::env::remove_var("GIT_AUTHOR_NAME");
    committed.unwrap();

    let out = Command::new("git")
        .arg("-C")
        .arg(repo.path())
        .args(["log", "-1", "--format=%an"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "from the environment",
        "a kept GIT_ variable did not reach git"
    );
}
