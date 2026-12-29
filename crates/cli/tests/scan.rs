//! `bitfort scan --staged` and `bitfort hook install`, driven through the binary and through
//! `git commit`, the way a user meets them. Every repository is a temporary directory.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;
use std::process::Output;

use crate::common::*;
use bitfort_core::Identity;

/// `API_KEY` in [`project_with_secret`].
const VALUE: &str = "sk_live_abcdef123456";

/// A committed git project with `API_KEY` set to [`VALUE`].
fn project_with_secret() -> Fixture {
    let f = init_git_project();
    set(&f, &format!("API_KEY={VALUE}"));
    git_commit_all(f.dir.path(), "secret");
    f
}

fn set(f: &Fixture, assignment: &str) {
    bf(f.dir.path(), &f.id)
        .args(["set", assignment])
        .assert()
        .success();
}

/// Write `name` under `dir` and stage it.
fn stage(dir: &Path, name: &str, content: &str) {
    fs::write(dir.join(name), content).unwrap();
    git(dir, &["add", "--", name]);
}

fn scan(f: &Fixture, flags: &[&str]) -> Output {
    bf(f.dir.path(), &f.id)
        .args(flags)
        .args(["scan", "--staged"])
        .output()
        .unwrap()
}

/// Both streams, so an assertion that a value is absent covers each of them.
fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn a_staged_value_is_named_by_file_line_and_key_never_by_value() {
    let f = project_with_secret();
    stage(
        f.dir.path(),
        "config.js",
        &format!("// config\nconst key = \"{VALUE}\";\n"),
    );
    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("config.js:2"), "{stdout}");
    assert!(stdout.contains("API_KEY (development)"), "{stdout}");
    assert!(!text(&out).contains(VALUE), "the value was printed");
}

#[test]
fn staged_files_without_a_value_pass() {
    let f = project_with_secret();
    stage(f.dir.path(), "readme.txt", "nothing to see\n");
    let out = scan(&f, &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("no vault value in 1 staged file(s)"));
}

#[test]
fn nothing_staged_passes() {
    let f = project_with_secret();
    let out = scan(&f, &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("nothing staged"));
}

/// The scan reads what the commit would hold: the index, not the working tree.
#[test]
fn a_value_only_in_the_working_tree_is_not_in_the_commit() {
    let f = project_with_secret();
    stage(f.dir.path(), "notes.txt", "clean\n");
    fs::write(f.dir.path().join("notes.txt"), VALUE).unwrap();
    let out = scan(&f, &[]);
    assert!(out.status.success(), "{}", text(&out));

    git(f.dir.path(), &["add", "notes.txt"]);
    assert_eq!(scan(&f, &[]).status.code(), Some(1));
}

#[test]
fn a_multi_line_value_is_found_on_its_first_line() {
    let f = project_with_secret();
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----";
    bf(f.dir.path(), &f.id)
        .args(["set", "TLS_KEY"])
        .write_stdin(format!("{pem}\n"))
        .assert()
        .success();
    stage(f.dir.path(), "key.pem", &format!("# key\n{pem}\n"));
    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("key.pem:2"));
}

#[test]
fn short_values_and_ignored_keys_are_not_matched() {
    let f = project_with_secret();
    set(&f, "PORT=3000");
    set(&f, "NODE_ENV=development");
    let ignore = project(f.dir.path()).scan_ignore_path();
    fs::write(&ignore, "# config, not secrets\nNODE_ENV\n").unwrap();
    stage(
        f.dir.path(),
        "app.js",
        "listen(3000); mode = 'development';\n",
    );

    let out = scan(&f, &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("PORT (development): shorter than 8 bytes"),
        "{}",
        text(&out)
    );

    fs::write(&ignore, "NODE ENV\n").unwrap();
    let out = scan(&f, &[]);
    assert!(!out.status.success());
    assert!(text(&out).contains("not an environment variable name"));
}

/// Found in review for 0.2.1, older than it: the scan followed a `.bitfort/scan-ignore` committed
/// as a link. A link to a pipe made it, and so every commit through the hook, wait forever; a link
/// to a file outside the repository made it print that file's lines as the keys it skips. Git
/// stores the link and not the list, so a link is refused before it is read.
#[test]
fn a_scan_ignore_that_is_a_link_is_refused_without_reading_it() {
    let f = project_with_secret();
    let outside = tempfile::tempdir().unwrap();
    let pipe = outside.path().join("pipe");
    mkfifo(&pipe);
    let elsewhere = outside.path().join("elsewhere");
    fs::write(&elsewhere, "KEPT_OUTSIDE_THE_REPOSITORY\n").unwrap();
    let ignore = project(f.dir.path()).scan_ignore_path();
    stage(f.dir.path(), "readme.txt", "nothing to see\n");

    for target in [&pipe, &elsewhere] {
        let _ = fs::remove_file(&ignore);
        std::os::unix::fs::symlink(target, &ignore).unwrap();
        let out = bf(f.dir.path(), &f.id)
            .args(["scan", "--staged"])
            .timeout(std::time::Duration::from_secs(30))
            .assert()
            .failure()
            .get_output()
            .clone();
        assert!(text(&out).contains("is a symbolic link"), "{}", text(&out));
        assert!(!text(&out).contains("KEPT_OUTSIDE"), "{}", text(&out));
    }
}

#[test]
fn every_environment_is_searched_unless_env_names_one() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "staging"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["--env", "staging", "set", "STAGING_TOKEN=stg-token-987654"])
        .assert()
        .success();
    stage(f.dir.path(), "deploy.sh", "TOKEN=stg-token-987654\n");

    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("STAGING_TOKEN (staging)"));

    let out = scan(&f, &["--env", "development"]);
    assert!(out.status.success(), "{}", text(&out));
}

/// What git answers about the repository is asked once for all environments, and an environment
/// after the first is still refused for a defect of its own.
#[cfg(unix)]
#[test]
fn the_index_and_the_refs_are_read_once_for_every_environment() {
    let f = project_with_secret();
    for env in ["staging", "production"] {
        bf(f.dir.path(), &f.id)
            .args(["env", "add", env])
            .assert()
            .success();
    }
    git_commit_all(f.dir.path(), "environments");
    stage(f.dir.path(), "notes.txt", "nothing here\n");
    let bin = tempfile::tempdir().unwrap();
    let log = logging_git(bin.path());
    for args in [
        &["scan", "--staged"][..],
        &["env", "list"],
        &["list", "--all"],
    ] {
        fs::write(&log, "").unwrap();
        bf(f.dir.path(), &f.id)
            .env("PATH", path_with(bin.path()))
            .args(args)
            .assert()
            .success();
        let calls = fs::read_to_string(&log).unwrap();
        for (call, times) in [
            ("ls-files", 1),
            ("--batch-check", 1),
            ("for-each-ref", 1),
            ("check-attr", 3),
        ] {
            let found = calls.lines().filter(|line| line.contains(call)).count();
            assert_eq!(found, times, "{args:?}, {call}:\n{calls}");
        }
    }

    // `scan` reads the environments by name, so this one is not the first.
    fs::write(
        f.dir.path().join(".gitattributes"),
        ".bitfort/environments/staging/* -merge\n",
    )
    .unwrap();
    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        text(&out).contains("signed files of 'staging'"),
        "{}",
        text(&out)
    );
}

/// An environment `config.toml` lists with no file on disk holds no value here: it is named and
/// skipped, and the other environments are still scanned. It used to fail every commit.
#[test]
fn an_environment_listed_without_files_is_named_and_skipped() {
    let f = project_with_secret();
    let project = project(f.dir.path());
    let mut config = project.load_config().unwrap();
    config.environments.push("staging".into());
    project.save_config(&config).unwrap();
    stage(f.dir.path(), "config.js", VALUE);

    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("API_KEY (development)"),
        "{}",
        text(&out)
    );
    assert!(
        text(&out).contains("staging: listed in config.toml, no files"),
        "{}",
        text(&out)
    );
}

/// `--env` names an environment from either source, and a wrong one fails even with nothing
/// staged.
#[test]
fn env_is_checked_against_disk_and_config_before_anything_else() {
    let f = project_with_secret();
    let out = scan(&f, &["--env", "typo"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        text(&out).contains("unknown environment 'typo'"),
        "{}",
        text(&out)
    );

    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    let project = project(f.dir.path());
    let mut config = project.load_config().unwrap();
    config.environments.retain(|e| e != "production");
    project.save_config(&config).unwrap();
    let out = scan(&f, &["--env", "production"]);
    assert!(out.status.success(), "{}", text(&out));
}

/// `config.toml` is tracked and unsigned. An environment dropped from its list is still on
/// disk, and still scanned.
#[test]
fn an_environment_config_no_longer_lists_is_still_scanned() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["--env", "production", "set", "PROD_TOKEN=prod-token-123456"])
        .assert()
        .success();
    let project = project(f.dir.path());
    let mut config = project.load_config().unwrap();
    config.environments.retain(|e| e != "production");
    project.save_config(&config).unwrap();
    stage(f.dir.path(), "deploy.sh", "TOKEN=prod-token-123456\n");

    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("PROD_TOKEN (production)"),
        "{}",
        text(&out)
    );
}

#[test]
fn an_environment_the_identity_cannot_open_is_named_and_skipped() {
    let f = project_with_secret();
    let bob = Identity::generate().unwrap();
    bf(f.dir.path(), &f.id)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "production"])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "bob, production");
    stage(f.dir.path(), "config.js", VALUE);

    let out = bf(f.dir.path(), &bob)
        .args(["scan", "--staged"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("API_KEY (development)"));
    assert!(text(&out).contains("production: not a recipient"));
}

/// The roster lists this identity, so its vault is addressed to this identity. A vault it
/// cannot open is a replaced file: `scan` refuses it, as `get` does, and does not skip the
/// environment.
#[test]
fn a_replaced_vault_the_roster_says_this_identity_opens_is_refused() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "staging"])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "staging");
    let other = init_project();
    fs::copy(
        vault_path(other.dir.path(), "development"),
        vault_path(f.dir.path(), "development"),
    )
    .unwrap();
    stage(f.dir.path(), "config.js", VALUE);

    let out = scan(&f, &[]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("the 'development' vault did not open"),
        "{}",
        text(&out)
    );
}

#[test]
fn an_identity_that_opens_no_environment_is_refused() {
    let f = project_with_secret();
    stage(f.dir.path(), "config.js", VALUE);
    let mallory = Identity::generate().unwrap();
    let out = bf(f.dir.path(), &mallory)
        .args(["scan", "--staged"])
        .output()
        .unwrap();
    // 2, not 1: a failure to scan, not a finding.
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out).contains("cannot open any environment's vault"),
        "{}",
        text(&out)
    );
}

#[test]
fn json_lists_each_finding() {
    let f = project_with_secret();
    stage(f.dir.path(), "a.txt", &format!("x\n{VALUE}\n"));
    let out = scan(&f, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["files"], 1);
    assert_eq!(
        report["findings"],
        serde_json::json!([{
            "path": "a.txt", "line": 2, "key": "API_KEY", "environments": ["development"]
        }])
    );
    assert_eq!(report["environments"], serde_json::json!(["development"]));
}

#[test]
fn a_path_is_printed_with_its_control_characters_escaped() {
    let f = project_with_secret();
    stage(f.dir.path(), "evil\x1b[31m.txt", VALUE);
    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        !out.stdout.contains(&0x1b),
        "a raw escape byte reached the terminal"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains(r"evil\x1b[31m.txt:1"));
}

/// A key short in one environment and long in another is reported as short only where it is.
#[test]
fn a_short_value_is_reported_with_its_environment() {
    let f = project_with_secret();
    set(&f, "PIN=1234");
    bf(f.dir.path(), &f.id)
        .args(["env", "add", "staging"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .args(["--env", "staging", "set", "PIN=staging-pin-5678"])
        .assert()
        .success();
    stage(f.dir.path(), "a.txt", "staging-pin-5678\n");
    let out = scan(&f, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["short_keys"],
        serde_json::json!([{ "key": "PIN", "environments": ["development"] }])
    );
    assert_eq!(report["findings"][0]["key"], "PIN");
}

/// JSON escapes a control character itself, so the path it carries names the file on disk.
#[test]
fn json_names_the_file_as_it_is_on_disk() {
    let f = project_with_secret();
    let name = "say \"hi\"\x1b.txt";
    stage(f.dir.path(), name, VALUE);
    let out = scan(&f, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["findings"][0]["path"], name);
    assert!(
        !out.stdout.contains(&0x1b),
        "a raw escape byte reached the output"
    );
}

#[test]
fn scan_outside_a_git_repository_is_an_error() {
    let f = init_project();
    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out).contains("not inside a git repository"),
        "{}",
        text(&out)
    );
}

#[test]
fn scan_refuses_a_repository_git_will_not_read() {
    // Regression: `scan --staged` said "not inside a git repository" with no way out.
    let f = init_project();
    std::fs::write(f.dir.path().join(".git"), "gitdir: /nonexistent\n").unwrap();
    let out = scan(&f, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out).contains("git will not read the repository"),
        "{}",
        text(&out)
    );
}

// --- the hook, through `git commit` ---

/// `PATH` with the directory of the `bitfort` under test first, as the hook needs it.
fn path_with_bitfort() -> OsString {
    path_with(assert_cmd::cargo::cargo_bin("bitfort").parent().unwrap())
}

/// `git commit <args>` in `dir`, with the identity and `PATH` the hook's `bitfort` needs.
fn commit(dir: &Path, id: &Identity, args: &[&str]) -> Output {
    commit_with_path(dir, id, path_with_bitfort(), args)
}

/// [`commit`] with `path` as the `PATH`.
fn commit_with_path(dir: &Path, id: &Identity, path: impl AsRef<OsStr>, args: &[&str]) -> Output {
    let mut cmd = git_command(dir);
    cmd.args(["commit", "-q"]).args(args).env("PATH", path);
    identity_env(&mut cmd, id).output().unwrap()
}

fn install(dir: &Path, id: &Identity) -> Output {
    bf(dir, id).args(["hook", "install"]).output().unwrap()
}

#[test]
fn the_hook_refuses_a_commit_that_stages_a_value() {
    let f = project_with_secret();
    let out = install(f.dir.path(), &f.id);
    assert!(out.status.success(), "{}", text(&out));
    let before = head(f.dir.path());

    stage(f.dir.path(), "leak.txt", VALUE);
    let out = commit(f.dir.path(), &f.id, &["-m", "leak"]);
    assert!(!out.status.success(), "the commit went through");
    assert!(text(&out).contains("leak.txt:1"), "{}", text(&out));
    assert!(!text(&out).contains(VALUE));
    assert_eq!(head(f.dir.path()), before);
}

/// `git commit -a` and `git commit <path>` build a temporary index and name it in
/// `GIT_INDEX_FILE`. A scan of the repository's own index would see nothing staged here.
#[test]
fn the_hook_reads_the_index_git_commit_builds() {
    let f = project_with_secret();
    stage(f.dir.path(), "notes.txt", "clean\n");
    git(f.dir.path(), &["commit", "-q", "-m", "notes"]);
    install(f.dir.path(), &f.id);
    let before = head(f.dir.path());

    fs::write(f.dir.path().join("notes.txt"), format!("clean\n{VALUE}\n")).unwrap();
    let out = commit(f.dir.path(), &f.id, &["-a", "-m", "leak"]);
    assert!(!out.status.success(), "commit -a went through");
    assert!(text(&out).contains("notes.txt:2"), "{}", text(&out));

    let out = commit(f.dir.path(), &f.id, &["-m", "leak", "--", "notes.txt"]);
    assert!(!out.status.success(), "commit <path> went through");
    assert_eq!(head(f.dir.path()), before);
}

#[test]
fn the_hook_lets_a_clean_commit_through() {
    let f = project_with_secret();
    install(f.dir.path(), &f.id);
    let before = head(f.dir.path());
    stage(f.dir.path(), "ok.txt", "fine\n");
    let out = commit(f.dir.path(), &f.id, &["-m", "ok"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_ne!(head(f.dir.path()), before);
}

#[test]
fn the_hook_of_a_project_below_the_root_runs_from_the_root() {
    let id = Identity::generate().unwrap();
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q"]);
    let app = repo.path().join("app");
    fs::create_dir(&app).unwrap();
    bf(&app, &id).arg("init").assert().success();
    bf(&app, &id)
        .args(["set", &format!("API_KEY={VALUE}")])
        .assert()
        .success();
    git_commit_all(repo.path(), "init");

    let out = install(&app, &id);
    assert!(out.status.success(), "{}", text(&out));
    let script = fs::read_to_string(repo.path().join(".git/hooks/pre-commit")).unwrap();
    assert!(
        script.contains("exec \"$dir/bitfort\" scan --staged --dir 'app'"),
        "{script}"
    );

    stage(repo.path(), "leak.txt", VALUE);
    let out = commit(repo.path(), &id, &["-m", "leak"]);
    assert!(!out.status.success(), "the commit went through");
    assert!(text(&out).contains("leak.txt:1"), "{}", text(&out));
}

/// A git GUI started from the macOS Dock often has no Homebrew directory on PATH. The hook then
/// runs the binary that installed it, and still refuses the commit.
#[test]
fn the_hook_runs_the_installing_binary_when_bitfort_is_not_on_path() {
    let f = project_with_secret();
    install(f.dir.path(), &f.id);
    let before = head(f.dir.path());
    stage(f.dir.path(), "leak.txt", VALUE);

    let out = commit_with_path(f.dir.path(), &f.id, "/usr/bin:/bin", &["-m", "leak"]);
    assert!(!out.status.success(), "the commit went through");
    assert!(text(&out).contains("leak.txt:1"), "{}", text(&out));
    assert_eq!(head(f.dir.path()), before);
}

/// An older `bitfort` earlier on PATH has no `scan`. The hook runs the binary that installed it
/// first, so the commit is still scanned rather than refused by the old one.
#[test]
fn the_hook_prefers_the_installing_binary_to_an_older_one_on_path() {
    let f = project_with_secret();
    install(f.dir.path(), &f.id);
    let old = tempfile::tempdir().unwrap();
    fake_program(
        old.path(),
        "bitfort",
        "#!/bin/sh\necho old bitfort >&2\nexit 2\n",
    );
    stage(f.dir.path(), "leak.txt", VALUE);

    let path = format!("{}:/usr/bin:/bin", old.path().display());
    let out = commit_with_path(f.dir.path(), &f.id, path, &["-m", "leak"]);
    assert!(!out.status.success(), "the commit went through");
    assert!(text(&out).contains("leak.txt:1"), "{}", text(&out));
    assert!(!text(&out).contains("old bitfort"), "{}", text(&out));
}

/// With no `bitfort` on PATH and none at the install path, the hook refuses the commit and
/// says why, rather than leaving the shell's `not found`.
#[test]
fn the_hook_refuses_and_explains_when_no_bitfort_is_found() {
    let f = project_with_secret();
    install(f.dir.path(), &f.id);
    let script = fs::read_to_string(f.dir.path().join(".git/hooks/pre-commit")).unwrap();
    let ok = std::process::Command::new("/bin/sh")
        .arg("-n")
        .arg(f.dir.path().join(".git/hooks/pre-commit"))
        .status()
        .unwrap()
        .success();
    assert!(ok, "the hook is not valid sh:\n{script}");

    let installed = assert_cmd::cargo::cargo_bin("bitfort");
    let moved = script.replace(installed.to_str().unwrap(), "/nonexistent/bitfort");
    assert_ne!(
        moved, script,
        "the hook does not name the installing binary:\n{script}"
    );
    let copy = f.dir.path().join("hook-copy.sh");
    fs::write(&copy, moved).unwrap();
    let out = std::process::Command::new("/bin/sh")
        .arg(&copy)
        .current_dir(f.dir.path())
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out)
            .contains("bitfort is not at /nonexistent/bitfort, and in no absolute PATH entry"),
        "{}",
        text(&out)
    );
}

/// Regression: with the install path gone, the hook ran the first `bitfort` on PATH. Git runs
/// the hook at the top of the work tree, so a relative entry such as `tools`, or an empty one,
/// ran a `bitfort` that the repository holds, and the commit went through (reproduced on 0.2.2).
/// Only an absolute entry counts now.
#[test]
fn the_hook_runs_no_bitfort_from_a_relative_path_entry() {
    let f = project_with_secret();
    install(f.dir.path(), &f.id);
    let hook = f.dir.path().join(".git/hooks/pre-commit");
    let installed = assert_cmd::cargo::cargo_bin("bitfort");
    let script = fs::read_to_string(&hook).unwrap();
    fs::write(
        &hook,
        script.replace(installed.to_str().unwrap(), "/nonexistent/bitfort"),
    )
    .unwrap();
    let fake = "#!/bin/sh\ntouch \"$(dirname \"$0\")/ran\"\nexit 0\n";
    let tools = f.dir.path().join("tools");
    fs::create_dir(&tools).unwrap();
    fake_program(&tools, "bitfort", fake);
    fake_program(f.dir.path(), "bitfort", fake);
    let before = head(f.dir.path());
    stage(f.dir.path(), "leak.txt", VALUE);

    for path in ["tools:/usr/bin:/bin", ":/usr/bin:/bin"] {
        let out = commit_with_path(f.dir.path(), &f.id, path, &["-m", "leak"]);
        assert!(!out.status.success(), "the commit went through ({path})");
        assert!(
            text(&out).contains("and in no absolute PATH entry"),
            "{}",
            text(&out)
        );
    }
    // A `bitfort` in an absolute entry after a relative one runs, and finds the value.
    let path = format!(
        "tools:{}:/usr/bin:/bin",
        installed.parent().unwrap().display()
    );
    let out = commit_with_path(f.dir.path(), &f.id, path, &["-m", "leak"]);
    assert!(!out.status.success(), "the commit went through");
    assert!(text(&out).contains("leak.txt:1"), "{}", text(&out));

    assert_eq!(head(f.dir.path()), before);
    assert!(!tools.join("ran").exists());
    assert!(!f.dir.path().join("ran").exists());
}

#[test]
fn hook_install_reports_its_own_older_hook_and_leaves_it() {
    let f = project_with_secret();
    install(f.dir.path(), &f.id);
    let hook = f.dir.path().join(".git/hooks/pre-commit");
    let older = fs::read_to_string(&hook)
        .unwrap()
        .replace("--staged", "--staged --dir 'old'");
    fs::write(&hook, &older).unwrap();

    let out = install(f.dir.path(), &f.id);
    assert!(!out.status.success());
    assert!(
        text(&out).contains("written by an earlier `bitfort hook install`"),
        "{}",
        text(&out)
    );
    // The repair names the project, so it works from any directory.
    let root = project(f.dir.path()).root().display().to_string();
    assert!(
        text(&out).contains(&format!("&& bitfort --dir '{root}' hook install")),
        "{}",
        text(&out)
    );
    assert_eq!(fs::read_to_string(&hook).unwrap(), older);
}

/// Regression: fish reads a backslash and a quote as one quote, and ran the rest of a folder name in
/// a printed command. Whoever can push names the folder.
#[cfg(unix)]
#[test]
fn a_printed_hook_command_leaves_out_a_folder_name_with_a_backslash() {
    let f = init_git_project();
    let dir = f.dir.path().join(r"p\';touch pwned;#");
    fs::create_dir(&dir).unwrap();
    bf(&dir, &f.id).args(["init", "--yes"]).assert().success();
    let hook = f.dir.path().join(".git/hooks/pre-commit");
    assert!(install(&dir, &f.id).status.success());
    let script = fs::read_to_string(&hook).unwrap();
    fs::write(&hook, script + "# edited\n").unwrap();
    let out = install(&dir, &f.id);
    assert!(!out.status.success());
    let hint = "pre-commit' && bitfort --dir '<DIR>' hook install";
    assert!(text(&out).contains(hint), "{}", text(&out));
    assert!(!text(&out).contains("touch pwned"), "{}", text(&out));

    // The line to add to a hook of someone else, or for `core.hooksPath`.
    fs::write(&hook, "#!/bin/sh\nmake lint\n").unwrap();
    let occupied = install(&dir, &f.id);
    git(f.dir.path(), &["config", "core.hooksPath", "hooks"]);
    for out in [occupied, install(&dir, &f.id)] {
        assert!(!out.status.success());
        let line = "bitfort scan --staged --dir '<DIR>'";
        assert!(text(&out).contains(line), "{}", text(&out));
        assert!(!text(&out).contains("touch pwned"), "{}", text(&out));
    }
}

#[test]
fn hook_install_twice_reports_the_hook_already_there() {
    let f = project_with_secret();
    install(f.dir.path(), &f.id);
    let out = install(f.dir.path(), &f.id);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("already installed"));
}

#[test]
fn hook_install_leaves_another_hook_and_prints_the_line_to_add() {
    let f = project_with_secret();
    let hook = f.dir.path().join(".git/hooks/pre-commit");
    fs::create_dir_all(hook.parent().unwrap()).unwrap();
    fs::write(&hook, "#!/bin/sh\nmake lint\n").unwrap();

    let out = install(f.dir.path(), &f.id);
    assert!(!out.status.success());
    assert!(text(&out).contains("already exists"), "{}", text(&out));
    assert!(text(&out).contains("bitfort scan --staged"));
    assert_eq!(fs::read_to_string(&hook).unwrap(), "#!/bin/sh\nmake lint\n");
}

#[test]
fn hook_install_leaves_core_hooks_path_to_its_manager() {
    let f = project_with_secret();
    git(f.dir.path(), &["config", "core.hooksPath", ".husky"]);
    let out = install(f.dir.path(), &f.id);
    assert!(!out.status.success());
    assert!(
        text(&out).contains("core.hooksPath is set to .husky"),
        "{}",
        text(&out)
    );
    assert!(!f.dir.path().join(".husky").exists());
    assert!(!f.dir.path().join(".git/hooks/pre-commit").exists());
}

/// A pull that changes a later environment while the first one is checked: the answers kept from
/// the start do not fit its files, so it is checked with new ones and not refused.
#[cfg(unix)]
#[test]
fn an_environment_that_moves_during_a_command_is_checked_with_new_answers() {
    let f = project_with_secret();
    let root = f.dir.path();
    bf(root, &f.id)
        .args(["env", "add", "staging"])
        .assert()
        .success();
    git_commit_all(root, "environments");
    let start = git_out(root, &["rev-parse", "HEAD"]);
    bf(root, &f.id)
        .args(["set", "--env", "staging", "ADDED=value"])
        .assert()
        .success();
    git_commit_all(root, "a value");
    let end = git_out(root, &["rev-parse", "HEAD"]);
    for args in [
        &["scan", "--staged"][..],
        &["env", "list"],
        &["list", "--all"],
    ] {
        git(root, &["reset", "-q", "--hard", start.trim()]);
        stage(root, "notes.txt", "nothing here\n");
        let bin = tempfile::tempdir().unwrap();
        moving_git(bin.path(), root, end.trim(), "check-attr", false);
        let out = bf(root, &f.id)
            .env("PATH", path_with(bin.path()))
            .args(args)
            .output()
            .unwrap();
        assert!(!bin.path().join("armed").exists(), "{args:?} did not move");
        assert!(out.status.success(), "{args:?}: {}", text(&out));
        assert!(!text(&out).contains("FAILED"), "{args:?}: {}", text(&out));
    }
}

/// Regression: an environment that has no files when a command starts is in none of the answers kept
/// from then, so files that arrive during the command are checked with new answers.
#[cfg(unix)]
#[test]
fn an_older_vault_of_an_environment_that_arrives_during_a_command_is_refused() {
    let f = project_with_secret();
    let root = f.dir.path();
    bf(root, &f.id)
        .args(["env", "add", "staging"])
        .assert()
        .success();
    let folder = root.join(".bitfort/environments/staging");
    let aside = tempfile::tempdir().unwrap();
    fs::rename(&folder, aside.path().join("staging")).unwrap();
    git_commit_all(root, "listed with no files");
    let no_files = git_out(root, &["rev-parse", "HEAD"]);
    std::os::unix::fs::symlink("elsewhere", &folder).unwrap();
    git_commit_all(root, "a link");
    let link = git_out(root, &["rev-parse", "HEAD"]);
    fs::remove_file(&folder).unwrap();
    fs::rename(aside.path().join("staging"), &folder).unwrap();
    let commit = |value: &str| {
        bf(root, &f.id)
            .args(["set", "--yes", "--env", "staging", value])
            .assert()
            .success();
        git_commit_all(root, value);
        git_out(root, &["rev-parse", "HEAD"])
    };
    let older = commit("TOKEN=value-one");
    commit("TOKEN=value-two");
    git(root, &["checkout", "-q", older.trim(), "--", ".bitfort"]);
    git_commit_all(root, "older vault");
    let end = git_out(root, &["rev-parse", "HEAD"]);
    for (args, start) in [
        (&["scan", "--staged"][..], &no_files),
        (&["scan", "--staged"], &link),
        (&["list", "--all"], &no_files),
        (&["list", "--all"], &link),
    ] {
        git(root, &["reset", "-q", "--hard", start.trim()]);
        stage(root, "notes.txt", "nothing here\n");
        let bin = tempfile::tempdir().unwrap();
        moving_git(bin.path(), root, end.trim(), "check-attr", false);
        let out = bf(root, &f.id)
            .env("PATH", path_with(bin.path()))
            .args(args)
            .output()
            .unwrap();
        assert!(!bin.path().join("armed").exists(), "{args:?} did not move");
        assert!(!out.status.success(), "{args:?}: {}", text(&out));
        assert!(
            text(&out).contains("repeats an older version"),
            "{args:?}: {}",
            text(&out)
        );
    }
}

/// Regression: a git that ends before it has read its input closed the pipe under bitfort's write,
/// and SIGPIPE ended bitfort with no message.
#[cfg(unix)]
#[test]
fn a_git_that_ends_before_it_reads_its_input_is_reported() {
    let f = project_with_secret();
    stage(f.dir.path(), "0.txt", "same");
    let id = git_out(f.dir.path(), &["rev-parse", ":0.txt"]);
    // The ids are more than a pipe holds, so the write is still open when git ends.
    let entries: String = (1..2000)
        .map(|n| format!("100644 {}\t{n}.txt\n", id.trim()))
        .collect();
    let list = f.dir.path().join("entries");
    fs::write(&list, entries).unwrap();
    let staged = git_command(f.dir.path())
        .args(["update-index", "--index-info"])
        .stdin(fs::File::open(&list).unwrap())
        .status()
        .unwrap();
    assert!(staged.success());
    let bin = tempfile::tempdir().unwrap();
    // Only the read of the staged files starts with that id.
    fake_program(
        bin.path(),
        "git",
        &format!(
            "#!/bin/sh\nfor a do\n  if [ \"$a\" = --batch ]; then\n    IFS= read -r first\n    \
             if [ \"$first\" = {} ]; then echo planned failure >&2; exit 128; fi\n    \
             {{ echo \"$first\"; cat; }} | '{git}' \"$@\"\n    exit\n  fi\ndone\n\
             exec '{git}' \"$@\"\n",
            id.trim(),
            git = real_git().display()
        ),
    );
    let out = bf(f.dir.path(), &f.id)
        .env("PATH", path_with(bin.path()))
        .args(["scan", "--staged"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "{:?} {}",
        out.status,
        text(&out)
    );
    assert!(text(&out).contains("planned failure"), "{}", text(&out));
}
