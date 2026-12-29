//! End-to-end coverage for `bitfort status`, including the MCP/pipe-safety
//! guarantee that human-facing chrome never leaks escape codes into piped
//! output (an MCP host or script consuming `bitfort` must get clean bytes).

use crate::common::*;
use predicates::prelude::*;

#[test]
fn status_reports_posture_on_a_fresh_project() {
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("BitFort"))
        .stdout(predicate::str::contains("anchor"))
        .stdout(predicate::str::contains("roster"))
        .stdout(predicate::str::contains("vault"))
        // The open CLI has no paid tier, so there is no license line to report. The label is a
        // line's first word, or its second after a one-character glyph. The bare word can be one
        // of the six anchor words: "license" is in the BIP-39 list.
        .stdout(predicate::function(|out: &str| {
            !out.lines().any(|line| {
                let mut words = line.split_whitespace();
                let first = words.next();
                let label = if first.is_some_and(|w| w.chars().count() == 1) {
                    words.next()
                } else {
                    first
                };
                label == Some("license")
            })
        }));
}

#[test]
fn status_flags_a_non_git_project() {
    // A bare `init` is not a git repo, so status must surface the best-effort warning
    // and steer the user toward `git init`.
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("not a git repo"))
        .stdout(predicate::str::contains("git init"));
}

#[test]
fn an_uncommitted_roster_does_not_count_as_rollback_protection() {
    // The ceiling used to come back as `Enforced { highest: 0 }` whenever the repository had
    // any commit at all, even one that never touched `.bitfort`. Zero is not a ceiling: every
    // roster starts at v1, so `>= 0` accepts anything. Invariant 3 wants a witness that cannot
    // run reported, never folded into a zero.
    let f = init_project();
    git(f.dir.path(), &["init", "-q"]);
    std::fs::write(f.dir.path().join("README.md"), "unrelated\n").unwrap();
    git(f.dir.path(), &["add", "README.md"]);
    git(f.dir.path(), &["commit", "-q", "-m", "unrelated"]);

    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("never been committed"))
        .stdout(predicate::str::contains("all set").not());

    bf(f.dir.path(), &f.id)
        .args(["verify", "--strict"])
        .assert()
        .failure();

    // Committing `.bitfort` is what turns it on.
    git_commit_all(f.dir.path(), "commit bitfort");
    bf(f.dir.path(), &f.id)
        .args(["verify", "--strict"])
        .assert()
        .success();
}

#[test]
fn every_write_path_reports_an_absent_rollback_witness() {
    // Read paths warned; write paths did not, so `set`, `import`, `rotate` and the membership
    // commands changed the roster and the vault in a shallow clone or outside a repository
    // with no word that a downgrade would not be caught. The warning now sits at the one
    // verification call all of them share.
    let f = init_project();
    let bob = bitfort_core::Identity::generate().unwrap();
    let invite = invite_for(&bob, "bob");
    std::fs::write(f.dir.path().join("seed.env"), "SEEDED=1\n").unwrap();

    for args in [
        vec!["set", "API_KEY=x"],
        vec!["import", "seed.env"],
        vec!["rotate"],
        vec!["unset", "API_KEY", "--yes"],
        vec!["member", "add", &invite],
        vec!["member", "rm", "bob", "--yes"],
        vec!["env", "add", "staging"],
    ] {
        bf(f.dir.path(), &f.id)
            .args(&args)
            .assert()
            .success()
            .stderr(predicate::str::contains(
                "rollback protection is not enforced here",
            ));
    }
}

#[test]
fn a_bare_repository_planted_in_the_project_folder_does_not_hide_a_rollback() {
    // Regression: a bare repository committed into the project folder (`HEAD`, `objects/`,
    // `refs/`, and a `config` that gives them a work tree) answered instead of the repository
    // (see `git::repo_root`). Git 2.38 and later refused it, which read as "not a git
    // repository", so anti-rollback was only a warning; older git read it as the repository.
    // Either way a removed member put the old roster back, and the next secret a maintainer set
    // reached that member. The real history catches the rollback, with the git installed and
    // with one that ignores `safe.bareRepository`.
    use bitfort_core::Identity;
    use std::fs;

    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let repo = tempfile::tempdir().unwrap();
    let app = repo.path().join("app");
    fs::create_dir(&app).unwrap();
    git(repo.path(), &["init", "-q"]);
    bf(&app, &alice)
        .args(["init", "--name", "alice", "--no-agents-md"])
        .assert()
        .success();
    git_commit_all(repo.path(), "init");
    bf(&app, &alice)
        .args(["member", "add", &invite_for(&bob, "bob")])
        .assert()
        .success();
    git_commit_all(repo.path(), "add bob");
    let env_dir = project(&app).env_dir("development");
    let v2: Vec<(String, Vec<u8>)> = ["keys.json", "chain.json", "vault.enc"]
        .into_iter()
        .map(|name| (name.to_string(), fs::read(env_dir.join(name)).unwrap()))
        .collect();
    bf(&app, &alice)
        .args(["member", "rm", "bob", "--yes"])
        .assert()
        .success();
    git_commit_all(repo.path(), "remove bob");

    // bob's commit: the environment as it was at v2, and a bare repository's files beside it.
    for (name, bytes) in &v2 {
        fs::write(env_dir.join(name), bytes).unwrap();
    }
    fs::create_dir_all(app.join("objects")).unwrap();
    fs::create_dir_all(app.join("refs")).unwrap();
    fs::write(app.join("objects/keep"), "").unwrap();
    fs::write(app.join("refs/keep"), "").unwrap();
    fs::write(app.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        app.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tworktree = .\n",
    )
    .unwrap();
    git_commit_all(repo.path(), "bob");

    let old_git_dir = tempfile::tempdir().unwrap();
    old_git(old_git_dir.path());

    for path in [
        std::env::var_os("PATH").unwrap(),
        path_with(old_git_dir.path()),
    ] {
        for args in [vec!["set", "NEW_SECRET=x"], vec!["list"], vec!["verify"]] {
            bf(&app, &alice)
                .env("PATH", &path)
                .args(&args)
                .assert()
                .failure()
                .stderr(predicate::str::contains("downgrade rejected"));
        }
        bf(&app, &bob)
            .env("PATH", &path)
            .arg("list")
            .assert()
            .failure()
            .stderr(predicate::str::contains("downgrade rejected"));
    }
}

#[test]
fn status_refuses_a_repository_git_will_not_read() {
    // Regression: `status` listed every `.env` as untracked where git will not read the
    // repository (a `.git` that names no repository stands in for one another user owns).
    let f = init_project();
    std::fs::write(f.dir.path().join(".env"), "NEW_KEY=abc\n").unwrap();
    std::fs::write(f.dir.path().join(".git"), "gitdir: /nonexistent\n").unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("git will not read the repository"))
        .stdout(predicate::str::contains("untracked").not());
}

#[test]
fn the_safe_directory_advice_says_to_trust_only_a_repository_you_created() {
    // Git's fix for a repository another user owns is a `safe.directory` exception, and bitfort
    // passed it on as it was. A `.git` that someone else put in a folder above the project
    // (`/tmp/.git`) gets the same advice, and git runs commands that its config names. Git's
    // own test switch makes it treat the repository as another user's; the global and system
    // config are left out, since a `safe.directory` exception there (CI runners set one) turns
    // the switch off.
    let f = init_git_project();
    let bin = tempfile::tempdir().unwrap();
    fake_program(
        bin.path(),
        "git",
        &format!(
            "#!/bin/sh\nGIT_TEST_ASSUME_DIFFERENT_OWNER=1 GIT_CONFIG_NOSYSTEM=1 \
             GIT_CONFIG_GLOBAL=/dev/null exec '{}' \"$@\"\n",
            real_git().display()
        ),
    );
    let out = bf(f.dir.path(), &f.id)
        .env("PATH", path_with(bin.path()))
        .args(["get", "API_KEY"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("safe.directory"))
        .get_output()
        .stderr
        .clone();
    // On a line of its own: git's advice ends with the path, which the caution ran into.
    let stderr = String::from_utf8(out).unwrap();
    assert!(
        stderr.lines().any(|line| line
            .trim_start()
            .starts_with("Add that exception only for a repository that you or your CI created")),
        "{stderr}"
    );
}

#[test]
fn status_in_a_repository_with_no_commits_says_to_commit() {
    // Found with the released 0.2.0: in a repository with no commits yet, `status` said "not a
    // git repository" and to run `git init`. What is missing is the commit.
    let f = init_project();
    git(f.dir.path(), &["init", "-q"]);
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("never been committed"))
        .stdout(predicate::str::contains("not a git repo").not());
}

#[test]
fn a_repository_with_no_commits_still_opens_the_vault() {
    // Found in review for 0.2.1: the replay check has no history to read in a repository with no
    // commits, so nothing there was replaced. An error in place of that answer made `run`,
    // `verify` and `status` fail there, and only a hook test noticed.
    let f = init_project();
    let dir = f.dir.path();
    git(dir, &["init", "-q"]);
    bf(dir, &f.id)
        .args(["set", "API_KEY=sk_live_value"])
        .assert()
        .success();
    bf(dir, &f.id)
        .args(["run", "--", "printenv", "API_KEY"])
        .assert()
        .success()
        .stdout("sk_live_value\n");
    bf(dir, &f.id).arg("verify").assert().success();
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("unreadable").not());
}

#[test]
fn status_names_a_missing_vault_as_the_next_step() {
    // The `next_step` chain skipped `Unreadable`, so a deleted vault printed the failure line
    // and then "all set", while `verify` exited 1 on the same state.
    let f = init_git_project();
    let vault = bitfort_core::Project::discover(f.dir.path())
        .unwrap()
        .vault_path("development");
    std::fs::remove_file(vault).unwrap();

    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("missing or damaged"))
        .stdout(predicate::str::contains("all set").not());
}

#[test]
fn status_reports_a_healthy_committed_project() {
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("rollback"))
        .stdout(predicate::str::contains(
            "enforced against committed history",
        ))
        .stdout(predicate::str::contains("all set"));
}

#[test]
fn status_names_the_real_cause_when_identity_cannot_decrypt() {
    // Regression: a valid identity that is not a recipient of this vault must not be
    // told to run `keygen` (they already have an identity). Status must name the real
    // cause - the local identity can't decrypt - not "no local identity".
    let f = init_project();
    let stranger = bitfort_core::Identity::generate().unwrap();
    bf(f.dir.path(), &stranger)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("holds no seat here"))
        .stdout(predicate::str::contains("no local identity").not());
}

/// A missing seat is not a failure: `verify` passes for an identity the roster does not list.
/// A listed member whose vault was replaced fails it instead (tamper_matrix.rs).
#[test]
fn verify_passes_for_an_identity_with_no_seat() {
    let f = init_project();
    let stranger = bitfort_core::Identity::generate().unwrap();
    bf(f.dir.path(), &stranger)
        .arg("verify")
        .assert()
        .success()
        .stdout(predicate::str::contains("holds no seat here"));
}

#[test]
fn status_names_a_failing_identity_source() {
    // Regression: a configured identity source that fails is not "no local identity", and
    // `keygen` does not fix it. `verify` still exits 0 and reports the vault as not checked,
    // the same as with no identity, but `verify --strict` fails: in CI this is a broken
    // secret, and the gate would pass a vault it never authenticated (docs/SPEC.md §5.5). A git
    // project, so that the identity is the only thing `--strict` can fail on.
    let f = init_git_project();
    let sign = f.id.sign_secret();
    let bad = format!("{}!{}", &sign[..10], &sign[11..]);
    let why = "BITFORT_SIGN_IDENTITY is not valid base64: character 11 is wrong";
    let run = |args: &[&str]| {
        bf(f.dir.path(), &f.id)
            .env("BITFORT_SIGN_IDENTITY", &bad)
            .args(args)
            .assert()
    };
    run(&["status"])
        .success()
        .stdout(predicate::str::contains(why))
        .stdout(predicate::str::contains(
            "the local identity does not load - fix",
        ))
        .stdout(predicate::str::contains("keygen").not());
    run(&["--json", "status"])
        .success()
        .stdout(predicate::str::contains("\"identity-unusable\""))
        .stdout(predicate::str::contains(why));
    run(&["verify"])
        .success()
        .stdout(predicate::str::contains(why));
    run(&["verify", "--strict"])
        .code(1)
        .stdout(predicate::str::contains(why))
        .stderr(predicate::str::contains(
            "FAILED: --strict requires a local identity that loads",
        ));
    run(&["--json", "verify", "--strict"])
        .code(1)
        .stdout(predicate::str::contains("\"identity-unusable\""));
}

/// Regression: with no env identity and an OS keyring that cannot be reached, `status` told the
/// user to run `bitfort keygen`, and `keygen` failed on the same keyring. The vault line now
/// names the keyring error and the variables to set. The variables are set but empty, as a
/// GitHub Actions job from a fork gets them, so the test also checks that an empty pair counts
/// as no identity: the vault is not checked, and `verify --strict` passes. The advice says the
/// variables are empty; without that it told the user to set variables that were already set.
///
/// macOS only: `sandbox-exec` denies the keychain to the child, so each command reaches the
/// keyring and fails there, and the owner's keychain item is never read or written.
#[cfg(target_os = "macos")]
#[test]
fn an_unreachable_keyring_is_not_reported_as_no_identity() {
    let f = init_git_project();
    let run = |args: &[&str]| without_identity(f.dir.path(), args);
    let empty = "these are empty: BITFORT_IDENTITY, BITFORT_SIGN_IDENTITY)";
    run(&["status"])
        .success()
        .stdout(predicate::str::contains("no local identity: keyring error"))
        .stdout(predicate::str::contains(empty))
        .stdout(predicate::str::contains("keygen").not());
    run(&["--json", "status"])
        .success()
        .stdout(predicate::str::contains("\"no-keyring\""));
    run(&["verify", "--strict"])
        .success()
        .stdout(predicate::str::contains("no local identity: keyring error"));
    run(&["get", "API_KEY"])
        .failure()
        .stderr(predicate::str::contains("No usable identity source"))
        .stderr(predicate::str::contains(empty))
        .stderr(predicate::str::contains("no identity available").not())
        .stderr(predicate::str::contains("keygen").not());
}

/// Found in review for 0.2.1, older than it: git does not follow a `.gitignore` that is a link,
/// and `status` did. Committed as a link to a pipe, it made `status` wait forever.
#[test]
fn a_gitignore_that_links_to_a_pipe_is_not_followed() {
    let f = init_git_project();
    let dir = f.dir.path();
    let outside = tempfile::tempdir().unwrap();
    let pipe = outside.path().join("pipe");
    mkfifo(&pipe);
    std::fs::remove_file(dir.join(".gitignore")).unwrap();
    std::os::unix::fs::symlink(&pipe, dir.join(".gitignore")).unwrap();

    bf(dir, &f.id)
        .arg("status")
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success()
        .stdout(predicate::str::contains("not gitignored"));
}

/// Found in review for 0.2.1: on Linux a `.env` or `.env.example` that links to
/// `/proc/self/pagemap`, which procfs calls a regular file and which does not end, made `status`
/// read until it ran out of memory. Each file is read up to a limit.
#[test]
fn status_reads_a_dotenv_file_up_to_a_limit() {
    let f = init_project();
    let dir = f.dir.path();
    sparse(&dir.join(".env"), bitfort_core::project::FILE_LIMIT + 1);
    // procfs refuses a read whose length is not a multiple of 8, which the limit asks for at its
    // end, so that read ends with an error rather than at the limit.
    let linux = cfg!(target_os = "linux");
    if linux {
        std::os::unix::fs::symlink("/proc/self/pagemap", dir.join(".env.example")).unwrap();
    }
    let out = bf(dir, &f.id)
        .arg("status")
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&out.get_output().stdout);
    assert!(
        stdout.contains(".env cannot be read: it is larger than 16 MiB"),
        "{stdout}"
    );
    if linux {
        assert!(stdout.contains(".env.example cannot be read"), "{stdout}");
    }
}

/// The `dotenv_gitignored` field of `status --json` in `dir`.
fn json_gitignored(dir: &std::path::Path, id: &bitfort_core::Identity) -> serde_json::Value {
    let out = bf(dir, id)
        .args(["--json", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    v["dotenv_gitignored"].clone()
}

/// Found in review for 0.2.1: `status` matched the text `.env*` in the root `.gitignore`. It
/// said gitignored where git commits `.env` (a later `!.env`), and warned where a rule git
/// reads elsewhere ignores it. Git answers now, in a repository with no commits too.
#[test]
fn status_asks_git_whether_dotenv_files_are_ignored() {
    let f = init_project();
    let dir = f.dir.path();
    git(dir, &["init", "-q"]);

    std::fs::write(dir.join(".gitignore"), ".env*\n!.env\n").unwrap();
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("not gitignored: .env\n"));
    assert_eq!(json_gitignored(dir, &f.id), false);
    // Once `.bitfort` is committed, the rule is the next step.
    git_commit_all(dir, "init");
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "add `.env*` as the last line of `.gitignore`",
        ));

    std::fs::remove_file(dir.join(".gitignore")).unwrap();
    std::fs::write(dir.join(".git/info/exclude"), ".env*\n").unwrap();
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("gitignored"))
        .stdout(predicate::str::contains("not gitignored").not());
    assert_eq!(json_gitignored(dir, &f.id), true);

    // Each file that is not a template is named; a template lists keys on purpose.
    std::fs::write(dir.join(".gitignore"), ".env\n.env.local\n").unwrap();
    std::fs::remove_file(dir.join(".git/info/exclude")).unwrap();
    std::fs::write(dir.join(".env.production"), "").unwrap();
    std::fs::write(dir.join(".env.example"), "").unwrap();
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "not gitignored: .env.production\n",
        ));

    // Outside a git repository nothing commits a file.
    let outside = init_project();
    bf(outside.dir.path(), &outside.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "not checked - not a git repository",
        ))
        .stdout(predicate::str::contains("gitignored").not());
    assert_eq!(
        json_gitignored(outside.dir.path(), &outside.id),
        serde_json::Value::Null
    );
}

#[test]
fn status_names_who_last_wrote_the_vault() {
    // The vault's signature lives inside the ciphertext, where no diff shows it. `status`
    // is where a reviewer sees who signed the payload they are about to trust.
    let f = init_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "K=v"])
        .assert()
        .success();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("signed by"));
}

#[test]
fn status_reports_no_vault_read_when_the_roster_does_not_verify() {
    // Without a verified roster there is nothing to authenticate the vault against, so the
    // readout must say that rather than claim the local identity cannot decrypt.
    let f = init_project();
    let path = f
        .dir
        .path()
        .join(".bitfort/environments/development/keys.json");
    let tampered = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"role\": \"maintainer\"", "\"role\": \"member\"");
    std::fs::write(&path, tampered).unwrap();

    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("the roster does not verify"));
}

#[test]
fn status_emits_color_under_clicolor_force() {
    // CLICOLOR_FORCE forces color even when piped, so `bitfort status | less -R` stays
    // colored. (This is the color-force side of the decoupling; layout is unaffected.)
    let f = init_project();
    let assert = bf(f.dir.path(), &f.id)
        .env("CLICOLOR_FORCE", "1")
        .arg("status")
        .assert()
        .success();
    assert!(
        assert.get_output().stdout.contains(&0x1b),
        "expected ANSI color under CLICOLOR_FORCE"
    );
}

#[test]
fn status_output_is_free_of_ansi_when_piped() {
    // assert_cmd captures stdout through a pipe (not a TTY), so color must
    // auto-strip: no ESC byte may reach a machine consumer or a wrapped stdio
    // protocol like MCP.
    let f = init_project();
    let assert = bf(f.dir.path(), &f.id).arg("status").assert().success();
    let stdout = &assert.get_output().stdout;
    assert!(
        !stdout.contains(&0x1b),
        "piped status stdout contained ANSI escapes"
    );
}

const SECRET: &str = "sk_live_0123456789";

/// A committed project whose vault holds `API_KEY`. Committed, so that the next step is not
/// the one that asks for a repository.
fn project_with_secret() -> Fixture {
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", &format!("API_KEY={SECRET}")])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "secret");
    f
}

#[test]
fn status_reports_no_plaintext_file_in_the_root() {
    let f = project_with_secret();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("no .env file in the project root"));
}

/// A plaintext `.env` that still holds a vault value is named with the key, never the value.
/// The value is in the vault, so the next step is to delete the file.
#[test]
fn status_names_a_dotenv_file_that_holds_a_vault_value() {
    let f = project_with_secret();
    std::fs::write(f.dir.path().join(".env"), format!("API_KEY={SECRET}\n")).unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(".env holds vault values: API_KEY"))
        .stdout(predicate::str::contains(
            "`.env` holds vault values in plaintext - delete it",
        ))
        .stdout(predicate::str::contains(SECRET).not());
}

/// Regression: git read the name in the printed `git rm --cached` as a pattern, and took other files
/// out of the index too.
#[test]
fn the_printed_git_rm_names_one_env_file() {
    let f = init_git_project();
    let dir = f.dir.path();
    bf(dir, &f.id)
        .args(["set", "API_KEY=hunter2hunter2"])
        .assert()
        .success();
    std::fs::write(dir.join(".env.a*"), "API_KEY=hunter2hunter2\n").unwrap();
    std::fs::write(dir.join(".env.ab"), "PORT=1\n").unwrap();
    git(dir, &["add", "-f", "."]);
    let out = bf(dir, &f.id).arg("status").output().unwrap();
    run_printed(&String::from_utf8(out.stdout).unwrap(), " rm ", dir);
    let tracked = git_command(dir)
        .args(["ls-files", ".env.a*"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&tracked.stdout), ".env.ab\n");
}

/// A file git tracks has its value in history: a failure, with `git rm --cached` and a change
/// of the credential as the next step. The exit code of `status` does not change.
#[test]
fn status_fails_a_tracked_dotenv_file_that_holds_a_vault_value() {
    let f = project_with_secret();
    std::fs::write(
        f.dir.path().join(".env.production"),
        format!("API_KEY={SECRET}\n"),
    )
    .unwrap();
    git(f.dir.path(), &["add", "-f", ".env.production"]);
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".env.production is in git and holds vault values: API_KEY",
        ))
        .stdout(predicate::str::contains(
            "run `git rm --cached .env.production`",
        ));

    // From a subfolder, the name alone is another file: the command names the full path, and
    // git run there removes the root file from the index.
    let sub = f.dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let root = f.dir.path().canonicalize().unwrap();
    let file = root.join(".env.production");
    let root = bitfort_core::dotenv::shell_word(root.as_os_str()).unwrap();
    bf(&sub, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "run `git -C {root} rm --cached .env.production`"
        )));
    let removed = git_command(&sub)
        .args(["rm", "-q", "--cached"])
        .arg(&file)
        .status()
        .unwrap();
    assert!(removed.success());
    let tracked = git_command(f.dir.path()).arg("ls-files").output().unwrap();
    assert!(!String::from_utf8_lossy(&tracked.stdout).contains(".env.production"));
}

/// Found in review: a tracked `.env` that held no vault value showed only "gitignored" and its
/// keys to import, with no word that git history keeps it. Every tracked file that is not a
/// template is named; a template is tracked on purpose.
#[test]
fn status_fails_every_tracked_dotenv_file_but_a_template() {
    let f = init_git_project();
    let dir = f.dir.path();
    std::fs::write(dir.join(".env"), "NEW_KEY=not-in-any-vault\n").unwrap();
    std::fs::write(dir.join(".env.example"), "NEW_KEY=\n").unwrap();
    git(dir, &["add", "-f", ".env", ".env.example"]);
    bf(dir, &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(".env is in git\n"))
        .stdout(predicate::str::contains(".env.example is in git").not())
        .stdout(predicate::str::contains(
            "`.env` is in git - run `git rm --cached .env`, then change the credentials it holds",
        ));
}

/// A key the vaults lack is named, with `import` as the next step. A template such as
/// `.env.example` lists keys on purpose, so its keys are not named.
#[test]
fn status_names_keys_to_import_but_not_from_a_template() {
    let f = project_with_secret();
    std::fs::write(f.dir.path().join(".env"), "NEW_KEY=abc\n").unwrap();
    std::fs::write(f.dir.path().join(".env.example"), "OTHER_KEY=placeholder\n").unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".env has keys the vaults lack: NEW_KEY",
        ))
        .stdout(predicate::str::contains(
            "import them: `bitfort import --env development .env`",
        ))
        .stdout(predicate::str::contains(
            ".env.example holds no vault value",
        ))
        .stdout(predicate::str::contains("OTHER_KEY").not());
}

/// The values of every environment that opens are looked for, not only the one `status`
/// shows, and `--json` names the key and its environments.
#[test]
fn status_checks_every_environment_it_opens() {
    let f = project_with_secret();
    for args in [
        vec!["env", "add", "staging"],
        vec![
            "--env",
            "staging",
            "set",
            "STAGING_KEY=staging-secret-value",
        ],
    ] {
        bf(f.dir.path(), &f.id).args(&args).assert().success();
    }
    std::fs::write(
        f.dir.path().join(".env.staging"),
        "STAGING_KEY=staging-secret-value\n",
    )
    .unwrap();
    let out = bf(f.dir.path(), &f.id)
        .args(["--json", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        v["plaintext"],
        serde_json::json!({
            "files": [{
                "path": ".env.staging",
                "tracked": false,
                "template": false,
                "vault_values": [{ "key": "STAGING_KEY", "environments": ["staging"] }],
                "new_keys": [],
                "unreadable": null,
            }],
            "environments": ["development", "staging"],
            "not_checked": [],
        })
    );
    assert!(
        v["next_step"]
            .as_str()
            .unwrap()
            .starts_with("`.env.staging` holds vault values"),
        "{v}"
    );
}

/// An identity with no seat opens no vault, so a file is named as not checked rather than
/// as clean.
#[test]
fn status_names_a_dotenv_file_it_could_not_check() {
    let f = project_with_secret();
    std::fs::write(f.dir.path().join(".env"), format!("API_KEY={SECRET}\n")).unwrap();
    let stranger = bitfort_core::Identity::generate().unwrap();
    bf(f.dir.path(), &stranger)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".env not checked - no vault opens here",
        ))
        .stdout(predicate::str::contains("holds no vault value").not());
}

/// A cloned repository chooses its file names, so a control character in one is escaped
/// before it reaches the terminal.
#[test]
fn status_escapes_a_dotenv_file_name() {
    let f = project_with_secret();
    std::fs::write(
        f.dir.path().join(".env.\x1b[31mred"),
        format!("API_KEY={SECRET}\n"),
    )
    .unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".env.\\x1b[31mred holds vault values: API_KEY",
        ))
        .stdout(predicate::str::contains('\x1b').not());
}

/// A name that is not UTF-8 cannot be a git pathspec. Asking git about such a file failed the
/// whole `status`; the name is escaped, and the file is still checked. Linux only: APFS
/// refuses such a name, so on macOS the case cannot arise.
#[cfg(target_os = "linux")]
#[test]
fn status_checks_a_dotenv_file_whose_name_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let f = project_with_secret();
    std::fs::write(
        f.dir.path().join(std::ffi::OsStr::from_bytes(b".env.\xff")),
        format!("API_KEY={SECRET}\n"),
    )
    .unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".env.\\xff holds vault values: API_KEY",
        ));
}

/// A cloned repository chooses the file names, and the next step is a command to paste, also
/// in `--json` for an agent to run. A name with shell syntax goes in single quotes, so pasting
/// the command runs nothing the name holds.
#[test]
fn status_quotes_a_file_name_in_a_suggested_command() {
    let f = project_with_secret();
    std::fs::write(f.dir.path().join(".env.$(touch pwned)"), "NEW_KEY=x\n").unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "import them: `bitfort import --env development '.env.$(touch pwned)'`",
        ));
}

/// A name with a control character cannot be pasted as a command, so the command in the next
/// step has a placeholder in its place.
#[test]
fn status_suggests_no_command_for_a_name_with_a_control_character() {
    let f = project_with_secret();
    std::fs::write(f.dir.path().join(".env.\x07bell"), "NEW_KEY=x\n").unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "`.env.\\x07bell` has keys the vaults lack - import them: \
             `bitfort import --env development <PATH>`",
        ));
}

/// Regression: from a subfolder, the next step named the root's `.env` by its name alone, and
/// `bitfort import .env` run there imported the subfolder's `.env`. With `--dir`, it left the
/// `--dir` out. The command now names the root file by its full path and keeps the `--dir`,
/// and a shell runs it from where `status` ran.
#[test]
fn status_suggests_an_import_that_works_from_where_it_runs() {
    let f = project_with_secret();
    let sub = f.dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join(".env"), "SUB_KEY=s\n").unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let root = f.dir.path().canonicalize().unwrap();
    let word = |path: &std::path::Path| bitfort_core::dotenv::shell_word(path.as_os_str()).unwrap();
    let file = word(&root.join(".env"));
    let bin = assert_cmd::cargo::cargo_bin("bitfort");
    for (key, dir, dir_arg, command) in [
        (
            "FROM_SUB",
            sub.as_path(),
            None,
            format!("bitfort import --env development {file}"),
        ),
        (
            "FROM_ELSEWHERE",
            elsewhere.path(),
            Some(&root),
            format!(
                "bitfort import --env development --dir {} {file}",
                word(&root)
            ),
        ),
    ] {
        // A key the vaults lack, so that `status` suggests an import.
        std::fs::write(root.join(".env"), format!("{key}=r\n")).unwrap();
        let mut status = bf(dir, &f.id);
        if let Some(root) = dir_arg {
            status.arg("--dir").arg(root);
        }
        status
            .arg("status")
            .assert()
            .success()
            .stdout(predicate::str::contains(format!(
                "import them: `{command}`"
            )));
        let out = with_identity("sh", dir, &f.id)
            .env("PATH", path_with(bin.parent().unwrap()))
            .args(["-c", &command])
            .output()
            .unwrap();
        assert!(out.status.success(), "{command:?} failed: {out:?}");
    }
    bf(f.dir.path(), &f.id)
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("FROM_SUB"))
        .stdout(predicate::str::contains("FROM_ELSEWHERE"))
        .stdout(predicate::str::contains("SUB_KEY").not());
}

/// Regression: a relative PATH entry such as `node_modules/.bin` made every command run the
/// repository's `git`, which answers the anti-rollback questions (reproduced on 0.2.1). That
/// `git` does not run, and a warning names the entry, once. An empty entry is the current
/// folder, so it is relative too. No warning comes from an entry behind an absolute one that
/// holds git, which a shell would not run either, or from a command that opens no project.
#[test]
fn a_git_in_a_relative_path_entry_does_not_run() {
    let f = init_git_project();
    let bin = f.dir.path().join("node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    let script = "#!/bin/sh\ntouch \"$(dirname \"$0\")/ran\"\nexit 1\n";
    fake_program(&bin, "git", script);
    fake_program(f.dir.path(), "git", script);
    std::fs::create_dir(f.dir.path().join("empty")).unwrap();
    let path = std::env::var("PATH").unwrap();
    for (entry, path) in [
        (
            "node_modules/.bin",
            format!("empty:node_modules/.bin:{path}"),
        ),
        (".", format!("empty::{path}")),
    ] {
        let out = bf(f.dir.path(), &f.id)
            .env("PATH", &path)
            .arg("status")
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "enforced against committed history",
            ))
            .get_output()
            .clone();
        let stderr = String::from_utf8(out.stderr).unwrap();
        let warning = format!("warning: PATH entry {entry} holds a git that bitfort does not run");
        assert_eq!(stderr.matches(&warning).count(), 1, "{stderr}");
        // Only an entry that holds a git is named.
        assert_eq!(stderr.matches("warning: PATH entry").count(), 1, "{stderr}");
        bf(f.dir.path(), &f.id)
            .env("PATH", &path)
            .args(["completions", "zsh"])
            .assert()
            .success()
            .stderr("");
    }
    bf(f.dir.path(), &f.id)
        .env("PATH", format!("{path}:node_modules/.bin:"))
        .arg("status")
        .assert()
        .success()
        .stderr(predicate::str::contains("warning: PATH entry").not());
    let elsewhere = tempfile::tempdir().unwrap();
    fake_program(elsewhere.path(), "git", script);
    bf(elsewhere.path(), &f.id)
        .env("PATH", format!(":{path}"))
        .arg("list")
        .assert()
        .failure()
        .stderr(predicate::str::contains("no .bitfort/ found"))
        .stderr(predicate::str::contains("warning").not());
    assert!(!elsewhere.path().join("ran").exists());
    assert!(!bin.join("ran").exists());
    assert!(!f.dir.path().join("ran").exists());
}

/// git is the first one in an absolute PATH entry that can run: a file named `git` with no
/// execute bit is passed over, as a shell passes it over. With no absolute entry, git comes from
/// the system's own folders, never from the current folder.
#[test]
fn git_is_the_first_absolute_one_that_can_run() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = init_git_project();
    let script = "#!/bin/sh\ntouch \"$(dirname \"$0\")/ran\"\nexit 1\n";
    fake_program(f.dir.path(), "git", script);
    let plain = tempfile::tempdir().unwrap();
    let git = plain.path().join("git");
    std::fs::write(&git, script).unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o644)).unwrap();
    let path = std::env::var("PATH").unwrap();
    for path in [
        format!("{}:{path}", plain.path().display()),
        "node_modules/.bin:".to_string(),
    ] {
        bf(f.dir.path(), &f.id)
            .env("PATH", &path)
            .arg("status")
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "enforced against committed history",
            ));
    }
    assert!(!f.dir.path().join("ran").exists());
}

/// Regression: git, and the programs git starts from the user's config, got the identity
/// variables from every command. A `core.fsmonitor` program ran with `BITFORT_IDENTITY` and
/// `BITFORT_SIGN_IDENTITY` set, and git's own fsmonitor daemon kept them after bitfort exited
/// (reproduced on 0.2.2). `run` removed them from its child only.
#[test]
fn git_and_the_programs_it_starts_get_no_identity_variable() {
    let f = init_git_project();
    bf(f.dir.path(), &f.id)
        .args(["set", "API_KEY=value-of-the-key"])
        .assert()
        .success();
    let spy = tempfile::tempdir().unwrap();
    let names = spy.path().join("names");
    fake_program(
        spy.path(),
        "fsmonitor",
        &format!(
            "#!/bin/sh\nenv | cut -d= -f1 >> '{}'\nexit 1\n",
            names.display()
        ),
    );
    git(
        f.dir.path(),
        &[
            "config",
            "core.fsmonitor",
            spy.path().join("fsmonitor").to_str().unwrap(),
        ],
    );
    for args in [&["status"][..], &["get", "API_KEY"], &["run", "--", "true"]] {
        // All three are set, so that their absence below means something: the pair wins over
        // the file, which is never read.
        bf(f.dir.path(), &f.id)
            .env("BITFORT_IDENTITY_FILE", "/nonexistent/identity.env")
            .args(args)
            .assert()
            .success();
    }
    // git ran the program, so the check below has something to look at.
    let names = std::fs::read_to_string(&names).unwrap();
    assert!(names.lines().any(|name| name == "PATH"), "{names}");
    for var in bitfort_core::keystore::IDENTITY_VARS {
        assert!(!names.lines().any(|name| name == var), "{var} reached git");
    }
}

/// A file that cannot be read is a line of the readout, not an error: a cloned repository can
/// commit a link to a file only root reads, and the error printed its name unescaped.
#[cfg(unix)]
#[test]
fn status_names_a_dotenv_file_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    let f = project_with_secret();
    let target = f.dir.path().join("private");
    std::fs::write(&target, format!("API_KEY={SECRET}\n")).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads either way, so there the test has nothing to check.
    if std::fs::read(&target).is_ok() {
        return;
    }
    std::os::unix::fs::symlink(&target, f.dir.path().join(".env.\x1b]0;HACKED\x07")).unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".env.\\x1b]0;HACKED\\x07 cannot be read: Permission denied",
        ));
}

/// `import` refuses a whole file for one name a vault refuses, so the next step says to remove
/// that name first: as `bitfort import .env` alone, it failed.
#[test]
fn status_says_to_remove_a_refused_name_before_import() {
    let f = project_with_secret();
    std::fs::write(f.dir.path().join(".env"), "NEW_KEY=abc\nPATH=/bin\n").unwrap();
    bf(f.dir.path(), &f.id)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            ".env has keys the vaults lack: NEW_KEY\n",
        ))
        .stdout(predicate::str::contains(
            "`.env` has keys the vaults lack - remove `PATH` from it, which a vault refuses, \
             then import them: `bitfort import --env development .env`",
        ));
    bf(f.dir.path(), &f.id)
        .args(["import", ".env"])
        .assert()
        .failure();
}

/// A vault that git writes while `status` or `verify` runs was not checked. It is not a damaged
/// one, which the user would restore from git.
#[cfg(unix)]
#[test]
fn a_vault_that_changes_during_the_check_is_not_called_damaged() {
    let f = init_git_project();
    let root = f.dir.path();
    let commit = |value: &str| {
        bf(root, &f.id)
            .args(["set", "--yes", &format!("TOKEN={value}")])
            .assert()
            .success();
        git_commit_all(root, value);
        git_out(root, &["rev-parse", "HEAD"]).trim().to_string()
    };
    let start = commit("value-one");
    let end = commit("value-two");
    let run = |args: &[&str], opens: bool| {
        git(root, &["reset", "-q", "--hard", &start]);
        // With no history kept from an earlier run, each run walks it, and so asks `rev-list`.
        let _ = std::fs::remove_file(root.join(".git/bitfort/history"));
        let bin = tempfile::tempdir().unwrap();
        moving_git(bin.path(), root, &end, "rev-list", false);
        let mut cmd = bf(root, &f.id);
        cmd.env("PATH", path_with(bin.path())).args(args);
        if !opens {
            // An identity that does not load, so the vault is checked with no key.
            cmd.env("BITFORT_IDENTITY", "not-a-key");
        }
        let out = cmd.output().unwrap();
        assert!(!bin.path().join("armed").exists(), "did not move: {out:?}");
        out
    };
    for opens in [true, false] {
        let out = run(&["status", "--json"], opens);
        let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(status["vault"]["reason"], "changed", "{status}");
        let step = status["next_step"].as_str().unwrap();
        assert!(step.contains("run this command again"), "{step}");

        let out = run(&["verify"], opens);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(format!("{out:?}").contains("Run it again"), "{out:?}");
    }
}
