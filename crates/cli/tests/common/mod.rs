//! Shared helpers for the CLI e2e tests. Every test drives `bitfort` with the identity
//! supplied via `BITFORT_IDENTITY`/`BITFORT_SIGN_IDENTITY`, so the OS keyring is never
//! touched (the headless/CI path, docs/SPEC.md §3.1) and the suite stays hermetic. The one
//! exception is the ignored test in `keyring.rs`, which `scripts/check-keyring.sh` runs.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::thread::sleep;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use bitfort_core::{clock, Chain, Identity, Kind, Member, Project, Role, Roster, Vault};
use tempfile::TempDir;

/// Make a pipe (FIFO) at `path`. A read of it waits for a writer.
pub fn mkfifo(path: &Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(made.success());
}

/// `PATH` with `dir` first, so a program there runs in place of one later on `PATH`.
pub fn path_with(dir: &Path) -> OsString {
    let mut dirs = vec![dir.to_path_buf()];
    dirs.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    std::env::join_paths(dirs).unwrap()
}

/// An executable `script` named `name` in `dir`, to stand in for a program on `PATH`.
pub fn fake_program(dir: &Path, name: &str, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The `git` that `PATH` finds.
pub fn real_git() -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|dir| dir.join("git"))
        .find(|git| git.is_file())
        .unwrap()
}

/// A `git` in `dir` that runs the one on `PATH` with `safe.bareRepository` set back to `all`, as
/// git before 2.38 behaves, which ignores the setting. Put `dir` first on `PATH` to use it.
pub fn old_git(dir: &Path) {
    let real_git = real_git();
    fake_program(
        dir,
        "git",
        &format!(
            "#!/bin/sh\nfor a do\n  shift\n  [ \"$a\" = safe.bareRepository=explicit ] && \
             a=safe.bareRepository=all\n  set -- \"$@\" \"$a\"\ndone\nexec '{}' \"$@\"\n",
            real_git.display()
        ),
    );
}

/// A `git` in `dir` that runs the one on `PATH` and adds a line with its arguments to the file this
/// returns. Put `dir` first on `PATH` to use it.
pub fn logging_git(dir: &Path) -> PathBuf {
    let calls = dir.join("calls");
    fake_program(
        dir,
        "git",
        &format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            calls.display(),
            real_git().display()
        ),
    );
    calls
}

/// A `git` in `dir` that runs the one on `PATH`, and once moves the work tree `root` to `commit`: the
/// first time it is asked for `call`, after that answer or before it. Put `dir` first on `PATH`.
pub fn moving_git(dir: &Path, root: &Path, commit: &str, call: &str, after: bool) {
    let (git, root) = (real_git(), root.display());
    let (git, armed) = (git.display(), dir.join("armed"));
    std::fs::write(&armed, "").unwrap();
    let step = format!("'{git}' -C '{root}' reset -q --hard {commit} </dev/null >/dev/null");
    let (before, then) = if after {
        ("", &step[..])
    } else {
        (&step[..], "")
    };
    fake_program(
        dir,
        "git",
        &format!(
            "#!/bin/sh\ncase \"$*\" in *{call}*) if rm '{}' 2>/dev/null; then\n{before}\n\
             '{git}' \"$@\"\ncode=$?\n{then}\nexit $code\nfi;; esac\nexec '{git}' \"$@\"\n",
            armed.display()
        ),
    );
}

/// An initialized project plus the identity it was initialized with.
pub struct Fixture {
    pub dir: TempDir,
    pub id: Identity,
}

/// A file of `len` bytes at `path`, written as a hole: no bytes reach the disk.
pub fn sparse(path: &Path, len: u64) {
    std::fs::File::create(path).unwrap().set_len(len).unwrap();
}

/// A `bitfort` command rooted at `dir` with `id` supplied out-of-band as the identity.
pub fn bf(dir: &Path, id: &Identity) -> Command {
    Command::from_std(raw_bf(dir, id))
}

/// `bitfort <args>` in `dir` with the identity variables set but empty and the keychain denied
/// (`sandbox-exec`), so no identity loads and the owner's keychain item is never read.
#[cfg(target_os = "macos")]
pub fn without_identity(dir: &Path, args: &[&str]) -> assert_cmd::assert::Assert {
    let home = std::env::var("HOME").unwrap();
    let profile = format!(
        r#"(version 1)(allow default)
(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd")
  (global-name "com.apple.securityd.xpc") (global-name "com.apple.secd"))
(deny file-read* file-write* (subpath "{home}/Library/Keychains"))"#
    );
    Command::new("sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .arg(assert_cmd::cargo::cargo_bin("bitfort"))
        .args(args)
        .current_dir(dir)
        .env("BITFORT_IDENTITY", "")
        .env("BITFORT_SIGN_IDENTITY", "")
        .env_remove("BITFORT_IDENTITY_FILE")
        .assert()
}

/// The same command as [`bf`], as a plain [`std::process::Command`].
///
/// [`bf`] returns an `assert_cmd::Command`, which runs the child to completion, so a test
/// that has to signal `bitfort` while it waits, or hand it a pty, needs the raw type.
pub fn raw_bf(dir: &Path, id: &Identity) -> std::process::Command {
    with_identity(assert_cmd::cargo::cargo_bin("bitfort"), dir, id)
}

/// `program` rooted at `dir`, with the environment [`bf`] gives `bitfort`, for a test that
/// starts `bitfort` from another program, such as a shell.
pub fn with_identity(
    program: impl AsRef<std::ffi::OsStr>,
    dir: &Path,
    id: &Identity,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.current_dir(dir)
        // The developer's shell may set these; a test that wants color sets them itself.
        .env_remove("CLICOLOR_FORCE")
        .env_remove("NO_COLOR")
        // A pin in the developer's shell is for another project.
        .env_remove("BITFORT_ANCHOR");
    identity_env(&mut cmd, id);
    cmd
}

/// Give `cmd` the identity [`bf`] gives `bitfort`, for a program that runs `bitfort` itself,
/// such as `git commit` running a hook.
pub fn identity_env<'a>(
    cmd: &'a mut std::process::Command,
    id: &Identity,
) -> &'a mut std::process::Command {
    cmd.env("BITFORT_IDENTITY", id.enc_secret().as_str())
        .env("BITFORT_SIGN_IDENTITY", id.sign_secret().as_str())
        // Make sure a stray file-based source in the environment can't shadow the pair above.
        .env_remove("BITFORT_IDENTITY_FILE")
}

/// Every file under `dir`, recursively.
pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// Copy every file under `from` to the same place under `to`. The files are listed first, then
/// copied, so a file that appears during the copy is not taken.
pub fn copy_tree(from: &Path, to: &Path) {
    for file in files_under(from) {
        let target = to.join(file.strip_prefix(from).unwrap());
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(&file, target).unwrap();
    }
}

/// Generate a fresh identity and run `bitfort init` in a new temp dir with it.
pub fn init_project() -> Fixture {
    let id = Identity::generate().unwrap();
    let dir = tempfile::tempdir().unwrap();
    bf(dir.path(), &id).arg("init").assert().success();
    Fixture { dir, id }
}

/// Like [`init_project`], but also makes the dir a git repo and commits the v1 roster, so
/// anti-rollback is enforced.
pub fn init_git_project() -> Fixture {
    let f = init_project();
    git(f.dir.path(), &["init", "-q"]);
    git_commit_all(f.dir.path(), "init");
    f
}

/// A git command in `dir`. Identity is supplied via env so no global git config is required
/// on the runner.
///
/// `maintenance.auto=false` stops a commit or a merge from starting `git maintenance` in the
/// background. That process creates and deletes `.git/objects/maintenance.lock` after git
/// returns, so a test that lists the repository and then copies each file can find the lock
/// gone.
pub fn git_command(dir: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args(["-c", "maintenance.auto=false", "-C"])
        .arg(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@e.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@e.com");
    cmd
}

/// Run a git command in `dir`, asserting success.
pub fn git(dir: &Path, args: &[&str]) {
    let ok = git_command(dir).args(args).status().unwrap().success();
    assert!(ok, "git {args:?} failed");
}

/// Stage everything and commit with `msg`.
pub fn git_commit_all(dir: &Path, msg: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", msg]);
}

/// Run a git command that is allowed to fail (e.g. a `merge` that conflicts), returning
/// whether it succeeded.
pub fn git_try(dir: &Path, args: &[&str]) -> bool {
    git_command(dir).args(args).status().unwrap().success()
}

/// A clone of `from`, made with the extra arguments `args`.
pub fn clone(from: &Path, args: &[&str]) -> TempDir {
    let to = tempfile::tempdir().unwrap();
    let url = format!("file://{}", from.display());
    git(
        to.path(),
        &[&["clone", "-q"][..], args, &[&url, "."]].concat(),
    );
    to
}

/// What a git command in `dir` prints, without the white space around it.
pub fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// The commit id of HEAD.
pub fn head(dir: &Path) -> String {
    git_out(dir, &["rev-parse", "HEAD"])
}

/// The version of the roster of `env`.
pub fn roster_version(dir: &Path, env: &str) -> u64 {
    project(dir).load_roster(env).unwrap().roster_version
}

/// The project, through the same API the tool uses, so the on-disk layout is not spelled out
/// again in each test file.
pub fn project(dir: &Path) -> Project {
    Project::discover(dir).unwrap()
}

/// The environment's `vault.enc` path.
pub fn vault_path(dir: &Path, env: &str) -> PathBuf {
    project(dir).vault_path(env)
}

/// A roster member built from `identity`, added by itself just now.
pub fn member(identity: &Identity, name: &str, role: Role) -> Member {
    Member {
        name: name.into(),
        enc_pubkey: identity.enc_pubkey(),
        sign_pubkey: identity.sign_pubkey(),
        pq_pubkey: Some(Some(identity.pq_pubkey())),
        role,
        kind: Some(Kind::PERSON),
        added_by: name.into(),
        added_at: clock::now_rfc3339(),
    }
}

/// The environment's roster plus one member built from `identity`, for the attacks that need
/// a key the real `keys.json` does not list. Persists nothing.
pub fn roster_plus(dir: &Path, env: &str, identity: &Identity, name: &str, role: Role) -> Roster {
    let mut roster = project(dir).load_roster(env).unwrap();
    let mut added = member(identity, name, role);
    if roster.schema_version == 1 {
        added.kind = None;
    }
    if roster.schema_version < 3 {
        added.pq_pubkey = None;
    }
    roster.members.push(added);
    roster
}

/// Overwrite the environment's `vault.enc` with one `mallory` signed, encrypted to the real
/// roster's recipients. This is what repo write access alone buys an attacker: every
/// `enc_pubkey` in `keys.json` is public, so the file decrypts for the real members.
pub fn forge_vault(dir: &Path, env: &str, mallory: &Identity, vars: &[(&str, &str)]) {
    let forged = roster_plus(dir, env, mallory, "mallory", Role::Maintainer);
    write_vault(dir, env, &forged, mallory, vars);
}

/// Overwrite the environment's `vault.enc` with one `signer` signed, encrypted to `roster`.
/// The only way a test can produce a payload the CLI refuses to write - a hostile member's
/// vault, or one holding a name `set` rejects - since it goes through the core API rather
/// than a command.
pub fn write_vault(
    dir: &Path,
    env: &str,
    roster: &Roster,
    signer: &Identity,
    vars: &[(&str, &str)],
) {
    let mut vault = Vault::new(env);
    for (key, value) in vars {
        vault.set(key, *value).unwrap();
    }
    std::fs::write(vault_path(dir, env), vault.encrypt(roster, signer).unwrap()).unwrap();
}

/// Two files that hold one payload `signer` signed, encrypted to the first of `rosters` and to the
/// second: an older vault, and what someone who can open it makes by encrypting it again. A
/// payload holds its date in whole seconds and Ed25519 signs the same bytes the same way, so two
/// vaults written in one second are that pair.
pub fn encrypted_twice(
    rosters: [&Roster; 2],
    signer: &Identity,
    vars: &[(&str, &str)],
) -> (String, String) {
    let write = |roster: &Roster| {
        let mut vault = Vault::new(roster.env.as_str());
        for (key, value) in vars {
            vault.set(key, *value).unwrap();
        }
        let file = vault.encrypt(roster, signer).unwrap();
        let vault = Vault::decrypt(&file, signer, roster, &Chain::new(), &roster.env).unwrap();
        (vault.provenance().unwrap().written_at.clone(), file)
    };
    loop {
        let [(first_date, first), (again_date, again)] = rosters.map(write);
        if first_date == again_date {
            assert_ne!(first, again);
            return (first, again);
        }
    }
}

/// The path of the environment's vault from the project root, as git names it.
pub fn vault_rel(dir: &Path, env: &str) -> String {
    let project = project(dir);
    let vault = project.vault_path(env);
    vault
        .strip_prefix(project.root())
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

/// Put the vault into a git merge conflict: edit it on `main`, edit it again on a `feature`
/// branch, then merge. `feature_edit` makes the second edit, so a caller can use a command or
/// write the payload directly. Returns with the working tree holding conflict markers.
///
/// The recipe is brittle - default branch naming, and the expectation that the merge conflicts
/// at all - so it lives here rather than once per test file.
pub fn make_vault_conflict(f: &Fixture, main_key: &str, feature_edit: impl FnOnce(&Fixture)) {
    // Normalize the default branch name (git may init `master` or `main`).
    git(f.dir.path(), &["branch", "-M", "main"]);
    bf(f.dir.path(), &f.id)
        .args(["set", "BASE=b"])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "base secret");

    git(f.dir.path(), &["branch", "feature"]);
    bf(f.dir.path(), &f.id)
        .args(["set", main_key])
        .assert()
        .success();
    git_commit_all(f.dir.path(), "main edit");

    git(f.dir.path(), &["checkout", "-q", "feature"]);
    feature_edit(f);
    git_commit_all(f.dir.path(), "feature edit");

    git(f.dir.path(), &["checkout", "-q", "main"]);
    assert!(
        !git_try(f.dir.path(), &["merge", "--no-edit", "feature"]),
        "the vault edits should have conflicted"
    );
}

/// The invite blob that `keygen` gives for `id`, a key from a variable.
pub fn invite_for(id: &Identity, name: &str) -> String {
    bitfort_core::Invite::from_identity(id, name, Kind::SERVICE)
        .encode()
        .unwrap()
}

/// `--help` for a command path, e.g. `[]` for the root or `["member"]` for a group.
pub fn help_for(path: &[&str]) -> String {
    let mut cmd = Command::cargo_bin("bitfort").unwrap();
    cmd.args(path);
    cmd.arg("--help");
    let out = cmd.output().expect("failed to run bitfort");
    String::from_utf8(out.stdout).expect("help output is not UTF-8")
}

/// The subcommand names that a `--help` page lists, without clap's own `help`, which is not a
/// `bitfort` command. They are the bare words indented by exactly two spaces between the usage
/// line and the arguments or options, under one `Commands:` heading or, on the top page, under
/// one heading per task.
pub fn subcommands(help: &str) -> Vec<String> {
    help.lines()
        .skip_while(|line| !line.starts_with("Usage:"))
        .take_while(|line| !line.starts_with("Options:") && !line.starts_with("Arguments:"))
        .filter_map(|line| line.strip_prefix("  "))
        .filter(|entry| !entry.starts_with(' '))
        .filter_map(|entry| entry.split_whitespace().next())
        .filter(|name| *name != "help")
        .filter(|name| name.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
        .map(str::to_string)
        .collect()
}

/// Every command path the binary accepts, as space-joined strings ("run", "member add"), read
/// from `--help`.
pub fn command_paths() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for top in subcommands(&help_for(&[])) {
        let nested = subcommands(&help_for(&[&top]));
        if nested.is_empty() {
            found.insert(top);
        } else {
            found.extend(nested.iter().map(|sub| format!("{top} {sub}")));
        }
    }
    found
}

/// A pty pair, with the master set non-blocking so a test can read with a deadline instead
/// of hanging the suite. Both ends close on exec, so a child that another test thread starts
/// keeps no copy, and [`on_terminal`] sees the terminal close when its own child exits.
pub fn open_pty() -> (OwnedFd, OwnedFd) {
    unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(master >= 0, "posix_openpt failed");
        assert_eq!(libc::grantpt(master), 0, "grantpt failed");
        assert_eq!(libc::unlockpt(master), 0, "unlockpt failed");

        let name = libc::ptsname(master);
        assert!(!name.is_null(), "ptsname failed");
        let name = std::ffi::CStr::from_ptr(name).to_owned();

        let slave = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(slave >= 0, "opening the pty slave failed");

        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        let flags = libc::fcntl(master, libc::F_GETFL);
        libc::fcntl(master, libc::F_SETFL, flags | libc::O_NONBLOCK);

        (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    }
}

/// Start `cmd` with a new pty as its stdio and as its *controlling* terminal, in a session of its
/// own. Returns the child and the master end. Close the master before the wait for the child:
/// macOS holds a process in its exit until its terminal is read or closed.
pub fn spawn_on_controlling_terminal(mut cmd: std::process::Command) -> (Child, std::fs::File) {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let (master, slave) = open_pty();
    cmd.stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    // Runs after std has dup2'd the stdio fds, so fd 0 is the pty slave.
    //
    // SAFETY: the closure runs between fork and exec and calls only async-signal-safe libc
    // functions.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // A test run that a script starts with `&` ignores these two, and so would `cmd`.
            for signal in [libc::SIGINT, libc::SIGQUIT] {
                libc::signal(signal, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    // `cmd` is dropped at the end, and with it the slave ends it holds: only the child keeps the
    // terminal open.
    (cmd.spawn().unwrap(), std::fs::File::from(master))
}

/// Run `cmd` with stdout and stderr on a terminal and stdin closed. Returns its exit code and
/// everything the terminal showed.
///
/// The terminal is read while `cmd` runs, because a child blocks once the terminal's buffer is
/// full, and until every copy of the terminal's other end is closed: Linux then reports EIO,
/// macOS end of file. So `cmd` is dropped after the spawn, which closes the copies it holds.
pub fn on_terminal(mut cmd: std::process::Command) -> (i32, String) {
    use std::os::fd::AsRawFd;
    use std::process::Stdio;

    let (master, slave) = open_pty();
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave))
        .spawn()
        .unwrap();
    drop(cmd);
    let mut master = std::fs::File::from(master);
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "the command did not close the terminal in time"
        );
        let mut ready = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut ready, 1, left.as_millis().min(1000) as libc::c_int) };
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => seen.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
    }
    let code = child.wait().unwrap().code().unwrap_or(-1);
    (code, String::from_utf8_lossy(&seen).into_owned())
}

/// The JSON on the stdout of a command that succeeded. Under `--json`, color is off, so an
/// escape byte in it is a defect.
pub fn json_ok(assert: assert_cmd::assert::Assert) -> serde_json::Value {
    let out = assert.success().get_output().stdout.clone();
    assert!(
        !out.contains(&0x1b),
        "json stdout carried an escape byte: {out:?}"
    );
    serde_json::from_slice(&out).expect("stdout is valid JSON")
}

/// Wait for `child` to exit, and fail the test if it still runs after `budget`.
pub fn exit_within(child: &mut Child, budget: Duration) -> ExitStatus {
    let deadline = Instant::now() + budget;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "bitfort did not exit in time");
        sleep(Duration::from_millis(50));
    }
}

/// Read from the non-blocking pty master until `needle` appears or the terminal closes, and fail
/// the test if `budget` runs out first.
pub fn read_until(master: &mut std::fs::File, needle: &str, budget: Duration) -> String {
    let deadline = Instant::now() + budget;
    let mut seen = String::new();
    let mut buf = [0u8; 512];
    loop {
        assert!(
            Instant::now() < deadline,
            "{needle:?} did not reach the terminal in time: {seen:?}"
        );
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                seen.push_str(&String::from_utf8_lossy(&buf[..n]));
                if seen.contains(needle) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                sleep(Duration::from_millis(20))
            }
            // Linux reports a closed terminal as EIO, macOS as the end of the file.
            Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
            Err(e) => panic!("reading the pty master failed: {e}"),
        }
    }
    seen
}

/// Lines that look like an install pin but are not one: `scripts/set-version.sh` must leave them
/// as they are, and the pin test must skip them.
pub const NOT_INSTALL_PINS: &str = "TAG=\"$1\"\n\
                                    TAG= v9.9.9\n\
                                    TAG:v9.9.9\n\
                                    set TAG=v9.9.9\n\
                                    TAGS=v9.9.9\n";

/// The 64-bit form of `anchor`, as bitfort 0.4 and older wrote it.
pub fn short_form(anchor: &str) -> String {
    format!("bf1:{}", &anchor["bf2:".len()..][..16])
}

/// `anchor` with other digits after its first 64 bits, which are those that the older form holds.
pub fn same_64_bits(anchor: &str) -> String {
    format!("{}{}", &anchor[.."bf2:".len() + 16], "0".repeat(16))
}

/// Run the command in backticks that `message` prints and that holds `part`, as a person pastes it
/// in `dir`. Returns what it printed.
pub fn run_printed(message: &str, part: &str, dir: &Path) -> String {
    let printed = message
        .split('`')
        .skip(1)
        .step_by(2)
        .find(|command| command.starts_with("git") && command.contains(part))
        .unwrap_or_else(|| panic!("no command with {part} in: {message}"));
    let out = std::process::Command::new("sh")
        .args(["-c", printed])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{printed}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}
