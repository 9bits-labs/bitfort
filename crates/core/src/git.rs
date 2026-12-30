//! Git is BitFort's anti-rollback witness, and nothing else.
//!
//! The roster *chain* lives in `chain.json` (see [`crate::chain`]), so verification never
//! reads Git history. What Git still provides, and no file in the working tree can, is an
//! append-only record an attacker cannot rewrite quietly: the highest `roster_version` ever
//! committed for an environment's roster. A reverted `keys.json` is rejected against that
//! ceiling (docs/SPEC.md §4.3).
//!
//! Fail model, and the reason it is spelled out: a ceiling that silently reads low is not a
//! weaker check, it is no check. So the three states are distinguished by
//! [`repo_state`] and never collapsed:
//!
//! - [`RepoState::Outside`]: no repository. The ceiling is unavailable and the caller reports
//!   that (`--strict` refuses). A `.git` that git will not read is an error, never this state
//!   (see [`repo_root`]).
//! - [`RepoState::NoCommits`]: a repository with no commits yet. No history holds a roster, so
//!   the caller reports the roster as never committed (`--strict` refuses).
//! - [`RepoState::Shallow`]: a work tree whose history is truncated, the `actions/checkout`
//!   default. What the history holds is read, with `git rev-list` and `git diff-tree`, and a
//!   downgrade it shows is refused. A roster newer than the cut can hide, so a roster that
//!   nothing read refuses is reported as not enforced, never as a ceiling of zero.
//! - [`RepoState::Full`]: the ceiling is enforced. From here every git or parse failure is
//!   an error, never a degraded value.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::error::{Error, Result};

/// The only `GIT_*` variables git sees from this process. Every other one is cleared, so that
/// `-C <repo_dir>` and the commits as they were made are authoritative: an attacker who can set
/// a variable (a shell profile, an earlier CI step, a hostile `.envrc`) must not be able to
/// point the anti-rollback lookup at a decoy, hide a committed roster version, or inject
/// `core.hooksPath` to run code from the commit-for-me path.
///
/// An allowlist, because a list of what to clear went out of date with each git release. Each
/// of these was found to do one of the above: `GIT_DIR` and `GIT_COMMON_DIR` (a decoy repository,
/// or no repository), the `GIT_CONFIG_*` family (any setting), `GIT_REPLACE_REF_BASE` and
/// `GIT_GRAFT_FILE` (a commit replaced or cut out of history), `GIT_SHALLOW_FILE` (a full clone
/// read as shallow), `GIT_NO_LAZY_FETCH` (an old roster reported missing),
/// `GIT_REFERENCE_BACKEND` (HEAD read from another directory) and
/// `GIT_TEST_ASSUME_DIFFERENT_OWNER` (the repository read as absent). `GIT_INDEX_FILE` is cleared
/// too and set again on purpose for one call: [`staged`] reads the index a pre-commit hook was
/// given.
const KEPT_GIT_VARS: &[&str] = &[
    // Who the commit the `init` wizard makes for the user is by, and when.
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    // How a partial clone authenticates when it fetches an old roster on demand. These run a
    // program, which the same attacker can already do through `PATH`.
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_SSH_VARIANT",
    "GIT_ASKPASS",
    "GIT_TERMINAL_PROMPT",
    // How that fetch reaches the remote through a proxy or a private CA. Objects are addressed
    // by their content, so a transport can only make the fetch fail. `GIT_SSL_NO_VERIFY` is not
    // kept: it would send the credentials to whoever answers.
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "GIT_SSL_CERT",
    "GIT_SSL_KEY",
    "GIT_PROXY_COMMAND",
    "GIT_HTTP_PROXY_AUTHMETHOD",
    // Read less configuration, or shape only a repository `git init` creates.
    "GIT_CONFIG_NOSYSTEM",
    "GIT_DEFAULT_HASH",
    "GIT_DEFAULT_REF_FORMAT",
];

/// Whether Git can serve as the anti-rollback witness here. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoState {
    /// Not inside a git work tree.
    Outside,
    /// A work tree whose repository has no commits yet.
    NoCommits,
    /// A work tree with truncated history (`git clone --depth`), its root, and the commits its
    /// history is read from. A downgrade the history it holds shows is refused; a roster past the
    /// cut can hide a newer one, so a pass is reported as not enforced.
    Shallow { root: PathBuf, tips: Tips },
    /// Full history, the work-tree root, and the commits its history is read from. The ceiling
    /// is enforceable.
    Full { root: PathBuf, tips: Tips },
}

impl RepoState {
    /// The commits the history is read from, `None` outside a repository with commits.
    pub fn tips(&self) -> Option<&Tips> {
        match self {
            Self::Full { tips, .. } | Self::Shallow { tips, .. } => Some(tips),
            Self::Outside | Self::NoCommits => None,
        }
    }
}

/// The commits the anti-rollback history starts from: HEAD, the default branch, and what an open
/// merge brings in. HEAD alone let a branch forked before a member was removed (a pull request
/// checked out to review, say) pass with the older roster. All refs would let a newer roster
/// waiting on an unmerged branch block the default branch for every clone that fetched it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tips {
    /// The commit HEAD names.
    pub head: String,
    /// The remote's default branch (`origin/HEAD`, which `git clone` sets), else a local `main`,
    /// else a local `master` (git's own default name): the first that names a commit. While git
    /// rebases that branch, the commit it is rebased onto: the branch still names the commits that
    /// the rebase replaces, and a roster in one of them would refuse the one made in its place.
    pub default_branch: Option<String>,
    /// The other parents that an open merge gives its commit. Read before that commit is made, so
    /// that a roster it would join to this history is refused while the merge can be aborted. Not
    /// the commit that a rebase or a cherry-pick stopped on, which never becomes a parent.
    pub merging: Vec<String>,
}

impl Tips {
    /// HEAD, then the others.
    pub fn all(&self) -> Vec<String> {
        std::iter::once(self.head.clone())
            .chain(self.default_branch.clone())
            .chain(self.merging.iter().cloned())
            .collect()
    }
}

/// Start a `git -C <repo_dir>` command with every `GIT_*` variable but [`KEPT_GIT_VARS`]
/// cleared and replace refs off. The `git` is one in an absolute `PATH` entry
/// ([`crate::search_path`]).
fn git_command(repo_dir: &Path) -> Command {
    let mut cmd = crate::search_path::command("git");
    cmd.arg("-C").arg(repo_dir);
    for (name, _) in std::env::vars_os() {
        let kept = name.to_str().is_some_and(|n| KEPT_GIT_VARS.contains(&n));
        if name.as_encoded_bytes().starts_with(b"GIT_") && !kept {
            cmd.env_remove(&name);
        }
    }
    // `refs/replace/*` swaps one commit for another in everything git shows, and a replace
    // ref can be fetched. The commits as they were made are the witness.
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1");
    // A repository can commit the files of a bare one (`HEAD`, `objects/`, `refs/`) into a
    // folder. Git run there takes that folder as the repository, answers from it, and runs the
    // command its `config` names in `core.fsmonitor`. Only a `.git` is used. Git before 2.38
    // ignores the setting.
    cmd.args(["-c", "safe.bareRepository=explicit"]);
    cmd
}

/// Run `git -C <repo_dir> <args>`. `None` only if the `git` binary could not be executed.
fn git(repo_dir: &Path, args: &[&str]) -> Option<Output> {
    git_command(repo_dir).args(args).output().ok()
}

/// Run a git query that must succeed, mapping both "git did not run" and "git failed" to an
/// error. Used everywhere the alternative would be to silently under-report.
fn git_checked(repo_dir: &Path, args: &[&str], what: &str) -> Result<Vec<u8>> {
    checked(git_command(repo_dir).args(args), what)
}

/// [`git_checked`] for a command the caller has built, such as one with an index file set.
fn checked(cmd: &mut Command, what: &str) -> Result<Vec<u8>> {
    let out = cmd
        .output()
        .map_err(|_| Error::Git(format!("{what}: git did not run")))?;
    if !out.status.success() {
        return Err(Error::Git(format!(
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

/// [`checked`] for a command that reads `input` from stdin.
fn checked_with_input(cmd: &mut Command, input: Vec<u8>, what: &str) -> Result<Vec<u8>> {
    Ok(answered_with_input(cmd, input, &[0], what)?.stdout)
}

/// Write `input` to git's `stdin` from a thread, then close it. A git that ends before it has read
/// all of it is an error of the write, also in the `bitfort` binary, which restores the default
/// SIGPIPE: the signal ended the process there with no message.
fn feed(
    mut stdin: std::process::ChildStdin,
    input: Vec<u8>,
) -> std::thread::JoinHandle<std::io::Result<()>> {
    std::thread::spawn(move || {
        #[cfg(target_vendor = "apple")]
        no_sigpipe_from(&stdin)?;
        #[cfg(all(unix, not(target_vendor = "apple")))]
        block_sigpipe()?;
        stdin.write_all(&input)
    })
}

/// Have a write to `pipe` with no reader left give an error and no SIGPIPE. macOS sends the signal
/// to the process, so it is turned off for the pipe.
#[cfg(target_vendor = "apple")]
fn no_sigpipe_from(pipe: &std::process::ChildStdin) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: the descriptor is open while `pipe` is borrowed, and the call takes an integer.
    match unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } {
        -1 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Have each later write of this thread to a pipe with no reader left give an error and no SIGPIPE,
/// which goes to the thread that writes.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn block_sigpipe() -> std::io::Result<()> {
    // SAFETY: `sigemptyset` initializes the set before anything reads it, and the null pointer
    // says that the previous mask is not wanted.
    let failed = unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut())
    };
    match failed {
        0 => Ok(()),
        code => Err(std::io::Error::from_raw_os_error(code)),
    }
}

/// Run `cmd` with `input` on its stdin, and return its output when it exits with one of
/// `answers`; any other exit is an error. The input is written from a thread: git can fill its
/// output pipe before it has read all of a large input.
fn answered_with_input(
    cmd: &mut Command,
    input: Vec<u8>,
    answers: &[i32],
    what: &str,
) -> Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Error::Git(format!("{what}: git did not run")))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::Git(format!("{what}: no stdin")))?;
    let writer = feed(stdin, input);
    let out = child
        .wait_with_output()
        .map_err(|_| Error::Git(format!("{what}: git did not run")))?;
    if !out
        .status
        .code()
        .is_some_and(|code| answers.contains(&code))
    {
        return Err(Error::Git(format!(
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    writer
        .join()
        .map_err(|_| Error::Git(format!("{what}: writer panicked")))?
        .map_err(|e| Error::Git(format!("{what}: input failed: {e}")))?;
    Ok(out)
}

/// The answers of two questions that do not depend on each other, asked at the same time: most of
/// the time of a git call is the start of its process. Both answers come back, so the caller
/// reports the failure of either one. A panic in one goes on in the caller.
pub(crate) fn at_once<A, B: Send>(
    first: impl FnOnce() -> A,
    second: impl FnOnce() -> B + Send,
) -> (A, B) {
    std::thread::scope(|scope| {
        let second = scope.spawn(second);
        let first = first();
        let second = second
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (first, second)
    })
}

/// The work-tree root containing `dir` and whether its history is shallow, from one git call.
/// `None` when no folder in or above `dir` holds a `.git`, or when git is not installed. See
/// [`repo_root`] for where git is asked and for the errors.
pub fn locate(dir: &Path) -> Result<Option<(PathBuf, bool)>> {
    // Walked from the resolved path: a relative one has no folders above the current one, so a
    // `.git` there went unseen, and a `..` in it would walk folders that do not hold `dir`.
    let dir = match dir.canonicalize() {
        Ok(resolved) => resolved,
        Err(_) => std::path::absolute(dir).map_err(|e| Error::file("resolve", dir, e))?,
    };
    let Some(repo) = dir.ancestors().find(|d| d.join(".git").exists()) else {
        return Ok(None);
    };
    let Some(out) = git(
        repo,
        &[
            "rev-parse",
            "--is-inside-work-tree",
            "--show-toplevel",
            "--is-shallow-repository",
        ],
    ) else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&out.stdout);
    // One line for each option, in the order given. The root is the lines between the other two,
    // as a folder name may hold a newline.
    let answer = text
        .trim_end()
        .split_once('\n')
        .and_then(|(inside, rest)| Some((inside, rest.rsplit_once('\n')?)));
    // Git before 2.15 does not know `--is-shallow-repository` and prints it back, so only
    // `true` or `false` counts; anything else is not an answer, and a shallow clone must not
    // read as a full one.
    let shallow = |flag: &str| match flag {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    match answer {
        Some(("true", (root, flag))) if out.status.success() && !root.is_empty() => {
            let shallow = shallow(flag).ok_or_else(|| {
                Error::Git(format!(
                    "git at {} did not say whether its history is shallow; git 2.15 or later is \
                     needed",
                    repo.join(".git").display()
                ))
            })?;
            Ok(Some((PathBuf::from(root), shallow)))
        }
        _ => {
            let why = String::from_utf8_lossy(&out.stderr);
            let why = match why.trim() {
                "" => "it finds no work tree there",
                why => why,
            };
            // Git's fix for a repository another user owns is a `safe.directory` exception, and
            // it gives the same advice for a `.git` that someone else put in a folder above the
            // project, such as `/tmp/.git`. Git runs commands that a repository's config names
            // (`core.fsmonitor`), so trusting that one lets its owner run commands as the user.
            // On a line of its own: git's advice ends with the path, which the caution ran into.
            let caution = if why.contains("safe.directory") {
                "\nAdd that exception only for a repository that you or your CI created: git runs \
                 commands that a repository's config names, so trusting one that another user \
                 owns lets that user run commands as you."
            } else {
                ""
            };
            Err(Error::Git(format!(
                "git will not read the repository at {}: {why}{caution}",
                crate::dotenv::quoted_path(&repo.join(".git"))
            )))
        }
    }
}

/// The absolute path of the work-tree root containing `dir`, or `None` when no folder in or
/// above `dir` holds a `.git` or `git` is unavailable.
///
/// Git is asked from the nearest folder that holds a `.git`, never from `dir`. Git reads that
/// `.git` before anything else in the folder, so a bare repository committed into a folder
/// below it (its `HEAD`, `objects/`, `refs/` and `config`) is never taken for the repository,
/// by any version of git. Asked from the project folder, git found the planted one first: git
/// 2.38 and later refuse it (`safe.bareRepository=explicit`), which read as "no repository" and
/// made anti-rollback a warning anyone able to commit could cause. Older git, still the packaged
/// git of Ubuntu 22.04, read it as the repository, with a `core.worktree` in its `config` that
/// made it answer as a work tree, and so served the anti-rollback witness from history the
/// attacker wrote.
///
/// # Errors
///
/// A `.git` that git will not read - one another user owns, or one that names no repository -
/// is an error naming the repository and git's reason. It is never `None`, because that turns
/// anti-rollback into a warning.
pub fn repo_root(dir: &Path) -> Result<Option<PathBuf>> {
    Ok(locate(dir)?.map(|(root, _)| root))
}

/// Classify `dir` for anti-rollback purposes. Never returns an error for "no repository":
/// that is a legitimate state the caller reports. It does error when git is present but
/// answering anomalously, because that must not read as "no history", and for a `.git` git
/// will not read (see [`repo_root`]).
pub fn repo_state(dir: &Path) -> Result<RepoState> {
    state_at(locate(dir)?)
}

/// [`repo_state`] from what [`locate`] found: the work-tree root and its shallow flag, if any.
pub fn state_at(located: Option<(PathBuf, bool)>) -> Result<RepoState> {
    let Some((root, shallow)) = located else {
        return Ok(RepoState::Outside);
    };
    Ok(match history_refs(&root)? {
        None => RepoState::NoCommits,
        Some(tips) if shallow => RepoState::Shallow { root, tips },
        Some(tips) => RepoState::Full { root, tips },
    })
}

/// Feed `specs` to one `git cat-file --batch` and hand each object's contents to `visit`, in
/// order, with `None` for a spec git reports as missing. An error from `visit` stops the read.
///
/// One object at a time: a staged file can be large, and reading the whole output first held
/// every object in memory twice. One process for the whole history, rather than a `cat-file -e`
/// plus a `show` per revision: at 31 roster revisions that was 62 process spawns on every
/// `bitfort run`.
fn cat_file_each(
    repo_dir: &Path,
    specs: &[String],
    visit: impl FnMut(Option<Vec<u8>>) -> Result<()>,
) -> Result<()> {
    if specs.is_empty() {
        return Ok(());
    }
    // The protocol is one spec per line, so a spec carrying a newline would be read as two -
    // and every answer after it would line up against the wrong request. That misreads a
    // present object as another one's content, or as absent, which is a silent wrong answer on
    // the merge inputs. It needs a path component with a newline in it, which is legal on unix.
    if let Some(bad) = specs.iter().find(|s| s.contains('\n')) {
        return Err(Error::Git(format!(
            "refusing to query git for a path containing a newline ({} bytes)",
            bad.len()
        )));
    }
    let mut child = git_command(repo_dir)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Git(format!("git cat-file failed to run: {e}")))?;
    let pipe = |what: &str| Error::Git(format!("git cat-file gave no {what}"));
    let stdin = child.stdin.take().ok_or_else(|| pipe("stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| pipe("stdout"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| pipe("stderr"))?;

    // Write the specs and drain stderr from threads: git blocks once a pipe fills, and this
    // thread reads stdout. With a large history stdout fills before the specs are written, and
    // a single-threaded write-then-read deadlocks.
    let input = specs.join("\n") + "\n";
    let writer = feed(stdin, input.into_bytes());
    let errors = std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = stderr.read_to_end(&mut text);
        text
    });

    let read = read_batch(&mut BufReader::new(stdout), specs.len(), visit);
    // The rest of the output is not read after an error, so git would wait on a full pipe.
    if read.is_err() {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|e| Error::Git(format!("git cat-file failed: {e}")))?;
    let errors = errors
        .join()
        .map_err(|_| Error::Git("git cat-file stderr reader panicked".into()))?;
    let written = writer
        .join()
        .map_err(|_| Error::Git("git cat-file writer panicked".into()))?;
    // git's own message says more than a short read does, when it has one.
    if !status.success() && !errors.is_empty() {
        return Err(Error::Git(format!(
            "git cat-file failed: {}",
            String::from_utf8_lossy(&errors).trim()
        )));
    }
    read?;
    written.map_err(|e| Error::Git(format!("git cat-file input failed: {e}")))?;
    if !status.success() {
        return Err(Error::Git(format!("git cat-file failed: {status}")));
    }
    Ok(())
}

/// Read `git cat-file --batch` output and hand each answer to `visit`: per object either
/// `<oid> <type> <size>\n<bytes>\n` or `<spec> missing\n`.
///
/// Exactly `expected` answers, or an error. Output with fewer or more answers than specs does
/// not line up with them, and an object dropped here lowers the anti-rollback ceiling with no
/// error (invariant 3).
fn read_batch(
    output: &mut impl BufRead,
    expected: usize,
    mut visit: impl FnMut(Option<Vec<u8>>) -> Result<()>,
) -> Result<()> {
    let failed = |e: std::io::Error| Error::Git(format!("git cat-file output: {e}"));
    let mut header = Vec::new();
    for answered in 0..expected {
        header.clear();
        output.read_until(b'\n', &mut header).map_err(failed)?;
        if header.pop() != Some(b'\n') {
            return Err(Error::Git(format!(
                "git cat-file output ended after {answered} of {expected} answers"
            )));
        }
        // `<spec> missing`, and also the ambiguous/dangling forms, all end in a word that
        // is not a size. Treat every non-object answer as absent.
        let size = String::from_utf8_lossy(&header)
            .rsplit(' ')
            .next()
            .and_then(|s| s.parse::<usize>().ok());
        let Some(size) = size else {
            visit(None)?;
            continue;
        };
        // The body and the newline git appends to it, in one exact allocation: a regrown
        // buffer would leave a copy of a large file behind for every step.
        let past = || Error::Git("git cat-file reported a size past its output".into());
        let want = size.checked_add(1).ok_or_else(past)?;
        let mut body = Vec::new();
        body.try_reserve_exact(want).map_err(|_| {
            Error::Git(format!(
                "an object of {size} bytes is more than this process can hold in memory"
            ))
        })?;
        output
            .take(want as u64)
            .read_to_end(&mut body)
            .map_err(failed)?;
        if body.len() != want || body.pop() != Some(b'\n') {
            return Err(past());
        }
        visit(Some(body))?;
    }
    if !output.fill_buf().map_err(failed)?.is_empty() {
        return Err(Error::Git(format!(
            "git cat-file output continues past {expected} answers"
        )));
    }
    Ok(())
}

/// The commits the anti-rollback history starts from ([`Tips::all`]).
pub fn history_tips(repo_dir: &Path) -> Result<Vec<String>> {
    Ok(history_refs(repo_dir)?
        .ok_or_else(|| Error::Git("HEAD names no commit".into()))?
        .all())
}

/// The [`Tips`] of the repository at `repo_dir`, or `None` while HEAD names no commit (a
/// repository with no commits yet).
fn history_refs(repo_dir: &Path) -> Result<Option<Tips>> {
    let (head, default_branch) = at_once(
        || commits_named(repo_dir, &["HEAD"]),
        || default_branch(repo_dir),
    );
    let Some(head) = head?.pop().flatten() else {
        return Ok(None);
    };
    Ok(Some(Tips {
        head,
        default_branch: default_branch?,
        merging: merge_parents(repo_dir)?,
    }))
}

/// The commits in `MERGE_HEAD`, one a line, which git keeps while a merge is open. Read from the
/// file: a tag of the same name is not one, and git's name lookup gives only the first of several.
/// A file that names no commit, or a line that does not, is an error: the other side of the merge
/// can hold the roster that replaced this one, and git itself says nothing about such a file.
fn merge_parents(repo_dir: &Path) -> Result<Vec<String>> {
    let Some(text) = in_git_dir(repo_dir, "MERGE_HEAD")? else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8_lossy(&text);
    // A line can name a tag object.
    let ids: Vec<&str> = text.lines().collect();
    let named: Option<Vec<String>> = commits_named(repo_dir, &ids)?.into_iter().collect();
    named.filter(|commits| !commits.is_empty()).ok_or_else(|| {
        Error::Git(format!(
            "a merge is open, but the MERGE_HEAD file in the git directory does not name the \
             commit being merged, so its rosters cannot be checked. Undo the merge with \
             `{} reset --merge`, then merge again",
            printed_in(repo_dir)
        ))
    })
}

/// The file `name` in the git directory of `repo_dir`, `None` where that holds none.
fn in_git_dir(repo_dir: &Path, name: &str) -> Result<Option<Vec<u8>>> {
    let Some((git_dir, _)) = git_dirs_on_disk(repo_dir) else {
        return Err(Error::Git(format!(
            "the git directory that {} names cannot be read",
            crate::dotenv::quoted_path(&repo_dir.join(".git"))
        )));
    };
    let path = git_dir.join(name);
    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::file("read", &path, e)),
    }
}

/// The ref of the branch that git is in the middle of rebasing, and the commit it is rebased onto.
fn open_rebase(repo_dir: &Path) -> Option<(String, String)> {
    let (git_dir, _) = git_dirs_on_disk(repo_dir)?;
    ["rebase-merge", "rebase-apply"].iter().find_map(|state| {
        let read = |name| std::fs::read_to_string(git_dir.join(state).join(name)).ok();
        let (branch, onto) = (read("head-name")?, read("onto")?);
        Some((branch.trim().to_string(), onto.trim().to_string()))
    })
}

/// The branches [`Tips::default_branch`] is taken from, in order.
const DEFAULT_BRANCHES: [&str; 3] = [
    "refs/remotes/origin/HEAD",
    "refs/heads/main",
    "refs/heads/master",
];

/// The commit of the first of [`DEFAULT_BRANCHES`] that names one, each read by its exact name.
/// Git's own name lookup also tries `refs/tags/<name>` where `<name>` is missing, so where the
/// remote is not called `origin`, or `origin/HEAD` is not set, a pushed tag named
/// `refs/remotes/origin/HEAD` stood in for the default branch, whose history was then not read.
/// For a branch that git is rebasing, see [`Tips::default_branch`].
fn default_branch(repo_dir: &Path) -> Result<Option<String>> {
    let mut args = vec![
        "for-each-ref",
        "--format=%(refname)%00%(objecttype)%00%(objectname)%00%(*objecttype)%00%(*objectname)",
    ];
    args.extend(DEFAULT_BRANCHES);
    let out = git_checked(repo_dir, &args, "git for-each-ref")?;
    let mut found = std::collections::HashMap::new();
    for line in String::from_utf8_lossy(&out).lines() {
        // A pattern also matches the refs below it (`refs/heads/main/x`), so the name is compared
        // whole. A ref that names a tag counts as the commit the tag names.
        if let [name, kind, id, peeled_kind, peeled] = line.split('\0').collect::<Vec<_>>()[..] {
            let commit = match (kind, peeled_kind) {
                ("commit", _) => id,
                (_, "commit") => peeled,
                _ => continue,
            };
            found.insert(name.to_string(), commit.to_string());
        }
    }
    Ok(DEFAULT_BRANCHES.iter().find_map(|branch| {
        let commit = found.remove(*branch)?;
        match open_rebase(repo_dir) {
            Some((rebased, onto)) if rebased == *branch => Some(onto),
            _ => Some(commit),
        }
    }))
}

/// The commit each of `names` (`HEAD`, or a ref the caller found exists by its exact name) names,
/// in order, `None` for one that names none, from one `git cat-file --batch-check`: a `git
/// rev-parse --verify` for each was a process apiece. Git's name lookup tries `refs/tags/<name>`
/// where `<name>` is missing, so a name that may be missing is checked first.
fn commits_named(repo_dir: &Path, names: &[&str]) -> Result<Vec<Option<String>>> {
    let input: String = names
        .iter()
        .map(|name| format!("{name}^{{commit}}\n"))
        .collect();
    let mut cmd = git_command(repo_dir);
    cmd.args(["cat-file", "--batch-check=%(objectname)"]);
    let out = checked_with_input(&mut cmd, input.into_bytes(), "git cat-file")?;
    let out = std::str::from_utf8(&out)
        .map_err(|_| Error::Git("git cat-file wrote an answer this build cannot read".into()))?;
    let answers: Vec<Option<String>> = out
        .lines()
        .map(|line| {
            // A name git cannot resolve comes back with ` missing` (or ` ambiguous`) after it;
            // a resolved one is its object id alone.
            (!line.contains(' ') && line.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| line.to_string())
        })
        .collect();
    if answers.len() != names.len() {
        return Err(Error::Git(format!(
            "git cat-file answered {} of {} refs",
            answers.len(),
            names.len()
        )));
    }
    Ok(answers)
}

/// Every file that a commit in the history of `tips` wrote at a path `pathspec` matches: its
/// path, as git spells it, and its blob id, each pair once, newest first. The caller has
/// already established [`RepoState::Full`], so every failure here is anomalous and is surfaced
/// rather than degraded to an empty history.
///
/// Two details are load-bearing:
///
/// - `--full-history`. Default history simplification drops the side of a merge whose copy of
///   the file was not kept, so an ordinary `git merge -s ours` could hide a committed roster
///   version entirely and let a downgrade pass.
/// - Plumbing only. `git log` reads the user's `log.*` settings, and `log.follow`, a common one,
///   ends the history at a rename - pushed commits that renamed a decoy onto the roster hid
///   every version before it.
///
/// The files are read with [`read_blobs`], by id, never by path: a commit chooses its paths,
/// and one that git cannot be asked about by name (a newline in it) failed every command for
/// good, since deleting the file does not take it out of history.
pub fn committed_files(
    repo_dir: &Path,
    tips: &[String],
    pathspec: &str,
) -> Result<Vec<(Vec<u8>, String)>> {
    Ok(distinct_files(written_files(
        repo_dir,
        tips,
        &[],
        pathspec,
    )?))
}

/// A file a commit wrote: the commit, the path as git spells it, and the blob id.
pub type Written = (String, Vec<u8>, String);

/// The path and blob id of each of `written`, each pair once.
pub fn distinct_files(written: Vec<Written>) -> Vec<(Vec<u8>, String)> {
    let mut seen = std::collections::HashSet::new();
    written
        .into_iter()
        .map(|(_, path, id)| (path, id))
        .filter(|file| seen.insert(file.clone()))
        .collect()
}

/// [`committed_files`] for the commits in the history of `tips` and not in that of `exclude`,
/// each file with the commit that wrote it, each such triple once. Git can list commits of
/// `exclude` too ([`all_in_history`]), so a commit named here is not always outside it.
///
/// A file is found wherever it is in that history: the first commit that held it differs there
/// from each of its parents, so git lists that commit however the history is cut into parts,
/// and `diff-tree` lists the file against each parent. Another listing of the same history can
/// name another commit that holds a file too, so the set of files is the answer, not which
/// commit names each. For each file, though, every commit that holds it and has no ancestor that
/// does is named, for the same reason.
pub fn written_files(
    repo_dir: &Path,
    tips: &[String],
    exclude: &[String],
    pathspec: &str,
) -> Result<Vec<Written>> {
    written_files_in(repo_dir, &walk_ranges(repo_dir, tips, exclude)?, pathspec)
}

/// [`written_files`] for the given ranges of history, each the commits to start from and the
/// ones whose history to leave out.
pub(crate) fn written_files_in(
    repo_dir: &Path,
    ranges: &[(Vec<String>, Vec<String>)],
    pathspec: &str,
) -> Result<Vec<Written>> {
    let commits = touching_commits(repo_dir, ranges, pathspec)?;
    if commits.is_empty() {
        return Ok(Vec::new());
    }
    // `-m` lists what a merge changed against each parent, `--root` what the first commit added.
    // A deletion has no blob, and `parse_raw_diff_records` leaves out a submodule entry: neither
    // is a roster, and either stays in history for good, so neither may stop the read. The id of
    // each commit comes before its records.
    let mut cmd = git_command(repo_dir);
    cmd.args([
        "diff-tree",
        "-z",
        "-r",
        "-m",
        "--root",
        "--no-renames",
        "--diff-filter=AMT",
        "--stdin",
        "--",
        pathspec,
    ]);
    let changes = checked_with_input(&mut cmd, commits, "git diff-tree")?;
    let mut seen = std::collections::HashSet::new();
    let mut written = Vec::new();
    for (commit, path, id) in parse_raw_diff_records(&changes)? {
        let commit = commit
            .ok_or_else(|| Error::Git("git diff-tree wrote a record before any commit".into()))?;
        let file = (commit, path, id);
        if seen.insert(file.clone()) {
            written.push(file);
        }
    }
    Ok(written)
}

/// The most git processes one walk of history runs at a time.
const MAX_WALKS: usize = 8;

/// How many git processes one walk of history runs at a time: one per core, up to [`MAX_WALKS`].
fn walkers() -> usize {
    processors().min(MAX_WALKS)
}

/// How many threads this machine runs at a time, 1 when it does not say.
pub(crate) fn processors() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
}

/// How many ranges a split walk cuts for each process that runs them. Recent history holds larger
/// trees, so its commits cost more to read: on a history of 83,000 commits the newest of eight
/// equal ranges took 2.8 s and the oldest 0.2 s, and the walk waits for the slowest. Smaller
/// ranges, each taken by the next free process, even that out.
const RANGES_PER_WALK: usize = 4;

/// The fewest commits on HEAD's first-parent line for which a first walk is split.
const MIN_SPLIT: usize = 1000;

/// The least that a repository's packs hold for its first walk to be worth asking about splitting:
/// a smaller one has too little history to gain from it, and the question is a git process.
const MIN_PACKED_FOR_SPLIT: u64 = 32 << 20;

/// The commits to walk for `tips` and not `exclude`, as ranges - the commits to start from, and
/// the ones whose history to leave out - that together hold each of those commits. A walk
/// of every path cannot skip a commit, so a first walk (nothing excluded) of a long history is cut
/// along HEAD's first-parent line, [`RANGES_PER_WALK`] ranges per core, and [`touching_commits`]
/// runs them several at a time. A walk that excludes an earlier one covers the commits since,
/// which are few.
fn walk_ranges(
    repo_dir: &Path,
    tips: &[String],
    exclude: &[String],
) -> Result<Vec<(Vec<String>, Vec<String>)>> {
    let parts = walkers();
    let whole = vec![(tips.to_vec(), exclude.to_vec())];
    let (Some(head), true, true) = (tips.first(), exclude.is_empty(), parts > 1) else {
        return Ok(whole);
    };
    if packed_size(repo_dir) < MIN_PACKED_FOR_SPLIT {
        return Ok(whole);
    }
    let spine = git_checked(
        repo_dir,
        &["rev-list", "--first-parent", head],
        "git rev-list",
    )?;
    let spine: Vec<&str> = std::str::from_utf8(&spine)
        .map_err(|_| Error::Git("git rev-list wrote something other than commit ids".into()))?
        .lines()
        .collect();
    if spine.len() < MIN_SPLIT {
        return Ok(whole);
    }
    Ok(split_ranges(&spine, parts * RANGES_PER_WALK, tips))
}

/// How many bytes the pack files of the repository at `repo_dir` hold, read from the disk; zero
/// when they cannot be read. Only a measure of how long its history may be.
fn packed_size(repo_dir: &Path) -> u64 {
    let Some((_, common)) = git_dirs_on_disk(repo_dir) else {
        return 0;
    };
    std::fs::read_dir(common.join("objects").join("pack"))
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.path().extension().is_some_and(|e| e == "pack"))
                .filter_map(|entry| entry.metadata().ok())
                .map(|meta| meta.len())
                .sum()
        })
        .unwrap_or(0)
}

/// `parts` ranges along `spine`, HEAD's first-parent line from HEAD back, that hold the history of
/// `tips`: each from a cut on the line to the next cut, the last to the root, and one more for the
/// history of the other tips that HEAD's does not hold. Each cut is a first-parent ancestor of the
/// one before it, so each range leaves out only history that the next one starts from.
pub(crate) fn split_ranges(
    spine: &[&str],
    parts: usize,
    tips: &[String],
) -> Vec<(Vec<String>, Vec<String>)> {
    let cuts: Vec<String> = (0..parts)
        .map(|part| spine[part * spine.len() / parts].to_string())
        .collect();
    let mut ranges: Vec<(Vec<String>, Vec<String>)> = cuts
        .iter()
        .enumerate()
        .map(|(part, cut)| {
            (
                vec![cut.clone()],
                cuts.get(part + 1).cloned().into_iter().collect(),
            )
        })
        .collect();
    if let [head, others @ ..] = tips {
        if !others.is_empty() {
            ranges.push((others.to_vec(), vec![head.clone()]));
        }
    }
    ranges
}

/// The commits in each of `ranges` that `git rev-list --full-history` lists for `pathspec`, one
/// git process per range, as many at a time as there are cores, up to [`MAX_WALKS`].
fn touching_commits(
    repo_dir: &Path,
    ranges: &[(Vec<String>, Vec<String>)],
    pathspec: &str,
) -> Result<Vec<u8>> {
    let workers = walkers().min(ranges.len());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let walk = |(from, not): &(Vec<String>, Vec<String>)| {
        let mut args = vec!["rev-list", "--full-history"];
        args.extend(from.iter().map(String::as_str));
        if !not.is_empty() {
            args.push("--not");
            args.extend(not.iter().map(String::as_str));
        }
        args.extend(["--", pathspec]);
        git_checked(repo_dir, &args, "git rev-list")
    };
    // Each worker takes the next range not yet taken, until none is left.
    let lists: Vec<Result<Vec<u8>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut found = Vec::new();
                    while let Some(range) =
                        ranges.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    {
                        found.extend(walk(range)?);
                    }
                    Ok(found)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(Error::Git("git rev-list: a walk failed".into())))
            })
            .collect()
    });
    let mut commits = Vec::new();
    for list in lists {
        commits.extend(list?);
    }
    Ok(commits)
}

/// Whether every one of `commits` is in the history of `tips`.
///
/// `true` is always right, and `false` can be wrong. Git walks a range (`<commits> --not <tips>`)
/// by date, and behind a line of commits dated before the ones they are built on it stops too
/// early: it then lists commits that `tips` do reach. It leaves out none that belongs to the range.
/// To tell that `tips` do not reach a commit, use [`history_of`].
pub fn all_in_history(repo_dir: &Path, commits: &[String], tips: &[String]) -> Result<bool> {
    let mut args = vec!["rev-list", "-n", "1"];
    args.extend(commits.iter().map(String::as_str));
    args.push("--not");
    args.extend(tips.iter().map(String::as_str));
    Ok(git_checked(repo_dir, &args, "git rev-list")?.is_empty())
}

/// Every commit in the history of `tips`. Nothing is excluded, so git follows every parent and the
/// commit dates change only the order.
pub fn history_of(repo_dir: &Path, tips: &[String]) -> Result<std::collections::HashSet<String>> {
    let mut args = vec!["rev-list"];
    args.extend(tips.iter().map(String::as_str));
    let out = git_checked(repo_dir, &args, "git rev-list")?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .map(str::to_string)
        .collect())
}

/// A commit and its parents.
pub type Parents = (String, Vec<String>);

/// Every commit in the history of `tips` with its parents, each commit before its parents whatever
/// their dates say.
pub fn ancestry(repo_dir: &Path, tips: &[String]) -> Result<Vec<Parents>> {
    let mut args = vec!["rev-list", "--topo-order", "--parents"];
    args.extend(tips.iter().map(String::as_str));
    let out = git_checked(repo_dir, &args, "git rev-list")?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|line| {
            let mut ids = line.split(' ').map(str::to_string);
            Some((ids.next()?, ids.collect()))
        })
        .collect())
}

/// Whether a commit in the history of `new` and not in that of `old` changed one of `rel_paths`
/// against a parent in that range, as `git rev-list --full-history` lists such commits. `true` can
/// be wrong where the `false` of [`all_in_history`] can.
pub fn changed_since(repo_dir: &Path, new: &str, old: &str, rel_paths: &[Vec<u8>]) -> Result<bool> {
    let args = ["-n", "1", "--full-history", new, "--not", old];
    Ok(!rev_list_at(repo_dir, &args, rel_paths)?.is_empty())
}

/// The content of each blob in `ids`, in order. Every id comes from a committed tree, so a
/// missing one is a blob this clone does not have - a partial clone that could not fetch it -
/// and skipping it would lower the anti-rollback ceiling with no error.
pub fn read_blobs(repo_dir: &Path, ids: &[String]) -> Result<Vec<Vec<u8>>> {
    let mut blobs = Vec::with_capacity(ids.len());
    cat_file_each(repo_dir, ids, |blob| {
        blobs.push(blob.ok_or_else(|| {
            Error::Git(
                "a roster committed in this history is not available in this clone, so the \
                 anti-rollback ceiling cannot be computed; fetch it (a partial clone needs its \
                 remote) or clone the repository in full"
                    .into(),
            )
        })?);
        Ok(())
    })?;
    Ok(blobs)
}

/// What a commit's tree holds at a path.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Held<I> {
    /// No file: nothing at the path, or a submodule, whose content is another repository's.
    Absent,
    /// Something that is no version: a folder, a symbolic link, or a file the caller could not
    /// identify as any version. A vault that git stored converted is such a file, and so is
    /// text that is no vault: whoever committed it replaced the version before it, and none of
    /// them can be restored.
    Other,
    /// A file the caller identified as this version.
    Version(I),
}

/// One commit in the history of a file that can be at several paths: the commit, its parents
/// among the commits listed, and what its tree holds at each of the paths, in their order.
#[derive(Clone)]
pub struct Revision<I> {
    pub commit: String,
    pub parents: Vec<String>,
    pub held: Vec<Held<I>>,
}

/// Whether `dir` is the folder this process runs in.
pub fn is_current_dir(dir: &Path) -> bool {
    std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .is_ok_and(|cwd| cwd == dir)
}

/// `git` for a printed command that acts on the repository at `dir`, with paths that start there,
/// as a person can paste it in the current folder: without `-C`, it acts on the repository that
/// folder is in, which is another one after a command with `--dir`.
pub fn printed_in(dir: &Path) -> String {
    if is_current_dir(dir) {
        return "git".into();
    }
    let word = crate::dotenv::shell_word(dir.as_os_str());
    format!("git -C {}", word.as_deref().unwrap_or("'<DIR>'"))
}

/// The first 12 characters of a commit id, for a message.
pub fn short(commit: &str) -> &str {
    &commit[..commit.len().min(12)]
}

/// The commits that `git` is in the middle of merging, rebasing, cherry-picking or reverting into
/// HEAD: the other side of an unmerged index, which HEAD's history need not hold. They are those in
/// `MERGE_HEAD`, `REBASE_HEAD` and `CHERRY_PICK_HEAD`, the parents of the one in `REVERT_HEAD`,
/// whose files a revert brings back, or, with none of these, those that `git merge --squash`
/// joined, which git lists in `SQUASH_MSG`. That list can be left from an earlier squash, so a
/// caller that has to know the other side checks it with [`a_tree_holds`]. Git names none for some
/// commands, such as `git stash pop` and `git cherry-pick --no-commit`.
pub fn in_progress_heads(repo_dir: &Path) -> Result<Vec<String>> {
    let mut heads = merge_parents(repo_dir)?;
    for (name, side) in [
        ("REBASE_HEAD", "REBASE_HEAD"),
        ("CHERRY_PICK_HEAD", "CHERRY_PICK_HEAD"),
        ("REVERT_HEAD", "REVERT_HEAD^@"),
    ] {
        // Git answers with the full name of the ref it takes `name` for, so a tag of that name is
        // told apart. Not every repository keeps these as files (`--ref-format=reftable`).
        let full = git(repo_dir, &["rev-parse", "--symbolic-full-name", name]);
        if full
            .is_some_and(|out| out.status.success() && out.stdout.trim_ascii() == name.as_bytes())
        {
            let ids = git_checked(repo_dir, &["rev-parse", side], "git rev-parse")?;
            heads.extend(String::from_utf8_lossy(&ids).lines().map(str::to_string));
        }
    }
    if !heads.is_empty() {
        return Ok(heads);
    }
    // The messages in the list are bytes of any encoding. Git indents them, so only its own lines
    // start like this.
    let squashed = in_git_dir(repo_dir, "SQUASH_MSG")?.unwrap_or_default();
    let ids: Vec<&str> = squashed
        .split(|&byte| byte == b'\n')
        .filter_map(|line| std::str::from_utf8(line.strip_prefix(b"commit ")?).ok())
        .filter(|id| id.len() >= 40 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    if ids.is_empty() {
        return Ok(heads);
    }
    // Git can have pruned a commit that an old list names.
    Ok(commits_named(repo_dir, &ids)?
        .into_iter()
        .flatten()
        .collect())
}

/// Whether the tree of one of `commits` holds the blob `id`, at any path.
pub fn a_tree_holds(repo_dir: &Path, commits: &[String], id: &str) -> Result<bool> {
    for commit in commits {
        let args = ["ls-tree", "-r", "-z", "--full-tree", commit];
        let tree = git_checked(repo_dir, &args, "git ls-tree")?;
        // `<mode> blob <id>\t<path>`.
        let holds = |entry: &[u8]| {
            let about = entry.split(|&byte| byte == b'\t').next();
            about.is_some_and(|about| about.ends_with(format!(" {id}").as_bytes()))
        };
        if tree.split(|&byte| byte == 0).any(holds) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A git command that stopped part way, on a conflict, and waits for the user to finish it.
/// Only the two a pull runs: the way out of a conflict in signed files depends on which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Merge,
    /// `git rebase` (or `git pull --rebase`). Its sides are the reverse of a merge's: `--ours`
    /// is the branch being rebased onto, `--theirs` the local commit being replayed.
    Rebase,
}

/// The merge or rebase stopped in the middle of its work at `repo_dir`, from the state git
/// keeps in the git directory until that command finishes or is aborted. `None` for any other
/// git command, such as a cherry-pick, and for `git am`, which keeps its state where a rebase
/// does and marks it with `applying`, as `git status` reads it.
pub fn operation_in_progress(repo_dir: &Path) -> Option<Operation> {
    let (git_dir, _) = git_dirs_on_disk(repo_dir)?;
    if git_dir.join("rebase-apply/applying").is_file() {
        None
    } else if git_dir.join("rebase-merge").is_dir() || git_dir.join("rebase-apply").is_dir() {
        Some(Operation::Rebase)
    } else if git_dir.join("MERGE_HEAD").is_file() {
        Some(Operation::Merge)
    } else {
        None
    }
}

/// Whether git compares file names without regard to case here (`core.ignorecase`), which it
/// sets when the disk does: on such a disk one name can reach a file tracked under another.
pub fn ignores_case(repo_dir: &Path) -> Result<bool> {
    let out = git_checked(
        repo_dir,
        &[
            "config",
            "--type=bool",
            "--default=false",
            "--get",
            "core.ignorecase",
        ],
        "git config",
    )?;
    Ok(out.trim_ascii() == b"true")
}

/// The history of a file at `rel_paths` in that of each of `from` (HEAD's commit, and the other
/// side of a merge in progress): every commit that changed what one of the paths holds, children
/// before their parents, each commit's parents rewritten to the nearest ones listed. Each path is
/// as git spells it. A project folder can move, so the file's history can be at several paths,
/// and a commit that changed none of them holds what its parent holds at each. `identify` names
/// the version a file holds, as [`replaced_by`] reads it; only that name is kept for each commit,
/// never the file. The caller has already established [`RepoState::Full`], so a failure is
/// surfaced, and a blob the tree names that this clone cannot read is an error, for the reason
/// [`committed_files`] gives. Plumbing only, for the same reason. `identify` also gets the
/// file's blob id, for a caller that reads the file again later ([`each_file`]).
///
/// What a commit holds at each path is read from its tree, and each file by its id, never by
/// path, as [`committed_files`] reads them: a commit chooses its paths, and git cannot be asked
/// about one with a newline in it by name. Each file is read once, however many commits hold it.
///
/// `--simplify-merges` lists a merge only where it changed a path. Without it every merge in
/// HEAD's history is listed, and the listing grows with the history rather than with the file.
pub fn path_history<I: Clone>(
    repo_dir: &Path,
    rel_paths: &[Vec<u8>],
    from: &[String],
    mut identify: impl FnMut(&str, &[u8]) -> Option<I>,
) -> Result<Vec<Revision<I>>> {
    let mut args = vec![
        "--full-history",
        "--simplify-merges",
        "--topo-order",
        "--parents",
        "--format=%T",
    ];
    args.extend(from.iter().map(String::as_str));
    let listing = rev_list_at(repo_dir, &args, rel_paths)?;
    let listing = std::str::from_utf8(&listing)
        .map_err(|_| Error::Git("git rev-list wrote something other than commit ids".into()))?;
    // Two lines per commit: `commit <id> <parents>`, then its tree.
    let malformed = || Error::Git("git rev-list wrote an unexpected listing".into());
    let mut lines = listing.lines();
    let mut history = Vec::new();
    let mut trees = Vec::new();
    while let Some(line) = lines.next() {
        let mut ids = line
            .strip_prefix("commit ")
            .ok_or_else(malformed)?
            .split(' ')
            .map(String::from);
        history.push(Revision {
            commit: ids.next().ok_or_else(malformed)?,
            parents: ids.collect(),
            held: Vec::new(),
        });
        trees.push(lines.next().ok_or_else(malformed)?);
    }
    if history.is_empty() {
        return Ok(history);
    }

    // What each tree holds at each path, a file as its blob id: one `git diff-tree` for every
    // tree, each compared with the empty tree, which lists what it holds. It reads the trees from
    // stdin, so the paths are arguments, in as many runs as they need.
    let mut in_trees: std::collections::HashMap<&str, Vec<Held<String>>> = trees
        .iter()
        .map(|tree| (*tree, rel_paths.iter().map(|_| Held::Absent).collect()))
        .collect();
    let empty = empty_tree_like(repo_dir, trees[0])?;
    let input: String = in_trees
        .keys()
        .map(|tree| format!("{empty} {tree}\n"))
        .collect();
    let places: std::collections::HashMap<&[u8], usize> = rel_paths
        .iter()
        .enumerate()
        .map(|(at, rel)| (rel.as_slice(), at))
        .collect();
    let malformed = || Error::Git("git diff-tree wrote a record this build cannot read".into());
    for pathspecs in argument_lists(rel_paths.iter().map(|path| literal(path))) {
        let mut cmd = git_command(repo_dir);
        cmd.args([
            // On macOS git composes the Unicode of its arguments, so a path that a tree holds
            // decomposed, as a commit made on another system can, matched nothing and its history
            // was not read.
            "-c",
            "core.precomposeunicode=false",
            "diff-tree",
            "--stdin",
            "-r",
            "--no-renames",
            "--no-abbrev",
            "-z",
            "--raw",
            "--",
        ])
        .args(pathspecs);
        let out = checked_with_input(&mut cmd, input.clone().into_bytes(), "git diff-tree")?;
        // `-z` output: a header line `<empty> <tree>`, ended by a newline, for every pair, then
        // `<meta>\0<path>\0` for each record of that pair. The headers of pairs with no record run
        // straight into the next header, so the header a record belongs to is the last line before
        // it.
        let mut tokens = out.split(|&b| b == 0);
        let mut tree_held = None;
        while let (Some(first), Some(path)) = (tokens.next(), tokens.next()) {
            let meta = match first.iter().rposition(|&b| b == b'\n') {
                Some(newline) => {
                    let header = std::str::from_utf8(&first[..newline]).map_err(|_| malformed())?;
                    let tree = header.rsplit(' ').next().unwrap_or_default();
                    tree_held = Some(in_trees.get_mut(tree).ok_or_else(malformed)?);
                    &first[newline + 1..]
                }
                None => first,
            };
            let held = tree_held.as_mut().ok_or_else(malformed)?;
            // `:<old mode> <new mode> <old id> <new id> <status>`; a submodule is mode 160000.
            let meta = std::str::from_utf8(meta).map_err(|_| malformed())?;
            let [_, mode, _, id, _] = meta.split(' ').collect::<Vec<_>>()[..] else {
                return Err(malformed());
            };
            // A file, or a symbolic link, read as the caller reads any file. A submodule holds
            // another repository's files, so none.
            if let (Some(&at), true) = (places.get(path), mode != "160000") {
                held[at] = Held::Version(id.to_string());
            }
            // A file in a folder at a path.
            for (end, _) in path.iter().enumerate().filter(|(_, &byte)| byte == b'/') {
                if let Some(&at) = places.get(&path[..end]) {
                    held[at] = Held::Other;
                }
            }
        }
    }

    let ids: Vec<String> = in_trees
        .values()
        .flatten()
        .filter_map(|held| match held {
            Held::Version(id) => Some(id.clone()),
            Held::Absent | Held::Other => None,
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut versions = std::collections::HashMap::with_capacity(ids.len());
    each_file(repo_dir, &ids, |id, blob| {
        versions.insert(id, identify(id, &blob));
    })?;
    for (revision, tree) in history.iter_mut().zip(&trees) {
        revision.held = in_trees[tree]
            .iter()
            .map(|held| match held {
                Held::Absent => Held::Absent,
                Held::Other => Held::Other,
                Held::Version(id) => versions
                    .get(id.as_str())
                    .cloned()
                    .flatten()
                    .map_or(Held::Other, Held::Version),
            })
            .collect();
    }
    Ok(history)
}

/// The first versions of the file at each path in `own` (places in the `held` of each revision),
/// in `history` as [`path_history`] lists it: those that a commit wrote where no ancestor of it
/// held one. More than one where lines of history that each began the file were merged. A file
/// that was removed and written again is the same file here. One written at a new path by a commit
/// that removed the file from another path, which a parent held, began there: the folder moved.
/// That holds for a file that is no version too ([`Held::Other`]), before the move or after it: a
/// pusher chooses what git stores, and a link in place of the file would hide the move.
pub fn first_versions<I: Clone + Ord + std::hash::Hash>(
    history: &[Revision<I>],
    own: &[usize],
) -> std::collections::BTreeSet<I> {
    use std::collections::BTreeSet;
    let graph = Graph::new(history);
    // The first versions at each path, by place in `history`. Parents are read first.
    let mut firsts: Vec<Vec<BTreeSet<&I>>> = vec![Vec::new(); history.len()];
    for (place, revision) in history.iter().enumerate().rev() {
        let parents = &graph.parents[place];
        let at_each = (0..revision.held.len())
            .map(|at| {
                let inherited = |from: usize| {
                    parents
                        .iter()
                        .flat_map(|&parent| firsts[parent][from].iter().copied())
                        .collect::<BTreeSet<_>>()
                };
                let mut first = inherited(at);
                if !first.is_empty() || matches!(revision.held[at], Held::Absent) {
                    return first;
                }
                for from in 0..revision.held.len() {
                    let removed = matches!(revision.held[from], Held::Absent)
                        && parents
                            .iter()
                            .any(|&parent| !matches!(history[parent].held[from], Held::Absent));
                    if removed {
                        first.extend(inherited(from));
                    }
                }
                if let (true, Held::Version(written)) = (first.is_empty(), &revision.held[at]) {
                    first.insert(written);
                }
                first
            })
            .collect();
        firsts[place] = at_each;
    }
    firsts
        .iter()
        .flat_map(|at_each| {
            own.iter()
                .flat_map(|&at| at_each[at].iter().copied().cloned())
        })
        .collect()
}

/// Give `visit` each file in `ids`, blob ids that committed trees name, in order. One this
/// clone does not have is an error, for the reason [`committed_files`] gives.
pub fn each_file<'a>(
    repo_dir: &Path,
    ids: &'a [String],
    mut visit: impl FnMut(&'a str, Vec<u8>),
) -> Result<()> {
    let mut names = ids.iter();
    cat_file_each(repo_dir, ids, |blob| {
        let (Some(id), Some(blob)) = (names.next(), blob) else {
            return Err(Error::Git(
                "a file committed in this history is not available in this clone; fetch it (a \
                 partial clone needs its remote) or clone the repository in full"
                    .into(),
            ));
        };
        visit(id, blob);
        Ok(())
    })
}

/// A pathspec that matches `rel_path`, relative to the root of the work tree, and nothing else:
/// a path can hold characters a pathspec reads as a pattern, or begin with `:`.
fn literal(rel_path: &[u8]) -> std::ffi::OsString {
    let mut spec = std::ffi::OsString::from(":(top,literal)");
    spec.push(path_from_bytes(rel_path));
    spec
}

/// `git rev-list <args>` limited to `rel_paths`. The paths go in on stdin: whoever can push chooses
/// how many places the project was committed at, and past some 13,000 of them a list of arguments
/// is more than macOS starts a process with, so every command failed.
fn rev_list_at(repo_dir: &Path, args: &[&str], rel_paths: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut input = b"--\n".to_vec();
    for rel in rel_paths {
        for spec in line_pathspecs(rel) {
            input.extend(spec);
            input.push(b'\n');
        }
    }
    let mut cmd = git_command(repo_dir);
    cmd.arg("rev-list").args(args).arg("--stdin");
    checked_with_input(&mut cmd, input, "git rev-list")
}

/// The pathspecs for `rel_path` where git reads one from each line: [`literal`], or, for a path
/// with a newline in it, patterns in which `?` stands for that. Those can match another path too,
/// and a commit listed for one is a commit that changed nothing here.
fn line_pathspecs(rel_path: &[u8]) -> Vec<Vec<u8>> {
    if !rel_path.contains(&b'\n') {
        return vec![literal(rel_path).into_encoded_bytes()];
    }
    let mut spec = b":(top,glob)".to_vec();
    for &byte in rel_path {
        match byte {
            b'\n' => spec.push(b'?'),
            b'*' | b'?' | b'[' | b'\\' => spec.extend([b'\\', byte]),
            _ => spec.push(byte),
        }
    }
    // A pattern does not match what is in a folder at the path, as a literal one does.
    let below = [&spec[..], b"/**"].concat();
    vec![spec, below]
}

/// The most bytes of pathspecs in the arguments of one git process. macOS takes 1 MiB for the
/// arguments and the environment together, and Linux commonly 2 MiB.
const MAX_ARGUMENTS: usize = 256 << 10;

/// `args`, cut into lists that one git process each can take.
fn argument_lists(
    args: impl IntoIterator<Item = std::ffi::OsString>,
) -> Vec<Vec<std::ffi::OsString>> {
    let mut lists: Vec<Vec<std::ffi::OsString>> = Vec::new();
    let mut room = 0;
    for arg in args {
        // Each argument takes its end byte and a pointer too.
        let size = arg.len() + 1 + size_of::<usize>();
        if size > room {
            lists.push(Vec::new());
            room = MAX_ARGUMENTS;
        }
        room = room.saturating_sub(size);
        if let Some(list) = lists.last_mut() {
            list.push(arg);
        }
    }
    lists
}

/// The id of the empty tree. It depends on the repository's hash function, so git computes it.
fn empty_tree(repo_dir: &Path) -> Result<String> {
    let id = git_checked(
        repo_dir,
        &["hash-object", "-t", "tree", "--stdin"],
        "git hash-object",
    )?;
    Ok(String::from_utf8_lossy(&id).trim().to_string())
}

/// [`empty_tree`] for a repository whose ids are as long as `id`, with no git process for the two
/// hash functions git has: git knows the empty tree whether or not the repository stores it.
fn empty_tree_like(repo_dir: &Path, id: &str) -> Result<String> {
    match id.len() {
        40 => Ok("4b825dc642cb6eb9a060e54bf8d69288fbee4904".into()),
        64 => Ok("6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321".into()),
        _ => empty_tree(repo_dir),
    }
}

/// What replaced the version a file repeats: the commit to name, and whether it holds a version
/// to restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replacement {
    /// The commit holds, at the file's own path, a version that would pass the check itself:
    /// the one to restore.
    Newer(String),
    /// The commit holds such a version only at `from`, another path the file was committed at:
    /// the folder moved since, or the file there is a copy, and the version is to be restored from
    /// there.
    Moved { commit: String, from: Vec<u8> },
    /// The commit removed the file (a deletion, or a rename), and no later version would pass the
    /// check, so there is none to restore.
    Removed(String),
    /// The commit holds another version, but that one and every later one is put back again
    /// later, so none would pass the check and there is none to restore.
    Replaced(String),
}

/// The commits of a file's history, indexed for the questions [`replaced_by`] asks.
struct Graph<'a, I> {
    history: &'a [Revision<I>],
    /// Each commit's place in `history`.
    places: std::collections::HashMap<&'a str, usize>,
    /// The places of each commit's parents in `history`.
    parents: Vec<Vec<usize>>,
    /// The paths the file is read at.
    paths: usize,
    /// How many commits hold each version, at any path.
    holders: std::collections::HashMap<&'a I, usize>,
    /// [`Graph::carry`] for each version it was asked about, by place and then path: the restore
    /// search asks about the same versions again for each version it judges.
    carried_by_version: std::collections::HashMap<&'a I, Vec<bool>>,
}

/// The commits that come after one that holds a version at a path, children first, and which of
/// them replaced it, at that path or at the one the file moved to.
struct After<'a, I> {
    commits: Vec<&'a Revision<I>>,
    /// The first commit, children first, that replaced the version: it comes after a commit that
    /// holds the version, and holds where the file is a version that no ancestor of that commit
    /// held where the file was in it ([`Graph::replacing`]).
    fresh: Option<&'a str>,
    /// The first commit, children first, that holds no version where the file is.
    removed: Option<&'a str>,
}

/// The commits after some commits, and where the file is in each.
type Lines<'a> = std::collections::HashMap<&'a str, std::collections::BTreeSet<usize>>;

impl<'a, I: Eq + std::hash::Hash> Graph<'a, I> {
    fn new(history: &'a [Revision<I>]) -> Self {
        let places: std::collections::HashMap<&str, usize> = history
            .iter()
            .enumerate()
            .map(|(place, revision)| (revision.commit.as_str(), place))
            .collect();
        let parents = history
            .iter()
            .map(|revision| {
                revision
                    .parents
                    .iter()
                    .filter_map(|parent| places.get(parent.as_str()).copied())
                    .collect()
            })
            .collect();
        let mut holders = std::collections::HashMap::new();
        for revision in history {
            for (at, held) in revision.held.iter().enumerate() {
                if let Held::Version(version) = held {
                    if !(0..at).any(|before| holds_at(revision, before, version)) {
                        *holders.entry(version).or_insert(0) += 1;
                    }
                }
            }
        }
        Self {
            history,
            places,
            parents,
            paths: history
                .iter()
                .map(|revision| revision.held.len())
                .max()
                .unwrap_or(0),
            holders,
            carried_by_version: Default::default(),
        }
    }

    fn revision(&self, commit: &str) -> Option<&'a Revision<I>> {
        self.places.get(commit).map(|&place| &self.history[place])
    }

    fn holds(&self, commit: &str, path: usize, version: &I) -> bool {
        self.revision(commit)
            .is_some_and(|revision| holds_at(revision, path, version))
    }

    /// Where the file that `revision` holds at `at` was in its parents: at `at`, or where this
    /// commit moved a file a parent held to `at`.
    fn sources(&self, revision: &Revision<I>, at: usize) -> Vec<usize> {
        (0..revision.held.len())
            .filter(|&from| {
                from == at
                    || (revision.parents.iter().any(|parent| {
                        self.revision(parent).is_some_and(|held| {
                            matches!(held.held.get(from), Some(Held::Version(_)))
                        })
                    }) && self.moved_to(revision, from).contains(&at))
            })
            .collect()
    }

    /// Reads, unless it was read before, each commit and path where an ancestor of the commit
    /// (not the commit itself) held `version` where the file the commit holds at that path was
    /// in that ancestor: at that path, or where a move took it from ([`Graph::sources`]). A copy
    /// in another folder is another file: a version it held earlier is not one this file held.
    /// The file ends at a commit that holds no version at the path ([`Held::Absent`],
    /// [`Held::Other`]), and one written there after it is another file, so the line of a merge
    /// that left it out ends there ([`replaced_by`]). Parents are read first.
    fn carry(&mut self, version: &'a I) {
        if self.carried_by_version.contains_key(version) {
            return;
        }
        let mut carried = vec![false; self.history.len() * self.paths];
        for (place, revision) in self.history.iter().enumerate().rev() {
            for (at, held) in revision.held.iter().enumerate() {
                if !matches!(held, Held::Version(_)) {
                    continue;
                }
                let from = self.sources(revision, at);
                carried[place * self.paths + at] = self.parents[place].iter().any(|&parent| {
                    from.iter().any(|&from| {
                        holds_at(&self.history[parent], from, version)
                            || carried[parent * self.paths + from]
                    })
                });
            }
        }
        self.carried_by_version.insert(version, carried);
    }

    /// Where the file that a parent of `revision` holds at `path` is in `revision`: the paths it
    /// moved to, when `revision` holds no file at `path` and holds at another path a version
    /// that a parent of it held at `path`, or did not hold at that other path (the removal of
    /// one of two copies, or a rename of the folder the file is in), else `path`.
    fn moved_to(&self, revision: &Revision<I>, path: usize) -> Vec<usize> {
        let to: Vec<usize> = match revision.held.get(path) {
            Some(Held::Absent) => revision
                .held
                .iter()
                .enumerate()
                .filter(|&(to, kept)| {
                    to != path
                        && matches!(kept, Held::Version(version)
                        if revision.parents.iter().any(|parent| {
                            self.holds(parent, path, version) || !self.holds(parent, to, version)
                        }))
                })
                .map(|(to, _)| to)
                .collect(),
            _ => Vec::new(),
        };
        if to.is_empty() {
            vec![path]
        } else {
            to
        }
    }

    /// The commits after those `start` names, which hold the file at `path`, each with where the
    /// file is in it: at `path`, or where a move took it. Parents are read first, so each commit
    /// knows whether it comes after one of them, and where.
    fn lines(&self, path: usize, start: impl Fn(&'a str) -> bool) -> Lines<'a> {
        let mut lines = Lines::new();
        for revision in self.history.iter().rev() {
            let mut from = Vec::new();
            for parent in &revision.parents {
                if start(parent.as_str()) {
                    from.push(path);
                }
                from.extend(lines.get(parent.as_str()).into_iter().flatten());
            }
            let at: std::collections::BTreeSet<usize> = from
                .into_iter()
                .flat_map(|from| self.moved_to(revision, from))
                .collect();
            if !at.is_empty() {
                lines.insert(revision.commit.as_str(), at);
            }
        }
        lines
    }

    /// The commits that replaced the version `holders` hold at `path` by holding `later` where
    /// the file is in them: they come after one of `holders` that has no ancestor that held
    /// `later` where the file was in it. Each of `holders` is judged apart, since the ancestors
    /// of a commit are fixed once it is made, and those of a later commit are not ([`replaced_by`]),
    /// but in one walk, not one for each, which a pusher can make as many as they like. `after`
    /// is [`Graph::lines`] from all of `holders`, and the walk is read again only when some of
    /// them have such an ancestor and some do not.
    fn replacing(
        &mut self,
        path: usize,
        holders: &[&'a str],
        later: &'a I,
        after: &Lines<'a>,
    ) -> std::collections::HashSet<&'a str> {
        // The one commit that holds a version is an ancestor of none of `holders` whose line it
        // is on: all of them are judged.
        let starts: std::collections::HashSet<&str> = if self.holders[later] == 1 {
            holders.iter().copied().collect()
        } else {
            self.carry(later);
            let carried = &self.carried_by_version[later];
            holders
                .iter()
                .copied()
                .filter(|commit| !carried[self.places[commit] * self.paths + path])
                .collect()
        };
        let read;
        let lines = if starts.is_empty() {
            return std::collections::HashSet::new();
        } else if starts.len() == holders.len() {
            after
        } else {
            read = self.lines(path, |commit| starts.contains(commit));
            &read
        };
        lines
            .iter()
            .filter(|(commit, at)| {
                let revision = &self.history[self.places[*commit]];
                at.iter().any(|&at| holds_at(revision, at, later))
            })
            .map(|(commit, _)| *commit)
            .collect()
    }

    /// The commits after one that holds `version` at `path`, each judged where the file is in
    /// it: at `path`, or where a move took it. Each later version is judged once
    /// ([`Graph::replacing`]), and only until the first commit that replaced `version`.
    fn after(&mut self, path: usize, version: &I) -> After<'a, I> {
        let history = self.history;
        let holders: Vec<&str> = history
            .iter()
            .filter(|revision| holds_at(revision, path, version))
            .map(|revision| revision.commit.as_str())
            .collect();
        let lines = self.lines(path, |commit| self.holds(commit, path, version));
        let commits: Vec<&Revision<I>> = history
            .iter()
            .filter(|revision| lines.contains_key(revision.commit.as_str()))
            .collect();
        // What a commit holds where the file is in it, as `lines` says.
        let held = |revision: &'a Revision<I>| {
            lines[revision.commit.as_str()]
                .iter()
                .map(move |&at| &revision.held[at])
        };
        // The commits that replaced `version` by holding each later version read so far.
        let mut replaced_by_later: std::collections::HashMap<
            &'a I,
            std::collections::HashSet<&'a str>,
        > = std::collections::HashMap::new();
        let fresh = commits
            .iter()
            .find(|&&revision| {
                held(revision).any(|kept| match kept {
                    Held::Version(v) if v != version => replaced_by_later
                        .entry(v)
                        .or_insert_with(|| self.replacing(path, &holders, v, &lines))
                        .contains(revision.commit.as_str()),
                    _ => false,
                })
            })
            .map(|revision| revision.commit.as_str());
        let removed = commits
            .iter()
            .find(|&&revision| {
                held(revision).any(|kept| matches!(kept, Held::Absent | Held::Other))
            })
            .map(|revision| revision.commit.as_str());
        After {
            commits,
            fresh,
            removed,
        }
    }

    /// Whether every commit that holds `current`, at any path, descends from one that holds
    /// `version`, at any path: `version` was committed before `current` was, so it is older,
    /// whatever line of the file each of them is on.
    fn precedes(&self, version: &I, current: &I) -> bool {
        let holds_any = |revision: &Revision<I>, version: &I| {
            (0..revision.held.len()).any(|at| holds_at(revision, at, version))
        };
        let mut below = vec![false; self.history.len()];
        for place in (0..self.history.len()).rev() {
            below[place] = self.parents[place]
                .iter()
                .any(|&parent| below[parent] || holds_any(&self.history[parent], version));
        }
        self.history
            .iter()
            .zip(below)
            .filter(|(revision, _)| holds_any(revision, current))
            .all(|(_, below)| below)
    }

    /// Whether no commit replaced `version` at any path.
    fn passes(&mut self, version: &I) -> bool {
        (0..self.paths).all(|path| {
            let later = self.after(path, version);
            later.fresh.is_none() && later.removed.is_none()
        })
    }
}

fn holds_at<I: Eq>(revision: &Revision<I>, path: usize, version: &I) -> bool {
    matches!(revision.held.get(path), Some(Held::Version(v)) if v == version)
}

/// When `current` repeats a version that a later commit in `history` replaced - an older file
/// put back - what to tell the user: the commit nearest HEAD that holds a version which would
/// itself pass this check, to restore, at the file's own path (the first of `paths`, the paths
/// `history` was read at) or else at another, else the commit that removed the file. `None` when
/// `current` is new, or the newest version committed.
///
/// A commit replaced `current` at a path when it descends from a commit that holds it there,
/// and either holds no version there ([`Held::Absent`], [`Held::Other`]) or holds there a
/// version that no ancestor of that commit, the one that holds `current`, held where the file
/// was in that ancestor: at that path, or where a move took the file from. A version put back
/// replaces nothing, so restoring the one it undid is not itself a repeat; a version written
/// fresh always counts. The ancestors are those of the commit that holds `current`, which are
/// fixed once it is made, never those of the later commit, which a merge can give any line: a
/// line that never held `current` can hold a copy of the rotated vault first and be merged with
/// `-s ours`. So a merge that leaves a line's version out replaces it, and that version committed
/// later is refused. A copy in another folder is another file: a version it held earlier does not
/// make one here a version put back, or a copy of a rotated vault committed before the rotation
/// would hide it. A commit that holds no version always counts, whether it holds no file, a file
/// that is no vault, or a vault stored converted: a merge from before the file existed holds none
/// either, and a converted copy is a way to hide the version before it.
///
/// The file is read at every path it was committed at, and a replacement at any of them counts:
/// a version replaced in the folder the project was in is not new again in the folder it moved
/// to, so an older file put back in the commit that moves the folder is seen. A commit that
/// holds no file at a path, and holds at another path a version that a parent of it held at the
/// first or did not hold at the second, moved the folder (a rename, or the removal of one of two
/// copies): the file's history goes on at the new path, and the commit is judged there, as a
/// change in place would be. Moved as it was, or with an older version put back, it
/// replaced nothing, so the version it undid can be restored; with a version written fresh, it
/// replaced the one before. What the old path holds after it belongs to whatever is put there
/// next.
///
/// The commit to restore is chosen apart from the decision. A merge commit that keeps one
/// side's file holds a version an ancestor held, so it replaced nothing, yet it is the file
/// the history ends with; the first fresh commit in the listing can be a line of the merge
/// that the merge did not keep. A version is never named when every commit that holds
/// `current` descends from one that holds it: it is older than `current`, though it can pass.
/// A pusher who moves the file to a copy folder, and moves another copy onto its path with the
/// older version written in the same commit, makes the older version a line of its own that
/// nothing replaced, and `current` a version that line's move replaced. Nor is one named that
/// `restorable` refuses: the caller knows more of a version than its place in the history. It
/// changes only what is named, never whether `current` is one put back.
///
/// The commit graph decides, not the order commits are listed in: commit dates are the
/// committer's to choose, and following first parents misses a change on the other side of a
/// merge whose first parent kept the old file.
pub fn replaced_by<'a, I: Eq + std::hash::Hash>(
    history: &'a [Revision<I>],
    paths: &[Vec<u8>],
    current: &I,
    restorable: impl Fn(&I) -> bool,
) -> Option<Replacement> {
    let mut graph = Graph::new(history);
    let afters: Vec<After<I>> = (0..paths.len())
        .map(|path| graph.after(path, current))
        .collect();
    let replaced = afters
        .iter()
        .find(|after| after.fresh.is_some() || after.removed.is_some())?;
    // A commit after `current` at any path can hold the version to restore, at any path: the
    // one that moved the folder and wrote a new version is after it only at the old path, and
    // the version the move undid is held only there. The nearest HEAD is the first in the
    // listing, and the file's own path the first of each commit's.
    let later: std::collections::HashSet<&str> = afters
        .iter()
        .flat_map(|after| {
            after
                .commits
                .iter()
                .map(|revision| revision.commit.as_str())
        })
        .collect();
    // A version can be held by many of these commits, and is judged once.
    let mut judged = std::collections::HashMap::new();
    let mut names = |version: &'a I| {
        *judged.entry(version).or_insert_with(|| {
            restorable(version) && graph.passes(version) && !graph.precedes(version, current)
        })
    };
    let restore = history
        .iter()
        .filter(|revision| later.contains(revision.commit.as_str()))
        .find_map(|revision| {
            let at = revision
                .held
                .iter()
                .position(|kept| matches!(kept, Held::Version(v) if v != current && names(v)))?;
            Some(match at {
                0 => Replacement::Newer(revision.commit.clone()),
                at => Replacement::Moved {
                    commit: revision.commit.clone(),
                    from: paths[at].clone(),
                },
            })
        });
    match (restore, replaced.removed, replaced.fresh) {
        (Some(restore), _, _) => Some(restore),
        (None, Some(commit), _) => Some(Replacement::Removed(commit.to_string())),
        // Every version after `current` is itself replaced and nothing removed the file.
        (None, None, Some(commit)) => Some(Replacement::Replaced(commit.to_string())),
        (None, None, None) => None,
    }
}

/// The work trees of the repositories that hold the one at `repo_dir` as a submodule, nearest
/// first: its superproject, that one's, and so on. A commit can replace a project folder with
/// a submodule whose repository someone else wrote, nested as deep as they like; the history
/// that held the project before is in one of these.
///
/// They are found on disk, never through git's record of its submodules, which compares names
/// byte for byte: a submodule checked out under another spelling of its name (by case, on a
/// disk that ignores case, or in another Unicode form) had no superproject. A work tree whose
/// `.git` is a file is a submodule as git checks it out when its git directory lies in the
/// `modules` folder of the repository that holds it, the nearest folder above it that has a
/// `.git`; the walk goes on there. It ends at a repository whose `.git` is a folder, at a
/// linked worktree (`git worktree add`), which is another checkout of the same repository on a
/// branch of its own, and at a `.git` file that is neither: a repository kept elsewhere
/// (`git init --separate-git-dir`) is a repository of its own, whatever surrounds it. Git is
/// asked from the folder that holds a submodule's `.git`, so it reads that one first, and one it
/// will not read is an error, never a repository fewer.
pub fn superproject_roots(repo_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    let mut inner = repo_dir;
    while inner.join(".git").is_file() {
        let (git_dir, common_dir) = git_dirs(inner)?;
        if git_dir != common_dir {
            break;
        }
        let Some(outer) = inner
            .ancestors()
            .skip(1)
            .find(|dir| dir.join(".git").exists())
        else {
            break;
        };
        if !keeps_submodule(outer, &git_dir) {
            break;
        }
        // A `.git` there that git refuses is an error from `repo_root`, naming git's reason.
        roots.push(repo_root(outer)?.ok_or_else(|| {
            Error::Git(format!(
                "git did not answer for the repository at {}",
                outer.join(".git").display()
            ))
        })?);
        inner = outer;
    }
    Ok(roots)
}

/// The git directory of the work tree at `dir`, and the common one that its repository shares
/// with the main work tree; they differ in a linked worktree. Both are absolute and resolved.
fn git_dirs(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let out = git_checked(
        dir,
        &["rev-parse", "--git-dir", "--git-common-dir"],
        "git rev-parse",
    )?;
    // Each is relative to `dir` unless git wrote it absolute, which `join` keeps as it is.
    let resolve = |line: &str| {
        let path = dir.join(line);
        path.canonicalize().map_err(|e| {
            Error::Git(format!(
                "cannot resolve {}: {e}",
                crate::dotenv::quoted_path(&path)
            ))
        })
    };
    let mut lines = std::str::from_utf8(&out)
        .map_err(|_| Error::Git("git rev-parse wrote a path that is not UTF-8".into()))?
        .lines();
    let (Some(git_dir), Some(common), None) = (lines.next(), lines.next(), lines.next()) else {
        return Err(Error::Git(
            "git rev-parse wrote an answer this build cannot read".into(),
        ));
    };
    Ok((resolve(git_dir)?, resolve(common)?))
}

/// Whether `git_dir` lies in the `modules` folder of the repository whose work tree is `outer`:
/// its git directory, or the common one when `outer` is a linked worktree. Read from the files
/// git keeps, without asking git, so a `.git` that git will not read holds nothing.
fn keeps_submodule(outer: &Path, git_dir: &Path) -> bool {
    git_dirs_on_disk(outer).is_some_and(|(own, common)| {
        [own, common]
            .iter()
            .any(|dir| git_dir.starts_with(dir.join("modules")))
    })
}

/// The git directory of the work tree at `dir` and the common one that its repository shares
/// with the main work tree, read from the files git keeps: `.git` itself or the folder a `.git`
/// file names, and that folder's `commondir`, else the git directory again. Both resolved. Read
/// without asking git, so a `.git` that git will not read holds nothing.
pub fn git_dirs_on_disk(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let dot_git = dir.join(".git");
    let own = if dot_git.is_dir() {
        dot_git
    } else {
        let text = std::fs::read_to_string(&dot_git).ok()?;
        dir.join(text.trim().strip_prefix("gitdir:")?.trim())
    };
    let own = own.canonicalize().ok()?;
    let common = std::fs::read_to_string(own.join("commondir"))
        .ok()
        .and_then(|text| own.join(text.trim()).canonicalize().ok())
        .unwrap_or_else(|| own.clone());
    Some((own, common))
}

/// The three unmerged index entries for `rel_path` - stage 1 the common ancestor, stage 2
/// ours, stage 3 theirs - each `None` when the index holds no such stage.
///
/// **This is the only place a merge's inputs may be read from.** The alternative is to parse
/// the conflict markers in the working-tree file, and those are ordinary file content:
/// whoever can write the file chooses what the merge sees, including the ancestor, which
/// decides per key which side wins (see [`crate::resolve::merge_vars`]). What the index
/// holds, git computed from the two commits, and a pushed branch cannot write it.
///
/// The four shapes an answer can take, and what each one means:
///
/// - **1, 2, 3** - an ordinary content conflict.
/// - **2 and 3 only** - an add/add conflict: the merge base commit does not hold this path,
///   so git has no ancestor version to offer. Note what this does *not* mean. It is not
///   "the file is new"; any branch taken before the file existed produces it, and that
///   branch's side can still carry content restored from history. The caller merges two-way
///   and must say so.
/// - **1 with one side** - one branch deleted the file outright.
/// - **nothing** - git has no conflict here. The path was `git add`ed, the merge was
///   committed, or the markers in the file came from somewhere other than a merge.
pub fn unmerged_stages(repo_dir: &Path, rel_path: &str) -> Result<[Option<Vec<u8>>; 3]> {
    let specs: Vec<String> = (1..=3).map(|s| format!(":{s}:{rel_path}")).collect();
    let mut stages = Vec::with_capacity(3);
    cat_file_each(repo_dir, &specs, |stage| {
        stages.push(stage);
        Ok(())
    })?;
    let mut stages = stages.into_iter();
    let mut next = || stages.next().flatten();
    Ok([next(), next(), next()])
}

/// The files the index adds or changes, listed but not read yet. Listing is cheap, so a caller
/// can learn that nothing is staged before it decrypts anything.
pub struct Staged {
    repo_dir: PathBuf,
    /// Each path relative to the work-tree root, as git wrote it (bytes: it need not be
    /// UTF-8), with the object id staged for it.
    entries: Vec<(Vec<u8>, String)>,
}

impl Staged {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The staged paths for which `wanted` holds and whose file on disk is not what is staged
    /// for them (see [`stored_apart_from_disk`]). A path that is not UTF-8 is never wanted.
    pub fn apart_from_disk(&self, wanted: impl Fn(&str) -> bool) -> Result<Vec<String>> {
        let files: Vec<(&str, &str)> = self
            .entries
            .iter()
            .filter_map(|(path, id)| Some((std::str::from_utf8(path).ok()?, id.as_str())))
            .filter(|(path, _)| wanted(path))
            .collect();
        stored_apart_from_disk(&self.repo_dir, &files)
    }

    /// Hand each file's path and staged content to `visit`, one file at a time, so only one
    /// file's content is in memory.
    pub fn read(&self, mut visit: impl FnMut(&[u8], &[u8])) -> Result<()> {
        let ids: Vec<String> = self.entries.iter().map(|(_, id)| id.clone()).collect();
        let mut entries = self.entries.iter();
        cat_file_each(&self.repo_dir, &ids, |content| {
            // One answer for each id, in order: `read_batch` refuses any other count.
            let Some((path, id)) = entries.next() else {
                return Err(Error::Git(
                    "git cat-file answered more than it was asked".into(),
                ));
            };
            let content =
                content.ok_or_else(|| Error::Git(format!("the staged object {id} is missing")))?;
            visit(path, &content);
            Ok(())
        })
    }
}

/// The files `index` adds or changes against `HEAD`: on a branch with no commit yet, every file
/// the index holds. A deletion is left out, because it adds no bytes, and so is a submodule,
/// whose entry is a commit in another repository.
///
/// `index` is the index file to read, or `None` for the repository's own. A pre-commit hook
/// needs it: `git commit -a` and `git commit <path>` stage into a temporary index and name it
/// in `GIT_INDEX_FILE`, which [`git_command`] strips. Reading the repository's own index there
/// would miss exactly the files that commit adds. Git puts that index inside the repository's
/// git directory, and an index from anywhere else is refused: one from another repository
/// would be compared with this one's `HEAD`, and one with no changes against it reads as
/// nothing staged. The check is on location only: another file inside the git directory, such
/// as a submodule's index under `modules/`, passes. Git sets the variable for a hook itself, so
/// that needs control of the hook's environment.
pub fn staged(repo_dir: &Path, index: Option<&Path>) -> Result<Staged> {
    if let Some(index) = index {
        let git_dir = git_checked(
            repo_dir,
            &["rev-parse", "--absolute-git-dir"],
            "git rev-parse",
        )?;
        let git_dir = PathBuf::from(String::from_utf8_lossy(&git_dir).trim_end_matches('\n'));
        let resolve = |path: &Path| {
            path.canonicalize().map_err(|e| {
                Error::Git(format!(
                    "cannot resolve {}: {e}",
                    crate::dotenv::quoted_path(path)
                ))
            })
        };
        if !resolve(index)?.starts_with(resolve(&git_dir)?) {
            return Err(Error::Git(format!(
                "GIT_INDEX_FILE names {}, which is not in this repository's git directory {}; \
                 refusing to read another repository's index",
                crate::dotenv::quoted_path(index),
                crate::dotenv::quoted_path(&git_dir)
            )));
        }
    }
    // A `HEAD` that does not resolve, for any reason, compares against the empty tree. That
    // lists every staged file, which scans more and never less.
    let has_head = git(
        repo_dir,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
    )
    .is_some_and(|out| out.status.success());
    let base = if has_head {
        "HEAD".to_string()
    } else {
        empty_tree(repo_dir)?
    };

    // Plumbing rather than `git diff`, which reads the user's diff configuration. `-z` writes
    // each path verbatim, with no quoting to undo.
    let mut cmd = git_command(repo_dir);
    cmd.args([
        "diff-index",
        "--cached",
        "-z",
        "--no-renames",
        "--diff-filter=AMT",
        &base,
        "--",
    ]);
    if let Some(index) = index {
        cmd.env("GIT_INDEX_FILE", index);
    }
    Ok(Staged {
        repo_dir: repo_dir.to_path_buf(),
        entries: parse_raw_diff(&checked(&mut cmd, "git diff-index")?)?,
    })
}

/// Parse `git diff-index -z` or `git diff-tree -z` output into each path and the object id it
/// names on the new side, leaving out submodules. A record is `:<old mode> <new mode> <old id>
/// <new id> <status>` and the path, each ended by a NUL. Anything else is an error: a record
/// skipped here is a file not scanned, or a roster not counted.
fn parse_raw_diff(raw: &[u8]) -> Result<Vec<(Vec<u8>, String)>> {
    Ok(parse_raw_diff_records(raw)?
        .into_iter()
        .map(|(_, path, id)| (path, id))
        .collect())
}

/// A record of `git diff --raw` output: the commit named before it, if any, the path, and the
/// new blob id.
type RawRecord = (Option<String>, Vec<u8>, String);

/// [`parse_raw_diff`] for output that names the commit before its records, as `git diff-tree
/// --stdin` does without `--no-commit-id`: each record with the last commit named before it,
/// `None` before any.
fn parse_raw_diff_records(raw: &[u8]) -> Result<Vec<RawRecord>> {
    const SUBMODULE: &str = "160000";
    let malformed = || Error::Git("git wrote a diff record this build cannot read".into());
    let mut fields = raw.split(|b| *b == 0);
    let mut entries = Vec::new();
    let mut commit = None;
    while let Some(meta) = fields.next() {
        if meta.is_empty() {
            // The NUL that ends the last record leaves one empty field.
            break;
        }
        // A commit id where a record would start names the commit of the records after it.
        if meta.iter().all(u8::is_ascii_hexdigit) {
            commit = Some(String::from_utf8_lossy(meta).into_owned());
            continue;
        }
        let path = fields
            .next()
            .filter(|p| !p.is_empty())
            .ok_or_else(malformed)?;
        let meta = std::str::from_utf8(meta).map_err(|_| malformed())?;
        let parts: Vec<&str> = meta
            .strip_prefix(':')
            .ok_or_else(malformed)?
            .split(' ')
            .collect();
        let [_, new_mode, _, new_id, _] = parts[..] else {
            return Err(malformed());
        };
        if new_mode != SUBMODULE {
            entries.push((commit.clone(), path.to_vec(), new_id.to_string()));
        }
    }
    if fields.next().is_some() {
        return Err(malformed());
    }
    Ok(entries)
}

/// The value of `core.hooksPath`, when it is set. A hook manager such as husky sets it, and
/// git then runs no hook from `.git/hooks`.
pub fn hooks_path_setting(repo_dir: &Path) -> Result<Option<String>> {
    let out = git(repo_dir, &["config", "--get", "core.hooksPath"])
        .ok_or_else(|| Error::Git("git config: git did not run".into()))?;
    match out.status.code() {
        Some(0) => Ok(Some(
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
        )),
        // `git config --get` exits 1 for a key that is not set.
        Some(1) => Ok(None),
        _ => Err(Error::Git(format!(
            "git config: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
}

/// The file git runs as the hook `name`: in `.git/hooks`, or in the common directory's when
/// `repo_dir` is a linked worktree.
pub fn hook_path(repo_dir: &Path, name: &str) -> Result<PathBuf> {
    let out = git_checked(
        repo_dir,
        &["rev-parse", "--git-path", &format!("hooks/{name}")],
        "git rev-parse",
    )?;
    // A path that is not UTF-8 is refused rather than read lossily, which would name a
    // different file to write.
    let path = String::from_utf8(out)
        .map_err(|_| Error::Git("the git hooks directory is not a UTF-8 path".into()))?;
    // Relative to `repo_dir` unless git wrote it absolute, which `join` keeps as it is.
    Ok(repo_dir.join(path.trim_end_matches('\n')))
}

/// Initialize a git repository at `dir` (`git init`). Used by the `init` wizard when the
/// user opts to start version control so the roster chain has a history to live in. Reuses
/// the hardened [`git`] runner, so a stray `GIT_DIR` can't redirect the new repo elsewhere.
pub fn init_repo(dir: &Path) -> Result<()> {
    let out = git(dir, &["init"]).ok_or_else(|| Error::Git("git init failed to run".into()))?;
    if !out.status.success() {
        return Err(Error::Git(format!(
            "git init failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Whether git ignores `rel_path` (repo-root-relative). A tracked file is never ignored.
pub fn is_ignored(repo_dir: &Path, rel_path: &str) -> Result<bool> {
    let out = git(repo_dir, &["check-ignore", "-q", "--", rel_path])
        .ok_or_else(|| Error::Git("git check-ignore failed to run".into()))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(Error::Git(format!(
            "git check-ignore failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
}

/// Whether `rel_path` (repo-root-relative) holds something that no commit on this branch does: it
/// is untracked, or differs from HEAD in the index or on disk. Not a file that git ignores.
pub fn is_uncommitted(repo_dir: &Path, rel_path: &str) -> Result<bool> {
    let path = format!(":(literal){rel_path}");
    // `--untracked-files` because `status.showUntrackedFiles=no` would hide a new file.
    let args = [
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--",
        &path,
    ];
    Ok(!git_checked(repo_dir, &args, "git status failed")?.is_empty())
}

/// The paths among `paths` (each relative to `repo_dir`, the top of the work tree) that git's
/// ignore rules match: every `.gitignore` from the top down, `.git/info/exclude` and
/// `core.excludesFile`, as git reads them. The rules alone decide (`--no-index`), so a tracked
/// file that a rule matches counts as ignored. One git call for all of them.
pub fn ignored_by_rules(repo_dir: &Path, paths: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    // `:(top)` before each path: git reads a path that starts with `:` as pathspec magic, and
    // `top` is the only magic `check-ignore` takes. Git writes each path back as it was given.
    const TOP: &[u8] = b":(top)";
    let input: Vec<u8> = paths
        .iter()
        .flat_map(|path| [TOP, path, b"\0"].concat())
        .collect();
    let mut cmd = git_command(repo_dir);
    cmd.args(["check-ignore", "--no-index", "--stdin", "-z"]);
    // Exit 1 is the answer "none of them".
    let out = answered_with_input(&mut cmd, input, &[0, 1], "git check-ignore")?;
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter_map(|path| path.strip_prefix(TOP))
        .map(<[u8]>::to_vec)
        .collect())
}

/// The attribute that chooses how git merges a file.
pub const MERGE_ATTRIBUTE: &str = "merge";

/// Each attribute that applies to one of `paths` (relative to `repo_dir`) and that a signed file
/// must not have: the path, the attribute and its value.
///
/// - `working-tree-encoding`, `filter` and `ident` make git store a file in another form than the
///   one checked out, and every check that reads history reads the stored form. `text` and `eol`
///   change line endings only, which the parsers of the signed files accept, so they are not
///   listed.
/// - `merge`, with any value but the text merge git does by default. `-merge`, which `binary`
///   includes, keeps one side of a merge and writes no conflict markers, `union` keeps the lines
///   of both, and a named driver does what the git config of each clone says.
pub fn refused_attributes(
    repo_dir: &Path,
    paths: &[&str],
) -> Result<Vec<(String, String, String)>> {
    // Arguments, not stdin: on macOS git composes the Unicode of an argument only, as it does for
    // the path it stores, and a rule for a folder stored decomposed on disk applies to that path.
    let mut out = Vec::new();
    for list in argument_lists(paths.iter().map(std::ffi::OsString::from)) {
        let mut cmd = git_command(repo_dir);
        cmd.args([
            "check-attr",
            "-z",
            "working-tree-encoding",
            "filter",
            "ident",
            MERGE_ATTRIBUTE,
            "--",
        ])
        .args(list);
        out.extend(checked(&mut cmd, "git check-attr")?);
    }
    let fields: Vec<String> = out
        .split(|&b| b == 0)
        .map(|field| String::from_utf8_lossy(field).into_owned())
        .collect();
    Ok(fields
        .as_chunks::<3>()
        .0
        .iter()
        .filter(|[_, attribute, value]| match attribute.as_str() {
            MERGE_ATTRIBUTE => !matches!(value.as_str(), "unspecified" | "set" | "text"),
            _ => !matches!(value.as_str(), "unspecified" | "unset"),
        })
        .map(|[path, attribute, value]| (path.clone(), attribute.clone(), value.clone()))
        .collect())
}

/// Run `git ls-files -z` with `flags`, and split the NUL-ended paths it writes.
fn ls_files(dir: &Path, flags: &[&str], pathspecs: &[&str]) -> Result<Vec<Vec<u8>>> {
    let mut args = vec!["ls-files", "-z"];
    args.extend_from_slice(flags);
    args.push("--");
    args.extend_from_slice(pathspecs);
    let out = git_checked(dir, &args, "git ls-files failed")?;
    Ok(out
        .split(|&b| b == 0)
        .filter(|path| !path.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// A path git wrote, as raw bytes, as a path to open: every byte kept where the platform's paths
/// are bytes, so a name that is not UTF-8 still opens what git tracks.
#[cfg(unix)]
pub fn path_from_bytes(name: &[u8]) -> &Path {
    use std::os::unix::ffi::OsStrExt as _;
    Path::new(std::ffi::OsStr::from_bytes(name))
}

/// A path git wrote, as raw bytes, as a path to open.
#[cfg(not(unix))]
pub fn path_from_bytes(name: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(name).into_owned())
}

/// The files the index holds below `dir` that match `pathspecs`, each relative to `dir`, as
/// the raw bytes of its path. Errs outside a git work tree.
pub fn tracked(dir: &Path, pathspecs: &[&str]) -> Result<Vec<Vec<u8>>> {
    ls_files(dir, &[], pathspecs)
}

/// The files among `paths` (relative to `dir`, each taken literally) that `git ls-files -m`
/// reports as changed since the index recorded them. Git compares the file's stat data with
/// the index first and reads its content only when that differs, so a file written back with
/// the stat data it had reads as unchanged.
pub fn modified(dir: &Path, paths: &[String]) -> Result<Vec<Vec<u8>>> {
    let literal: Vec<String> = paths.iter().map(|p| format!(":(literal){p}")).collect();
    let literal: Vec<&str> = literal.iter().map(String::as_str).collect();
    ls_files(dir, &["-m"], &literal)
}

/// One entry of the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    /// The id of the blob the index holds.
    pub id: String,
    /// 0 for a file, 1 to 3 for a side of a merge conflict.
    pub stage: u8,
    /// Marked with `git update-index --assume-unchanged`: git does not look at the file.
    pub assume_unchanged: bool,
    /// Marked with `git update-index --skip-worktree`: git does not look at the file.
    pub skip_worktree: bool,
    /// Relative to the directory git ran in, as git wrote it (bytes: it need not be UTF-8).
    pub path: Vec<u8>,
}

/// The index entries below `dir` that match `pathspec`, with the blob id each holds. Errs
/// outside a git work tree.
pub fn index_entries(dir: &Path, pathspec: &str) -> Result<Vec<IndexEntry>> {
    let out = git_checked(
        dir,
        &["ls-files", "-z", "--stage", "-v", "--", pathspec],
        "git ls-files",
    )?;
    let malformed = || Error::Git("git ls-files wrote a record this build cannot read".into());
    out.split(|&b| b == 0)
        .filter(|record| !record.is_empty())
        .map(|record| {
            // `<tag> <mode> <id> <stage>\t<path>`; the tag is lowercase for a file marked
            // assume-unchanged, and `S` for one marked skip-worktree.
            let tab = record
                .iter()
                .position(|&b| b == b'\t')
                .ok_or_else(malformed)?;
            let meta = std::str::from_utf8(&record[..tab]).map_err(|_| malformed())?;
            let [tag, _, id, stage] = meta.split(' ').collect::<Vec<_>>()[..] else {
                return Err(malformed());
            };
            Ok(IndexEntry {
                id: id.to_string(),
                stage: stage.parse().map_err(|_| malformed())?,
                assume_unchanged: tag.chars().all(|c| c.is_ascii_lowercase()),
                skip_worktree: tag.eq_ignore_ascii_case("s"),
                path: record[tab + 1..].to_vec(),
            })
        })
        .collect()
}

/// The paths among `files` - a path relative to `dir` and the id of the blob git holds for it -
/// whose file on disk is not that blob once line endings are set aside (CRLF read as LF on both
/// sides). Git stores a file converted by a `.gitattributes` rule with `working-tree-encoding`,
/// `filter` or `ident`, or one that a later change in the working tree no longer matches; `text`
/// and `eol` change line endings only, which the parsers of the signed files accept. A path with
/// no file on disk is left out.
pub fn stored_apart_from_disk(dir: &Path, files: &[(&str, &str)]) -> Result<Vec<String>> {
    let present: Vec<(&str, &str, Vec<u8>)> = files
        .iter()
        .filter(|(path, _)| {
            dir.join(path)
                .symlink_metadata()
                .is_ok_and(|meta| meta.is_file())
        })
        .map(|&(path, id)| {
            let bytes = std::fs::read(dir.join(path))
                .map_err(|e| Error::file("read", &dir.join(path), e))?;
            Ok((path, id, bytes))
        })
        .collect::<Result<_>>()?;
    let ids: Vec<String> = present.iter().map(|(_, id, _)| id.to_string()).collect();
    let stored = read_blobs(dir, &ids)?;
    Ok(present
        .iter()
        .zip(stored)
        .filter(|((_, _, on_disk), stored)| without_crlf(on_disk) != without_crlf(stored))
        .map(|((path, _, _), _)| (*path).to_string())
        .collect())
}

/// `bytes` with each CRLF read as LF.
pub fn without_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for (i, &byte) in bytes.iter().enumerate() {
        if !(byte == b'\r' && bytes.get(i + 1) == Some(&b'\n')) {
            out.push(byte);
        }
    }
    out
}

/// A staging file left by a hard crash between a write and its rename. Excluded from every
/// commit this module makes: `.bitfort` is staged whole, so a leftover would otherwise be
/// committed as though it were part of the project (see `Project::commit_amendment`).
const EXCLUDE_STAGING: &str = ":(exclude)*.tmp*";

/// Stage `pathspecs` (repo-root-relative) and commit just those paths with `message`.
/// Any changes staged elsewhere in the index are left uncommitted, so committing on the
/// user's behalf (the `init` wizard) never
/// sweeps in their unrelated staged work. Reuses the hardened [`git`] runner so
/// discovery-redirecting env vars can't retarget the commit at a decoy repo.
pub fn stage_and_commit(repo_dir: &Path, pathspecs: &[&str], message: &str) -> Result<()> {
    let mut add_args = vec!["add", "--"];
    add_args.extend_from_slice(pathspecs);
    add_args.push(EXCLUDE_STAGING);
    let add = git(repo_dir, &add_args).ok_or_else(|| Error::Git("git add failed to run".into()))?;
    if !add.status.success() {
        return Err(Error::Git(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&add.stderr).trim()
        )));
    }
    // Pass the pathspecs so only these paths are committed, ignoring anything else staged.
    let mut commit_args = vec!["commit", "-m", message, "--"];
    commit_args.extend_from_slice(pathspecs);
    commit_args.push(EXCLUDE_STAGING);
    let commit =
        git(repo_dir, &commit_args).ok_or_else(|| Error::Git("git commit failed to run".into()))?;
    if !commit.status.success() {
        return Err(Error::Git(format!(
            "git commit failed: {}",
            String::from_utf8_lossy(&commit.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    const ROSTER: &str = "keys.json";

    fn run_git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    /// Every blob committed at a path `pathspec` matches, in the history the ceiling reads.
    fn committed_blobs(dir: &Path, pathspec: &str) -> Result<Vec<Vec<u8>>> {
        let tips = history_tips(dir)?;
        let files = committed_files(dir, &tips, pathspec)?;
        read_blobs(
            dir,
            &files.into_iter().map(|(_, id)| id).collect::<Vec<_>>(),
        )
    }

    fn init_at(dir: &Path) {
        run_git(dir, &["init", "-q", "-b", "main"]);
        run_git(dir, &["config", "user.email", "t@example.com"]);
        run_git(dir, &["config", "user.name", "test"]);
    }

    fn commit_version(dir: &Path, version: u64) {
        fs::write(
            dir.join(ROSTER),
            format!("{{\"roster_version\": {version}}}"),
        )
        .unwrap();
        run_git(dir, &["add", ROSTER]);
        run_git(dir, &["commit", "-q", "-m", &format!("v{version}")]);
    }

    /// The `roster_version` of each returned blob, in the order git reported them.
    fn versions(dir: &Path) -> Vec<u64> {
        committed_blobs(dir, ROSTER)
            .unwrap()
            .iter()
            .map(|b| {
                let v: serde_json::Value = serde_json::from_slice(b).unwrap();
                v["roster_version"].as_u64().unwrap()
            })
            .collect()
    }

    /// The size of an argument here divides the limit, so a full list has no room left over.
    #[test]
    fn argument_lists_hold_every_path_and_fill_up_to_the_limit() {
        let overhead = literal(b"").len() + 1 + size_of::<usize>();
        let paths: Vec<Vec<u8>> = (0..MAX_ARGUMENTS / 256 + 1)
            .map(|n| format!("{n:0>width$}", width = 256 - overhead).into_bytes())
            .collect();
        let lists = argument_lists(paths.iter().map(|path| literal(path)));
        let lengths: Vec<usize> = lists.iter().map(Vec::len).collect();
        assert_eq!(lengths, [paths.len() - 1, 1]);
        let held: Vec<_> = lists.into_iter().flatten().collect();
        let all: Vec<_> = paths.iter().map(|path| literal(path)).collect();
        assert!(held == all);
        // One that is over the limit alone still gets a list.
        let long = vec![b'a'; MAX_ARGUMENTS];
        assert_eq!(argument_lists([literal(&long), literal(&long)]).len(), 2);
        assert!(argument_lists([]).is_empty());
    }

    #[test]
    fn committed_blobs_returns_every_revision_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_version(dir.path(), 1);
        commit_version(dir.path(), 3);
        commit_version(dir.path(), 2);
        // Roll the working tree back to 1; history still holds all three.
        fs::write(dir.path().join(ROSTER), "{\"roster_version\": 1}").unwrap();

        assert_eq!(versions(dir.path()), vec![2, 3, 1]);
    }

    fn rev(dir: &Path, spec: &str) -> String {
        String::from_utf8(
            Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(["rev-parse", spec])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string()
    }

    /// `git replace` refs live in `.git`, but they are not history: the ceiling reads the
    /// commits as they were made.
    #[test]
    fn replace_refs_cannot_hide_a_revision() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        commit_version(repo.path(), 1);
        let first = rev(repo.path(), "HEAD");
        commit_version(repo.path(), 99);
        let raised = rev(repo.path(), "HEAD");
        commit_version(repo.path(), 1);
        run_git(repo.path(), &["replace", &raised, &first]);
        assert_eq!(versions(repo.path()).into_iter().max(), Some(99));
    }

    /// A revision whose tree names the roster but whose blob this repository does not have is
    /// not a deletion. Reading it as one lowered the ceiling with no error. (A partial clone
    /// that cannot reach its remote makes `cat-file` fail outright, which was already an
    /// error.)
    #[test]
    fn a_roster_in_history_that_cannot_be_read_is_an_error() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        commit_version(repo.path(), 99);
        commit_version(repo.path(), 1);
        let blob = rev(repo.path(), &format!("HEAD~1:{ROSTER}"));
        let object = repo
            .path()
            .join(".git/objects")
            .join(&blob[..2])
            .join(&blob[2..]);
        fs::remove_file(object).unwrap();

        let err = committed_blobs(repo.path(), ROSTER)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not available"), "{err}");
    }

    /// A commit that put a submodule entry at the roster path has no blob there to read. It is
    /// not a roster, and it must not stop every later command: it stays in history for good.
    #[test]
    fn a_submodule_entry_at_the_roster_path_is_skipped() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        commit_version(repo.path(), 7);
        // A submodule commit this repository does not have, as with any real submodule.
        let some_commit = "0123456789abcdef0123456789abcdef01234567";
        run_git(repo.path(), &["rm", "-q", "--cached", ROSTER]);
        run_git(
            repo.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{some_commit},{ROSTER}"),
            ],
        );
        run_git(repo.path(), &["commit", "-q", "-m", "gitlink"]);
        commit_version(repo.path(), 8);
        assert_eq!(versions(repo.path()), vec![8, 7]);
    }

    /// A branch forked before the roster moved on is checked against the default branch too: a
    /// pull request checked out for review must not pass with the older roster.
    #[test]
    fn the_default_branch_raises_the_ceiling_of_an_older_branch() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        commit_version(repo.path(), 1);
        let first = rev(repo.path(), "HEAD");
        commit_version(repo.path(), 2);
        run_git(repo.path(), &["checkout", "-q", "-b", "old", &first]);
        assert_eq!(versions(repo.path()).into_iter().max(), Some(2));
    }

    /// The same with `master`, git's own default branch name, and no remote.
    #[test]
    fn a_local_master_counts_as_the_default_branch() {
        let repo = tempfile::tempdir().unwrap();
        run_git(repo.path(), &["init", "-q", "-b", "master"]);
        run_git(repo.path(), &["config", "user.email", "t@example.com"]);
        run_git(repo.path(), &["config", "user.name", "test"]);
        commit_version(repo.path(), 1);
        let first = rev(repo.path(), "HEAD");
        commit_version(repo.path(), 2);
        run_git(repo.path(), &["checkout", "-q", "-b", "old", &first]);
        assert_eq!(versions(repo.path()).into_iter().max(), Some(2));
    }

    /// The same where the remote's default branch names an annotated tag: it counts as the commit
    /// that the tag names.
    #[test]
    fn a_default_branch_that_names_a_tag_counts_as_its_commit() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        commit_version(repo.path(), 1);
        let first = rev(repo.path(), "HEAD");
        commit_version(repo.path(), 2);
        run_git(repo.path(), &["tag", "-a", "-m", "v2", "v2"]);
        let origin = ["update-ref", "refs/remotes/origin/HEAD", "refs/tags/v2"];
        run_git(repo.path(), &origin);
        // No local `main` that would count in its place.
        run_git(repo.path(), &["branch", "-m", "old"]);
        run_git(repo.path(), &["reset", "-q", "--hard", &first]);
        assert_eq!(versions(repo.path()).into_iter().max(), Some(2));
    }

    /// A newer roster waiting on an unmerged branch does not raise the default branch's ceiling.
    #[test]
    fn an_unmerged_branch_does_not_raise_the_ceiling_of_main() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        commit_version(repo.path(), 1);
        run_git(repo.path(), &["checkout", "-q", "-b", "feature"]);
        commit_version(repo.path(), 2);
        run_git(repo.path(), &["checkout", "-q", "main"]);
        assert_eq!(versions(repo.path()).into_iter().max(), Some(1));
    }

    #[test]
    fn full_history_sees_a_version_hidden_by_a_merge() {
        // Regression: default history simplification drops the merge side whose copy of the
        // file was not kept. `git merge -s ours` therefore hid a committed roster version
        // from `git log -- <path>` entirely, so a downgrade to the lower version passed.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        commit_version(root, 1);
        run_git(root, &["checkout", "-q", "-b", "revoke"]);
        commit_version(root, 3);
        run_git(root, &["checkout", "-q", "main"]);
        commit_version(root, 2);
        run_git(
            root,
            &["merge", "-q", "-s", "ours", "revoke", "-m", "merge"],
        );

        let seen = versions(root);
        assert!(
            seen.contains(&3),
            "v3 was hidden by the merge; anti-rollback would accept a downgrade. saw {seen:?}"
        );
    }

    #[test]
    fn deletion_revision_is_skipped() {
        // A `git rm` (or rename) leaves a commit in `git log -- <path>` where the path has no
        // blob. That revision must be skipped, not treated as a hard error, or one historical
        // deletion would wedge every write path permanently.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        commit_version(root, 1);
        commit_version(root, 5);
        run_git(root, &["rm", "-q", ROSTER]);
        run_git(root, &["commit", "-q", "-m", "remove roster"]);
        commit_version(root, 2);

        let seen = versions(root);
        assert!(seen.contains(&5), "pre-deletion revision lost: {seen:?}");
        assert!(seen.contains(&2), "post-deletion revision lost: {seen:?}");
    }

    #[test]
    fn a_colon_prefixed_repo_path_still_reads_history() {
        // Regression: git reads a leading `:` in a pathspec as magic. Passing the roster path
        // bare made `git log` match nothing and exit 0, which read as "no history" and
        // silently disabled anti-rollback. The `./` prefix forces a literal path.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(":weird");
        fs::create_dir(&root).unwrap();
        init_at(&root);
        commit_version(&root, 7);

        assert_eq!(versions(&root), vec![7]);
    }

    const VAULT: &str = "env/vault.enc";

    /// Write `content` at `path` under `dir` and commit it, returning the commit.
    fn commit_file(dir: &Path, path: &str, content: &str) -> String {
        let file = dir.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, content).unwrap();
        run_git(dir, &["add", path]);
        run_git(dir, &["commit", "-q", "-m", content]);
        rev(dir, "HEAD")
    }

    /// [`replaced_by`] for the file as the work tree holds it, each file its own version.
    fn replaced(dir: &Path) -> Option<Replacement> {
        replaced_at(dir, &[VAULT])
    }

    #[test]
    fn path_history_leaves_out_merges_that_hold_no_file() {
        // A merge that changed nothing at the path is not listed, so the listing, and the work
        // to read it, does not grow with the merges in the history. A deletion is listed.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), "a", "a");
        for side in ["one", "two", "three"] {
            run_git(dir.path(), &["checkout", "-q", "-b", side, "main"]);
            commit_file(dir.path(), side, side);
            run_git(dir.path(), &["checkout", "-q", "main"]);
            commit_file(dir.path(), &format!("m-{side}"), side);
            run_git(dir.path(), &["merge", "-q", "--no-edit", side]);
        }
        let first = commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["rm", "-q", VAULT]);
        run_git(dir.path(), &["commit", "-q", "-m", "delete"]);
        let deletion = rev(dir.path(), "HEAD");

        let listed: Vec<String> = path_history(
            dir.path(),
            &[VAULT.into()],
            &["HEAD".to_string()],
            |_, b| Some(b.to_vec()),
        )
        .unwrap()
        .into_iter()
        .map(|revision| revision.commit)
        .collect();
        assert_eq!(listed, vec![deletion, first]);
    }

    #[test]
    fn path_history_reads_the_other_side_of_a_merge_in_progress() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["checkout", "-q", "-b", "side"]);
        let side = commit_file(dir.path(), VAULT, "y");
        run_git(dir.path(), &["checkout", "-q", "main"]);
        commit_file(dir.path(), VAULT, "z");
        merge_expecting_conflict(dir.path(), "side");

        let tips = in_progress_heads(dir.path()).unwrap();
        assert_eq!(tips, vec![side.clone()]);
        let listed = |tips: &[String]| -> Vec<String> {
            let from: Vec<String> = std::iter::once("HEAD".to_string())
                .chain(tips.iter().cloned())
                .collect();
            path_history(dir.path(), &[VAULT.into()], &from, |_, b| Some(b.to_vec()))
                .unwrap()
                .into_iter()
                .map(|revision| revision.commit)
                .collect()
        };
        assert!(!listed(&[]).contains(&side));
        assert!(listed(&tips).contains(&side));
    }

    #[test]
    fn an_open_merge_that_names_no_commit_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["checkout", "-q", "-b", "side"]);
        let side = commit_file(dir.path(), VAULT, "y");
        run_git(dir.path(), &["checkout", "-q", "main"]);
        commit_file(dir.path(), VAULT, "z");
        merge_expecting_conflict(dir.path(), "side");
        assert!(history_tips(dir.path()).unwrap().contains(&side));

        let absent = "1".repeat(40);
        for damaged in [
            String::new(),
            "garbage\n".into(),
            format!("{absent}\n"),
            format!("{side}\n{absent}\n"),
        ] {
            std::fs::write(dir.path().join(".git/MERGE_HEAD"), &damaged).unwrap();
            for tips in [history_tips(dir.path()), in_progress_heads(dir.path())] {
                let err = tips.unwrap_err().to_string();
                assert!(err.contains("MERGE_HEAD"), "{damaged:?}: {err}");
            }
        }
    }

    #[test]
    fn a_git_directory_that_cannot_be_found_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".git"), b"gitdir: \xff\n").unwrap();
        let err = in_git_dir(dir.path(), "MERGE_HEAD").unwrap_err();
        assert!(err.to_string().contains("cannot be read"), "{err}");
    }

    /// Regression: the paths were arguments of one process, and whoever can push chooses how many
    /// there are: past some 13,000 on macOS and 26,000 on Linux, every command failed.
    #[test]
    fn a_history_is_read_at_more_paths_than_one_process_takes_as_arguments() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        let first = commit_file(dir.path(), VAULT, "x");
        let last = commit_file(dir.path(), "decoy/vault.enc", "y");
        let mut paths: Vec<Vec<u8>> = vec![VAULT.into()];
        paths.extend((0..20_000).map(|n| format!("{n:0>150}/vault.enc").into_bytes()));
        paths.push("decoy/vault.enc".into());
        let history = path_history(dir.path(), &paths, &["HEAD".to_string()], |_, b| {
            Some(b.to_vec())
        })
        .unwrap();
        let held: Vec<_> = history
            .iter()
            .map(|revision| {
                let [vault, .., decoy] = &revision.held[..] else {
                    panic!("fewer places than paths");
                };
                (revision.commit.as_str(), vault, decoy)
            })
            .collect();
        let version = |content: &str| Held::Version(content.as_bytes().to_vec());
        assert_eq!(
            held,
            [
                (last.as_str(), &version("x"), &version("y")),
                (first.as_str(), &version("x"), &Held::Absent),
            ]
        );
        assert!(changed_since(dir.path(), &last, &first, &paths).unwrap());
        assert!(!changed_since(dir.path(), &last, &first, &paths[..20_001]).unwrap());
    }

    #[test]
    fn a_path_with_a_newline_is_listed_as_any_other() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        let odd = "a*[b]\nc/vault.enc";
        commit_file(dir.path(), odd, "x");
        commit_file(dir.path(), "aX[b]?c/vault.enc", "other");
        run_git(dir.path(), &["rm", "-q", odd]);
        commit_file(dir.path(), &format!("{odd}/below"), "y");
        let held: Vec<_> =
            path_history(dir.path(), &[odd.into()], &["HEAD".to_string()], |_, b| {
                Some(b.to_vec())
            })
            .unwrap()
            .into_iter()
            .map(|revision| revision.held)
            .collect();
        assert_eq!(held, [[Held::Other], [Held::Version(b"x".to_vec())]]);
    }

    /// A revision whose tree names the vault but whose blob this repository does not have is
    /// not a deletion; and a deletion, or a submodule entry, is not an error.
    #[test]
    fn path_history_errors_on_an_unreadable_blob_only() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["rm", "-q", VAULT]);
        run_git(dir.path(), &["commit", "-q", "-m", "delete"]);
        let some_commit = "0123456789abcdef0123456789abcdef01234567";
        run_git(
            dir.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{some_commit},{VAULT}"),
            ],
        );
        run_git(dir.path(), &["commit", "-q", "-m", "gitlink"]);
        let history = path_history(
            dir.path(),
            &[VAULT.into()],
            &["HEAD".to_string()],
            |_, b| Some(b.to_vec()),
        )
        .unwrap();
        assert_eq!(history.len(), 3);
        assert!(
            matches!(history[0].held[..], [Held::Absent])
                && matches!(history[1].held[..], [Held::Absent])
        );

        let blob = rev(dir.path(), &format!("HEAD~2:{VAULT}"));
        let object = dir
            .path()
            .join(".git/objects")
            .join(&blob[..2])
            .join(&blob[2..]);
        fs::remove_file(object).unwrap();
        let err = path_history(
            dir.path(),
            &[VAULT.into()],
            &["HEAD".to_string()],
            |_, b| Some(b.to_vec()),
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("not available"), "{err}");
    }

    /// Regression: a vault at a path with a newline in it was not read, since git cannot be
    /// asked about such a path by name, so an older vault put back after it was not seen. A
    /// commit chooses its paths, and the tree holds any bytes: a path that is not UTF-8 is read
    /// too, as are a folder and a symbolic link at the path, which hold no version. So is a name
    /// stored decomposed, which git on macOS composed in the pathspec, matching nothing.
    #[test]
    fn path_history_reads_what_a_tree_holds_at_any_path() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        let paths: Vec<Vec<u8>> = vec![
            b"a\nb/vault.enc".to_vec(),
            b"c\xff/vault.enc".to_vec(),
            b"folder/vault.enc".to_vec(),
            b"link/vault.enc".to_vec(),
            b"gone/vault.enc".to_vec(),
            "cafe\u{301}/vault.enc".into(),
        ];
        // Written to the index, not the disk, which can refuse a name that is not UTF-8.
        let blob = |content: &str| {
            let mut cmd = git_command(dir.path());
            cmd.args(["hash-object", "-w", "--stdin"]);
            let id = checked_with_input(&mut cmd, content.into(), "git hash-object").unwrap();
            String::from_utf8(id).unwrap().trim().to_string()
        };
        let entries = [
            ("100644", blob("x"), &paths[0][..]),
            ("100644", blob("y"), &paths[1]),
            ("100644", blob("z"), b"folder/vault.enc/inside"),
            ("120000", blob("x"), &paths[3]),
            ("100644", blob("w"), &paths[5]),
        ];
        let mut input = Vec::new();
        for (mode, id, path) in entries {
            input.extend_from_slice(format!("{mode} {id}\t").as_bytes());
            input.extend_from_slice(path);
            input.push(0);
        }
        let mut cmd = git_command(dir.path());
        cmd.args(["update-index", "--add", "-z", "--index-info"]);
        checked_with_input(&mut cmd, input, "git update-index").unwrap();
        run_git(dir.path(), &["commit", "-q", "-m", "paths"]);

        let history = path_history(dir.path(), &paths, &["HEAD".to_string()], |_, b| {
            Some(b.to_vec())
        })
        .unwrap();
        assert_eq!(history.len(), 1);
        assert!(
            matches!(
                &history[0].held[..],
                [Held::Version(x), Held::Version(y), Held::Other, Held::Version(link), Held::Absent, Held::Version(w)]
                    if x == b"x" && y == b"y" && link == b"x" && w == b"w"
            ),
            "{:?}",
            history[0].held
        );
    }

    #[test]
    fn empty_tree_like_names_the_empty_tree_of_either_hash_function_with_no_git() {
        // A folder that does not exist, where no git process can start: the two ids git uses
        // need none, and an id of another length still asks git.
        let dir = tempfile::tempdir().unwrap();
        let nowhere = dir.path().join("missing");
        assert_eq!(
            empty_tree_like(&nowhere, &"0".repeat(40)).unwrap(),
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
        assert_eq!(
            empty_tree_like(&nowhere, &"0".repeat(64)).unwrap(),
            "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
        );
        assert!(empty_tree_like(&nowhere, &"0".repeat(50)).is_err());
    }

    #[test]
    fn changed_since_counts_a_change_at_the_paths_only() {
        // The history cache reuses a listing when HEAD moved on with nothing changed at the
        // paths, so a commit that changes another file is not a change.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        let paths = [MOVED_FROM.as_bytes().to_vec(), MOVED_TO.as_bytes().to_vec()];
        let old = commit_file(dir.path(), MOVED_FROM, "x");
        let other = commit_file(dir.path(), "README", "r");
        assert!(!changed_since(dir.path(), &other, &old, &paths).unwrap());
        let copy = commit_file(dir.path(), MOVED_TO, "x");
        assert!(changed_since(dir.path(), &copy, &old, &paths).unwrap());
        assert!(changed_since(dir.path(), &copy, &other, &paths[1..]).unwrap());
        assert!(!changed_since(dir.path(), &copy, &other, &paths[..1]).unwrap());
    }

    /// The empty tree's id is known for both hash functions git has, and a history is read
    /// against it in a repository of either.
    #[test]
    fn path_history_reads_a_repository_of_either_hash_function() {
        for format in ["sha1", "sha256"] {
            let dir = tempfile::tempdir().unwrap();
            run_git(dir.path(), &["init", "-q", "--object-format", format]);
            run_git(dir.path(), &["config", "user.email", "t@example.com"]);
            run_git(dir.path(), &["config", "user.name", "test"]);
            let computed = empty_tree(dir.path()).unwrap();
            assert_eq!(empty_tree_like(dir.path(), &computed).unwrap(), computed);
            commit_file(dir.path(), VAULT, "x");
            let history = path_history(
                dir.path(),
                &[VAULT.into()],
                &["HEAD".to_string()],
                |_, b| Some(b.to_vec()),
            )
            .unwrap();
            assert!(
                matches!(&history[..], [revision] if matches!(&revision.held[..], [Held::Version(x)] if x == b"x")),
                "{format}"
            );
        }
    }

    #[test]
    fn replaced_by_restores_the_newest_version_not_a_side_line_of_a_merge() {
        // A, B, C, D, E: the version put back is A's, and the newest one that would itself pass
        // is C: D repeats B, which C replaced.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        commit_file(dir.path(), VAULT, "y");
        let newest = commit_file(dir.path(), VAULT, "z");
        commit_file(dir.path(), VAULT, "y");
        commit_file(dir.path(), VAULT, "x");
        assert_eq!(replaced(dir.path()), Some(Replacement::Newer(newest)));
    }

    /// A main line that changed the file and a side line that changed it differently, merged
    /// with `keep` (a checkout of one side's file, or `-s ours`). Returns the merge commit,
    /// with the file at A's version in the work tree.
    fn merge_keeping_the_main_line(dir: &Path, strategy: &[&str]) -> String {
        init_at(dir);
        commit_file(dir, VAULT, "v0");
        run_git(dir, &["branch", "feature"]);
        commit_file(dir, VAULT, "v1");
        run_git(dir, &["checkout", "-q", "feature"]);
        commit_file(dir, VAULT, "v0 with another key");
        run_git(dir, &["checkout", "-q", "main"]);
        if strategy.is_empty() {
            merge_expecting_conflict(dir, "feature");
            run_git(dir, &["checkout", "--ours", "--", VAULT]);
            run_git(dir, &["add", VAULT]);
            run_git(dir, &["commit", "-q", "-m", "merge"]);
        } else {
            run_git(
                dir,
                &["merge", "-q", "-s", "ours", "feature", "-m", "merge"],
            );
        }
        let merge = rev(dir, "HEAD");
        fs::write(dir.join(VAULT), "v0").unwrap();
        merge
    }

    #[test]
    fn replaced_by_names_the_merge_that_kept_the_main_line() {
        // The side line is listed first after a merge, and it holds a fresh version, but the
        // merge did not keep it: restoring that commit would bring the older values back.
        for strategy in [&[][..], &["-s", "ours"][..]] {
            let dir = tempfile::tempdir().unwrap();
            let merge = merge_keeping_the_main_line(dir.path(), strategy);
            assert_eq!(
                replaced(dir.path()),
                Some(Replacement::Newer(merge)),
                "{strategy:?}"
            );
        }
    }

    #[test]
    fn replaced_by_names_no_version_to_restore_when_every_later_one_is_refused() {
        // Two lines swap two versions and a merge takes one of them: every version after `a` is
        // put back somewhere later, so none would pass. Naming one as "the newer one" sent the
        // user from one refused version to the other and back.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "a");
        run_git(dir.path(), &["branch", "side"]);
        commit_file(dir.path(), VAULT, "v1");
        commit_file(dir.path(), VAULT, "v2");
        run_git(dir.path(), &["checkout", "-q", "side"]);
        commit_file(dir.path(), VAULT, "v2");
        commit_file(dir.path(), VAULT, "v1");
        run_git(dir.path(), &["checkout", "-q", "main"]);
        merge_expecting_conflict(dir.path(), "side");
        fs::write(dir.path().join(VAULT), "v1").unwrap();
        run_git(dir.path(), &["add", VAULT]);
        run_git(dir.path(), &["commit", "-q", "-m", "merge, theirs"]);

        assert!(
            matches!(replaced(dir.path()), Some(Replacement::Replaced(_))),
            "{:?}",
            replaced(dir.path())
        );
    }

    #[test]
    fn replaced_by_does_not_name_a_deletion_when_a_merge_holds_a_version() {
        // A merge M keeps the side's file (`--theirs`), a later commit D deletes the file, and
        // the main line's version is put back. M holds a version, but D removed it, so no
        // version would pass the check: the answer is D.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, VAULT, "a");
        run_git(dir, &["branch", "side"]);
        run_git(dir, &["checkout", "-q", "side"]);
        commit_file(dir, VAULT, "v1");
        run_git(dir, &["checkout", "-q", "main"]);
        commit_file(dir, VAULT, "v2");
        merge_expecting_conflict(dir, "side");
        run_git(dir, &["checkout", "--theirs", "--", VAULT]);
        run_git(dir, &["add", VAULT]);
        run_git(dir, &["commit", "-q", "-m", "merge"]);
        run_git(dir, &["rm", "-q", VAULT]);
        run_git(dir, &["commit", "-q", "-m", "delete"]);
        let deletion = rev(dir, "HEAD");
        fs::create_dir_all(dir.join(VAULT).parent().unwrap()).unwrap();
        fs::write(dir.join(VAULT), "v2").unwrap();

        assert_eq!(replaced(dir), Some(Replacement::Removed(deletion)));
    }

    #[test]
    fn replaced_by_passes_the_newest_version_and_new_bytes() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        commit_file(dir.path(), VAULT, "y");
        assert_eq!(replaced(dir.path()), None);

        // What `bitfort set` leaves before the commit: bytes no commit holds.
        fs::write(dir.path().join(VAULT), "z").unwrap();
        assert_eq!(replaced(dir.path()), None);
    }

    #[test]
    fn replaced_by_names_the_commit_whose_change_was_undone() {
        // The vault rollback: an older vault.enc put back, in the work tree or in a commit.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        let change = commit_file(dir.path(), VAULT, "y");

        fs::write(dir.path().join(VAULT), "x").unwrap();
        assert_eq!(
            replaced(dir.path()),
            Some(Replacement::Newer(change.clone()))
        );
        commit_file(dir.path(), VAULT, "x");
        assert_eq!(replaced(dir.path()), Some(Replacement::Newer(change)));
    }

    #[test]
    fn replaced_by_passes_the_newer_version_restored_after_a_rollback() {
        // The repair the refusal gives: put back the version the rollback undid. The commit that
        // put the old file back holds bytes an ancestor held, so it replaced nothing.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        let change = commit_file(dir.path(), VAULT, "y");
        commit_file(dir.path(), VAULT, "x");
        assert_eq!(replaced(dir.path()), Some(Replacement::Newer(change)));

        fs::write(dir.path().join(VAULT), "y").unwrap();
        assert_eq!(replaced(dir.path()), None);
        commit_file(dir.path(), VAULT, "y");
        assert_eq!(replaced(dir.path()), None);
    }

    #[test]
    fn replaced_by_passes_a_branch_forked_before_the_change() {
        // Only HEAD's history counts: a branch forked before a value changed holds the older
        // file as its newest, which is not a rollback.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["branch", "old"]);
        commit_file(dir.path(), VAULT, "y");

        run_git(dir.path(), &["checkout", "-q", "old"]);
        assert_eq!(replaced(dir.path()), None);
    }

    #[test]
    fn replaced_by_sees_a_change_undone_through_a_merge() {
        // The commit that changed the file is on the second-parent side of a merge whose first
        // parent kept the old file. Walking first parents alone misses it; commit dates are
        // the committer's to choose. The commit graph is what decides.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["branch", "stale"]);
        let change = commit_file(dir.path(), VAULT, "y");
        run_git(dir.path(), &["checkout", "-q", "stale"]);
        run_git(
            dir.path(),
            &["merge", "-q", "-s", "ours", "main", "-m", "keep x"],
        );

        assert_eq!(fs::read_to_string(dir.path().join(VAULT)).unwrap(), "x");
        assert_eq!(replaced(dir.path()), Some(Replacement::Newer(change)));
    }

    #[test]
    fn replaced_by_counts_a_deletion_after_a_merge_from_before_the_file() {
        // A merge from before the vault existed holds no file either, so a rule that asks
        // whether an ancestor held the same version would find one for every deletion, and a
        // deleted vault put back would pass in any repository with an older merge.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), "a", "a");
        run_git(dir.path(), &["checkout", "-q", "-b", "side"]);
        commit_file(dir.path(), "b", "b");
        run_git(dir.path(), &["checkout", "-q", "main"]);
        commit_file(dir.path(), "c", "c");
        run_git(dir.path(), &["merge", "-q", "--no-edit", "side"]);
        commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["rm", "-q", VAULT]);
        run_git(dir.path(), &["commit", "-q", "-m", "delete"]);
        let deletion = rev(dir.path(), "HEAD");
        commit_file(dir.path(), VAULT, "x");

        assert_eq!(replaced(dir.path()), Some(Replacement::Removed(deletion)));
    }

    #[test]
    fn replaced_by_counts_a_deleted_file_put_back() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        run_git(dir.path(), &["rm", "-q", VAULT]);
        run_git(dir.path(), &["commit", "-q", "-m", "delete"]);
        let deletion = rev(dir.path(), "HEAD");
        commit_file(dir.path(), VAULT, "x");

        assert_eq!(replaced(dir.path()), Some(Replacement::Removed(deletion)));
    }

    #[test]
    fn replaced_by_counts_a_commit_whose_file_is_no_version_as_a_replacement() {
        // A file the caller cannot read as a version - a vault stored converted by an attribute
        // someone committed, or text that is no vault - holds no version, so it replaces the
        // one before it, as a deletion does: it is a way to hide that version, and the older
        // file put back after it would otherwise pass. It is never a version to restore.
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), VAULT, "x");
        commit_file(dir.path(), VAULT, "y");
        let garbage = commit_file(dir.path(), VAULT, "garbage");
        let history = path_history(
            dir.path(),
            &[VAULT.into()],
            &["HEAD".to_string()],
            |_, b| (b != b"garbage").then(|| b.to_vec()),
        )
        .unwrap();

        for version in [b"x", b"y"] {
            assert_eq!(
                replaced_by(&history, &[VAULT.into()], &version.to_vec(), |_| true),
                Some(Replacement::Removed(garbage.clone()))
            );
        }
    }

    /// Found in security review: a version counted as put back when an ancestor held it at any
    /// read path, so a copy of the rotated vault committed in a decoy folder before the rotation
    /// was merged (a squash merge, say) made the rotation replace nothing, and the leaked
    /// version put back after it passed. Only where the file was in an ancestor counts. The
    /// decoy's removal of its copy of the rotated version replaced that copy, so that version
    /// is no longer one that passes, and none is named to restore.
    #[test]
    fn replaced_by_counts_a_version_a_decoy_held_before_it_as_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_file(dir.path(), MOVED_FROM, "x");
        commit_file(dir.path(), MOVED_TO, "y");
        run_git(dir.path(), &["rm", "-q", MOVED_TO]);
        run_git(dir.path(), &["commit", "-q", "-m", "remove the decoy"]);
        let rotation = commit_file(dir.path(), MOVED_FROM, "y");
        fs::write(dir.path().join(MOVED_FROM), "x").unwrap();
        assert_eq!(
            replaced_at(dir.path(), &[MOVED_FROM]),
            Some(Replacement::Newer(rotation.clone()))
        );
        assert_eq!(
            replaced_at(dir.path(), &[MOVED_FROM, MOVED_TO]),
            Some(Replacement::Replaced(rotation))
        );
    }

    /// Commit each of `line` in turn at `path` on a branch from `from`, or on an orphan branch,
    /// and merge that branch into `main` with `-s ours`, which changes nothing there. Returns the
    /// merge commit.
    fn merge_a_decoy_with_ours(
        dir: &Path,
        from: Option<&str>,
        path: &str,
        line: &[&str],
    ) -> String {
        match from {
            Some(from) => run_git(dir, &["checkout", "-q", "-b", "decoy", from]),
            None => {
                run_git(dir, &["checkout", "-q", "--orphan", "decoy"]);
                run_git(dir, &["rm", "-q", "-r", "-f", "."]);
            }
        }
        for content in line {
            commit_file(dir, path, content);
        }
        run_git(dir, &["checkout", "-q", "-f", "main"]);
        run_git(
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
        rev(dir, "HEAD")
    }

    /// Found in the any-path work, reproduced with 0.2.2: a version counted as put back when an
    /// ancestor of the commit that holds it held it, on any line. A pusher who saw the rotated
    /// vault on a pull request committed it on a line that never held the leaked version (an
    /// orphan, or a branch forked before it) and merged that line with `-s ours`, which changes
    /// nothing; the rotation, squash-merged after, then replaced nothing. The line can also hold
    /// the leaked version after the rotated one, to look like a rollback the rotation repairs:
    /// only the ancestors of a commit that holds the version put back say what came before it.
    ///
    /// The merge left the line's copy of the rotated version out, so it replaced that copy, and
    /// the rotation holds a version a merge replaced: it is refused too, before anything is put
    /// back, and no version is named to restore. `bitfort rotate` is the repair.
    #[test]
    fn replaced_by_sees_a_rotation_whose_version_a_line_merged_before_it_held_first() {
        for (decoy, orphan, line) in [
            ("an orphan", true, &["y"][..]),
            ("a branch forked before x", false, &["y"][..]),
            ("an orphan that puts x back", true, &["y", "x"][..]),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let dir = dir.path();
            init_at(dir);
            let start = commit_file(dir, VAULT, "w");
            commit_file(dir, VAULT, "x");
            let merge = merge_a_decoy_with_ours(dir, (!orphan).then_some(&start), VAULT, line);
            let rotation = commit_file(dir, VAULT, "y");
            assert_eq!(replaced(dir), Some(Replacement::Replaced(merge)), "{decoy}");
            fs::write(dir.join(VAULT), "x").unwrap();
            assert_eq!(
                replaced(dir),
                Some(Replacement::Replaced(rotation)),
                "{decoy}"
            );
        }
    }

    #[test]
    fn replaced_by_counts_a_merge_that_kept_its_own_version_as_a_replacement_of_the_other() {
        // A branch's version that a merge left out, `-s ours` or `checkout --ours`, is put back
        // later: the merge replaced it, though a commit on the main line held the version the
        // merge kept before it.
        for strategy in [&["-s", "ours"][..], &[]] {
            let dir = tempfile::tempdir().unwrap();
            let dir = dir.path();
            let merge = merge_keeping_the_main_line(dir, strategy);
            fs::write(dir.join(VAULT), "v0 with another key").unwrap();
            assert_eq!(
                replaced(dir),
                Some(Replacement::Newer(merge)),
                "{strategy:?}"
            );
        }
    }

    #[test]
    fn replaced_by_refuses_the_version_a_merge_took_from_a_line_older_than_the_one_put_back() {
        // A merge takes the side's file (`checkout --theirs`, no `bitfort resolve`) from a branch
        // forked before the main line's version x: the merge replaced x. Once x is put back,
        // restoring the merge's version y is refused too: y's line never held x, so the commit
        // that put x back reads as a change of y. A known false refusal, accepted because a line
        // like y's is what a pusher builds to hide a rotation; `bitfort rotate` is the repair.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, VAULT, "w");
        run_git(dir, &["branch", "side"]);
        commit_file(dir, VAULT, "x");
        run_git(dir, &["checkout", "-q", "side"]);
        commit_file(dir, VAULT, "y");
        run_git(dir, &["checkout", "-q", "main"]);
        merge_expecting_conflict(dir, "side");
        run_git(dir, &["checkout", "--theirs", "--", VAULT]);
        run_git(dir, &["add", VAULT]);
        run_git(dir, &["commit", "-q", "-m", "merge, theirs"]);
        let merge = rev(dir, "HEAD");
        fs::write(dir.join(VAULT), "x").unwrap();
        assert_eq!(replaced(dir), Some(Replacement::Newer(merge)));

        let put_back = commit_file(dir, VAULT, "x");
        fs::write(dir.join(VAULT), "y").unwrap();
        assert_eq!(replaced(dir), Some(Replacement::Replaced(put_back)));
    }

    /// The vault of a project that was in `app/` before it moved to `web/`.
    const MOVED_FROM: &str = "app/vault.enc";
    const MOVED_TO: &str = "web/vault.enc";

    /// [`replaced_by`] for the file at the first of `paths` as the work tree holds it, its
    /// history read at every one of `paths`.
    fn replaced_at(dir: &Path, paths: &[&str]) -> Option<Replacement> {
        let current = fs::read(dir.join(paths[0])).unwrap();
        let paths: Vec<Vec<u8>> = paths.iter().map(|path| path.as_bytes().to_vec()).collect();
        let history =
            path_history(dir, &paths, &["HEAD".to_string()], |_, b| Some(b.to_vec())).unwrap();
        replaced_by(&history, &paths, &current, |_| true)
    }

    /// The commit `commit` holds the version to restore in `app/`.
    fn moved_from(commit: String) -> Replacement {
        Replacement::Moved {
            commit,
            from: MOVED_FROM.into(),
        }
    }

    /// Move `app/` to `web/` in one commit, the file at `web/` then holding `content`, or what
    /// it held in `app/`. Returns the commit.
    fn move_app_to_web(dir: &Path, content: Option<&str>) -> String {
        run_git(dir, &["mv", "app", "web"]);
        if let Some(content) = content {
            fs::write(dir.join(MOVED_TO), content).unwrap();
            run_git(dir, &["add", MOVED_TO]);
        }
        run_git(dir, &["commit", "-q", "-m", "move app to web"]);
        rev(dir, "HEAD")
    }

    #[test]
    fn replaced_by_sees_an_older_file_put_back_in_the_commit_that_moves_it() {
        // Regression: the history was read at the file's own path only, and in `web/` it starts
        // with the move, so the older file put back there in the same commit passed.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        let change = commit_file(dir, MOVED_FROM, "y");
        move_app_to_web(dir, Some("x"));

        assert_eq!(replaced_at(dir, &[MOVED_TO]), None);
        assert_eq!(
            replaced_at(dir, &[MOVED_TO, MOVED_FROM]),
            Some(moved_from(change))
        );
    }

    #[test]
    fn replaced_by_sees_a_rotation_whose_version_a_line_merged_while_the_file_was_elsewhere() {
        // Found in review: the file moved to another folder first (`web/` stands in for a copy
        // of `.bitfort/` with no `config.toml`), so `app/` held nothing when the decoy line was
        // merged with `-s ours`. The older version written in `app/` after the merge counted
        // the decoy's version as held before it, so the rotation replaced nothing, and the
        // leaked version put back passed. At the rotation, the refusal named the copy of the
        // leaked version in `web/` as the newer one to restore. The merge left the decoy's
        // version out, so its line ends there: what `app/` holds after it is another file.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        move_app_to_web(dir, None);
        merge_a_decoy_with_ours(dir, None, MOVED_FROM, &["y"]);
        commit_file(dir, MOVED_FROM, "x");
        let rotation = commit_file(dir, MOVED_FROM, "y");
        let paths = [MOVED_FROM, MOVED_TO];
        assert_eq!(
            replaced_at(dir, &paths),
            Some(Replacement::Replaced(rotation.clone()))
        );

        run_git(dir, &["rm", "-q", MOVED_TO]);
        commit_file(dir, MOVED_FROM, "x");
        assert_eq!(
            replaced_at(dir, &paths),
            Some(Replacement::Replaced(rotation))
        );
    }

    #[test]
    fn replaced_by_names_no_version_older_than_the_current_one_to_restore() {
        // Found in review: the file moved to another folder, a copy of the rotated version y was
        // committed in a third one, and one commit removed that copy and wrote the older x at the
        // file's path, which reads as a move of the copy with a version written fresh. With the
        // rotation squash-merged after it, y was refused, and the refusal named x, in the folder
        // the file moved to, as the newer vault to restore. Every commit that holds y descends
        // from one that holds x, so x is never named. That x put back after the rotation passes
        // is a known limit (SPEC 4.4): the move made it a line of its own.
        const COPY: &str = "copy/vault.enc";
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        move_app_to_web(dir, None);
        commit_file(dir, COPY, "y");
        run_git(dir, &["rm", "-q", COPY]);
        let put_back = commit_file(dir, MOVED_FROM, "x");
        commit_file(dir, MOVED_FROM, "y");
        assert_eq!(
            replaced_at(dir, &[MOVED_FROM, MOVED_TO, COPY]),
            Some(Replacement::Replaced(put_back))
        );
    }

    #[test]
    fn replaced_by_names_the_older_version_when_another_line_holds_the_current_one_first() {
        // A known limit (SPEC 4.4, a vault moved out of sight): the history of the test above,
        // and a copy of y committed on an orphan branch and merged. That holder of y descends
        // from no holder of x, so x is no longer older than y for every holder of y, and the
        // refusal of the rotation names x, in the folder the file moved to, as the newer vault.
        // Commit ancestry cannot tell this history from an honest one in which x was put back
        // after y. When this changes, change the SPEC and the threat model with it.
        const COPY: &str = "copy/vault.enc";
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        move_app_to_web(dir, None);
        run_git(dir, &["checkout", "-q", "--orphan", "decoy"]);
        run_git(dir, &["rm", "-q", "-r", "-f", "."]);
        commit_file(dir, COPY, "y");
        run_git(dir, &["checkout", "-q", "-f", "main"]);
        run_git(
            dir,
            &[
                "merge",
                "-q",
                "--allow-unrelated-histories",
                "decoy",
                "-m",
                "merge the decoy",
            ],
        );
        run_git(dir, &["rm", "-q", COPY]);
        commit_file(dir, MOVED_FROM, "x");
        let rotation = commit_file(dir, MOVED_FROM, "y");
        assert_eq!(
            replaced_at(dir, &[MOVED_FROM, MOVED_TO, COPY]),
            Some(Replacement::Moved {
                commit: rotation,
                from: MOVED_TO.into(),
            })
        );
    }

    #[test]
    fn replaced_by_passes_a_file_moved_as_it_was() {
        // A rename of the folder replaces nothing. What `app/` holds after it is another file:
        // a project made there later does not replace the one that moved.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        commit_file(dir, MOVED_FROM, "y");
        move_app_to_web(dir, None);
        assert_eq!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]), None);

        commit_file(dir, MOVED_FROM, "another project");
        assert_eq!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]), None);
    }

    #[test]
    fn replaced_by_passes_a_move_merged_from_a_branch() {
        // The merge holds no file in `app/` and the moved one in `web/`, which its first
        // parent does not: it moved the file too.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        commit_file(dir, MOVED_FROM, "y");
        run_git(dir, &["checkout", "-q", "-b", "move"]);
        move_app_to_web(dir, None);
        run_git(dir, &["checkout", "-q", "main"]);
        commit_file(dir, "other", "other");
        run_git(dir, &["merge", "-q", "--no-edit", "move"]);

        assert_eq!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]), None);
    }

    #[test]
    fn replaced_by_follows_the_file_to_the_folder_it_moved_to() {
        // The move put an older version back, so it replaced nothing: the version it undid can
        // be restored. A version written fresh at the new path replaces that one, as it would
        // in place; the file's history goes on there.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        let change = commit_file(dir, MOVED_FROM, "y");
        move_app_to_web(dir, Some("x"));
        assert_eq!(
            replaced_at(dir, &[MOVED_TO, MOVED_FROM]),
            Some(moved_from(change))
        );

        fs::write(dir.join(MOVED_TO), "y").unwrap();
        assert_eq!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]), None);

        let fresh = commit_file(dir, MOVED_TO, "z");
        fs::write(dir.join(MOVED_TO), "y").unwrap();
        assert_eq!(
            replaced_at(dir, &[MOVED_TO, MOVED_FROM]),
            Some(Replacement::Newer(fresh))
        );
    }

    #[test]
    fn replaced_by_passes_the_copy_kept_when_the_original_is_removed() {
        // Two copies are refused while git tracks both, and removing either one is the repair.
        // Removing the original moves the file to the copy: it is not a deletion of the version
        // they both hold. A copy that holds an older version stays refused.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        commit_file(dir, MOVED_FROM, "y");
        commit_file(dir, MOVED_TO, "y");
        run_git(dir, &["rm", "-q", MOVED_FROM]);
        run_git(dir, &["commit", "-q", "-m", "remove the original"]);
        assert_eq!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]), None);

        fs::write(dir.join(MOVED_TO), "x").unwrap();
        assert!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]).is_some());
    }

    #[test]
    fn replaced_by_counts_a_move_that_changes_the_version() {
        // A commit that moves the folder and writes a new version replaced the one before it,
        // as a change in place does, so that one put back after it is refused.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        let moved = move_app_to_web(dir, Some("y"));
        assert_eq!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]), None);

        commit_file(dir, MOVED_TO, "x");
        assert_eq!(
            replaced_at(dir, &[MOVED_TO, MOVED_FROM]),
            Some(Replacement::Newer(moved))
        );
    }

    #[test]
    fn replaced_by_refuses_the_copy_left_behind_and_passes_the_one_that_changed() {
        // A copy of the folder holds the version of the moment it was made. Once the original
        // changes, the copy repeats a replaced version, and the original does not.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        commit_file(dir, MOVED_TO, "x");
        let change = commit_file(dir, MOVED_FROM, "y");

        assert_eq!(replaced_at(dir, &[MOVED_FROM, MOVED_TO]), None);
        assert_eq!(
            replaced_at(dir, &[MOVED_TO, MOVED_FROM]),
            Some(moved_from(change))
        );
    }

    #[test]
    fn replaced_by_passes_the_version_restored_after_one_from_before_a_move() {
        // The older file put back after a move is refused; the repair is the version it undid,
        // which then passes. The older file was held only in `app/`, so it counts as put back,
        // not as a new version, only because a version the file held before it moved is not new.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        init_at(dir);
        commit_file(dir, MOVED_FROM, "x");
        commit_file(dir, MOVED_FROM, "y");
        move_app_to_web(dir, None);
        commit_file(dir, MOVED_TO, "x");
        assert!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]).is_some());

        commit_file(dir, MOVED_TO, "y");
        assert_eq!(replaced_at(dir, &[MOVED_TO, MOVED_FROM]), None);
    }

    #[test]
    fn repo_state_reads_the_repository_and_never_a_bare_one_planted_below_it() {
        // Regression: a bare repository committed into a project folder (its `HEAD`,
        // `objects/` and `refs/`) answered instead of the repository (see [`repo_root`]).
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_version(dir.path(), 1);
        let app = dir.path().join("app");
        fs::create_dir_all(app.join("objects")).unwrap();
        fs::create_dir_all(app.join("refs")).unwrap();
        fs::write(app.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(app.join("config"), "[core]\n\tworktree = .\n").unwrap();

        let root = dir.path().canonicalize().unwrap();
        assert!(matches!(
            repo_state(&app).unwrap(),
            RepoState::Full { root: found, .. } if found == root
        ));
        assert_eq!(
            repo_root(&app).unwrap().unwrap().canonicalize().unwrap(),
            root
        );
    }

    #[test]
    fn a_repository_git_will_not_read_is_refused_and_never_outside() {
        // A `.git` that git will not read (here one that names no repository; one another user
        // owns is the common case) is not "no repository": that would turn anti-rollback into
        // a warning.
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".git"), "gitdir: /nonexistent\n").unwrap();
        let app = dir.path().join("app");
        fs::create_dir_all(&app).unwrap();

        let repo = dir.path().join(".git");
        for err in [repo_state(&app).unwrap_err(), repo_root(&app).unwrap_err()] {
            assert!(
                matches!(&err, Error::Git(m) if m.contains("will not read")
                    && m.contains(&repo.display().to_string())),
                "expected a refusal that names {}, got {err:?}",
                repo.display()
            );
        }
    }

    #[test]
    fn repo_state_distinguishes_outside_no_commits_full_and_shallow() {
        // Shallow is the `actions/checkout` default. Its history ends at the cut, so a ceiling
        // read from it can equal whatever version the tip carries - including one an attacker
        // just committed. It is never reported as enforceable.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(repo_state(dir.path()).unwrap(), RepoState::Outside);

        let src = dir.path().join("src");
        fs::create_dir(&src).unwrap();
        init_at(&src);
        assert_eq!(
            repo_state(&src).unwrap(),
            RepoState::NoCommits,
            "a repo with no commits witnesses nothing"
        );

        commit_version(&src, 1);
        commit_version(&src, 2);
        assert!(matches!(repo_state(&src).unwrap(), RepoState::Full { .. }));

        let shallow = dir.path().join("shallow");
        run_git(
            dir.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "1",
                &format!("file://{}", src.display()),
                shallow.to_str().unwrap(),
            ],
        );
        assert!(matches!(
            repo_state(&shallow).unwrap(),
            RepoState::Shallow { .. }
        ));
        // And the reason it must not be trusted: the predecessor is simply gone.
        assert_eq!(versions(&shallow), vec![2]);
    }

    #[test]
    fn stage_and_commit_commits_only_the_pathspec() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        fs::create_dir_all(root.join(".bitfort")).unwrap();
        fs::write(root.join(".bitfort/keys.json"), "v1").unwrap();
        fs::write(root.join("other.txt"), "a").unwrap();
        run_git(root, &["add", "-A"]);
        run_git(root, &["commit", "-q", "-m", "init"]);

        // A new untracked roster change plus an unrelated staged file, and the staging file a
        // hard crash between a write and its rename would leave behind.
        fs::write(root.join(".bitfort/keys.json"), "v2").unwrap();
        fs::write(root.join(".bitfort/vault.enc"), "ct").unwrap();
        fs::write(root.join(".bitfort/vault.enc.tmp999.0"), "half").unwrap();
        fs::write(root.join("other.txt"), "b").unwrap();
        run_git(root, &["add", "other.txt"]);

        stage_and_commit(root, &[".bitfort"], "roster: commit").unwrap();

        let show = git(
            root,
            &["show", "--stat", "--name-only", "--format=", "HEAD"],
        )
        .unwrap();
        let files = String::from_utf8_lossy(&show.stdout);
        assert!(
            files.contains(".bitfort/keys.json"),
            "roster missing: {files}"
        );
        assert!(
            files.contains(".bitfort/vault.enc"),
            "vault missing: {files}"
        );
        assert!(
            !files.contains("other.txt"),
            "unrelated file swept in: {files}"
        );
        assert!(
            !files.contains(".tmp999"),
            "a leftover staging file was committed: {files}"
        );

        // other.txt's staged change survives, still uncommitted.
        let status = git(root, &["status", "--short"]).unwrap();
        assert!(
            String::from_utf8_lossy(&status.stdout).contains("M  other.txt"),
            "expected other.txt to remain staged"
        );
    }

    #[test]
    fn init_repo_creates_a_work_tree() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            repo_root(dir.path()).unwrap().is_none(),
            "not a repo before init"
        );
        init_repo(dir.path()).unwrap();
        assert!(
            repo_root(dir.path()).unwrap().is_some(),
            "a work tree after init"
        );
    }

    #[test]
    fn stage_and_commit_takes_multiple_pathspecs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        fs::create_dir_all(root.join(".bitfort")).unwrap();
        fs::write(root.join(".bitfort/keys.json"), "v1").unwrap();
        fs::write(root.join(".gitignore"), ".env*\n").unwrap();
        fs::write(root.join("scratch.txt"), "x").unwrap(); // untracked, must stay out

        stage_and_commit(root, &[".bitfort", ".gitignore"], "init").unwrap();

        let show = git(root, &["show", "--name-only", "--format=", "HEAD"]).unwrap();
        let files = String::from_utf8_lossy(&show.stdout);
        assert!(
            files.contains(".bitfort/keys.json"),
            "roster missing: {files}"
        );
        assert!(files.contains(".gitignore"), "gitignore missing: {files}");
        assert!(
            !files.contains("scratch.txt"),
            "unrelated file swept in: {files}"
        );
    }

    #[test]
    fn untracked_file_in_a_populated_repo_has_no_history() {
        let dir = tempfile::tempdir().unwrap();
        init_at(dir.path());
        commit_version(dir.path(), 7); // commits keys.json...
        fs::write(dir.path().join("other.json"), "{\"roster_version\": 9}").unwrap();
        // ...but other.json is never committed, so its history is empty.
        assert!(committed_blobs(dir.path(), "other.json")
            .unwrap()
            .is_empty());
    }

    /// The three stages as text, for the assertions below.
    fn stages_at(root: &Path, rel: &str) -> Vec<Option<String>> {
        unmerged_stages(root, rel)
            .unwrap()
            .into_iter()
            .map(|s| s.map(|b| String::from_utf8(b).unwrap()))
            .collect()
    }

    /// Merge `branch`, asserting that it conflicts. `run_git` cannot serve: it asserts
    /// success, and a conflicting merge exits non-zero.
    fn merge_expecting_conflict(root: &Path, branch: &str) {
        let out = git(root, &["merge", "--no-edit", branch]).unwrap();
        assert!(!out.status.success(), "the merge should have conflicted");
    }

    #[test]
    fn the_tips_are_those_that_an_open_merge_or_rebase_leaves() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let id = |name: &str| commits_named(root, &[name]).unwrap().remove(0).unwrap();
        let tips = || history_refs(root).unwrap().unwrap();
        init_at(root);
        commit_file(root, VAULT, "x");
        run_git(root, &["checkout", "-q", "-b", "side"]);
        commit_file(root, VAULT, "y");
        run_git(root, &["checkout", "-q", "main"]);
        commit_file(root, VAULT, "z");
        let (main, side) = (id("main"), id("side"));
        let settled = Tips {
            head: main.clone(),
            default_branch: Some(main.clone()),
            merging: Vec::new(),
        };
        assert_eq!(tips(), settled);

        merge_expecting_conflict(root, "side");
        assert_eq!(tips().all(), [main.clone(), main.clone(), side.clone()]);
        run_git(root, &["merge", "--abort"]);
        assert_eq!(tips(), settled);

        for backend in ["--merge", "--apply"] {
            let out = git(root, &["rebase", backend, "side"]).unwrap();
            assert!(!out.status.success());
            assert_eq!(tips().all(), [side.clone(), side.clone()], "{backend}");
            run_git(root, &["rebase", "--abort"]);
            assert_eq!(tips(), settled);
        }

        // A cherry-pick makes a commit with one parent.
        assert!(!git(root, &["cherry-pick", "side"])
            .unwrap()
            .status
            .success());
        assert_eq!(tips(), settled);
        run_git(root, &["cherry-pick", "--abort"]);

        // Nor does the commit of a squash get the squashed ones as parents.
        assert!(in_progress_heads(root).unwrap().is_empty());
        let out = git(root, &["merge", "--squash", "side"]).unwrap();
        assert!(!out.status.success());
        assert_eq!(tips(), settled);
        assert_eq!(
            in_progress_heads(root).unwrap(),
            std::slice::from_ref(&side)
        );
        run_git(root, &["commit", "-q", "-am", "squash"]);
        assert!(in_progress_heads(root).unwrap().is_empty());
        run_git(root, &["reset", "-q", "--hard", &main]);

        // A list left from a squash: it is not read while git names the commit itself, and a commit
        // that is gone is not an error.
        let list = root.join(".git/SQUASH_MSG");
        std::fs::write(&list, format!("commit {}\n", "1".repeat(40))).unwrap();
        assert!(in_progress_heads(root).unwrap().is_empty());
        // Git writes each id in full, so a shorter id, or a name of 40 characters that is not an
        // id, is not read from the list, though both name `side`.
        let names = format!("commit {}\ncommit side{}\n", short(&side), "~0".repeat(18));
        std::fs::write(&list, names).unwrap();
        assert!(in_progress_heads(root).unwrap().is_empty());
        std::fs::write(&list, format!("commit {main}\n")).unwrap();
        merge_expecting_conflict(root, "side");
        assert_eq!(
            in_progress_heads(root).unwrap(),
            std::slice::from_ref(&side)
        );
        run_git(root, &["merge", "--abort"]);
        // A list that cannot be read is an error, not an empty one.
        std::fs::create_dir(&list).unwrap();
        assert!(in_progress_heads(root).is_err());
        std::fs::remove_dir(&list).unwrap();
        // A tag of the name that git keeps the commit under is not that commit.
        for name in ["CHERRY_PICK_HEAD", "REBASE_HEAD", "REVERT_HEAD"] {
            run_git(root, &["tag", name, "side"]);
            assert!(in_progress_heads(root).unwrap().is_empty(), "{name}");
            run_git(root, &["tag", "-d", name]);
        }

        // A revert brings back the files of the parent.
        commit_file(root, VAULT, "w");
        assert!(!git(root, &["revert", "HEAD~"]).unwrap().status.success());
        let base = id("main~2");
        assert_eq!(
            in_progress_heads(root).unwrap(),
            std::slice::from_ref(&base)
        );
        run_git(root, &["revert", "--abort"]);
        let blob = |commit: &str| {
            let name = format!("{commit}:{VAULT}");
            let out = git(root, &["rev-parse", &name]).unwrap().stdout;
            String::from_utf8(out).unwrap().trim().to_string()
        };
        let holds = |id: &str| a_tree_holds(root, &[base.clone(), side.clone()], id).unwrap();
        assert!(holds(&blob("side")) && holds(&blob(&base)));
        assert!(!holds(&blob("main")) && !a_tree_holds(root, &[], &blob("main")).unwrap());
        run_git(root, &["reset", "-q", "--hard", &main]);

        // A rebase of another branch leaves the default branch as it is.
        run_git(root, &["checkout", "-q", "-b", "onto", "main~1"]);
        commit_file(root, VAULT, "v");
        run_git(root, &["checkout", "-q", "side"]);
        assert!(!git(root, &["rebase", "onto"]).unwrap().status.success());
        assert_eq!(tips().default_branch, Some(main));
    }

    #[test]
    fn operation_in_progress_names_a_stopped_merge_or_rebase_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        commit_file(root, VAULT, "x");
        run_git(root, &["checkout", "-q", "-b", "side"]);
        commit_file(root, VAULT, "y");
        run_git(root, &["checkout", "-q", "main"]);
        commit_file(root, VAULT, "z");
        assert_eq!(operation_in_progress(root), None);

        merge_expecting_conflict(root, "side");
        assert_eq!(operation_in_progress(root), Some(Operation::Merge));
        run_git(root, &["merge", "--abort"]);

        assert!(!git(root, &["rebase", "side"]).unwrap().status.success());
        assert_eq!(operation_in_progress(root), Some(Operation::Rebase));
        run_git(root, &["rebase", "--abort"]);

        // The older backend keeps its state where `git am` does, without `applying`.
        assert!(!git(root, &["rebase", "--apply", "side"])
            .unwrap()
            .status
            .success());
        assert!(root.join(".git/rebase-apply").is_dir());
        assert_eq!(operation_in_progress(root), Some(Operation::Rebase));
        run_git(root, &["rebase", "--abort"]);

        assert!(!git(root, &["cherry-pick", "side"])
            .unwrap()
            .status
            .success());
        assert!(root.join(".git/CHERRY_PICK_HEAD").is_file());
        assert_eq!(operation_in_progress(root), None);
        run_git(root, &["cherry-pick", "--abort"]);
        assert_eq!(operation_in_progress(root), None);

        let patches = tempfile::tempdir().unwrap();
        let out = patches.path().to_str().unwrap();
        run_git(root, &["format-patch", "-q", "-1", "side", "-o", out]);
        let patch = fs::read_dir(patches.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert!(!git(root, &["am", patch.path().to_str().unwrap()])
            .unwrap()
            .status
            .success());
        assert!(root.join(".git/rebase-apply").is_dir());
        assert_eq!(operation_in_progress(root), None, "an am is not a rebase");
        run_git(root, &["am", "--abort"]);
        assert_eq!(operation_in_progress(root), None);

        let outside = tempfile::tempdir().unwrap();
        assert_eq!(operation_in_progress(outside.path()), None);
    }

    #[test]
    fn unmerged_stages_reads_a_content_conflict() {
        // The ancestor git's default conflict style leaves out of the file. Without it a merge
        // cannot tell a deletion from an addition (finding 1.7), and the copy the file does
        // carry under `diff3` is attacker-chosen.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        commit_version(root, 1);
        assert_eq!(
            stages_at(root, ROSTER),
            vec![None, None, None],
            "no merge in progress, so no unmerged entry at all"
        );

        run_git(root, &["branch", "feature"]);
        commit_version(root, 2);
        run_git(root, &["checkout", "-q", "feature"]);
        commit_version(root, 3);
        run_git(root, &["checkout", "-q", "main"]);
        merge_expecting_conflict(root, "feature");

        assert_eq!(
            stages_at(root, ROSTER),
            vec![
                Some("{\"roster_version\": 1}".to_string()),
                Some("{\"roster_version\": 2}".to_string()),
                Some("{\"roster_version\": 3}".to_string()),
            ]
        );

        // `git add` on the conflicted path drops every stage, which is how a merge loses the
        // one source its inputs may come from.
        run_git(root, &["add", ROSTER]);
        assert_eq!(stages_at(root, ROSTER), vec![None, None, None]);
    }

    #[test]
    fn an_add_add_conflict_has_two_stages_and_no_ancestor() {
        // Both branches created the file, so no ancestor ever existed. That is a real state
        // and not a lost one: a two-way merge is the correct merge there.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        fs::write(root.join("seed"), "x").unwrap();
        run_git(root, &["add", "seed"]);
        run_git(root, &["commit", "-q", "-m", "seed"]);
        run_git(root, &["branch", "feature"]);
        commit_version(root, 2);
        run_git(root, &["checkout", "-q", "feature"]);
        commit_version(root, 3);
        run_git(root, &["checkout", "-q", "main"]);
        merge_expecting_conflict(root, "feature");

        assert_eq!(
            stages_at(root, ROSTER),
            vec![
                None,
                Some("{\"roster_version\": 2}".to_string()),
                Some("{\"roster_version\": 3}".to_string()),
            ]
        );
    }

    #[test]
    fn a_delete_conflict_is_missing_the_side_that_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        commit_version(root, 1);
        run_git(root, &["branch", "feature"]);
        commit_version(root, 2);
        run_git(root, &["checkout", "-q", "feature"]);
        run_git(root, &["rm", "-q", ROSTER]);
        run_git(root, &["commit", "-q", "-m", "remove roster"]);
        run_git(root, &["checkout", "-q", "main"]);
        merge_expecting_conflict(root, "feature");

        let stages = stages_at(root, ROSTER);
        assert!(stages[0].is_some(), "the ancestor is still there");
        assert!(stages[1].is_some(), "our side kept the file");
        assert_eq!(stages[2], None, "their side deleted it");
    }

    /// [`read_batch`] over `output`, collecting every answer.
    fn read_all(output: &[u8], expected: usize) -> Result<Vec<Option<Vec<u8>>>> {
        let mut answers = Vec::new();
        read_batch(&mut &output[..], expected, |answer| {
            answers.push(answer);
            Ok(())
        })?;
        Ok(answers)
    }

    #[test]
    fn read_batch_reads_contents_and_marks_missing_objects() {
        // The wire format `git cat-file --batch` speaks: a header line, then exactly `size`
        // bytes, then a newline; or `<spec> missing` with no body.
        let stdout = b"abc123 blob 5\nhello\ndeadbeef:x missing\ndef456 blob 2\nhi\n";
        let got = read_all(stdout, 3).unwrap();
        assert_eq!(
            got,
            vec![Some(b"hello".to_vec()), None, Some(b"hi".to_vec())]
        );
    }

    #[test]
    fn read_batch_rejects_a_size_past_the_output() {
        assert!(read_all(b"abc123 blob 999\nshort\n", 1).is_err());
        // The size is right but the newline git appends is something else.
        assert!(read_all(b"abc123 blob 5\nhelloX", 1).is_err());
        assert!(read_all(b"abc123 blob 18446744073709551615\n", 1).is_err());
    }

    /// A size this process cannot allocate is named as such, not blamed on git's output.
    #[test]
    fn read_batch_names_an_object_too_large_to_hold() {
        let header = format!("abc123 blob {}\n", isize::MAX as usize);
        let err = read_all(header.as_bytes(), 1).unwrap_err().to_string();
        assert!(err.contains("more than this process can hold"), "{err}");
    }

    #[test]
    fn read_batch_rejects_fewer_answers_than_specs() {
        // A short answer used to come back as a short list, and the ceiling would then
        // compute the anti-rollback ceiling from fewer revisions than git has.
        let err = read_all(b"abc123 blob 5\nhello\n", 2).unwrap_err();
        assert!(err.to_string().contains("after 1 of 2 answers"), "{err}");
        assert!(read_all(b"", 1).is_err());
        // A last header with no newline is not an answer.
        assert!(read_all(b"deadbeef:x missing", 1).is_err());
    }

    #[test]
    fn read_batch_rejects_more_answers_than_specs() {
        let stdout = b"abc123 blob 5\nhello\ndef456 blob 2\nhi\n";
        let err = read_all(stdout, 1).unwrap_err();
        assert!(
            err.to_string().contains("continues past 1 answers"),
            "{err}"
        );
    }

    /// When git fails, its own message is the error, not the short read it causes.
    #[test]
    fn cat_file_each_reports_gits_own_failure() {
        let dir = tempfile::tempdir().unwrap();
        let err = cat_file_each(dir.path(), &["HEAD:x".to_string()], |_| Ok(()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a git repository"), "{err}");
    }

    /// An error from `visit` stops git while it is still writing, and that error is the one
    /// reported: the stop is not git failing.
    #[test]
    fn cat_file_each_reports_the_error_that_stopped_it() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::write(repo.path().join("small.txt"), "small").unwrap();
        // Larger than a pipe buffer, so git is still writing when the read stops.
        fs::write(repo.path().join("big.bin"), vec![b'x'; 4 << 20]).unwrap();
        run_git(repo.path(), &["add", "-A"]);
        run_git(repo.path(), &["commit", "-q", "-m", "c"]);

        let specs = ["HEAD:small.txt".to_string(), "HEAD:big.bin".to_string()];
        let err = cat_file_each(repo.path(), &specs, |_| Err(Error::Git("stop".into())))
            .unwrap_err()
            .to_string();
        assert_eq!(err, "git error: stop");
    }

    #[test]
    fn read_batch_stops_at_an_error_from_visit() {
        let stdout = b"abc123 blob 5\nhello\ndef456 blob 2\nhi\n";
        let mut seen = 0;
        let err = read_batch(&mut &stdout[..], 2, |_| {
            seen += 1;
            Err(Error::Git("stop".into()))
        })
        .unwrap_err();
        assert_eq!(seen, 1);
        assert!(err.to_string().contains("stop"), "{err}");
    }

    /// `(path, content)` of each staged file, as text.
    fn staged_text(dir: &Path, index: Option<&Path>) -> Vec<(String, String)> {
        let mut files = Vec::new();
        staged(dir, index)
            .unwrap()
            .read(|path, content| {
                files.push((
                    String::from_utf8(path.to_vec()).unwrap(),
                    String::from_utf8(content.to_vec()).unwrap(),
                ))
            })
            .unwrap();
        files
    }

    fn commit_all(dir: &Path) {
        run_git(dir, &["add", "-A"]);
        run_git(dir, &["commit", "-q", "-m", "c"]);
    }

    #[test]
    fn staged_files_on_an_unborn_branch_are_every_file_in_the_index() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::write(repo.path().join("a.txt"), "alpha").unwrap();
        fs::write(repo.path().join("untracked.txt"), "not staged").unwrap();
        run_git(repo.path(), &["add", "a.txt"]);
        assert_eq!(
            staged_text(repo.path(), None),
            [("a.txt".to_string(), "alpha".to_string())]
        );
    }

    #[test]
    fn staged_files_are_the_added_and_changed_files_with_their_staged_content() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        for name in ["same.txt", "changed.txt", "deleted.txt", "renamed.txt"] {
            fs::write(repo.path().join(name), name).unwrap();
        }
        commit_all(repo.path());

        fs::write(repo.path().join("changed.txt"), "staged").unwrap();
        fs::write(repo.path().join("added.txt"), "new").unwrap();
        run_git(repo.path(), &["add", "changed.txt", "added.txt"]);
        // Changed again after staging: the scan reads what the commit would hold.
        fs::write(repo.path().join("changed.txt"), "work tree only").unwrap();
        run_git(repo.path(), &["rm", "-q", "deleted.txt"]);
        run_git(repo.path(), &["mv", "renamed.txt", "moved.txt"]);

        assert_eq!(staged(repo.path(), None).unwrap().len(), 3);
        assert_eq!(
            staged_text(repo.path(), None),
            [
                ("added.txt".to_string(), "new".to_string()),
                ("changed.txt".to_string(), "staged".to_string()),
                ("moved.txt".to_string(), "renamed.txt".to_string()),
            ]
        );
    }

    #[test]
    fn staged_files_read_the_index_they_are_given() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::write(repo.path().join("a.txt"), "a").unwrap();
        commit_all(repo.path());

        // What `git commit -a` does: stage into another index and name it in GIT_INDEX_FILE.
        let other = repo.path().join(".git").join("other-index");
        fs::copy(repo.path().join(".git").join("index"), &other).unwrap();
        fs::write(repo.path().join("a.txt"), "only in the other index").unwrap();
        let ok = git_command(repo.path())
            .args(["add", "a.txt"])
            .env("GIT_INDEX_FILE", &other)
            .status()
            .unwrap()
            .success();
        assert!(ok);

        assert!(staged_text(repo.path(), None).is_empty());
        assert_eq!(
            staged_text(repo.path(), Some(&other)),
            [("a.txt".to_string(), "only in the other index".to_string())]
        );
    }

    /// An index from another repository, compared with this one's `HEAD`, would make its own
    /// staged files invisible.
    #[test]
    fn staged_files_refuse_an_index_outside_the_git_directory() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        let other = tempfile::tempdir().unwrap();
        init_at(other.path());
        fs::write(other.path().join("a.txt"), "a").unwrap();
        run_git(other.path(), &["add", "a.txt"]);

        let err = staged(repo.path(), Some(&other.path().join(".git/index")))
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("another repository's index"), "{err}");
    }

    #[test]
    fn staged_files_keep_a_path_byte_for_byte() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        let name = "tab\tand \"quote\".txt";
        fs::write(repo.path().join(name), "x").unwrap();
        run_git(repo.path(), &["add", "--", name]);
        assert_eq!(
            staged_text(repo.path(), None),
            [(name.to_string(), "x".to_string())]
        );
    }

    #[test]
    fn staged_files_outside_a_repository_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(staged(dir.path(), None).is_err());
    }

    /// The blob id the index holds for `path`.
    fn staged_id(dir: &Path, path: &str) -> String {
        let out = git_checked(dir, &["rev-parse", &format!(":{path}")], "rev-parse").unwrap();
        String::from_utf8(out).unwrap().trim().to_string()
    }

    #[test]
    fn index_entries_list_the_blob_and_stage_of_each_path_in_any_case() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::create_dir(repo.path().join("Dir")).unwrap();
        fs::write(repo.path().join("Dir/a b.txt"), "x").unwrap();
        fs::write(repo.path().join("other.txt"), "y").unwrap();
        run_git(repo.path(), &["add", "-A"]);

        let entries = index_entries(repo.path(), ":(icase)dir").unwrap();
        assert_eq!(
            entries,
            [IndexEntry {
                id: staged_id(repo.path(), "Dir/a b.txt"),
                stage: 0,
                assume_unchanged: false,
                skip_worktree: false,
                path: b"Dir/a b.txt".to_vec()
            }]
        );
    }

    #[test]
    fn refused_attributes_lists_every_merge_but_the_text_one() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        for (rule, refused) in [
            ("-merge", Some(("merge", "unset"))),
            ("binary", Some(("merge", "unset"))),
            ("merge=binary", Some(("merge", "binary"))),
            ("merge=union", Some(("merge", "union"))),
            ("merge=ours", Some(("merge", "ours"))),
            ("ident", Some(("ident", "set"))),
            ("merge", None),
            ("merge=text", None),
            ("-diff", None),
            ("-ident", None),
        ] {
            fs::write(repo.path().join(".gitattributes"), format!("f {rule}\n")).unwrap();
            let expected: Vec<_> = refused
                .iter()
                .map(|(name, value)| ("f".to_string(), name.to_string(), value.to_string()))
                .collect();
            assert_eq!(
                refused_attributes(repo.path(), &["f", "other"]).unwrap(),
                expected,
                "{rule}"
            );
        }
    }

    /// Regression: the paths went to one process, and git did not start with this many.
    #[test]
    fn refused_attributes_takes_more_paths_than_one_process_takes_as_arguments() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::write(repo.path().join(".gitattributes"), "last -merge\n").unwrap();
        // 3 MB: macOS takes 1 MB of arguments, and Linux 2 MB by default.
        let long = "d".repeat(200);
        let mut paths: Vec<String> = (0..15_000).map(|n| format!("{long}/{n}")).collect();
        paths.push("last".into());
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        assert_eq!(
            refused_attributes(repo.path(), &paths).unwrap(),
            [("last".into(), "merge".into(), "unset".into())]
        );
    }

    /// Git stores the file under the composed name, where the rule applies.
    #[cfg(target_os = "macos")]
    #[test]
    fn refused_attributes_reads_the_rule_for_a_decomposed_path() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::write(repo.path().join(".gitattributes"), "caf\u{e9}/f -merge\n").unwrap();
        let refused = refused_attributes(repo.path(), &["cafe\u{301}/f"]).unwrap();
        assert_eq!(refused.len(), 1, "{refused:?}");
    }

    #[test]
    fn stored_apart_from_disk_names_the_files_that_differ_from_their_blob() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::write(repo.path().join("same.txt"), "x").unwrap();
        fs::write(repo.path().join("changed.txt"), "y").unwrap();
        run_git(repo.path(), &["add", "-A"]);
        let same = staged_id(repo.path(), "same.txt");
        let changed = staged_id(repo.path(), "changed.txt");
        fs::write(repo.path().join("changed.txt"), "z").unwrap();

        let files = [
            ("same.txt", same.as_str()),
            ("changed.txt", changed.as_str()),
            ("gone.txt", changed.as_str()),
        ];
        assert_eq!(
            stored_apart_from_disk(repo.path(), &files).unwrap(),
            ["changed.txt"]
        );
        assert!(stored_apart_from_disk(repo.path(), &[]).unwrap().is_empty());
        assert_eq!(
            modified(repo.path(), &["changed.txt".to_string()]).unwrap(),
            [b"changed.txt".to_vec()]
        );
    }

    #[test]
    fn parse_raw_diff_records_names_the_commit_of_each_record() {
        // `diff-tree --stdin` names each commit before its records, once per parent of a merge.
        let raw = b"aaaa\0:000000 100644 0000 1111 A\0a.json\0\
                    bbbb\0:100644 100644 1111 2222 M\0b.json\0\
                    bbbb\0:000000 100644 0000 3333 A\0c.json\0";
        assert_eq!(
            parse_raw_diff_records(raw).unwrap(),
            [
                (
                    Some("aaaa".to_string()),
                    b"a.json".to_vec(),
                    "1111".to_string()
                ),
                (
                    Some("bbbb".to_string()),
                    b"b.json".to_vec(),
                    "2222".to_string()
                ),
                (
                    Some("bbbb".to_string()),
                    b"c.json".to_vec(),
                    "3333".to_string()
                ),
            ]
        );
        let raw = b":000000 100644 0000 1111 A\0a.json\0";
        assert_eq!(parse_raw_diff_records(raw).unwrap()[0].0, None);
    }

    #[test]
    fn ignores_case_is_what_the_repository_sets() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        for (set, expected) in [("true", true), ("false", false)] {
            run_git(repo.path(), &["config", "core.ignorecase", set]);
            assert_eq!(ignores_case(repo.path()).unwrap(), expected);
        }
    }

    #[test]
    fn a_tag_named_like_a_ref_is_not_taken_for_it() {
        // Found in review: the refs were looked up by git's name rules, which try
        // `refs/tags/<name>` when `<name>` is missing. Where there is no `origin/HEAD` (a remote
        // named otherwise, or none), a pushed tag named `refs/remotes/origin/HEAD` stood in for
        // the default branch, whose history was then not read: a branch forked before a member was
        // removed passed again. A tag named `MERGE_HEAD` stood in for a merge in progress.
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        commit_version(repo.path(), 1);
        let first = rev(repo.path(), "HEAD");
        commit_version(repo.path(), 2);
        let main = rev(repo.path(), "HEAD");
        run_git(repo.path(), &["checkout", "-q", "-b", "pr", &first]);
        run_git(repo.path(), &["tag", "refs/remotes/origin/HEAD", &first]);
        run_git(repo.path(), &["tag", "MERGE_HEAD", &first]);
        assert_eq!(history_tips(repo.path()).unwrap(), [first, main]);
        assert!(in_progress_heads(repo.path()).unwrap().is_empty());
    }

    #[test]
    fn history_tips_come_from_one_lookup_of_every_ref() {
        // HEAD, then the first default branch that names a commit; each ref a missing one leaves
        // `None` in its place, in order.
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        assert_eq!(history_refs(repo.path()).unwrap(), None, "no commits yet");
        commit_version(repo.path(), 1);
        let first = rev(repo.path(), "HEAD");
        commit_version(repo.path(), 2);
        let second = rev(repo.path(), "HEAD");
        run_git(repo.path(), &["checkout", "-q", "--detach", &first]);
        assert_eq!(
            commits_named(
                repo.path(),
                &[
                    "HEAD",
                    "refs/remotes/origin/HEAD",
                    "refs/heads/main",
                    "refs/heads/master"
                ]
            )
            .unwrap(),
            [Some(first.clone()), None, Some(second.clone()), None]
        );
        assert_eq!(history_tips(repo.path()).unwrap(), [first, second]);
    }

    #[test]
    fn parse_raw_diff_reads_records_and_leaves_out_submodules() {
        let raw = b":000000 100644 0000 aaaa A\0new.txt\0\
                    :160000 160000 bbbb cccc M\0vendor/lib\0\
                    :100644 100755 dddd eeee M\0run.sh\0";
        assert_eq!(
            parse_raw_diff(raw).unwrap(),
            [
                (b"new.txt".to_vec(), "aaaa".to_string()),
                (b"run.sh".to_vec(), "eeee".to_string()),
            ]
        );
        assert!(parse_raw_diff(b"").unwrap().is_empty());
    }

    #[test]
    fn parse_raw_diff_refuses_what_it_cannot_read() {
        for raw in [
            &b":100644 100644 aaaa bbbb M\0"[..],
            b":100644 100644 aaaa M\0a.txt\0",
            b"100644 100644 aaaa bbbb M\0a.txt\0",
            b":100644 100644 aaaa bbbb M\0a.txt\0\0trailing",
        ] {
            assert!(parse_raw_diff(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn hook_path_and_hooks_path_setting() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        assert_eq!(
            hook_path(repo.path(), "pre-commit").unwrap(),
            repo.path().join(".git/hooks/pre-commit")
        );
        assert_eq!(hooks_path_setting(repo.path()).unwrap(), None);

        run_git(repo.path(), &["config", "core.hooksPath", ".husky"]);
        assert_eq!(
            hooks_path_setting(repo.path()).unwrap().as_deref(),
            Some(".husky")
        );
    }

    /// A path the rules match is ignored, a tracked one is not, and no repository is an error,
    /// not a "no".
    #[test]
    fn is_ignored_follows_the_rules_and_the_index() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        fs::write(repo.path().join(".gitignore"), "*.md\n").unwrap();
        fs::write(repo.path().join("TRACKED.md"), "x").unwrap();
        run_git(repo.path(), &["add", "-f", "TRACKED.md"]);
        assert!(is_ignored(repo.path(), "AGENTS.md").unwrap());
        assert!(!is_ignored(repo.path(), "TRACKED.md").unwrap());
        assert!(!is_ignored(repo.path(), "main.rs").unwrap());

        let outside = tempfile::tempdir().unwrap();
        assert!(is_ignored(outside.path(), "AGENTS.md").is_err());
    }

    /// The rules decide, read as git reads them: a later `!` rule, a rule anchored to its
    /// folder, a rule in `.git/info/exclude`, and a tracked file the rules match. A path that
    /// starts with `:` is a path, not pathspec magic. No repository is an error, not "none".
    #[test]
    fn ignored_by_rules_answers_as_git_reads_the_rules() {
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        let dir = repo.path();
        fs::create_dir(dir.join("app")).unwrap();
        fs::write(dir.join(".gitignore"), ".env*\n!.env.example\n/:x\n").unwrap();
        fs::write(dir.join("app/.gitignore"), "/anchored\n").unwrap();
        fs::write(dir.join(".git/info/exclude"), "excluded\n").unwrap();
        fs::write(dir.join(".env"), "A=1\n").unwrap();
        run_git(dir, &["add", "-f", ".env"]);
        let paths: Vec<Vec<u8>> = [
            ".env",
            ".env.example",
            "app/anchored",
            "app/x/anchored",
            "excluded",
            "main.rs",
            ":x",
            "x",
        ]
        .map(|p| p.as_bytes().to_vec())
        .to_vec();
        let ignored: Vec<String> = ignored_by_rules(dir, &paths)
            .unwrap()
            .into_iter()
            .map(|p| String::from_utf8(p).unwrap())
            .collect();
        assert_eq!(ignored, [".env", "app/anchored", "excluded", ":x"]);
        // Exit 1 is the answer "none of them".
        assert!(ignored_by_rules(dir, &[b"main.rs".to_vec()])
            .unwrap()
            .is_empty());

        let outside = tempfile::tempdir().unwrap();
        assert!(ignored_by_rules(outside.path(), &paths).is_err());
    }

    /// The index's paths below a directory, relative to it, raw bytes included. An untracked
    /// file is not listed, and no repository is an error, not an empty list. Linux only: APFS
    /// refuses a name that is not UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn tracked_lists_the_index_below_a_directory() {
        use std::os::unix::ffi::OsStrExt;
        let repo = tempfile::tempdir().unwrap();
        init_at(repo.path());
        let sub = repo.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join(".env.local"), "x").unwrap();
        fs::write(sub.join(std::ffi::OsStr::from_bytes(b".env.\xff")), "x").unwrap();
        fs::write(repo.path().join(".env.top"), "x").unwrap();
        run_git(repo.path(), &["add", "-A"]);
        fs::write(sub.join(".env"), "x").unwrap();

        let mut found = tracked(&sub, &[".env", ".env.*"]).unwrap();
        found.sort();
        assert_eq!(found, [b".env.local".to_vec(), b".env.\xff".to_vec()]);

        let outside = tempfile::tempdir().unwrap();
        assert!(tracked(outside.path(), &[".env"]).is_err());
    }

    /// Regression: a repository could commit the files of a bare one into a folder, and git run
    /// there took that folder as the repository: `ls-files` answered from its index, and git ran
    /// the command its `config` names in `core.fsmonitor` (reproduced with git 2.56.1). The
    /// work tree's own `.git` is still used from its root.
    #[test]
    fn a_bare_repository_planted_in_a_work_tree_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_at(root);
        fs::write(root.join("a"), "a").unwrap();
        run_git(root, &["add", "a"]);
        let app = root.join("app");
        for sub in ["objects", "refs"] {
            fs::create_dir_all(app.join(sub)).unwrap();
        }
        fs::write(app.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::copy(root.join(".git/index"), app.join("index")).unwrap();
        let marker = root.join("fsmonitor-ran");
        fs::write(
            app.join("config"),
            format!(
                "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\t\
                 fsmonitor = touch {}\n",
                marker.display()
            ),
        )
        .unwrap();

        let err = tracked(&app, &[":(glob)*"]).unwrap_err().to_string();
        assert!(err.contains("bare repository"), "{err}");
        assert!(!marker.exists(), "git ran the planted core.fsmonitor");
        assert_eq!(tracked(root, &[]).unwrap().len(), 1);
    }

    /// A history of `(commit, parents, held)`, children first; `-` is no file, `?` another kind.
    fn listed(commits: &[(&str, &[&str], &[&str])]) -> Vec<Revision<String>> {
        commits
            .iter()
            .map(|(commit, parents, held)| Revision {
                commit: commit.to_string(),
                parents: parents.iter().map(|p| p.to_string()).collect(),
                held: held
                    .iter()
                    .map(|held| match *held {
                        "-" => Held::Absent,
                        "?" => Held::Other,
                        version => Held::Version(version.to_string()),
                    })
                    .collect(),
            })
            .collect()
    }

    #[test]
    fn first_versions_are_the_ones_no_ancestor_held_a_file_before() {
        type Case<'a> = (
            &'a str,
            &'a [(&'a str, &'a [&'a str], &'a [&'a str])],
            &'a [&'a str],
        );
        let cases: &[Case] = &[
            ("no history", &[], &[]),
            (
                "replaced",
                &[("b", &["a"], &["B"]), ("a", &[], &["A"])],
                &["A"],
            ),
            (
                "removed, then written again",
                &[
                    ("c", &["b"], &["B"]),
                    ("b", &["a"], &["-"]),
                    ("a", &[], &["A"]),
                ],
                &["A"],
            ),
            (
                "a file that names nothing comes first",
                &[("b", &["a"], &["B"]), ("a", &[], &["?"])],
                &["B"],
            ),
            (
                "two lines that each began it",
                &[
                    ("m", &["b", "a"], &["B"]),
                    ("b", &[], &["B"]),
                    ("a", &[], &["A"]),
                ],
                &["A", "B"],
            ),
            (
                "moved here and replaced in one commit",
                &[("b", &["a"], &["B", "-"]), ("a", &[], &["-", "A"])],
                &["A"],
            ),
            (
                "moved here by a commit that stores a file that names nothing",
                &[("b", &["a"], &["?", "-"]), ("a", &[], &["-", "A"])],
                &["A"],
            ),
            (
                "moved here after it named nothing for a commit",
                &[
                    ("c", &["b"], &["B", "-"]),
                    ("b", &["a"], &["-", "?"]),
                    ("a", &[], &["-", "A"]),
                ],
                &["A"],
            ),
            (
                "removed while a file that names nothing is here",
                &[
                    ("c", &["b"], &["?", "-"]),
                    ("b", &["a"], &["?", "A"]),
                    ("a", &[], &["-", "A"]),
                ],
                &["A"],
            ),
            (
                "written while another stays",
                &[("b", &["a"], &["B", "A"]), ("a", &[], &["-", "A"])],
                &["B"],
            ),
            (
                "written after another was removed",
                &[
                    ("c", &["b"], &["B", "-"]),
                    ("b", &["a"], &["-", "-"]),
                    ("a", &[], &["-", "A"]),
                ],
                &["B"],
            ),
            (
                "another removed beside it later",
                &[
                    ("c", &["b"], &["B", "-"]),
                    ("b", &["a"], &["B", "A"]),
                    ("a", &[], &["-", "A"]),
                ],
                &["B"],
            ),
        ];
        for (name, commits, first) in cases {
            let found = first_versions(&listed(commits), &[0]);
            assert!(
                found.iter().map(String::as_str).eq(first.iter().copied()),
                "{name}: {found:?}"
            );
        }
    }
}
