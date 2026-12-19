//! Git is BitFort's anti-rollback witness, and nothing else.
//!
//! The roster *chain* lives in `chain.json` (see [`crate::chain`]), so verification never
//! reads Git history. What Git still provides, and no file in the working tree can, is an
//! append-only record an attacker cannot rewrite quietly: the highest `roster_version` ever
//! committed for a roster file. A reverted `keys.json` is rejected against that ceiling
//! (docs/SPEC.md §4.3).
//!
//! Fail model, and the reason it is spelled out: a ceiling that silently reads low is not a
//! weaker check, it is no check. So the three states are distinguished by
//! [`repo_state`] and never collapsed:
//!
//! - [`RepoState::Outside`]: no repository, or no commits yet. The ceiling is unavailable
//!   and the caller reports that (`--strict` refuses). A `.git` that git will not read is an
//!   error, never this state (see [`repo_root`]).
//! - [`RepoState::Shallow`]: a work tree whose history is truncated, the `actions/checkout`
//!   default. `git log` sees only the tip, so the ceiling would equal whatever version the
//!   tip happens to carry - including a version an attacker just committed. Treated as
//!   unavailable, not as zero.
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
    /// Not inside a git work tree, or the repository has no commits yet.
    Outside,
    /// A work tree with truncated history (`git clone --depth`), and its root. The ceiling is
    /// not trustworthy: `git log` sees only what the shallow boundary kept.
    Shallow { root: PathBuf },
    /// Full history, and the work-tree root. The ceiling is enforceable.
    Full { root: PathBuf },
}

/// Start a `git -C <repo_dir>` command with every `GIT_*` variable but [`KEPT_GIT_VARS`]
/// cleared and replace refs off.
fn git_command(repo_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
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

/// The work-tree root containing `dir` and whether its history is shallow, from one git call.
/// `None` when no folder in or above `dir` holds a `.git`, or when git is not installed. See
/// [`repo_root`] for where git is asked and for the errors.
fn locate(dir: &Path) -> Result<Option<(PathBuf, bool)>> {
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
            Err(Error::Git(format!(
                "git will not read the repository at {}: {why}",
                repo.join(".git").display()
            )))
        }
    }
}

/// The absolute path of the work-tree root containing `dir`, or `None` when no folder in or
/// above `dir` holds a `.git` or `git` is unavailable. Anti-rollback pathspecs are computed
/// relative to this root so `git log`/`git show` agree on the roster file (both must be
/// repo-root-relative), regardless of where `.bitfort/` sits under the repo.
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
    let Some((root, shallow)) = locate(dir)? else {
        return Ok(RepoState::Outside);
    };
    // A repo with no commits yet has no history to witness anything.
    let Some(head) = git(&root, &["rev-parse", "--verify", "--quiet", "HEAD"]) else {
        return Ok(RepoState::Outside);
    };
    if !head.status.success() {
        return Ok(RepoState::Outside);
    }
    if shallow {
        return Ok(RepoState::Shallow { root });
    }
    Ok(RepoState::Full { root })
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
    // the anti-rollback ceiling and on the merge inputs alike. It needs a path component with a
    // newline in it, which is legal on unix.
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
    let mut stdin = child.stdin.take().ok_or_else(|| pipe("stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| pipe("stdout"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| pipe("stderr"))?;

    // Write the specs and drain stderr from threads: git blocks once a pipe fills, and this
    // thread reads stdout. With a large history stdout fills before the specs are written, and
    // a single-threaded write-then-read deadlocks.
    let input = specs.join("\n") + "\n";
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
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
/// not line up with them, and a revision dropped here lowers the anti-rollback ceiling with no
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

/// The content of every committed revision of `rel_path` (relative to `repo_dir`) in the
/// history of HEAD and of the default branch, newest first. The caller has already established
/// [`RepoState::Full`], so every failure here is anomalous and is surfaced rather than degraded
/// to an empty history.
///
/// Two details are load-bearing:
///
/// - `--full-history`. Default history simplification drops the side of a merge whose copy of
///   the file was not kept, so an ordinary `git merge -s ours` could hide a committed roster
///   version entirely and let a downgrade pass.
/// - `./<rel_path>`. Git reads a leading `:` in a pathspec as magic. A repository whose path
///   starts with `:` would otherwise match nothing, exit 0, and report an empty history.
pub fn committed_blobs(repo_dir: &Path, rel_path: &str) -> Result<Vec<Vec<u8>>> {
    // Plumbing: `git log` reads the user's `log.*` settings, and `log.follow`, a common one,
    // ends the history at a rename - pushed commits that renamed a decoy onto the roster hid
    // every version before it.
    //
    // HEAD's history and the default branch's. HEAD alone let a branch forked before a member
    // was removed - a pull request checked out to review, say - pass with the older roster. All
    // refs would let a newer roster waiting on an unmerged branch block the default branch for
    // every clone that fetched it.
    let pathspec = format!("./{rel_path}");
    let mut args = vec!["rev-list", "--full-history", "HEAD"];
    let default = default_branch(repo_dir);
    args.extend(default);
    args.extend(["--", &pathspec]);
    let stdout = git_checked(repo_dir, &args, "git rev-list")?;
    let revisions: Vec<&str> = std::str::from_utf8(&stdout)
        .map_err(|_| Error::Git("git rev-list wrote something other than commit ids".into()))?
        .lines()
        .collect();
    let specs: Vec<String> = revisions
        .iter()
        .map(|rev| format!("{rev}:{rel_path}"))
        .collect();

    let mut blobs = Vec::new();
    let mut missing = Vec::new();
    let mut answered = revisions.iter();
    cat_file_each(repo_dir, &specs, |blob| {
        let rev = answered.next();
        match blob {
            Some(blob) => blobs.push(blob),
            None => missing.extend(rev),
        }
        Ok(())
    })?;

    // A revision where the path has no blob is normal history: the list also holds the commit
    // that *deleted* the roster (a `git rm`, rename, or directory restructure), and one that put
    // a submodule there. Skip those rather than failing: they stay in history for good, and
    // failing would wedge every command. But git also reports a blob missing when the tree names
    // a blob this clone does not have - a partial clone that could not fetch it - and skipping
    // that lowered the ceiling with no error. The tree entry tells them apart.
    for rev in missing {
        if tree_entry_type(repo_dir, rev, rel_path)?.as_deref() == Some("blob") {
            return Err(Error::Git(format!(
                "the roster committed at {rev} is not available in this clone, so the \
                 anti-rollback ceiling cannot be computed; fetch it (a partial clone needs its \
                 remote) or clone the repository in full"
            )));
        }
    }
    Ok(blobs)
}

/// The remote's default branch (`origin/HEAD`, which `git clone` sets), else a local `main`, else
/// a local `master` (git's own default name), whichever first names a commit.
fn default_branch(repo_dir: &Path) -> Option<&'static str> {
    [
        "refs/remotes/origin/HEAD",
        "refs/heads/main",
        "refs/heads/master",
    ]
    .into_iter()
    .find(|branch| {
        git(
            repo_dir,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{branch}^{{commit}}"),
            ],
        )
        .is_some_and(|out| out.status.success())
    })
}

/// The type of the entry `rev`'s tree holds at `rel_path` (`blob`, `tree`, or `commit` for a
/// submodule), or `None` when it holds nothing there. Reads trees only, so it works where the
/// blob is not available.
fn tree_entry_type(repo_dir: &Path, rev: &str, rel_path: &str) -> Result<Option<String>> {
    let pathspec = format!("./{rel_path}");
    let out = git_checked(
        repo_dir,
        &["ls-tree", "-z", rev, "--", &pathspec],
        "git ls-tree",
    )?;
    // Each record is `<mode> <type> <id>\t<path>`. The pathspec can match other names, so only
    // an exact path counts.
    Ok(out
        .split(|b| *b == 0)
        .filter_map(|record| {
            let tab = record.iter().position(|b| *b == b'\t')?;
            let (meta, path) = (&record[..tab], &record[tab + 1..]);
            let kind = std::str::from_utf8(meta).ok()?.split(' ').nth(1)?;
            (path == rel_path.as_bytes()).then(|| kind.to_string())
        })
        .next())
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
    // `<stage>:<path>` is index syntax, not a pathspec, so the `./` guard `committed_blobs`
    // needs does not apply - and would be read as part of the path here.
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
        // The empty tree's id depends on the repository's hash function, so git computes it.
        let id = git_checked(
            repo_dir,
            &["hash-object", "-t", "tree", "--stdin"],
            "git hash-object",
        )?;
        String::from_utf8_lossy(&id).trim().to_string()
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
        entries: parse_diff_index(&checked(&mut cmd, "git diff-index")?)?,
    })
}

/// Parse `git diff-index -z` output into each path and the object id staged for it, leaving out
/// submodules. A record is `:<old mode> <new mode> <old id> <new id> <status>` and the path,
/// each ended by a NUL. Anything else is an error: a record skipped here is a file not scanned.
fn parse_diff_index(raw: &[u8]) -> Result<Vec<(Vec<u8>, String)>> {
    const SUBMODULE: &str = "160000";
    let malformed = || Error::Git("git diff-index wrote a record this build cannot read".into());
    let mut fields = raw.split(|b| *b == 0);
    let mut entries = Vec::new();
    while let Some(meta) = fields.next() {
        if meta.is_empty() {
            // The NUL that ends the last record leaves one empty field.
            break;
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
            entries.push((path.to_vec(), new_id.to_string()));
        }
    }
    if fields.next().is_some() {
        return Err(malformed());
    }
    Ok(entries)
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

/// The files the index holds below `dir` that match `pathspecs`, each relative to `dir`, as
/// the raw bytes of its path. Errs outside a git work tree.
pub fn tracked(dir: &Path, pathspecs: &[&str]) -> Result<Vec<Vec<u8>>> {
    let mut args = vec!["ls-files", "-z", "--"];
    args.extend_from_slice(pathspecs);
    let out = git_checked(dir, &args, "git ls-files failed")?;
    Ok(out
        .split(|&b| b == 0)
        .filter(|path| !path.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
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
        assert_eq!(
            repo_state(&app).unwrap(),
            RepoState::Full { root: root.clone() }
        );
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
    fn repo_state_distinguishes_outside_full_and_shallow() {
        // Shallow is the `actions/checkout` default. `git log` there sees only the tip, so a
        // ceiling read from it equals whatever version the tip carries - including one an
        // attacker just committed. It must never be reported as enforceable.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(repo_state(dir.path()).unwrap(), RepoState::Outside);

        let src = dir.path().join("src");
        fs::create_dir(&src).unwrap();
        init_at(&src);
        assert_eq!(
            repo_state(&src).unwrap(),
            RepoState::Outside,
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
        // A short answer used to come back as a short list, and `committed_blobs` would then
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

    #[test]
    fn parse_diff_index_reads_records_and_leaves_out_submodules() {
        let raw = b":000000 100644 0000 aaaa A\0new.txt\0\
                    :160000 160000 bbbb cccc M\0vendor/lib\0\
                    :100644 100755 dddd eeee M\0run.sh\0";
        assert_eq!(
            parse_diff_index(raw).unwrap(),
            [
                (b"new.txt".to_vec(), "aaaa".to_string()),
                (b"run.sh".to_vec(), "eeee".to_string()),
            ]
        );
        assert!(parse_diff_index(b"").unwrap().is_empty());
    }

    #[test]
    fn parse_diff_index_refuses_what_it_cannot_read() {
        for raw in [
            &b":100644 100644 aaaa bbbb M\0"[..],
            b":100644 100644 aaaa M\0a.txt\0",
            b"100644 100644 aaaa bbbb M\0a.txt\0",
            b":100644 100644 aaaa bbbb M\0a.txt\0\0trailing",
        ] {
            assert!(parse_diff_index(raw).is_err(), "{raw:?}");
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
}
