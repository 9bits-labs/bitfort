//! The on-disk `.bitfort/` project: discovery, layout, and the load/save/verify
//! orchestration shared by every front end (docs/SPEC.md §4). This is where the
//! "verify the signed roster before re-encrypting" invariant lives, so no front end
//! can re-derive it differently.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::chain::Chain;
use crate::config::Config;
use crate::dotenv;
use crate::error::{Error, Result};
use crate::git;
use crate::identity::{DecryptionKey, Identity};
use crate::roster::Roster;
use crate::vault::Vault;

/// Whether Git could serve as the anti-rollback witness for a verification, and with what
/// ceiling. Verification itself never degrades - the chain is read from the working tree -
/// but this one check needs an append-only record, so its availability is reported rather
/// than silently folded into a zero (docs/SPEC.md §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackGuard {
    /// Enforced against `highest`, the greatest `roster_version` ever committed here.
    Enforced { highest: u64 },
    /// Not inside a git work tree, or the repository has no commits yet.
    NoRepository,
    /// Inside a full repository, but no committed revision of this `keys.json` counts toward
    /// a ceiling - it has never been committed, or every revision of it in history failed the
    /// parse, project/env, or maintainer-signature filters.
    ///
    /// Distinct from `Enforced { highest: 0 }`, which this used to report. Zero is not a
    /// ceiling: every roster starts at v1, so `>= 0` accepts anything and the check is off.
    /// Invariant 3 requires a witness that cannot run to be reported, never folded into a zero.
    Uncommitted,
    /// A shallow clone (`actions/checkout` defaults to `fetch-depth: 1`). History is
    /// truncated, so a ceiling read from it would equal whatever the tip carries.
    ShallowRepository,
}

impl RollbackGuard {
    /// Whether a downgrade would actually be caught here.
    pub fn is_enforced(&self) -> bool {
        matches!(self, Self::Enforced { .. })
    }

    /// Whether git can witness vault versions in this state. Where it cannot, there is nothing
    /// to ask, and the guard already reports that.
    pub(crate) fn can_witness_replays(&self) -> bool {
        matches!(self, Self::Enforced { .. } | Self::Uncommitted)
    }

    /// The version to reject below. Zero when no witness is available, which disables the
    /// comparison rather than pretending nothing was ever committed.
    fn ceiling(&self) -> u64 {
        match self {
            Self::Enforced { highest } => *highest,
            Self::NoRepository | Self::ShallowRepository | Self::Uncommitted => 0,
        }
    }

    /// Why rollback protection is unavailable and what fixes it, for the caller to surface.
    /// `None` when it is enforced.
    ///
    /// One method for both strings, because `status` prints them together - the first as the
    /// `rollback` line, the second as the next step - and two methods meant every new variant
    /// had to be answered twice, in two crates.
    pub fn unavailable(&self) -> Option<Unavailable> {
        let (why, fix) = match self {
            Self::Enforced { .. } => return None,
            Self::NoRepository => (
                "no committed history - rollback protection is not enforced here; \
                 commit .bitfort into a git repository",
                "not a git repository - `git init` and commit .bitfort so rollback protection \
                 is enforced",
            ),
            Self::ShallowRepository => (
                "shallow clone - rollback protection is not enforced here; \
                 fetch full history (actions/checkout: fetch-depth: 0)",
                "shallow clone - fetch full history (actions/checkout: fetch-depth: 0) so \
                 rollback protection is enforced",
            ),
            Self::Uncommitted => (
                "this roster has never been committed - rollback protection is not enforced \
                 here; commit .bitfort so history can witness its version",
                "this roster has never been committed - commit .bitfort so history can witness \
                 its version and rollback protection is enforced",
            ),
        };
        Some(Unavailable { why, fix })
    }

    /// Why rollback protection is unavailable, for a caller that only warns.
    pub fn warning(&self) -> Option<&'static str> {
        self.unavailable().map(|u| u.why)
    }
}

/// Why the anti-rollback witness could not run here, and the step that would fix it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable {
    /// One line of posture, for a status readout or a warning.
    pub why: &'static str,
    /// The action that turns the witness back on.
    pub fix: &'static str,
}

/// A verified roster, the verified chain behind it, and the state of the anti-rollback
/// witness that checked them.
///
/// The chain travels with the roster because a vault read needs both: the payload is
/// authenticated against the roster it names, which is a chain link whenever the vault
/// predates the current `keys.json` (see [`Vault::decrypt`]). Carrying it here rather than
/// re-reading `chain.json` at the point of use is what keeps the file from being read a
/// second, unverified time.
#[derive(Debug, Clone)]
pub struct Verified {
    pub roster: Roster,
    pub chain: Chain,
    pub guard: RollbackGuard,
    /// The vault's path relative to the git root as the index spells it, found while the case
    /// spelling was checked. `None` outside a repository or where nothing is tracked yet.
    pub(crate) vault_rel: Option<String>,
}

/// The `.bitfort` directory name, found by walking up from the working directory.
pub const DIR_NAME: &str = ".bitfort";
const ENVIRONMENTS: &str = "environments";
const CONFIG_FILE: &str = "config.toml";
const ROSTER_FILE: &str = "keys.json";
const CHAIN_FILE: &str = "chain.json";
const VAULT_FILE: &str = "vault.enc";
const SCAN_IGNORE_FILE: &str = "scan-ignore";

/// The instructions `init` gives coding agents, between two markers so a later command can
/// find the block and replace it (docs/SPEC.md §7.2).
const AGENT_BLOCK_START: &str = "<!-- bitfort:start -->";
const AGENT_BLOCK_END: &str = "<!-- bitfort:end -->";
const AGENT_BLOCK: &str = "\
<!-- bitfort:start -->
## Secrets (BitFort)

This project keeps its secrets encrypted in `.bitfort/`.
There is no `.env` file to read, and you must not create one.

- Run a command that needs secrets through BitFort:
  `bitfort run -- npm test`. Add `--redact` when you read
  the output; each value then shows as `[REDACTED:KEY]`.
- `bitfort list` shows the secret names. Do not print a
  value (`bitfort get`, `bitfort export`) unless the
  user asks for it.
- Never write a secret value into a file, a commit or a
  log. To add or change a secret, ask the user to run
  `bitfort set KEY`.
- Before a commit, `bitfort scan --staged` finds a
  secret value in the staged files.
<!-- bitfort:end -->
";

/// A plaintext dotenv file in the project root, as [`Project::dotenv_files`] lists it.
#[derive(Debug)]
pub struct DotenvFile {
    pub path: PathBuf,
    /// Whether git tracks the file, so that its content is in history.
    pub tracked: bool,
    /// Whether the name is a template's, such as `.env.example` ([`dotenv::is_template`]).
    pub template: bool,
}

/// What [`Project::write_agent_instructions`] did to one file.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentFile {
    /// The file did not exist; it now holds the block alone.
    Created(PathBuf),
    /// The block was added to the file, or replaced the one it held.
    Updated(PathBuf),
    /// The file already held this block.
    Unchanged(PathBuf),
    /// The file was left alone, for the reason given.
    Skipped(PathBuf, &'static str),
}

/// A file written to a staging path and fsynced, waiting for the `rename` that publishes it.
///
/// Splitting the write from the rename is what lets several files land together. Everything
/// slow and fallible - encryption, serialization, the write, the fsync - happens while every
/// target still holds its old bytes, so the window a crash can land in shrinks to consecutive
/// `rename` calls (see [`Project::commit_amendment`]). Dropped without [`Staged::publish`],
/// it removes its staging file, so a failure part-way through leaves no debris and no target
/// half-updated.
struct Staged {
    tmp: PathBuf,
    target: PathBuf,
}

impl Staged {
    /// Write `contents` to `target`'s staging path and fsync them, at the process umask's
    /// permissions.
    fn write(target: &Path, contents: &[u8], seq: u64) -> Result<Self> {
        let tmp = staging_path(target, seq);
        // `create_new`, not `create`: the staging name is predictable, and `create` follows a
        // symlink, so anyone able to write into `.bitfort/` could pre-plant a link and have a
        // vault or roster write land outside the project.
        let mut options = std::fs::File::options();
        options.write(true).create_new(true);
        let mut f = options
            .open(&tmp)
            .map_err(|e| Error::file("create", &tmp, e))?;
        // Constructed only once the file exists, so a `Staged` never owns - and never deletes -
        // a path this process did not create.
        let staged = Self {
            tmp,
            target: target.to_path_buf(),
        };
        f.write_all(contents)
            .and_then(|()| f.sync_all())
            .map_err(|e| Error::file("write", &staged.tmp, e))?;
        Ok(staged)
    }

    /// Rename the staged file over its target. A reader sees either the old bytes or the
    /// complete new ones, never a truncated file.
    fn publish(self) -> Result<()> {
        std::fs::rename(&self.tmp, &self.target)
            .map_err(|e| Error::file("replace", &self.target, e))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // A no-op after `publish` moved the file away; the point is the error paths.
        let _ = std::fs::remove_file(&self.tmp);
    }
}

/// The next staging sequence number. The temp name carries the pid plus this process-wide
/// counter, so two concurrent writers - across processes (distinct pids) or within one
/// (distinct counter values) - never clobber each other's staging file.
fn next_seq() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Persist a rename: fsync `dir` so the new link survives power loss, not just a process
/// crash. Best-effort - a platform that can't open a directory as a file (Windows) skips it.
fn sync_dir(dir: &Path) {
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
}

/// What [`read_agent_file`] found: the text, `None` when there is no file, or the reason the
/// file is left alone.
type AgentRead = std::result::Result<Option<String>, &'static str>;

/// Read the file at `path` for [`put_agent_block`], through a link. Anything but a regular
/// file is refused before it is opened: a FIFO would wait for a writer, and a device such as
/// `/dev/zero` would never end. A link to a missing file reads as no file.
fn read_agent_file(path: &Path) -> AgentRead {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("it could not be read"),
        Ok(meta) if !meta.is_file() => Err("it is not a regular file"),
        Ok(_) => match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Err("it is not UTF-8 text"),
            Err(_) => Err("it could not be read"),
        },
    }
}

/// Put [`AGENT_BLOCK`] into the file at `path`, creating the file when it is missing. `read`
/// gives what [`read_agent_file`] finds there; a link is refused before it runs.
fn put_agent_block(path: &Path, read: impl FnOnce() -> AgentRead) -> AgentFile {
    let skipped = |why| AgentFile::Skipped(path.to_path_buf(), why);
    if path.is_symlink() {
        return skipped("it is a link");
    }
    let existing = match read() {
        Ok(existing) => existing,
        Err(why) => return skipped(why),
    };
    let text = existing.as_deref().unwrap_or("");
    let updated = match text.find(AGENT_BLOCK_START) {
        Some(start) => {
            // With no end marker, where the block ends is unknown. An added block would give
            // the start marker an end, and the next replace would delete the text between.
            let Some(len) = text[start..].find(AGENT_BLOCK_END) else {
                return skipped("it has a start marker and no end marker");
            };
            let end = start + len + AGENT_BLOCK_END.len();
            let end = end + usize::from(text[end..].starts_with('\n'));
            format!("{}{AGENT_BLOCK}{}", &text[..start], &text[end..])
        }
        None if text.is_empty() => AGENT_BLOCK.to_string(),
        None => {
            let gap = if text.ends_with('\n') { "\n" } else { "\n\n" };
            format!("{text}{gap}{AGENT_BLOCK}")
        }
    };
    if updated == text {
        return AgentFile::Unchanged(path.to_path_buf());
    }
    match write_atomic(path, updated.as_bytes()) {
        Ok(()) if existing.is_none() => AgentFile::Created(path.to_path_buf()),
        Ok(()) => AgentFile::Updated(path.to_path_buf()),
        Err(_) => skipped("it could not be written"),
    }
}

/// Write `contents` to `path` atomically: stage them, then `rename` over the target.
fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    write_atomic_seq(path, contents, next_seq())
}

/// The staging file [`write_atomic`] writes through for `path` at `seq`.
fn staging_path(path: &Path, seq: u64) -> PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp{}.{seq}", std::process::id()));
    PathBuf::from(tmp)
}

/// [`write_atomic`] with the sequence number supplied, so a test can pin the staging name.
fn write_atomic_seq(path: &Path, contents: &[u8], seq: u64) -> Result<()> {
    Staged::write(path, contents, seq)?.publish()?;
    if let Some(dir) = path.parent() {
        sync_dir(dir);
    }
    Ok(())
}

/// Serialize as pretty JSON with a trailing newline - the on-disk form of every JSON file
/// this crate writes, so `keys.json` and `chain.json` cannot drift apart in layout.
fn pretty_json<T: serde::Serialize>(value: &T) -> Result<String> {
    let mut json = serde_json::to_string_pretty(value).map_err(Error::serde)?;
    json.push('\n');
    Ok(json)
}

/// Sign `vault` as `identity`, encrypt it to every recipient in `roster`, and return the
/// armored document - refusing first a variable that decides how a process runs
/// ([`vault::is_process_control_key`]).
///
/// Every command that writes a vault comes through here - `set`, `unset`, `import`,
/// `resolve`, `rotate` and the membership commands - so the rule holds once instead of at
/// each of them, and none can be forgotten. It sits on the write side rather than in
/// [`Vault::decrypt`] on purpose: a vault that already holds such a name must stay readable,
/// or `list` and `status` cannot show the user what to remove. `run` and `export` apply the
/// same rule at the other boundary, where vault contents become a process environment
/// (docs/SPEC.md §7).
///
/// [`vault::is_process_control_key`]: crate::vault::is_process_control_key
fn vault_bytes(vault: &Vault, roster: &Roster, identity: &Identity) -> Result<String> {
    // Only a name this write would *introduce*. A vault that already held one has to be
    // writable, or `unset` cannot remove it - and with two present, each removal was refused
    // because of the other, wedging the vault for good.
    if let Some(key) = vault.introduced_process_control_key() {
        return Err(Error::VaultContent(format!(
            "`{key}` controls how a process runs, not what it reads, so it cannot be \
             written to a vault. Set it in the environment you launch bitfort from."
        )));
    }
    vault.encrypt(roster, identity)
}

/// Decrypt and authenticate one index stage. `what` names it in an error ("our side of").
fn decrypt_stage(
    blob: Vec<u8>,
    what: &str,
    key: &impl AsRef<DecryptionKey>,
    verified: &Verified,
    env: &str,
    rel: &str,
) -> Result<Box<Vault>> {
    let armored = String::from_utf8(blob)
        .map_err(|_| Error::Project(format!("the {what} {rel} is not text")))?;
    Vault::decrypt(&armored, key, &verified.roster, &verified.chain, env)
        .map(Box::new)
        .map_err(|e| Error::Project(format!("the {what} {rel}: {e}")))
}

/// The path the index tracks that `lexical` names under pathspec `magic`, as git spells it.
fn tracked_as(root: &Path, magic: &str, lexical: &str) -> Result<Option<String>> {
    git::tracked(root, &[&format!(":({magic})./{lexical}")])?
        .into_iter()
        .next()
        .map(|path| {
            String::from_utf8(path).map_err(|_| {
                Error::Git("git tracks the vault under a path that is not UTF-8".into())
            })
        })
        .transpose()
}

/// Authenticate index stage 1 for [`Project::load_vault_conflict`].
fn merge_base(
    blob: Option<Vec<u8>>,
    key: &impl AsRef<DecryptionKey>,
    verified: &Verified,
    env: &str,
    rel: &str,
) -> Result<MergeBase> {
    let Some(blob) = blob else {
        return Ok(MergeBase::Absent);
    };
    let armored = String::from_utf8(blob)
        .map_err(|_| Error::Project(format!("the common ancestor of {rel} is not text")))?;

    match Vault::decrypt(&armored, key, &verified.roster, &verified.chain, env) {
        Ok(vault) => Ok(MergeBase::Found(Box::new(vault))),
        // Readable-but-unusable ancestors, and each says something about the past rather than
        // about this merge. `NotARecipient` and `NotAddressed`: written before this identity
        // had a seat here; the second when the current roster lists it. `VaultContent`: an
        // authentic writer put a name in it that today's rules reject, which an old enough
        // vault can carry. None is evidence of tampering, so none may stop the merge - the
        // caller degrades instead.
        Err(e @ (Error::NotARecipient | Error::NotAddressed(_) | Error::VaultContent(_))) => {
            Ok(MergeBase::Unusable(e.to_string()))
        }
        // Everything else - a bad signature, a signer outside the roster, another project or
        // environment - is tampering with the file the merge is arbitrated against, and is
        // refused exactly as it is on any other read path.
        Err(e) => Err(e),
    }
}

/// Relativize `target` against the git work-tree `root` (already canonicalized by the
/// caller), returning the `/`-joined repo-root-relative pathspec that `git rev-list`/
/// `cat-file`/`commit` all expect. Callers are confirmed inside a repo, so a `target` outside
/// `root` is anomalous and fails closed with an error rather than silently disabling the
/// git-backed check.
///
/// **Lexical, never through a symlink.** Every `target` is built from the project root, which
/// `discover` and `init` canonicalized, so it already shares `root`'s form. Git tracks a symlink
/// as its own path, and the history that matters is the history of the path bitfort reads:
/// resolving the link sent the anti-rollback lookup to wherever it led. A pushed commit that
/// put the v1 roster at `old.json` and made `keys.json` a link to it - or made the environment
/// directory a link, or renamed `keys.json` by case on a case-insensitive disk - read a history
/// holding only v1, and a removed member's roster passed as enforced.
///
/// A component that is not UTF-8 fails the same way. Dropping it would build a pathspec for a
/// different file, and `git log` over a path nothing was ever committed at returns no
/// revisions: for the anti-rollback ceiling that reads as version zero, which is the silent
/// zero invariant 3 forbids.
fn relativize_under_root(root: &Path, target: &Path) -> Result<String> {
    let rel = target.strip_prefix(root).map_err(|_| {
        Error::Git(format!(
            "{} is not under the git root {}",
            target.display(),
            root.display()
        ))
    })?;
    let parts = rel
        .components()
        .map(|c| {
            c.as_os_str().to_str().map(str::to_owned).ok_or_else(|| {
                Error::Git(format!(
                    "{} has a path component that is not UTF-8, so it cannot be used as a git \
                     pathspec",
                    target.display()
                ))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(parts.join("/"))
}

/// What [`Project::install_pre_commit_hook`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum HookInstall {
    /// It wrote the hook at this path.
    Installed(PathBuf),
    /// The hook at this path is already the one it writes.
    AlreadyInstalled(PathBuf),
    /// The hook at this path carries the marker, so an earlier install wrote it, but its text
    /// differs: another command, or an edit. Nothing was written.
    Outdated(PathBuf),
    /// Another hook is at this path. Nothing was written.
    Occupied(PathBuf),
    /// `core.hooksPath` is set to this value, so git runs no hook from `.git/hooks`. Nothing
    /// was written.
    HooksPathSet(String),
}

/// What [`Project::load_vault_conflict`] found in git's index for a conflicted vault.
///
/// Every variant is a state git itself reports, so the front end never has to guess one from
/// the contents of the working-tree file (docs/SPEC.md §4.5).
#[derive(Debug)]
pub enum VaultConflict {
    /// The project is not inside a git work tree, so there is no index to read a merge from.
    NoRepository,
    /// Git holds no unmerged entry for the vault, so there is no merge to resolve. The path
    /// was `git add`ed, the merge was committed, or the markers in the file never came from a
    /// merge at all.
    None,
    /// Two versions to merge, each authenticated. Boxed because a `Vault` dwarfs the rest.
    Sides {
        /// Stage 1, or [`MergeBase::Absent`] for an add/add conflict.
        base: MergeBase,
        ours: Box<Vault>,
        theirs: Box<Vault>,
        /// The commit that replaced the version each side repeats, when it repeats one (see
        /// [`Project::vault_replaced_by`]).
        ours_replaced_by: Option<git::Replacement>,
        theirs_replaced_by: Option<git::Replacement>,
    },
    /// Git has an unmerged entry, but not two versions to merge - one or both branches
    /// deleted `vault.enc`, or only one branch ever had it. The three flags say exactly what
    /// the index holds, because the resolution differs per shape and only the user can pick
    /// it: whether the environment still exists is not a question the merge can answer.
    ///
    /// The five reachable shapes, as `(ancestor, ours, theirs)`:
    /// `(true, true, false)` and `(true, false, true)` - one branch deleted it;
    /// `(true, false, false)` - both did, which a rename on both branches also produces;
    /// `(false, true, false)` and `(false, false, true)` - one branch added it and the other
    /// never had it.
    Incomplete {
        ancestor: bool,
        ours: bool,
        theirs: bool,
    },
}

/// The common ancestor of a conflicted vault, or why there is none to merge against.
///
/// Three states rather than an `Option`, because "no ancestor exists" and "an ancestor exists
/// that this identity cannot use" call for different words from the front end, and because a
/// merge without one is a two-way merge (see [`crate::resolve::merge_vars`]).
#[derive(Debug)]
pub enum MergeBase {
    /// An add/add conflict: the merge base commit does not hold the vault, so git has no
    /// ancestor version. A degraded merge, not a safe one - see [`VaultConflict`] and
    /// [`git::unmerged_stages`] for why that shape does not mean the file is new.
    Absent,
    /// Read, but not usable by this identity, carrying the reason for the caller's message.
    Unusable(String),
    Found(Box<Vault>),
}

/// A located BitFort project. `root` is the directory that *contains* `.bitfort/`
/// (typically the repo root), so `run` finds the vault from any subdirectory.
#[derive(Debug, Clone)]
pub struct Project {
    root: PathBuf,
}

impl Project {
    /// Walk up from `start` until a directory containing `.bitfort/` is found.
    pub fn discover(start: &Path) -> Result<Self> {
        let start = start
            .canonicalize()
            .map_err(|e| Error::file("resolve", start, e))?;
        for dir in start.ancestors() {
            if dir.join(DIR_NAME).is_dir() {
                return Ok(Self {
                    root: dir.to_path_buf(),
                });
            }
        }
        Err(Error::Project(format!(
            "no {DIR_NAME}/ found in {} or any parent directory",
            start.display()
        )))
    }

    /// Create the `.bitfort/` skeleton for a brand-new project and return the handle.
    /// Refuses to clobber an existing project.
    pub fn init(root: impl Into<PathBuf>, config: &Config) -> Result<Self> {
        let root = root.into();
        let bitfort = root.join(DIR_NAME);
        if bitfort.exists() {
            return Err(Error::Project(format!(
                "{} already exists; refusing to re-initialize",
                bitfort.display()
            )));
        }
        // Canonicalize like `discover` does, so a handle from `init()` relativizes paths
        // against git's canonical toplevel identically (keeps anti-rollback consistent if
        // a caller reuses the init-time handle instead of re-discovering).
        let root = root.canonicalize().unwrap_or(root);
        let project = Self { root };
        // First, because it is the step that can fail on a file the user already had: it
        // refuses a `.gitignore` it cannot read as UTF-8, which one Latin-1 comment is enough
        // to cause. It is also idempotent, so a later failure leaves nothing to undo.
        project.ensure_dotenv_gitignored()?;

        // Everything after this creates `.bitfort/`, and a half-made one is worse than none:
        // the guard above then refuses every retry with "already exists", and nothing tells
        // the user to delete it. So it is removed on any failure here.
        let build = || -> Result<()> {
            let dir = project.bitfort_dir().join(ENVIRONMENTS);
            std::fs::create_dir_all(&dir).map_err(|e| Error::file("create", &dir, e))?;
            project.save_config(config)
        };
        if let Err(e) = build() {
            let _ = std::fs::remove_dir_all(project.root.join(DIR_NAME));
            return Err(e);
        }
        Ok(project)
    }

    /// Ensure the repo-root `.gitignore` ignores `.env*`, so a plaintext dotenv file cannot
    /// be committed (docs/SPEC.md §6). A protective invariant of project creation, so it
    /// travels with `init` for every front end rather than living in one binary. Idempotent.
    fn ensure_dotenv_gitignored(&self) -> Result<()> {
        let path = self.root.join(".gitignore");
        // Only a genuinely absent file may start from empty. Any other read failure - a
        // `.gitignore` that is not valid UTF-8, or one this process cannot read - used to
        // become "" through `unwrap_or_default`, and the rewrite below then replaced the
        // user's whole ignore list with a single `.env*` line.
        let existing = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(Error::Project(format!(
                    "cannot read {}: {e}. Refusing to rewrite it; add `.env*` by hand.",
                    path.display()
                )))
            }
        };
        if Self::ignores_dotenv(&existing) {
            return Ok(());
        }
        let mut content = existing;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(".env*\n");
        // Atomic write: a crash mid-write must not truncate `.gitignore` and drop the
        // `.env*` rule, which would silently let a plaintext dotenv become committable
        // (invariant 1 / docs/SPEC.md §6).
        write_atomic(&path, content.as_bytes())
    }

    /// Put the BitFort block into the files coding agents read at the project root:
    /// `AGENTS.md`, created when it is missing, and an existing `CLAUDE.md` that does not import
    /// `AGENTS.md` (Claude Code reads `CLAUDE.md`). A `CLAUDE.md` is never created.
    ///
    /// A file that holds the block already gets the block replaced, between its markers, and a
    /// file that does not gets it after a blank line. A file with a start marker and no end
    /// marker is left alone. So is a link: the atomic write would replace a `CLAUDE.md` that
    /// links to `AGENTS.md` with a copy. So is a file that is not a regular file or not UTF-8.
    /// A file is read through a link, so a `CLAUDE.md` that links to a file that imports
    /// `AGENTS.md` needs nothing. Nothing here fails `init`.
    pub fn write_agent_instructions(&self) -> Vec<AgentFile> {
        let agents = self.root.join("AGENTS.md");
        let claude = self.root.join("CLAUDE.md");
        let mut done = vec![put_agent_block(&agents, || read_agent_file(&agents))];
        // A `CLAUDE.md` that is a link to `AGENTS.md` shows the block already. An `AGENTS.md`
        // that is a link to `CLAUDE.md` was left alone, so there `CLAUDE.md` needs the block.
        if claude.is_symlink()
            && matches!(
                (claude.canonicalize(), agents.canonicalize()),
                (Ok(a), Ok(b)) if a == b
            )
        {
            return done;
        }
        match read_agent_file(&claude) {
            Ok(None) => {}
            // `@AGENTS.md` on a line of its own: Claude Code reads the block there already.
            Ok(Some(text))
                if text
                    .lines()
                    .any(|line| matches!(line.trim(), "@AGENTS.md" | "@./AGENTS.md")) => {}
            read => done.push(put_agent_block(&claude, || read)),
        }
        done
    }

    /// Whether the repo-root `.gitignore` already ignores `.env*` - the read-only
    /// counterpart to [`Self::ensure_dotenv_gitignored`], used by `status` reporting
    /// (invariant 1: a plaintext dotenv must stay uncommittable).
    pub fn is_dotenv_gitignored(&self) -> bool {
        std::fs::read_to_string(self.root.join(".gitignore"))
            .map(|c| Self::ignores_dotenv(&c))
            .unwrap_or(false)
    }

    fn ignores_dotenv(gitignore: &str) -> bool {
        gitignore.lines().any(|l| l.trim() == ".env*")
    }

    /// The plaintext dotenv files in the project root, `.env` and each `.env.<name>`, sorted,
    /// for `status` to check. A link counts by what it points to: one to nothing is left out,
    /// and one whose target cannot be examined is kept, for the read to report. Anything else
    /// that is not a regular file is left out: reading a FIFO or a device would never end.
    pub fn dotenv_files(&self) -> Result<Vec<DotenvFile>> {
        let mut paths = Vec::new();
        for entry in
            std::fs::read_dir(&self.root).map_err(|e| Error::file("read", &self.root, e))?
        {
            let path = entry
                .map_err(|e| Error::file("read", &self.root, e))?
                .path();
            let name = path.file_name().unwrap_or_default().as_encoded_bytes();
            if !(name == b".env" || name.starts_with(b".env.")) {
                continue;
            }
            let keep = match path.metadata() {
                Ok(meta) => meta.is_file(),
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            };
            if keep {
                paths.push(path);
            }
        }
        paths.sort();
        // One git call for every file, compared by the bytes of the name, so a name that is not
        // UTF-8 needs no pathspec. Outside a git work tree nothing is tracked.
        let tracked = if paths.is_empty() || !self.in_git_work_tree() {
            Vec::new()
        } else {
            git::tracked(&self.root, &[".env", ".env.*"])?
        };
        Ok(paths
            .into_iter()
            .map(|path| {
                let name = path.file_name().unwrap_or_default().as_encoded_bytes();
                DotenvFile {
                    tracked: tracked.iter().any(|t| t == name),
                    template: dotenv::is_template(name),
                    path,
                }
            })
            .collect())
    }

    /// The directory containing `.bitfort/`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn bitfort_dir(&self) -> PathBuf {
        self.root.join(DIR_NAME)
    }

    fn config_path(&self) -> PathBuf {
        self.bitfort_dir().join(CONFIG_FILE)
    }

    /// The directory holding one environment's roster and vault.
    pub fn env_dir(&self, env: &str) -> PathBuf {
        self.bitfort_dir().join(ENVIRONMENTS).join(env)
    }

    /// Path to an environment's signed roster (`keys.json`).
    pub fn roster_path(&self, env: &str) -> PathBuf {
        self.env_dir(env).join(ROSTER_FILE)
    }

    /// Path to an environment's roster chain (`chain.json`) - every predecessor of the
    /// current `keys.json` (docs/SPEC.md §4.3).
    pub fn chain_path(&self, env: &str) -> PathBuf {
        self.env_dir(env).join(CHAIN_FILE)
    }

    /// Path to an environment's encrypted vault (`vault.enc`).
    pub fn vault_path(&self, env: &str) -> PathBuf {
        self.env_dir(env).join(VAULT_FILE)
    }

    /// Load an environment's roster chain. An absent file is an empty chain, which is the
    /// correct state for an environment still at roster v1; [`Chain::verify`] rejects an
    /// empty chain for any higher version, so this cannot be used to skip the walk.
    pub fn load_chain(&self, env: &str) -> Result<Chain> {
        let path = self.chain_path(env);
        match std::fs::read(&path) {
            Ok(bytes) => Chain::from_json(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Chain::new()),
            Err(e) => Err(Error::file("read", &path, e)),
        }
    }

    /// Write an environment's roster chain as pretty JSON (stable, diff-friendly).
    pub fn save_chain(&self, env: &str, chain: &Chain) -> Result<()> {
        self.create_env_dir(env)?;
        write_atomic(&self.chain_path(env), pretty_json(chain)?.as_bytes())
    }

    /// Create an environment's directory, and its parents, if they do not exist.
    fn create_env_dir(&self, env: &str) -> Result<()> {
        let dir = self.env_dir(env);
        std::fs::create_dir_all(&dir).map_err(|e| Error::file("create", &dir, e))
    }

    /// The chain with `superseded` recorded as a predecessor, or `None` when it is already
    /// the tail - which is what re-running an interrupted amendment finds.
    fn amended_chain(&self, env: &str, superseded: &Roster) -> Result<Option<Chain>> {
        let mut chain = self.load_chain(env)?;
        let tail = chain.rosters.last().map(|r| r.digest()).transpose()?;
        if tail == Some(superseded.digest()?) {
            return Ok(None);
        }
        chain.append(superseded.clone())?;
        Ok(Some(chain))
    }

    /// Persist a roster amendment together with the vault re-encrypted to it: `chain.json`,
    /// `keys.json` and `vault.enc` in one staged write. `vault` must have been decrypted
    /// against `superseded` and `identity` must be a member of `next`, which signs it.
    ///
    /// All three files are written to staging paths and fsynced before any of them is
    /// published, so everything that can fail - the encryption, the serialization, a full
    /// disk, a pre-planted staging symlink - fails with every target still untouched. What is
    /// left between them is three `rename` calls.
    ///
    /// They are published chain, roster, vault, and that order decides what a crash inside
    /// that window leaves behind. It is the same answer for an addition and for a removal:
    ///
    /// - After the chain: a redundant tail holding the roster still in `keys.json`, which
    ///   [`Chain::verify`] ignores.
    /// - After the roster: `keys.json` at the new version with a vault still written for the
    ///   old one - [`Drift::Behind`](crate::vault::Drift::Behind). Every read refuses it and
    ///   names `bitfort rotate`, which re-encrypts and re-signs the vault against the roster
    ///   on disk and so completes the change, in either direction.
    ///
    /// Vault-first would leave the opposite state, which is worse both ways: on an addition
    /// the vault is readable by a key no signed roster lists, a silent grant; on a removal
    /// reads continue against a `keys.json` that still lists the member being removed, and the
    /// repair - re-running the membership change - cannot be checked to be the *same* one, so
    /// removing anybody else silently undoes it.
    pub fn commit_amendment(
        &self,
        env: &str,
        superseded: &Roster,
        next: &Roster,
        vault: &Vault,
        identity: &Identity,
    ) -> Result<()> {
        self.create_env_dir(env)?;
        let armored = vault_bytes(vault, next, identity)?;

        let mut staged = Vec::with_capacity(3);
        if let Some(chain) = self.amended_chain(env, superseded)? {
            staged.push(Staged::write(
                &self.chain_path(env),
                pretty_json(&chain)?.as_bytes(),
                next_seq(),
            )?);
        }
        staged.push(Staged::write(
            &self.roster_path(env),
            pretty_json(next)?.as_bytes(),
            next_seq(),
        )?);
        staged.push(Staged::write(
            &self.vault_path(env),
            armored.as_bytes(),
            next_seq(),
        )?);

        // The directory is fsynced whatever the loop does: a rename that already landed has to
        // be durable even if a later one fails, or a partial publish could move back toward the
        // old files on power loss.
        let published = staged.into_iter().try_for_each(Staged::publish);
        sync_dir(&self.env_dir(env));
        published
    }

    /// Whether this environment already has files on disk, whatever `config.toml` says.
    /// `env add` and `init` consult this: the config list alone is not the truth, and a
    /// merge that drops an entry would otherwise let a fresh v1 roster overwrite a live
    /// environment and wedge it against its own committed history.
    pub fn environment_exists(&self, env: &str) -> bool {
        self.roster_path(env).exists()
            || self.vault_path(env).exists()
            || self.chain_path(env).exists()
    }

    /// Every environment with files on disk, sorted, whatever `config.toml` lists. A plain
    /// file in `environments/` is skipped. A directory whose name is not an environment name
    /// is an error: renaming a directory must not take an environment out of a check that
    /// walks this list.
    pub fn environments_on_disk(&self) -> Result<Vec<String>> {
        let dir = self.bitfort_dir().join(ENVIRONMENTS);
        let entries = std::fs::read_dir(&dir).map_err(|e| Error::file("read", &dir, e))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| Error::file("read", &dir, e))?;
            if !entry.path().is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name = name
                .to_str()
                .filter(|n| crate::config::is_valid_env_name(n))
                .ok_or_else(|| {
                    Error::Project(format!(
                        "{} is not an environment name; rename or remove it",
                        dotenv::quoted_path(&entry.path())
                    ))
                })?;
            if self.environment_exists(name) {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Load and parse `config.toml`.
    pub fn load_config(&self) -> Result<Config> {
        let path = self.config_path();
        let text = std::fs::read_to_string(&path).map_err(|e| Error::file("read", &path, e))?;
        Config::from_toml(&text)
    }

    /// Write `config.toml` atomically, so a crash mid-write can't leave a truncated config
    /// that would make the project unopenable.
    pub fn save_config(&self, config: &Config) -> Result<()> {
        write_atomic(&self.config_path(), config.to_toml()?.as_bytes())
    }

    /// Resolve the target environment: an explicit `--env`, else the config default.
    /// Rejects an environment not declared in `config.toml`.
    pub fn resolve_env(&self, requested: Option<&str>, config: &Config) -> Result<String> {
        let env = requested.unwrap_or(&config.default_env);
        if !config.has_env(env) {
            return Err(Error::Project(format!(
                "unknown environment '{env}'; known: {}",
                config.environments.join(", ")
            )));
        }
        Ok(env.to_string())
    }

    /// Load and parse an environment's roster.
    pub fn load_roster(&self, env: &str) -> Result<Roster> {
        let path = self.roster_path(env);
        let bytes = std::fs::read(&path).map_err(|e| Error::file("read", &path, e))?;
        Roster::from_json(&bytes)
    }

    /// Write an environment's roster as pretty JSON (stable, diff-friendly).
    pub fn save_roster(&self, env: &str, roster: &Roster) -> Result<()> {
        self.create_env_dir(env)?;
        write_atomic(&self.roster_path(env), pretty_json(roster)?.as_bytes())
    }

    /// Decrypt an environment's vault with `identity` and authenticate it against
    /// `verified`, the result of [`Self::verify_roster`].
    ///
    /// The verification result is not optional on any path, reads included: the vault carries
    /// a signature over its own payload, and checking it needs the set of keys allowed to have
    /// written one - the current roster, or the chain link the payload names. See
    /// [`Vault::decrypt`] for what that check refuses.
    pub fn load_vault(
        &self,
        env: &str,
        key: &impl AsRef<DecryptionKey>,
        verified: &Verified,
    ) -> Result<Vault> {
        let path = self.vault_path(env);
        // Name the file: a bare `No such file or directory` from `set`/`rotate`/`import`
        // gives the user nothing to act on.
        let armored = std::fs::read_to_string(&path).map_err(|e| Error::file("read", &path, e))?;
        Vault::decrypt(&armored, key, &verified.roster, &verified.chain, env)
    }

    /// When `vault`, read from this environment's `vault.enc`, repeats a version that a later
    /// commit in HEAD's history replaced, that commit: one that holds the version to restore,
    /// or else the one that removed the file (see [`git::replaced_by`]).
    ///
    /// Anyone who can commit can put an older `vault.enc` back. Its signature is authentic and
    /// its roster version can be the current one, so neither the payload check nor the drift
    /// check sees it, and its values may be ones changed since: a rotated credential, say. The
    /// witness is the one the roster ceiling uses, so where `verified.guard` says git cannot
    /// serve, there is nothing to ask, and that is already reported. The version is the one of
    /// the file `vault` was decrypted from, so the file is judged as it was read.
    pub fn vault_replaced_by(
        &self,
        env: &str,
        verified: &Verified,
        vault: &Vault,
    ) -> Result<Option<git::Replacement>> {
        let Some(version) = vault
            .version()
            .filter(|_| verified.guard.can_witness_replays())
        else {
            return Ok(None);
        };
        let root = self
            .git_root()
            .ok_or_else(|| Error::Git("git reported a work tree but no root".into()))?;
        let rel = self.history_rel(&root, env, verified)?;
        let history = git::path_history(&root, &rel, &[], crate::vault::version)?;
        Ok(git::replaced_by(&history, &version))
    }

    /// The path of this environment's `vault.enc` relative to the git root, as git spells it,
    /// or `None` where nothing is tracked. [`Self::verify_roster`] finds it once and keeps it
    /// on [`Verified`], and the history is read at it.
    ///
    /// History is read at git's spelling, not the one built from the project path: on macOS a
    /// folder name can be stored decomposed, which git composes in its arguments but not in
    /// what `cat-file --batch` reads, so every revision read as missing and an older vault
    /// passed. Git composes the Unicode of an argument, so asking for the path built here finds
    /// the entry under git's spelling.
    ///
    /// Refuses a vault that the index tracks under a path that differs from the one built from
    /// the project path in case, in any component, on a disk where git ignores case: exactly
    /// that path finds nothing while one that ignores case finds the vault. A commit that
    /// renames the file, or a folder above it, by case leaves the index with the other
    /// spelling, so every later commit records the vault at a path the history lookup, which
    /// asks for the exact one, does not read.
    fn tracked_vault_rel(&self, env: &str) -> Result<Option<String>> {
        let Some(root) = self.git_root() else {
            return Ok(None);
        };
        let lexical = relativize_under_root(&root, &self.vault_path(env))?;
        if let Some(exact) = tracked_as(&root, "literal", &lexical)? {
            return Ok(Some(exact));
        }
        if let Some(other) = tracked_as(&root, "icase,literal", &lexical)? {
            if git::ignores_case(&root)? {
                let other = crate::dotenv::escaped(other.as_bytes());
                return Err(Error::Verification(format!(
                    "git tracks the '{env}' vault as {other}, not as {lexical}. History is \
                     read at the exact name, so a vault recorded under another one escapes \
                     rollback protection. Rename it back with `git mv {other} {lexical}`."
                )));
            }
        }
        Ok(None)
    }

    /// The vault's path relative to the git root for reading its history: as the index spells
    /// it, else as built from the project path, which is as good where nothing is tracked.
    fn history_rel(&self, root: &Path, env: &str, verified: &Verified) -> Result<String> {
        match &verified.vault_rel {
            Some(rel) => Ok(rel.clone()),
            None => relativize_under_root(root, &self.vault_path(env)),
        }
    }

    /// The three inputs of an in-progress merge of this environment's vault, read from git's
    /// index and authenticated, for the three-way merge `resolve` performs (docs/SPEC.md
    /// §4.5).
    ///
    /// **The index is the only source, for all three.** The alternative is to parse the
    /// conflict markers in `vault.enc`, and those are ordinary file content: whoever can write
    /// that file would choose what the merge sees. That matters most for the ancestor, which
    /// decides per key which side wins, but it is the same objection for the two sides. What
    /// the index holds, git computed from the two commits. See [`git::unmerged_stages`] for
    /// the shapes it can report.
    ///
    /// It decrypts and authenticates here rather than handing the caller ciphertext, for the
    /// reason [`Self::load_vault`] does: invariant 7 is that every vault read verifies its
    /// payload signature against the verified roster, and an API that returns armored text
    /// makes an unverified vault representable for the next front end that calls it.
    ///
    /// The drift policy stays with the caller, because it differs per input: a side is about
    /// to be re-encrypted, while an ancestor is *expected* to predate a membership change and
    /// contributes no value to the merged result.
    pub fn load_vault_conflict(
        &self,
        env: &str,
        key: &impl AsRef<DecryptionKey>,
        verified: &Verified,
    ) -> Result<VaultConflict> {
        let Some(root) = self.git_root() else {
            return Ok(VaultConflict::NoRepository);
        };
        let rel = self.history_rel(&root, env, verified)?;
        let [base, ours, theirs] = git::unmerged_stages(&root, &rel)?;

        // Two versions is the only shape that can be merged. Everything else is reported as
        // what git holds and left to the user: an unmerged entry with one side or none means a
        // branch deleted the vault or only one branch ever had it, and whether the environment
        // still exists is not a question a merge can answer. `(false, false, false)` is not an
        // unmerged entry at all.
        let held = (base.is_some(), ours.is_some(), theirs.is_some());
        let (Some(ours), Some(theirs)) = (ours, theirs) else {
            let (ancestor, ours, theirs) = held;
            return Ok(if ancestor || ours || theirs {
                VaultConflict::Incomplete {
                    ancestor,
                    ours,
                    theirs,
                }
            } else {
                VaultConflict::None
            });
        };

        let base = merge_base(base, key, verified, env, &rel)?;
        let ours = decrypt_stage(ours, "our side of", key, verified, env, &rel)?;
        let theirs = decrypt_stage(theirs, "their side of", key, verified, env, &rel)?;

        // `resolve` re-signs what it merges at the current roster version, so a side it
        // accepted would be trusted by every later read: each side gets the replay check the
        // file on disk gets. History is that of HEAD and of the other commit being merged,
        // which holds the change that replaced a side that came from a branch that never saw it.
        let (ours_replaced_by, theirs_replaced_by) = if verified.guard.can_witness_replays() {
            let heads = git::in_progress_heads(&root)?;
            let history = git::path_history(&root, &rel, &heads, crate::vault::version)?;
            let replaced = |side: &Vault| {
                side.version()
                    .and_then(|version| git::replaced_by(&history, &version))
            };
            (replaced(&ours), replaced(&theirs))
        } else {
            (None, None)
        };
        Ok(VaultConflict::Sides {
            base,
            ours,
            theirs,
            ours_replaced_by,
            theirs_replaced_by,
        })
    }

    /// Whether the environment's `vault.enc` carries git conflict markers.
    ///
    /// Read together with [`Self::load_vault_conflict`], this separates "nothing to do" from
    /// "the merge this file came from is gone". It answers `false` for a missing file, since
    /// a vault that is not there carries nothing.
    pub fn vault_has_conflict_markers(&self, env: &str) -> Result<bool> {
        let path = self.vault_path(env);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(crate::resolve::has_conflict_markers(&text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::file("read", &path, e)),
        }
    }

    /// Sign `vault` as `identity`, encrypt it to every recipient in `roster`, and write
    /// `vault.enc`. The caller must have verified the roster first (see
    /// [`Self::verify_roster`]), and `identity` must be one of its members. See
    /// [`vault_bytes`] for the rule this refuses on the way out.
    ///
    /// This writes the vault alone. A membership change writes it with the roster it was
    /// encrypted to, through [`Self::commit_amendment`].
    pub fn save_vault(
        &self,
        env: &str,
        vault: &Vault,
        roster: &Roster,
        identity: &Identity,
    ) -> Result<()> {
        self.create_env_dir(env)?;
        let armored = vault_bytes(vault, roster, identity)?;
        write_atomic(&self.vault_path(env), armored.as_bytes())
    }

    /// The canonicalized git work-tree root containing this project, or `None` when it is not
    /// inside one. Canonicalized here because [`relativize_under_root`] requires it and each
    /// caller would otherwise have to remember. Each caller keeps its own policy for `None`:
    /// [`Self::require_git_root`] reports an error, and [`Self::load_vault_conflict`] reports
    /// [`VaultConflict::NoRepository`].
    fn git_root(&self) -> Option<PathBuf> {
        let root = git::repo_root(&self.root)?;
        Some(root.canonicalize().unwrap_or(root))
    }

    /// Whether the project sits inside a git work tree. Used by the `init` wizard to decide
    /// whether to offer `git init`. Verification does not consult this: the roster chain is
    /// read from `chain.json`, and the anti-rollback witness reports its own state through
    /// [`RollbackGuard`].
    pub fn in_git_work_tree(&self) -> bool {
        git::repo_root(&self.root).is_some()
    }

    /// Initialize a git repository at the project root (`git init`), for the `init` wizard
    /// when the user opts into version control. A no-op on an already-initialized repo.
    pub fn init_git(&self) -> Result<()> {
        git::init_repo(&self.root)
    }

    /// Commit the initial project - `.bitfort` plus the `.gitignore` that keeps `.env*`
    /// uncommittable (invariant 1), and each file in `agent_files` that `init` created - for
    /// the `init` wizard, so a teammate cloning the repo gets the trust anchor, the dotenv
    /// guard and the instructions for coding agents. A file the user already had stays out: it
    /// may hold changes of theirs. So does a file git ignores: `git add` refuses it, and the
    /// whole commit would fail with it. It commits only those paths, so unrelated staged work
    /// is left alone, and errs outside a git work tree.
    pub fn commit_init(&self, message: &str, agent_files: &[AgentFile]) -> Result<()> {
        let root = self.require_git_root("committing the project")?;
        let mut rels = [self.bitfort_dir(), self.root.join(".gitignore")]
            .iter()
            .map(|t| relativize_under_root(&root, t))
            .collect::<Result<Vec<_>>>()?;
        for file in agent_files {
            if let AgentFile::Created(path) = file {
                let rel = relativize_under_root(&root, path)?;
                if !git::is_ignored(&root, &rel)? {
                    rels.push(rel);
                }
            }
        }
        let specs = rels.iter().map(String::as_str).collect::<Vec<_>>();
        git::stage_and_commit(&root, &specs, message)
    }

    /// The files in `agent_files` that `init` changed and no commit holds, for the `git add`
    /// it suggests: each one it created or updated, less the ones [`Self::commit_init`] took
    /// when `committed`, and less the ones git ignores, which `git add` refuses. Outside a git
    /// work tree, or when git cannot tell, a file counts as not ignored.
    pub fn agent_files_to_commit<'a>(
        &self,
        agent_files: &'a [AgentFile],
        committed: bool,
    ) -> Vec<&'a Path> {
        let root = self.git_root();
        let ignored = |path: &Path| {
            root.as_deref().is_some_and(|root| {
                relativize_under_root(root, path)
                    .and_then(|rel| git::is_ignored(root, &rel))
                    .unwrap_or(false)
            })
        };
        agent_files
            .iter()
            .filter_map(|file| match file {
                AgentFile::Created(path) if !committed => Some(path.as_path()),
                AgentFile::Updated(path) => Some(path.as_path()),
                _ => None,
            })
            .filter(|path| !ignored(path))
            .collect()
    }

    /// The git work-tree root, or an error naming `what` needs one.
    fn require_git_root(&self, what: &str) -> Result<PathBuf> {
        self.git_root()
            .ok_or_else(|| Error::Git(format!("not inside a git repository, which {what} needs")))
    }

    /// Path to the list of keys `scan` does not look for (`.bitfort/scan-ignore`).
    pub fn scan_ignore_path(&self) -> PathBuf {
        self.bitfort_dir().join(SCAN_IGNORE_FILE)
    }

    /// The keys listed in `.bitfort/scan-ignore`, one name on each line. A blank line and a line
    /// that starts with `#` are skipped, and an absent file is an empty list. A line that is not
    /// an environment variable name is an error rather than a line skipped, because it is
    /// probably a key the user meant to name. The error gives the line's number, not the line,
    /// which may be a `.env` line pasted by mistake (invariant 6).
    pub fn load_scan_ignore(&self) -> Result<BTreeSet<String>> {
        let path = self.scan_ignore_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
            Err(e) => return Err(Error::file("read", &path, e)),
        };
        let mut keys = BTreeSet::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !dotenv::is_valid_key(line) {
                return Err(Error::Config(format!(
                    "{} line {}: not an environment variable name (the line is withheld: it \
                     may be secret material)",
                    dotenv::quoted_path(&path),
                    number + 1,
                )));
            }
            keys.insert(line.to_string());
        }
        Ok(keys)
    }

    /// The files the index adds or changes, listed for [`git::Staged::read`].
    ///
    /// In a pre-commit hook that is the index git names in `GIT_INDEX_FILE`: `git commit -a`
    /// and `git commit <path>` stage into a temporary one, and the repository's own index
    /// misses exactly the files that commit adds. Read here rather than by each front end, so
    /// none can scan the wrong index. A relative path is relative to the directory git runs the
    /// hook in, which is this process's.
    pub fn staged_files(&self) -> Result<git::Staged> {
        let index = std::env::var_os("GIT_INDEX_FILE")
            .filter(|path| !path.is_empty())
            .map(std::path::absolute)
            .transpose()
            .map_err(|e| Error::Git(format!("cannot resolve GIT_INDEX_FILE: {e}")))?;
        git::staged(
            &self.require_git_root("scanning staged files")?,
            index.as_deref(),
        )
    }

    /// This project's directory relative to the git work-tree root, `/`-separated, and empty
    /// at the root. Git runs a hook from the root, so a hook for a project below it has to
    /// name the project.
    pub fn dir_in_work_tree(&self) -> Result<String> {
        relativize_under_root(&self.require_git_root("a pre-commit hook")?, &self.root)
    }

    /// Write `script` as the pre-commit hook. It never changes an existing file: an existing
    /// hook, or a `core.hooksPath` that a hook manager owns, is reported and left as it is.
    /// `marker` is text every script the front end writes contains, which tells its own older
    /// hook from somebody else's.
    pub fn install_pre_commit_hook(&self, script: &str, marker: &str) -> Result<HookInstall> {
        let root = self.require_git_root("a pre-commit hook")?;
        if let Some(setting) = git::hooks_path_setting(&root)? {
            return Ok(HookInstall::HooksPathSet(setting));
        }
        let hook = git::hook_path(&root, "pre-commit")?;
        match std::fs::read(&hook) {
            Ok(existing) if existing == script.as_bytes() => {
                return Ok(HookInstall::AlreadyInstalled(hook))
            }
            Ok(existing) if memchr::memmem::find(&existing, marker.as_bytes()).is_some() => {
                return Ok(HookInstall::Outdated(hook))
            }
            Ok(_) => return Ok(HookInstall::Occupied(hook)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::file("read", &hook, e)),
        }

        if let Some(dir) = hook.parent() {
            std::fs::create_dir_all(dir).map_err(|e| Error::file("create", dir, e))?;
        }
        let mut options = std::fs::OpenOptions::new();
        // `create_new` also refuses a symlink, dangling or not, so the write cannot land in a
        // file the link points at.
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o755);
        }
        let mut file = match options.open(&hook) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Ok(HookInstall::Occupied(hook))
            }
            Err(e) => return Err(Error::file("create", &hook, e)),
        };
        file.write_all(script.as_bytes())
            .map_err(|e| Error::file("write", &hook, e))?;
        Ok(HookInstall::Installed(hook))
    }

    /// The anti-rollback ceiling for this environment, and whether Git could supply one.
    ///
    /// A committed revision counts toward the ceiling only if it parses as a roster for this
    /// project and environment *and* carries a signature from a key that holds, or has held,
    /// maintainer authority here. Both filters are load-bearing:
    ///
    /// - Parsing leniently (skip, don't fail) means one committed `{}` cannot wedge every
    ///   write path forever. History is append-only, so a garbage revision never hides a real
    ///   one - it only adds noise.
    /// - The signature filter is what stops a denial of service. The ceiling is consulted
    ///   before any signature check, so without it anyone able to commit could push
    ///   `{"roster_version": 18446744073709551615}` and permanently refuse every write.
    fn rollback_guard(&self, env: &str, chain: &Chain, current: &Roster) -> Result<RollbackGuard> {
        match git::repo_state(&self.root)? {
            git::RepoState::Outside => return Ok(RollbackGuard::NoRepository),
            git::RepoState::Shallow => return Ok(RollbackGuard::ShallowRepository),
            git::RepoState::Full => {}
        }
        // Confirmed inside a repo, so failing to relativize is anomalous: error rather than
        // return None, which would silently open a rollback hole.
        let root = self
            .git_root()
            .ok_or_else(|| Error::Git("git reported a work tree but no root".into()))?;
        let rel = relativize_under_root(&root, &self.roster_path(env))?;

        let authorized = chain.known_maintainer_keys(current);
        let mut highest = 0u64;
        for blob in git::committed_blobs(&root, &rel)? {
            let Ok(roster) = Roster::from_json(&blob) else {
                continue;
            };
            if roster.project_id != current.project_id || roster.env != current.env {
                continue;
            }
            if !roster.is_signed_by_any(&authorized)? {
                continue;
            }
            highest = highest.max(roster.roster_version);
        }
        // Every roster starts at v1, so nothing counted iff `highest` is still 0 - and a
        // ceiling of 0 accepts every version, which is the check being off rather than the
        // check passing. Report that instead of claiming enforcement (invariant 3).
        if highest == 0 {
            return Ok(RollbackGuard::Uncommitted);
        }
        Ok(RollbackGuard::Enforced { highest })
    }

    /// Refuse while a `.gitattributes` rule makes git store one of the environment's signed
    /// files in another form than the one checked out (see [`git::converting_attributes`]).
    ///
    /// The anti-rollback ceiling and the vault check read the files as history stores them. A
    /// rule committed before a maintainer's next change - a roster amendment, a new value - has
    /// git store that change converted, where it no longer parses as a roster or a vault, so it
    /// cannot count, and the older file it replaced can be put back. Refusing while the rule
    /// applies keeps any change from being written under it.
    fn refuse_converted_files(&self, env: &str) -> Result<()> {
        let Some(root) = self.git_root() else {
            return Ok(());
        };
        let paths = [
            self.roster_path(env),
            self.chain_path(env),
            self.vault_path(env),
        ];
        let relative = paths
            .iter()
            .map(|path| relativize_under_root(&root, path))
            .collect::<Result<Vec<_>>>()?;
        let relative: Vec<&str> = relative.iter().map(String::as_str).collect();
        if let Some((path, attribute, value)) = git::converting_attributes(&root, &relative)?
            .into_iter()
            .next()
        {
            return Err(Error::Verification(format!(
                "a .gitattributes rule gives {} `{}: {}`, so git would store \
                 it in another form than the one checked out, and rollback protection, which \
                 reads the stored form, would not see what it holds. Remove the rule.",
                crate::dotenv::escaped(path.as_bytes()),
                crate::dotenv::escaped(attribute.as_bytes()),
                crate::dotenv::escaped(value.as_bytes())
            )));
        }
        Ok(())
    }

    /// Verify an environment's roster: the signature chain from the pinned anchor, every
    /// `prev_digest` link, the project and environment binding, and anti-rollback.
    ///
    /// The chain comes from `chain.json` in the working tree, not from Git history, so this
    /// is total: it works in a shallow clone, in an exported tarball, and with no `git` on
    /// PATH (see [`crate::chain`] for why that changed). Git is consulted for one thing only,
    /// the anti-rollback ceiling, and the [`RollbackGuard`] in the result says whether it
    /// could supply one. Callers refuse on `Err`; `--strict` additionally refuses a guard
    /// that is not enforced (docs/SPEC.md §4.3, §5.5).
    pub fn verify_roster(&self, env: &str) -> Result<Verified> {
        let config = self.load_config()?;
        self.refuse_converted_files(env)?;
        let vault_rel = self.tracked_vault_rel(env)?;
        let roster = self.load_roster(env)?;
        let chain = self.load_chain(env)?;

        let guard = self.rollback_guard(env, &chain, &roster)?;
        chain.verify(
            &roster,
            &config.trust_anchor_fingerprint,
            guard.ceiling(),
            &config.project_id,
            env,
        )?;
        Ok(Verified {
            roster,
            chain,
            guard,
            vault_rel,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::generate_project_id;
    use crate::roster::{Member, Role};

    /// A project at `dir`, for the tests that need only its root.
    fn at(dir: &Path) -> Project {
        Project {
            root: dir.to_path_buf(),
        }
    }

    #[test]
    fn agents_md_is_created_with_the_block_and_claude_md_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let done = at(dir.path()).write_agent_instructions();
        let agents = dir.path().join("AGENTS.md");
        assert_eq!(done, [AgentFile::Created(agents.clone())]);
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), AGENT_BLOCK);
        assert!(!dir.path().join("CLAUDE.md").exists());
    }

    #[test]
    fn the_block_goes_after_what_a_file_holds() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        std::fs::write(&agents, "# Build\nmake test").unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done, [AgentFile::Updated(agents.clone())]);
        assert_eq!(
            std::fs::read_to_string(&agents).unwrap(),
            format!("# Build\nmake test\n\n{AGENT_BLOCK}")
        );
    }

    /// The markers let the block be replaced where it is, and a second run changes nothing.
    #[test]
    fn a_marked_block_is_replaced_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        let old = format!("before\n{AGENT_BLOCK_START}\nold text\n{AGENT_BLOCK_END}\nafter\n");
        std::fs::write(&agents, old).unwrap();
        let project = at(dir.path());
        assert_eq!(
            project.write_agent_instructions(),
            [AgentFile::Updated(agents.clone())]
        );
        assert_eq!(
            std::fs::read_to_string(&agents).unwrap(),
            format!("before\n{AGENT_BLOCK}after\n")
        );
        assert_eq!(
            project.write_agent_instructions(),
            [AgentFile::Unchanged(agents)]
        );
    }

    /// Claude Code reads `CLAUDE.md`, so an existing one gets the block too, unless it imports
    /// `AGENTS.md` and so shows the block already.
    #[test]
    fn an_existing_claude_md_gets_the_block_unless_it_imports_agents_md() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("CLAUDE.md");
        std::fs::write(&claude, "Use pnpm.\n").unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done[1], AgentFile::Updated(claude.clone()));
        assert!(std::fs::read_to_string(&claude)
            .unwrap()
            .contains(AGENT_BLOCK));

        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("CLAUDE.md");
        std::fs::write(&claude, "@AGENTS.md\nUse pnpm.\n").unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&claude).unwrap(),
            "@AGENTS.md\nUse pnpm.\n"
        );
    }

    /// The atomic write replaces a link with a copy, so a link is left alone: a `CLAUDE.md`
    /// that links to `AGENTS.md` without a word, any other link with a reason.
    #[cfg(unix)]
    #[test]
    fn a_link_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("CLAUDE.md");
        std::os::unix::fs::symlink("AGENTS.md", &claude).unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done, [AgentFile::Created(dir.path().join("AGENTS.md"))]);
        assert!(claude.symlink_metadata().unwrap().file_type().is_symlink());

        let elsewhere = tempfile::tempdir().unwrap();
        let outside = elsewhere.path().join("notes.md");
        std::fs::write(&outside, "mine\n").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        std::os::unix::fs::symlink(&outside, &agents).unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done, [AgentFile::Skipped(agents, "it is a link")]);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "mine\n");
    }

    /// An existing `CLAUDE.md` that cannot be read is named, not passed over in silence: the
    /// user would take Claude Code for told.
    #[test]
    fn a_claude_md_that_is_not_utf8_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("CLAUDE.md");
        std::fs::write(&claude, b"caf\xe9\n").unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done[1], AgentFile::Skipped(claude, "it is not UTF-8 text"));
    }

    /// An empty file gets the block alone, with no blank line in front of it.
    #[test]
    fn an_empty_file_gets_the_block_alone() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        std::fs::write(&agents, "").unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done, [AgentFile::Updated(agents.clone())]);
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), AGENT_BLOCK);
    }

    #[test]
    fn a_directory_named_agents_md_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        std::fs::create_dir(&agents).unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(
            done,
            [AgentFile::Skipped(agents, "it is not a regular file")]
        );
    }

    /// A file or a directory this process may not read is named as such, and nothing is
    /// written. Root reads either way, so there the test has nothing to check.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path, bits| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap()
        };

        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        std::fs::write(&agents, "mine\n").unwrap();
        mode(&agents, 0o000);
        if std::fs::read(&agents).is_ok() {
            return;
        }
        let done = at(dir.path()).write_agent_instructions();
        mode(&agents, 0o644);
        assert_eq!(
            done,
            [AgentFile::Skipped(agents.clone(), "it could not be read")]
        );
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), "mine\n");

        // A directory that cannot be searched: no file's metadata can be read, so whether a
        // `CLAUDE.md` exists is unknown too, and both are named.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        std::fs::create_dir(&root).unwrap();
        mode(&root, 0o600);
        let done = at(&root).write_agent_instructions();
        mode(&root, 0o755);
        assert_eq!(
            done,
            [
                AgentFile::Skipped(root.join("AGENTS.md"), "it could not be read"),
                AgentFile::Skipped(root.join("CLAUDE.md"), "it could not be read"),
            ]
        );
    }

    #[test]
    fn a_file_that_is_not_utf8_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        std::fs::write(&agents, b"caf\xe9\n").unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(
            done,
            [AgentFile::Skipped(agents.clone(), "it is not UTF-8 text")]
        );
        assert_eq!(std::fs::read(&agents).unwrap(), b"caf\xe9\n");
    }

    /// With no end marker, where the block ends is unknown. An added block would give the
    /// start marker an end, and the next replace would delete the user's text between them.
    #[test]
    fn a_start_marker_with_no_end_marker_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        let text = format!("intro\n{AGENT_BLOCK_START}\nnotes of the user\n");
        std::fs::write(&agents, &text).unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(
            done,
            [AgentFile::Skipped(
                agents.clone(),
                "it has a start marker and no end marker"
            )]
        );
        assert_eq!(std::fs::read_to_string(&agents).unwrap(), text);
    }

    /// An `AGENTS.md` that links to `CLAUDE.md` is left alone, and `CLAUDE.md` gets the block,
    /// so both names show it.
    #[cfg(unix)]
    #[test]
    fn a_claude_md_that_agents_md_links_to_gets_the_block() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join("AGENTS.md");
        let claude = dir.path().join("CLAUDE.md");
        std::fs::write(&claude, "Use pnpm.\n").unwrap();
        std::os::unix::fs::symlink("CLAUDE.md", &agents).unwrap();
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(
            done,
            [
                AgentFile::Skipped(agents.clone(), "it is a link"),
                AgentFile::Updated(claude.clone()),
            ]
        );
        assert!(std::fs::read_to_string(&agents)
            .unwrap()
            .contains(AGENT_BLOCK));
    }

    /// A cloned repository can hold a `CLAUDE.md` that links to a device. Reading it would never
    /// end, so anything but a regular file is refused before it is read.
    #[cfg(unix)]
    #[test]
    fn a_claude_md_that_links_to_a_device_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("CLAUDE.md");
        std::os::unix::fs::symlink("/dev/zero", &claude).unwrap();
        assert_eq!(read_agent_file(&claude), Err("it is not a regular file"));
        let done = at(dir.path()).write_agent_instructions();
        assert_eq!(done[1], AgentFile::Skipped(claude, "it is a link"));
    }

    /// A silently dropped component would send `git log` at a different path, and a path with
    /// no commits returns no revisions. The anti-rollback ceiling would then read zero, and a
    /// rolled-back roster would pass. So the relativization fails closed instead.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_path_component_fails_rather_than_vanishing() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        // A real directory, canonicalized as `discover` leaves it, so `strip_prefix` sees the
        // same prefix the callers pass.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let target = root.join(OsStr::from_bytes(b"\xff\xfe")).join("vault.enc");
        let err = relativize_under_root(&root, &target).unwrap_err();
        assert!(matches!(err, Error::Git(_)), "unexpected error: {err}");

        // A UTF-8 path still relativizes to the `/`-joined pathspec git expects.
        let ok = relativize_under_root(&root, &root.join(".bitfort/environments/dev/vault.enc"))
            .unwrap();
        assert_eq!(ok, ".bitfort/environments/dev/vault.enc");
    }

    fn dev_config(anchor: &str) -> Config {
        Config::new(generate_project_id().unwrap(), "development", anchor)
    }

    fn member(id: &Identity, name: &str, role: Role) -> Member {
        Member {
            name: name.into(),
            enc_pubkey: id.enc_pubkey(),
            sign_pubkey: id.sign_pubkey(),
            role,
            added_by: name.into(),
            added_at: "2026-07-03T00:00:00Z".into(),
        }
    }

    /// A fully initialized project on disk with a signed v1 dev roster + empty vault.
    fn init_project() -> (tempfile::TempDir, Project, Identity) {
        let id = Identity::generate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let config = dev_config(&id.anchor());
        let project = Project::init(dir.path(), &config).unwrap();

        let mut roster = Roster::new_v1(
            config.project_id.clone(),
            "development",
            vec![member(&id, "alice", Role::Maintainer)],
        );
        roster.sign(&id, "alice").unwrap();
        project.save_roster("development", &roster).unwrap();
        project
            .save_vault("development", &Vault::new("development"), &roster, &id)
            .unwrap();
        (dir, project, id)
    }

    /// Run git in `dir`, assert that it succeeded, and return its stdout.
    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn git_init(root: &Path) {
        run_git(root, &["init", "-q", "-b", "main"]);
        run_git(root, &["config", "user.email", "t@e.com"]);
        run_git(root, &["config", "user.name", "t"]);
    }

    fn git_commit_all(root: &Path, msg: &str) {
        run_git(root, &["add", "-A"]);
        run_git(root, &["commit", "-q", "-m", msg]);
    }

    /// The roster on disk plus `edit`, signed as `signer`. Persists nothing.
    fn amended(
        project: &Project,
        signer: &Identity,
        signer_name: &str,
        edit: impl FnOnce(&mut Vec<Member>),
    ) -> (Roster, Roster) {
        let current = project.load_roster("development").unwrap();
        let mut next = current.amend().unwrap();
        edit(&mut next.members);
        next.sign(signer, signer_name).unwrap();
        (current, next)
    }

    /// Supersede the on-disk roster without touching the vault, which is what leaves the two
    /// one version apart. No command does this; the states it builds are the ones a crash or
    /// an attacker produces.
    fn supersede_only(
        project: &Project,
        signer: &Identity,
        signer_name: &str,
        edit: impl FnOnce(&mut Vec<Member>),
    ) -> Roster {
        let (current, next) = amended(project, signer, signer_name, edit);
        let mut chain = project.load_chain("development").unwrap();
        chain.append(current).unwrap();
        project.save_chain("development", &chain).unwrap();
        project.save_roster("development", &next).unwrap();
        next
    }

    /// Supersede the on-disk roster and re-encrypt the vault to it, the way a membership
    /// command does. `signer` must be a member of the amended roster, since it writes the
    /// vault too.
    fn amend_roster(
        project: &Project,
        signer: &Identity,
        signer_name: &str,
        edit: impl FnOnce(&mut Vec<Member>),
    ) -> Roster {
        let (current, next) = amended(project, signer, signer_name, edit);
        let verified = project.verify_roster("development").unwrap();
        let vault = project
            .load_vault("development", signer, &verified)
            .unwrap();
        project
            .commit_amendment("development", &current, &next, &vault, signer)
            .unwrap();
        next
    }

    #[test]
    fn init_then_discover_from_subdir() {
        let (dir, _project, _id) = init_project();
        let sub = dir.path().join("a/b/c");
        std::fs::create_dir_all(&sub).unwrap();
        let found = Project::discover(&sub).unwrap();
        assert_eq!(
            found.root().canonicalize().unwrap(),
            dir.path().canonicalize().unwrap()
        );
    }

    #[test]
    fn init_refuses_to_clobber() {
        let (dir, _project, id) = init_project();
        assert!(Project::init(dir.path(), &dev_config(&id.anchor())).is_err());
    }

    #[test]
    fn discover_without_project_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Project::discover(dir.path()).is_err());
    }

    #[test]
    fn vault_roundtrips_through_disk() {
        let (_dir, project, id) = init_project();
        let verified = project.verify_roster("development").unwrap();
        let mut vault = project.load_vault("development", &id, &verified).unwrap();
        vault.set("API_KEY", "sk-123").unwrap();
        project
            .save_vault("development", &vault, &verified.roster, &id)
            .unwrap();

        let reloaded = project.load_vault("development", &id, &verified).unwrap();
        assert_eq!(reloaded.vars().get("API_KEY").unwrap(), "sk-123");
        assert_eq!(reloaded.provenance().unwrap().signer, "alice");
    }

    #[test]
    fn a_vault_forged_by_a_non_member_is_refused_on_load() {
        // Finding 1.2 end to end: the roster's `enc_pubkey` values are public, so anyone
        // able to write the repo can encrypt a vault alice can decrypt. Only the payload
        // signature separates that file from one alice's own team wrote.
        let (_dir, project, alice) = init_project();
        let verified = project.verify_roster("development").unwrap();
        let mallory = Identity::generate().unwrap();

        let mut forged_roster = verified.roster.clone();
        forged_roster
            .members
            .push(member(&mallory, "mallory", Role::Maintainer));
        let mut forged = Vault::new("development");
        forged.set("LD_PRELOAD", "/tmp/evil.so").unwrap();
        std::fs::write(
            project.vault_path("development"),
            forged.encrypt(&forged_roster, &mallory).unwrap(),
        )
        .unwrap();

        let err = project
            .load_vault("development", &alice, &verified)
            .unwrap_err();
        assert!(
            matches!(&err, Error::VaultOrigin(m) if m.contains("not in roster v1")),
            "expected a forged-vault rejection, got {err:?}"
        );
    }

    #[test]
    fn the_vault_records_the_roster_it_was_written_for() {
        // A crash inside a membership change leaves the vault and `keys.json` one version
        // apart. The payload names its roster so a reader can see that split.
        let (_dir, project, alice) = init_project();
        let verified = project.verify_roster("development").unwrap();
        let vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        assert_eq!(vault.provenance().unwrap().roster_version, 1);

        let v2 = supersede_only(&project, &alice, "alice", |_| {});
        // The vault still carries v1; it is readable, and the drift is visible.
        let verified = project.verify_roster("development").unwrap();
        let stale = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        assert_eq!(stale.provenance().unwrap().roster_version, 1);
        assert_eq!(
            stale.drift(&verified.roster),
            crate::vault::Drift::Behind {
                vault: 1,
                roster: 2
            }
        );
        assert_eq!(v2.roster_version, 2);
    }

    #[test]
    fn a_vault_signed_by_a_since_removed_member_stays_readable() {
        // The crash window of a removal, and the reason a payload is authenticated against the
        // roster it names. Bob writes the vault at v1; alice removes him, and the process stops
        // after `keys.json` is published and before `vault.enc` is. Looking bob up in v2 would
        // call his authentic file a forgery and leave the environment with no repair - `rotate`
        // included, since it has to read the vault to re-sign it.
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        let v2 = amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Member))
        });
        let verified = project.verify_roster("development").unwrap();
        let mut vault = project.load_vault("development", &bob, &verified).unwrap();
        vault.set("API_KEY", "bob-wrote-this").unwrap();
        project
            .save_vault("development", &vault, &v2, &bob)
            .unwrap();

        // The roster advances without the vault, which is exactly the crash state.
        supersede_only(&project, &alice, "alice", |m| m.retain(|x| x.name != "bob"));

        let verified = project.verify_roster("development").unwrap();
        let stale = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        assert_eq!(stale.provenance().unwrap().signer, "bob");
        assert_eq!(stale.vars().get("API_KEY").unwrap(), "bob-wrote-this");
        // Re-signing it against the current roster is the repair, and bob is not a recipient
        // of the result.
        project
            .save_vault("development", &stale, &verified.roster, &alice)
            .unwrap();
        assert!(project.load_vault("development", &bob, &verified).is_err());
    }

    #[test]
    fn v1_verifies_outside_git_and_reports_no_witness() {
        let (_dir, project, _id) = init_project();
        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 1);
        assert_eq!(verified.guard, RollbackGuard::NoRepository);
        assert!(!verified.guard.is_enforced());
    }

    #[test]
    fn the_chain_verifies_without_git_at_all() {
        // The point of moving the chain into the tree: a v3 roster verifies with no
        // repository, which is also what makes a shallow clone work. Under the old
        // git-history chain this failed with "predecessor v1 is not in git history".
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Member))
        });
        amend_roster(&project, &alice, "alice", |m| m[1].role = Role::Maintainer);

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 3);
        assert_eq!(project.load_chain("development").unwrap().rosters.len(), 2);
    }

    #[test]
    fn tampered_roster_fails_verification() {
        let (_dir, project, _id) = init_project();
        let outsider = Identity::generate().unwrap();
        let mut roster = project.load_roster("development").unwrap();
        roster
            .members
            .push(member(&outsider, "mallory", Role::Member));
        project.save_roster("development", &roster).unwrap();
        assert!(project.verify_roster("development").is_err());
    }

    #[test]
    fn a_truncated_chain_file_fails_closed() {
        let (_dir, project, alice) = init_project();
        amend_roster(&project, &alice, "alice", |_| {});
        project.save_chain("development", &Chain::new()).unwrap();

        let err = project.verify_roster("development").unwrap_err();
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("predecessor")),
            "expected a truncation rejection, got {err:?}"
        );
    }

    #[test]
    fn committed_downgrade_is_rejected() {
        // Anti-rollback end to end: commit v1 and v2, then roll `keys.json` back to the
        // validly-signed v1. The chain still verifies, but the git ceiling must refuse it.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        let v1 = project.load_roster("development").unwrap();
        let v1_chain = project.load_chain("development").unwrap();
        git_commit_all(root, "v1");

        amend_roster(&project, &alice, "alice", |_| {});
        git_commit_all(root, "v2");

        project.save_roster("development", &v1).unwrap();
        project.save_chain("development", &v1_chain).unwrap();
        let err = project.verify_roster("development").unwrap_err();
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("downgrade")),
            "expected a downgrade rejection, got {err:?}"
        );
    }

    #[test]
    fn a_merge_cannot_hide_a_committed_version() {
        // Regression: `git merge -s ours` dropped the merge side from `git log -- <path>`
        // under default history simplification, so the higher committed version became
        // invisible and a downgrade passed. `--full-history` is what closes it.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        let v1 = project.load_roster("development").unwrap();
        let v1_chain = project.load_chain("development").unwrap();
        git_commit_all(root, "v1");

        run_git(root, &["checkout", "-q", "-b", "bump"]);
        amend_roster(&project, &alice, "alice", |_| {});
        git_commit_all(root, "v2 on a branch");
        run_git(root, &["checkout", "-q", "main"]);
        run_git(root, &["merge", "-q", "-s", "ours", "bump", "-m", "merge"]);

        // main's tree is back at v1, and history holds v2 only on the merged-away side.
        project.save_roster("development", &v1).unwrap();
        project.save_chain("development", &v1_chain).unwrap();
        let err = project.verify_roster("development").unwrap_err();
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("downgrade")),
            "the merge hid v2 from the ceiling, got {err:?}"
        );
    }

    #[test]
    fn unparseable_history_does_not_wedge_the_ceiling() {
        // Regression: a single committed `{}` over keys.json used to make every write path
        // fail forever with "unparseable roster in history". History is append-only, so a
        // garbage revision can only add noise - skip it.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");

        let real = std::fs::read_to_string(project.roster_path("development")).unwrap();
        std::fs::write(project.roster_path("development"), "{}").unwrap();
        git_commit_all(root, "garbage");
        std::fs::write(project.roster_path("development"), &real).unwrap();

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 1);
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn an_unsigned_huge_version_in_history_is_ignored() {
        // Regression: committing `{"roster_version": u64::MAX}` set the ceiling to u64::MAX
        // and refused every write path forever, because the ceiling is read before any
        // signature check. Only rosters signed by a known maintainer may raise it.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");

        let real = std::fs::read_to_string(project.roster_path("development")).unwrap();
        let mut poison: serde_json::Value = serde_json::from_str(&real).unwrap();
        poison["roster_version"] = serde_json::json!(u64::MAX);
        poison["signatures"] = serde_json::json!([]);
        std::fs::write(
            project.roster_path("development"),
            serde_json::to_string(&poison).unwrap(),
        )
        .unwrap();
        git_commit_all(root, "poison");
        std::fs::write(project.roster_path("development"), &real).unwrap();

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 1);
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn a_committed_roster_of_another_environment_or_project_does_not_raise_the_ceiling() {
        // Each binding filters on its own. A roster that names another environment, or
        // another project, is not a revision of this one, even when a maintainer signed it;
        // counting it would refuse this environment's real roster as a downgrade.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");

        let path = project.roster_path("development");
        let real = std::fs::read_to_string(&path).unwrap();
        for edit in [
            |r: &mut Roster| r.env = "staging".into(),
            |r: &mut Roster| r.project_id = "0".repeat(32),
        ] {
            let mut foreign = project.load_roster("development").unwrap();
            edit(&mut foreign);
            foreign.roster_version = 9;
            foreign.signatures.clear();
            foreign.sign(&alice, "alice").unwrap();
            project.save_roster("development", &foreign).unwrap();
            git_commit_all(root, "a foreign roster at this path");
            std::fs::write(&path, &real).unwrap();
            git_commit_all(root, "restore");
        }

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn commit_init_commits_the_project_its_gitignore_and_the_created_files_only() {
        // The `init` wizard's path, which only a terminal reaches in the CLI tests.
        let (dir, project, _id) = init_project();
        assert!(!project.in_git_work_tree());
        project.init_git().unwrap();
        assert!(project.in_git_work_tree());
        run_git(dir.path(), &["config", "user.email", "t@e.com"]);
        run_git(dir.path(), &["config", "user.name", "t"]);
        std::fs::write(dir.path().join("unrelated.txt"), "x").unwrap();
        run_git(dir.path(), &["add", "unrelated.txt"]);

        // The paths as `write_agent_instructions` gives them: under the canonical project root.
        // A file the user already had may hold changes of theirs, so it stays out.
        let agents = project.root().join("AGENTS.md");
        let claude = project.root().join("CLAUDE.md");
        std::fs::write(&agents, "block").unwrap();
        std::fs::write(&claude, "theirs\nblock").unwrap();
        let files = [AgentFile::Created(agents), AgentFile::Updated(claude)];
        project.commit_init("init", &files).unwrap();

        let committed = run_git(dir.path(), &["show", "--name-only", "--format=", "HEAD"]);
        assert!(committed.contains(".gitignore"), "{committed}");
        assert!(committed.contains("AGENTS.md"), "{committed}");
        assert!(!committed.contains("CLAUDE.md"), "{committed}");
        assert!(committed.contains(".bitfort/config.toml"), "{committed}");
        assert!(!committed.contains("unrelated.txt"), "{committed}");
        assert_eq!(
            run_git(dir.path(), &["diff", "--cached", "--name-only"]).trim(),
            "unrelated.txt",
            "other staged work stays staged"
        );
    }

    /// `git add` refuses a path that git ignores, and the whole commit would fail with it,
    /// leaving the anchor out of history. So a created file that git ignores stays out.
    #[test]
    fn commit_init_leaves_out_a_created_file_that_git_ignores() {
        let (dir, project, _id) = init_project();
        git_init(dir.path());
        let gitignore = dir.path().join(".gitignore");
        let mut ignore = std::fs::read_to_string(&gitignore).unwrap();
        ignore.push_str("AGENTS.md\n");
        std::fs::write(&gitignore, ignore).unwrap();
        let agents = project.root().join("AGENTS.md");
        std::fs::write(&agents, "block").unwrap();

        project
            .commit_init("init", &[AgentFile::Created(agents)])
            .unwrap();

        let committed = run_git(dir.path(), &["show", "--name-only", "--format=", "HEAD"]);
        assert!(committed.contains(".bitfort/config.toml"), "{committed}");
        assert!(!committed.contains("AGENTS.md"), "{committed}");
    }

    /// `.env` and each `.env.<name>` in the root, sorted. Not `.envrc`, a directory, a FIFO or a
    /// file below the root. A link counts by what it points to.
    #[cfg(unix)]
    #[test]
    fn dotenv_files_are_the_regular_env_files_in_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for name in [".env", ".env.production", ".envrc", "env", "sub/.env"] {
            std::fs::create_dir_all(root.join(name).parent().unwrap()).unwrap();
            std::fs::write(root.join(name), "A=1\n").unwrap();
        }
        std::fs::create_dir(root.join(".env.d")).unwrap();
        std::os::unix::fs::symlink(".env", root.join(".env.link")).unwrap();
        std::os::unix::fs::symlink("missing", root.join(".env.dangling")).unwrap();
        let fifo = std::process::Command::new("mkfifo")
            .arg(root.join(".env.fifo"))
            .status()
            .unwrap();
        assert!(fifo.success());

        let paths: Vec<_> = at(root)
            .dotenv_files()
            .unwrap()
            .into_iter()
            .map(|file| file.path)
            .collect();
        assert_eq!(
            paths,
            [".env", ".env.link", ".env.production"].map(|name| root.join(name))
        );
    }

    /// A link whose target cannot be examined is kept, so `status` names it as unreadable
    /// instead of leaving it out, and a template is marked as one.
    #[cfg(unix)]
    #[test]
    fn dotenv_files_keep_a_link_they_cannot_examine_and_mark_a_template() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let locked = root.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("env"), "A=1\n").unwrap();
        std::os::unix::fs::symlink(locked.join("env"), root.join(".env.locked")).unwrap();
        std::fs::write(root.join(".env.example"), "A=\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let files = at(root).dotenv_files();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Root examines the target either way, and then it is a regular file: the same list.
        let listed: Vec<_> = files
            .unwrap()
            .into_iter()
            .map(|file| (file.path.file_name().unwrap().to_owned(), file.template))
            .collect();
        assert_eq!(
            listed,
            [(".env.example".into(), true), (".env.locked".into(), false)]
        );
    }

    /// Each file says whether git tracks it, in a project below the root of its repository too.
    #[test]
    fn dotenv_files_say_which_ones_git_tracks() {
        let (repo, project) = project_in_repo("app");
        for name in [".env", ".env.production"] {
            std::fs::write(project.root().join(name), "A=1\n").unwrap();
        }
        run_git(repo.path(), &["add", "-f", "app/.env.production"]);
        let tracked: Vec<_> = project
            .dotenv_files()
            .unwrap()
            .into_iter()
            .map(|file| (file.path.file_name().unwrap().to_owned(), file.tracked))
            .collect();
        assert_eq!(
            tracked,
            [(".env".into(), false), (".env.production".into(), true)]
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "A=1\n").unwrap();
        assert!(!at(dir.path()).dotenv_files().unwrap()[0].tracked);
    }

    /// The `git add` hint names each file `init` changed that no commit holds, and not one
    /// git ignores. Outside a repository nothing is ignored yet.
    #[test]
    fn agent_files_to_commit_leaves_out_the_commit_and_what_git_ignores() {
        let (dir, project, _id) = init_project();
        let agents = project.root().join("AGENTS.md");
        let claude = project.root().join("CLAUDE.md");
        let files = [
            AgentFile::Created(agents.clone()),
            AgentFile::Updated(claude.clone()),
            AgentFile::Unchanged(agents.clone()),
            AgentFile::Skipped(claude.clone(), "it is a link"),
        ];
        assert_eq!(
            project.agent_files_to_commit(&files, false),
            [agents.as_path(), claude.as_path()]
        );
        assert_eq!(
            project.agent_files_to_commit(&files, true),
            [claude.as_path()]
        );

        git_init(dir.path());
        std::fs::write(dir.path().join(".gitignore"), "CLAUDE.md\n").unwrap();
        assert_eq!(
            project.agent_files_to_commit(&files, false),
            [agents.as_path()]
        );
    }

    #[test]
    fn a_shallow_clone_verifies_but_reports_no_enforcement() {
        // The `actions/checkout` default. The chain still verifies from the tree; the
        // ceiling cannot be trusted, and that must be reported rather than read as zero.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        amend_roster(&project, &alice, "alice", |_| {});
        git_commit_all(root, "v2");

        let clone_parent = tempfile::tempdir().unwrap();
        let shallow = clone_parent.path().join("shallow");
        run_git(
            clone_parent.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "1",
                &format!("file://{}", root.display()),
                shallow.to_str().unwrap(),
            ],
        );

        let cloned = Project::discover(&shallow).unwrap();
        let verified = cloned.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 2, "chain must still verify");
        assert_eq!(verified.guard, RollbackGuard::ShallowRepository);
        assert!(verified.guard.warning().unwrap().contains("fetch-depth"));
    }

    #[test]
    fn supersede_tolerates_a_repeated_append() {
        // A crash between "append to chain.json" and "write keys.json" leaves the chain
        // holding a copy of the roster still in keys.json. Verification must ignore that
        // redundant tail instead of wedging the environment.
        let (_dir, project, alice) = init_project();
        let current = project.load_roster("development").unwrap();
        let mut next = current.amend().unwrap();
        next.sign(&alice, "alice").unwrap();

        // Simulate the crash: the chain advanced, keys.json did not.
        let mut chain = project.load_chain("development").unwrap();
        chain.append(current.clone()).unwrap();
        project.save_chain("development", &chain).unwrap();
        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 1, "redundant tail ignored");

        // Re-running the amendment converges rather than double-appending.
        let vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        project
            .commit_amendment("development", &current, &next, &vault, &alice)
            .unwrap();
        assert_eq!(project.load_chain("development").unwrap().rosters.len(), 1);
        assert_eq!(
            project
                .verify_roster("development")
                .unwrap()
                .roster
                .roster_version,
            2
        );
    }

    /// The roster pair a membership change moves between: bob added to a signed v2.
    /// Persists nothing.
    fn amendment_adding(project: &Project, alice: &Identity, bob: &Identity) -> (Roster, Roster) {
        amended(project, alice, "alice", |m| {
            m.push(member(bob, "bob", Role::Member))
        })
    }

    #[test]
    fn commit_amendment_publishes_the_chain_roster_and_vault_together() {
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        let (current, next) = amendment_adding(&project, &alice, &bob);

        let verified = project.verify_roster("development").unwrap();
        let mut vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        vault.set("API_KEY", "sk-123").unwrap();
        project
            .commit_amendment("development", &current, &next, &vault, &alice)
            .unwrap();

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 2);
        assert_eq!(project.load_chain("development").unwrap().rosters.len(), 1);
        // The vault landed with them, so bob reads it and it is stamped for the new roster.
        let read = project.load_vault("development", &bob, &verified).unwrap();
        assert_eq!(read.vars().get("API_KEY").unwrap(), "sk-123");
        assert_eq!(read.provenance().unwrap().roster_version, 2);
    }

    #[test]
    fn a_refused_vault_leaves_the_roster_and_chain_untouched() {
        // What staging buys: everything that can fail happens while every target still holds
        // its old bytes. An addition used to write `keys.json` first, so a vault the write
        // rules refuse left the roster one version ahead of the vault - a split that needs a
        // `rotate` to repair, produced by a command that did nothing.
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        let (current, next) = amendment_adding(&project, &alice, &bob);

        let verified = project.verify_roster("development").unwrap();
        let mut vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        vault.set("LD_PRELOAD", "/tmp/evil.so").unwrap();
        let err = project
            .commit_amendment("development", &current, &next, &vault, &alice)
            .unwrap_err();
        assert!(matches!(err, Error::VaultContent(_)), "got {err:?}");

        assert_eq!(
            project.load_roster("development").unwrap().roster_version,
            1
        );
        assert!(project
            .load_chain("development")
            .unwrap()
            .rosters
            .is_empty());
        assert!(project.verify_roster("development").is_ok());
    }

    #[test]
    fn commit_amendment_converges_after_an_interrupted_chain_write() {
        // The one crash window the publish order still allows: the chain advanced, nothing
        // else did. Re-running must not append a second copy of the same predecessor.
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        let (current, next) = amendment_adding(&project, &alice, &bob);
        let verified = project.verify_roster("development").unwrap();
        let vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();

        let mut chain = project.load_chain("development").unwrap();
        chain.append(current.clone()).unwrap();
        project.save_chain("development", &chain).unwrap();

        project
            .commit_amendment("development", &current, &next, &vault, &alice)
            .unwrap();
        assert_eq!(project.load_chain("development").unwrap().rosters.len(), 1);
        assert_eq!(
            project
                .verify_roster("development")
                .unwrap()
                .roster
                .roster_version,
            2
        );
    }

    #[test]
    fn environment_exists_sees_files_config_does_not_list() {
        let (_dir, project, _id) = init_project();
        assert!(project.environment_exists("development"));
        assert!(!project.environment_exists("production"));
    }

    #[test]
    fn environment_exists_sees_any_one_of_its_files() {
        // A partial checkout or a merge can leave any one of the three behind, and a fresh v1
        // roster written over that one file still destroys the environment.
        let (_dir, project, _id) = init_project();
        for file in [
            project.roster_path("staging"),
            project.chain_path("staging"),
            project.vault_path("staging"),
        ] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, "{}").unwrap();
            assert!(project.environment_exists("staging"), "{}", file.display());
            std::fs::remove_file(&file).unwrap();
        }
    }

    #[test]
    fn load_chain_reads_only_a_missing_file_as_empty() {
        // An absent chain is an empty one, which is the state of a v1 environment. A chain
        // file that exists but cannot be read must not pass for one.
        let (_dir, project, _id) = init_project();
        assert!(project
            .load_chain("development")
            .unwrap()
            .rosters
            .is_empty());
        std::fs::create_dir(project.chain_path("development")).unwrap();
        assert!(project.load_chain("development").is_err());
    }

    #[test]
    fn vault_has_conflict_markers_reads_only_a_missing_file_as_clean() {
        let (_dir, project, _id) = init_project();
        let path = project.vault_path("development");
        assert!(!project.vault_has_conflict_markers("development").unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(!project.vault_has_conflict_markers("development").unwrap());
        std::fs::create_dir(&path).unwrap();
        assert!(project.vault_has_conflict_markers("development").is_err());
    }

    #[test]
    fn ensure_dotenv_gitignored_appends_the_rule_on_a_line_of_its_own() {
        // A last line with no newline would take `.env*` as its suffix (`target/.env*`), and a
        // plaintext dotenv file would stay committable (invariant 1).
        let (_dir, project, _id) = init_project();
        let path = project.root().join(".gitignore");
        for (before, after) in [
            ("target/", "target/\n.env*\n"),
            ("target/\n", "target/\n.env*\n"),
        ] {
            std::fs::write(&path, before).unwrap();
            project.ensure_dotenv_gitignored().unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), after);
        }
        std::fs::remove_file(&path).unwrap();
        project.ensure_dotenv_gitignored().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), ".env*\n");
    }

    #[test]
    fn is_dotenv_gitignored_reflects_gitignore() {
        let (_dir, project, _id) = init_project();
        assert!(project.is_dotenv_gitignored());
        std::fs::remove_file(project.root().join(".gitignore")).unwrap();
        assert!(!project.is_dotenv_gitignored());
    }

    #[test]
    fn ensure_dotenv_gitignored_keeps_unreadable_content() {
        // Regression: a `.gitignore` that is not valid UTF-8 made `read_to_string` fail,
        // `unwrap_or_default` turn it into "", and the rewrite delete every existing rule.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".gitignore");
        std::fs::write(&path, b"node_modules/\ntarget/\n# caf\xe9\n*.log\n").unwrap();
        let id = Identity::generate().unwrap();

        let err = Project::init(dir.path(), &dev_config(&id.anchor())).unwrap_err();
        assert!(
            format!("{err}").contains(".gitignore"),
            "expected a named .gitignore failure, got {err:?}"
        );
        assert_eq!(
            std::fs::read(&path).unwrap().len(),
            35,
            "the existing .gitignore must be left intact"
        );
    }

    #[test]
    fn resolve_env_rejects_unknown() {
        let (_dir, project, _id) = init_project();
        let config = project.load_config().unwrap();
        assert_eq!(project.resolve_env(None, &config).unwrap(), "development");
        assert!(project.resolve_env(Some("production"), &config).is_err());
    }

    #[test]
    fn load_roster_rejects_a_future_schema_version() {
        let (_dir, project, _id) = init_project();
        let mut roster = project.load_roster("development").unwrap();
        roster.schema_version = crate::roster::SCHEMA_VERSION + 1;
        project.save_roster("development", &roster).unwrap();
        assert!(matches!(
            project.load_roster("development"),
            Err(Error::UnsupportedSchema("roster", 2, 1))
        ));
    }

    #[test]
    fn load_vault_names_the_missing_file() {
        let (_dir, project, id) = init_project();
        let verified = project.verify_roster("development").unwrap();
        std::fs::remove_file(project.vault_path("development")).unwrap();
        let err = project
            .load_vault("development", &id, &verified)
            .unwrap_err();
        assert!(
            format!("{err}").contains("vault.enc"),
            "error must name the file, got {err:?}"
        );
    }

    #[test]
    fn no_merge_in_progress_is_not_a_conflict() {
        // The two are kept apart, because the way out differs: inside a repository the merge
        // can be restored, and outside one there is no index to restore it from.
        let (dir, project, id) = init_project();
        let verified = project.verify_roster("development").unwrap();
        assert!(matches!(
            project.load_vault_conflict("development", &id, &verified),
            Ok(VaultConflict::NoRepository)
        ));

        git_init(dir.path());
        git_commit_all(dir.path(), "init");
        assert!(matches!(
            project.load_vault_conflict("development", &id, &verified),
            Ok(VaultConflict::None)
        ));
    }

    #[test]
    fn one_side_with_no_ancestor_is_an_incomplete_conflict() {
        // An unmerged entry that holds only our side is still a conflict, and must not read as
        // "no merge in progress". `update-index --index-info` writes that entry directly.
        let (dir, project, id) = init_project();
        git_init(dir.path());
        git_commit_all(dir.path(), "init");
        let verified = project.verify_roster("development").unwrap();

        let rel =
            relativize_under_root(project.root(), &project.vault_path("development")).unwrap();
        let blob = run_git(dir.path(), &["hash-object", "-w", &rel]);
        let mut update = std::process::Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .args(["update-index", "--index-info"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Drop the merged entry, then add ours at stage 2.
        let zero = "0".repeat(40);
        let entries = format!("0 {zero}\t{rel}\n100644 {} 2\t{rel}\n", blob.trim());
        std::io::Write::write_all(&mut update.stdin.take().unwrap(), entries.as_bytes()).unwrap();
        assert!(update.wait().unwrap().success());

        assert!(matches!(
            project.load_vault_conflict("development", &id, &verified),
            Ok(VaultConflict::Incomplete {
                ancestor: false,
                ours: true,
                theirs: false
            })
        ));
    }

    #[test]
    fn write_atomic_replaces_content_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload");
        write_atomic(&path, b"first").unwrap();
        write_atomic(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "payload")
            .collect();
        assert!(leftovers.is_empty(), "unexpected leftovers: {leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_refuses_a_pre_planted_symlink() {
        // Regression: the staging name is predictable and `File::create` follows symlinks,
        // so anyone able to write into `.bitfort/` could redirect a vault write outside the
        // project. `create_new` refuses to open an existing path, link included.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("outside");
        let path = dir.path().join("payload");
        // Pin the sequence number so the staging name is exactly predictable here, the way
        // an attacker watching the directory would predict it.
        let seq = 424_242;
        std::os::unix::fs::symlink(&target, staging_path(&path, seq)).unwrap();

        assert!(write_atomic_seq(&path, b"secret", seq).is_err());
        assert!(!target.exists(), "the write escaped through the symlink");
        assert!(!path.exists(), "no payload should have been written");
        // The planted link is left alone. A `Staged` is built only after `create_new` succeeds,
        // so a refused write never deletes a path this process did not create.
        assert!(
            staging_path(&path, seq).symlink_metadata().is_ok(),
            "the refused write removed a file it did not create"
        );
    }

    #[test]
    fn a_failed_publish_leaves_no_staging_file_behind() {
        // The `Staged` values the publish loop has not reached are dropped, and each removes
        // its own staging file. A leftover would be committed with the rest of `.bitfort`.
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        let (current, next) = amendment_adding(&project, &alice, &bob);
        let verified = project.verify_roster("development").unwrap();
        let vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();

        // Make the vault rename fail: a rename over a non-empty directory cannot succeed.
        let vault_path = project.vault_path("development");
        std::fs::remove_file(&vault_path).unwrap();
        std::fs::create_dir(&vault_path).unwrap();
        std::fs::write(vault_path.join("occupied"), b"x").unwrap();

        assert!(project
            .commit_amendment("development", &current, &next, &vault, &alice)
            .is_err());

        let leftovers: Vec<_> = std::fs::read_dir(project.env_dir("development"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "staging files left: {leftovers:?}");
    }

    #[test]
    fn write_atomic_concurrent_same_path_writes_do_not_collide() {
        let dir = tempfile::tempdir().unwrap();
        let path = std::sync::Arc::new(dir.path().join("payload"));
        let a = std::thread::spawn({
            let path = path.clone();
            move || {
                for _ in 0..200 {
                    write_atomic(&path, &[b'a'; 4096]).unwrap();
                }
            }
        });
        let b = std::thread::spawn({
            let path = path.clone();
            move || {
                for _ in 0..200 {
                    write_atomic(&path, &[b'b'; 4096]).unwrap();
                }
            }
        });
        a.join().unwrap();
        b.join().unwrap();

        let final_bytes = std::fs::read(&*path).unwrap();
        assert!(
            final_bytes == vec![b'a'; 4096] || final_bytes == vec![b'b'; 4096],
            "final content is torn"
        );
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n != "payload")
            .collect();
        assert!(leftovers.is_empty(), "unexpected leftovers: {leftovers:?}");
    }

    #[test]
    fn write_atomic_cleans_up_when_the_target_dir_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-subdir").join("payload");
        assert!(write_atomic(&path, b"data").is_err());
        assert!(!path.exists());
    }

    const MARKER: &str = "# written by a test";
    const HOOK: &str = "#!/bin/sh\n# written by a test\nexec bitfort scan --staged\n";

    /// A project at `sub` (or at the root when `sub` is empty) inside a new git repository.
    fn project_in_repo(sub: &str) -> (tempfile::TempDir, Project) {
        let repo = tempfile::tempdir().unwrap();
        git_init(repo.path());
        let root = repo.path().join(sub);
        std::fs::create_dir_all(&root).unwrap();
        let project = Project::init(&root, &dev_config("anchor")).unwrap();
        (repo, project)
    }

    #[test]
    fn scan_ignore_lists_names_and_skips_blanks_and_comments() {
        let (_dir, project, _) = init_project();
        assert!(project.load_scan_ignore().unwrap().is_empty());

        std::fs::write(
            project.scan_ignore_path(),
            "# config, not secrets\nNODE_ENV\n\n  PORT  \nNODE_ENV\n",
        )
        .unwrap();
        assert_eq!(
            project.load_scan_ignore().unwrap(),
            BTreeSet::from(["NODE_ENV".to_string(), "PORT".to_string()])
        );
    }

    #[test]
    fn scan_ignore_refuses_a_line_that_is_not_a_name() {
        let (_dir, project, _) = init_project();
        // A `.env` line pasted by mistake: the error names the line by number only.
        std::fs::write(
            project.scan_ignore_path(),
            "NODE_ENV\nAPI_KEY=sk_live_1234\n",
        )
        .unwrap();
        let err = project.load_scan_ignore().unwrap_err().to_string();
        assert!(err.contains("line 2"), "{err}");
        assert!(
            !err.contains("API_KEY") && !err.contains("sk_live"),
            "{err}"
        );
    }

    #[test]
    fn dir_in_work_tree_is_empty_at_the_root() {
        let (_repo, project) = project_in_repo("");
        assert_eq!(project.dir_in_work_tree().unwrap(), "");
        let (_repo, project) = project_in_repo("apps/web");
        assert_eq!(project.dir_in_work_tree().unwrap(), "apps/web");
    }

    #[test]
    fn hook_and_staged_files_outside_a_repository_are_errors() {
        let (_dir, project, _) = init_project();
        assert!(project.dir_in_work_tree().is_err());
        assert!(project.install_pre_commit_hook(HOOK, MARKER).is_err());
        assert!(project.staged_files().is_err());
    }

    #[test]
    fn install_pre_commit_hook_writes_once_and_then_reports_it() {
        let (repo, project) = project_in_repo("");
        let hook = repo.path().join(".git/hooks/pre-commit");
        let installed = project.install_pre_commit_hook(HOOK, MARKER).unwrap();
        assert!(
            matches!(&installed, HookInstall::Installed(p) if p.ends_with(".git/hooks/pre-commit"))
        );
        assert_eq!(std::fs::read_to_string(&hook).unwrap(), HOOK);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&hook).unwrap().permissions().mode();
            assert_eq!(mode & 0o100, 0o100, "the hook is not executable: {mode:o}");
        }
        assert!(matches!(
            project.install_pre_commit_hook(HOOK, MARKER).unwrap(),
            HookInstall::AlreadyInstalled(_)
        ));
    }

    #[test]
    fn install_pre_commit_hook_reports_its_own_older_hook() {
        let (repo, project) = project_in_repo("");
        let hook = repo.path().join(".git/hooks/pre-commit");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        let older = "#!/bin/sh\n# written by a test\nexec bitfort scan --staged --dir 'old'\n";
        std::fs::write(&hook, older).unwrap();
        assert!(matches!(
            project.install_pre_commit_hook(HOOK, MARKER).unwrap(),
            HookInstall::Outdated(_)
        ));
        assert_eq!(std::fs::read_to_string(&hook).unwrap(), older);
    }

    #[test]
    fn install_pre_commit_hook_leaves_another_hook_as_it_is() {
        let (repo, project) = project_in_repo("");
        let hook = repo.path().join(".git/hooks/pre-commit");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        std::fs::write(&hook, "#!/bin/sh\nmake lint\n").unwrap();
        assert!(matches!(
            project.install_pre_commit_hook(HOOK, MARKER).unwrap(),
            HookInstall::Occupied(_)
        ));
        assert_eq!(
            std::fs::read_to_string(&hook).unwrap(),
            "#!/bin/sh\nmake lint\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn install_pre_commit_hook_does_not_write_through_a_symlink() {
        let (repo, project) = project_in_repo("");
        let hook = repo.path().join(".git/hooks/pre-commit");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        let target = repo.path().join("elsewhere");
        std::os::unix::fs::symlink(&target, &hook).unwrap();
        assert!(matches!(
            project.install_pre_commit_hook(HOOK, MARKER).unwrap(),
            HookInstall::Occupied(_)
        ));
        assert!(!target.exists());
    }

    #[test]
    fn install_pre_commit_hook_leaves_a_hooks_path_to_its_manager() {
        let (repo, project) = project_in_repo("");
        run_git(repo.path(), &["config", "core.hooksPath", ".husky"]);
        assert_eq!(
            project.install_pre_commit_hook(HOOK, MARKER).unwrap(),
            HookInstall::HooksPathSet(".husky".into())
        );
        assert!(!repo.path().join(".husky").exists());
        assert!(!repo.path().join(".git/hooks/pre-commit").exists());
    }

    /// Only an absent list is an empty one. A list that is there and cannot be read is an error.
    #[test]
    fn scan_ignore_that_cannot_be_read_is_an_error() {
        let (_dir, project, _) = init_project();
        std::fs::create_dir(project.scan_ignore_path()).unwrap();
        assert!(project.load_scan_ignore().is_err());
    }

    #[test]
    fn install_pre_commit_hook_refuses_a_hook_it_cannot_read() {
        let (repo, project) = project_in_repo("");
        std::fs::create_dir_all(repo.path().join(".git/hooks/pre-commit")).unwrap();
        assert!(project.install_pre_commit_hook(HOOK, MARKER).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn install_pre_commit_hook_reports_a_hooks_directory_it_cannot_write() {
        use std::os::unix::fs::PermissionsExt;
        let (repo, project) = project_in_repo("");
        let hooks = repo.path().join(".git/hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root writes through the mode, so the case cannot be made there.
        let writable = std::fs::write(hooks.join("probe"), "").is_ok();
        let result = project.install_pre_commit_hook(HOOK, MARKER);
        std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !writable {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("cannot create"), "{err}");
        }
    }

    /// An ancestor written before bob joined is not addressed to him, and the roster now lists
    /// him. That is history, not tampering: the merge degrades instead of stopping.
    #[test]
    fn an_ancestor_written_before_this_member_joined_is_unusable_not_refused() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let mut before = Roster::new_v1(
            "proj-1",
            "development",
            vec![member(&alice, "alice", Role::Maintainer)],
        );
        before.sign(&alice, "alice").unwrap();
        let armored = Vault::new("development").encrypt(&before, &alice).unwrap();

        let mut now = before.clone();
        now.members.push(member(&bob, "bob", Role::Member));
        let verified = Verified {
            roster: now,
            chain: Chain::new(),
            guard: RollbackGuard::NoRepository,
            vault_rel: None,
        };
        let base = merge_base(
            Some(armored.into_bytes()),
            &bob,
            &verified,
            "development",
            "vault.enc",
        )
        .unwrap();
        assert!(matches!(base, MergeBase::Unusable(_)), "{base:?}");
    }

    #[test]
    fn environments_on_disk_lists_what_config_does_not() {
        let (_dir, project, _id) = init_project();
        let envs = project.bitfort_dir().join(ENVIRONMENTS);
        std::fs::write(envs.join(".DS_Store"), "").unwrap();
        std::fs::create_dir(envs.join("empty")).unwrap();
        std::fs::create_dir(envs.join("production")).unwrap();
        std::fs::write(project.roster_path("production"), "{}").unwrap();
        assert_eq!(
            project.environments_on_disk().unwrap(),
            ["development", "production"]
        );

        std::fs::create_dir(envs.join("prod uction")).unwrap();
        let err = project.environments_on_disk().unwrap_err().to_string();
        assert!(err.contains("prod uction"), "{err}");
    }
}
