//! The on-disk `.bitfort/` project: discovery, layout, and the load/save/verify
//! orchestration shared by every front end (docs/SPEC.md §4). This is where the
//! "verify the signed roster before re-encrypting" invariant lives, so no front end
//! can re-derive it differently.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::chain::Chain;
use crate::committed::Committed;
use crate::config::{AnchorPin, Config, ProjectKey, ENV_ANCHOR};
use crate::dotenv;
use crate::error::{Error, Result};
use crate::git;
use crate::history::VaultListing;
use crate::identity::{is_dual_anchor, is_full_anchor, short_anchor, DecryptionKey, Identity};
use crate::lineage::{follows_one_of, none_before, Line, Link};
use crate::roster::{Member, Roster};
use crate::upgrade::{self, Moves, NotMoved};
use crate::vault::{Drift, NamedRoster, Vault, VaultFile};

/// Whether Git could serve as the anti-rollback witness for a verification, and with what
/// ceiling. Verification itself never degrades - the chain is read from the working tree -
/// but this one check needs an append-only record, so its availability is reported rather
/// than silently folded into a zero (docs/SPEC.md §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackGuard {
    /// Enforced against `highest`, the greatest `roster_version` that history shows for this
    /// environment (docs/SPEC.md §4.3).
    Enforced { highest: u64 },
    /// Not inside a git work tree.
    NoRepository,
    /// Inside a full repository, but no committed roster of this environment counts toward a
    /// ceiling - none was ever committed (the repository may have no commits at all yet), or
    /// every one in history failed the parse, project/env, or maintainer-signature filters.
    ///
    /// Distinct from `Enforced { highest: 0 }`, which this used to report. Zero is not a
    /// ceiling: every roster starts at v1, so `>= 0` accepts anything and the check is off.
    /// Invariant 3 requires a witness that cannot run to be reported, never folded into a zero.
    Uncommitted,
    /// A repository read for the ceiling is shallow (`actions/checkout` defaults to
    /// `fetch-depth: 1`), and nothing in the history it holds refuses this roster. History is
    /// truncated, so a roster newer than this one can be past the cut.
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
    /// Whether [`ENV_ANCHOR`] pins the project from outside the repository. It matched, or there
    /// would be no `Verified`.
    pub anchor_pinned: bool,
    /// The 128-bit trust anchor, from the keys that signed roster version 1. `config.toml` can
    /// still hold its short form.
    pub anchor: String,
    /// The anchors that `anchor` replaced, where the history shows them.
    older_anchors: Vec<String>,
    /// The vault's path relative to the git root, for reading its history (see
    /// [`Project::history_rel`]). `None` outside a repository.
    pub(crate) own_vault: Option<String>,
    /// The blob ids of our side and their side of the vault, while git has a merge open on it
    /// with both.
    vault_sides: Option<[String; 2]>,
    /// Another path the vault was committed at that git has unmerged, while a merge is open: one
    /// side moved the project folder and git did not see a rename. Known only where the history
    /// is full.
    unmerged_elsewhere: Option<Vec<u8>>,
    /// In a shallow clone, the path of another unmerged vault of an environment with this name:
    /// the history that would show whether it is this project's is cut.
    unmerged_unknown: Option<Vec<u8>>,
    /// Where git can witness the vault's history: the repository that holds the project first,
    /// then each that holds it as a submodule, each where its history is full. None where there
    /// is no such repository or it has no commits.
    pub(crate) vault_histories: Vec<VaultHistory>,
    /// The environment's files as they were before git named HEAD and before the first of them was
    /// read.
    on_disk: EnvFiles,
}

/// What the committed history says of one environment ([`Project::rollback_guard`]).
struct Witnessed {
    guard: RollbackGuard,
    vault_histories: Vec<VaultHistory>,
    /// The anchor that the roster is verified against: that of `config.toml`, except for an
    /// environment that an upgrade left behind.
    anchor: String,
    older_anchors: Vec<String>,
}

impl Verified {
    /// Refuse `armored`, read from `vault.enc`, when it is not the file that was there before git
    /// named HEAD: the history that was read says nothing about a later one.
    fn refuse_another_vault(&self, env: &str, armored: &[u8]) -> Result<()> {
        let [_, _, vault] = &self.on_disk;
        if vault.as_deref() == Some(&crate::history::digest(armored)) {
            return Ok(());
        }
        Err(Error::ChangedOnDisk {
            env: env.to_string(),
        })
    }

    /// The maintainer who signed the roster, as the roster before it lists them, or version 1
    /// itself. `None` for one of schema 1, which does not say (docs/SPEC.md §4.3).
    pub fn signer(&self) -> Option<&Member> {
        let before = self.chain.roster_at(self.roster.roster_version - 1);
        before
            .unwrap_or(&self.roster)
            .member_by_sign_pubkey(self.roster.signed_by.as_deref()?)
    }

    /// Whether the project has two signatures and so has this environment.
    pub fn has_two_signatures(&self) -> bool {
        is_dual_anchor(&self.anchor) && self.roster.has_two_signatures()
    }

    /// Whether the holder of `anchor`, one over three keys, signed the first roster here that has two
    /// signatures.
    fn was_upgraded_by(&self, anchor: &str) -> bool {
        self.chain.verify_upgrade(&self.roster, anchor).is_ok()
    }

    /// What a shallow clone cannot check while a merge is open: whether an unmerged vault at
    /// another path is this one, from before the project folder moved. A full clone refuses then.
    pub fn open_merge_warning(&self, project: &Project) -> Option<String> {
        let path = self.unmerged_unknown.as_deref()?;
        Some(format!(
            "git has an open merge conflict in a '{}' vault at {}. If the project folder moved from \
             there, the vault here does not hold the changes of the other side, and a shallow clone \
             cannot show that. Run `{} fetch --unshallow` before you commit the merge",
            self.roster.env,
            dotenv::quoted_path(git::path_from_bytes(path)),
            project.printed_git()
        ))
    }

    /// Refuse while git has the vault unmerged at another path: the file at this one holds the
    /// changes of one side only, and the unmerged entry holds those of the other.
    fn refuse_a_moved_side(&self, env: &str) -> Result<()> {
        match &self.unmerged_elsewhere {
            Some(path) => Err(Error::MovedInMerge {
                env: env.to_string(),
                path: git::path_from_bytes(path).to_path_buf(),
            }),
            None => Ok(()),
        }
    }
}

/// The SHA-256 of `chain.json`, `keys.json` and `vault.enc`, each `None` where it cannot be read.
type EnvFiles = [Option<String>; 3];

/// A repository whose history witnesses the vault's: the commit its HEAD named when the roster
/// was verified, which the history is read from, and every path in it that the vault can have
/// been committed at, as git spells each: the vault's own path first in the repository that holds
/// the project, then the `vault.enc` beside each `keys.json` of this environment and project that
/// history holds. A project folder can be moved, or replaced by a submodule, and a version
/// replaced in the folder it was in is not new again in the one it is in now.
#[derive(Debug, Clone)]
pub(crate) struct VaultHistory {
    repo: PathBuf,
    head: String,
    paths: Vec<Vec<u8>>,
}

/// An older version of a vault put back: what replaced it, and how it was put back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replay {
    pub by: git::Replacement,
    /// The file is new, and the signed payload in it is the older version's: someone who can open
    /// the vault decrypted that version and encrypted it again. Only a read with a key sees it.
    pub encrypted_again: bool,
}

/// The `.bitfort` directory name, found by walking up from the working directory.
pub const DIR_NAME: &str = ".bitfort";
const ENVIRONMENTS: &str = "environments";
const CONFIG_FILE: &str = "config.toml";
const ROSTER_FILE: &str = "keys.json";
const CHAIN_FILE: &str = "chain.json";
const VAULT_FILE: &str = "vault.enc";
const SCAN_IGNORE_FILE: &str = "scan-ignore";
/// The dotenv names that git must ignore in the project root whether a file has the name or
/// not: the ones a project starts with.
const DOTENV_PROBES: [&str; 2] = [".env", ".env.local"];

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
    /// Write `contents` to `target`'s staging path, at the process umask's permissions, and fsync
    /// them where `durable` asks for it.
    fn write(target: &Path, contents: &[u8], seq: u64, durable: bool) -> Result<Self> {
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
            .and_then(|()| if durable { f.sync_all() } else { Ok(()) })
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
/// `/dev/zero` would never end. A file such as `/proc/self/pagemap`, which procfs calls regular,
/// is read up to [`FILE_LIMIT`]. A link to a missing file reads as no file.
fn read_agent_file(path: &Path) -> AgentRead {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("it could not be read"),
        Ok(meta) if !meta.is_file() => Err("it is not a regular file"),
        Ok(_) => match read_capped_text(path, FILE_LIMIT) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Err("it is not UTF-8 text"),
            Err(e) if e.kind() == std::io::ErrorKind::FileTooLarge => {
                Err("it is larger than 16 MiB")
            }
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

/// [`write_atomic`] without the flush to disk, for a file nothing depends on surviving a crash.
pub(crate) fn replace_file(path: &Path, contents: &[u8]) -> Result<()> {
    Staged::write(path, contents, next_seq(), false)?.publish()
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
    Staged::write(path, contents, seq, true)?.publish()?;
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

/// Who signed a committed vault that names its roster by digest.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Author {
    /// A member of the roster it names, which is in the verified line, and still a member.
    Member,
    /// A member of that roster who has left. One can write a vault for it after the removal too.
    Former,
    /// It is not a vault of this environment: that of another one, or of a competing roster,
    /// committed here, or a forged one.
    Foreign,
}

/// The author of each version in `named` ([`crate::history::Payloads::named`]).
fn authors(
    verified: &Verified,
    named: Vec<([u8; 32], NamedRoster)>,
) -> Result<HashMap<[u8; 32], Author>> {
    let line = verified
        .chain
        .rosters
        .iter()
        .chain([&verified.roster])
        .map(|roster| Ok((roster.digest()?, roster)))
        .collect::<Result<HashMap<_, _>>>()?;
    let signed = |roster: &Roster, named: &NamedRoster| {
        roster
            .member_by_sign_pubkey(&named.signer)
            .is_some_and(|m| {
                named.pq_signer.is_none() || named.pq_signer.as_deref() == m.pq_pubkey()
            })
    };
    Ok(named
        .into_iter()
        .map(|(version, named)| {
            let author = match line.get(&named.digest) {
                Some(roster)
                    if signed(roster, &named)
                        && roster.has_two_signatures() == named.pq_signer.is_some() =>
                {
                    if signed(&verified.roster, &named) {
                        Author::Member
                    } else {
                        Author::Former
                    }
                }
                _ => Author::Foreign,
            };
            (version, author)
        })
        .collect())
}

/// Refuse a vault that does not name its roster by digest when `listing`, the history it is in,
/// holds one of this environment that does, as `authors` says. A foreign one does not count: it
/// would refuse the vault of a team that has not written the newer format yet.
///
/// When every member who signed such a vault has left, this gives the commit of the newest one
/// instead. It is not one to restore, and the caller refuses with `rotate` as the way out: else a
/// removed member could refuse the team's vault for good.
fn refuse_old_format(
    env: &str,
    listing: &VaultListing,
    authors: &HashMap<[u8; 32], Author>,
) -> Result<Option<String>> {
    let newest = |author: Author| {
        let holds = |held: &git::Held<[u8; 32]>| match held {
            git::Held::Version(version) => authors.get(version) == Some(&author),
            _ => false,
        };
        let revision = listing.revisions.iter().find(|r| r.held.iter().any(holds));
        revision.map(|r| r.commit.clone())
    };
    match newest(Author::Member) {
        Some(commit) => Err(Error::OldVaultFormat {
            env: env.to_string(),
            commit,
            former_member: false,
        }),
        None => Ok(newest(Author::Former)),
    }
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

    match Vault::decrypt_ancestor(&armored, key, &verified.roster, &verified.chain, env) {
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
/// caller), returning the `/`-joined repo-root-relative path that git expects in an index
/// spec (`:2:<path>`) or a pathspec. Callers are confirmed inside a repo, so a `target` outside
/// `root` is anomalous and fails closed with an error.
///
/// **Lexical, never through a symlink.** Every `target` is built from the project root, which
/// `discover` and `init` canonicalized, so it already shares `root`'s form. Git tracks a symlink
/// as its own path, and the path that matters is the one bitfort reads: resolving a link would
/// name whatever file the link leads to. A component that is not UTF-8 fails for the same
/// reason: dropping it would name a different file.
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

/// What replaced `version` in the first of `listings` that shows a replacement, each the history
/// of one of `histories`, in their order. Only the repository that holds the project, the first,
/// names a version to restore: a commit of another repository cannot be read here, so it is
/// named as the one that replaced this version. `restorable` is that of [`git::replaced_by`].
fn first_replacement(
    histories: &[VaultHistory],
    listings: &[&[git::Revision<[u8; 32]>]],
    version: &[u8; 32],
    restorable: impl Fn(&[u8; 32]) -> bool,
) -> Option<git::Replacement> {
    histories
        .iter()
        .zip(listings)
        .enumerate()
        .find_map(|(at, (history, listing))| {
            git::replaced_by(listing, &history.paths, version, &restorable).map(|replacement| {
                match replacement {
                    git::Replacement::Newer(commit) | git::Replacement::Moved { commit, .. }
                        if at > 0 =>
                    {
                        git::Replacement::Replaced(commit)
                    }
                    replacement => replacement,
                }
            })
        })
}

/// `name` as a disk that ignores case compares it: ASCII lowercase, and the folds that reach
/// ASCII on macOS (`ſ` and the Kelvin sign are `s` and `k`; `ß`, `ẞ` and the ligatures `ﬀ` to
/// `ﬆ` are the letters they stand for). Any other character is kept, and cannot equal an ASCII
/// name.
fn fold_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '\u{17F}' => out.push('s'),
            '\u{212A}' => out.push('k'),
            '\u{DF}' | '\u{1E9E}' => out.push_str("ss"),
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            c => out.push(c.to_ascii_lowercase()),
        }
    }
    out
}

/// The environment (folded) and the roster or chain file that a committed path names, when its
/// last four names are a `.bitfort` (in ASCII case), `environments`, an environment and `keys.json`
/// or `chain.json`, each compared as the disk compares it. What is above `.bitfort` does not matter.
fn signed_name(path: &[u8]) -> Option<(String, &'static str)> {
    let mut parts = path.rsplit(|&b| b == b'/').map(std::str::from_utf8);
    let file = fold_name(parts.next()?.ok()?);
    let env = fold_name(parts.next()?.ok()?);
    let environments = fold_name(parts.next()?.ok()?);
    let bitfort = parts.next()?.ok()?;
    if !bitfort.eq_ignore_ascii_case(DIR_NAME) || environments != ENVIRONMENTS {
        return None;
    }
    let file = [ROSTER_FILE, CHAIN_FILE]
        .into_iter()
        .find(|name| *name == file)?;
    Some((env, file))
}

/// Whether a roster is one of the project and the environment that `current` names.
fn of_env(current: &Roster) -> impl Fn(&Committed) -> bool + '_ {
    |roster| roster.project_id() == current.project_id && roster.env() == current.env
}

/// Those of `files` that a commit in the history of `from` wrote.
fn in_history_of(
    repository: &Path,
    from: &[String],
    files: &[git::Written],
) -> Result<Vec<git::Written>> {
    let reached = git::history_of(repository, from)?;
    Ok(files
        .iter()
        .filter(|(commit, _, _)| reached.contains(commit))
        .cloned()
        .collect())
}

/// The refusal of a `config.toml` that names `current`, where the history names `first`.
fn another_project(first: &ProjectKey, current: &ProjectKey) -> Error {
    // Unsigned fields, so any character can be in them.
    let shown = |field: &str| dotenv::escaped(field.as_bytes());
    Error::Verification(format!(
        "config.toml names another project than the first one committed in this history: that one \
         has trust anchor {} and project id {}, and this one has trust anchor {} and project id \
         {}. Someone who can push can replace the whole `.bitfort` with their own, so every \
         command refuses. If your team did not start the project again, take the change out with \
         `git revert`. If a maintainer confirms the new values outside the repository, set \
         {ENV_ANCHOR} to `<trust anchor>/<project id>` with those values.",
        shown(&first.anchor),
        shown(&first.project_id),
        shown(&current.anchor),
        shown(&current.project_id),
    ))
}

/// Where one version of a signed file was committed in a repository.
#[derive(Default)]
struct Places<'a> {
    paths: BTreeSet<&'a [u8]>,
    /// Each commit, with one of the paths it wrote.
    commits: BTreeMap<&'a str, &'a [u8]>,
}

/// The rosters of one project and environment in the history of a repository.
struct CommittedRosters<'a> {
    /// Those that a `keys.json` holds.
    keys: Vec<Link<'a>>,
    /// Those that a `chain.json` holds.
    chained: Vec<Link<'a>>,
    /// The `vault.enc` path of every folder that held one of `keys`.
    vaults: BTreeSet<Vec<u8>>,
}

impl<'a> CommittedRosters<'a> {
    fn all(&self) -> impl Iterator<Item = &Link<'a>> {
        self.keys.iter().chain(&self.chained)
    }
}

/// The most bytes of a `config.toml` or a `scan-ignore` that bitfort reads. `init` writes a
/// config of a few hundred, and a list of names to skip is not much longer.
const TEXT_LIMIT: u64 = 64 * 1024;

/// The most bytes of a `.env*` file, an `AGENTS.md` or a `CLAUDE.md` that bitfort reads. A vault
/// value can be 512 KiB, so a dotenv file holds many such values before it reaches this.
pub const FILE_LIMIT: u64 = 16 * MIB;
const MIB: u64 = 1024 * 1024;
// [`read_agent_file`] gives the limit in words, as [`read_capped`] does.
const _: () = assert!(FILE_LIMIT == 16 * MIB);

/// The bytes of the file at `path`, through a link, when it holds at most `limit`; a larger file
/// is an error ([`std::io::ErrorKind::FileTooLarge`]) before more is read. A link that a
/// repository commits can name a file that does not end, such as `/proc/self/pagemap` on Linux,
/// and procfs gives its size as 0, so only the bytes read count. Any kind of file is read, a
/// pipe included: a caller that must not wait for a writer refuses anything but a regular file
/// first.
pub fn read_capped(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    let size = file.metadata().map_or(0, |meta| meta.len().min(limit));
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        let size = if limit.is_multiple_of(MIB) {
            format!("{} MiB", limit / MIB)
        } else {
            format!("{limit} bytes")
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("it is larger than {size}"),
        ));
    }
    Ok(bytes)
}

/// [`read_capped`] as UTF-8 text. The size is checked before the text: the limit can fall
/// inside a character.
pub fn read_capped_text(path: &Path, limit: u64) -> std::io::Result<String> {
    String::from_utf8(read_capped(path, limit)?)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "it is not UTF-8 text"))
}

/// The text of the `config.toml` or `scan-ignore` at `path`, through a link (a `scan-ignore`
/// that is one is refused before this reads it). Anything but a regular file, and a file larger
/// than [`TEXT_LIMIT`], is an error before more is read: a FIFO would wait for a writer, a device
/// such as `/dev/zero` or a file such as `/proc/self/pagemap` would not end, and a large file
/// would slow every command.
fn read_small_text(path: &Path) -> std::io::Result<String> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("it is not a regular file"));
    }
    read_capped_text(path, TEXT_LIMIT)
}

/// Whether a tracked path names the vault of an environment `env`, in any project folder.
fn is_vault_of(env: &str, path: &[u8]) -> bool {
    let vault = format!("{DIR_NAME}/{ENVIRONMENTS}/{env}/{VAULT_FILE}");
    path.strip_suffix(vault.as_bytes())
        .is_some_and(|above| above.is_empty() || above.ends_with(b"/"))
}

/// Whether a tracked path names a `config.toml` directly in a `.bitfort` folder, each name
/// compared as a disk that ignores case compares it ([`fold_name`]; `.bitfort` folds by ASCII
/// case only). What is above `.bitfort` does not matter.
fn config_name(path: &[u8]) -> bool {
    let mut parts = path.rsplit(|&b| b == b'/');
    let (Some(file), Some(bitfort)) = (parts.next(), parts.next()) else {
        return false;
    };
    bitfort.eq_ignore_ascii_case(DIR_NAME.as_bytes())
        && std::str::from_utf8(file).is_ok_and(|file| fold_name(file) == CONFIG_FILE)
}

/// [`dotenv::shell_word`] of `word` for a git command in a message, or a placeholder where no
/// command can hold it. Whoever can push names the folders in a path, and a person pastes this.
fn printed(word: &str) -> String {
    dotenv::shell_word(word.as_ref()).unwrap_or_else(|| "'<PATH>'".into())
}

/// [`printed`] of the pathspec that names `path`, from the top of the work tree, and nothing else.
fn printed_from_top(path: &str) -> String {
    printed(&format!(":(top,literal){path}"))
}

/// The names `dir` lists, none when it cannot be read.
fn names_in(dir: &Path) -> Vec<OsString> {
    std::fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default()
}

/// Whether `path` exists and is not one of the names its folder lists (`listing`): the disk
/// opens it by a name that is not the one it is listed under, as one that ignores case does.
fn named_otherwise(listing: &[OsString], path: &Path) -> bool {
    path.exists()
        && !listing
            .iter()
            .any(|name| Some(name.as_os_str()) == path.file_name())
}

/// Whether `a` and `b` are one file or folder on disk, whatever each is called.
fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        matches!(
            (a.symlink_metadata(), b.symlink_metadata()),
            (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino())
        )
    }
    #[cfg(not(unix))]
    {
        matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
    }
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
        ours_replaced_by: Option<Replay>,
        theirs_replaced_by: Option<Replay>,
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

/// The refusal of a path that leads git to record a write somewhere else.
fn redirected(path: &Path, what: &str, fix: &str) -> Result<()> {
    Err(Error::Verification(format!(
        "{} {what}, and anti-rollback may not read all of the history there. bitfort reads and \
         writes its files only at their own path in the project's repository. {fix}",
        dotenv::quoted_path(path)
    )))
}

/// The commands that move an index entry to the path bitfort uses, both relative to the work-tree
/// root. `git` is from [`Project::printed_git`].
fn tracked_repair(git: &str, tracked: &str, exact: &str) -> String {
    format!(
        "Run `{git} rm --cached -r -- {}` and then `{git} add -- {}`.",
        printed_from_top(tracked),
        printed_from_top(exact)
    )
}

/// What git answers about the repository as a whole, the same for every environment. A command that
/// verifies several environments and writes nothing passes one from [`Project::view`] to
/// [`Project::verify_roster_in`], so git is asked once. After a write, take a new one.
/// Only an answer is kept: a question that failed is asked again, and fails for each environment.
#[derive(Default)]
pub struct RepoView {
    /// The files of each environment as they were before git was asked. The answers say nothing
    /// about later ones. `None` in a view for one environment, which is asked for its files itself.
    files: Option<HashMap<String, EnvFiles>>,
    /// From [`Project::indexed_files`].
    index: OnceLock<Vec<git::IndexEntry>>,
    /// From [`Project::repo_state`].
    state: OnceLock<git::RepoState>,
}

/// The value in `cell`, or the one `ask` gives, which it then holds.
fn kept<T>(cell: &OnceLock<T>, ask: impl FnOnce() -> Result<T>) -> Result<&T> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = ask()?;
    Ok(cell.get_or_init(|| value))
}

/// A located BitFort project. `root` is the directory that *contains* `.bitfort/`
/// (typically the repo root), so `run` finds the vault from any subdirectory.
#[derive(Debug, Clone)]
pub struct Project {
    root: PathBuf,
    /// What the anti-rollback walks of each repository found, read once per process and kept
    /// between runs (see [`crate::history`]).
    histories: crate::history::Histories,
    /// The work tree that holds the project and whether its history is shallow, once git has
    /// found one (see [`Project::located`]).
    located: OnceLock<(PathBuf, bool)>,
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
                    histories: Default::default(),
                    located: OnceLock::new(),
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
        let project = Self {
            root,
            histories: Default::default(),
            located: OnceLock::new(),
        };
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
        let path = self.gitignore_path();
        // Only a genuinely absent file may start from empty. Any other read failure - a
        // `.gitignore` that is not valid UTF-8, or one this process cannot read - used to
        // become "" through `unwrap_or_default`, and the rewrite below then replaced the
        // user's whole ignore list with a single `.env*` line.
        let existing = match self.read_gitignore() {
            Ok(text) => text,
            Err(e) => {
                return Err(Error::Project(format!(
                    "cannot read {}: {e}. Refusing to rewrite it; make it a regular file that \
                     holds the line `.env*`.",
                    path.display()
                )))
            }
        };
        // The line alone does not make git ignore `.env`: a later `!.env` undoes it, and git
        // skips a `.gitignore` over 100 MiB. In a git work tree git also has to agree, and a
        // `.env*` added last wins over the rules before it. Outside one, the line is all there is.
        if Self::ignores_dotenv(&existing)
            && self
                .dotenv_not_ignored(&[])?
                .is_none_or(|names| names.is_empty())
        {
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

    /// The dotenv names in the project root that git does not ignore, for `status` and `init`
    /// (invariant 1: a plaintext dotenv must stay uncommittable): `.env`, `.env.local` and each of `files`
    /// that is not a template, whether it exists or not. `None` outside a git work tree, where
    /// nothing commits a file.
    ///
    /// Git answers, from the top of the work tree ([`git::ignored_by_rules`]): a rule can be in
    /// any `.gitignore` above the file, in `.git/info/exclude` or in `core.excludesFile`, a
    /// later `!` rule undoes an earlier one, and git skips a `.gitignore` over 100 MiB. The
    /// rules alone decide, so a tracked file the rules match counts as ignored: `status`
    /// reports it as tracked.
    pub fn dotenv_not_ignored(&self, files: &[DotenvFile]) -> Result<Option<Vec<OsString>>> {
        let Some(root) = self.git_root()? else {
            return Ok(None);
        };
        // The files are the entries of one folder, so only a probe can repeat a name.
        let mut names: Vec<OsString> = DOTENV_PROBES.map(OsString::from).to_vec();
        for file in files.iter().filter(|file| !file.template) {
            let name = file.path.file_name().unwrap_or_default();
            if !DOTENV_PROBES.iter().any(|probe| name == *probe) {
                names.push(name.to_os_string());
            }
        }
        let prefix = self.prefix_in(&root)?;
        let paths: Vec<Vec<u8>> = names
            .iter()
            .map(|name| [prefix.as_bytes(), name.as_encoded_bytes()].concat())
            .collect();
        let ignored: HashSet<Vec<u8>> = git::ignored_by_rules(&root, &paths)?.into_iter().collect();
        Ok(Some(
            names
                .into_iter()
                .zip(paths)
                .filter(|(_, path)| !ignored.contains(path))
                .map(|(name, _)| name)
                .collect(),
        ))
    }

    fn gitignore_path(&self) -> PathBuf {
        self.root.join(".gitignore")
    }

    /// The text of the repo-root `.gitignore`, empty when there is none, read as git reads it:
    /// git does not follow a `.gitignore` that is a link, so its rules do not apply, and neither
    /// does this. Anything but a regular file is an error before it is opened: a FIFO would wait
    /// for a writer, and a device such as `/dev/zero` would never end.
    fn read_gitignore(&self) -> std::io::Result<String> {
        let path = self.gitignore_path();
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(e),
            Ok(meta) if meta.is_symlink() => Err(std::io::Error::other(
                "it is a symbolic link, which git does not follow",
            )),
            Ok(meta) if !meta.is_file() => Err(std::io::Error::other("it is not a regular file")),
            Ok(_) => std::fs::read_to_string(&path),
        }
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
        // One git call for every file, from the work-tree root (see [`git::repo_root`]).
        // Outside a git work tree nothing is tracked. `depth` is the number of folders between
        // the root and the project folder.
        let (tracked, depth) = match self.git_root()? {
            Some(root) if !paths.is_empty() => {
                let prefix = self.prefix_in(&root)?;
                // Literal up to the project folder, so a folder name holding a glob character
                // matches only itself; `*` in glob magic stops at a `/`.
                let mut escaped = String::new();
                for c in prefix.chars() {
                    if matches!(c, '*' | '?' | '[' | '\\') {
                        escaped.push('\\');
                    }
                    escaped.push(c);
                }
                // Without case where git ignores it too: git keeps the folder's spelling from when
                // it was added, and a disk that ignores case opens `App/` by `app/`. Where case
                // counts, `App/` is another folder.
                let magic = if git::ignores_case(&root)? {
                    "glob,icase"
                } else {
                    "glob"
                };
                let exact = format!(":({magic}){escaped}.env");
                let named = format!(":({magic}){escaped}.env.*");
                (
                    git::tracked(&root, &[&exact, &named])?,
                    prefix.matches('/').count(),
                )
            }
            _ => (Vec::new(), 0),
        };
        // A pathspec also matches the files below a folder named `.env`, so a tracked path
        // counts only when it sits directly in the project folder: `depth` folders deep. It is
        // compared by the last name, because git may spell the folder otherwise than the disk
        // does (on macOS it composes Unicode, a folder stored decomposed included).
        Ok(paths
            .into_iter()
            .map(|path| {
                let name = path.file_name().unwrap_or_default().as_encoded_bytes();
                DotenvFile {
                    tracked: tracked.iter().any(|t| {
                        t.iter().filter(|&&b| b == b'/').count() == depth
                            && t.rsplit(|&b| b == b'/').next() == Some(name)
                    }),
                    template: dotenv::is_template(name),
                    path,
                }
            })
            .collect())
    }

    /// The project folder as a path from `root`, the top of its work tree, with a `/` after
    /// it, or empty when the two are one folder: what goes before a name in the folder.
    fn prefix_in(&self, root: &Path) -> Result<String> {
        let mut prefix = relativize_under_root(root, &self.root)?;
        if !prefix.is_empty() {
            prefix.push('/');
        }
        Ok(prefix)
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
            Ok(bytes) => Chain::from_json(&bytes).map_err(|e| self.conflict_or(e, &path, &bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Chain::new()),
            Err(e) => Err(Error::file("read", &path, e)),
        }
    }

    /// Write an environment's roster chain as pretty JSON (stable, diff-friendly).
    pub fn save_chain(&self, env: &str, chain: &Chain) -> Result<()> {
        self.create_env_dir(env)?;
        write_atomic(&self.chain_path(env), pretty_json(chain)?.as_bytes())
    }

    /// Create an environment's directory, and its parents, if they do not exist. Every write
    /// of an environment's files comes through here, so a folder git would record elsewhere is
    /// refused before the write, as [`Self::verify_roster`] refuses it before a read.
    fn create_env_dir(&self, env: &str) -> Result<()> {
        let root = self.git_root()?;
        self.refuse_redirected_paths(env, root.as_deref())?;
        if let Some(root) = &root {
            self.refuse_redirected_entries(env, root, &self.indexed_files(Some(root))?)?;
        }
        let dir = self.env_dir(env);
        std::fs::create_dir_all(&dir).map_err(|e| Error::file("create", &dir, e))
    }

    /// The chain with `superseded` recorded as a predecessor, or `None` when it is already
    /// the tail - which is what re-running an interrupted amendment finds.
    fn amended_chain(superseded: &Verified) -> Result<Option<Chain>> {
        let mut chain = superseded.chain.clone();
        let tail = chain.rosters.last().map(|r| r.digest()).transpose()?;
        if tail == Some(superseded.roster.digest()?) {
            return Ok(None);
        }
        chain.append(superseded.roster.clone())?;
        Ok(Some(chain))
    }

    /// Persist a roster amendment together with the vault re-encrypted to it: `chain.json`,
    /// `keys.json` and `vault.enc` in one staged write. `vault` must have been decrypted
    /// against `superseded` and `identity` must be a member of `next`, which signs it.
    /// Refused where the files changed since `superseded` was verified.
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
        superseded: &Verified,
        next: &Roster,
        vault: &Vault,
        identity: &Identity,
    ) -> Result<()> {
        self.create_env_dir(env)?;
        let armored = vault_bytes(vault, next, identity)?;

        let mut staged = Vec::with_capacity(3);
        if let Some(chain) = Self::amended_chain(superseded)? {
            staged.push(Staged::write(
                &self.chain_path(env),
                pretty_json(&chain)?.as_bytes(),
                next_seq(),
                true,
            )?);
        }
        staged.push(Staged::write(
            &self.roster_path(env),
            pretty_json(next)?.as_bytes(),
            next_seq(),
            true,
        )?);
        staged.push(Staged::write(
            &self.vault_path(env),
            armored.as_bytes(),
            next_seq(),
            true,
        )?);

        self.refuse_a_changed_env(env, &superseded.on_disk)?;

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
    /// walks this list. With no `environments/` there is none: git keeps no empty folder.
    pub fn environments_on_disk(&self) -> Result<Vec<String>> {
        let dir = self.bitfort_dir().join(ENVIRONMENTS);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::file("read", &dir, e)),
        };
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
        let text = read_small_text(&path).map_err(|e| Error::file("read", &path, e))?;
        Config::from_toml(&text)
    }

    /// Apply `edit` to `config.toml` as it is now. A command that writes back the one it read at
    /// its start drops what another command wrote in between, such as a new environment. Returns
    /// what `edit` returns.
    pub fn update_config<T>(&self, edit: impl FnOnce(&mut Config) -> Result<T>) -> Result<T> {
        let mut config = self.load_config()?;
        let result = edit(&mut config)?;
        self.save_config(&config)?;
        Ok(result)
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
            return Err(Error::UnknownEnv {
                name: env.to_string(),
                known: config.environments.clone(),
            });
        }
        Ok(env.to_string())
    }

    /// The `default_env` that the last command in this work tree saw, or in any one of the clone
    /// where this one has no record, if `config` has another one now and a command uses it
    /// (`uses_default`). The one `config` has is then kept in its place, so a change is told once.
    ///
    /// `config.toml` is unsigned: whoever can push can send a command with no `--env` to another
    /// environment that the user is a member of. The git directory is the one place a push cannot
    /// write. Where there is none, or it cannot be read or written, nothing is told: a new clone
    /// has nothing to compare with.
    pub fn default_env_before(&self, config: &Config, uses_default: bool) -> Option<String> {
        /// The value that any work tree saw last. The others are named by their git directory,
        /// below the common one: empty for the main work tree, else `worktrees/<name>`.
        const LAST: &str = "last";
        let (own, common) = git::git_dirs_on_disk(&self.git_root().ok()??)?;
        let tree = own.strip_prefix(&common).unwrap_or(&own).to_string_lossy();
        let dir = common.join("bitfort");
        let file = dir.join("default-env");
        // By project id: a repository can hold several projects.
        let mut kept: BTreeMap<String, BTreeMap<String, String>> = std::fs::read(&file)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let seen = kept.entry(config.project_id.clone()).or_default();
        let before = seen.get(&*tree).or_else(|| seen.get(LAST)).cloned();
        let changed = before.as_ref().is_some_and(|b| *b != config.default_env);
        let is_kept = [&*tree, LAST]
            .iter()
            .all(|name| seen.get(*name) == Some(&config.default_env));
        if is_kept || (changed && !uses_default) {
            return None;
        }
        for name in [&*tree, LAST] {
            seen.insert(name.to_string(), config.default_env.clone());
        }
        if std::fs::create_dir_all(&dir).is_ok() {
            let _ = replace_file(&file, pretty_json(&kept).ok()?.as_bytes());
        }
        before.filter(|_| changed)
    }

    /// Load and parse an environment's roster.
    pub fn load_roster(&self, env: &str) -> Result<Roster> {
        let path = self.roster_path(env);
        let bytes = std::fs::read(&path).map_err(|e| Error::file("read", &path, e))?;
        Roster::from_json(&bytes).map_err(|e| self.conflict_or(e, &path, &bytes))
    }

    /// `err`, or [`Error::Conflicted`] when `bytes`, the file at `path` that failed to parse or
    /// to decrypt, hold git conflict markers. Checked only after a failure, so a healthy read
    /// pays nothing for it, and the read still fails: only the message changes.
    fn conflict_or(&self, err: Error, path: &Path, bytes: &[u8]) -> Error {
        if !crate::resolve::has_conflict_markers(&String::from_utf8_lossy(bytes)) {
            return err;
        }
        // Relative to the project, as git names the file in its own conflict report.
        Error::Conflicted {
            path: path.strip_prefix(self.root()).unwrap_or(path).to_path_buf(),
        }
    }

    /// The merge or rebase stopped part way in the repository that holds the project, if any:
    /// [`git::operation_in_progress`] of [`Self::git_root`].
    pub fn operation_in_progress(&self) -> Option<git::Operation> {
        self.git_root()
            .ok()
            .flatten()
            .and_then(|root| git::operation_in_progress(&root))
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
        verified.refuse_a_moved_side(env)?;
        let path = self.vault_path(env);
        // Name the file: a bare `No such file or directory` from `set`/`rotate`/`import`
        // gives the user nothing to act on.
        let armored = std::fs::read_to_string(&path).map_err(|e| Error::file("read", &path, e))?;
        verified.refuse_another_vault(env, armored.as_bytes())?;
        if self.is_one_side(armored.as_bytes(), verified)? {
            return Err(Error::OpenMerge {
                env: env.to_string(),
            });
        }
        Vault::decrypt(&armored, key, &verified.roster, &verified.chain, env)
            .map_err(|e| self.conflict_or(e, &path, armored.as_bytes()))
    }

    /// The vault of `env` when an upgrade stopped between the roster and the vault: the roster is the
    /// first one with two signatures, and the vault was written for the one before it
    /// (docs/SPEC.md §4.6). `None` in every other state, which [`Self::load_vault`] judges.
    ///
    /// Refused when the upgrade was started by another person than `identity`, in a shallow clone, and
    /// when the history holds a vault with two signatures: then the upgrade was finished, and someone
    /// put this older one back.
    pub fn load_half_upgraded_vault(
        &self,
        env: &str,
        identity: &Identity,
        verified: &Verified,
    ) -> Result<Option<Vault>> {
        if !verified.roster.has_two_signatures() {
            return Ok(None);
        }
        if !verified.was_upgraded_by(&identity.dual_anchor()) {
            return Err(Error::Verification(format!(
                "another person started to upgrade '{env}', and only that person can finish it. If \
                 they cannot, use a history without that commit: a revert is refused as a downgrade."
            )));
        }
        if verified.guard == RollbackGuard::ShallowRepository {
            return Err(Error::Verification(format!(
                "a shallow clone can hide that the upgrade of '{env}' was finished"
            )));
        }
        let Some(before) = verified.chain.rosters.last() else {
            return Ok(None);
        };
        if before.has_two_signatures() {
            return Ok(None);
        }
        let path = self.vault_path(env);
        let armored = std::fs::read_to_string(&path).map_err(|e| Error::file("read", &path, e))?;
        verified.refuse_another_vault(env, armored.as_bytes())?;
        let Ok(vault) = Vault::decrypt(&armored, identity, before, &verified.chain, env) else {
            return Ok(None);
        };
        if vault.drift(before) != Drift::Current {
            return Ok(None);
        }
        let (Some(current), Some(listings)) = (vault.file(), self.vault_listings(verified)?) else {
            return Ok(Some(vault));
        };
        for (history, listing) in verified.vault_histories.iter().zip(&listings) {
            let paths = &history.paths[0];
            let mut found = self.histories.compare(
                &history.repo,
                paths,
                listing,
                &current,
                identity.as_ref(),
            )?;
            found.named.retain(|(_, named)| named.pq_signer.is_some());
            let counts = authors(verified, found.named)?;
            if counts.values().any(|author| *author != Author::Foreign) {
                return Err(Error::VaultOrigin(format!(
                    "the '{env}' vault was written before the upgrade to two signatures, and the \
                     history holds one that was written after it. Restore that one."
                )));
            }
        }
        Ok(Some(vault))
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
    ///
    /// Versions that hold the same signed payload are one version here. Every holder of a
    /// decryption key can decrypt an older vault and encrypt it again, which makes a file no
    /// commit holds, so the committed files are opened with `key` and compared by what a member
    /// signed ([`Histories::compare`]). A member who signs older values again wrote a new version.
    ///
    /// # Errors
    ///
    /// [`Error::OldVaultFormat`] when `vault` does not name its roster by digest and one in that
    /// history does (docs/SPEC.md §4.6).
    pub fn vault_replaced_by(
        &self,
        verified: &Verified,
        vault: &Vault,
        key: &impl AsRef<DecryptionKey>,
    ) -> Result<Option<Replay>> {
        let Some(current) = vault.file() else {
            return Ok(None);
        };
        let replay = self.vault_listings(verified).and_then(|listings| {
            listings.map_or(Ok(None), |listings| {
                self.replay_of(verified, &listings, &current, key.as_ref())
            })
        });
        self.histories.flush();
        replay
    }

    /// What replaced the version `current` has, or any version that holds the same signed payload,
    /// in `listings`, the history at each place in [`Verified::vault_histories`].
    fn replay_of(
        &self,
        verified: &Verified,
        listings: &[VaultListing],
        current: &VaultFile,
        key: &DecryptionKey,
    ) -> Result<Option<Replay>> {
        let histories = &verified.vault_histories;
        let as_committed = listings
            .iter()
            .map(|l| &l.revisions[..])
            .collect::<Vec<_>>();
        let mut signed_by = HashMap::new();
        let mut same = Vec::new();
        let mut by_former_member = None;
        for (history, listing) in histories.iter().zip(listings) {
            let found =
                self.histories
                    .compare(&history.repo, &history.paths[0], listing, current, key)?;
            let authors = authors(verified, found.named)?;
            if current.named_roster.is_none() {
                let commit = refuse_old_format(&verified.roster.env, listing, &authors)?;
                by_former_member = by_former_member.or(commit);
            }
            signed_by.extend(authors);
            same.push(found.same);
        }
        // Never name a vault of someone who is no member here as the one to restore.
        let restorable =
            |version: &[u8; 32]| matches!(signed_by.get(version), None | Some(Author::Member));
        let file_replaced =
            first_replacement(histories, &as_committed, &current.version, restorable);
        let replay = if same.iter().all(Vec::is_empty) {
            file_replaced.map(|by| Replay {
                by,
                encrypted_again: false,
            })
        } else {
            let united: Vec<_> = listings
                .iter()
                .zip(&same)
                .map(|(listing, same)| listing.united(same, &current.version))
                .collect();
            let united = united.iter().map(|l| &l[..]).collect::<Vec<_>>();
            first_replacement(histories, &united, &current.version, restorable).map(|by| Replay {
                by,
                encrypted_again: file_replaced.is_none(),
            })
        };
        // A replay is reported first: both have `rotate` as a way out, and it says more.
        match (replay, by_former_member) {
            (None, Some(commit)) => Err(Error::OldVaultFormat {
                env: verified.roster.env.clone(),
                commit,
                former_member: true,
            }),
            (replay, _) => Ok(replay),
        }
    }

    /// [`Self::vault_replaced_by`] for the environment's `vault.enc` as it is on disk, with no
    /// key: the version is the hash of the age file inside the armor, which needs no key to
    /// read, so `verify` and `status` without an identity, a CI gate's usual state, still see
    /// an older file put back. It does not see an older payload encrypted again, which only a
    /// key shows. The file is not authenticated here. A file that is not a vault, or no file,
    /// repeats nothing.
    pub fn vault_file_replaced_by(&self, env: &str, verified: &Verified) -> Result<Option<Replay>> {
        let listings = self.vault_listings(verified);
        self.histories.flush();
        let Some(listings) = listings? else {
            return Ok(None);
        };
        let listings: Vec<_> = listings.iter().map(|l| &l.revisions[..]).collect();
        let Some(armored) = self.vault_on_disk(env)? else {
            return Ok(None);
        };
        verified.refuse_another_vault(env, &armored)?;
        let replaced = crate::vault::version(&armored).and_then(|version| {
            // Who signed a version takes a key to read.
            first_replacement(&verified.vault_histories, &listings, &version, |_| true)
        });
        Ok(replaced.map(|by| Replay {
            by,
            encrypted_again: false,
        }))
    }

    /// The history of the vault from the commit HEAD named when the roster was verified, at every
    /// path the vault was committed at, in the repository that holds the project and in each that
    /// holds it as a submodule, in the order of [`Verified::vault_histories`]. `None` where git
    /// cannot witness a version: a repository with no commits has no history, so nothing in it
    /// was replaced.
    fn vault_listings(&self, verified: &Verified) -> Result<Option<Vec<VaultListing>>> {
        if verified.vault_histories.is_empty() || !verified.guard.can_witness_replays() {
            return Ok(None);
        }
        let read = |history: &VaultHistory| {
            self.histories
                .vault_history(&history.repo, &history.head, &history.paths)
        };
        // A superproject's history is a walk of its own, read beside the one of the repository
        // that holds the project.
        let listings: Result<Vec<_>> = std::thread::scope(|scope| {
            let others: Vec<_> = verified.vault_histories[1..]
                .iter()
                .map(|history| scope.spawn(move || read(history)))
                .collect();
            std::iter::once(read(&verified.vault_histories[0]))
                .chain(others.into_iter().map(|other| {
                    other
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                }))
                .collect()
        });
        listings.map(Some)
    }

    /// The path of this environment's `vault.enc` relative to the git root, for reading its
    /// history: as the index spells it, else as built from the project path, which is as good
    /// where nothing is tracked. [`Self::verify_roster`] finds it once and keeps it on
    /// [`Verified`].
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
    ///
    /// `index` is the listing from [`Self::indexed_files`]. A path in it that is the one built
    /// here, byte for byte, needs no question to git. That holds for ASCII only, which git does not
    /// compose; any other answer comes from git.
    fn history_rel(&self, env: &str, root: &Path, index: &[git::IndexEntry]) -> Result<String> {
        let lexical = relativize_under_root(root, &self.vault_path(env))?;
        if lexical.is_ascii() && index.iter().any(|entry| entry.path == lexical.as_bytes()) {
            return Ok(lexical);
        }
        if let Some(exact) = tracked_as(root, "literal", &lexical)? {
            return Ok(exact);
        }
        if let Some(other) = tracked_as(root, "icase,literal", &lexical)? {
            if git::ignores_case(root)? {
                let rename = format!(
                    "{} mv -- {} {}",
                    git::printed_in(root),
                    printed(&other),
                    printed(&lexical)
                );
                let other = crate::dotenv::escaped(other.as_bytes());
                return Err(Error::Verification(format!(
                    "git tracks the '{env}' vault as {other}, not as {lexical}. History is \
                     read at the exact name, so a vault recorded under another one escapes \
                     rollback protection. Rename it back with `{rename}`."
                )));
            }
        }
        Ok(lexical)
    }

    /// Refuse when a commit in `in_progress` was made on another roster that follows the same one
    /// as a roster in the verified line, and when none of them holds the other side of the vault:
    /// then nothing shows which roster that side was written for.
    ///
    /// [`Self::rollback_guard`] reads what an open merge brings in, for every command. The commit
    /// that a rebase or a cherry-pick replays, and those that a squash joins, never become part of
    /// this history, and in a rebase the roster there is meant to be replaced. So only `resolve`
    /// asks about them: it would encrypt the secrets of that commit to the members of this roster,
    /// one whom the other roster removed included, and no later check could see that.
    fn refuse_a_replayed_competitor(
        &self,
        env: &str,
        root: &Path,
        verified: &Verified,
        in_progress: &[String],
    ) -> Result<()> {
        let known = match &verified.vault_sides {
            Some([_, theirs]) => git::a_tree_holds(root, in_progress, theirs)?,
            None => false,
        };
        if !known {
            return Err(Error::UnknownSide {
                env: env.to_string(),
            });
        }
        let git::RepoState::Full { tips, .. } = self.repo_state()? else {
            return Ok(());
        };
        let mut from = tips.all();
        if in_progress.iter().all(|commit| from.contains(commit)) {
            return Ok(());
        }
        from.extend_from_slice(in_progress);
        let files = self.committed_signed_files(&[(root.to_path_buf(), from.clone())])?;
        let rosters =
            self.committed_rosters(root, &files[0], Some(env), of_env(&verified.roster))?;
        let config = self.load_config()?;
        Line::new(
            &verified.roster,
            &verified.chain,
            &config.trust_anchor_fingerprint,
            &verified.older_anchors,
        )?
        .refuse_competitors(&rosters.all().collect::<Vec<_>>(), true, || {
            git::ancestry(root, &from)
        })?;
        Ok(())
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
        let (Some(root), Some(rel)) = (self.git_root()?, verified.own_vault.clone()) else {
            return Ok(VaultConflict::NoRepository);
        };
        verified.refuse_a_moved_side(env)?;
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

        let in_progress = git::in_progress_heads(&root)?;
        self.refuse_a_replayed_competitor(env, &root, verified, &in_progress)?;
        let base = merge_base(base, key, verified, env, &rel)?;
        let ours = decrypt_stage(ours, "our side of", key, verified, env, &rel)?;
        let theirs = decrypt_stage(theirs, "their side of", key, verified, env, &rel)?;

        // `resolve` re-signs what it merges at the current roster version, so a side it
        // accepted would be trusted by every later read: each side gets the replay check the
        // file on disk gets. History is that of HEAD and of the other commit being merged,
        // which holds the change that replaced a side that came from a branch that never saw it.
        let (ours_replaced_by, theirs_replaced_by) = if verified.guard.can_witness_replays() {
            let listings = verified
                .vault_histories
                .iter()
                .enumerate()
                .map(|(at, history)| {
                    let mut from = vec![history.head.clone()];
                    if at == 0 {
                        from.extend(in_progress.iter().cloned());
                    }
                    VaultListing::read(&history.repo, &history.paths, &from)
                })
                .collect::<Result<Vec<_>>>()?;
            let replaced = |side: &Vault| {
                side.file().map_or(Ok(None), |current| {
                    self.replay_of(verified, &listings, &current, key.as_ref())
                })
            };
            (replaced(&ours)?, replaced(&theirs)?)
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

    /// The content of the environment's `vault.enc`, not authenticated, or `None` when there is
    /// no file.
    fn vault_on_disk(&self, env: &str) -> Result<Option<Vec<u8>>> {
        let path = self.vault_path(env);
        match std::fs::read(&path) {
            Ok(armored) => Ok(Some(armored)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::file("read", &path, e)),
        }
    }

    /// Whether the environment's `vault.enc` still waits for the merge git has open on it: it
    /// carries conflict markers, or it is one of the two sides unchanged, which is what git
    /// leaves where it does not merge the file as text. A vault bitfort wrote is neither, since
    /// each write encrypts it anew. A missing file waits for nothing.
    ///
    /// Read together with [`Self::load_vault_conflict`]: where that reports no conflict, only
    /// markers can be left, and the merge this file came from is gone.
    pub fn vault_awaits_merge(&self, env: &str, verified: &Verified) -> Result<bool> {
        let Some(armored) = self.vault_on_disk(env)? else {
            return Ok(false);
        };
        Ok(
            crate::resolve::has_conflict_markers(&String::from_utf8_lossy(&armored))
                || self.is_one_side(&armored, verified)?,
        )
    }

    /// Whether `armored`, read from `vault.enc`, is our side or their side of the merge git has
    /// open on it, line endings set aside. Asks git nothing when no merge is open.
    fn is_one_side(&self, armored: &[u8], verified: &Verified) -> Result<bool> {
        let Some(sides) = &verified.vault_sides else {
            return Ok(false);
        };
        let Some(root) = self.git_root()? else {
            return Ok(false);
        };
        let armored = git::without_crlf(armored);
        Ok(git::read_blobs(&root, sides)?
            .iter()
            .any(|side| git::without_crlf(side) == armored))
    }

    /// Sign `vault` as `identity`, encrypt it to every recipient in the `verified` roster, and
    /// write `vault.enc`. `identity` must be one of its members. See [`vault_bytes`] for the rule
    /// this refuses on the way out. Refused too where the environment's files changed since the
    /// roster was verified.
    ///
    /// This writes the vault alone. A membership change writes it with the roster it was
    /// encrypted to, through [`Self::commit_amendment`].
    pub fn save_vault(
        &self,
        env: &str,
        vault: &Vault,
        verified: &Verified,
        identity: &Identity,
    ) -> Result<()> {
        self.create_env_dir(env)?;
        let armored = vault_bytes(vault, &verified.roster, identity)?;
        self.refuse_a_changed_env(env, &verified.on_disk)?;
        write_atomic(&self.vault_path(env), armored.as_bytes())
    }

    /// Write the files of a new environment: `roster`, its first one, and an empty vault that
    /// `identity` signs. Refused where the environment has files by now.
    pub fn create_environment(
        &self,
        env: &str,
        roster: &Roster,
        identity: &Identity,
    ) -> Result<()> {
        let armored = vault_bytes(&Vault::new(env), roster, identity)?;
        if self.environment_exists(env) {
            return Err(Error::ChangedOnDisk {
                env: env.to_string(),
            });
        }
        self.save_roster(env, roster)?;
        write_atomic(&self.vault_path(env), armored.as_bytes())
    }

    fn env_files(&self, env: &str) -> EnvFiles {
        [
            self.chain_path(env),
            self.roster_path(env),
            self.vault_path(env),
        ]
        .map(|path| crate::history::digest_of(&path))
    }

    /// Refuse when the environment's files are not those of `before`. A command
    /// that waits for an answer leaves time for another one to finish: its secret would be lost,
    /// or, after a removal, the vault would be encrypted to the removed member again.
    fn refuse_a_changed_env(&self, env: &str, before: &EnvFiles) -> Result<()> {
        if self.env_files(env) == *before {
            return Ok(());
        }
        Err(Error::ChangedOnDisk {
            env: env.to_string(),
        })
    }

    /// The canonicalized git work-tree root containing this project, or `None` when it is not
    /// inside one. Canonicalized here because [`relativize_under_root`] requires it and each
    /// caller would otherwise have to remember. Each caller keeps its own policy for `None`:
    /// [`Self::require_git_root`] reports an error, and [`Self::load_vault_conflict`] reports
    /// [`VaultConflict::NoRepository`].
    ///
    /// # Errors
    ///
    /// A `.git` that git will not read, as [`git::repo_root`] reports it.
    pub fn git_root(&self) -> Result<Option<PathBuf>> {
        Ok(self
            .located()?
            .map(|(root, _)| root.canonicalize().unwrap_or(root)))
    }

    /// `git` for a printed command that acts on the repository that holds the project
    /// ([`git::printed_in`]), with the paths of [`Self::printed_path`]. It starts in the top folder
    /// of the work tree, never in the project folder: a commit can plant the files of a bare
    /// repository there, and git would run the programs that its `config` names.
    pub fn printed_git(&self) -> String {
        let root = self.git_root().ok().flatten();
        git::printed_in(root.as_deref().unwrap_or(&self.root))
    }

    /// `path`, a file or folder of the project, as the pathspec for a command of
    /// [`Self::printed_git`], or a placeholder where no command can hold it.
    pub fn printed_path(&self, path: &Path) -> String {
        let root = self.git_root().ok().flatten();
        path.strip_prefix(root.as_deref().unwrap_or(&self.root))
            .ok()
            .and_then(dotenv::pathspec)
            .unwrap_or_else(|| "'<PATH>'".into())
    }

    /// [`git::repo_state`] of the repository that holds the project, from the one [`Self::located`]
    /// keeps.
    fn repo_state(&self) -> Result<git::RepoState> {
        git::state_at(self.located()?)
    }

    /// [`git::locate`] for the project folder, asked once per process: every check that reads the
    /// repository asked again, a git process apiece. Only a repository found is kept, since
    /// `init` can create one later in the same process, and a refusal is asked again.
    fn located(&self) -> Result<Option<(PathBuf, bool)>> {
        if let Some(found) = self.located.get() {
            return Ok(Some(found.clone()));
        }
        let found = git::locate(&self.root)?;
        if let Some(found) = &found {
            let _ = self.located.set(found.clone());
        }
        Ok(found)
    }

    /// Whether the project sits inside a git work tree. Used by the `init` wizard to decide
    /// whether to offer `git init`. Verification does not consult this: the roster chain is
    /// read from `chain.json`, and the anti-rollback witness reports its own state through
    /// [`RollbackGuard`].
    ///
    /// # Errors
    ///
    /// A `.git` that git will not read, as [`git::repo_root`] reports it.
    pub fn in_git_work_tree(&self) -> Result<bool> {
        Ok(self.git_root()?.is_some())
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
        // `init` asks git only where a repository exists already. The wizard makes one after
        // it, so git is asked again before the `.gitignore` is committed.
        self.ensure_dotenv_gitignored()?;
        let mut rels = [self.bitfort_dir(), self.gitignore_path()]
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

    /// Whether the `git add` that `init` suggests must name the root `.gitignore`: no commit holds
    /// it as it is, so a clone would have no `.env*` rule (invariant 1). Not when git ignores it,
    /// because `git add` refuses it. Outside a git work tree, or when git cannot tell, it counts
    /// as not committed.
    ///
    /// # Errors
    ///
    /// A `.git` that git will not read, as [`git::repo_root`] reports it.
    pub fn gitignore_uncommitted(&self) -> Result<bool> {
        Ok(self.git_root()?.is_none_or(|root| {
            relativize_under_root(&root, &self.gitignore_path())
                .and_then(|rel| git::is_uncommitted(&root, &rel))
                .unwrap_or(true)
        }))
    }

    /// The files in `agent_files` that `init` changed and no commit holds, for the `git add`
    /// it suggests: each one it created or updated, less the ones [`Self::commit_init`] took
    /// when `committed`, and less the ones git ignores, which `git add` refuses. Outside a git
    /// work tree, or when git cannot tell, a file counts as not ignored.
    ///
    /// # Errors
    ///
    /// A `.git` that git will not read, as [`git::repo_root`] reports it.
    pub fn agent_files_to_commit<'a>(
        &self,
        agent_files: &'a [AgentFile],
        committed: bool,
    ) -> Result<Vec<&'a Path>> {
        let root = self.git_root()?;
        let ignored = |path: &Path| {
            root.as_deref().is_some_and(|root| {
                relativize_under_root(root, path)
                    .and_then(|rel| git::is_ignored(root, &rel))
                    .unwrap_or(false)
            })
        };
        Ok(agent_files
            .iter()
            .filter_map(|file| match file {
                AgentFile::Created(path) if !committed => Some(path.as_path()),
                AgentFile::Updated(path) => Some(path.as_path()),
                _ => None,
            })
            .filter(|path| !ignored(path))
            .collect())
    }

    /// The git work-tree root, or an error naming `what` needs one.
    fn require_git_root(&self, what: &str) -> Result<PathBuf> {
        self.git_root()?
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
        // Git stores a link, not the list, and a read follows a link anywhere: to a pipe, which
        // made every scan wait forever, or to a file outside the repository, whose lines every
        // scan printed as the keys it skips.
        let read = if path.is_symlink() {
            Err(std::io::Error::other(
                "it is a symbolic link; put the file itself in its place",
            ))
        } else {
            read_small_text(&path)
        };
        let text = match read {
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
        let root = self.require_git_root("scanning staged files")?;
        let staged = git::staged(&root, index.as_deref())?;
        // A signed file that git staged in another form than the one on disk - a rule converted
        // it, or it changed after it was staged - is what the commit would record, and the
        // ceiling reads that form.
        let environments = names_in(&self.bitfort_dir().join(ENVIRONMENTS));
        let envs: Vec<&str> = environments
            .iter()
            .filter_map(|name| name.to_str())
            .collect();
        let apart =
            staged.apart_from_disk(|path| self.reached_file(&root, path, &envs).is_some())?;
        match apart.first() {
            Some(path) => Err(Error::Verification(format!(
                "the staged copy of {} is not the file on disk, so the commit would record \
                 another file than the one bitfort reads. Either a .gitattributes rule \
                 converts it (remove the rule, then run `{} add --renormalize {}`), or \
                 the file changed after it was staged (run `git add` on it again).",
                dotenv::escaped(path.as_bytes()),
                self.printed_git(),
                self.printed_path(&self.bitfort_dir())
            ))),
            None => Ok(staged),
        }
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

    /// Every committed `config.toml`, and `keys.json` and `chain.json` of every environment, in the
    /// repositories of `tips` (each with the commits its history is read from), from one history
    /// walk in each, kept for later runs ([`crate::history`]). One list for each repository. A pattern that can match any path
    /// lets git skip no commit, so each walk reads all of history, and `status` and `env list`
    /// verify every environment: one walk serves them all.
    fn committed_signed_files(
        &self,
        tips: &[(PathBuf, Vec<String>)],
    ) -> Result<Vec<Vec<git::Written>>> {
        // Any name below a `.bitfort`: which of them are the project's files is decided by what
        // the disk folds them to (see [`signed_name`], [`config_name`]), not by a pattern.
        let pattern = format!(":(top,glob,icase)**/{DIR_NAME}/**");
        tips.iter()
            .map(|(repository, from)| {
                self.histories
                    .signed_files(repository, from, &pattern, |path| {
                        signed_name(path).is_some() || config_name(path)
                    })
            })
            .collect()
    }

    /// The rosters of `env`, or of every environment, that `files`, from
    /// [`Self::committed_signed_files`], hold in `repository`, and that `wanted` accepts.
    fn committed_rosters<'a>(
        &self,
        repository: &Path,
        files: &'a [git::Written],
        env: Option<&str>,
        wanted: impl Fn(&Committed) -> bool,
    ) -> Result<CommittedRosters<'a>> {
        let folded_env = env.map(fold_name);
        // The files named `file`, by blob id, so each is read once.
        let committed = |file: &str| {
            let mut found: BTreeMap<&str, Places> = BTreeMap::new();
            for (commit, path, id) in files {
                if signed_name(path).is_some_and(|(env, name)| {
                    folded_env.as_ref().is_none_or(|folded| env == *folded) && name == file
                }) {
                    let places = found.entry(id).or_default();
                    places.paths.insert(path);
                    places.commits.insert(commit, path);
                }
            }
            let ids: Vec<String> = found.keys().map(|id| id.to_string()).collect();
            (ids, found.into_values())
        };

        let mut keys = Vec::new();
        let mut vaults = BTreeSet::new();
        let (ids, places) = committed(ROSTER_FILE);
        for (places, bytes) in places.zip(self.histories.blobs(repository, &ids)?) {
            let Some(roster) = Committed::from_json(&bytes).filter(&wanted) else {
                continue;
            };
            // `signed_name` found the folders above the file, so its path has a `/`.
            for path in &places.paths {
                let folder = path.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
                vaults.insert([&path[..folder], VAULT_FILE.as_bytes()].concat());
            }
            keys.push(Link::new(roster, places.commits)?);
        }

        // Every committed chain is read, not only the one beside each roster: a squash commits
        // only the last of several rosters as `keys.json`, and can commit the two files apart.
        let (ids, places) = committed(CHAIN_FILE);
        let read = self.histories.chain_links(repository, &ids)?;
        let mut commits: BTreeMap<&String, BTreeMap<&str, &[u8]>> = BTreeMap::new();
        for (places, chain) in places.zip(&read.chains) {
            for link in chain {
                commits.entry(link).or_default().extend(&places.commits);
            }
        }
        let chained = read
            .rosters
            .into_iter()
            .filter(|(_, roster)| wanted(roster))
            .map(|(key, roster)| Link::new(roster, commits.remove(&key).unwrap_or_default()))
            .collect::<Result<_>>()?;
        Ok(CommittedRosters {
            keys,
            chained,
            vaults,
        })
    }

    /// The anti-rollback ceiling for this environment, and whether Git could supply one.
    ///
    /// A committed revision counts toward the ceiling only if it parses as a roster for this
    /// project and environment *and* a maintainer of `current` (the roster being verified)
    /// signed it; and `current` counts as superseded when a committed `keys.json` or `chain.json`
    /// holds a successor of it. The filters are load-bearing:
    ///
    /// - Parsing leniently (skip, don't fail) means one committed `{}` cannot wedge every
    ///   write path forever. History is append-only, so a garbage revision never hides a real
    ///   one - it only adds noise.
    /// - The signature filter is what stops a denial of service. The ceiling is consulted
    ///   before any signature check, so without it anyone able to commit could push
    ///   `{"roster_version": 18446744073709551615}` and permanently refuse every command. It
    ///   takes the maintainers of `current` only, not every key that has ever been one: a
    ///   removed maintainer who can still commit signed such a roster with their old key.
    /// - The chain is what keeps every rollback caught. Roster N+1 is signed by a maintainer
    ///   of roster N, but N+1 need not be committed as `keys.json`: a squash merge of several
    ///   membership changes commits only the last, whose signer need not be a maintainer of
    ///   N. Its predecessors are in the committed `chain.json`, so a committed roster that
    ///   follows `current` and that a maintainer of `current` signed counts as the version
    ///   after `current`. A forged one cannot carry that signature, so the denial of service
    ///   above stays closed.
    ///
    /// A maintainer removed in roster N+1 can sign another N+1 from N, which no version tells from
    /// the team's. In each repository whose history is full, the line of `current` is refused
    /// unless each roster in it came before every competitor ([`Line::refuse_competitors`]), and
    /// a roster that follows a competitor that came later does not count toward the ceiling.
    ///
    /// `own` is the state of the repository that holds the project ([`Self::repo_state`]), and
    /// `outers` are the repositories that hold `root` as a submodule
    /// ([`git::superproject_roots`]). `root` comes with the vault's path in it, as git spells it.
    ///
    /// The same walk finds where the vault's history is ([`VaultHistory`]): the folder of every
    /// committed roster of this project and environment is one the vault was in, and each full
    /// history read is returned with the `vault.enc` paths of those folders.
    ///
    /// It also finds every committed `config.toml`, which [`Self::refuse_another_project`] judges
    /// in each repository whose history is full.
    fn rollback_guard(
        &self,
        env: &str,
        (current, chain): (&Roster, &Chain),
        (config, pin): (&Config, Option<&AnchorPin>),
        root: Option<(&Path, &str)>,
        (own, outers): (&git::RepoState, &[PathBuf]),
        upgrading: bool,
    ) -> Result<Witnessed> {
        // A 128-bit pin is compared in full, whatever form `config.toml` has.
        let configured = pin.map_or(config.trust_anchor_fingerprint.as_str(), AnchorPin::anchor);
        let nothing_read = |guard| Witnessed {
            guard,
            vault_histories: Vec::new(),
            anchor: configured.to_string(),
            older_anchors: Vec::new(),
        };
        let tips = match own {
            git::RepoState::Outside => return Ok(nothing_read(RollbackGuard::NoRepository)),
            // What the repository lacks is the commit: `status` said to run `git init` in one.
            git::RepoState::NoCommits => return Ok(nothing_read(RollbackGuard::Uncommitted)),
            git::RepoState::Full { tips, .. } | git::RepoState::Shallow { tips, .. } => tips,
        };
        // Confirmed inside a repo, so a missing root is anomalous: an error, never a pass, which
        // would silently open a rollback hole.
        let (root, own_vault) =
            root.ok_or_else(|| Error::Git("git reported a work tree but no root".into()))?;
        let root = root.to_path_buf();
        // Every committed `keys.json` of this environment, at any path, in this repository and in
        // every one that holds it as a submodule: a commit chooses the path, and a copy of
        // `.bitfort/` elsewhere, or the project folder replaced by a link or a submodule, starts
        // a history of its own. The project and environment filters below keep other projects
        // out. A shallow repository is read too: what its history holds is real, so a downgrade
        // it shows is one.
        let mut repositories = vec![(root.clone(), tips.all())];
        // The HEAD of each repository whose history is full, which the vault's history is read
        // from; `None` for one whose history is cut.
        let full_head = |state: &git::RepoState, tips: &git::Tips| {
            matches!(state, git::RepoState::Full { .. }).then(|| tips.head.clone())
        };
        let mut heads = vec![full_head(own, tips)];
        for outer in outers {
            let state = git::repo_state(outer)?;
            // None for a folder with no history that could have held the project.
            if let Some(tips) = state.tips() {
                repositories.push((outer.clone(), tips.all()));
                heads.push(full_head(&state, tips));
            }
        }
        let files = self.committed_signed_files(&repositories)?;
        let committed = repositories
            .iter()
            .zip(&files)
            .map(|((repository, _), files)| {
                self.committed_rosters(repository, files, Some(env), of_env(current))
            })
            .collect::<Result<Vec<_>>>()?;

        let current_project = ProjectKey::of(config);
        let mut older = BTreeSet::new();
        if is_dual_anchor(&current_project.anchor) {
            for (((repository, _), head), files) in repositories.iter().zip(&heads).zip(&files) {
                if let Some(head) = head {
                    older.extend(self.older_anchors(&current_project, repository, head, files)?);
                }
            }
        }
        let older: Vec<String> = older.into_iter().collect();
        // An upgrade that is run again finds environments that did not move yet.
        let unmoved = older
            .first()
            .filter(|_| upgrading && !current.has_two_signatures());
        let anchor = unmoved.map_or(configured, String::as_str);
        let line = Line::new(current, chain, anchor, &older)?;
        // Judged only where the history is full: past a cut, either roster can have come first.
        let mut later = HashSet::new();
        for (at, (((repository, from), head), rosters)) in
            repositories.iter().zip(&heads).zip(&committed).enumerate()
        {
            if head.is_some() {
                let held: Vec<&Link> = rosters.all().collect();
                let merging = at == 0 && !tips.merging.is_empty();
                later.extend(
                    line.refuse_competitors(&held, merging, || git::ancestry(repository, from))?,
                );
            }
        }

        let all = || committed.iter().flat_map(CommittedRosters::all);
        let by_digest: HashMap<&str, &Committed> = all()
            .map(|link| (link.digest.as_str(), &link.roster))
            .collect();
        let mut highest = 0u64;
        let mut newest = None;
        for link in committed.iter().flat_map(|rosters| &rosters.keys) {
            // One at or below `highest` cannot change the result, so its signature is not
            // checked. One in the verified line counts whoever signed it: a member there can have no
            // post-quantum key in `current` (docs/SPEC.md §4.6).
            if link.roster.version() > highest
                && (line.holds(link) || current.maintainers().any(|m| link.roster.is_signed_by(m)))
                && !follows_one_of(&link.digest, &later, &by_digest)
            {
                highest = link.roster.version();
                newest = Some(link);
            }
        }
        // A successor counts as `current` + 1, whatever number a longer chain carries.
        if highest <= current.roster_version {
            newest = all().find(|link| line.is_superseded_by(link));
            if newest.is_some() {
                highest = current.roster_version + 1;
            }
        }
        // Decided before a cut history is reported, as the ceiling is, so a shallow submodule put
        // in place of the project folder cannot hide what the repository around it shows. A pin
        // that names the project says which one is right, so the history is not asked for the first.
        let pinned = pin.is_some_and(AnchorPin::names_the_project);
        for (at, (((repository, _), head), files)) in
            repositories.iter().zip(&heads).zip(&files).enumerate()
        {
            if let Some(head) = head {
                // An open merge of the repository that holds the project, and of no outer one.
                let merging = tips.merging.iter().filter(|_| at == 0);
                let from: Vec<String> = [head].into_iter().chain(merging).cloned().collect();
                match self.refuse_another_project(
                    &current_project,
                    pinned,
                    repository,
                    &from,
                    files,
                ) {
                    Err(Error::NotMoved { .. }) if upgrading => {}
                    judged => judged?,
                }
            }
        }
        if let Some(link) = newest {
            line.refuse_a_newer_schema(link)?;
        }
        let witnessed = |guard, vault_histories| Witnessed {
            guard,
            vault_histories,
            anchor: anchor.to_string(),
            older_anchors: older.clone(),
        };
        // Past a shallow history's cut a newer roster can hide, so a ceiling that does not refuse
        // is not enforced. This is decided after every repository is read, so a shallow submodule
        // in place of the project folder (`shallow = true` in `.gitmodules`) cannot hide the
        // history above it that refuses the downgrade.
        if heads.contains(&None) && highest <= current.roster_version {
            return Ok(witnessed(RollbackGuard::ShallowRepository, Vec::new()));
        }
        // The vault's own path first, in the repository that holds the project; a repository
        // whose history is cut is not read for the vault.
        let vault_histories = repositories
            .into_iter()
            .zip(heads)
            .zip(committed.into_iter().map(|rosters| rosters.vaults))
            .enumerate()
            .filter_map(|(at, (((repo, _), head), mut found))| {
                // The others in one order whatever order the walk found them in, which names the
                // listing kept for them.
                let own = (at == 0).then(|| own_vault.as_bytes().to_vec());
                if let Some(own) = &own {
                    found.remove(own);
                }
                let paths: Vec<Vec<u8>> = own.into_iter().chain(found).collect();
                (!paths.is_empty()).then_some(VaultHistory {
                    repo,
                    head: head?,
                    paths,
                })
            })
            .collect();
        // Every roster starts at v1, so nothing counted iff `highest` is still 0 - and a
        // ceiling of 0 accepts every version, which is the check being off rather than the
        // check passing. Report that instead of claiming enforcement (invariant 3).
        if highest == 0 {
            return Ok(witnessed(RollbackGuard::Uncommitted, vault_histories));
        }
        Ok(witnessed(
            RollbackGuard::Enforced { highest },
            vault_histories,
        ))
    }

    /// Refuse while `config.toml` names another project (`current`), by its trust anchor or its
    /// project id, than the first one committed in the history of `head` in `repository`.
    ///
    /// Nothing signs `config.toml`, and a roster is checked against the anchor it holds. So someone
    /// with no key who can push can replace the whole `.bitfort` with one of their own, and every
    /// signature in it is good. The project id counts because one identity gives every project it
    /// starts the same anchor. The first project is the one to compare with, not any earlier one,
    /// or a replacement that was found and taken out would refuse the real project for good. Where
    /// two lines of history that each began a project were merged, git cannot tell which of them
    /// came first, so both are first and one of them refuses.
    ///
    /// `files` are those of [`Self::committed_signed_files`]. They hold the `config.toml` of other
    /// projects in the repository too: the folder may have been moved from any of these paths.
    /// Where no other project was ever committed this asks git nothing. With `pinned`, a pin names
    /// `current` with its project id, and the first project is not asked for.
    ///
    /// A first one with the short form of the anchor is the same project as one with the 128-bit
    /// form, which `rotate` and `env add` write. Once the history of `head` holds the 128-bit form, that one
    /// counts: the short form is refused, and so is another anchor of the same 64 bits. It counts
    /// only when it is one of [`Self::first_anchors`]. Anyone who can push can commit any other value
    /// here, and it would refuse the real project for good.
    ///
    /// An anchor over two keys is replaced by one over three when the history shows that every
    /// environment moved ([`crate::upgrade`]). `from` is HEAD, then what an open merge brings in.
    ///
    /// The vaults that a replacement committed still count as newer ones after it is taken out
    /// ([`Self::vault_replaced_by`]), so the real vault is refused until `rotate`. Which project a
    /// commit's vault belongs to cannot be read without a key: its `config.toml` is unsigned, and
    /// one of another project put beside a rotated vault would hide the rotation.
    fn refuse_another_project(
        &self,
        current: &ProjectKey,
        pinned: bool,
        repository: &Path,
        from: &[String],
        files: &[git::Written],
    ) -> Result<()> {
        let head = &from[0];
        let projects = self.committed_projects(repository, files)?;
        let upgraded = |(p, _): &(ProjectKey, _)| {
            is_dual_anchor(&p.anchor) && p.project_id == current.project_id
        };
        // Also with a pin: it can be the one from before the upgrade.
        if !is_dual_anchor(&current.anchor) && projects.iter().any(upgraded) {
            self.refuse_an_upgraded_anchor(current, repository, head, files)?;
        }
        // Such a pin decides, except that it does not let an older form come back.
        if pinned && is_full_anchor(&current.anchor) {
            return Ok(());
        }
        if projects.iter().any(|(p, _)| p.widens(current)) {
            // `files` can come from the default branch and from an open merge too. A branch made
            // before the 128-bit form was committed keeps the short one until it has that commit.
            let from = std::slice::from_ref(head);
            let files = in_history_of(repository, from, files)?;
            let first = self.first_anchors(repository, from, &files, current)?;
            let counts = self
                .committed_projects(repository, &files)?
                .into_iter()
                .find(|(p, _)| p.widens(current) && first.contains(&p.anchor));
            if let Some((project, commits)) = counts {
                return Err(if is_full_anchor(&current.anchor) {
                    another_project(&project, current)
                } else {
                    Error::Verification(format!(
                        "config.toml has the short form of the trust anchor, from bitfort 0.4 or \
                         older, and this history holds the 128-bit form. Take the lines \
                         `schema_version` and `trust_anchor_fingerprint` of config.toml from \
                         commit {}.",
                        git::short(commits.last().expect("a commit wrote it"))
                    ))
                });
            }
        }
        if pinned || projects.iter().all(|(p, _)| p.agrees_with(current)) {
            return Ok(());
        }
        let firsts = self.first_projects(repository, head, files)?;
        let Some(first) = firsts.iter().find(|first| !first.agrees_with(current)) else {
            return Ok(());
        };
        let replaces = is_dual_anchor(&current.anchor)
            && !is_dual_anchor(&first.anchor)
            && first.project_id == current.project_id;
        if !replaces {
            return Err(another_project(first, current));
        }
        self.refuse_an_unfinished_move(current, first, repository, from, files)
    }

    /// Refuse the older anchor of `current` when a commit in the history of `head` shows that the
    /// project moved to one over three keys.
    fn refuse_an_upgraded_anchor(
        &self,
        current: &ProjectKey,
        repository: &Path,
        head: &String,
        files: &[git::Written],
    ) -> Result<()> {
        let from = std::slice::from_ref(head);
        let files = in_history_of(repository, from, files)?;
        let configs = self.anchors_written(repository, &files, current)?;
        // The default branch can hold the upgrade, and this branch not have it yet.
        if !configs.iter().any(|(anchor, _)| is_dual_anchor(anchor)) {
            return Ok(());
        }
        let rosters = self.rosters_of(repository, &files, current)?;
        let moves = Moves::new(rosters.all(), configs, || git::ancestry(repository, from));
        let Some((commit, _)) = moves.replaced(&current.anchor)? else {
            return Ok(());
        };
        Err(Error::Verification(format!(
            "config.toml has the trust anchor from before this project had two signatures, and \
             commit {} in this history upgraded it. Someone who can push can put back the older \
             format. Take the lines `schema_version` and `trust_anchor_fingerprint` of config.toml \
             from that commit. If the anchor there is refused too, someone upgraded a branch that \
             holds only a part of the project: the way out is a history without that commit.",
            git::short(&commit)
        )))
    }

    /// Refuse the anchor over three keys of `current` unless the history of `from` and the tree show
    /// that every environment of `first`, the project before the upgrade, moved to it.
    fn refuse_an_unfinished_move(
        &self,
        current: &ProjectKey,
        first: &ProjectKey,
        repository: &Path,
        from: &[String],
        files: &[git::Written],
    ) -> Result<()> {
        let tree = self.rosters_on_disk(current)?;
        let judge = |files: &[git::Written]| {
            let rosters = self.rosters_of(repository, files, current)?;
            let configs = self.anchors_written(repository, files, current)?;
            let configs = configs
                .into_iter()
                .chain([(current.anchor.clone(), upgrade::TREE)]);
            Moves::new(rosters.all().chain(&tree), configs, || {
                self.ancestry_with_tree(repository, from)
            })
            .accepts(&current.anchor, &first.anchor)
        };
        // The default branch is in `files` too. Nothing there proves less, but an environment that
        // only that branch holds does not stop this one.
        let mut judged = judge(files)?;
        if judged.is_err() {
            judged = judge(&in_history_of(repository, from, files)?)?;
        }
        judged.map_err(|why| match why {
            NotMoved::Nothing => another_project(first, current),
            NotMoved::Environment { env, commit } => Error::NotMoved { env, commit },
            NotMoved::Another => Error::Verification(
                "this history holds two upgrades of the project to two signatures, by two people, \
                 and the one that config.toml has the trust anchor of did not come first. If the \
                 other one is not on the remote yet, take the branch without it. If a merge joined \
                 the two, the way out is a history without the merge."
                    .into(),
            ),
        })
    }

    /// The projects that the `config.toml` of this one named first in the history of `head`.
    fn first_projects(
        &self,
        repository: &Path,
        head: &str,
        files: &[git::Written],
    ) -> Result<BTreeSet<ProjectKey>> {
        // The path built from the project's, then every other, of which some can be the same file
        // as git spells it.
        let config_path = self.config_path();
        let lexical = relativize_under_root(repository, &config_path)?.into_bytes();
        let others: BTreeSet<&[u8]> = files
            .iter()
            .map(|(_, path, _)| path.as_slice())
            .filter(|path| config_name(path))
            .filter(|path| *path != lexical)
            .collect();
        let mut paths = vec![lexical];
        paths.extend(others.into_iter().map(<[u8]>::to_vec));
        let own = (0..paths.len())
            .filter(|&at| {
                at == 0
                    || same_file(
                        &repository.join(git::path_from_bytes(&paths[at])),
                        &config_path,
                    )
            })
            .collect();
        self.histories.first_projects(repository, head, paths, own)
    }

    /// The anchors over two keys that the project of `current` had first, whose anchor covers three.
    fn older_anchors(
        &self,
        current: &ProjectKey,
        repository: &Path,
        head: &str,
        files: &[git::Written],
    ) -> Result<Vec<String>> {
        let older =
            |p: &ProjectKey| p.project_id == current.project_id && !is_dual_anchor(&p.anchor);
        let projects = self.committed_projects(repository, files)?;
        if !projects.iter().any(|(p, _)| older(p)) {
            return Ok(Vec::new());
        }
        let first = self.first_projects(repository, head, files)?;
        Ok(first.into_iter().filter(older).map(|p| p.anchor).collect())
    }

    /// The history of `from`, with the files in the tree as the commit after it.
    fn ancestry_with_tree(&self, repository: &Path, from: &[String]) -> Result<Vec<git::Parents>> {
        let mut ancestry = vec![(upgrade::TREE.to_string(), from.to_vec())];
        ancestry.extend(git::ancestry(repository, from)?);
        Ok(ancestry)
    }

    /// The rosters of the project of `current` in `files`, in every environment.
    fn rosters_of<'a>(
        &self,
        repository: &Path,
        files: &'a [git::Written],
        current: &ProjectKey,
    ) -> Result<CommittedRosters<'a>> {
        self.committed_rosters(repository, files, None, |roster| {
            roster.project_id() == current.project_id
        })
    }

    /// Those that the files in the work tree hold. A file that does not parse is left to the
    /// verification of its environment.
    fn rosters_on_disk(&self, current: &ProjectKey) -> Result<Vec<Link<'static>>> {
        let mut rosters = Vec::new();
        for env in self.environments_on_disk()? {
            let own = self.load_roster(&env).ok();
            let chain = self.load_chain(&env).ok();
            rosters.extend(
                own.into_iter()
                    .chain(chain.into_iter().flat_map(|c| c.rosters)),
            );
        }
        rosters
            .into_iter()
            .filter(|roster| roster.project_id == current.project_id)
            .map(|roster| {
                let at = BTreeMap::from([(upgrade::TREE, &b""[..])]);
                Link::new(Committed::Known(roster), at)
            })
            .collect()
    }

    /// Each trust anchor that a `config.toml` of the project of `current` among `files` holds, with
    /// every commit that wrote it.
    fn anchors_written<'a>(
        &self,
        repository: &Path,
        files: &'a [git::Written],
        current: &ProjectKey,
    ) -> Result<Vec<(String, &'a str)>> {
        let mut written = Vec::new();
        for (project, commits) in self.committed_projects(repository, files)? {
            if project.project_id == current.project_id {
                let anchor = |commit: &'a String| (project.anchor.clone(), commit.as_str());
                written.extend(commits.into_iter().map(anchor));
            }
        }
        Ok(written)
    }

    /// The project that each `config.toml` among `files` names, with every commit that wrote the
    /// file. There is one at least.
    fn committed_projects<'a>(
        &self,
        repository: &Path,
        files: &'a [git::Written],
    ) -> Result<Vec<(ProjectKey, Vec<&'a String>)>> {
        let mut commits: BTreeMap<&String, Vec<&String>> = BTreeMap::new();
        for (commit, _, id) in files.iter().filter(|(_, path, _)| config_name(path)) {
            commits.entry(id).or_default().push(commit);
        }
        let ids: Vec<String> = commits.keys().map(|id| id.to_string()).collect();
        let blobs = self.histories.blobs(repository, &ids)?;
        Ok(blobs
            .iter()
            .zip(commits.into_values())
            .filter_map(|(bytes, commits)| Some((ProjectKey::from_committed(bytes)?, commits)))
            .collect())
    }

    /// The 128-bit anchors that share the first 64 bits of `current`'s and that a committed roster
    /// version 1 of the project verifies against, in any environment, less each one that another
    /// of them came before. Its owner signed such a roster at `init`, so whoever finds a key pair with
    /// the same 64 bits comes later. The history is that of `from`, of which `files` are the
    /// [`Self::committed_signed_files`].
    fn first_anchors(
        &self,
        repository: &Path,
        from: &[String],
        files: &[git::Written],
        current: &ProjectKey,
    ) -> Result<BTreeSet<String>> {
        let short = short_anchor(&current.anchor);
        let rosters = self.rosters_of(repository, files, current)?;
        let mut held: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        for link in rosters.all() {
            // The members of a roster of a newer schema are not known, so it shows no anchor.
            let Committed::Known(roster) = &link.roster else {
                continue;
            };
            for anchor in roster.signed_anchors(&short) {
                held.entry(anchor)
                    .or_default()
                    .extend(link.commits.keys().copied());
            }
        }
        none_before(held, || git::ancestry(repository, from))
    }

    /// Every index entry below a `.bitfort` folder, in any ASCII case and under any folder of
    /// the work tree; none outside a git work tree (`root` is its root, when there is one). One
    /// listing from the root serves every check of an environment: git compares the folders above
    /// `.bitfort` byte for byte even when it matches without case, so a listing from the project
    /// folder would miss the entries of a project folder that git holds under another spelling.
    fn indexed_files(&self, root: Option<&Path>) -> Result<Vec<git::IndexEntry>> {
        match root {
            Some(root) => git::index_entries(root, &format!(":(top,glob,icase)**/{DIR_NAME}/**")),
            None => Ok(Vec::new()),
        }
    }

    /// The signed file among `envs`' that the path `path` (relative to the work-tree `root`) opens
    /// on disk, as the environment and the file's exact name: the entry's name need not be the
    /// exact one, nor the folders above `.bitfort`. Only a path with a `.bitfort` folder three
    /// levels above its last name is looked at.
    fn reached_file<'a>(
        &self,
        root: &Path,
        path: &str,
        envs: &[&'a str],
    ) -> Option<(&'a str, &'static str)> {
        let parts: Vec<&str> = path.split('/').collect();
        let [bitfort, ..] = parts[parts.len().checked_sub(4)?..] else {
            return None;
        };
        if !bitfort.eq_ignore_ascii_case(DIR_NAME) {
            return None;
        }
        let at = root.join(path);
        envs.iter().find_map(|&env| {
            [ROSTER_FILE, CHAIN_FILE, VAULT_FILE]
                .into_iter()
                .find(|name| same_file(&at, &self.env_dir(env).join(name)))
                .map(|name| (env, name))
        })
    }

    /// The index entries that open one of `env`'s signed files, with the file each opens.
    fn signed_entries<'a>(
        &self,
        env: &str,
        root: &Path,
        index: &'a [git::IndexEntry],
    ) -> Vec<(&'a git::IndexEntry, &'static str)> {
        index
            .iter()
            .filter_map(|entry| {
                let path = std::str::from_utf8(&entry.path).ok()?;
                let (_, name) = self.reached_file(root, path, &[env])?;
                Some((entry, name))
            })
            .collect()
    }

    /// Refuse while `.bitfort`, `environments` or the environment's folder is a symbolic link,
    /// the top of another git work tree (a submodule), or a folder of another name that the
    /// disk opens by this one, and while `keys.json`, `chain.json` or `vault.enc` is a file of
    /// another name that the disk opens by this one. Git records a write there elsewhere -
    /// through a link, where the link leads; in a submodule, in that repository; under another
    /// name, under that name, which a write keeps, since it replaces the file in place - and the
    /// anti-rollback check may not read all of the history there: a commit that put any of them
    /// in place hid every later roster and vault from the check. A disk that ignores case opens
    /// `Environments` by `environments`, and macOS also opens `environmentſ` or `keyſ.json` by
    /// it, folds git's own case matching does not make.
    ///
    /// Asks git nothing, so that it can come before the first read of those files.
    fn refuse_redirected_paths(&self, env: &str, root: Option<&Path>) -> Result<()> {
        // The project folder's path from the work-tree root, and a path below it from there.
        let from_root = |path: &Path| {
            root.and_then(|root| relativize_under_root(root, path).ok())
                .unwrap_or_default()
        };
        let rename_hint = |listing: &[OsString], path: &Path, what: &str| {
            let other = listing.iter().find(|name| {
                path.parent()
                    .is_some_and(|dir| same_file(&dir.join(name), path))
            });
            let git = match (other, root) {
                (Some(other), Some(_)) => format!(
                    " If git tracks it as {}, {}",
                    dotenv::quoted_path(&path.with_file_name(other)),
                    tracked_repair(
                        &self.printed_git(),
                        &from_root(&path.with_file_name(other)),
                        &from_root(path)
                    )
                ),
                _ => String::new(),
            };
            format!("Rename the {what} to this name.{git}")
        };
        let bitfort = self.bitfort_dir();
        let environments = bitfort.join(ENVIRONMENTS);
        let env_dir = self.env_dir(env);
        // Each folder is listed once, for the checks of what it holds.
        let listings = [&self.root, &bitfort, &environments, &env_dir].map(|dir| names_in(dir));
        for (dir, listing) in [&bitfort, &environments, &env_dir]
            .into_iter()
            .zip(&listings)
        {
            if dir.is_symlink() {
                return redirected(
                    dir,
                    "is a symbolic link, so git records a write through it where the link leads",
                    "Put the folder itself in place of the link",
                );
            }
            if dir.join(".git").exists() {
                return redirected(
                    dir,
                    "holds a .git, so git records a write into it in that other repository",
                    "Put the files themselves in place of the submodule",
                );
            }
            if named_otherwise(listing, dir) {
                return redirected(
                    dir,
                    "is a folder of another name on disk, so git records a write into it under \
                     that name",
                    &rename_hint(listing, dir, "folder"),
                );
            }
        }
        for name in [ROSTER_FILE, CHAIN_FILE, VAULT_FILE] {
            let file = env_dir.join(name);
            // A read follows a link wherever it leads: committed as a link to `/dev/zero` or a
            // pipe, the file made every command read forever. Git stores the link, not the file,
            // so the history the checks read holds no roster or vault there either.
            if file.is_symlink() {
                return redirected(
                    &file,
                    "is a symbolic link, so a read follows it wherever it leads and git records the \
                     link, not the file",
                    "Put the file itself in place of the link",
                );
            }
            if named_otherwise(&listings[3], &file) {
                return redirected(
                    &file,
                    "is a file of another name on disk, so git records a write to it under that \
                     name",
                    &rename_hint(&listings[3], &file, "file"),
                );
            }
        }
        Ok(())
    }

    /// [`Self::refuse_redirected_paths`] for the index of the work tree at `root` (`index`, from
    /// [`Self::indexed_files`]): git holds the signed files under the other spelling after a fresh
    /// clone of a commit that did, with the disk showing the exact names, and `git commit -a`
    /// records every later change under that spelling. An entry counts only when it opens one of
    /// this environment's signed files and its names from `.bitfort` down are not the exact ones;
    /// the folders above are not compared, since git stores a project folder composed (`é`) where
    /// the disk may keep it decomposed.
    fn refuse_redirected_entries(
        &self,
        env: &str,
        root: &Path,
        index: &[git::IndexEntry],
    ) -> Result<()> {
        let project = relativize_under_root(root, &self.root).unwrap_or_default();
        for (entry, name) in self.signed_entries(env, root, index) {
            let parts: Vec<&str> = std::str::from_utf8(&entry.path)
                .unwrap_or_default()
                .split('/')
                .collect();
            let exact = [DIR_NAME, ENVIRONMENTS, env, name];
            let from = parts.len() - exact.len();
            let Some(differs) = parts[from..].iter().zip(exact).position(|(a, b)| *a != b) else {
                continue;
            };
            // Through the first name that differs.
            let tracked = parts[..=from + differs].join("/");
            let mut exact_path: Vec<&str> = project.split('/').filter(|p| !p.is_empty()).collect();
            exact_path.extend(&exact[..=differs]);
            return redirected(
                &root.join(&tracked),
                "is the spelling git tracks for a path that the disk opens by the name bitfort \
                 uses, so git records a write there under the tracked spelling",
                &tracked_repair(&self.printed_git(), &tracked, &exact_path.join("/")),
            );
        }
        Ok(())
    }

    /// Refuse while an attributes rule makes git store one of the environment's signed files in
    /// another form than the one checked out, or merge it other than as text (see
    /// [`git::refused_attributes`]).
    /// Git matches the rules against the path it tracks, so the paths asked about are the exact
    /// ones and the spelling of each index entry that opens the file.
    ///
    /// The anti-rollback ceiling and the vault check read the files as history stores them. A
    /// rule committed before a maintainer's next change - a roster amendment, a new value - has
    /// git store that change converted, where it no longer parses as a roster or a vault, so it
    /// cannot count, and the older file it replaced can be put back. Refusing while the rule
    /// applies keeps any change from being written under it. Removing the rule alone leaves the
    /// converted copy git already stored, which [`Self::refuse_converted_copies`] refuses.
    ///
    /// Under a merge rule git can keep one side of a merge with no conflict markers in the file.
    /// Committed so, the changes of the other side are lost: a rotated or removed secret comes
    /// back, in a vault that is new and validly signed.
    fn refuse_attributes(&self, env: &str, root: &Path, index: &[git::IndexEntry]) -> Result<()> {
        let mut paths = [
            self.roster_path(env),
            self.chain_path(env),
            self.vault_path(env),
        ]
        .iter()
        .map(|path| relativize_under_root(root, path))
        .collect::<Result<Vec<_>>>()?;
        for (entry, _) in self.signed_entries(env, root, index) {
            if let Ok(path) = std::str::from_utf8(&entry.path) {
                if !paths.iter().any(|p| p == path) {
                    paths.push(path.to_string());
                }
            }
        }
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let Some((path, attribute, value)) =
            git::refused_attributes(root, &paths)?.into_iter().next()
        else {
            return Ok(());
        };
        let rule = format!(
            "{} `{}: {}`",
            dotenv::escaped(path.as_bytes()),
            dotenv::escaped(attribute.as_bytes()),
            dotenv::escaped(value.as_bytes())
        );
        if attribute == git::MERGE_ATTRIBUTE {
            // Any environment counts: a commit would record them all.
            let unmerged = |name: &str| {
                index.iter().any(|entry| {
                    entry.stage != 0
                        && entry.path.rsplit(|&b| b == b'/').next() == Some(name.as_bytes())
                })
            };
            // `resolve` merges a vault and never a roster. Without the rule, the merge done again
            // marks the conflict in `keys.json`, and that refusal names the way out.
            let repair = if unmerged(ROSTER_FILE) || unmerged(CHAIN_FILE) {
                "Two membership changes met in the open merge: abort the merge or rebase, remove \
                 the rule and commit, then merge again."
            } else if unmerged(VAULT_FILE) {
                // A commit made now would record the one side git kept. The change is staged
                // because git reads a deleted `.gitattributes` from the index.
                "Remove the rule, then stage that change and run `bitfort resolve`, with `--env` for \
                 an environment that is not the default one."
            } else {
                "Remove the rule, then commit."
            };
            return Err(Error::Attributes(format!(
                "a Git attributes rule gives {rule}, so git can keep one side of a merge \
                 and drop the changes of the other side. {repair} To hide the diff only, \
                 use `-diff`."
            )));
        }
        Err(Error::Attributes(format!(
            "a .gitattributes rule gives {rule}, so git would store it in another form than \
             the one checked out, and rollback protection, which reads the stored form, \
             would not see what it holds. Remove the rule, then run \
             `{} add --renormalize {}` and commit: removing the rule alone leaves \
             the converted copy git already stored.",
            self.printed_git(),
            self.printed_path(&self.bitfort_dir())
        )))
    }

    /// Refuse while git holds a signed file of the environment in another form than the file on
    /// disk (the stored copy differs from it, line endings set aside) and reports the file
    /// unchanged. That is what a rule leaves behind after it is removed: git stored the file
    /// converted, and its record of the file's stat data says nothing changed. History then
    /// holds the converted form, which does not read as a roster, so it cannot count toward the
    /// ceiling. A file that git reports as changed is left to the commit that stores it, where
    /// the pre-commit hook looks at it (see [`Self::staged_files`]). Every index entry that
    /// opens one of the files is compared, whatever it is spelled.
    fn refuse_converted_copies(
        &self,
        env: &str,
        root: &Path,
        index: &[git::IndexEntry],
    ) -> Result<()> {
        let stored: Vec<(&str, &git::IndexEntry, &str)> = self
            .signed_entries(env, root, index)
            .into_iter()
            .filter(|(entry, _)| entry.stage == 0)
            .filter_map(|(entry, name)| Some((std::str::from_utf8(&entry.path).ok()?, entry, name)))
            .collect();
        let files: Vec<(&str, &str)> = stored
            .iter()
            .map(|(path, entry, _)| (*path, entry.id.as_str()))
            .collect();
        let apart = git::stored_apart_from_disk(root, &files)?;
        if apart.is_empty() {
            return Ok(());
        }
        // git never looks at a file with a mark, so it does not list the change, record it in a
        // commit, or store it again: the stored copy stays what the file was.
        if let Some((path, entry, _)) = stored.iter().find(|(path, entry, _)| {
            (entry.assume_unchanged || entry.skip_worktree) && apart.iter().any(|a| a == path)
        }) {
            let marks = [
                (entry.assume_unchanged, "assume-unchanged"),
                (entry.skip_worktree, "skip-worktree"),
            ];
            let marks: Vec<_> = marks.iter().filter(|(set, _)| *set).collect();
            let named: Vec<&str> = marks.iter().map(|(_, name)| *name).collect();
            let git = git::printed_in(root);
            let undo: Vec<String> = marks
                .iter()
                .map(|(_, name)| format!("`{git} update-index --no-{name} -- {}`", printed(path)))
                .collect();
            return Err(Error::Verification(format!(
                "git stores {} in another form than the file on disk, and the file is marked {}, \
                 so git does not record a change to it in a commit, and rollback protection \
                 reads the stored form. Remove the mark: {}.",
                dotenv::quoted_path(Path::new(path)),
                named.join(" and "),
                undo.join(" and ")
            )));
        }
        let changed = git::modified(root, &apart)?;
        let Some((path, entry, name)) = stored.iter().find(|(path, ..)| {
            apart.iter().any(|a| a == path) && !changed.iter().any(|c| c == path.as_bytes())
        }) else {
            return Ok(());
        };
        // Which side still reads as the file it is, when that can be told cheaply.
        let reads = |bytes: &[u8]| match *name {
            ROSTER_FILE => Some(Roster::from_json(bytes).is_ok()),
            CHAIN_FILE => Some(Chain::from_json(bytes).is_ok()),
            _ => None,
        };
        let on_disk =
            std::fs::read(root.join(path)).map_err(|e| Error::file("read", &root.join(path), e))?;
        let blob = git::read_blobs(root, std::slice::from_ref(&entry.id))?
            .pop()
            .unwrap_or_default();
        let git = self.printed_git();
        let folder = self.printed_path(&self.bitfort_dir());
        let keep_disk =
            format!("`{git} add --renormalize {folder}` and a commit keep the file on disk");
        let keep_stored = format!(
            "`{git} checkout -- {}` restores the stored copy",
            printed_from_top(path)
        );
        let repair = match (reads(&on_disk), reads(&blob)) {
            (Some(true), Some(false)) => {
                format!("The file on disk reads and the stored copy does not: {keep_disk}.")
            }
            (Some(false), Some(true)) => {
                format!("The stored copy reads and the file on disk does not: {keep_stored}.")
            }
            _ => format!(
                "Either {keep_disk}, or {keep_stored}; keep the one that reads as the file."
            ),
        };
        Err(Error::Verification(format!(
            "git stores {} in another form than the file on disk, and reports no change in it: a \
             .gitattributes rule or a conversion on checkout changed one of the two, and \
             rollback protection reads the stored form. {repair}",
            dotenv::quoted_path(Path::new(path))
        )))
    }

    /// Refuse while a repository that holds the project tracks another `.bitfort/config.toml`
    /// with this project's id: the work tree at `root`, whose listing `index` is (from
    /// [`Self::indexed_files`]), and each of `outers`, which hold it as a submodule.
    ///
    /// Anyone who can commit can put a copy of `.bitfort/` in another folder, with an older
    /// vault in it. The vault's history is read at its own path, so the copy's history starts
    /// with the copy and holds no later commit that replaced that vault, and whoever runs
    /// bitfort in that folder gets the older values. Which of the two folders is the copy is not
    /// something to guess, so both refuse until one is removed. Every name that a disk which
    /// ignores case can open as `.bitfort/config.toml` counts ([`config_name`]). A link is
    /// followed only to a file in the work tree being read, and that file is read as
    /// [`Self::load_config`] reads one ([`read_small_text`]), so a committed link cannot stall a
    /// command or take its input. A copy whose `config.toml` leads out of the work tree is not
    /// looked at.
    fn refuse_a_copy(
        &self,
        config: &Config,
        root: &Path,
        index: &[git::IndexEntry],
        outers: &[PathBuf],
    ) -> Result<()> {
        let own = self.config_path();
        let refuse_in = |repository: &Path, entries: &[git::IndexEntry]| -> Result<()> {
            let top = repository
                .canonicalize()
                .unwrap_or_else(|_| repository.to_path_buf());
            for entry in entries.iter().filter(|entry| config_name(&entry.path)) {
                let at = repository.join(git::path_from_bytes(&entry.path));
                if same_file(&at, &own) {
                    continue;
                }
                // Out of the work tree a link can lead to `/dev/fd/0`, which macOS opens as this
                // process's stdin: the read would take the input meant for `run`'s child.
                let Ok(target) = at.canonicalize() else {
                    continue;
                };
                if !target.starts_with(&top) {
                    continue;
                }
                // One that `load_config` would refuse, or that names another project, is not this
                // project.
                let other = read_small_text(&target)
                    .ok()
                    .and_then(|text| Config::from_toml(&text).ok());
                if other.is_some_and(|other| other.project_id == config.project_id) {
                    return Err(Error::Verification(format!(
                        "{} has the same project id as {}: one of the two is a copy of the \
                         other. A copy's history starts where it was made, so rollback \
                         protection cannot vouch for what it holds, and every command refuses \
                         while git tracks both. Keep the folder your team uses and remove the \
                         other with `git rm -r`.",
                        dotenv::quoted_path(at.parent().unwrap_or(&at)),
                        dotenv::quoted_path(&self.bitfort_dir())
                    )));
                }
            }
            Ok(())
        };
        refuse_in(root, index)?;
        for outer in outers {
            refuse_in(outer, &self.indexed_files(Some(outer))?)?;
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
        self.verify_roster_in(&RepoView::default(), env)
    }

    /// [`Self::verify_roster`] for the command that upgrades the project to two signatures: an
    /// environment that did not move with an earlier upgrade is verified against the anchor that the
    /// upgrade replaced, and does not refuse the others (docs/SPEC.md §4.6).
    pub fn verify_for_upgrade(&self, env: &str) -> Result<Verified> {
        let verified = self.verify_unsaved(&RepoView::default(), env, true, true);
        self.histories.flush();
        verified
    }

    /// The environments that the older anchor of the project began, that are in the history of HEAD
    /// and not in the tree, and that did not move to `anchor`: each with a commit that holds it. Until
    /// they move, a `config.toml` with `anchor` is refused without a pin (docs/SPEC.md §4.6).
    pub fn environments_left_behind(&self, anchor: &str) -> Result<Vec<(String, String)>> {
        let git::RepoState::Full { root, tips } = self.repo_state()? else {
            return Ok(Vec::new());
        };
        let config = ProjectKey::of(&self.load_config()?);
        let from: Vec<String> = [&tips.head]
            .into_iter()
            .chain(&tips.merging)
            .cloned()
            .collect();
        let files = self
            .committed_signed_files(&[(root.clone(), from.clone())])?
            .remove(0);
        let older = if is_dual_anchor(&config.anchor) {
            self.older_anchors(&config, &root, &tips.head, &files)?
        } else {
            vec![config.anchor.clone()]
        };
        let rosters = self.rosters_of(&root, &files, &config)?;
        let tree = self.rosters_on_disk(&config)?;
        let moves = Moves::new(rosters.all().chain(&tree), [], || {
            self.ancestry_with_tree(&root, &from)
        });
        let mut left = BTreeMap::new();
        for older in &older {
            left.extend(moves.left_behind(anchor, older)?);
        }
        Ok(left.into_iter().collect())
    }

    /// A view for a command that verifies each of `envs`, taken before the first of them.
    pub fn view(&self, envs: &[String]) -> RepoView {
        let files = envs
            .iter()
            // One that is refused for a link is not read. Its own check gives the reason.
            .filter(|env| self.refuse_redirected_paths(env, None).is_ok())
            .map(|env| (env.clone(), self.env_files(env)))
            .collect();
        RepoView {
            files: Some(files),
            ..RepoView::default()
        }
    }

    /// [`Self::verify_roster`] with the answers about the repository in `view`.
    pub fn verify_roster_in(&self, view: &RepoView, env: &str) -> Result<Verified> {
        self.verify(view, env, false)
    }

    /// [`Self::verify_roster`] for a command that goes on to read the vault: the vault's history,
    /// which does not depend on the roster, is read at the same time as the roster's, and
    /// [`Self::vault_replaced_by`] finds it kept.
    pub fn verify_roster_for_vault(&self, env: &str) -> Result<Verified> {
        self.verify_roster_for_vault_in(&RepoView::default(), env)
    }

    /// [`Self::verify_roster_for_vault`] with the answers about the repository in `view`.
    pub fn verify_roster_for_vault_in(&self, view: &RepoView, env: &str) -> Result<Verified> {
        self.verify(view, env, true)
    }

    /// [`Self::verify_roster`], reading the vault's history too where `with_vault` asks for it. What
    /// the walks found is saved for later runs, also when the roster is refused.
    ///
    /// A commit can land between the answers in `view` and the read of the files. Files that are
    /// not the ones from before those answers, and any refusal that rests on answers kept from
    /// another environment, are checked once more with new answers. A refusal on new answers
    /// stands, also when a change of the files between two questions to git caused it.
    fn verify(&self, view: &RepoView, env: &str, with_vault: bool) -> Result<Verified> {
        let reused = view.index.get().is_some();
        let mut verified = self.verify_unsaved(view, env, with_vault, false);
        if matches!(&verified, Err(e) if reused || matches!(e, Error::ChangedOnDisk { .. })) {
            verified = self.verify_unsaved(&RepoView::default(), env, with_vault, false);
        }
        self.histories.flush();
        verified
    }

    /// With `upgrading`, for the one command that finishes an upgrade: an environment that did not
    /// move is verified against the older anchor, and does not refuse the others.
    fn verify_unsaved(
        &self,
        view: &RepoView,
        env: &str,
        with_vault: bool,
        upgrading: bool,
    ) -> Result<Verified> {
        let root = self.git_root()?;
        self.refuse_redirected_paths(env, root.as_deref())?;
        // From before git names HEAD: a change of the files after this shows in the digests, and
        // one before it in the history.
        let on_disk = match &view.files {
            Some(files) => files
                .get(env)
                .cloned()
                .ok_or_else(|| Error::ChangedOnDisk {
                    env: env.to_string(),
                })?,
            None => self.env_files(env),
        };
        // Each answer is used, and its failure reported, where the checks below come to it.
        let (index, own) = git::at_once(
            || kept(&view.index, || self.indexed_files(root.as_deref())),
            || kept(&view.state, || self.repo_state()),
        );
        let index = index?;
        if let Some(root) = &root {
            self.refuse_redirected_entries(env, root, index)?;
        }
        let config = self.load_config()?;
        let pin = AnchorPin::from_env()?;
        if let Some(pin) = &pin {
            pin.check(&ProjectKey::of(&config))?;
        }
        let outers = match &root {
            Some(root) => {
                let (attributes, copies) = git::at_once(
                    || self.refuse_attributes(env, root, index),
                    || self.refuse_converted_copies(env, root, index),
                );
                attributes?;
                copies?;
                let outers = git::superproject_roots(root)?;
                self.refuse_a_copy(&config, root, index, &outers)?;
                outers
            }
            None => Vec::new(),
        };
        let own_vault = root
            .as_deref()
            .map(|root| self.history_rel(env, root, index))
            .transpose()?;
        let side = |stage| {
            let path = own_vault.as_deref()?.as_bytes();
            let entry = index.iter().find(|e| e.stage == stage && e.path == path)?;
            Some(entry.id.clone())
        };
        let vault_sides = side(2).zip(side(3)).map(<[String; 2]>::from);
        let roster = self.load_roster(env)?;
        let chain = self.load_chain(env)?;
        let own = own?;
        self.refuse_a_changed_env(env, &on_disk)?;
        // Only a full history serves the replay check. The vault's history is read while the
        // roster's walk runs, at the paths it was last read at, which the walk finds again: those
        // of a project that moved are read after the walk only the first time. A failure here
        // is left for that check to report.
        let vault_walk = match (with_vault, own, &root, &own_vault) {
            (true, git::RepoState::Full { tips, .. }, Some(root), Some(rel)) => Some((
                root,
                &tips.head,
                self.histories
                    .vault_paths(root, rel.as_bytes())
                    .unwrap_or_else(|| vec![rel.as_bytes().to_vec()]),
            )),
            _ => None,
        };
        let witnessed = std::thread::scope(|scope| {
            if let Some((root, head, paths)) = &vault_walk {
                scope.spawn(move || {
                    let _ = self.histories.vault_history(root, head, paths);
                });
            }
            self.rollback_guard(
                env,
                (&roster, &chain),
                (&config, pin.as_ref()),
                root.as_deref().zip(own_vault.as_deref()),
                (own, &outers),
                upgrading,
            )
        })?;
        let Witnessed {
            guard,
            vault_histories,
            anchor,
            older_anchors,
        } = witnessed;
        let unmerged_elsewhere = |counts: &dyn Fn(&Vec<u8>) -> bool| {
            let own = own_vault.as_deref().map(str::as_bytes);
            let mut unmerged = index.iter().filter(|entry| entry.stage != 0);
            unmerged
                .find(|entry| Some(entry.path.as_slice()) != own && counts(&entry.path))
                .map(|entry| entry.path.clone())
        };
        let unmerged_unknown = match own {
            git::RepoState::Shallow { .. } => unmerged_elsewhere(&|path| is_vault_of(env, path)),
            _ => None,
        };
        // A repository can hold another project with a conflict of its own, so only the paths of
        // this one count.
        let unmerged_elsewhere = vault_histories
            .iter()
            .find(|history| Some(&history.repo) == root.as_ref())
            .and_then(|history| unmerged_elsewhere(&|path| history.paths.contains(path)));
        chain.verify(&roster, &anchor, guard.ceiling(), &config.project_id, env)?;
        // The signature was checked above, so only the short form asks for the keys again.
        let anchor = if is_full_anchor(&anchor) {
            anchor
        } else {
            chain
                .roster_at(1)
                .unwrap_or(&roster)
                .signed_anchors(&anchor)
                .into_iter()
                .next()
                .ok_or_else(|| Error::Verification("version 1 has no trust anchor".into()))?
        };
        Ok(Verified {
            roster,
            chain,
            guard,
            anchor_pinned: pin.is_some(),
            anchor,
            older_anchors,
            own_vault,
            vault_sides,
            unmerged_elsewhere,
            unmerged_unknown,
            vault_histories,
            on_disk,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::generate_project_id;
    use crate::roster::{Kind, Role};

    /// A project at `dir`, for the tests that need only its root.
    fn at(dir: &Path) -> Project {
        Project {
            root: dir.to_path_buf(),
            histories: Default::default(),
            located: OnceLock::new(),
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

    /// A file of `len` bytes at `path`, written as a hole: no bytes reach the disk.
    fn sparse(path: &Path, len: u64) {
        std::fs::File::create(path).unwrap().set_len(len).unwrap();
    }

    /// Found in review for 0.2.1: on Linux a `CLAUDE.md` that links to `/proc/self/pagemap`,
    /// which procfs calls a regular file and which does not end, made `init` read until it ran
    /// out of memory. An agent file is read up to [`FILE_LIMIT`].
    #[test]
    fn an_agent_file_larger_than_the_limit_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join("CLAUDE.md");
        sparse(&claude, FILE_LIMIT + 1);
        assert_eq!(read_agent_file(&claude), Err("it is larger than 16 MiB"));
        sparse(&claude, FILE_LIMIT);
        assert!(read_agent_file(&claude).is_ok());
    }

    /// The limit holds where the size says nothing: a device, a pipe, and on Linux
    /// `/proc/self/pagemap`, whose size procfs gives as 0. A pipe is read to its end.
    #[test]
    fn read_capped_stops_at_the_limit_whatever_the_size_says() {
        let err = read_capped(Path::new("/dev/zero"), 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::FileTooLarge, "{err}");
        assert!(err.to_string().contains("larger than 1024 bytes"), "{err}");
        // A limit of whole MiB is given in MiB, as `FILE_LIMIT` is.
        let err = read_capped(Path::new("/dev/zero"), 1024 * 1024).unwrap_err();
        assert!(err.to_string().contains("larger than 1 MiB"), "{err}");
        // procfs refuses a read whose length is not a multiple of 8, which the limit asks for
        // at its end, so that read ends with an error rather than at the limit.
        #[cfg(target_os = "linux")]
        assert!(read_capped(Path::new("/proc/self/pagemap"), 1024).is_err());

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let writer = {
            let fifo = fifo.clone();
            std::thread::spawn(move || std::fs::write(fifo, "A=1\n").unwrap())
        };
        assert_eq!(read_capped(&fifo, 1024).unwrap(), b"A=1\n");
        writer.join().unwrap();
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
            pq_pubkey: None,
            role,
            kind: Some(Kind::PERSON),
            added_by: name.into(),
            added_at: "2026-07-03T00:00:00Z".into(),
        }
    }

    /// A fully initialized project on disk with a signed v1 dev roster + empty vault.
    fn init_project() -> (tempfile::TempDir, Project, Identity) {
        let dir = tempfile::tempdir().unwrap();
        let (project, id) = init_project_at(dir.path());
        (dir, project, id)
    }

    /// [`init_project`] in `dir`, which the caller owns.
    fn init_project_at(dir: &Path) -> (Project, Identity) {
        let id = Identity::generate().unwrap();
        let config = dev_config(&id.anchor());
        let project = Project::init(dir, &config).unwrap();

        let mut roster = Roster::new_v1(
            config.project_id.clone(),
            "development",
            vec![member(&id, "alice", Role::Maintainer)],
        );
        roster.sign(&id, "alice").unwrap();
        project
            .create_environment("development", &roster, &id)
            .unwrap();
        (project, id)
    }

    /// Add the repository at `from` to the one at `repo` as a submodule at `at`.
    fn add_submodule(repo: &Path, from: &Path, at: &str) {
        let add = ["submodule", "add", "-q", from.to_str().unwrap(), at];
        run_git(
            repo,
            &[&["-c", "protocol.file.allow=always"][..], &add].concat(),
        );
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
    ) -> Roster {
        let current = project.load_roster("development").unwrap();
        let mut next = current.amend().unwrap();
        edit(&mut next.members);
        next.sign(signer, signer_name).unwrap();
        next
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
        let current = project.load_roster("development").unwrap();
        let next = amended(project, signer, signer_name, edit);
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
        let next = amended(project, signer, signer_name, edit);
        let verified = project.verify_roster("development").unwrap();
        let vault = project
            .load_vault("development", signer, &verified)
            .unwrap();
        project
            .commit_amendment("development", &verified, &next, &vault, signer)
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
            .save_vault("development", &vault, &verified, &id)
            .unwrap();

        let verified = project.verify_roster("development").unwrap();
        let reloaded = project.load_vault("development", &id, &verified).unwrap();
        assert_eq!(reloaded.vars().get("API_KEY").unwrap(), "sk-123");
        assert_eq!(reloaded.provenance().unwrap().signer, "alice");
    }

    #[test]
    fn a_write_is_refused_when_another_command_wrote_first() {
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        let read = || {
            let verified = project.verify_roster("development").unwrap();
            let vault = project
                .load_vault("development", &alice, &verified)
                .unwrap();
            (verified, vault)
        };
        let set = |(verified, mut vault): (Verified, Vault), key| {
            vault.set(key, "v").unwrap();
            project.save_vault("development", &vault, &verified, &alice)
        };
        let add_bob = |(verified, vault): (Verified, Vault)| {
            let next = amendment_adding(&project, &alice, &bob);
            project.commit_amendment("development", &verified, &next, &vault, &alice)
        };
        let refused = |result| assert!(matches!(result, Err(Error::ChangedOnDisk { .. })));

        let (before, also_before) = (read(), read());
        set(read(), "FIRST").unwrap();
        refused(set(before, "SECOND"));
        refused(add_bob(also_before));

        let before = read();
        add_bob(read()).unwrap();
        refused(set(before, "SECOND"));

        let (verified, vault) = read();
        assert_eq!(verified.roster.roster_version, 2);
        assert_eq!(vault.vars().keys().collect::<Vec<_>>(), ["FIRST"]);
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

        assert!(matches!(
            project.load_vault("development", &alice, &verified),
            Err(Error::ChangedOnDisk { .. })
        ));
        let verified = project.verify_roster("development").unwrap();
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
        amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Member))
        });
        let verified = project.verify_roster("development").unwrap();
        let mut vault = project.load_vault("development", &bob, &verified).unwrap();
        vault.set("API_KEY", "bob-wrote-this").unwrap();
        project
            .save_vault("development", &vault, &verified, &bob)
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
            .save_vault("development", &stale, &verified, &alice)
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
        // signature check. Only rosters signed by a maintainer of the verified roster may raise
        // it.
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

    /// v1 (alice), then v2 adding bob as a maintainer, then v3 removing bob, each committed in
    /// the new repository at `repo`. Returns bob and the v2 roster and chain, for a test that
    /// puts them back.
    fn bob_added_then_removed(
        project: &Project,
        alice: &Identity,
        repo: &Path,
    ) -> (Identity, Roster, Chain) {
        git_init(repo);
        git_commit_all(repo, "v1");
        let bob = Identity::generate().unwrap();
        let v2 = amend_roster(project, alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Maintainer))
        });
        let v2_chain = project.load_chain("development").unwrap();
        git_commit_all(repo, "v2 adds bob");
        amend_roster(project, alice, "alice", |m| m.retain(|m| m.name != "bob"));
        git_commit_all(repo, "v3 removes bob");
        (bob, v2, v2_chain)
    }

    /// Put back `roster` and `chain` as they were, the way someone who can commit rolls the
    /// environment back, and return what `verify_roster` says.
    fn put_back(project: &Project, roster: &Roster, chain: &Chain) -> Result<Verified> {
        project.save_roster("development", roster).unwrap();
        project.save_chain("development", chain).unwrap();
        git_commit_all(project.root(), "put back an older roster");
        project.verify_roster("development")
    }

    /// The error `result` holds, without printing a whole roster when it holds none.
    fn refusal(result: Result<Verified>) -> Error {
        match result {
            Ok(_) => panic!("the check accepted it"),
            Err(err) => err,
        }
    }

    fn assert_downgrade(result: Result<Verified>) {
        let Err(err) = result else {
            panic!("the rollback verified");
        };
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("downgrade")),
            "expected a downgrade rejection, got {err:?}"
        );
    }

    #[test]
    fn the_history_read_once_still_sees_a_later_commit() {
        // One walk of history serves every environment a process verifies, and is kept while
        // HEAD and the default branch stay where they were. A commit moves them, so the next
        // verification reads again and counts what was committed.
        let (dir, project, alice) = init_project();
        git_init(dir.path());
        git_commit_all(dir.path(), "v1");
        let first = project.verify_roster("development").unwrap();
        assert_eq!(first.guard, RollbackGuard::Enforced { highest: 1 });

        let bob = Identity::generate().unwrap();
        amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Member))
        });
        git_commit_all(dir.path(), "v2");
        let second = project.verify_roster("development").unwrap();
        assert_eq!(second.guard, RollbackGuard::Enforced { highest: 2 });
    }

    #[test]
    fn a_huge_version_signed_by_a_removed_maintainer_is_ignored() {
        // Regression: the ceiling counted a roster signed by any key that had ever been a
        // maintainer. A removed maintainer who could still commit pushed one at u64::MAX,
        // signed with their old key, and every command, reads included, refused for good. Only
        // a maintainer of the roster being verified may raise the ceiling.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        let (bob, _, _) = bob_added_then_removed(&project, &alice, root);

        let real = project.load_roster("development").unwrap();
        let mut forged = real.clone();
        forged.roster_version = u64::MAX;
        forged.signatures.clear();
        forged.sign(&bob, "bob").unwrap();
        project.save_roster("development", &forged).unwrap();
        git_commit_all(root, "bob: a roster at u64::MAX");
        project.save_roster("development", &real).unwrap();
        git_commit_all(root, "bob: keys.json back");

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.roster.roster_version, 3);
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 3 });
    }

    #[test]
    fn a_rollback_to_a_roster_that_lists_a_removed_maintainer_is_rejected() {
        // The other side of the rule above: v3 was signed by alice, a maintainer of v2, so it
        // counts when v2 is put back, and the rollback that would return bob's seat is caught.
        let (dir, project, alice) = init_project();
        let (_, v2, v2_chain) = bob_added_then_removed(&project, &alice, dir.path());
        assert_downgrade(put_back(&project, &v2, &v2_chain));
    }

    #[test]
    fn a_rollback_across_a_squash_that_re_adds_a_maintainer_is_rejected() {
        // Regression: roster N+1 is signed by a maintainer of roster N, but a squash merge
        // commits only the last of several versions: here v5 (bob adds alice back, same key), v6
        // (alice removes mallory) and v7 (alice removes bob) land at once, and v7's signer is not
        // a maintainer of v4. Counting maintainer signatures alone let mallory put v4 back and
        // keep their seat; the committed chain holds v5, signed by bob, so v4 has a committed
        // successor. The same squash committed as two commits, `keys.json` first, puts that
        // chain in another commit than v7.
        for split in [false, true] {
            let (_dir, project, alice) = init_project();
            let root = project.root().to_path_buf();
            git_init(&root);
            git_commit_all(&root, "v1");
            let bob = Identity::generate().unwrap();
            let mallory = Identity::generate().unwrap();
            amend_roster(&project, &alice, "alice", |m| {
                m.push(member(&bob, "bob", Role::Maintainer))
            });
            amend_roster(&project, &alice, "alice", |m| {
                m.push(member(&mallory, "mallory", Role::Member))
            });
            git_commit_all(&root, "v2, v3");
            let v4 = amend_roster(&project, &bob, "bob", |m| m.retain(|m| m.name != "alice"));
            let v4_chain = project.load_chain("development").unwrap();
            git_commit_all(&root, "v4 bob removes alice");
            amend_roster(&project, &bob, "bob", |m| {
                m.push(member(&alice, "alice", Role::Maintainer))
            });
            amend_roster(&project, &alice, "alice", |m| {
                m.retain(|m| m.name != "mallory")
            });
            amend_roster(&project, &alice, "alice", |m| m.retain(|m| m.name != "bob"));
            if split {
                let keys = relativize_under_root(&root, &project.roster_path("development"));
                run_git(&root, &["add", &keys.unwrap()]);
                run_git(&root, &["commit", "-q", "-m", "squash, keys.json"]);
            }
            git_commit_all(&root, "squash: v5 alice back, v6 mallory out, v7 bob out");

            assert_downgrade(put_back(&project, &v4, &v4_chain));
        }
    }

    #[test]
    fn a_rollback_across_a_squash_that_adds_a_maintainer_is_rejected() {
        // The same shape with a maintainer added inside the squash: v3 (alice adds carol) and v4
        // (carol removes mallory) land as one commit, signed last by carol, who is no maintainer
        // of v2. Neither filter that counts signatures sees v4; its chain does.
        let (_dir, project, alice) = init_project();
        let root = project.root().to_path_buf();
        git_init(&root);
        git_commit_all(&root, "v1");
        let mallory = Identity::generate().unwrap();
        let carol = Identity::generate().unwrap();
        let v2 = amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&mallory, "mallory", Role::Member))
        });
        let v2_chain = project.load_chain("development").unwrap();
        git_commit_all(&root, "v2");
        amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&carol, "carol", Role::Maintainer))
        });
        amend_roster(&project, &carol, "carol", |m| {
            m.retain(|m| m.name != "mallory")
        });
        git_commit_all(&root, "squash: v3 carol in, v4 mallory out");

        assert_downgrade(put_back(&project, &v2, &v2_chain));
    }

    #[test]
    fn a_chain_with_a_successor_that_no_maintainer_signed_is_ignored() {
        // Someone who can commit pushes a newer roster and a chain that holds it, both signed
        // with their own key. If the chain counted, every command would refuse for good.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        let v1 = project.load_roster("development").unwrap();
        let chain = project.load_chain("development").unwrap();
        git_commit_all(root, "v1");
        let mallory = Identity::generate().unwrap();
        let forged = supersede_only(&project, &mallory, "mallory", |m| {
            m.push(member(&mallory, "mallory", Role::Maintainer))
        });
        let mut forged_chain = project.load_chain("development").unwrap();
        forged_chain.append(forged).unwrap();
        project.save_chain("development", &forged_chain).unwrap();
        git_commit_all(root, "mallory: a roster and a chain");

        let verified = put_back(&project, &v1, &chain).unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn a_chain_does_not_lower_the_version_a_signed_roster_gives() {
        // v3 is signed by alice, a maintainer of v1, and v4 is not. The chain shows a successor of
        // v1, which counts as v2: less than what v3 shows.
        let (dir, project, alice) = init_project();
        let v1 = project.load_roster("development").unwrap();
        let v1_chain = project.load_chain("development").unwrap();
        git_init(dir.path());
        git_commit_all(dir.path(), "v1");
        let bob = Identity::generate().unwrap();
        amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Maintainer))
        });
        amend_roster(&project, &alice, "alice", |_| {});
        git_commit_all(dir.path(), "v3 by alice");
        amend_roster(&project, &bob, "bob", |_| {});
        git_commit_all(dir.path(), "v4 by bob");

        let err = refusal(put_back(&project, &v1, &v1_chain));
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("highest seen version 3")),
            "{err:?}"
        );
    }

    /// Copy the directory `from` to `to`, files only.
    fn copy_dir(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// A repository with the project in `app/`, where bob was added, then removed. Returns the
    /// repository and a folder whose `.bitfort/` holds the roster from before the removal.
    fn project_in_app_with_bob_removed() -> (tempfile::TempDir, tempfile::TempDir) {
        let repo = tempfile::tempdir().unwrap();
        let app = repo.path().join("app");
        std::fs::create_dir(&app).unwrap();
        let (project, alice) = init_project_at(&app);
        let (_, v2, v2_chain) = bob_added_then_removed(&project, &alice, repo.path());
        let older = tempfile::tempdir().unwrap();
        copy_dir(&app.join(DIR_NAME), &older.path().join(DIR_NAME));
        at(older.path()).save_roster("development", &v2).unwrap();
        at(older.path())
            .save_chain("development", &v2_chain)
            .unwrap();
        (repo, older)
    }

    #[test]
    fn a_copy_of_an_older_project_at_another_path_is_a_rollback() {
        // Regression: the ceiling read the history of one path, and a commit chooses the path.
        // A project moved to another folder with `.bitfort/` as it was before bob was removed
        // (the folder itself, or a link to it at the old path) has a history that starts with
        // the move, so whoever ran bitfort there got v2 with bob's seat. Every path that ever
        // held this environment's roster is read now. A copy next to the project is refused
        // before the ceiling is read (`refuse_a_copy`).
        for linked in [false, true] {
            let (repo, older) = project_in_app_with_bob_removed();
            let copy = repo.path().join("copy");
            copy_dir(&older.path().join(DIR_NAME), &copy.join(DIR_NAME));
            let app = repo.path().join("app");
            std::fs::remove_dir_all(&app).unwrap();
            if linked {
                std::os::unix::fs::symlink("copy", &app).unwrap();
            }
            git_commit_all(repo.path(), "v2 moved to another folder");

            let start = repo.path().join(if linked { "app" } else { "copy" });
            assert_downgrade(
                Project::discover(&start)
                    .unwrap()
                    .verify_roster("development"),
            );
        }
    }

    #[test]
    fn a_committed_roster_in_another_case_still_raises_the_ceiling() {
        // The ceiling reads every spelling of the roster's path that git folds: ASCII case.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        let v2 = amended(&project, &alice, "alice", |_| {});
        let elsewhere = root.join("copy/.BITFORT/ENVIRONMENTS/development");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("KEYS.json"), pretty_json(&v2).unwrap()).unwrap();
        git_commit_all(root, "v2 under another case");

        assert_downgrade(project.verify_roster("development"));
    }

    #[test]
    fn a_submodule_in_place_of_the_project_is_a_rollback() {
        // Regression: the same, with the project folder replaced by a submodule whose
        // repository holds the copy. Its own history starts with the copy; the history that held
        // the project is the superproject's, which is read too, at every level: two submodules
        // down, with `app` a link to the copy, also passed. Git's own lookup of the superproject
        // compares names exactly, so a submodule recorded as `vendor/sub` but checked out in
        // `Vendor/` (a folder that sorts first, on a disk that ignores case) had none; that
        // layout needs such a disk (macOS) to show it. A shallow submodule made the check stop
        // at its own cut history before the superproject's was read.
        let with_file_urls = ["-c", "protocol.file.allow=always"];
        let update = ["submodule", "update", "-q", "--init", "--recursive"];
        for layout in ["plain", "nested", "case", "shallow"] {
            let (repo, older) = project_in_app_with_bob_removed();
            let repo = repo.path();
            let sub = tempfile::tempdir().unwrap();
            copy_dir(&older.path().join(DIR_NAME), &sub.path().join(DIR_NAME));
            git_init(sub.path());
            git_commit_all(sub.path(), "v2");
            run_git(repo, &["rm", "-q", "-r", "app"]);
            let outer = tempfile::tempdir().unwrap();
            match layout {
                "plain" => {
                    add_submodule(repo, sub.path(), "app");
                    git_commit_all(repo, "app is a submodule");
                }
                "nested" => {
                    git_init(outer.path());
                    add_submodule(outer.path(), sub.path(), "sub");
                    git_commit_all(outer.path(), "sub");
                    add_submodule(repo, outer.path(), "vendor");
                    run_git(repo, &[&with_file_urls[..], &update].concat());
                    std::os::unix::fs::symlink("vendor/sub", repo.join("app")).unwrap();
                    git_commit_all(repo, "app is a submodule");
                }
                "case" => {
                    std::fs::create_dir(repo.join("Vendor")).unwrap();
                    std::fs::write(repo.join("Vendor/readme"), "x").unwrap();
                    let head = run_git(sub.path(), &["rev-parse", "HEAD"]);
                    let gitlink = format!("160000,{},vendor/sub", head.trim());
                    run_git(repo, &["update-index", "--add", "--cacheinfo", &gitlink]);
                    let modules = format!(
                        "[submodule \"sub\"]\n\tpath = vendor/sub\n\turl = {}\n",
                        sub.path().display()
                    );
                    std::fs::write(repo.join(".gitmodules"), modules).unwrap();
                    std::os::unix::fs::symlink("vendor/sub", repo.join("app")).unwrap();
                    // Named files only: `add -A` drops a gitlink with no folder checked out.
                    run_git(repo, &["add", "Vendor/readme", ".gitmodules", "app"]);
                    run_git(repo, &["commit", "-q", "-m", "app is a submodule"]);
                    run_git(repo, &[&with_file_urls[..], &update].concat());
                }
                "shallow" => {
                    std::fs::write(sub.path().join("readme"), "x").unwrap();
                    git_commit_all(sub.path(), "a second commit");
                    let url = format!("file://{}", sub.path().display());
                    let add = ["submodule", "add", "-q", "--depth", "1", &url, "app"];
                    run_git(repo, &[&with_file_urls[..], &add].concat());
                    let app = repo.join("app");
                    assert!(matches!(
                        git::repo_state(&app).unwrap(),
                        git::RepoState::Shallow { .. }
                    ));
                    git_commit_all(repo, "app is a shallow submodule");
                }
                _ => unreachable!(),
            }

            let project = Project::discover(&repo.join("app")).unwrap();
            assert_downgrade(project.verify_roster("development"));
        }
    }

    #[test]
    fn a_second_bitfort_folder_with_this_project_id_is_refused_in_both() {
        // Regression: a copy of `.bitfort/` committed in another folder, with an older vault in
        // it, has a vault history that starts with the copy, so whoever ran bitfort there got
        // the older values. Every name the disk can open as `.bitfort/config.toml` counts, and so
        // does a link to this project's own. Another project in the same repository does not.
        let layouts = [
            (".bitfort", Some(CONFIG_FILE)),
            (".BITFORT", Some("CONFIG.TOML")),
            (".bitfort", Some("con\u{FB01}g.toml")),
            (".bitfort", None),
        ];
        for (folder, config_name) in layouts {
            let (dir, project, _alice) = init_project();
            let root = dir.path();
            let other = root.join("other");
            std::fs::create_dir(&other).unwrap();
            init_project_at(&other);
            git_init(root);
            let copy = root.join("app").join(folder);
            copy_dir(&root.join(DIR_NAME), &copy);
            std::fs::remove_file(copy.join(CONFIG_FILE)).unwrap();
            match config_name {
                Some(name) => {
                    std::fs::copy(project.config_path(), copy.join(name)).unwrap();
                }
                None => {
                    std::os::unix::fs::symlink("../../.bitfort/config.toml", copy.join(CONFIG_FILE))
                        .unwrap()
                }
            }
            git_commit_all(root, "a copy");

            let names_the_copy = |result: Result<Verified>| {
                matches!(result, Err(Error::Verification(m))
                    if m.contains("same project id") && m.contains(&format!("app/{folder}")))
            };
            let case = format!("{folder}/{config_name:?}");
            assert!(
                names_the_copy(project.verify_roster("development")),
                "{case}"
            );
            if folder == DIR_NAME && config_name.is_none_or(|name| name == CONFIG_FILE) {
                let copy = Project::discover(&root.join("app")).unwrap();
                assert!(names_the_copy(copy.verify_roster("development")), "{case}");
            }
            run_git(root, &["rm", "-q", "-r", "app"]);
            project.verify_roster("development").unwrap();
        }
    }

    #[test]
    fn a_link_out_of_the_work_tree_is_not_followed() {
        // Out of the work tree a link can lead to a file whose read never ends or takes another
        // process's input (`/proc/kmsg`, a tracing pipe), so a copy's `config.toml` is read only
        // when it leads to a file in the tree, even when what lies outside is this project's
        // config.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        let outside = tempfile::tempdir().unwrap();
        let elsewhere = outside.path().join(CONFIG_FILE);
        std::fs::copy(project.config_path(), &elsewhere).unwrap();
        let copy = root.join("app").join(DIR_NAME);
        std::fs::create_dir_all(&copy).unwrap();
        std::os::unix::fs::symlink(&elsewhere, copy.join(CONFIG_FILE)).unwrap();
        git_commit_all(root, "a link out of the tree");

        project.verify_roster("development").unwrap();
    }

    #[test]
    fn the_keyless_replay_check_tells_no_vault_from_one_it_cannot_read() {
        // Found by mutation testing for 0.2.1. A missing `vault.enc` repeats nothing, and one that
        // cannot be read is an error, which `status` and `verify` report.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        let verified = project.verify_roster_for_vault("development").unwrap();
        let vault = project.vault_path("development");

        std::fs::remove_file(&vault).unwrap();
        let replaced = project.vault_file_replaced_by("development", &verified);
        assert!(matches!(replaced, Ok(None)), "{replaced:?}");

        std::fs::create_dir(&vault).unwrap();
        let replaced = project.vault_file_replaced_by("development", &verified);
        assert!(replaced.is_err(), "{replaced:?}");
    }

    #[test]
    fn a_config_larger_than_the_limit_is_refused() {
        // Found in review: a copy's `config.toml` committed as a link to an endless file
        // (`/proc/self/pagemap`) or a large one made every command read all of it. Every config
        // is read up to a limit, so a copy padded past it cannot be used in its folder either.
        let (_dir, project, _alice) = init_project();
        let path = project.config_path();
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(&format!("# {}\n", "x".repeat(TEXT_LIMIT as usize)));
        std::fs::write(&path, text).unwrap();
        let err = project.load_config().unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[test]
    fn a_text_of_exactly_the_limit_is_read() {
        // Found by mutation testing for 0.2.1: no test showed that a file of the limit, 64 KiB,
        // is still read.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SCAN_IGNORE_FILE);
        let text = format!("#{}\n", "x".repeat(64 * 1024 - 2));
        std::fs::write(&path, &text).unwrap();
        assert_eq!(read_small_text(&path).unwrap(), text);
    }

    #[test]
    fn a_text_cut_inside_a_character_is_refused_for_its_size() {
        // Found in review for 0.2.1: the limit fell inside `é`, and the error said the file was
        // not UTF-8 text rather than that it was too large.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SCAN_IGNORE_FILE);
        let text = format!("#{}é\n", "x".repeat(TEXT_LIMIT as usize - 1));
        std::fs::write(&path, text).unwrap();
        let err = read_small_text(&path).unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[test]
    fn a_copy_in_a_submodule_of_the_repository_that_holds_the_project_is_refused() {
        // The same copy in a submodule, `web`, whose repository can be one with fewer guards.
        // Bitfort run in `web` finds the copy; its repository holds only the copy, and the
        // repository that holds the project is the one above it.
        let (dir, _project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        let sub = tempfile::tempdir().unwrap();
        copy_dir(&root.join(DIR_NAME), &sub.path().join(DIR_NAME));
        git_init(sub.path());
        git_commit_all(sub.path(), "a copy");
        add_submodule(root, sub.path(), "web");
        git_commit_all(root, "web");

        let copy = Project::discover(&root.join("web")).unwrap();
        let err = copy.verify_roster("development").unwrap_err();
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("same project id")),
            "{err:?}"
        );
    }

    #[test]
    fn a_tracked_config_that_links_to_a_pipe_is_not_read() {
        // A copy's `config.toml` committed as a link to a pipe, or to a device such as
        // `/dev/zero`, would stall every command in every clone if it were read: only a regular
        // file is.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        let outside = tempfile::tempdir().unwrap();
        let pipe = outside.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap();
        assert!(made.success());
        let copy = root.join("app").join(DIR_NAME);
        std::fs::create_dir_all(&copy).unwrap();
        std::os::unix::fs::symlink(&pipe, copy.join(CONFIG_FILE)).unwrap();
        git_commit_all(root, "a link to a pipe");

        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(project.verify_roster("development").map(drop));
        });
        let result = receive.recv_timeout(std::time::Duration::from_secs(10));
        if result.is_err() {
            // Let the reader go before the test fails.
            drop(std::fs::OpenOptions::new().write(true).open(&pipe));
        }
        assert!(matches!(result, Ok(Ok(()))), "{result:?}");
    }

    /// A project in `parent/proj` with its own repository kept elsewhere (`git init
    /// --separate-git-dir`), so `proj/.git` is a file though the project is no submodule. v1 is
    /// committed.
    fn project_with_a_separate_git_dir(parent: &Path, git_dir: &Path) -> Project {
        let proj = parent.join("proj");
        std::fs::create_dir(&proj).unwrap();
        // The repository first: a `.git` above that git will not read is refused while the
        // project has no repository of its own.
        let git_dir = git_dir.to_str().unwrap();
        run_git(
            parent,
            &[
                "init",
                "-q",
                "-b",
                "main",
                "--separate-git-dir",
                git_dir,
                "proj",
            ],
        );
        let (project, _alice) = init_project_at(&proj);
        run_git(&proj, &["config", "user.email", "t@e.com"]);
        run_git(&proj, &["config", "user.name", "t"]);
        git_commit_all(&proj, "v1");
        project
    }

    #[test]
    fn a_separate_git_dir_is_not_a_submodule_of_the_shallow_repository_around_it() {
        // Regression: any `.git` file was read as a submodule's, so the shallow clone that holds
        // this folder was read as the project's superproject and reported the project shallow.
        let src = tempfile::tempdir().unwrap();
        git_init(src.path());
        for n in 0..2 {
            std::fs::write(src.path().join("f"), n.to_string()).unwrap();
            git_commit_all(src.path(), "a commit");
        }
        let outer = tempfile::tempdir().unwrap();
        let outer_clone = outer.path().join("outer");
        run_git(
            outer.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "1",
                &format!("file://{}", src.path().display()),
                outer_clone.to_str().unwrap(),
            ],
        );
        let git_dir = tempfile::tempdir().unwrap();
        let project = project_with_a_separate_git_dir(&outer_clone, &git_dir.path().join("g"));

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn a_git_file_above_that_git_will_not_read_does_not_stop_a_project_with_its_own_repository() {
        // Regression: the folder above held a `.git` file naming a repository that is not there,
        // and every command failed with "git will not read the repository".
        let parent = tempfile::tempdir().unwrap();
        std::fs::write(parent.path().join(".git"), "gitdir: /nonexistent\n").unwrap();
        let git_dir = tempfile::tempdir().unwrap();
        let project = project_with_a_separate_git_dir(parent.path(), &git_dir.path().join("g"));

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn a_submodule_checked_out_in_a_linked_worktree_still_has_its_superproject() {
        // Git keeps that submodule's repository under the worktree's own git directory.
        let (repo, older) = project_in_app_with_bob_removed();
        let sub = tempfile::tempdir().unwrap();
        copy_dir(&older.path().join(DIR_NAME), &sub.path().join(DIR_NAME));
        git_init(sub.path());
        git_commit_all(sub.path(), "v2");
        let repo = repo.path();
        run_git(repo, &["rm", "-q", "-r", "app"]);
        add_submodule(repo, sub.path(), "app");
        git_commit_all(repo, "app is a submodule");
        let worktrees = tempfile::tempdir().unwrap();
        let worktree = worktrees.path().join("wt");
        run_git(
            repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt",
                worktree.to_str().unwrap(),
            ],
        );
        let update = [
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "update",
            "-q",
            "--init",
        ];
        run_git(&worktree, &update);

        let project = Project::discover(&worktree.join("app")).unwrap();
        assert_downgrade(project.verify_roster("development"));
    }

    /// A project committed with `keys.json` marked as `mark` (`--assume-unchanged` or
    /// `--skip-worktree`), then changed on disk: git neither lists the change nor commits it.
    fn project_with_a_marked_roster_changed(mark: &str) -> (tempfile::TempDir, Project) {
        let (dir, project, alice) = init_project();
        let root = dir.path();
        amend_roster(&project, &alice, "alice", |_| {});
        git_init(root);
        git_commit_all(root, "v2");
        let keys = ".bitfort/environments/development/keys.json";
        run_git(root, &["update-index", mark, "--", keys]);
        amend_roster(&project, &alice, "alice", |_| {});
        (dir, project)
    }

    #[test]
    fn a_signed_file_marked_as_unchanged_to_git_is_refused_with_the_mark_named() {
        // Regression: `git ls-files -m` never lists a marked file, so the changed roster read as
        // one that git stored converted, and the repair it named (`git add --renormalize`)
        // stores nothing for a file with a mark.
        for (mark, undo) in [
            ("--assume-unchanged", "--no-assume-unchanged"),
            ("--skip-worktree", "--no-skip-worktree"),
        ] {
            let (dir, project) = project_with_a_marked_roster_changed(mark);
            let err = refusal(project.verify_roster("development"));
            assert!(
                matches!(&err, Error::Verification(m) if m.contains(undo) && m.contains("keys.json")),
                "{mark}: {err:?}"
            );

            let keys = ".bitfort/environments/development/keys.json";
            run_git(dir.path(), &["update-index", undo, "--", keys]);
            project.verify_roster("development").unwrap();
        }
    }

    #[test]
    fn a_folder_in_the_project_that_git_records_elsewhere_is_refused() {
        // Regression: a commit moved the environment folder out of `.bitfort/` and left a link
        // in its place. Every later honest write went through the link, so git recorded it at a
        // path the anti-rollback check may not read, and the roster from before a member's
        // removal could be put back. A linked `.bitfort` or `environments` leads writes away the
        // same way, and so does a submodule in place of any of the three, whose writes go to its
        // own repository, and a folder renamed to one the disk opens by the same name, whose
        // writes git records under the new name.
        for what in ["a link", "a submodule", "another name"] {
            for folder in [
                |p: &Project| p.bitfort_dir(),
                |p: &Project| p.bitfort_dir().join(ENVIRONMENTS),
                |p: &Project| p.env_dir("development"),
            ] {
                let (dir, project, _alice) = init_project();
                let roster = project.load_roster("development").unwrap();
                let folder = folder(&project);
                let reason = match what {
                    "a link" => {
                        let moved = dir.path().join("moved");
                        std::fs::rename(&folder, &moved).unwrap();
                        std::os::unix::fs::symlink(&moved, &folder).unwrap();
                        "symbolic link"
                    }
                    "a submodule" => {
                        git_init(&folder);
                        "holds a .git"
                    }
                    _ => {
                        let name = folder.file_name().unwrap().to_str().unwrap();
                        std::fs::rename(&folder, folder.with_file_name(name.to_uppercase()))
                            .unwrap();
                        // Only a disk that ignores case (macOS) still opens it by its name.
                        if !folder.exists() {
                            continue;
                        }
                        "another name"
                    }
                };

                let err = project.verify_roster("development").unwrap_err();
                assert!(
                    matches!(&err, Error::Verification(m) if m.contains(reason)),
                    "{} as {what}: {err:?}",
                    folder.display()
                );
                // A write is refused too: `env add` writes a new environment without reading
                // one first.
                let err = project.save_roster("development", &roster).unwrap_err();
                assert!(
                    matches!(&err, Error::Verification(m) if m.contains(reason)),
                    "a write into {} as {what}: {err:?}",
                    folder.display()
                );
            }
        }
        // The same for a signed file renamed to a name the disk opens by its own: a write
        // replaces the file in place and keeps the other name.
        for name in [ROSTER_FILE, CHAIN_FILE, VAULT_FILE] {
            let (_dir, project, alice) = init_project();
            amend_roster(&project, &alice, "alice", |_| {});
            let file = project.env_dir("development").join(name);
            std::fs::rename(&file, file.with_file_name(name.to_uppercase())).unwrap();
            // Only a disk that ignores case (macOS) still opens it by its name.
            if !file.exists() {
                continue;
            }
            let err = project.verify_roster("development").unwrap_err();
            assert!(
                matches!(&err, Error::Verification(m) if m.contains("another name")),
                "{name} under another name: {err:?}"
            );
        }
    }

    /// Spell the index entries of `development`'s signed files as `respelled` gives them,
    /// leaving the files on disk where they are: what a commit made on a disk that folds more
    /// than git does leaves in a fresh clone.
    #[cfg(target_os = "macos")]
    fn respell_in_index(root: &Path, respelled: impl Fn(&str) -> String) {
        for name in [ROSTER_FILE, CHAIN_FILE, VAULT_FILE] {
            let exact = format!("{DIR_NAME}/{ENVIRONMENTS}/development/{name}");
            let id = run_git(root, &["rev-parse", &format!(":{exact}")]);
            run_git(root, &["rm", "-q", "--cached", "--", &exact]);
            let entry = format!("100644,{},{}", id.trim(), respelled(&exact));
            run_git(root, &["update-index", "--add", "--cacheinfo", &entry]);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_index_spelling_the_disk_folds_to_a_signed_path_is_refused() {
        // Regression: git folds ASCII case only, and APFS also folds `ſ` to `s`. A fresh clone of
        // a commit that moved the files to `environmentſ` (with `environments/.keep` tracked, so
        // git made the exact folder first) holds them under the exact names on disk and the
        // other spelling in the index. `git commit -a` then recorded every honest change under
        // that spelling, which the ceiling's pathspec never read, and a removed member could be
        // put back. The same for a file: `keyſ.json`.
        for (tracked, exact, respell) in [
            (
                ".bitfort/environmentſ",
                ".bitfort/environments",
                (|path: &str| path.replace("environments", "environmentſ")) as fn(&str) -> String,
            ),
            (
                ".bitfort/environments/development/keyſ.json",
                ".bitfort/environments/development/keys.json",
                |path: &str| path.replace("keys.json", "keyſ.json"),
            ),
        ] {
            let (dir, project, alice) = init_project();
            let root = dir.path();
            amend_roster(&project, &alice, "alice", |_| {});
            git_init(root);
            git_commit_all(root, "v2");
            let only_keys = |path: &str| {
                if path.ends_with("keys.json") || tracked.contains("environmentſ") {
                    respell(path)
                } else {
                    path.to_string()
                }
            };
            respell_in_index(root, only_keys);

            let err = refusal(project.verify_roster("development"));
            assert!(
                matches!(&err, Error::Verification(m)
                    if m.contains(tracked) && m.contains(" rm --cached")),
                "{tracked}: {err:?}"
            );
            let roster = project.load_roster("development").unwrap();
            let err = project.save_roster("development", &roster).unwrap_err();
            assert!(
                matches!(&err, Error::Verification(m) if m.contains(tracked)),
                "a write, {tracked}: {err:?}"
            );

            // The repair the message names.
            run_git(root, &["rm", "-q", "--cached", "-r", "--", tracked]);
            run_git(root, &["add", "--", exact]);
            project.verify_roster("development").unwrap();
        }
    }

    /// Give `file` an old date, so git trusts its stat data for it once a rule is gone.
    fn make_older_than_the_index(file: &Path) {
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        let file = std::fs::OpenOptions::new().write(true).open(file).unwrap();
        file.set_modified(old).unwrap();
    }

    /// Commit `.bitfort` while a rule has git store it converted, then drop the rule with every
    /// file's stat unchanged, so `git status` is clean while the index holds the converted copy.
    fn commit_converted_then_drop_the_rule(root: &Path) {
        let rule = root.join(".gitattributes");
        std::fs::write(&rule, ".bitfort/** working-tree-encoding=CP037\n").unwrap();
        let mut stack = vec![root.join(DIR_NAME)];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    make_older_than_the_index(&path);
                }
            }
        }
        git_commit_all(root, "stored converted");
        std::fs::remove_file(&rule).unwrap();
        git_commit_all(root, "rule removed");
        assert_eq!(
            run_git(root, &["status", "--porcelain"]),
            "",
            "git must see no change"
        );
    }

    #[test]
    fn a_signed_file_git_stored_converted_is_refused_after_the_rule_is_gone() {
        // Regression: a maintainer runs `member rm` before the rule exists, pulls the rule, and
        // commits: git stores the new roster converted, where it does not read as a roster, so
        // the ceiling skipped it. Removing the rule left HEAD and the index holding that copy
        // with a clean `git status`, and the older roster that still had the member passed.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        let bob = Identity::generate().unwrap();
        let v2 = amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Maintainer))
        });
        let v2_chain = project.load_chain("development").unwrap();
        git_commit_all(root, "v2 adds bob");
        amend_roster(&project, &alice, "alice", |m| m.retain(|m| m.name != "bob"));
        commit_converted_then_drop_the_rule(root);

        // git lists `chain.json` first. It reads on disk and not as git stores it, so the message
        // names one repair.
        let err = refusal(project.verify_roster("development"));
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("chain.json")
                && m.contains("The file on disk reads and the stored copy does not: `git")
                && m.contains(" add --renormalize")),
            "{err:?}"
        );
        // The repair the message names.
        run_git(root, &["add", "--renormalize", DIR_NAME]);
        run_git(root, &["commit", "-q", "-m", "renormalized"]);
        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 3 });
        assert_downgrade(put_back(&project, &v2, &v2_chain));
    }

    #[test]
    fn a_signed_file_checked_out_converted_is_refused_after_the_rule_is_gone() {
        // The other way round: git stores the file as it is, and a rule converted the one on
        // disk. The mark on the vault, which is not converted, is not what the message is about.
        for name in [ROSTER_FILE, CHAIN_FILE] {
            let (_dir, project, alice) = init_project();
            let root = project.root();
            amend_roster(&project, &alice, "alice", |_| {});
            git_init(root);
            git_commit_all(root, "v2");
            let rule = root.join(".gitattributes");
            std::fs::write(&rule, format!("{name} working-tree-encoding=CP037\n")).unwrap();
            let converted = project.env_dir("development").join(name);
            std::fs::remove_file(&converted).unwrap();
            run_git(root, &["checkout", "--", DIR_NAME]);
            make_older_than_the_index(&converted);
            run_git(root, &["update-index", "--refresh"]);
            std::fs::remove_file(&rule).unwrap();
            assert_eq!(run_git(root, &["status", "--porcelain"]), "");
            let vault = ".bitfort/environments/development/vault.enc";
            run_git(root, &["update-index", "--assume-unchanged", vault]);

            let err = refusal(project.verify_roster("development"));
            assert!(
                matches!(&err, Error::Verification(m) if m.contains(name) && m.contains("The stored copy reads and the file on disk does not: `git")
                    && m.contains(" checkout -- ")),
                "{err:?}"
            );
        }
    }

    /// Run every git command in backticks in `err`, as a person pastes them outside the repository,
    /// and check that the shell ran nothing from the name of the project folder, which holds
    /// `$(touch pwned)`. Returns the commands.
    #[cfg(unix)]
    fn paste_commands(err: &Error) -> Vec<String> {
        let elsewhere = tempfile::tempdir().unwrap();
        let message = err.to_string();
        let commands: Vec<String> = message
            .split('`')
            .skip(1)
            .step_by(2)
            .filter(|part| part.starts_with("git "))
            .map(str::to_string)
            .collect();
        assert!(!commands.is_empty(), "{message}");
        for command in &commands {
            std::process::Command::new("sh")
                .args(["-c", command])
                .current_dir(elsewhere.path())
                .output()
                .unwrap();
            assert!(!elsewhere.path().join("pwned").exists(), "{command}");
        }
        commands
    }

    /// Regression: these messages put a path in double quotes, or in none, so a pasted command ran
    /// what the name of a folder holds. Whoever can push names the folder.
    #[cfg(unix)]
    #[test]
    fn a_printed_git_command_runs_nothing_from_a_folder_name() {
        const FOLDER: &str = "App$(touch pwned)";
        let project_in = |repo: &Path| {
            let app = repo.join(FOLDER);
            std::fs::create_dir(&app).unwrap();
            let (project, _) = init_project_at(&app);
            git_init(repo);
            git_commit_all(repo, "v1");
            project
        };

        // A signed file that git tracks under a second path.
        let repo = tempfile::tempdir().unwrap();
        let project = project_in(repo.path());
        let other = project.env_dir("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::hard_link(project.roster_path("development"), other.join(ROSTER_FILE)).unwrap();
        git_commit_all(repo.path(), "a second name");
        let commands = paste_commands(&refusal(project.verify_roster("development")));
        assert_eq!(commands.len(), 2, "{commands:?}");
        let tracked = run_git(repo.path(), &["ls-files"]);
        assert!(!tracked.contains("/other/"), "{tracked}");

        // The vault, tracked under another case.
        let repo = tempfile::tempdir().unwrap();
        let project = project_in(repo.path());
        let root = repo.path().canonicalize().unwrap();
        run_git(&root, &["config", "core.ignorecase", "true"]);
        let vault = format!("{FOLDER}/.bitfort/environments/development/vault.enc");
        let id = run_git(&root, &["rev-parse", &format!("HEAD:{vault}")]);
        run_git(&root, &["rm", "-q", "-r", "--cached", "."]);
        let entry = format!("100644,{},{}", id.trim(), vault.replace("App", "app"));
        run_git(
            &root,
            &[
                "-c",
                "core.ignorecase=false",
                "update-index",
                "--add",
                "--cacheinfo",
                &entry,
            ],
        );
        let index = project.indexed_files(Some(&root)).unwrap();
        let err = project
            .history_rel("development", &root, &index)
            .unwrap_err();
        let commands = paste_commands(&err);
        assert!(commands[0].contains(" mv -- "), "{commands:?}");

        // A file on disk in another form than the stored one, with a mark and with none.
        for marked in [false, true] {
            let repo = tempfile::tempdir().unwrap();
            let project = project_in(repo.path());
            let root = repo.path();
            let rule = root.join(".gitattributes");
            std::fs::write(
                &rule,
                format!("{ROSTER_FILE} working-tree-encoding=CP037\n"),
            )
            .unwrap();
            let converted = project.roster_path("development");
            std::fs::remove_file(&converted).unwrap();
            run_git(root, &["checkout", "--", "."]);
            make_older_than_the_index(&converted);
            run_git(root, &["update-index", "--refresh"]);
            std::fs::remove_file(&rule).unwrap();
            let path = format!("{FOLDER}/.bitfort/environments/development/{ROSTER_FILE}");
            if marked {
                run_git(root, &["update-index", "--assume-unchanged", &path]);
            }
            let commands = paste_commands(&refusal(project.verify_roster("development")));
            let want = if marked {
                " update-index --no-"
            } else {
                " checkout -- "
            };
            assert!(commands[0].contains(want), "{commands:?}");
            // `h` is the tag of a file with the mark, `H` of one with none.
            let tags = run_git(root, &["ls-files", "-v", "--", &path]);
            assert!(tags.starts_with("H "), "{tags}");
        }
    }

    #[test]
    fn a_vault_path_is_one_of_the_environment_it_names() {
        for (path, is) in [
            (".bitfort/environments/dev/vault.enc", true),
            ("old/.bitfort/environments/dev/vault.enc", true),
            ("old/.bitfort/environments/prod/vault.enc", false),
            ("old/.bitfort/environments/dev/keys.json", false),
            ("old.bitfort/environments/dev/vault.enc", false),
        ] {
            assert_eq!(is_vault_of("dev", path.as_bytes()), is, "{path}");
        }
    }

    #[test]
    fn a_file_listed_under_another_name_is_named_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(ROSTER_FILE);
        assert!(!named_otherwise(&["KEYS.json".into()], &file), "no file");
        std::fs::write(&file, "").unwrap();
        assert!(named_otherwise(&["KEYS.json".into()], &file));
        assert!(!named_otherwise(&names_in(dir.path()), &file));
    }

    #[test]
    fn a_path_is_found_under_the_case_git_tracks_it_in() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("VAULT.enc"), "").unwrap();
        git_init(dir.path());
        git_commit_all(dir.path(), "v1");
        let tracked = |magic| tracked_as(dir.path(), magic, VAULT_FILE).unwrap();
        assert_eq!(tracked("icase,literal"), Some("VAULT.enc".into()));
        assert_eq!(tracked("literal"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_signed_file_tracked_in_another_folder_too_is_refused_with_a_repair_from_the_top() {
        // A hard link, so the disk opens the signed file by a second path that git tracks, as a
        // disk that ignores case does. The project is not at the top of the repository.
        let repo = tempfile::tempdir().unwrap();
        let app = repo.path().join("app");
        std::fs::create_dir(&app).unwrap();
        let (project, _alice) = init_project_at(&app);
        let other = project.env_dir("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::hard_link(project.roster_path("development"), other.join(ROSTER_FILE)).unwrap();
        git_init(repo.path());
        git_commit_all(repo.path(), "v1");

        let err = refusal(project.verify_roster("development"));
        assert!(
            matches!(&err, Error::Verification(m)
                if m.contains("':(top,literal)app/.bitfort/environments/other'")
                    && m.contains("':(top,literal)app/.bitfort/environments/development'")),
            "{err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_rule_for_another_tracked_name_of_a_signed_file_is_refused() {
        // git matches a rule against the path it tracks. Here that is a second name of the same
        // files, made with hard links, as a disk that ignores case makes one; the rule does not
        // match the exact paths.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        let other = root.join("other/.bitfort/environments/development");
        std::fs::create_dir_all(&other).unwrap();
        for name in [ROSTER_FILE, VAULT_FILE] {
            let exact = project.env_dir("development").join(name);
            std::fs::hard_link(exact, other.join(name)).unwrap();
        }
        std::fs::write(root.join(".gitattributes"), "other/** ident\n").unwrap();
        git_init(root);
        git_commit_all(root, "v1");

        let err = refusal(project.verify_roster("development"));
        assert!(
            matches!(&err, Error::Attributes(m) if m.contains("a .gitattributes rule gives")
                && m.contains("other/.bitfort")),
            "{err:?}"
        );
    }

    /// Rewrite every file of `development` with CRLF line endings, as a checkout under
    /// `text eol=crlf` does.
    fn write_crlf(project: &Project) {
        for path in [
            project.roster_path("development"),
            project.chain_path("development"),
            project.vault_path("development"),
        ] {
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, text.replace('\n', "\r\n")).unwrap();
            assert!(std::fs::read(&path)
                .unwrap()
                .windows(2)
                .any(|w| w == b"\r\n"));
        }
    }

    #[test]
    fn signed_files_checked_out_with_crlf_are_not_refused_as_converted() {
        // Regression: a committed `text eol=crlf` rule makes every checkout write the signed files
        // with CRLF while git stores LF. The converted-copy check compared exact hashes, so it
        // refused every command, and the repair it named could not clear it. Line endings are
        // the one conversion the parsers accept.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        amend_roster(&project, &alice, "alice", |_| {});
        git_init(root);
        std::fs::write(root.join(".gitattributes"), ".bitfort/** text eol=crlf\n").unwrap();
        git_commit_all(root, "v2 with a line-ending rule");
        // A fresh checkout writes CRLF, and git then reports no change.
        std::fs::remove_dir_all(project.bitfort_dir()).unwrap();
        run_git(root, &["checkout", "--", DIR_NAME]);
        let roster = std::fs::read(project.roster_path("development")).unwrap();
        assert!(roster.windows(2).any(|w| w == b"\r\n"));
        assert_eq!(run_git(root, &["status", "--porcelain"]), "");

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 2 });
    }

    #[test]
    fn a_crlf_checkout_can_stage_its_signed_files() {
        // The hook path: the staged copy holds LF and the file on disk CRLF.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        std::fs::write(root.join(".gitattributes"), ".bitfort/** text eol=crlf\n").unwrap();
        git_commit_all(root, "v1 with a line-ending rule");
        amend_roster(&project, &alice, "alice", |_| {});
        write_crlf(&project);
        run_git(root, &["add", "-A"]);

        assert_eq!(project.staged_files().unwrap().len(), 3);
    }

    #[test]
    fn a_staged_signed_file_that_is_not_the_file_on_disk_is_refused() {
        // The pre-commit hook reads the staged files. A rule that converts on `git add` stages
        // the roster in a form that does not read as one; the commit that follows must not
        // pass the hook.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        amend_roster(&project, &alice, "alice", |_| {});
        run_git(root, &["add", "-A"]);
        assert_eq!(project.staged_files().unwrap().len(), 3);

        let rule = root.join(".gitattributes");
        std::fs::write(&rule, ".bitfort/** working-tree-encoding=CP037\n").unwrap();
        run_git(root, &["add", "--renormalize", DIR_NAME]);
        let Err(err) = project.staged_files() else {
            panic!("a converted copy passed the hook");
        };
        assert!(
            matches!(&err, Error::Verification(m)
                if m.contains(".bitfort/environments/development/") && m.contains("staged copy")),
            "{err:?}"
        );

        std::fs::remove_file(&rule).unwrap();
        run_git(root, &["add", "--renormalize", DIR_NAME]);
        project.staged_files().unwrap();
    }

    /// The bytes of `development`'s three signed files, by name.
    #[cfg(target_os = "macos")]
    fn env_files(project: &Project) -> Vec<(&'static str, Vec<u8>)> {
        [ROSTER_FILE, CHAIN_FILE, VAULT_FILE]
            .into_iter()
            .map(|name| {
                let path = project.env_dir("development").join(name);
                (name, std::fs::read(path).unwrap())
            })
            .collect()
    }

    /// Put `files` on disk at their exact paths and commit them in the index under
    /// `ſub/.bitfort/environmentſ/development/`, the spelling a disk that folds `ſ` to `s` opens
    /// by `sub/.bitfort/environments/development/`. The exact entries are dropped.
    #[cfg(target_os = "macos")]
    fn commit_under_alias(repo: &Path, project: &Project, files: &[(&str, Vec<u8>)], msg: &str) {
        let folders = [
            ":(top,literal)sub/.bitfort/environments",
            ":(top,literal)ſub/.bitfort/environmentſ",
        ];
        run_git(
            repo,
            &[
                &["rm", "-q", "--cached", "-r", "--ignore-unmatch", "--"][..],
                &folders,
            ]
            .concat(),
        );
        for (name, bytes) in files {
            let path = project.env_dir("development").join(name);
            std::fs::write(&path, bytes).unwrap();
            let id = run_git(repo, &["hash-object", "-w", path.to_str().unwrap()]);
            let entry = format!(
                "100644,{},ſub/.bitfort/environmentſ/development/{name}",
                id.trim()
            );
            run_git(repo, &["update-index", "--add", "--cacheinfo", &entry]);
        }
        run_git(repo, &["commit", "-q", "-m", msg]);
    }

    /// A project in `sub/` of the repository at `repo`. Its history holds v1 and v2 (with bob)
    /// at the exact paths, then v3 (bob removed) and v2 put back, both only under the alias
    /// spelling in the index: what a commit made on macOS records after a clone of a commit that
    /// moved the files there, with `sub/README` and `sub/.bitfort/config.toml` at exact paths so
    /// checkout made the exact folders.
    #[cfg(target_os = "macos")]
    fn project_with_v3_under_an_alias(repo: &Path) -> Project {
        let app = repo.join("sub");
        std::fs::create_dir(&app).unwrap();
        let (project, alice) = init_project_at(&app);
        std::fs::write(app.join("README"), "x").unwrap();
        git_init(repo);
        git_commit_all(repo, "v1");
        let bob = Identity::generate().unwrap();
        amend_roster(&project, &alice, "alice", |m| {
            m.push(member(&bob, "bob", Role::Maintainer))
        });
        let v2 = env_files(&project);
        git_commit_all(repo, "v2 adds bob");
        amend_roster(&project, &alice, "alice", |m| m.retain(|m| m.name != "bob"));
        commit_under_alias(repo, &project, &env_files(&project), "v3 under the alias");
        commit_under_alias(repo, &project, &v2, "v2 put back under the alias");
        project
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_alias_in_the_prefix_above_bitfort_does_not_hide_the_index_spelling() {
        // Regression: the index was listed from the project folder, and git compares the folder's
        // own prefix byte for byte even when matching without case. For a project in `sub/` whose
        // entries are under `ſub/`, the listing was empty, and so was the alias check.
        let repo = tempfile::tempdir().unwrap();
        let project = project_with_v3_under_an_alias(repo.path());

        let err = refusal(project.verify_roster("development"));
        assert!(
            matches!(&err, Error::Verification(m)
                if m.contains("ſub/.bitfort/environmentſ") && m.contains(" rm --cached")),
            "{err:?}"
        );
        // The repair the message names, and then the history it could not read before shows
        // the downgrade.
        run_git(
            repo.path(),
            &[
                "rm",
                "-q",
                "--cached",
                "-r",
                "--",
                ":(top,literal)ſub/.bitfort/environmentſ",
            ],
        );
        run_git(repo.path(), &["add", "--", "sub/.bitfort/environments"]);
        assert_downgrade(project.verify_roster("development"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_roster_committed_under_a_folded_spelling_still_raises_the_ceiling() {
        // Regression: the ceiling read the paths git folds (ASCII case), so v3, committed under
        // `environmentſ`, was never counted, and a later commit that moved the files back with
        // v2 left nothing to see. Names are compared as the disk compares them.
        let repo = tempfile::tempdir().unwrap();
        let project = project_with_v3_under_an_alias(repo.path());
        run_git(
            repo.path(),
            &[
                "rm",
                "-q",
                "--cached",
                "-r",
                "--",
                ":(top,literal)ſub/.bitfort/environmentſ",
            ],
        );
        run_git(repo.path(), &["add", "--", "sub/.bitfort/environments"]);
        run_git(repo.path(), &["commit", "-q", "-m", "moved back"]);

        assert_downgrade(project.verify_roster("development"));
    }

    #[test]
    fn names_fold_as_a_disk_that_ignores_case_folds_them() {
        for (name, folded) in [
            ("Keys.JSON", "keys.json"),
            ("\u{17F}", "s"),
            ("\u{212A}", "k"),
            ("\u{DF}", "ss"),
            ("\u{1E9E}", "ss"),
            ("\u{FB00}", "ff"),
            ("\u{FB01}", "fi"),
            ("\u{FB02}", "fl"),
            ("\u{FB03}", "ffi"),
            ("\u{FB04}", "ffl"),
            ("\u{FB05}", "st"),
            ("\u{FB06}", "st"),
            ("environment\u{17F}", "environments"),
            ("\u{212A}ey\u{17F}.json", "keys.json"),
            // Any other non-ASCII character stays, and so cannot equal an ASCII name.
            ("\u{E9}\u{130}", "\u{E9}\u{130}"),
        ] {
            assert_eq!(fold_name(name), folded, "{name:?}");
        }
    }

    #[test]
    fn a_committed_path_names_a_signed_file_when_its_last_names_fold_to_one() {
        let named = |path: &str| signed_name(path.as_bytes());
        let dev = "development".to_string();
        assert_eq!(
            named(".bitfort/environments/development/keys.json"),
            Some((dev.clone(), ROSTER_FILE))
        );
        assert_eq!(
            named("a b/.BITFORT/Environment\u{17F}/Development/\u{212A}ey\u{17F}.json"),
            Some((dev.clone(), ROSTER_FILE))
        );
        assert_eq!(
            named("\u{17F}ub/.bitfort/environments/development/chain.json"),
            Some((dev, CHAIN_FILE))
        );
        for other in [
            ".bitfort/environments/development/vault.enc",
            ".bitfort/environments/keys.json",
            ".bitfort/other/development/keys.json",
            "x/environments/development/keys.json",
            ".bitfort/environments/development/keys.json.bak",
        ] {
            assert_eq!(named(other), None, "{other}");
        }
        // The folders above `.bitfort` need not be UTF-8.
        assert!(signed_name(b"\xff/.bitfort/environments/development/keys.json").is_some());
    }

    #[test]
    fn a_decoy_under_another_case_of_bitfort_is_not_refused() {
        // Regression: a committed `.BITFORT/README` opened the same folder as `.bitfort` on a
        // case-insensitive disk and made every command refuse. Only an entry that reaches one of
        // the environment's signed files counts.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        std::fs::write(root.join("decoy"), "x").unwrap();
        let id = run_git(root, &["hash-object", "-w", "decoy"]);
        let entry = format!("100644,{},.BITFORT/README", id.trim());
        run_git(root, &["update-index", "--add", "--cacheinfo", &entry]);
        assert!(run_git(root, &["ls-files"]).contains(".BITFORT/README"));

        project.verify_roster("development").unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_project_folder_stored_composed_in_git_and_decomposed_on_disk_is_not_an_alias() {
        // macOS git composes the names it records (`é`) while the disk keeps the folder as it was
        // made (`e` + U+0301). Both open one folder, and neither is a different spelling of
        // `.bitfort`: only the names from `.bitfort` down are compared.
        let repo = tempfile::tempdir().unwrap();
        let app = repo.path().join("cafe\u{301}");
        std::fs::create_dir(&app).unwrap();
        let (project, _alice) = init_project_at(&app);
        git_init(repo.path());
        git_commit_all(repo.path(), "v1");
        assert!(run_git(repo.path(), &["ls-files"]).contains("caf\\303\\251/"));

        project.verify_roster("development").unwrap();
    }

    /// A project in `sub/` whose roster git stored converted under the alias spelling of the
    /// project folder (`ſub/.bitfort/environments/...`, exact below `.bitfort`), with `.gitattributes`
    /// removed since and git's stat data vouching for the files.
    #[cfg(target_os = "macos")]
    fn project_stored_converted_under_an_alias_prefix(repo: &Path, drop_the_rule: bool) -> Project {
        let app = repo.join("sub");
        std::fs::create_dir(&app).unwrap();
        let (project, alice) = init_project_at(&app);
        amend_roster(&project, &alice, "alice", |_| {});
        git_init(repo);
        git_commit_all(repo, "v2");
        let rule = repo.join(".gitattributes");
        std::fs::write(&rule, "**/.bitfort/** working-tree-encoding=CP037\n").unwrap();
        for name in [ROSTER_FILE, CHAIN_FILE, VAULT_FILE] {
            make_older_than_the_index(&project.env_dir("development").join(name));
        }
        run_git(
            repo,
            &[
                "rm",
                "-q",
                "--cached",
                "-r",
                "--",
                "sub/.bitfort/environments",
            ],
        );
        run_git(repo, &["add", "--", "ſub/.bitfort/environments"]);
        if drop_the_rule {
            run_git(repo, &["commit", "-q", "-m", "stored converted"]);
            std::fs::remove_file(&rule).unwrap();
        }
        project
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_converted_copy_under_an_alias_prefix_is_found() {
        // The same lookup as for the signed files themselves: git holds them under `ſub/`, which
        // the disk opens as `sub/`, and a copy stored converted there is the one history reads.
        let repo = tempfile::tempdir().unwrap();
        let project = project_stored_converted_under_an_alias_prefix(repo.path(), true);

        let err = refusal(project.verify_roster("development"));
        assert!(
            matches!(&err, Error::Verification(m) if m.contains(" add --renormalize")),
            "{err:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_staged_converted_copy_under_an_alias_prefix_is_found_by_the_hook() {
        let repo = tempfile::tempdir().unwrap();
        let project = project_stored_converted_under_an_alias_prefix(repo.path(), false);

        let Err(err) = project.staged_files() else {
            panic!("a converted copy passed the hook");
        };
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("staged copy")),
            "{err:?}"
        );
    }

    #[test]
    fn a_nested_linked_worktree_does_not_read_the_worktree_that_holds_it() {
        // Regression: a `.git` file was read as a submodule's, so a worktree made by `git
        // worktree add` inside the main work tree (`.claude/worktrees/x`, say) took the main
        // one, on another branch, for its superproject and failed on the version that branch
        // holds. Other branches are not read.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        run_git(root, &["switch", "-q", "-c", "feature"]);
        amend_roster(&project, &alice, "alice", |_| {});
        git_commit_all(root, "v2, not merged");

        let nested = root.join(".claude/worktrees/x");
        run_git(
            root,
            &["worktree", "add", "-q", nested.to_str().unwrap(), "main"],
        );
        let verified = Project::discover(&nested)
            .unwrap()
            .verify_roster("development")
            .unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn a_project_in_a_decomposed_folder_name_is_enforced() {
        // Regression: the ceiling asked git for the roster at the folder's name as the disk
        // spells it. On macOS git composes Unicode in the names it is given on the command line
        // but not in those it reads from a pipe, so for a folder name stored decomposed
        // ("e" + U+0301) no committed roster was found and anti-rollback read as off.
        let repo = tempfile::tempdir().unwrap();
        let app = repo.path().join("cafe\u{301}");
        std::fs::create_dir(&app).unwrap();
        let (project, _alice) = init_project_at(&app);
        git_init(repo.path());
        git_commit_all(repo.path(), "v1");

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn a_committed_path_git_cannot_be_asked_about_does_not_stop_the_check() {
        // Regression: the ceiling asked git for each committed roster by its path, and
        // git's batch reader takes no path with a newline. Anyone able to commit a file at
        // `x\ny/.bitfort/environments/development/keys.json` made every command fail for good:
        // deleting the file does not take it out of history. Rosters are read by object id.
        let (dir, project, _alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        let odd = root.join("x\ny").join(DIR_NAME).join(ENVIRONMENTS);
        std::fs::create_dir_all(odd.join("development")).unwrap();
        std::fs::write(odd.join("development").join(ROSTER_FILE), "{}").unwrap();
        git_commit_all(root, "a path with a newline");
        run_git(root, &["rm", "-q", "-r", "x\ny"]);
        run_git(root, &["commit", "-q", "-m", "and removed again"]);

        let verified = project.verify_roster("development").unwrap();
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
    fn a_roster_committed_in_another_environments_folder_does_not_raise_the_ceiling() {
        // The folder binds a committed roster to its environment too: a roster of this
        // environment in another environment's folder is not counted, as a roster that names
        // another environment at this path is not (the test above).
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        let mut newer = project.load_roster("development").unwrap();
        newer.roster_version = 9;
        newer.signatures.clear();
        newer.sign(&alice, "alice").unwrap();
        let elsewhere = project.roster_path("staging");
        std::fs::create_dir_all(elsewhere.parent().unwrap()).unwrap();
        std::fs::write(&elsewhere, pretty_json(&newer).unwrap()).unwrap();
        git_commit_all(root, "a development roster in the staging folder");

        let verified = project.verify_roster("development").unwrap();
        assert_eq!(verified.guard, RollbackGuard::Enforced { highest: 1 });
    }

    #[test]
    fn a_newer_version_in_an_outer_repository_is_named_as_the_replacement() {
        // A commit of a repository that holds the project as a submodule cannot be checked
        // out in the project's own, so it is named as the one that replaced the version, with
        // nothing to restore; in the project's own repository it is the one to restore.
        let (older, newer) = ([1u8; 32], [2u8; 32]);
        let listing = || {
            vec![
                git::Revision {
                    commit: "b".into(),
                    parents: vec!["a".into()],
                    held: vec![git::Held::Version(newer)],
                },
                git::Revision {
                    commit: "a".into(),
                    parents: Vec::new(),
                    held: vec![git::Held::Version(older)],
                },
            ]
        };
        let unchanged = vec![git::Revision {
            commit: "c".into(),
            parents: Vec::new(),
            held: vec![git::Held::Version(older)],
        }];
        let history = |repo: &str| VaultHistory {
            repo: repo.into(),
            head: String::new(),
            paths: vec![VAULT_FILE.as_bytes().to_vec()],
        };
        assert_eq!(
            first_replacement(&[history("own")], &[&listing()], &older, |_| true),
            Some(git::Replacement::Newer("b".into()))
        );
        assert_eq!(
            first_replacement(
                &[history("own"), history("outer")],
                &[&unchanged, &listing()],
                &older,
                |_| true
            ),
            Some(git::Replacement::Replaced("b".into()))
        );
    }

    /// Found in review: `init` asks git only where a repository exists, and the wizard makes
    /// one after it, so a `!.env` in the user's `.gitignore` was committed as it was.
    #[test]
    fn commit_init_adds_the_dotenv_rule_where_git_does_not_ignore_dotenv() {
        let (dir, project, _id) = init_project();
        let gitignore = project.gitignore_path();
        std::fs::write(&gitignore, ".env*\n!.env\n").unwrap();
        project.init_git().unwrap();
        run_git(dir.path(), &["config", "user.email", "t@e.com"]);
        run_git(dir.path(), &["config", "user.name", "t"]);
        project.commit_init("init", &[]).unwrap();
        assert_eq!(
            run_git(dir.path(), &["show", "HEAD:.gitignore"]),
            ".env*\n!.env\n.env*\n"
        );
        assert_eq!(not_ignored(&project, &[]), Some(vec![]));
    }

    #[test]
    fn commit_init_commits_the_project_its_gitignore_and_the_created_files_only() {
        // The `init` wizard's path, which only a terminal reaches in the CLI tests.
        let (dir, project, _id) = init_project();
        assert!(!project.in_git_work_tree().unwrap());
        project.init_git().unwrap();
        assert!(project.in_git_work_tree().unwrap());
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

    /// Found by mutation testing: with no dotenv file there is nothing to ask git about, so
    /// `dotenv_files` does not read the index.
    #[test]
    fn dotenv_files_do_not_read_the_index_when_there_is_no_dotenv_file() {
        let (repo, project) = project_in_repo("app");
        std::fs::write(repo.path().join(".git/index"), "not an index").unwrap();
        assert!(project.dotenv_files().unwrap().is_empty());
        std::fs::write(project.root().join(".env"), "A=1\n").unwrap();
        assert!(
            project.dotenv_files().is_err(),
            "the index is read for a dotenv file"
        );
    }

    #[test]
    fn a_tracked_dotenv_stays_tracked_beside_a_planted_bare_repository() {
        // Regression: a bare repository committed into the project folder answered instead of
        // the repository (see `git::repo_root`), so a tracked `.env` read as untracked.
        let (repo, project) = project_in_repo("app");
        let app = project.root();
        std::fs::write(app.join(".env"), "K=v\n").unwrap();
        run_git(repo.path(), &["add", "-f", "app/.env"]);
        git_commit_all(repo.path(), "a tracked .env");
        std::fs::create_dir_all(app.join("objects")).unwrap();
        std::fs::create_dir_all(app.join("refs")).unwrap();
        std::fs::write(app.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let files = project.dotenv_files().unwrap();
        assert!(
            files.iter().any(|f| f.tracked && f.path.ends_with(".env")),
            "the tracked .env read as untracked"
        );
    }

    #[test]
    fn a_dotenv_tracked_under_another_case_counts_only_where_git_ignores_case() {
        // Regression: the tracked check matched the project folder without case everywhere, so
        // on a disk that keeps case, a `.env` tracked in `App/` made the untracked `.env` in
        // `app/` read as tracked, and `status` said to change credentials that never leaked.
        let (repo, project) = project_in_repo("app");
        run_git(repo.path(), &["config", "core.ignorecase", "false"]);
        std::fs::write(project.root().join(".env"), "K=v\n").unwrap();
        let blob = run_git(repo.path(), &["hash-object", "-w", "app/.env"]);
        let entry = format!("100644,{},App/.env", blob.trim());
        run_git(
            repo.path(),
            &["update-index", "--add", "--cacheinfo", &entry],
        );

        let files = project.dotenv_files().unwrap();
        assert_eq!(files.len(), 1);
        assert!(
            !files[0].tracked,
            "an untracked .env read as tracked: {files:?}"
        );
    }

    #[test]
    fn a_tracked_dotenv_in_a_folder_git_spells_in_another_case_stays_tracked() {
        // Regression: git keeps a folder's spelling from when it was added, and a disk that
        // ignores case opens `App/` by `app/`, so the pathspec built from the name on disk
        // missed `app/.env` and a tracked `.env` read as untracked.
        let (repo, project) = project_in_repo("app");
        std::fs::write(project.root().join(".env"), "K=v\n").unwrap();
        run_git(project.root(), &["add", "-f", ".env"]);
        git_commit_all(repo.path(), "a tracked .env");
        let renamed = repo.path().join("App");
        std::fs::rename(project.root(), repo.path().join("moved")).unwrap();
        std::fs::rename(repo.path().join("moved"), &renamed).unwrap();
        // Only a disk that ignores case (macOS) still opens it by git's spelling.
        if !repo.path().join("app/.env").exists() {
            return;
        }
        let project = Project::discover(&renamed).unwrap();

        let files = project.dotenv_files().unwrap();
        assert!(
            files.iter().all(|f| f.tracked) && !files.is_empty(),
            "a tracked .env read as untracked: {files:?}"
        );
    }

    #[test]
    fn a_tracked_dotenv_in_a_decomposed_folder_name_stays_tracked() {
        // Regression: the tracked check compared git's paths with a prefix built from the
        // folder's name on disk. On macOS git composes Unicode in the names it is given and
        // gives back, so a folder name stored decomposed ("e" + U+0301) never matched, and a
        // tracked `.env` read as untracked.
        let (repo, project) = project_in_repo("cafe\u{301}");
        for name in [".env", ".env.local"] {
            std::fs::write(project.root().join(name), "K=v\n").unwrap();
        }
        run_git(project.root(), &["add", "-f", ".env", ".env.local"]);
        git_commit_all(repo.path(), "tracked .env files");

        let files = project.dotenv_files().unwrap();
        assert_eq!(files.len(), 2);
        assert!(
            files.iter().all(|f| f.tracked),
            "a tracked .env read as untracked: {files:?}"
        );
    }

    #[test]
    fn a_file_below_a_tracked_dotenv_folder_does_not_make_the_dotenv_file_tracked() {
        // Regression: a pathspec matches the files below a folder, so a tracked `app/.env/.env`
        // answered for the `.env` file in `app`, which index and disk may disagree on.
        let (repo, project) = project_in_repo("app");
        let app = project.root();
        std::fs::create_dir(app.join(".env")).unwrap();
        std::fs::write(app.join(".env/.env"), "K=v\n").unwrap();
        run_git(repo.path(), &["add", "-f", "app/.env/.env"]);
        git_commit_all(repo.path(), "a folder named .env");
        std::fs::remove_dir_all(app.join(".env")).unwrap();
        std::fs::write(app.join(".env"), "K=v\n").unwrap();

        let files = project.dotenv_files().unwrap();
        assert_eq!(files.len(), 1);
        assert!(!files[0].tracked, "the .env file read as tracked");
    }

    #[test]
    fn git_questions_refuse_a_repository_git_will_not_read() {
        // Regression: the answer was "not in a repository" for a `.git` git would not read, so
        // `status` listed every `.env` as untracked and `init` offered a nested `git init`.
        let (repo, project) = project_in_repo("app");
        std::fs::write(project.root().join(".env"), "K=v\n").unwrap();
        std::fs::remove_dir_all(repo.path().join(".git")).unwrap();
        std::fs::write(repo.path().join(".git"), "gitdir: /nonexistent\n").unwrap();

        assert!(project.dotenv_files().is_err());
        assert!(project.in_git_work_tree().is_err());
        assert!(project.dir_in_work_tree().is_err());
        assert!(project.staged_files().is_err());
        assert!(project.install_pre_commit_hook(HOOK, MARKER).is_err());
        assert!(project.agent_files_to_commit(&[], false).is_err());
        assert!(project.gitignore_uncommitted().is_err());
    }

    /// The `git add` hint names `.gitignore` until a commit holds it as it is, in a project below
    /// the top folder too, and never one that git ignores.
    #[test]
    fn gitignore_is_uncommitted_until_a_commit_holds_it() {
        let (_dir, outside, _id) = init_project();
        assert!(outside.gitignore_uncommitted().unwrap());

        let (repo, project) = project_in_repo("app");
        let path = project.gitignore_path();
        let uncommitted = || project.gitignore_uncommitted().unwrap();
        run_git(repo.path(), &["config", "status.showUntrackedFiles", "no"]);
        std::fs::write(&path, ".env*\n").unwrap();
        assert!(uncommitted(), "untracked");
        run_git(repo.path(), &["add", "app/.gitignore"]);
        assert!(uncommitted(), "staged only");
        run_git(repo.path(), &["commit", "-qm", "ignore"]);
        assert!(!uncommitted(), "committed");
        std::fs::write(&path, "target/\n.env*\n").unwrap();
        assert!(uncommitted(), "changed");

        run_git(repo.path(), &["rm", "-q", "--cached", "app/.gitignore"]);
        run_git(repo.path(), &["commit", "-qm", "untrack"]);
        std::fs::write(repo.path().join(".git/info/exclude"), ".gitignore\n").unwrap();
        assert!(!uncommitted(), "ignored");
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
            project.agent_files_to_commit(&files, false).unwrap(),
            [agents.as_path(), claude.as_path()]
        );
        assert_eq!(
            project.agent_files_to_commit(&files, true).unwrap(),
            [claude.as_path()]
        );

        git_init(dir.path());
        std::fs::write(dir.path().join(".gitignore"), "CLAUDE.md\n").unwrap();
        assert_eq!(
            project.agent_files_to_commit(&files, false).unwrap(),
            [agents.as_path()]
        );
    }

    #[test]
    fn a_shallow_clone_verifies_but_reports_no_enforcement() {
        // The `actions/checkout` default. The chain still verifies from the tree. A roster the
        // history it holds shows as newer refuses a downgrade; with nothing to refuse, the
        // ceiling is reported as not enforced rather than read as zero.
        let (dir, project, alice) = init_project();
        let root = dir.path();
        git_init(root);
        git_commit_all(root, "v1");
        let v1 = project.load_roster("development").unwrap();
        let v1_chain = project.load_chain("development").unwrap();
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

        run_git(&shallow, &["config", "user.email", "t@e.com"]);
        run_git(&shallow, &["config", "user.name", "t"]);
        assert_downgrade(put_back(&cloned, &v1, &v1_chain));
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
            .commit_amendment("development", &verified, &next, &vault, &alice)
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

    /// The roster after a membership change: bob added in a signed v2.
    /// Persists nothing.
    fn amendment_adding(project: &Project, alice: &Identity, bob: &Identity) -> Roster {
        amended(project, alice, "alice", |m| {
            m.push(member(bob, "bob", Role::Member))
        })
    }

    #[test]
    fn commit_amendment_publishes_the_chain_roster_and_vault_together() {
        let (_dir, project, alice) = init_project();
        let bob = Identity::generate().unwrap();
        let next = amendment_adding(&project, &alice, &bob);

        let verified = project.verify_roster("development").unwrap();
        let mut vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        vault.set("API_KEY", "sk-123").unwrap();
        project
            .commit_amendment("development", &verified, &next, &vault, &alice)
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
        let next = amendment_adding(&project, &alice, &bob);

        let verified = project.verify_roster("development").unwrap();
        let mut vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        vault.set("LD_PRELOAD", "/tmp/evil.so").unwrap();
        let err = project
            .commit_amendment("development", &verified, &next, &vault, &alice)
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
        let current = project.load_roster("development").unwrap();
        let next = amendment_adding(&project, &alice, &bob);
        let mut chain = project.load_chain("development").unwrap();
        chain.append(current.clone()).unwrap();
        project.save_chain("development", &chain).unwrap();

        let verified = project.verify_roster("development").unwrap();
        let vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();
        project
            .commit_amendment("development", &verified, &next, &vault, &alice)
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
    fn vault_awaits_merge_reads_only_a_missing_file_as_settled() {
        let (_dir, project, _id) = init_project();
        let verified = project.verify_roster("development").unwrap();
        let awaits = || project.vault_awaits_merge("development", &verified);
        let path = project.vault_path("development");
        assert!(!awaits().unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(!awaits().unwrap());
        std::fs::create_dir(&path).unwrap();
        assert!(awaits().is_err());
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

    /// The names [`Project::dotenv_not_ignored`] reports, as text.
    fn not_ignored(project: &Project, files: &[DotenvFile]) -> Option<Vec<String>> {
        project.dotenv_not_ignored(files).unwrap().map(|names| {
            names
                .into_iter()
                .map(|name| name.into_string().unwrap())
                .collect()
        })
    }

    /// Found in review for 0.2.1: `status` matched the text `.env*` in the project's
    /// `.gitignore` and did not ask git. It said `.env` was ignored where git commits it, and
    /// warned where a rule elsewhere ignores it.
    #[test]
    fn dotenv_not_ignored_is_what_git_says() {
        let (repo, project) = project_in_repo("app");
        let gitignore = project.gitignore_path();
        let both = Some(vec![".env".to_string(), ".env.local".to_string()]);
        assert_eq!(not_ignored(&project, &[]), Some(vec![]));

        // Git commits these, and the text matcher said ignored.
        std::fs::write(&gitignore, ".env*\n!.env\n").unwrap();
        assert_eq!(not_ignored(&project, &[]), Some(vec![".env".into()]));
        std::fs::write(&gitignore, " .env*\n").unwrap();
        assert_eq!(not_ignored(&project, &[]), both);
        // Git does not follow a `.gitignore` that is a link.
        let elsewhere = repo.path().join("rules");
        std::fs::write(&elsewhere, ".env*\n").unwrap();
        std::fs::remove_file(&gitignore).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &gitignore).unwrap();
        assert_eq!(not_ignored(&project, &[]), both);
        std::fs::remove_file(&gitignore).unwrap();

        // Git ignores these, and the text matcher warned.
        for (file, rule) in [
            (gitignore.clone(), "/.env*\n"),
            (gitignore.clone(), ".env\n.env.*\n"),
            (repo.path().join(".gitignore"), ".env*\n"),
            (repo.path().join(".git/info/exclude"), ".env*\n"),
        ] {
            std::fs::write(&file, rule).unwrap();
            assert_eq!(
                not_ignored(&project, &[]),
                Some(vec![]),
                "{rule:?} in {file:?}"
            );
            std::fs::remove_file(&file).unwrap();
        }

        // Each file that is not a template is asked too, and a tracked one by the rules alone.
        std::fs::write(&gitignore, ".env\n.env.local\n").unwrap();
        let file = |name: &str| DotenvFile {
            path: project.root().join(name),
            tracked: false,
            template: dotenv::is_template(name.as_bytes()),
        };
        assert_eq!(
            not_ignored(&project, &[file(".env.example"), file(".env.production")]),
            Some(vec![".env.production".into()])
        );
        std::fs::write(project.root().join(".env"), "A=1\n").unwrap();
        run_git(repo.path(), &["add", "-f", "app/.env"]);
        assert_eq!(not_ignored(&project, &[file(".env")]), Some(vec![]));

        // Outside a git work tree nothing commits a file.
        let (_dir, outside, _id) = init_project();
        assert_eq!(not_ignored(&outside, &[]), None);
    }

    /// `init` adds `.env*` where git still does not ignore `.env` or `.env.local`, and the line
    /// added last wins over a `!.env` before it.
    #[test]
    fn ensure_dotenv_gitignored_adds_the_rule_where_git_does_not_ignore_dotenv() {
        let (_repo, project) = project_in_repo("");
        let gitignore = project.gitignore_path();
        for before in [".env*\n!.env\n", " .env*\n.env*\n!.env.local\n"] {
            std::fs::write(&gitignore, before).unwrap();
            project.ensure_dotenv_gitignored().unwrap();
            assert_eq!(
                std::fs::read_to_string(&gitignore).unwrap(),
                format!("{before}.env*\n")
            );
            assert_eq!(not_ignored(&project, &[]), Some(vec![]));
        }

        // Where git agrees, or outside a git work tree, the line is enough.
        std::fs::write(&gitignore, "target/\n.env*\n").unwrap();
        project.ensure_dotenv_gitignored().unwrap();
        assert_eq!(
            std::fs::read_to_string(&gitignore).unwrap(),
            "target/\n.env*\n"
        );
        let (_dir, outside, _id) = init_project();
        std::fs::write(outside.gitignore_path(), ".env*\n!.env\n").unwrap();
        outside.ensure_dotenv_gitignored().unwrap();
        assert_eq!(
            std::fs::read_to_string(outside.gitignore_path()).unwrap(),
            ".env*\n!.env\n"
        );
    }

    #[test]
    fn a_gitignore_that_cannot_be_examined_is_not_rewritten() {
        // Found by mutation testing for 0.2.1. Only a missing `.gitignore` may start from empty:
        // one that is a folder, or one whose path cannot be examined, is an error, and `init`
        // refuses to rewrite it.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".gitignore")).unwrap();
        let err = at(dir.path()).ensure_dotenv_gitignored().unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");

        // A project root that is a file: the path below it cannot be examined.
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let err = at(&file).ensure_dotenv_gitignored().unwrap_err();
        assert!(err.to_string().contains("Refusing to rewrite it"), "{err}");
    }

    #[test]
    fn a_gitignore_that_is_a_link_is_not_followed() {
        // Found in review for 0.2.1, older than it. Git does not follow a `.gitignore` that is a
        // link, so `.env*` in the file it leads to ignores nothing. Committed as a link to a
        // pipe, it made `status` and `init` wait forever. A link is refused before it is
        // opened, whatever it leads to.
        let (_dir, project, _id) = init_project();
        let gitignore = project.gitignore_path();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("gitignore");
        std::fs::rename(&gitignore, &target).unwrap();
        std::os::unix::fs::symlink(&target, &gitignore).unwrap();
        let err = project.ensure_dotenv_gitignored().unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert!(gitignore.is_symlink(), "the link was replaced");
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
            Err(Error::UnsupportedSchema("roster", 4, 3))
        ));
    }

    #[test]
    fn a_signed_file_with_conflict_markers_reads_as_a_conflict() {
        // A merge that stopped on the file left both sides in it. The parse error that causes
        // names a `<` ("expected `,` or `}`", "Invalid symbol 60"), and not the merge.
        let (_dir, project, id) = init_project();
        let conflict = |path: &Path| {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            let text = format!("<<<<<<< HEAD\n{text}=======\n{text}>>>>>>> side\n");
            std::fs::write(path, text).unwrap();
        };
        let named = |err: Error, path: &Path| match err {
            Error::Conflicted { path: named } => {
                assert_eq!(project.root().join(&named), path);
                assert!(named.is_relative(), "{named:?}");
            }
            other => panic!("expected a conflict at {path:?}, got {other:?}"),
        };

        let vault = project.vault_path("development");
        conflict(&vault);
        let verified = project.verify_roster("development").unwrap();
        named(
            project
                .load_vault("development", &id, &verified)
                .unwrap_err(),
            &vault,
        );
        // Damage with no marker keeps the error it had, here and for the roster below.
        std::fs::write(&vault, "not armor").unwrap();
        let verified = project.verify_roster("development").unwrap();
        assert!(matches!(
            project.load_vault("development", &id, &verified),
            Err(Error::Decrypt(_))
        ));
        let chain = project.chain_path("development");
        conflict(&chain);
        named(project.load_chain("development").unwrap_err(), &chain);
        let roster = project.roster_path("development");
        conflict(&roster);
        named(project.load_roster("development").unwrap_err(), &roster);

        std::fs::write(&roster, "{").unwrap();
        assert!(matches!(
            project.load_roster("development"),
            Err(Error::Serde(_))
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
        let verified = project.verify_roster("development").unwrap();
        assert!(matches!(
            project.load_vault_conflict("development", &id, &verified),
            Ok(VaultConflict::None)
        ));
    }

    /// Replace the index entry of the development vault with unmerged ones: `stages` gives the
    /// number of each and the blob it holds. `update-index --index-info` writes them directly.
    fn unmerge_vault(project: &Project, stages: &[(u8, &str)]) {
        let rel =
            relativize_under_root(project.root(), &project.vault_path("development")).unwrap();
        let mut entries = format!("0 {}\t{rel}\n", "0".repeat(40));
        for (stage, blob) in stages {
            entries.push_str(&format!("100644 {blob} {stage}\t{rel}\n"));
        }
        let mut update = std::process::Command::new("git")
            .arg("-C")
            .arg(project.root())
            .args(["update-index", "--index-info"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut update.stdin.take().unwrap(), entries.as_bytes()).unwrap();
        assert!(update.wait().unwrap().success());
    }

    #[test]
    fn a_vault_that_is_one_side_of_an_open_merge_does_not_load() {
        let (dir, project, id) = init_project();
        git_init(dir.path());
        git_commit_all(dir.path(), "init");
        let path = project.vault_path("development");
        let store = || {
            let blob = run_git(dir.path(), &["hash-object", "-w", path.to_str().unwrap()]);
            (blob.trim().to_string(), std::fs::read(&path).unwrap())
        };
        let rewrite = || {
            let verified = project.verify_roster("development").unwrap();
            let vault = Vault::new("development");
            project
                .save_vault("development", &vault, &verified, &id)
                .unwrap();
        };
        let (ours_id, ours) = store();
        rewrite();
        let (theirs_id, theirs) = store();
        let crlf = String::from_utf8(theirs.clone())
            .unwrap()
            .replace('\n', "\r\n");
        unmerge_vault(&project, &[(2, &ours_id), (3, &theirs_id)]);
        for side in [ours.clone(), theirs, crlf.into_bytes()] {
            std::fs::write(&path, side).unwrap();
            let verified = project.verify_roster("development").unwrap();
            assert!(matches!(
                project.load_vault("development", &id, &verified),
                Err(Error::OpenMerge { .. })
            ));
            assert!(project
                .vault_awaits_merge("development", &verified)
                .unwrap());
        }

        // Written again, it is the result of the merge, though the entry is still unmerged.
        rewrite();
        let verified = project.verify_roster("development").unwrap();
        assert!(project.load_vault("development", &id, &verified).is_ok());
        assert!(!project
            .vault_awaits_merge("development", &verified)
            .unwrap());
        std::fs::write(&path, "<<<<<<< ours\n").unwrap();
        assert!(project
            .vault_awaits_merge("development", &verified)
            .unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(!project
            .vault_awaits_merge("development", &verified)
            .unwrap());

        // With one side only, the other branch deleted the file: this one holds all there is.
        std::fs::write(&path, ours).unwrap();
        unmerge_vault(&project, &[(1, &theirs_id), (2, &ours_id)]);
        let verified = project.verify_roster("development").unwrap();
        assert!(project.load_vault("development", &id, &verified).is_ok());
    }

    #[test]
    fn one_side_with_no_ancestor_is_an_incomplete_conflict() {
        // An unmerged entry that holds only our side is still a conflict, and must not read as
        // "no merge in progress".
        let (dir, project, id) = init_project();
        git_init(dir.path());
        git_commit_all(dir.path(), "init");
        let verified = project.verify_roster("development").unwrap();

        let path = project.vault_path("development");
        let blob = run_git(dir.path(), &["hash-object", "-w", path.to_str().unwrap()]);
        unmerge_vault(&project, &[(2, blob.trim())]);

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
        let next = amendment_adding(&project, &alice, &bob);
        let verified = project.verify_roster("development").unwrap();
        let vault = project
            .load_vault("development", &alice, &verified)
            .unwrap();

        // Make the vault rename fail: a rename over a non-empty directory cannot succeed.
        let vault_path = project.vault_path("development");
        std::fs::remove_file(&vault_path).unwrap();
        std::fs::create_dir(&vault_path).unwrap();
        std::fs::write(vault_path.join("occupied"), b"x").unwrap();
        let verified = project.verify_roster("development").unwrap();

        assert!(project
            .commit_amendment("development", &verified, &next, &vault, &alice)
            .is_err());

        let leftovers: Vec<_> = std::fs::read_dir(project.env_dir("development"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "staging files left: {leftovers:?}");
    }

    #[test]
    fn each_staging_number_is_used_once() {
        // The test below needs two writes at the same moment to see a number used twice.
        assert_ne!(next_seq(), next_seq());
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

    /// The digest of a real roster is public, so anyone can sign a payload that names one. Only a
    /// member of the roster it names is its author: not a stranger, nor someone who joined later.
    #[test]
    fn the_author_of_a_vault_is_a_member_of_the_roster_it_names() {
        let [alice, bob, carol, mallory] = std::array::from_fn(|_| Identity::generate().unwrap());
        let signed = |mut roster: Roster| {
            roster.sign(&alice, "alice").unwrap();
            roster
        };
        let founder = member(&alice, "alice", Role::Maintainer);
        let with_bob = vec![founder.clone(), member(&bob, "bob", Role::Member)];
        let before = signed(Roster::new_v1("proj-1", "development", with_bob));
        let now = signed(Roster {
            roster_version: 2,
            prev_digest: Some(before.digest().unwrap()),
            members: vec![founder, member(&carol, "carol", Role::Member)],
            signatures: Vec::new(),
            ..before.clone()
        });
        let (v1, v2) = (before.digest().unwrap(), now.digest().unwrap());
        let mut chain = Chain::new();
        chain.append(before).unwrap();
        let verified = Verified {
            older_anchors: Vec::new(),
            roster: now,
            chain,
            guard: RollbackGuard::NoRepository,
            anchor_pinned: false,
            anchor: alice.anchor(),
            own_vault: None,
            vault_sides: None,
            unmerged_elsewhere: None,
            unmerged_unknown: None,
            vault_histories: Vec::new(),
            on_disk: EnvFiles::default(),
        };
        let other = "0".repeat(64);
        for (digest, signer, author) in [
            (&v1, &alice, Author::Member),
            (&v2, &carol, Author::Member),
            (&v1, &bob, Author::Former),
            (&v2, &bob, Author::Foreign),
            (&v1, &carol, Author::Foreign),
            (&v1, &mallory, Author::Foreign),
            (&other, &alice, Author::Foreign),
        ] {
            let named = NamedRoster {
                digest: digest.clone(),
                signer: signer.sign_pubkey(),
                pq_signer: None,
            };
            let found = authors(&verified, vec![([1; 32], named)]).unwrap();
            assert_eq!(found[&[1; 32]], author);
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
            older_anchors: Vec::new(),
            roster: now,
            chain: Chain::new(),
            guard: RollbackGuard::NoRepository,
            anchor_pinned: false,
            anchor: alice.anchor(),
            own_vault: None,
            vault_sides: None,
            unmerged_elsewhere: None,
            unmerged_unknown: None,
            vault_histories: Vec::new(),
            on_disk: EnvFiles::default(),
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

        // A folder that is not there holds none, and one that cannot be read is an error.
        std::fs::remove_dir_all(&envs).unwrap();
        assert!(project.environments_on_disk().unwrap().is_empty());
        std::fs::write(&envs, "").unwrap();
        let err = project.environments_on_disk().unwrap_err().to_string();
        assert!(err.contains(ENVIRONMENTS), "{err}");
    }
}
