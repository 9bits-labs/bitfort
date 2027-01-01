//! What the anti-rollback walks of git history found, kept between runs.
//!
//! Every command that reads a roster or a vault walks git history (docs/SPEC.md §4.3, §4.4), and
//! the walk of every path a roster can be committed at grows with the whole history: 12 s for a
//! repository of 83,000 commits. What a walk finds depends on nothing but the commits it starts
//! from and what git reads as their history, which only the shallow boundary and the grafts file
//! change, and a commit never changes. So the result of each walk is kept in the repository's git
//! directory under exactly those inputs: a later run with the same ones reads it instead of
//! walking, and one whose tips moved walks only the commits that are new to it.
//!
//! The file is an optimization only. One that does not read back as this build wrote it is
//! ignored and written again, a failed write is skipped, and a repository whose git directory
//! cannot be found or written is walked once per process, as before.
//!
//! It lives in the git directory, which a commit or a push cannot write: what an attacker with
//! write access to the repository can change is history, which the walks read. Whoever can write
//! the git directory can already make git run any command, through `.git/config`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, PoisonError};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::committed::{rosters_of_chain, Committed};
use crate::config::ProjectKey;
use crate::error::{Error, Result};
use crate::git::{self, Held, Revision, Written};
use crate::identity::{DecryptionKey, B64};
use crate::vault::{NamedRoster, VaultFile};

/// Changed when nothing that an earlier build kept can be read as this one's. A change to the rule
/// of one field of [`Saved`] renames that field instead, and the others are still read.
const FORMAT: u32 = 2;

/// The largest record kept on disk. Anyone who can push can commit as many files as they like at
/// paths the walk reads; a record that large would cost more to read back than the walk, so that
/// history is walked once per process instead, as before.
const MAX_RECORD: usize = 16 << 20;

/// Everything kept for one repository.
#[derive(Debug, Serialize, Deserialize)]
struct Saved {
    format: u32,
    /// The SHA-256 of the repository's `shallow` file and of its `info/grafts`, each empty when
    /// the file is absent: either one changes which commits git reads as history.
    shallow: String,
    grafts: String,
    /// The walk of every path the signed-file pattern matches. Not `signed`, from which builds up
    /// to 0.3.0 could drop files that are still in the history: a build reads only the walk that
    /// its own rule kept.
    signed_walk: Option<Signed>,
    /// The content of each roster or config blob read so far, base64, by blob id. An id names its
    /// content, so the kept bytes are the blob.
    blobs: BTreeMap<String, String>,
    /// The rosters of each chain blob read so far, by blob id, each as its key in `chained`. Every
    /// chain repeats the rosters of the ones before it, so all of them as blobs would grow with
    /// the square of the number of membership changes. Not `chains`, which held none for a chain
    /// with a roster that builds up to 0.5 could not read.
    #[serde(default)]
    chain_rosters: BTreeMap<String, Vec<String>>,
    /// The JSON of each roster that `chain_rosters` names, by its SHA-256. The text and not what
    /// this build makes of it, so that a later build reads a roster of a schema new to this one.
    #[serde(default)]
    chained: BTreeMap<String, String>,
    /// The history of each vault read so far, at the paths it was last read at. Not `vaults`,
    /// which kept one path each up to 0.2.1, nor `vault_listings`, which kept no
    /// [`Vault::files`] up to 0.2.3: a build reads only the listings it wrote. For the same
    /// reason what a key found is in [`Vault::opened`], not in `compared`, which kept no
    /// [`Compared::named`] up to 0.3.1.
    #[serde(default)]
    vault_histories: Vec<Vault>,
    /// The first projects of each `config.toml` read so far, at the paths it was last read at. Not
    /// `first_projects`, which was kept by a rule that missed some moves: a build reads only what
    /// its own rule found.
    #[serde(default)]
    began_as: Vec<FirstProjects>,
}

impl Saved {
    fn empty(shallow: &str, grafts: &str) -> Self {
        Self {
            format: FORMAT,
            shallow: shallow.to_string(),
            grafts: grafts.to_string(),
            signed_walk: None,
            blobs: BTreeMap::new(),
            chain_rosters: BTreeMap::new(),
            chained: BTreeMap::new(),
            vault_histories: Vec::new(),
            began_as: Vec::new(),
        }
    }
}

/// One walk of every path `pattern` matches.
#[derive(Debug, Serialize, Deserialize)]
struct Signed {
    pattern: String,
    /// Commits whose whole history the walk has read.
    tips: Vec<String>,
    /// The files kept from what [`git::written_files`] found in that history: commit, path (hex),
    /// blob id.
    written: Vec<(String, String, String)>,
}

/// One vault's history, as [`git::path_history`] lists it from `head` at `paths`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Vault {
    /// Each path as the bytes git spells it with.
    paths: Vec<Vec<u8>>,
    head: String,
    revisions: Vec<KeptRevision>,
    /// Each file the revisions hold: its version in hex, and its blob id.
    files: Vec<(String, String)>,
    #[serde(default)]
    opened: Option<Compared>,
}

/// Which files one key found to hold the same signed payload. Only hashes of the encrypted files
/// are kept, never one of a payload or a signature: with either, whoever reads the git directory
/// could test guesses of a secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Compared {
    /// The SHA-256 of the public half of the key: another key can open other files.
    key: String,
    /// The version of every file compared, in hex.
    files: BTreeSet<String>,
    /// The versions among them that hold one payload, for each payload in more than one file.
    same: Vec<Vec<String>>,
    /// The versions among them whose payload names its roster by digest, and what it says.
    named: Vec<(String, NamedRoster)>,
}

/// What [`Histories::compare`] found among the files of one vault's history.
pub(crate) struct Payloads {
    /// The versions that hold one signed payload, for each payload in more than one file.
    pub same: Vec<Vec<[u8; 32]>>,
    /// The versions whose payload names its roster by digest, and what it says.
    pub named: Vec<([u8; 32], NamedRoster)>,
}

/// One vault's history: its commits, and the blob id of each version they hold.
pub(crate) struct VaultListing {
    pub revisions: Vec<Revision<[u8; 32]>>,
    pub files: HashMap<[u8; 32], String>,
}

impl VaultListing {
    /// [`git::path_history`] at `rel_paths` from `from`, each file read as a vault version.
    pub(crate) fn read(repo_dir: &Path, rel_paths: &[Vec<u8>], from: &[String]) -> Result<Self> {
        let mut files = HashMap::new();
        let revisions = git::path_history(repo_dir, rel_paths, from, |id, blob| {
            let version = crate::vault::version(blob)?;
            files.insert(version, id.to_string());
            Some(version)
        })?;
        Ok(Self { revisions, files })
    }

    /// The revisions, with one name for every version that holds the same signed payload: that of
    /// `current` for its payload, so [`git::replaced_by`] reads a payload encrypted again as the
    /// version it repeats. `same` is [`Payloads::same`].
    pub(crate) fn united(
        &self,
        same: &[Vec<[u8; 32]>],
        current: &[u8; 32],
    ) -> Vec<Revision<[u8; 32]>> {
        let names: HashMap<&[u8; 32], &[u8; 32]> = same
            .iter()
            .flat_map(|group| {
                let name = group.iter().find(|v| *v == current).unwrap_or(&group[0]);
                group.iter().map(move |version| (version, name))
            })
            .collect();
        let mut revisions = self.revisions.clone();
        for held in revisions.iter_mut().flat_map(|r| &mut r.held) {
            if let Held::Version(version) = held {
                if let Some(name) = names.get(version) {
                    *version = **name;
                }
            }
        }
        revisions
    }
}

/// The rosters of some committed chains.
pub(crate) struct ChainLinks {
    /// For each chain asked about, the key in `rosters` of each roster it holds.
    pub chains: Vec<Vec<String>>,
    pub rosters: BTreeMap<String, Committed>,
}

/// A revision as it is kept: commit, parents, and what it holds at each path, a version in hex.
type KeptRevision = (String, Vec<String>, Vec<Held<String>>);

/// The projects that [`Histories::first_projects`] found: those a `config.toml` named first in the
/// history of `head`, read at `paths`, of which `own` are the places of that file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FirstProjects {
    head: String,
    paths: Vec<Vec<u8>>,
    own: Vec<usize>,
    first: BTreeSet<ProjectKey>,
}

/// Where one repository keeps what its walks found, and the inputs besides the tips that decide
/// what a walk finds.
#[derive(Debug)]
struct Store {
    file: PathBuf,
    /// The repository's `shallow` file and `info/grafts`, and their named when it was opened.
    inputs: [PathBuf; 2],
    shallow: String,
    grafts: String,
}

impl Store {
    /// The store of the work tree at `repo_dir`, or `None` when its git directory or one of the
    /// files that shape its history cannot be read.
    fn open(repo_dir: &Path) -> Option<Self> {
        let (git_dir, common) = git::git_dirs_on_disk(repo_dir)?;
        let inputs = [common.join("shallow"), common.join("info").join("grafts")];
        Some(Self {
            file: git_dir.join("bitfort").join("history"),
            shallow: digest_of(&inputs[0])?,
            grafts: digest_of(&inputs[1])?,
            inputs,
        })
    }

    /// Whether the shallow boundary and the grafts are what they were when the store was opened:
    /// a `git fetch --unshallow` during a walk would have the walk of the cut history kept under
    /// the key of the whole one.
    fn inputs_unchanged(&self) -> bool {
        digest_of(&self.inputs[0]).as_ref() == Some(&self.shallow)
            && digest_of(&self.inputs[1]).as_ref() == Some(&self.grafts)
    }

    /// What is kept, or an empty record when the file is missing, does not read back as this
    /// build wrote it, or was written for other history inputs.
    fn load(&self) -> Saved {
        std::fs::read(&self.file)
            .ok()
            .and_then(|bytes| {
                let (digest, body) = bytes.split_at(bytes.iter().position(|&b| b == b'\n')?);
                let body = &body[1..];
                (hex::encode(Sha256::digest(body)).as_bytes() == digest).then_some(())?;
                serde_json::from_slice::<Saved>(body).ok()
            })
            .filter(|saved| {
                saved.format == FORMAT
                    && saved.shallow == self.shallow
                    && saved.grafts == self.grafts
            })
            .unwrap_or_else(|| Saved::empty(&self.shallow, &self.grafts))
    }

    /// Keep `saved`, the SHA-256 of the record first, so a file that changed outside this module
    /// is not read back. Skipped when it cannot be written or is larger than [`MAX_RECORD`].
    fn save(&self, saved: &Saved) {
        let Ok(body) = serde_json::to_vec(saved) else {
            return;
        };
        if body.len() > MAX_RECORD {
            return;
        }
        let mut bytes = hex::encode(Sha256::digest(&body)).into_bytes();
        bytes.push(b'\n');
        bytes.extend(body);
        if let Some(dir) = self.file.parent() {
            if std::fs::create_dir_all(dir).is_ok() {
                let _ = crate::project::replace_file(&self.file, &bytes);
            }
        }
    }
}

/// The SHA-256 of the content of a file, as [`digest_of`] gives it.
pub(crate) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The SHA-256 of the file at `path`, empty when there is none, `None` when it cannot be read.
pub(crate) fn digest_of(path: &Path) -> Option<String> {
    match std::fs::read(path) {
        Ok(bytes) => Some(digest(&bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(String::new()),
        Err(_) => None,
    }
}

/// What one repository's walks found, read once, and whether this process changed it.
#[derive(Debug)]
struct Kept {
    store: Option<Store>,
    saved: Saved,
    changed: bool,
}

impl Kept {
    fn open(repo_dir: &Path) -> Self {
        let store = Store::open(repo_dir);
        let saved = store
            .as_ref()
            .map_or_else(|| Saved::empty("", ""), Store::load);
        Self {
            store,
            saved,
            changed: false,
        }
    }
}

/// What the walks of each repository a project reads have found: read from the git directory
/// once per process, changed in memory, and written back by [`Histories::flush`]. The lock is
/// held while a record is read or changed, never while git walks, so the roster's walk and the
/// vault's run at the same time. Clones share the records.
#[derive(Debug, Clone, Default)]
pub(crate) struct Histories(Arc<Mutex<HashMap<PathBuf, Kept>>>);

impl Histories {
    /// Run `use_kept` on the record of the repository at `repo_dir`, read on first use.
    fn with<T>(&self, repo_dir: &Path, use_kept: impl FnOnce(&mut Kept) -> T) -> T {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        use_kept(
            all.entry(repo_dir.to_path_buf())
                .or_insert_with(|| Kept::open(repo_dir)),
        )
    }

    /// Write each record this process changed, holding only the blobs its walk still names, and
    /// none whose shallow boundary or grafts changed since it was read.
    pub(crate) fn flush(&self) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for kept in all.values_mut().filter(|kept| kept.changed) {
            let named: std::collections::HashSet<&String> = kept
                .saved
                .signed_walk
                .iter()
                .flat_map(|signed| signed.written.iter().map(|(_, _, id)| id))
                .collect();
            let chains = &mut kept.saved.chain_rosters;
            chains.retain(|id, _| named.contains(id));
            // Up to 0.3.1 the chains were kept here too.
            let blobs = &mut kept.saved.blobs;
            blobs.retain(|id, _| named.contains(id) && !chains.contains_key(id));
            let linked: BTreeSet<&String> = kept.saved.chain_rosters.values().flatten().collect();
            kept.saved.chained.retain(|key, _| linked.contains(key));
            if let Some(store) = kept.store.as_ref().filter(|store| store.inputs_unchanged()) {
                store.save(&kept.saved);
            }
            kept.changed = false;
        }
    }

    /// [`git::written_files`] limited to the paths `keep` accepts: every such file a commit in
    /// the history of `tips` wrote at a path `pattern` matches, with that commit. Kept from the walk
    /// made for the same tips; when the tips moved, only the commits new to the walk are read, and
    /// the files of commits the tips no longer reach are dropped.
    pub(crate) fn signed_files(
        &self,
        repo_dir: &Path,
        tips: &[String],
        pattern: &str,
        keep: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<Written>> {
        let prior = self.with(repo_dir, |kept| {
            let signed = kept.saved.signed_walk.as_ref()?;
            (signed.pattern == pattern)
                .then(|| Some((decode_written(&signed.written)?, signed.tips.clone())))?
        });
        match prior {
            Some((written, walked)) if same_commits(&walked, tips) => Ok(written),
            prior => {
                // On any failure in an update the history is read again in full, which is what
                // the first walk does.
                let updated = prior.map(|(written, walked)| {
                    moved_on(repo_dir, written, &walked, tips, pattern, &keep)
                });
                let written = match updated {
                    Some(Ok(written)) => written,
                    _ => kept_files(git::written_files(repo_dir, tips, &[], pattern)?, &keep),
                };
                let signed = encode_signed(pattern, tips, &written);
                self.with(repo_dir, |kept| {
                    kept.saved.signed_walk = Some(signed);
                    kept.changed = true;
                });
                Ok(written)
            }
        }
    }

    /// [`git::read_blobs`], with the content of each blob read once kept.
    pub(crate) fn blobs(&self, repo_dir: &Path, ids: &[String]) -> Result<Vec<Vec<u8>>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut found: HashMap<String, Vec<u8>> = self.with(repo_dir, |kept| {
            ids.iter()
                .filter_map(|id| Some((id.clone(), B64.decode(kept.saved.blobs.get(id)?).ok()?)))
                .collect()
        });
        let missing: Vec<String> = ids
            .iter()
            .filter(|id| !found.contains_key(id.as_str()))
            .cloned()
            .collect();
        if !missing.is_empty() {
            let read = git::read_blobs(repo_dir, &missing)?;
            self.with(repo_dir, |kept| {
                for (id, bytes) in missing.iter().zip(&read) {
                    kept.saved.blobs.insert(id.clone(), B64.encode(bytes));
                }
                kept.changed = true;
            });
            found.extend(missing.into_iter().zip(read));
        }
        ids.iter()
            .map(|id| {
                found
                    .get(id)
                    .cloned()
                    .ok_or_else(|| Error::Git("git read fewer blobs than were asked".into()))
            })
            .collect()
    }

    /// The rosters that each chain in `ids`, blob ids, holds, less each one that
    /// [`Committed::from_json`] does not read. A blob that is no chain holds none, and is read again
    /// each time.
    pub(crate) fn chain_links(&self, repo_dir: &Path, ids: &[String]) -> Result<ChainLinks> {
        let missing: Vec<String> = self.with(repo_dir, |kept| {
            let read = &kept.saved.chain_rosters;
            ids.iter()
                .filter(|id| !read.contains_key(*id))
                .cloned()
                .collect()
        });
        if !missing.is_empty() {
            let (mut read, mut chained) = (Vec::new(), BTreeMap::new());
            // Each chain repeats the rosters of the one before it, so only one copy is held.
            git::each_file(repo_dir, &missing, |id, blob| {
                if let Some(rosters) = rosters_of_chain(&blob) {
                    let mut keys = Vec::with_capacity(rosters.len());
                    for json in rosters {
                        let key = hex::encode(Sha256::digest(&json));
                        chained.entry(key.clone()).or_insert(json);
                        keys.push(key);
                    }
                    read.push((id.to_string(), keys));
                }
            })?;
            self.with(repo_dir, |kept| {
                kept.changed |= !read.is_empty();
                kept.saved.chain_rosters.extend(read);
                kept.saved.chained.extend(chained);
            });
        }
        Ok(self.with(repo_dir, |kept| {
            let chains: Vec<Vec<String>> = ids
                .iter()
                .map(|id| {
                    kept.saved
                        .chain_rosters
                        .get(id)
                        .cloned()
                        .unwrap_or_default()
                })
                .collect();
            let rosters = chains
                .iter()
                .flatten()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter_map(|key| {
                    let json = kept.saved.chained.get(key)?;
                    Some((key.clone(), Committed::from_json(json.as_bytes())?))
                })
                .collect();
            ChainLinks { chains, rosters }
        }))
    }

    /// [`git::path_history`] at `rel_paths` from `head` (HEAD's commit), each file read as a vault
    /// version. Walked from that commit, not from HEAD, so the listing kept under it is its own
    /// whatever HEAD names by the time the walk ends. Read again from the record while HEAD stays,
    /// and also when HEAD moved on to a commit whose history holds the old one and git lists no
    /// commit between them as changing a path: each such commit then holds the old HEAD's files,
    /// so a listing from the new HEAD differs at most by commits holding those files, which change
    /// no answer [`git::replaced_by`] gives.
    pub(crate) fn vault_history(
        &self,
        repo_dir: &Path,
        head: &str,
        rel_paths: &[Vec<u8>],
    ) -> Result<VaultListing> {
        let kept = self.with(repo_dir, |kept| {
            let vault = kept
                .saved
                .vault_histories
                .iter()
                .find(|vault| vault.paths == rel_paths)?;
            Some((vault.head.clone(), decode_listing(vault)?))
        });
        // A failure to tell whether a file changed is read as a change: the history is read
        // again.
        let reusable = kept.filter(|(kept_head, _)| {
            kept_head == head
                || unchanged_since(repo_dir, kept_head, head, rel_paths).unwrap_or(false)
        });
        if let Some((kept_head, listing)) = reusable {
            if kept_head != head {
                // Only the entry read: another thread may have kept one for another HEAD since.
                self.with(repo_dir, |record| {
                    for vault in &mut record.saved.vault_histories {
                        if vault.paths == rel_paths && vault.head == kept_head {
                            vault.head = head.to_string();
                            record.changed = true;
                        }
                    }
                });
            }
            return Ok(listing);
        }
        let listing = VaultListing::read(repo_dir, rel_paths, &[head.to_string()])?;
        let mut vault = Vault {
            paths: rel_paths.to_vec(),
            head: head.to_string(),
            revisions: listing
                .revisions
                .iter()
                .map(|revision| {
                    let held = revision
                        .held
                        .iter()
                        .map(|held| match held {
                            Held::Absent => Held::Absent,
                            Held::Other => Held::Other,
                            Held::Version(version) => Held::Version(hex::encode(version)),
                        })
                        .collect();
                    (revision.commit.clone(), revision.parents.clone(), held)
                })
                .collect(),
            files: listing
                .files
                .iter()
                .map(|(version, blob)| (hex::encode(version), blob.clone()))
                .collect(),
            opened: None,
        };
        // One listing per vault, named by its own path: one read at fewer paths is out of date.
        // What was compared stays true of the files, whatever history holds them.
        self.with(repo_dir, |kept| {
            let vaults = &mut kept.saved.vault_histories;
            if let Some(at) = vaults
                .iter()
                .position(|other| other.paths.first() == rel_paths.first())
            {
                vault.opened = vaults.swap_remove(at).opened;
            }
            vaults.push(vault);
            kept.changed = true;
        });
        Ok(listing)
    }

    /// The versions in `listing`, the history of the vault at `rel_path`, and `current` among
    /// them, that hold the same signed payload, in one group for each payload that more than one
    /// file holds. Whoever can open a vault can encrypt its payload again, and only the payload
    /// shows that the new file repeats an older one (docs/SPEC.md §4.4).
    ///
    /// Every version is opened, whatever roster it was written for: a pusher chooses what is
    /// committed between it and `current`, and two branches can each sign a roster of the same
    /// version with other members, so neither the order of the commits nor the number of keys a
    /// file is encrypted to rules one out. The files compared last are kept, so nothing is opened
    /// again until a new one appears.
    pub(crate) fn compare(
        &self,
        repo_dir: &Path,
        rel_path: &[u8],
        listing: &VaultListing,
        current: &VaultFile,
        key: &DecryptionKey,
    ) -> Result<Payloads> {
        let key_id = hex::encode(Sha256::digest(key.enc_pubkey()));
        let files = || {
            listing
                .files
                .keys()
                .chain([&current.version])
                .map(hex::encode)
        };
        let in_use =
            |version: &[u8; 32]| *version == current.version || listing.files.contains_key(version);
        let of_vault = |vault: &&mut Vault| vault.paths.first().is_some_and(|p| p == rel_path);
        let kept = self.with(repo_dir, |kept| {
            let vault = kept.saved.vault_histories.iter_mut().find(of_vault)?;
            let opened = vault.opened.as_ref()?;
            (opened.key == key_id && files().all(|file| opened.files.contains(&file))).then(
                || {
                    let named = opened.named.iter();
                    Some(Payloads {
                        same: decode_groups(&opened.same)?,
                        named: named
                            .map(|(version, roster)| {
                                Some((decode_version(version)?, roster.clone()))
                            })
                            // One kept from an earlier tree can be in no commit.
                            .filter(|named| {
                                named.as_ref().is_none_or(|(version, _)| in_use(version))
                            })
                            .collect::<Option<_>>()?,
                    })
                },
            )?
        });
        if let Some(payloads) = kept {
            return Ok(payloads);
        }

        let others: Vec<String> = listing
            .files
            .iter()
            .filter(|(version, _)| **version != current.version)
            .map(|(_, blob)| blob.clone())
            .collect();
        let mut by_payload = BTreeMap::from([(current.payload, vec![current.version])]);
        // The current file too: what is kept also answers for another one.
        let own = current.named_roster.clone();
        let mut named: Vec<_> = own
            .map(|roster| (current.version, roster))
            .into_iter()
            .collect();
        for file in open_all(repo_dir, &others, key)? {
            by_payload
                .entry(file.payload)
                .or_default()
                .push(file.version);
            named.extend(file.named_roster.map(|roster| (file.version, roster)));
        }
        let same: Vec<Vec<[u8; 32]>> = by_payload
            .into_values()
            .filter(|versions| versions.len() > 1)
            .collect();
        let compared = Compared {
            key: key_id,
            files: files().collect(),
            same: same
                .iter()
                .map(|versions| versions.iter().map(hex::encode).collect())
                .collect(),
            named: named
                .iter()
                .map(|(version, roster)| (hex::encode(version), roster.clone()))
                .collect(),
        };
        self.with(repo_dir, |kept| {
            if let Some(vault) = kept.saved.vault_histories.iter_mut().find(of_vault) {
                vault.opened = Some(compared);
                kept.changed = true;
            }
        });
        Ok(Payloads { same, named })
    }

    /// The projects a `config.toml` named first ([`git::first_versions`]) in the history of `head`,
    /// read at `paths`, of which `own` are the places of that file. Kept as [`Self::vault_history`]
    /// keeps a listing, and read again under the same rule.
    pub(crate) fn first_projects(
        &self,
        repo_dir: &Path,
        head: &str,
        paths: Vec<Vec<u8>>,
        own: Vec<usize>,
    ) -> Result<BTreeSet<ProjectKey>> {
        let kept = self.with(repo_dir, |kept| {
            kept.saved
                .began_as
                .iter()
                .find(|kept| kept.paths == paths && kept.own == own)
                .cloned()
        });
        let first = match kept {
            Some(kept) if kept.head == head => return Ok(kept.first),
            Some(kept) if unchanged_since(repo_dir, &kept.head, head, &paths).unwrap_or(false) => {
                kept.first
            }
            _ => git::first_versions(
                &git::path_history(repo_dir, &paths, &[head.to_string()], |_, config| {
                    ProjectKey::from_committed(config)
                })?,
                &own,
            ),
        };
        // One entry per file, named by its own path: one read at other paths is out of date.
        self.with(repo_dir, |kept| {
            kept.saved
                .began_as
                .retain(|other| other.paths.first() != paths.first());
            kept.saved.began_as.push(FirstProjects {
                head: head.to_string(),
                paths,
                own,
                first: first.clone(),
            });
            kept.changed = true;
        });
        Ok(first)
    }

    /// The paths the history of the vault at `rel_path` was last read at, `rel_path` first:
    /// those of a project that moved, which a read can start from before the roster's walk has
    /// found them again.
    pub(crate) fn vault_paths(&self, repo_dir: &Path, rel_path: &[u8]) -> Option<Vec<Vec<u8>>> {
        self.with(repo_dir, |kept| {
            kept.saved
                .vault_histories
                .iter()
                .find(|vault| vault.paths.first().map(Vec::as_slice) == Some(rel_path))
                .map(|vault| vault.paths.clone())
        })
    }
}

/// Each vault in `ids`, blob ids, that `key` opens. Opening a file costs far more than reading it, so git's one listing feeds a thread for
/// each processor, through a queue that holds a few files at a time.
fn open_all(repo_dir: &Path, ids: &[String], key: &DecryptionKey) -> Result<Vec<VaultFile>> {
    let threads = git::processors().min(ids.len());
    let (send, receive) = mpsc::sync_channel::<Vec<u8>>(threads);
    // Owned by the threads alone: when none is left, a send fails instead of waiting for room.
    let receive = Arc::new(Mutex::new(receive));
    std::thread::scope(|scope| {
        let openers: Vec<_> = (0..threads)
            .map(|_| {
                let receive = Arc::clone(&receive);
                scope.spawn(move || {
                    let next = || {
                        let queue = receive.lock().unwrap_or_else(PoisonError::into_inner);
                        queue.recv().ok()
                    };
                    std::iter::from_fn(next)
                        .filter_map(|blob| crate::vault::open_committed(&blob, key))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        drop(receive);
        let read = git::each_file(repo_dir, ids, |_, blob| {
            // Fails only when every thread panicked, which the joins below report.
            let _ = send.send(blob);
        });
        drop(send);
        let opened = openers
            .into_iter()
            .flat_map(|opener| {
                opener
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect();
        read.map(|()| opened)
    })
}

/// The files of `written` at paths `keep` accepts.
fn kept_files(written: Vec<Written>, keep: impl Fn(&[u8]) -> bool) -> Vec<Written> {
    written
        .into_iter()
        .filter(|(_, path, _)| keep(path))
        .collect()
}

/// The files of the history of `tips`, from those of the history of `walked`: the ones whose
/// commit `tips` do not reach are dropped, and the commits that `tips` reach and `walked` does not
/// are walked. A file is kept or found again either way, since the first commit that held it is one
/// of the two. Which commits `tips` do not reach is never read from a range, which can list ones
/// that they do ([`git::all_in_history`]).
fn moved_on(
    repo_dir: &Path,
    mut written: Vec<Written>,
    walked: &[String],
    tips: &[String],
    pattern: &str,
    keep: impl Fn(&[u8]) -> bool,
) -> Result<Vec<Written>> {
    if !git::all_in_history(repo_dir, walked, tips)? {
        let reached = git::history_of(repo_dir, tips)?;
        written.retain(|(commit, _, _)| reached.contains(commit));
    }
    written.extend(kept_files(
        git::written_files(repo_dir, tips, walked, pattern)?,
        keep,
    ));
    // The range can hold commits walked before.
    written.sort_unstable();
    written.dedup();
    Ok(written)
}

/// Whether `a` and `b` name the same commits, in any order.
fn same_commits(a: &[String], b: &[String]) -> bool {
    a.iter().collect::<BTreeSet<_>>() == b.iter().collect::<BTreeSet<_>>()
}

fn encode_signed(pattern: &str, tips: &[String], written: &[Written]) -> Signed {
    Signed {
        pattern: pattern.to_string(),
        tips: tips.to_vec(),
        written: written
            .iter()
            .map(|(commit, path, id)| (commit.clone(), hex::encode(path), id.clone()))
            .collect(),
    }
}

fn decode_written(written: &[(String, String, String)]) -> Option<Vec<Written>> {
    written
        .iter()
        .map(|(commit, path, id)| Some((commit.clone(), hex::decode(path).ok()?, id.clone())))
        .collect()
}

/// Whether HEAD moved from `old` to `new` with nothing at `rel_paths` changing on the way: `old`
/// is in the history of `new`, and git lists no commit that `new` reaches and `old` does not as
/// changing a path. Each commit on the way from `old` has a parent that git compares it with
/// (`old` itself, or a commit on the way), so a commit there that holds another file is listed,
/// a merge that takes the file from a side branch included.
fn unchanged_since(repo_dir: &Path, old: &str, new: &str, rel_paths: &[Vec<u8>]) -> Result<bool> {
    Ok(
        git::all_in_history(repo_dir, &[old.to_string()], &[new.to_string()])?
            && !git::changed_since(repo_dir, new, old, rel_paths)?,
    )
}

fn decode_version(version: &str) -> Option<[u8; 32]> {
    hex::decode(version).ok()?.try_into().ok()
}

fn decode_groups(groups: &[Vec<String>]) -> Option<Vec<Vec<[u8; 32]>>> {
    groups
        .iter()
        .filter(|group| !group.is_empty())
        .map(|group| group.iter().map(|v| decode_version(v)).collect())
        .collect()
}

fn decode_listing(vault: &Vault) -> Option<VaultListing> {
    let files = vault
        .files
        .iter()
        .map(|(version, blob)| Some((decode_version(version)?, blob.clone())))
        .collect::<Option<_>>()?;
    let revisions = vault
        .revisions
        .iter()
        .map(|(commit, parents, held)| {
            let held = held
                .iter()
                .map(|held| {
                    Some(match held {
                        Held::Absent => Held::Absent,
                        Held::Other => Held::Other,
                        Held::Version(version) => Held::Version(decode_version(version)?),
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            Some(Revision {
                commit: commit.clone(),
                parents: parents.clone(),
                held,
            })
        })
        .collect::<Option<_>>()?;
    Some(VaultListing { revisions, files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Chain, Identity, Kind, Member, Role, Roster, Vault};
    use proptest::prelude::*;
    use std::collections::BTreeSet;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    const VAULT: &str = ".bitfort/environments/dev/vault.enc";
    /// The files a random history writes: the vault, the roster, a copy of the roster at another
    /// path and in another case, and a file no walk reads.
    const PATHS: [&str; 4] = [
        VAULT,
        ".bitfort/environments/dev/keys.json",
        "copy/.BITFORT/environments/dev/keys.json",
        "app/readme",
    ];
    const PATTERN: &str = ":(top,glob,icase)**/.bitfort/*/*/*";

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// One commit of a random history: how far back its parents are (a second one makes it a
    /// merge), what it does at each of [`PATHS`] (see [`Spec::file`]), and its date. Nothing may
    /// depend on commit dates: see [`histories`].
    #[derive(Debug, Clone)]
    struct Spec {
        first: usize,
        second: Option<usize>,
        files: [u8; 4],
        time: u32,
    }

    impl Spec {
        /// The version a commit holds at a path, from what it does there: most often what its
        /// first parent holds, else what its second one holds, no file, or version 0, 1 or 2.
        fn file(code: u8, first: Option<u8>, second: Option<u8>) -> Option<u8> {
            match code {
                0..6 => first,
                6..8 => second,
                8 => None,
                version => Some(version - 9),
            }
        }
    }

    /// Random histories. Most have a long line of commits dated before the ones they are built on,
    /// which misleads git's walk of a range ([`git::all_in_history`]).
    fn histories() -> impl Strategy<Value = Vec<Spec>> {
        let commits = proptest::collection::vec(
            (
                prop_oneof![3 => Just(0), 1 => any::<usize>()],
                proptest::option::weighted(0.3, any::<usize>()),
                (0u8..12, 0u8..12, 0u8..12, 0u8..12),
                0u32..100_000,
            ),
            2..30,
        );
        (commits, proptest::option::weighted(0.7, 1usize..20)).prop_map(|(raw, older_from)| {
            raw.into_iter()
                .enumerate()
                .map(|(i, (first, second, (a, b, c, d), time))| Spec {
                    first,
                    second,
                    files: [a, b, c, d],
                    time: match older_from {
                        Some(from) if i < from => 100_000 + time,
                        _ => time,
                    },
                })
                .collect()
        })
    }

    /// A repository holding the history `specs` describes, and each commit's id. Each commit's
    /// parents are earlier commits; the first is a root.
    fn build(specs: &[Spec]) -> (tempfile::TempDir, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        run_git(repo, &["init", "-q", "-b", "main"]);
        let mut stream = String::new();
        let mut held: Vec<[Option<u8>; 4]> = Vec::new();
        for (i, spec) in specs.iter().enumerate() {
            stream += &format!(
                "commit refs/heads/main\nmark :{}\ncommitter t <t@example.com> {} +0000\ndata 1\nc\n",
                i + 1,
                1_000_000 + spec.time
            );
            let (mut first, mut second) = ([None; 4], [None; 4]);
            if i > 0 {
                let one = i - 1 - spec.first % i;
                stream += &format!("from :{}\n", one + 1);
                first = held[one];
                second = first;
                if let Some(two) = spec.second.map(|back| i - 1 - back % i) {
                    if two != one {
                        stream += &format!("merge :{}\n", two + 1);
                        second = held[two];
                    }
                }
            }
            let files: [Option<u8>; 4] =
                std::array::from_fn(|at| Spec::file(spec.files[at], first[at], second[at]));
            stream += "deleteall\n";
            for (path, version) in PATHS.iter().zip(files) {
                if let Some(version) = version {
                    stream += &format!("M 100644 inline {path}\ndata 2\nv{version}\n");
                }
            }
            held.push(files);
        }
        let marks = repo.join("marks");
        let mut import = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["fast-import", "--quiet"])
            .arg(format!("--export-marks={}", marks.display()))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        import
            .stdin
            .take()
            .unwrap()
            .write_all(stream.as_bytes())
            .unwrap();
        assert!(import.wait().unwrap().success());
        let mut ids = vec![String::new(); specs.len()];
        for line in std::fs::read_to_string(&marks).unwrap().lines() {
            let (mark, id) = line.split_once(' ').unwrap();
            ids[mark[1..].parse::<usize>().unwrap() - 1] = id.to_string();
        }
        (dir, ids)
    }

    /// [`build`] for a history of one commit.
    fn build_one(files: [u8; 4]) -> (tempfile::TempDir, Vec<String>) {
        build(&[Spec {
            first: 0,
            second: None,
            files,
            time: 0,
        }])
    }

    /// Point HEAD (detached) and `main` at the given commits.
    fn point(repo: &Path, head: &str, main: &str) {
        run_git(repo, &["update-ref", "--no-deref", "HEAD", head]);
        run_git(repo, &["update-ref", "refs/heads/main", main]);
    }

    fn as_set(files: Vec<(Vec<u8>, String)>) -> BTreeSet<(Vec<u8>, String)> {
        files.into_iter().collect()
    }

    /// [`Histories::signed_files`] in a new process, as it were: read from the record on disk,
    /// and written back.
    fn signed_files(repo: &Path, tips: &[String]) -> Vec<(Vec<u8>, String)> {
        let histories = Histories::default();
        let files = histories
            .signed_files(repo, tips, PATTERN, |_| true)
            .unwrap();
        histories.flush();
        git::distinct_files(files)
    }

    /// The listing [`git::path_history`] gives for HEAD, as a set, each file as its bytes.
    fn vault_listing(repo: &Path) -> BTreeSet<(String, Vec<String>, Option<Vec<u8>>)> {
        git::path_history(repo, &[VAULT.into()], &["HEAD".to_string()], |_, blob| {
            Some(blob.to_vec())
        })
        .unwrap()
        .into_iter()
        .map(|revision| {
            let mut parents = revision.parents;
            parents.sort();
            let held = match revision.held.into_iter().next() {
                Some(Held::Version(bytes)) => Some(bytes),
                _ => None,
            };
            (revision.commit, parents, held)
        })
        .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

        /// Whatever way HEAD and the default branch move - on, back, to another line - the kept
        /// walk finds exactly what a walk of the whole history finds.
        #[test]
        fn the_kept_walk_finds_what_a_full_walk_finds(
            specs in histories(),
            moves in proptest::collection::vec((any::<usize>(), any::<usize>()), 1..6),
        ) {
            let (dir, ids) = build(&specs);
            let repo = dir.path();
            for (step, (head, main)) in moves.iter().enumerate() {
                point(repo, &ids[head % ids.len()], &ids[main % ids.len()]);
                let tips = git::history_tips(repo).unwrap();
                let full = as_set(git::committed_files(repo, &tips, PATTERN).unwrap());
                let kept = as_set(signed_files(repo, &tips));
                prop_assert_eq!(kept, full, "move {}", step);
            }
        }

        /// A first walk cut into ranges along HEAD's first-parent line finds what one walk finds.
        #[test]
        fn a_walk_cut_into_ranges_finds_what_one_walk_finds(
            specs in histories(),
            (head, main) in (any::<usize>(), any::<usize>()),
            parts in 2usize..5,
        ) {
            let (dir, ids) = build(&specs);
            let repo = dir.path();
            point(repo, &ids[head % ids.len()], &ids[main % ids.len()]);
            let tips = git::history_tips(repo).unwrap();
            let spine = run_git(repo, &["rev-list", "--first-parent", &tips[0]]);
            let spine: Vec<&str> = spine.lines().collect();
            let files = |ranges: &[(Vec<String>, Vec<String>)]| {
                git::written_files_in(repo, ranges, PATTERN)
                    .unwrap()
                    .into_iter()
                    .map(|(_, path, id)| (path, id))
                    .collect::<BTreeSet<_>>()
            };
            let ranges = git::split_ranges(&spine, parts.min(spine.len()), &tips);
            prop_assert_eq!(files(&ranges), files(&[(tips.clone(), Vec::new())]));
        }

        /// Wherever [`Histories::vault_history`] reuses a kept listing - HEAD moved on to a commit
        /// whose history holds the old one, and git lists no commit between them as changing a
        /// path - [`git::replaced_by`] answers the same for every version from it as from a new
        /// listing. The two listings can differ, by commits that hold the old HEAD's files. Read
        /// at two paths, as for a project that moved: the vault's, and the copy's.
        #[test]
        fn a_vault_history_is_reused_only_where_it_answers_the_same(
            specs in histories(),
            picks in proptest::collection::vec((any::<usize>(), any::<usize>()), 1..6),
        ) {
            let (dir, ids) = build(&specs);
            let repo = dir.path();
            for (new, back) in picks {
                let new = &ids[new % ids.len()];
                let history = run_git(repo, &["rev-list", new]);
                let history: Vec<&str> = history.lines().collect();
                let old = history[back % history.len()];
                let paths: [Vec<u8>; 2] = [VAULT.into(), PATHS[2].into()];
                if !unchanged_since(repo, old, new, &paths).unwrap() {
                    continue;
                }
                let listing = |head: &str| {
                    git::path_history(repo, &paths, &[head.to_string()], |_, b| Some(b.to_vec()))
                        .unwrap()
                };
                let (before, after) = (listing(old), listing(new));
                let versions: BTreeSet<Vec<u8>> = before
                    .iter()
                    .chain(&after)
                    .flat_map(|revision| &revision.held)
                    .filter_map(|held| match held {
                        Held::Version(version) => Some(version.clone()),
                        Held::Absent | Held::Other => None,
                    })
                    .chain([b"never committed".to_vec()])
                    .collect();
                for version in versions {
                    let answer = |history: &[Revision<Vec<u8>>]| {
                        git::replaced_by(history, &paths, &version, |_| true)
                            .map(|r| std::mem::discriminant(&r))
                    };
                    prop_assert_eq!(answer(&before), answer(&after), "{} -> {}", old, new);
                }
            }
        }
    }

    #[test]
    fn a_merge_that_takes_the_side_branch_vault_is_read_again() {
        // HEAD was A, which changed the vault. HEAD is now the merge of a commit after A and a side
        // branch that left the root's vault alone, and the merge kept the side's file: it holds a
        // version after A's, so the listing changed, and the kept one is not reused. Git lists
        // the merge, as a change against the commit after A; the merge of A itself and the side
        // is listed against A.
        let spec = |first, second, vault| Spec {
            first,
            second,
            files: [vault, 8, 8, 8],
            time: 0,
        };
        let (dir, ids) = build(&[
            spec(0, None, 9),    // X: version 0
            spec(0, None, 10),   // A: from X, version 1
            spec(1, None, 0),    // S: from X, the same file as X
            spec(1, Some(0), 6), // M: from A and S, S's file
            spec(2, None, 0),    // C: from A, the same file as A
            spec(0, Some(2), 6), // N: from C and S, S's file
        ]);
        let repo = dir.path();
        let a = &ids[1];
        point(repo, a, a);
        let before = vault_listing(repo);
        for merge in [&ids[3], &ids[5]] {
            assert!(!unchanged_since(repo, a, merge, &[VAULT.into()]).unwrap());
            point(repo, merge, merge);
            assert_ne!(vault_listing(repo), before);
        }
    }

    #[test]
    fn what_one_walk_keeps_does_not_drop_what_another_kept() {
        // The roster's walk and the vault's run at the same time, and each changes the one record
        // the process holds: what both found is written.
        let specs: Vec<Spec> = (0..3)
            .map(|i| Spec {
                first: 0,
                second: None,
                files: [9 + i % 3, 9 + i % 3, 8, 8],
                time: u32::from(i),
            })
            .collect();
        let (dir, ids) = build(&specs);
        let repo = dir.path();
        point(repo, &ids[2], &ids[2]);
        let tips = git::history_tips(repo).unwrap();
        let histories = Histories::default();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                histories
                    .vault_history(repo, &ids[2], &[VAULT.into()])
                    .unwrap()
            });
            histories
                .signed_files(repo, &tips, PATTERN, |_| true)
                .unwrap();
        });
        histories.flush();
        let saved = Store::open(repo).unwrap().load();
        assert!(saved.signed_walk.is_some());
        assert_eq!(saved.vault_histories.len(), 1);
    }

    /// A record that 0.2.1 wrote, whose `vaults` kept one path each, still serves the content of
    /// its blobs: only what the walks found is read again.
    #[test]
    fn a_record_from_0_2_1_keeps_its_blobs() {
        let record = format!(
            r#"{{"format":2,"shallow":"","grafts":"","signed":null,"blobs":{{"id":"Yg=="}},
               "vaults":[{{"path":"{VAULT}","head":"h","revisions":[["c",[],"00"]]}}]}}"#
        );
        let saved: Saved = serde_json::from_str(&record).unwrap();
        assert_eq!(saved.format, FORMAT);
        assert_eq!(saved.blobs.len(), 1);
        assert!(saved.vault_histories.is_empty());
    }

    /// `signed` was kept by a rule that dropped files still in the history, so what it holds is
    /// not read.
    #[test]
    fn a_walk_kept_by_the_earlier_rule_is_not_used() {
        let record = r#"{"format":2,"shallow":"","grafts":"","blobs":{"id":"Yg=="},
            "signed":{"pattern":"p","tips":["h"],"written":[]}}"#;
        let saved: Saved = serde_json::from_str(record).unwrap();
        assert_eq!(saved.format, FORMAT);
        assert_eq!(saved.blobs.len(), 1);
        assert!(saved.signed_walk.is_none());
    }

    /// Seven or more commits with old dates, on top of the ones read before, made the kept walk
    /// drop files that are still in the history, the newest roster among them.
    #[test]
    fn commits_with_older_dates_drop_no_file_from_the_kept_walk() {
        let commit = |roster, time| Spec {
            first: 0,
            second: None,
            files: [8, roster, 8, 8],
            time,
        };
        for older in [1, 6, 7, 20] {
            let mut specs = vec![commit(9, 1), commit(10, 1)];
            specs.resize(2 + older, commit(0, 0));
            let (dir, ids) = build(&specs);
            for tip in [1, 1 + older] {
                let files = signed_files(dir.path(), &ids[tip..=tip]);
                assert_eq!(files.len(), 2, "{older} commits, read at {tip}");
            }
        }
    }

    /// [`Histories::same_payloads`] opens only files it did not compare before, keeps what it
    /// found in the git directory for the key that opened them, and keeps no hash of a payload
    /// there.
    #[test]
    fn payloads_are_compared_once_for_each_key() {
        let (alice, bob) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let member = |id: &Identity, name: &str| Member {
            name: name.into(),
            enc_pubkey: id.enc_pubkey(),
            sign_pubkey: id.sign_pubkey(),
            pq_pubkey: None,
            role: Role::Maintainer,
            kind: Some(Kind::PERSON),
            added_by: "test".into(),
            added_at: "2026-10-29T00:00:00Z".into(),
        };
        let mut both = Roster::new_v1("p", "dev", vec![member(&alice, "a"), member(&bob, "b")]);
        both.sign(&alice, "a").unwrap();
        // Vaults that hold the same values under one signature: made in one second.
        let (current, repeated) = loop {
            let [a, b] = [(); 2].map(|()| {
                let armored = Vault::new("dev").encrypt(&both, &alice).unwrap();
                Vault::decrypt(&armored, &alice, &both, &Chain::new(), "dev")
                    .map(|vault| (armored, vault.file().unwrap()))
                    .unwrap()
            });
            if a.1.payload == b.1.payload {
                break (a.1, b.0);
            }
        };
        let mut other = Vault::new("dev");
        other.set("A", "other").unwrap();
        let versions = [repeated, other.encrypt(&both, &alice).unwrap()];

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        run_git(repo, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(repo.join(VAULT).parent().unwrap()).unwrap();
        for version in &versions {
            std::fs::write(repo.join(VAULT), version).unwrap();
            run_git(repo, &["add", "-A"]);
            run_git(
                repo,
                &[
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-q",
                    "-m",
                    "c",
                ],
            );
        }
        let head = run_git(repo, &["rev-parse", "HEAD"]).trim().to_string();
        let compare = |listing: &VaultListing, key: &Identity| {
            let histories = Histories::default();
            let found = histories.compare(repo, VAULT.as_bytes(), listing, &current, key.as_ref());
            histories.flush();
            found.map(|found| (found.same, found.named.into_iter().collect::<BTreeSet<_>>()))
        };
        let histories = Histories::default();
        let mut listing = histories
            .vault_history(repo, &head, &[VAULT.into()])
            .unwrap();
        histories.flush();
        let repeated = crate::vault::version(versions[0].as_bytes()).unwrap();
        let same = vec![vec![current.version, repeated]];
        let roster = NamedRoster {
            digest: both.digest().unwrap(),
            signer: alice.sign_pubkey(),
            pq_signer: None,
        };
        let [first, second] = versions
            .each_ref()
            .map(|armored| crate::vault::version(armored.as_bytes()).unwrap());
        // The file they are compared with is among them: what is kept also answers for another one.
        let named = [current.version, first, second].map(|version| (version, roster.clone()));
        let named = BTreeSet::from(named);
        let found = (same, named);
        assert_eq!(compare(&listing, &alice).unwrap(), found);

        // A vault that was only in the tree is not in the history when another one takes its place.
        let restored =
            crate::vault::open_committed(versions[1].as_bytes(), alice.as_ref()).unwrap();
        let histories = Histories::default();
        let answer = histories.compare(repo, VAULT.as_bytes(), &listing, &restored, alice.as_ref());
        let versions: BTreeSet<_> = answer.unwrap().named.into_iter().map(|(v, _)| v).collect();
        assert_eq!(versions, BTreeSet::from([first, second]));

        // A later process with the same key opens no file again: git has no such blobs. Another
        // key opens them.
        for blob in listing.files.values_mut() {
            *blob = "0".repeat(40);
        }
        assert_eq!(compare(&listing, &alice).unwrap(), found);
        assert!(compare(&listing, &bob).is_err());

        let record = std::fs::read_to_string(repo.join(".git/bitfort/history")).unwrap();
        assert!(record.contains(&hex::encode(current.version)));
        assert!(!record.contains(&hex::encode(current.payload)));
    }

    /// What was compared is kept when the history is read again for a new commit.
    #[test]
    fn a_new_commit_keeps_what_was_compared() {
        let spec = |vault| Spec {
            first: 0,
            second: None,
            files: [vault, 8, 8, 8],
            time: 0,
        };
        let (dir, ids) = build(&[spec(9), spec(10)]);
        let (repo, paths) = (dir.path(), [VAULT.into()]);
        let histories = Histories::default();
        histories.vault_history(repo, &ids[0], &paths).unwrap();
        histories.with(repo, |kept| {
            kept.saved.vault_histories[0].opened = Some(Compared {
                key: "k".into(),
                files: BTreeSet::new(),
                same: Vec::new(),
                named: Vec::new(),
            });
        });
        histories.vault_history(repo, &ids[1], &paths).unwrap();
        histories.with(repo, |kept| {
            let [vault] = &kept.saved.vault_histories[..] else {
                panic!("one listing for one vault");
            };
            assert_eq!(vault.head, ids[1]);
            assert_eq!(vault.opened.as_ref().unwrap().key, "k");
        });
    }

    /// `first_projects` was kept by a rule that did not follow a move to a `config.toml` that names
    /// no project, so what it holds is not read.
    #[test]
    fn first_projects_kept_by_the_earlier_rule_are_not_used() {
        let record = r#"{"format":2,"shallow":"","grafts":"","signed":null,"blobs":{"id":"Yg=="},
            "first_projects":[{"head":"h","paths":[[97]],"own":[0],"first":[]}]}"#;
        let saved: Saved = serde_json::from_str(record).unwrap();
        assert_eq!(saved.format, FORMAT);
        assert_eq!(saved.blobs.len(), 1);
        assert!(saved.began_as.is_empty());
    }

    #[test]
    fn a_vault_history_kept_for_one_path_or_commit_does_not_answer_for_another() {
        let spec = |vault, copy| Spec {
            first: 0,
            second: None,
            files: [vault, 8, copy, 8],
            time: 0,
        };
        // Both files are written; then only the copy changes.
        let (dir, ids) = build(&[spec(9, 9), spec(0, 10)]);
        let repo = dir.path();
        let histories = Histories::default();
        let commits = |head: &String, path: &str| {
            histories
                .vault_history(repo, head, &[path.into()])
                .unwrap()
                .revisions
                .into_iter()
                .map(|revision| revision.commit)
                .collect::<BTreeSet<_>>()
        };
        let first = BTreeSet::from([ids[0].clone()]);
        let both = ids.iter().cloned().collect();
        assert_eq!(commits(&ids[0], VAULT), first);
        assert_eq!(commits(&ids[0], PATHS[2]), first);
        // The vault's listing is used again, and is kept under the new commit from here on.
        assert_eq!(commits(&ids[1], VAULT), first);
        assert_eq!(commits(&ids[1], PATHS[2]), both);
        histories.flush();
        let kept = Store::open(repo).unwrap().load().vault_histories;
        let kept: BTreeSet<(&[u8], &String)> = kept
            .iter()
            .map(|vault| (vault.paths[0].as_slice(), &vault.head))
            .collect();
        let expected = [VAULT, PATHS[2]].map(|path| (path.as_bytes(), &ids[1]));
        assert_eq!(kept, BTreeSet::from(expected));
    }

    #[test]
    fn the_paths_a_vault_was_read_at_are_found_by_its_own_path() {
        let (dir, ids) = build_one([9, 8, 9, 8]);
        let repo = dir.path();
        let histories = Histories::default();
        let paths: [Vec<u8>; 2] = [VAULT.into(), PATHS[2].into()];
        histories.vault_history(repo, &ids[0], &paths).unwrap();
        let read_at = |path: &str| histories.vault_paths(repo, path.as_bytes());
        assert_eq!(read_at(VAULT), Some(paths.to_vec()));
        assert_eq!(read_at(PATHS[2]), None);
    }

    #[test]
    fn first_projects_kept_for_one_path_or_commit_do_not_answer_for_another() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        run_git(repo, &["init", "-q", "-b", "main"]);
        let project = |id: &str| ProjectKey {
            anchor: "anchor".into(),
            project_id: id.into(),
        };
        // A commit with no parent that holds a project at `a` and another at `b`.
        let commit = |a: &str, b: &str| {
            for (path, id) in [("a", a), ("b", b)] {
                std::fs::write(repo.join(path), toml::to_string(&project(id)).unwrap()).unwrap();
            }
            run_git(repo, &["add", "a", "b"]);
            let tree = run_git(repo, &["write-tree"]);
            run_git(
                repo,
                &[
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@example.com",
                    "commit-tree",
                    "-m",
                    "c",
                    tree.trim(),
                ],
            )
            .trim()
            .to_string()
        };
        let (one, other) = (commit("1", "2"), commit("3", "4"));
        let histories = Histories::default();
        for (head, paths, own, id) in [
            (&one, vec!["a"], 0, "1"),
            (&one, vec!["b"], 0, "2"),
            (&one, vec!["b", "a"], 0, "2"),
            (&one, vec!["b", "a"], 1, "1"),
            (&other, vec!["b", "a"], 1, "3"),
        ] {
            let read_at = paths.iter().map(|path| path.as_bytes().to_vec()).collect();
            let first = histories
                .first_projects(repo, head, read_at, vec![own])
                .unwrap();
            assert_eq!(first, BTreeSet::from([project(id)]), "{paths:?}, {own}");
        }
        // One entry for each file, the last one read.
        histories.flush();
        let kept = Store::open(repo).unwrap().load().began_as;
        let kept: Vec<_> = kept.iter().map(|k| (&k.paths[0][..], &k.head)).collect();
        assert_eq!(kept, [(&b"a"[..], &one), (&b"b"[..], &other)]);
    }

    #[test]
    fn a_vault_history_is_the_history_of_the_commit_it_is_kept_under() {
        // Found in review: the walk read HEAD while the listing was kept under the commit HEAD
        // named before, so a checkout during a long walk kept one commit's listing under
        // another's, and a later run missed a replay. The walk starts from that commit.
        let spec = |first, vault| Spec {
            first,
            second: None,
            files: [vault, 8, 8, 8],
            time: 0,
        };
        let (dir, ids) = build(&[spec(0, 9), spec(0, 10), spec(1, 11)]);
        let repo = dir.path();
        let (kept_under, elsewhere) = (&ids[1], &ids[2]);
        point(repo, elsewhere, elsewhere);
        let listing = |history: VaultListing| {
            history
                .revisions
                .into_iter()
                .map(|revision| revision.commit)
                .collect::<BTreeSet<_>>()
        };
        let kept = Histories::default()
            .vault_history(repo, kept_under, &[VAULT.into()])
            .unwrap();
        let own =
            VaultListing::read(repo, &[VAULT.into()], std::slice::from_ref(kept_under)).unwrap();
        assert_eq!(listing(kept), listing(own));
    }

    #[test]
    fn a_record_larger_than_the_limit_is_not_written() {
        // Found in review: a pushed commit with 200,000 files at paths the walk reads made a
        // record of 50 MB, parsed on every command. Such a history is walked as before instead.
        let (dir, _) = build_one([8, 9, 8, 8]);
        let store = Store::open(dir.path()).unwrap();
        let mut saved = Saved::empty(&store.shallow, &store.grafts);
        saved.blobs.insert("id".into(), "x".repeat(MAX_RECORD));
        store.save(&saved);
        assert!(!store.file.exists());
        saved.blobs.clear();
        store.save(&saved);
        assert!(store.file.exists());
    }

    #[test]
    fn a_walk_is_not_kept_when_the_history_was_cut_during_it() {
        // Found in review: the named of `shallow` and `info/grafts` were read when the record
        // was, so a `git fetch --depth` during a walk kept the walk under the other key.
        let specs: Vec<Spec> = (0..3)
            .map(|i| Spec {
                first: 0,
                second: None,
                files: [8, 9 + i % 3, 8, 8],
                time: u32::from(i),
            })
            .collect();
        let (dir, ids) = build(&specs);
        let repo = dir.path();
        point(repo, &ids[2], &ids[2]);
        let tips = git::history_tips(repo).unwrap();
        let histories = Histories::default();
        histories
            .signed_files(repo, &tips, PATTERN, |_| true)
            .unwrap();
        std::fs::write(repo.join(".git/shallow"), format!("{}\n", ids[1])).unwrap();
        histories.flush();
        assert!(!Store::open(repo).unwrap().file.exists());
    }

    /// A record written by a build that cannot read one of the rosters serves the build that can:
    /// it holds the text of each one.
    #[test]
    fn a_roster_of_an_unknown_schema_in_a_chain_is_kept_as_it_is() {
        let id = Identity::generate().unwrap();
        let mut roster = Roster::new_v1("p", "dev", Vec::new());
        roster.sign(&id, "ada").unwrap();
        let newer = crate::committed::tests::newer(&roster, &id);
        let chain = serde_json::json!({ "schema_version": 1, "rosters": [&roster, &newer] });
        let (dir, _) = build_one([8, 8, 8, 8]);
        let repo = dir.path();
        std::fs::write(repo.join("blob"), chain.to_string()).unwrap();
        let ids = [run_git(repo, &["hash-object", "-w", "blob"])
            .trim()
            .to_string()];
        let histories = Histories::default();
        let read = histories.chain_links(repo, &ids).unwrap();
        let schemas: Vec<bool> = read.chains[0]
            .iter()
            .map(|key| matches!(read.rosters[key], Committed::Newer(_)))
            .collect();
        assert_eq!(schemas, [false, true]);
        let written = [("c".into(), PATHS[1].into(), ids[0].clone())];
        histories.with(repo, |kept| {
            kept.saved.signed_walk = Some(encode_signed(PATTERN, &[], &written));
        });
        histories.flush();
        let saved = Store::open(repo).unwrap().load();
        let newer = newer.to_string();
        assert!(saved.chained.values().any(|json| *json == newer));
    }

    #[test]
    fn each_roster_of_the_chains_is_kept_once() {
        let id = Identity::generate().unwrap();
        let mut rosters = vec![Roster::new_v1("p", "dev", Vec::new())];
        rosters[0].sign(&id, "ada").unwrap();
        for _ in 0..2 {
            let mut next = rosters.last().unwrap().amend().unwrap();
            next.sign(&id, "ada").unwrap();
            rosters.push(next);
        }
        let chain = |rosters: &[Roster]| {
            let mut chain = Chain::new();
            chain.rosters.extend_from_slice(rosters);
            serde_json::to_string(&chain).unwrap()
        };
        let (dir, _) = build_one([8, 8, 8, 8]);
        let repo = dir.path();
        let path = repo.join("blob");
        let blobs = [
            chain(&rosters[..2]),
            chain(&rosters),
            "no chain".to_string(),
        ];
        let ids = blobs.map(|text| {
            std::fs::write(&path, text).unwrap();
            let id = run_git(repo, &["hash-object", "-w", "blob"]);
            id.trim().to_string()
        });
        let walk = |ids: &[String]| {
            let written: Vec<Written> = ids
                .iter()
                .map(|id| ("c".into(), PATHS[1].into(), id.clone()))
                .collect();
            let histories = Histories::default();
            histories.with(repo, |kept| {
                kept.saved.signed_walk = Some(encode_signed(PATTERN, &[], &written));
                // As a record of 0.3.1 holds it.
                kept.saved.blobs.insert(ids[0].clone(), String::new());
                kept.changed = true;
            });
            histories
        };
        for _ in 0..2 {
            // The second time from the record on disk.
            let histories = walk(&ids);
            let read = histories.chain_links(repo, &ids).unwrap();
            histories.flush();
            assert_eq!(read.rosters.len(), 3);
            let versions: Vec<Vec<u64>> = read
                .chains
                .iter()
                .map(|keys| keys.iter().map(|key| read.rosters[key].version()).collect())
                .collect();
            assert_eq!(versions, [vec![1, 2], vec![1, 2, 3], vec![]]);
            let saved = Store::open(repo).unwrap().load();
            assert_eq!((saved.chain_rosters.len(), saved.chained.len()), (2, 3));
            assert!(saved.blobs.is_empty());
        }
        // What no chain of the walk holds any more is not kept.
        for (ids, kept) in [(&ids[..1], (1, 2)), (&ids[2..], (0, 0))] {
            walk(ids).flush();
            let saved = Store::open(repo).unwrap().load();
            assert_eq!((saved.chain_rosters.len(), saved.chained.len()), kept);
        }
    }

    #[test]
    fn a_blob_no_walk_names_is_not_kept() {
        // Found in review: blobs read for a walk that later moved on were kept for good, and could
        // fill the record up to its limit.
        let (dir, ids) = build_one([8, 9, 8, 10]);
        let repo = dir.path();
        point(repo, &ids[0], &ids[0]);
        let tips = git::history_tips(repo).unwrap();
        let histories = Histories::default();
        let roster = histories
            .signed_files(repo, &tips, PATTERN, |_| true)
            .unwrap()[0]
            .2
            .clone();
        let other = run_git(repo, &["rev-parse", &format!("{}:{}", ids[0], PATHS[3])]);
        histories
            .blobs(repo, &[roster.clone(), other.trim().to_string()])
            .unwrap();
        histories.flush();
        let kept = Store::open(repo).unwrap().load().blobs;
        assert_eq!(kept.keys().collect::<Vec<_>>(), [&roster]);
    }

    #[test]
    fn a_damaged_store_is_read_as_empty() {
        let specs: Vec<Spec> = (0..4)
            .map(|i| Spec {
                first: 0,
                second: None,
                files: [8, 9 + i % 3, 8, 8],
                time: u32::from(i),
            })
            .collect();
        let (dir, ids) = build(&specs);
        let repo = dir.path();
        point(repo, &ids[3], &ids[3]);
        let tips = git::history_tips(repo).unwrap();
        let full = as_set(git::committed_files(repo, &tips, PATTERN).unwrap());
        assert_eq!(as_set(signed_files(repo, &tips)), full);

        // An edit that drops a file leaves the record's digest wrong: it is not read.
        let store = Store::open(repo).unwrap();
        let kept = std::fs::read_to_string(&store.file).unwrap();
        let (digest, body) = kept.split_once('\n').unwrap();
        let mut saved: Saved = serde_json::from_str(body).unwrap();
        saved.signed_walk.as_mut().unwrap().written.clear();
        let edited = format!("{digest}\n{}", serde_json::to_string(&saved).unwrap());
        std::fs::write(&store.file, edited).unwrap();
        assert_eq!(as_set(signed_files(repo, &tips)), full);
    }

    #[test]
    fn a_store_kept_before_the_history_was_cut_is_not_read() {
        // A shallow boundary changes which commits git reads as history: the record was made for
        // the whole history, and is not read for the cut one.
        let specs: Vec<Spec> = (0..4)
            .map(|i| Spec {
                first: 0,
                second: None,
                files: [8, 9 + i % 3, 8, 8],
                time: u32::from(i),
            })
            .collect();
        let (dir, ids) = build(&specs);
        let repo = dir.path();
        point(repo, &ids[3], &ids[3]);
        let tips = git::history_tips(repo).unwrap();
        signed_files(repo, &tips);
        std::fs::write(repo.join(".git/shallow"), format!("{}\n", ids[2])).unwrap();
        let cut = as_set(git::committed_files(repo, &tips, PATTERN).unwrap());
        assert_eq!(cut.len(), 2, "the cut history holds two versions");
        assert_eq!(as_set(signed_files(repo, &tips)), cut);
    }

    #[test]
    fn nothing_is_kept_when_the_shallow_file_cannot_be_read() {
        // Which commits git reads as history is then not known, so a record would have no key.
        let (dir, _) = build_one([8, 9, 8, 8]);
        assert!(Store::open(dir.path()).is_some());
        // A folder, which fails to read for every user, root included.
        std::fs::create_dir(dir.path().join(".git/shallow")).unwrap();
        assert!(Store::open(dir.path()).is_none());
    }

    #[test]
    fn a_walk_kept_for_another_pattern_is_not_used() {
        let (dir, ids) = build_one([8, 9, 8, 10]);
        let repo = dir.path();
        let histories = Histories::default();
        for (pattern, path) in [(PATTERN, PATHS[1]), (PATHS[3], PATHS[3])] {
            let files = histories
                .signed_files(repo, &ids, pattern, |_| true)
                .unwrap();
            let paths: Vec<&[u8]> = files.iter().map(|(_, path, _)| path.as_slice()).collect();
            assert_eq!(paths, [path.as_bytes()]);
        }
    }

    #[test]
    fn a_git_directory_that_cannot_be_written_is_walked_every_time() {
        use std::os::unix::fs::PermissionsExt as _;
        let specs: Vec<Spec> = (0..3)
            .map(|i| Spec {
                first: 0,
                second: None,
                files: [8, 9 + i % 3, 8, 8],
                time: u32::from(i),
            })
            .collect();
        let (dir, ids) = build(&specs);
        let repo = dir.path();
        point(repo, &ids[2], &ids[2]);
        let tips = git::history_tips(repo).unwrap();
        let git_dir = repo.join(".git");
        std::fs::set_permissions(&git_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let found = signed_files(repo, &tips);
        std::fs::set_permissions(&git_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            as_set(found),
            as_set(git::committed_files(repo, &tips, PATTERN).unwrap())
        );
        assert!(!git_dir.join("bitfort").exists());
    }
}
