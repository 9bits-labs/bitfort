//! The encrypted secret store. A [`Vault`] is a set of key/value secrets for one
//! environment, serialized as JCS-canonical JSON and encrypted with `age` to every
//! member's recipient, then ASCII-armored so Git renders text diffs. See docs/SPEC.md §4.4.
//!
//! **The payload is signed, and the signature lives inside the ciphertext.** Encryption
//! alone authenticates nothing here: every `enc_pubkey` in `keys.json` is public and
//! committed, so anyone with repo write access can encrypt a file to the whole roster and
//! overwrite `vault.enc` with it. Without a signature that forgery decrypts cleanly and
//! `run` injects the attacker's values (`LD_PRELOAD`, `NODE_OPTIONS`, ...) into the child.
//! [`Vault::decrypt`] therefore verifies the payload signature against the verified roster
//! and refuses a vault no member of that roster wrote.
//!
//! Sign-then-encrypt, in one payload rather than a sibling file: a vault without a
//! signature is not representable on disk, so the format fails closed by construction. The
//! file stays a plain `age` document, so `age -d -i <key> vault.enc` remains the break-glass
//! path.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::chain::Chain;
use crate::error::{Error, Result};
use crate::identity::{DecryptionKey, Identity};
use crate::roster::{both_by, display_name, one_by, present, Kind, Roster, Signature, DUAL_SCHEMA};

/// Current on-disk payload schema. A payload has two signatures from version 3 on, and that version
/// exactly when its roster does ([`Roster::has_two_signatures`]). A payload of version 1, which bitfort wrote before 0.4.0, holds
/// no `roster_digest`; it is still read, under the rule of docs/SPEC.md §4.6.
pub const SCHEMA_VERSION: u32 = 3;

/// Domain-separation tag prepended to the JCS bytes before signing, so a vault signature
/// can never be confused with a signature over a roster or any other BitFort payload.
const SIGNING_DOMAIN: &[u8] = b"bitfort-vault-v1\n";

/// Values larger than this (bytes) are flagged by callers; oversized env vars can
/// exceed the OS `ARG_MAX`/env limits when spawning the child (docs/SPEC.md §4.4).
pub const VALUE_SIZE_WARN: usize = 512 * 1024;

/// Variable names that decide what a process *runs* rather than what it reads, matched
/// exactly.
const PROCESS_CONTROL_NAMES: &[&str] = &["PATH", "NODE_OPTIONS", "PYTHONPATH", "PERL5LIB"];

/// The same, matched as a prefix: the dynamic loaders (`LD_PRELOAD`, `LD_AUDIT`,
/// `DYLD_INSERT_LIBRARIES`, ...), git's configuration (`GIT_CONFIG_*` reaches
/// `core.hooksPath`, which runs a planted hook), and bitfort's own identity source.
const PROCESS_CONTROL_PREFIXES: &[&str] = &["LD_", "DYLD_", "GIT_", "BITFORT_"];

/// Whether `key` names a variable that controls how a process runs: the loader, the
/// interpreter's option and module paths, program resolution itself, git's configuration, or
/// bitfort's identity source.
///
/// A vault is authenticated but not trusted this far. Its signature says a roster member
/// wrote the file; it does not say that any member may execute code on every teammate's
/// machine the next time they run `bitfort run`. `set` and `import` refuse to store these
/// names and `run` refuses to inject one, which bounds what a compromised member gains -
/// something a signature alone does not do (docs/SPEC.md §7).
///
/// This is a bound, not a sandbox: an interpreter has other hooks, and a child that reads a
/// secret and passes it on is outside anyone's reach. The list names the variables that turn
/// a secret store into remote code execution.
pub fn is_process_control_key(key: &str) -> bool {
    PROCESS_CONTROL_NAMES.contains(&key)
        || PROCESS_CONTROL_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

/// Who wrote a decrypted payload, against which roster, and when. Read off the verified
/// signature, so every field is authenticated: `signer` is the name that key carries in the
/// roster, not the display name the payload claims (which sits outside the signed bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    pub signer: String,
    /// What holds that key, from the same roster.
    pub kind: Kind,
    pub sign_pubkey: String,
    pub roster_version: u64,
    pub written_at: String,
    /// Whether the roster it was written for has two signatures, and so has the payload.
    pub(crate) two_signatures: bool,
}

/// How a vault's `roster_version` stands against the roster on disk.
///
/// The two files are written atomically but not together, so an interrupted membership
/// change leaves them one version apart - and the two directions mean opposite things. This
/// is the single definition every front end compares against; the response to each case is
/// a policy decision the caller makes (docs/SPEC.md §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drift {
    /// The vault was written for exactly this roster.
    Current,
    /// Older than the roster: it predates a membership change, so it can hold values a
    /// removed member knows. Only a deliberate re-sign (`rotate`) should accept it.
    Behind { vault: u64, roster: u64 },
    /// Newer than the roster: `keys.json` is not the newest roster this vault has seen, so it
    /// was rolled back, checked out at an older revision, or substituted. No write path
    /// produces this state - an amendment publishes the roster before the vault - so it is
    /// read as a mismatch to repair, not as a step that did not finish. Safe to read; never
    /// safe to re-encrypt through the older roster, which may still list a member the newer
    /// one removed.
    Ahead { vault: u64, roster: u64 },
}

/// The decrypted contents of a `vault.enc`. The secrets are a `BTreeMap` so serialization
/// order is deterministic and diffs stay stable.
///
/// The map is private and every way into it validates the name (see [`Vault::set`]). Front
/// ends render these names into shell and dotenv text, so a name that is not an environment
/// variable name is a command in disguise (finding 1.3); one chokepoint here is what stops a
/// second front end, or a merge that unions two decrypted maps, from re-deriving the rule and
/// getting it wrong.
#[derive(Clone, PartialEq, Eq)]
pub struct Vault {
    pub env: String,
    vars: Secrets,
    provenance: Option<Provenance>,
    /// Process-control names this vault already carried when it was decrypted.
    ///
    /// `decrypt` accepts such a name on purpose, so `list` and `status` can show the user what
    /// to remove (invariant 6). Removing it means writing the vault back, and the write guard
    /// refuses a process-control name - so with two of them present, every `unset` was refused
    /// because of the *other* one and the vault could never be repaired. Recording what was
    /// already there lets the guard refuse only names a write would *add*.
    admitted: BTreeSet<String>,
    /// What identifies the file this vault was decrypted from. `None` for one built in memory.
    file: Option<VaultFile>,
    /// The latest date of the vaults this one was made from ([`Vault::date_after`]), empty when
    /// it was made from none.
    written_after: String,
}

/// What a check of git history compares the file a vault was decrypted from by.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct VaultFile {
    /// Its [`version`].
    pub version: [u8; 32],
    /// The [`Document::payload_id`] of what it holds.
    pub payload: [u8; 32],
    /// The roster it was written for, where the payload names one by digest
    /// ([`Document::names_roster_by_digest`]) and its signature verifies.
    pub named_roster: Option<NamedRoster>,
}

/// What a signed payload says of its roster. Whether that is a roster of this environment, and the
/// signer one of its members, is for the caller to check: anyone can encrypt a payload to a roster
/// and sign it with a new key, or commit the vault of another environment.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct NamedRoster {
    pub digest: String,
    /// The Ed25519 public key that signed the payload.
    pub signer: String,
    /// The post-quantum key that signed it too, from schema 3 on.
    pub pq_signer: Option<String>,
}

/// Names only. A derived `Debug` puts every secret into whatever prints it - a panic
/// message, a log line, a `dbg!` left behind - which invariant 6 forbids.
impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("env", &self.env)
            .field("vars", &self.vars.keys().collect::<Vec<_>>())
            .field("provenance", &self.provenance)
            .finish()
    }
}

/// A vault's secrets, with each value wiped when the map drops (invariant 6). The wipe lives
/// on the map, not on [`Vault`], so it also covers a payload that `decrypt` refuses, a map
/// that `with_vars` refuses, and every clone. Serialized as the bare map.
///
/// There is no `DerefMut`, so a change goes through [`Secrets::insert`] or [`Secrets::remove`],
/// which wipe the value they displace. Reach into `.0` only in these methods and in `Drop`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Secrets(BTreeMap<String, String>);

impl Secrets {
    /// Insert `value` under `key`, wiping the value it replaces.
    fn insert(&mut self, key: String, value: String) {
        if let Some(mut old) = self.0.insert(key, value) {
            old.zeroize();
        }
    }

    /// Remove `key`, wiping its value.
    fn remove(&mut self, key: &str) {
        if let Some(mut old) = self.0.remove(key) {
            old.zeroize();
        }
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
        }
    }
}

impl std::ops::Deref for Secrets {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// The on-disk payload: everything in [`Vault`] plus the context it is bound to and the
/// signature over all of it. Private, and the only serialized form, so no code path can
/// write a vault that carries no signature.
///
/// The borrowed fields are what let `encrypt` serialize a vault without copying every secret
/// into a second plaintext buffer; `decrypt` deserializes them as owned.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document<'a> {
    schema_version: u32,
    project_id: Cow<'a, str>,
    env: Cow<'a, str>,
    roster_version: u64,
    /// The [`Roster::digest`] of the roster the payload was written for. `None` only in a payload
    /// of schema 1.
    #[serde(default)]
    roster_digest: Option<Cow<'a, str>>,
    vars: Cow<'a, Secrets>,
    written_at: Cow<'a, str>,
    /// The one signature of a payload before schema 3, which has none of the next field. `None`
    /// also in a payload that is not signed yet.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    signature: Option<Signature>,
    /// The Ed25519 signature and the SLH-DSA one, from schema 3 on.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    signatures: Option<[Signature; 2]>,
}

/// The subset of the payload that is signed: everything except the signatures. Serialized via
/// JCS, so the field order here is irrelevant.
///
/// `project_id` and `env` bind the payload to one environment of one project, which is what
/// stops a vault being replayed across either. `roster_version` names the roster it was
/// encrypted to, so a reader can see a vault and a roster that have drifted apart.
/// `roster_digest` tells that roster from another one of the same version: two branches can each
/// hold one, and a vault copied between them passed every other check.
#[derive(Serialize)]
struct SigningView<'a> {
    #[serde(flatten)]
    fields: SigningViewV1<'a>,
    roster_digest: Option<&'a str>,
}

/// What is signed in a payload of schema 1.
#[derive(Serialize)]
struct SigningViewV1<'a> {
    schema_version: u32,
    project_id: &'a str,
    env: &'a str,
    roster_version: u64,
    vars: &'a BTreeMap<String, String>,
    written_at: &'a str,
}

impl Document<'_> {
    /// Whether the payload is of a schema that names its roster by digest. The schema version is
    /// signed, so which of the two signing views applies cannot be changed.
    fn names_roster_by_digest(&self) -> bool {
        self.schema_version >= 2
    }

    /// This document's signing bytes, built one way whether they are about to be signed or about
    /// to be verified. The signatures are not in them - which is also why a document may be signed
    /// after it is built, from exactly the fields that get written.
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let fields = SigningViewV1 {
            schema_version: self.schema_version,
            project_id: &self.project_id,
            env: &self.env,
            roster_version: self.roster_version,
            vars: &self.vars,
            written_at: &self.written_at,
        };
        if !self.names_roster_by_digest() {
            return crate::roster::signing_bytes(SIGNING_DOMAIN, &fields);
        }
        let view = SigningView {
            fields,
            roster_digest: self.roster_digest.as_deref(),
        };
        crate::roster::signing_bytes(SIGNING_DOMAIN, &view)
    }

    /// The signatures, in the form of the schema: one, or two from schema 3 on.
    fn signatures(&self) -> Result<&[Signature]> {
        match (&self.signature, &self.signatures) {
            (Some(one), None) if self.schema_version < DUAL_SCHEMA => Ok(std::slice::from_ref(one)),
            (None, Some(two)) if self.schema_version >= DUAL_SCHEMA => Ok(two),
            _ => Err(Error::VaultOrigin(format!(
                "the vault does not have the signatures of its schema v{}",
                self.schema_version
            ))),
        }
    }

    /// Sign this document as `identity`, in the form of its schema.
    fn sign(&mut self, identity: &Identity, signer: impl Into<String>) -> Result<()> {
        let bytes = Zeroizing::new(self.signing_bytes()?);
        if self.schema_version >= DUAL_SCHEMA {
            self.signatures = Some(Signature::create_both(identity, signer, &bytes));
        } else {
            self.signature = Some(Signature::create(identity, signer, &bytes));
        }
        Ok(())
    }

    /// The hash of the signed content (`signing_bytes`), the signing key and the bytes of the
    /// signature, which two files share only when they hold the same signed payload. `None` when
    /// the signature does not have its length. It tells whoever holds it whether a guess of a value
    /// is right, so it stays in memory.
    ///
    /// With two signatures, the SLH-DSA one alone counts. Whoever forges Ed25519 can sign an old
    /// payload again, and with those bytes here it would pass for one that was never replaced.
    fn payload_id(&self, signing_bytes: &[u8]) -> Option<[u8; 32]> {
        let signature = self.signatures().ok()?.last()?;
        let mut hasher = Sha256::new();
        hasher.update(signature.bytes()?);
        hasher.update(Sha256::digest(signature.sign_pubkey.as_bytes()));
        hasher.update(signing_bytes);
        Some(hasher.finalize().into())
    }

    /// The [`VaultFile`] of `armored`, the file this document was read from.
    fn file(&self, armored: &[u8], signing_bytes: &[u8]) -> Option<VaultFile> {
        let signatures = self.signatures().ok()?;
        Some(VaultFile {
            version: version(armored)?,
            payload: self.payload_id(signing_bytes)?,
            named_roster: self
                .roster_digest
                .as_deref()
                .filter(|_| {
                    self.names_roster_by_digest()
                        && signatures.iter().all(|s| s.verifies(signing_bytes))
                })
                .map(|digest| NamedRoster {
                    digest: digest.to_string(),
                    signer: signatures[0].sign_pubkey.clone(),
                    pq_signer: signatures.get(1).map(|s| s.sign_pubkey.clone()),
                }),
        })
    }
}

/// A committed vault that `key` opens, for comparing it with others. `None` for a file `key` does
/// not open, or one that holds no payload.
///
/// The payload is not authenticated here. A [`VaultFile::payload`] is only compared with another:
/// one equal to that of a vault [`Vault::decrypt`] accepted holds the same content under the same
/// signature, so it was verified there.
pub(crate) fn open_committed(armored: &[u8], key: &DecryptionKey) -> Option<VaultFile> {
    let plaintext = armor_decrypt(std::str::from_utf8(armored).ok()?, key).ok()?;
    let document: Document = serde_json::from_slice(&plaintext).ok()?;
    document.file(armored, &Zeroizing::new(document.signing_bytes().ok()?))
}

/// What identifies a version of a vault: the hash of the age file inside the armor. The parser
/// also accepts CRLF line endings, white space after the end line and a missing final newline,
/// so one file can be held in many texts, and a committed `.gitattributes` can make git store
/// a file converted, under a blob id no other commit holds. Only someone with the file key can
/// change the age file inside, so it identifies the vault however its text is spelled.
///
/// `None` for text that is not armor around an age file: the reader passes such text through
/// as a binary file, and a file git stores converted would otherwise pass for a new version.
pub fn version(armored: &[u8]) -> Option<[u8; 32]> {
    if !armored
        .trim_ascii_start()
        .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        return None;
    }
    const MAGIC: &[u8] = b"age-encryption.org/v1\n";
    let mut reader = ArmoredReader::new(armored);
    let mut start = [0u8; MAGIC.len()];
    reader.read_exact(&mut start).ok()?;
    if start != MAGIC {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(start);
    std::io::copy(&mut reader, &mut hasher).ok()?;
    Some(hasher.finalize().into())
}

/// Encrypt `plaintext` to `recipients` as an ASCII-armored `age` document.
fn armor_encrypt<R: age::Recipient>(plaintext: &[u8], recipients: &[R]) -> Result<String> {
    if recipients.is_empty() {
        return Err(Error::Encrypt("no recipients".into()));
    }
    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
            .map_err(Error::encrypt)?;

    let mut armored =
        ArmoredWriter::wrap_output(Vec::new(), Format::AsciiArmor).map_err(Error::encrypt)?;
    let mut writer = encryptor
        .wrap_output(&mut armored)
        .map_err(Error::encrypt)?;
    writer.write_all(plaintext).map_err(Error::encrypt)?;
    writer.finish().map_err(Error::encrypt)?;
    let out = armored.finish().map_err(Error::encrypt)?;

    String::from_utf8(out).map_err(Error::encrypt)
}

/// Decrypt an armored `age` document with `identity`, returning its plaintext bytes.
///
/// The buffer is wrapped so it is zeroized when the caller drops it: it holds every secret
/// in the environment, and leaving it in freed heap is how a canary from a decrypted vault
/// turned up in a core dump of the parent (invariant 6).
fn armor_decrypt(armored: &str, key: &DecryptionKey) -> Result<Zeroizing<Vec<u8>>> {
    let reader = ArmoredReader::new(armored.as_bytes());
    // Buffered: `Decryptor::new` parses the whole header again after each byte it reads, and a
    // post-quantum stanza is about 1.5 KB, so a vault for 50 members took over a second to open
    // in a release build. `new_buffered` parses again only after each line. clippy.toml
    // refuses `Decryptor::new`.
    let decryptor = age::Decryptor::new_buffered(reader).map_err(Error::decrypt)?;
    let mut stream = decryptor
        .decrypt(std::iter::once(key.age_identity() as &dyn age::Identity))
        // "You hold no seat here" and "this file is damaged" have different fixes, so they
        // get different errors rather than one opaque decryption failure.
        .map_err(|e| match e {
            age::DecryptError::NoMatchingKeys => Error::NotARecipient,
            other => Error::decrypt(other),
        })?;

    // Sized up front: `read_to_end` on an empty `Vec` grows by doubling, and every
    // intermediate buffer it abandons keeps a copy of the plaintext in freed heap that
    // `Zeroizing` never sees. The armored form is base64 plus headers, so it is always the
    // larger of the two and one allocation covers the read.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(armored.len()));
    stream.read_to_end(&mut plaintext).map_err(Error::decrypt)?;
    Ok(plaintext)
}

/// How many keys an armored `age` document was encrypted to.
///
/// The header is plain ASCII: one `-> <type> <args>` stanza per recipient, then a `--- <mac>`
/// line the binary body follows. Counting those stanzas is the only thing the file says about
/// its audience - an `mlkem768x25519` stanza carries an encapsulated key, not the recipient's
/// public key, so *which* keys can open it is not recoverable, and `age` exposes no API for
/// either.
///
/// Every stanza counts except the "grease": a randomly tagged decoy every age header carries
/// to keep parsers from ossifying, whose tag always ends in `-grease`. Counting only
/// `mlkem768x25519` would miss the attack this exists to catch, because `age` ignores a stanza
/// type it does not know rather than refusing the file - so a member could add an `X25519` or
/// `ssh-ed25519` recipient, keep the post-quantum count right, and hand the vault to somebody
/// with no seat. This binary has no code for X25519-only keys, so its `age` skips an `X25519`
/// stanza too; another age implementation opens it. No usable type ends in `-grease`, so
/// nothing readable can hide behind that suffix.
fn recipient_count(armored: &str) -> Result<usize> {
    use std::io::BufRead;

    let mut reader = std::io::BufReader::new(ArmoredReader::new(armored.as_bytes()));
    let mut line = String::new();
    let mut count = 0usize;
    loop {
        line.clear();
        // Stops at the MAC line, so this never reads into the binary body. Stanza bodies are
        // base64, so no body line can be read as a stanza header.
        if reader.read_line(&mut line).map_err(Error::decrypt)? == 0 {
            return Err(Error::Decrypt("truncated age header".into()));
        }
        if line.starts_with("---") {
            return Ok(count);
        }
        if let Some(rest) = line.strip_prefix("-> ") {
            let tag = rest.split(' ').next().unwrap_or("").trim_end();
            if !tag.ends_with("-grease") {
                count += 1;
            }
        }
    }
}

impl Vault {
    /// A new empty vault for `env`, not yet written anywhere and so carrying no provenance.
    pub fn new(env: impl Into<String>) -> Self {
        Self {
            env: env.into(),
            vars: Secrets::default(),
            provenance: None,
            admitted: BTreeSet::new(),
            file: None,
            written_after: String::new(),
        }
    }

    /// A new vault for `env` holding `vars`, refusing the whole map if any name is not an
    /// environment variable name - the way `resolve` builds one from a merge of two decrypted
    /// vaults. Built in one step, so there is no moment where the map is in but unchecked.
    /// The map is wrapped before the checks, so a refused one is wiped here.
    pub fn with_vars(env: impl Into<String>, vars: BTreeMap<String, String>) -> Result<Self> {
        let vars = Secrets(vars);
        for (key, value) in vars.iter() {
            crate::dotenv::check_key(key)?;
            crate::dotenv::check_value(key, value)?;
        }
        Ok(Self {
            env: env.into(),
            vars,
            provenance: None,
            admitted: BTreeSet::new(),
            file: None,
            written_after: String::new(),
        })
    }

    /// Who last wrote this vault, from the verified signature. `None` for a vault built in
    /// memory that has not been through [`Vault::decrypt`].
    pub fn provenance(&self) -> Option<&Provenance> {
        self.provenance.as_ref()
    }

    /// Whether this vault was read from a payload of schema 1, which bitfort 0.3 wrote and which
    /// does not say which roster it was written for (docs/SPEC.md §4.6).
    pub fn has_old_format(&self) -> bool {
        self.file
            .as_ref()
            .is_some_and(|file| file.named_roster.is_none())
    }

    /// What identifies the file this vault was decrypted from, so a check of that file judges the
    /// bytes that were decrypted, not a second read. `None` for a vault built in memory.
    pub(crate) fn file(&self) -> Option<VaultFile> {
        self.file.clone()
    }

    /// Date this vault, when it is written, after `source`, a vault its values come from, as one
    /// that was read is dated after itself. A date has whole seconds and a signature depends only
    /// on what it signs, so two vaults with the same values and the same date are one payload:
    /// after `set` and `unset` in one second, or `rotate` of a replayed vault, the next read would
    /// find it in the history as an older version.
    pub fn date_after(&mut self, source: &Vault) {
        let own = std::mem::take(&mut self.written_after);
        self.written_after = own.max(source.written_after.clone());
    }

    /// This vault's secrets, by name.
    pub fn vars(&self) -> &BTreeMap<String, String> {
        &self.vars
    }

    /// Set (or overwrite) a secret, refusing a name that is not an environment variable name.
    ///
    /// The value is wrapped before either check, so a refused one is wiped here: a caller that
    /// moved its only copy in, as `import` does, has nothing left to wipe. An overwritten
    /// value is wiped too.
    pub fn set(&mut self, key: &str, value: impl Into<String>) -> Result<()> {
        let mut value = Zeroizing::new(value.into());
        crate::dotenv::check_key(key)?;
        crate::dotenv::check_value(key, &value)?;
        self.vars
            .insert(key.to_string(), std::mem::take(&mut *value));
        Ok(())
    }

    /// Remove a secret and wipe its value. The value is not returned: no caller needs it, and
    /// a returned copy would outlive the vault unwiped.
    pub fn unset(&mut self, key: &str) {
        self.vars.remove(key);
    }

    /// The first name here that decides how a process runs, if any.
    ///
    /// One finder behind every *read*-side use of the rule: the refusal `run` and `export`
    /// raise before turning these values into an environment, and the state `status` and
    /// `verify` report. Two would let the CI gate pass a vault the commands refuse.
    pub fn process_control_key(&self) -> Option<&String> {
        self.vars.keys().find(|k| is_process_control_key(k))
    }

    /// The first process-control name this vault did **not** already carry when it was
    /// decrypted - that is, one a write would introduce.
    ///
    /// This is the write-side rule, used by
    /// [`Project::save_vault`](crate::project::Project::save_vault). It still refuses every
    /// path that would put such a name into a vault, because a vault built in memory admits
    /// nothing; what it no longer refuses is writing back a vault that already held one, which
    /// is exactly what removing it requires.
    pub fn introduced_process_control_key(&self) -> Option<&String> {
        self.vars
            .keys()
            .find(|k| is_process_control_key(k) && !self.admitted.contains(*k))
    }

    /// Keys whose value exceeds [`VALUE_SIZE_WARN`], for the caller to warn about.
    pub fn oversized_keys(&self) -> Vec<&str> {
        self.vars
            .iter()
            .filter(|(_, v)| v.len() > VALUE_SIZE_WARN)
            .map(|(k, _)| k.as_str())
            .collect()
    }

    /// Sign the payload as `identity` and encrypt it to every member of `roster`, returning
    /// an ASCII-armored `age` document.
    ///
    /// `identity` must hold a signing key listed in `roster`: only a member may author a
    /// vault, and [`Vault::decrypt`] enforces the same rule on the way back in. The payload
    /// records the roster's `project_id`, `roster_version` and digest, binding the ciphertext to
    /// the environment and roster it was written for.
    ///
    /// Callers must verify `roster` first (see [`crate::project::Project::verify_roster`]);
    /// encrypting to an unverified roster is what sends secrets to a rogue key.
    pub fn encrypt(&self, roster: &Roster, identity: &Identity) -> Result<String> {
        if self.env != roster.env {
            return Err(Error::Encrypt(format!(
                "env mismatch: vault is for '{}', roster is for '{}'",
                self.env, roster.env
            )));
        }
        let sign_pubkey = identity.sign_pubkey();
        let member = roster.member_by_sign_pubkey(&sign_pubkey).ok_or_else(|| {
            Error::Encrypt(format!(
                "this identity is not a member of the '{}' roster; refusing to write a vault \
                 nobody in it signed",
                roster.env
            ))
        })?;
        let dual = roster.has_two_signatures();
        if dual && member.pq_pubkey() != Some(&identity.pq_pubkey()) {
            return Err(Error::Encrypt(format!(
                "the '{}' roster does not have the post-quantum key of this identity, so nobody \
                 could verify a vault that it signs; send the invite that `bitfort keygen` prints \
                 to a maintainer",
                roster.env
            )));
        }

        // Build the document first and sign it second, from its own signing view. The bytes
        // that get signed are then literally the ones that get written, rather than a second
        // copy of the same fields that a later edit could let drift (invariant 4).
        let mut document = Document {
            schema_version: if dual { DUAL_SCHEMA } else { 2 },
            project_id: Cow::Borrowed(&roster.project_id),
            env: Cow::Borrowed(&self.env),
            roster_version: roster.roster_version,
            roster_digest: Some(Cow::Owned(roster.digest()?)),
            vars: Cow::Borrowed(&self.vars),
            written_at: Cow::Owned(crate::clock::now_rfc3339_after(&self.written_after)),
            signature: None,
            signatures: None,
        };
        document.sign(identity, member.name.clone())?;

        // Zeroized on drop for the same reason as the decrypt buffer: this is the whole
        // environment in plaintext, one serialization step before it becomes ciphertext.
        let plaintext = Zeroizing::new(serde_jcs::to_vec(&document).map_err(Error::serde)?);
        armor_encrypt(&plaintext, &roster.recipients()?)
    }

    /// Decrypt an armored `age` document with `identity` and authenticate its origin against
    /// the roster it was written for - `current` if it names that version, otherwise the link
    /// `chain` holds for the version it names. The caller must have verified both.
    ///
    /// Decryption alone proves only that this identity is a recipient - nothing about who
    /// produced the file. Six checks follow it, and every one refuses rather than warns:
    /// the payload's `env` must match the directory it was loaded from and its `project_id`
    /// the roster's, so a vault cannot be replayed across environments or projects; the
    /// signature must verify over the payload's signing bytes, so the `vars` are exactly what
    /// the signer wrote; the signing key must belong to a member of that roster, so a file
    /// written by anyone else - including someone with repo write access and no key at all -
    /// is refused; the ciphertext must be addressed to as many keys as that roster has
    /// members, so a member cannot quietly add an outside key to the audience; and the payload
    /// must name that roster by its digest, so a vault written for another roster of the same
    /// version is refused. A payload of schema 1 has no digest to check
    /// ([`crate::project::Project::vault_replaced_by`] says where one is refused).
    ///
    /// **Authenticating against the roster the payload names, not always the current one**, is
    /// what keeps an authentic older vault readable. A vault written before a membership change
    /// was signed by a member of the roster of that moment, and the member who signed it may be
    /// the one that change removed - which is exactly what a crash between the roster write and
    /// the vault write leaves behind. Looking that signer up in today's `keys.json` would call
    /// an authentic file a forgery and leave the environment with no repair. Staleness is a
    /// separate question, answered by [`Drift`] and refused by the caller everywhere except
    /// `rotate`, which exists to re-sign such a vault.
    ///
    /// A vault with one signature is refused when `current` has two, whatever roster it names.
    pub fn decrypt(
        armored: &str,
        key: &impl AsRef<DecryptionKey>,
        current: &Roster,
        chain: &Chain,
        expected_env: &str,
    ) -> Result<Self> {
        let vault = Self::decrypt_ancestor(armored, key, current, chain, expected_env)?;
        vault.refuse_one_signature(current)?;
        Ok(vault)
    }

    /// [`Self::decrypt`] for the common ancestor of a merge, which can be from before the upgrade to
    /// two signatures. It says only which side changed a value, so it gives none out
    /// (docs/SPEC.md §4.6).
    pub(crate) fn decrypt_ancestor(
        armored: &str,
        key: &impl AsRef<DecryptionKey>,
        current: &Roster,
        chain: &Chain,
        expected_env: &str,
    ) -> Result<Self> {
        // "No seat here" holds only where the roster agrees. Reported as a missing seat, a file
        // replaced under a listed member read as healthy in `status` and `verify`.
        let key = key.as_ref();
        let plaintext = armor_decrypt(armored, key).map_err(|e| {
            match (&e, current.member_by_enc_pubkey(&key.enc_pubkey())) {
                (Error::NotARecipient, Some(member)) => Error::NotAddressed(format!(
                    "roster v{} of '{expected_env}' lists this identity as '{}', but vault.enc \
                     is not addressed to it. The file was replaced, or it was written before \
                     this member was added: restore it from git history, or have a member who \
                     can open it re-encrypt it.",
                    current.roster_version,
                    display_name(&member.name)
                )),
                _ => e,
            }
        })?;
        let document: Document = crate::error::from_json("vault", &plaintext, SCHEMA_VERSION)?;
        if document.env != expected_env {
            return Err(Error::VaultOrigin(format!(
                "env mismatch: vault says '{}', loaded from '{}'",
                display_name(&document.env),
                expected_env
            )));
        }
        if document.project_id != current.project_id {
            return Err(Error::VaultOrigin(format!(
                "project mismatch: vault says '{}', this project is '{}'",
                display_name(&document.project_id),
                current.project_id
            )));
        }

        // The roster the payload was written for, when this environment has a record of it.
        // `None` means it names a version neither `keys.json` nor the chain holds, which no
        // write path produces: `keys.json` has been rolled back, or the payload is lying. The
        // signer is then checked against the current roster, the strictest answer available,
        // and the audience is not checked at all - there is no member count to compare with,
        // and accusing such a file of the wrong fault would hide the real one. Every caller
        // refuses it anyway on the drift it reports.
        let written_for = if document.roster_version == current.roster_version {
            Some(current)
        } else {
            chain.roster_at(document.roster_version)
        };
        let roster = written_for.unwrap_or(current);
        // An Ed25519 signature alone gives no value to a reader of a roster with two signatures,
        // with or without a git history to compare with (docs/SPEC.md §4.4).
        if (document.schema_version >= DUAL_SCHEMA) != roster.has_two_signatures() {
            return Err(Error::VaultOrigin(format!(
                "the '{expected_env}' vault has schema v{}, which does not go with schema v{} of \
                 roster v{}. Take the environment folder whole from one commit.",
                document.schema_version, roster.schema_version, roster.roster_version
            )));
        }
        let signatures = document.signatures()?;

        // The name comes from the roster, not from the payload: `signature.signer` is a
        // display field outside the signed bytes, so only the key it names is trustworthy.
        let member = roster
            .member_by_sign_pubkey(&signatures[0].sign_pubkey)
            .ok_or_else(|| {
                Error::VaultOrigin(format!(
                    "the '{expected_env}' vault was signed by a key that is not in roster v{}, \
                     the one it was written for; refusing it. Someone with repo write access can \
                     encrypt to a roster's public keys, so an unrecognized signer means a forged \
                     vault.",
                    roster.roster_version
                ))
            })?;
        let signing_bytes = Zeroizing::new(document.signing_bytes()?);
        let verifies = if roster.has_two_signatures() {
            both_by(signatures, member, &signing_bytes)
        } else {
            one_by(signatures, member, &signing_bytes)
        };
        if !verifies {
            return Err(Error::VaultOrigin(format!(
                "the '{expected_env}' vault's signature does not verify; its contents were \
                 modified after '{}' signed it",
                display_name(&member.name)
            )));
        }
        // The audience: the ciphertext must open for that roster and for nobody else. A member
        // can sign a payload the roster accepts and still encrypt it to their own extra key,
        // handing every value to somebody with no seat - the signature says who wrote the file,
        // not who can read it. Only the size of the audience is checkable; see
        // [`recipient_count`] for what the file does and does not say about who can open it.
        if let Some(roster) = written_for {
            let audience = recipient_count(armored)?;
            if audience != roster.members.len() {
                return Err(Error::VaultAudience(format!(
                    "the '{expected_env}' vault is encrypted to {audience} key(s), but roster \
                     v{} - the one it was written for - has {} member(s). Whoever wrote it \
                     addressed the ciphertext to somebody that roster does not list.",
                    roster.roster_version,
                    roster.members.len()
                )));
            }
        }

        // Two branches can each hold a roster of this version. A vault copied from one to the
        // other would be encrypted again by the next write, to a member whom its own roster
        // removed.
        let digest = match written_for {
            _ if !document.names_roster_by_digest() => None,
            Some(roster) => Some(roster.digest()?),
            None => document.roster_digest.as_deref().map(str::to_string),
        };
        if document.roster_digest.as_deref() != digest.as_deref() {
            return Err(Error::VaultOrigin(format!(
                "the '{expected_env}' vault was written for another roster v{} than the one \
                 here. Someone copied vault.enc from another branch, or replaced keys.json: take \
                 the environment folder whole from one commit.",
                document.roster_version
            )));
        }

        // Last, because a name this shape means an authorized writer produced bad content,
        // which is a different report from a forgery - and checking it before the signature
        // would let an unauthenticated payload choose which error the user sees.
        for key in document.vars.keys() {
            crate::dotenv::check_key(key)?;
        }

        let file = document.file(armored.as_bytes(), &signing_bytes);
        let sign_pubkey = signatures[0].sign_pubkey.clone();
        let vars = document.vars.into_owned();
        let admitted = vars
            .keys()
            .filter(|k| is_process_control_key(k))
            .cloned()
            .collect();

        Ok(Self {
            env: document.env.into_owned(),
            vars,
            admitted,
            file,
            written_after: document.written_at.to_string(),
            provenance: Some(Provenance {
                signer: member.name.clone(),
                kind: member.kind(),
                sign_pubkey,
                roster_version: document.roster_version,
                two_signatures: roster.has_two_signatures(),
                written_at: document.written_at.into_owned(),
            }),
        })
    }

    /// Refuse this vault, whose signature by the roster it was written for is good, when that roster
    /// has one signature and `current` has two. Whoever forges Ed25519 can sign one like it.
    fn refuse_one_signature(&self, current: &Roster) -> Result<()> {
        let two = self.provenance.as_ref().is_none_or(|p| p.two_signatures);
        if two || !current.has_two_signatures() {
            return Ok(());
        }
        Err(Error::VaultOrigin(format!(
            "the '{}' vault has one signature, and roster v{} has two. Someone put an older vault \
             back, or `bitfort rotate --upgrade` stopped before it wrote this one. Restore the \
             newer vault from git history. If there is none, the person who ran the upgrade runs it \
             again.",
            self.env, current.roster_version
        )))
    }

    /// How this vault's `roster_version` stands against `roster`. A vault built in memory has
    /// nothing to compare, so it reports [`Drift::Current`] - it has not been written yet,
    /// and `encrypt` stamps it with the roster it is written for.
    pub fn drift(&self, roster: &Roster) -> Drift {
        let Some(p) = self.provenance() else {
            return Drift::Current;
        };
        let (vault, current) = (p.roster_version, roster.roster_version);
        match vault.cmp(&current) {
            std::cmp::Ordering::Equal => Drift::Current,
            std::cmp::Ordering::Less => Drift::Behind {
                vault,
                roster: current,
            },
            std::cmp::Ordering::Greater => Drift::Ahead {
                vault,
                roster: current,
            },
        }
    }
}

/// Byte-exact vectors for the on-disk format, so a second implementation can check itself
/// and so a change to the signed bytes fails here instead of silently breaking verification
/// (invariant 4). The values are published in `docs/FORMAT.md`; both are generated from the
/// two fixed identities below, never hand written.
///
/// It lives in this file because [`Document`] and its signing view are private to it.
#[cfg(test)]
mod format_vectors {
    use super::*;
    use crate::identity::Identity;
    use crate::roster::{Kind, Member, Role, Roster};

    /// Throwaway keys, minted once for this suite and used nowhere else. The encryption keys
    /// come from Go `age-keygen` 1.4.0, and `A_PUB` and `B_PUB` are the public keys it printed,
    /// so the pinned encodings also check that both implementations derive the same key.
    const A_ENC: &str =
        "AGE-SECRET-KEY-PQ-1NL4HWTNZXYX527LXEFGQ9YD6Q9MTKK86DMXDQCP2HXJVVTGZPZWQ48H5T6";
    const A_SIGN: &str = "l65v1wJvkVmayp0xCu1ZJSQK6J2Al4wk8GKYHMt8IG8=";
    const B_ENC: &str =
        "AGE-SECRET-KEY-PQ-1RLF7WMKHUJ8NHUMYYEJLM686NWSWCU5NNFD3ZWTL7EQ950ZREQAQS3W69P";
    const B_SIGN: &str = "0VeeF+Y6m4h6tKTKalUScvCgTVLgu2qvdT74QqlEUZU=";
    const A_PUB: &str = concat!(
        "age1pq1suk9azughg2lyzp3jkhdnmp4h23stlfv57c7f9j0sv4wwzpkyhuylznvfe8rt8mrdtytx27p57dfp6uz5",
        "xeu5ce65ghsfgw0cf39umv953xvjwsqckw2v49y0gyvgjgz0jtzvjcaqyr2kcp42j9t2quvp340z89kxnp3wsa0w",
        "9a8wvp6zaxz8jrnggp7xa40v0rv6tvuf6tjezdskarx3c2xz7era6fecsljep3m3f4zzuawvxc3u8rh4rfsyjaty",
        "0za72u2uz3vuj59fd6jdtv9ufdu5q4ezd3jk9h6d7tuk530pd8atye5s52r78j94dzkdvxhp0xvwu5th2fyx46kc",
        "40j9je20xxkz6uk7dam8ngfqdwjs8l5zpp0pwrtjqmkefjj82c0zcuegag3kkdlkkvpphqmx4cj4d89sw0gegup9",
        "t5yacu2rs7ugket9zhjngg7etuzmt9fdlcrevyqmq9d45za2tkt6rkmf84y32rsgvzgf5cszurs4ecc2quyknsay",
        "jzt3w7tr55yvehxp6lkjuvxvce3xwumw6t9emekjfv5npk0vy85sz5ryjnghwhuwm6n8ymv5xt924p0xfrxylryc",
        "zqr3jukm9y6fu2g6gvf43p9wdy2vu39ryyljj7fs2prdfkj0tu2f34cfqdl3sflmka59fu69f7cvyt0z2uhuy9fw",
        "jn6nxefwmkqr0sgnjzwm9nx4g9rpsys04xekgarn30aulzm22xxax9vy04mszdlu2xv6dfw96rrf6nnfu0sf9aaz",
        "w8s57y78gkv0vx88773xwh94f2xk3tnvwjmg0xer6hfhrqkj44yqu2vg9gz53xyke9wzutuqyd6caq0qc4nd26xc",
        "qj9chv87cfxrc4c8vt80z25863wk8hnppy6djfwsuaqg9wmfyxvez9y43ew23kqjdmusazjej7mnflecfske2fgh",
        "emyc764xh5u9pkl2fyx74jkjd2cn6zyd2m0qpcv8n8w3q7x6k5q7vc6pqgevadgdza5qgquhdm6hfyf42r5w7gvf",
        "fxqf3a7hcy3yt9qxn7mrymtpy07t0zxlem426wfsqr7ejeu03hl4w5wuhd365r850f7wv9rd9yxvaj359xv0ctfx",
        "42x8xxt5dvksvgn5hc5y7455qe0erpwpd3yhkn6fz56h4umxn0vzzrx9fphtdnmv9vkwpr8vkrjx3wgsk5tf9t54",
        "cthkzdutrug8p52xlqewrq87fdkgmlq2nxf2u0q2cfw9eqxql327affelkjgy2rxglr864zpecuh40hjqxuzqdga",
        "wp0ds37x93y6jp5kxwcsvfc74z9ca78eh92m0vx3yydhw8t4qrmcxmydad54g7spcnkc9asw43dkfyqmhprmh85p",
        "56swujjvqvcxny7h944g20mkvm9w8zvjv98lqrxnk26cw294n9sznshmsmynk57g039a7lz96ulchysusq66efkt",
        "5f9ml685yqzsfvqppgavwr9dmtjjq03z2jkqh4nkupq4v6franva8qekrhn0sgf9jl5vcr8463fjyfe4f3hvn348",
        "fp3fnr0hj4jlqlmncljhvztjgrmj5jrqa3kp2scrkfwymw5usczk76ur7y9pte5g39lrwqs2vrm2zgva7tkxzcv4",
        "xkygvpy3y0cwlxdejms9qst27hfyzxu5wwyvvg83kdtny2hg3h6jc9p73fm9pvgzgmucgj6shxeq54xcstq265ms",
        "l6yjl9trmxdy3krss3xh5gt0f7fzttrg6224n3a6lrget9l9k3gywnngmhq2zd6wfsqlx4lacfm9x9fjhzfz30xh",
        "pl0gvl6rav0fyte33phuuku2mxu3tzfyvz3dah23wspz2pxlvg5ptyjn4yfhc6e4wraspkqrt59a0h9sdu4kvuvy",
        "uevcmmjxd56k7m8dgwnnvx0",
    );
    const B_PUB: &str = concat!(
        "age1pq17esqhws8nd45ymuvcvjgvkzpx6vgdfyqx6vxffq4yyl84ft732cnntppstuyeqw4l96xzzftwqfjnmdut",
        "7fw53ydygm5dw6u9649ldyf24vustq4hdd578x09yzn2kf4n5lny758jctj2w7w934z8a2gtzdc8t9zj4x024dy3",
        "muekv9s0u32d9a74g233fpecypc5gph4c8u8w4hw2dlrgfyt8yzywvjp6avyeg8f9wgcarfy95jldtc0z4yvnsjm",
        "wq5yaz5qgjr5tzc9yz4wj9av466vzackqytqfjgyu5avgpddqpk9s9t3rjp2e0e898wgjn5jyyrnzpdngdpdqypn",
        "kurj2dv4jjs9audfte2dw3ucelvj8mkxfywpk4c7vy5pya6vsan3q03m2v2zvs0ne4pymxevh6qw0p0jyyry3fpg",
        "x3fldef9nhkw07l59ppw7agltv3p793cq56hjk7xcftwk59e543ms7jz76gty3063shu6yepwjqe54fhzkxzrsqv",
        "annefajcwf40elrffguvdqm03252en0xazyr356g0qteywerg7nza6ufa7ykqm3jmd7esw2jfjpaxedewpehc5es",
        "ztnssl75xpf6sgatzdvw28gxylav8cxrqcfk3ej9dmeqg3tv5ctsvtz3jrrqfs9xt22l70crus9wc5a6awna53nq",
        "hm8wtqqfzjc4f4drj9kkfzurlvkzqhzy6259x3924urynymw25tzf34dhwcswvegwdm9vj5xu5kfmvmt0huzvvqj",
        "cn9x2pej0etkk588l9led2gljfr747qxf68tw42sp2y2uzg4p9z966dcnn8ewvf4ej8zt5l2elfmfz3rw9p55e3t",
        "rlzsqcm2z65wdr6ewpe7x33vxteszmpwqcdnztmcu4q3vn8fm0rvpjqzty7d74su7chahqf2gryzsqzhjas642tz",
        "f2hhw42q80tx7qczzegx73kea65uykpk0vqtg2jvxq7jhpwltyuw7xc34zyz0234w5sp7r9n72td6eqeafryx6zu",
        "e53czv9veprn20h9zmgsr7xf3uc9x2zlegfg4wukdaev7s5zalfgxz9vyyphh638mfmqld4mjlq0vehej2vljn65",
        "394v62usjn6deaa6gusrlx8prls9j07v34mrv4ayzuzm35thecsw6rzyx264qj9les9yjehj9xfvvw2j548qsv07",
        "7u50prkjjh9zldhsxj7zppdrlqcnj683kc4z62xyveg8ctgu4q6kyx9ckcfgu7l8jnsj9fsyjc99wp3dqgdq2hfz",
        "vsr746fjpdpmk09ye4msp5pvfan8adx69eta6d6n4mlwhgktwzjee2ac5re90s2zvv4z6pqttxuttpgwsj2qqhyr",
        "kfqdttfaw77es6gn7rxjpytk04y0d95s56hlv3xzc2upag4ct29wla3j6p3x7mj36ds0hscrqkwhqq4nwlttvn6s",
        "7n8e5jv8e0nxqk523qm9ztg8dpzdnj4pq6vptnqhdq066t00ssu55mmypksftqcy4j8ac52eyfqsceuxjnptd3ul",
        "3pydsa3mnundyltd8agp35aj9anrjnmyfj8d7lexmsk5ml889vk5kt5pt44xmctd9e9jyrp7fh443m0spns3vxep",
        "wlsh2deczgtj7pdkky45gg44adf4v0d09dqytzmgwvuwapqv084s7epkpee4fv99g2uuxrzrmzwpp0fpzeuuup8f",
        "ft4wdyg4y589jlepp0899skzdypg07grnjdcu0se3j97kmplguqrz9237szqf8gv7ruwzfk38vyz6qq5zq7zwwvc",
        "jhvzskq7d5qj0zt5upee9umwhlaxhj2mjgz0d6grr7lrxlm8syqxslu9g3yk76axq5jq35g2wqf7rka4j3f990ae",
        "xmlc96lf5u6wus0dvdqvus3",
    );

    const PROJECT_ID: &str = "00112233445566778899aabbccddeeff";
    const ENV: &str = "development";
    const WRITTEN_AT: &str = "2026-01-02T03:04:05Z";

    fn identities() -> (Identity, Identity) {
        (
            Identity::from_secret_strings(A_ENC, A_SIGN).unwrap(),
            Identity::from_secret_strings(B_ENC, B_SIGN).unwrap(),
        )
    }

    fn member(id: &Identity, name: &str, role: Role, kind: Option<Kind>) -> Member {
        Member {
            name: name.into(),
            enc_pubkey: id.enc_pubkey(),
            sign_pubkey: id.sign_pubkey(),
            pq_pubkey: None,
            role,
            kind,
            added_by: "ada".into(),
            added_at: WRITTEN_AT.into(),
        }
    }

    /// `roster` signed by A, with the time pinned in schema 2, which signs one.
    fn signed_by_a(mut roster: Roster) -> Roster {
        let (a, _) = identities();
        if roster.schema_version > 1 {
            roster.signed_at = Some(WRITTEN_AT.into());
            roster.signed_by = Some(a.sign_pubkey());
        }
        let bytes = roster.signing_bytes().unwrap();
        roster.signatures = vec![Signature::create(&a, "ada", &bytes)];
        roster
    }

    /// Rosters of schema 1, which is read and no longer written: v1, and v2 adding B.
    fn rosters() -> (Roster, Roster) {
        let (a, b) = identities();
        let ada = member(&a, "ada", Role::Maintainer, None);
        let v1 = signed_by_a(Roster {
            schema_version: 1,
            ..Roster::new_v1(PROJECT_ID, ENV, vec![ada.clone()])
        });
        let v2 = signed_by_a(Roster {
            roster_version: 2,
            prev_digest: Some(v1.digest().unwrap()),
            members: vec![ada, member(&b, "bob", Role::Member, None)],
            ..v1.clone()
        });
        (v1, v2)
    }

    /// Rosters of schema 2: a v1, and the v2 that adds B to the v1 of schema 1.
    fn rosters_of_schema_2() -> (Roster, Roster) {
        let (a, b) = identities();
        let ada = member(&a, "ada", Role::Maintainer, Some(Kind::PERSON));
        let v1 = signed_by_a(Roster::new_v1(PROJECT_ID, ENV, vec![ada]));
        let mut v2 = rosters().0.amend().unwrap();
        v2.members
            .push(member(&b, "bob", Role::Member, Some(Kind::AGENT)));
        (v1, signed_by_a(v2))
    }

    /// A v1 of schema 3 whose maintainer A has a post-quantum key, and whose member B has none.
    fn roster_of_schema_3() -> Roster {
        let (a, b) = identities();
        let ada = Member {
            pq_pubkey: Some(Some(a.pq_pubkey())),
            ..member(&a, "ada", Role::Maintainer, Some(Kind::PERSON))
        };
        let bob = Member {
            pq_pubkey: Some(None),
            ..member(&b, "bob", Role::Member, Some(Kind::AGENT))
        };
        let mut v1 = signed_by_a(Roster::new_v1(PROJECT_ID, ENV, vec![ada, bob]));
        let bytes = v1.signing_bytes().unwrap();
        v1.signatures = Signature::create_both(&a, "ada", &bytes).into();
        v1
    }

    /// The vault payload as `encrypt` builds it, with the clock pinned so the bytes are
    /// reproducible. `encrypt` itself stamps the real time and produces randomised
    /// ciphertext, so the vector covers the payload, which is what a signature is over.
    fn document(roster: &Roster, signer: &Identity, signer_name: &str) -> Document<'static> {
        let mut vars = BTreeMap::new();
        vars.insert("API_KEY".to_string(), "sk-test-123".to_string());
        vars.insert(
            "DATABASE_URL".to_string(),
            "postgres://localhost/app".to_string(),
        );
        let mut doc = Document {
            schema_version: roster.schema_version.max(2),
            project_id: Cow::Owned(roster.project_id.clone()),
            env: Cow::Owned(roster.env.clone()),
            roster_version: roster.roster_version,
            roster_digest: Some(Cow::Owned(roster.digest().unwrap())),
            vars: Cow::Owned(Secrets(vars)),
            written_at: Cow::Owned(WRITTEN_AT.to_string()),
            signature: None,
            signatures: None,
        };
        doc.sign(signer, signer_name).unwrap();
        doc
    }

    /// `bytes` as text, with `<A enc_pubkey>` and `<B enc_pubkey>` in place of the two
    /// 1,959-character keys: the form `docs/FORMAT.md` prints. The digests and the SHA-256 pin
    /// the full bytes.
    fn named(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes)
            .replace(A_PUB, "<A enc_pubkey>")
            .replace(B_PUB, "<B enc_pubkey>")
    }

    /// The decoded age header of an armored file, up to and including the `---` MAC line.
    /// The armor wraps the whole age file in base64, so the stanzas are not lines of the file;
    /// this reads them the way [`recipient_count`] does.
    fn decoded_header(armored: &str) -> Vec<String> {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(ArmoredReader::new(armored.as_bytes()));
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0, "truncated header");
            let end = line.starts_with("---");
            lines.push(line);
            if end {
                return lines;
            }
        }
    }

    /// The key encodings a second implementation has to reproduce: `age1pq1` for the encryption
    /// key, `ed25519:` plus standard base64 for the signing key, and a prefix plus the first 16
    /// bytes of a SHA-256 for the key fingerprint (`bfk1:`) and the trust anchor (`bf2:`). Both
    /// hash `enc_pubkey`, a `|` separator, then `sign_pubkey`, the fingerprint after a label.
    #[test]
    fn identity_encodings_are_pinned() {
        let (a, b) = identities();

        assert_eq!(a.enc_pubkey(), A_PUB);
        assert_eq!(A_PUB.len(), 1959);
        assert_eq!(
            a.sign_pubkey(),
            "ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="
        );
        assert_eq!(a.fingerprint(), "bfk1:369f6f8d3cbc4c18c76afccacc9660a9");
        assert_eq!(a.anchor(), "bf2:b2ef9d3c874d8377b59a8637c9d498cf");

        assert_eq!(b.enc_pubkey(), B_PUB);
        assert_eq!(
            b.sign_pubkey(),
            "ed25519:XrfzFm7LaChQRjaOEPk1d8zCmIhrhPMA01oq6oK6uTw="
        );
        assert_eq!(b.fingerprint(), "bfk1:194ebdc19e1d6e9d9a4bc109bd72b355");
        assert_eq!(b.anchor(), "bf2:a2c9c16644835c77c231de186e7dab63");
    }

    /// The roster's signing bytes: the domain tag, a newline, then RFC 8785 JCS over every
    /// field except `signatures`. Ed25519 is deterministic, so the signature is a constant
    /// too, and any reordering, added field or changed tag moves all three values.
    #[test]
    fn roster_signing_bytes_are_pinned() {
        let (v1, v2) = rosters();

        let expected = concat!(
            "bitfort-roster-v1\n",
            r#"{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","#,
            r#""added_by":"ada","enc_pubkey":"<A enc_pubkey>","#,
            r#""name":"ada","role":"maintainer","#,
            r#""sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}],"#,
            r#""prev_digest":null,"project_id":"00112233445566778899aabbccddeeff","#,
            r#""roster_version":1,"schema_version":1}"#,
        );
        assert_eq!(named(&v1.signing_bytes().unwrap()), expected);
        assert_eq!(v1.signing_bytes().unwrap().len(), 2286);
        assert_eq!(
            v1.digest().unwrap(),
            "942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674"
        );
        assert_eq!(
            v1.signatures[0].signature,
            "BuhODcfAWTegS7TsCZffKDN9GhyJJFC3kIUZfNR5MWim5saj2KRicymaCWnErze2OZy8bitmAKHHoU3weylhCQ=="
        );

        // v2 pins its predecessor by that digest, which is what makes the chain in
        // `chain.json` tamper-evident: a swapped link breaks the successor's digest.
        assert_eq!(
            v2.prev_digest.as_deref(),
            Some(v1.digest().unwrap().as_str())
        );
        let v2_expected = concat!(
            "bitfort-roster-v1\n",
            r#"{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","#,
            r#""added_by":"ada","enc_pubkey":"<A enc_pubkey>","#,
            r#""name":"ada","role":"maintainer","#,
            r#""sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="},"#,
            r#"{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","#,
            r#""enc_pubkey":"<B enc_pubkey>","#,
            r#""name":"bob","role":"member","#,
            r#""sign_pubkey":"ed25519:XrfzFm7LaChQRjaOEPk1d8zCmIhrhPMA01oq6oK6uTw="}],"#,
            r#""prev_digest":"942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674","#,
            r#""project_id":"00112233445566778899aabbccddeeff","#,
            r#""roster_version":2,"schema_version":1}"#,
        );
        assert_eq!(named(&v2.signing_bytes().unwrap()), v2_expected);
        assert_eq!(v2.signing_bytes().unwrap().len(), 4474);
        assert_eq!(
            v2.digest().unwrap(),
            "2b190727ab811adcb9fcef6b6f12b1b436f9488c7f17f87a4f383c3398f06b48"
        );
        assert_eq!(
            v2.signatures[0].signature,
            "Hs3bTQ4GNTsljDeMK1RgPiwCrFb7Sx6YQFfYQC0raOymp2Uy3Nz90/IycfkRtQMYKWuN12ce8Ls2vHaDFtbWCg=="
        );
    }

    /// Schema 2 adds `signed_at`, `signed_by` and the `kind` of each member. A roster that follows
    /// one of schema 1 pins the digest that one always had, and its members become `unknown`.
    #[test]
    fn roster_signing_bytes_of_schema_2_are_pinned() {
        let (v1, v2) = rosters_of_schema_2();

        let expected = concat!(
            "bitfort-roster-v1\n",
            r#"{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","#,
            r#""added_by":"ada","enc_pubkey":"<A enc_pubkey>","kind":"person","#,
            r#""name":"ada","role":"maintainer","#,
            r#""sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}],"#,
            r#""prev_digest":null,"project_id":"00112233445566778899aabbccddeeff","#,
            r#""roster_version":1,"schema_version":2,"signed_at":"2026-01-02T03:04:05Z","#,
            r#""signed_by":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}"#,
        );
        assert_eq!(named(&v1.signing_bytes().unwrap()), expected);
        assert_eq!(v1.signing_bytes().unwrap().len(), 2404);
        assert_eq!(
            v1.digest().unwrap(),
            "372cdaa1cfa07ecec813adda8d09f6a83e9f768067753cc912da17566b73f0b4"
        );
        assert_eq!(v1.signatures[0].signature, "QTKfx59kqzPKXsZIvdJKfuJYdRZRRCoRBfHYB8NjKw7VoUI94paLFS6h5aNywNld1Qo44e8a+KtU62hrlqbrBA==");

        let expected = concat!(
            "bitfort-roster-v1\n",
            r#"{"env":"development","members":[{"added_at":"2026-01-02T03:04:05Z","#,
            r#""added_by":"ada","enc_pubkey":"<A enc_pubkey>","kind":"unknown","#,
            r#""name":"ada","role":"maintainer","#,
            r#""sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="},"#,
            r#"{"added_at":"2026-01-02T03:04:05Z","added_by":"ada","#,
            r#""enc_pubkey":"<B enc_pubkey>","kind":"agent","#,
            r#""name":"bob","role":"member","#,
            r#""sign_pubkey":"ed25519:XrfzFm7LaChQRjaOEPk1d8zCmIhrhPMA01oq6oK6uTw="}],"#,
            r#""prev_digest":"942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674","#,
            r#""project_id":"00112233445566778899aabbccddeeff","#,
            r#""roster_version":2,"schema_version":2,"signed_at":"2026-01-02T03:04:05Z","#,
            r#""signed_by":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI="}"#,
        );
        assert_eq!(named(&v2.signing_bytes().unwrap()), expected);
        assert_eq!(v2.signing_bytes().unwrap().len(), 4608);
        assert_eq!(
            v2.digest().unwrap(),
            "45aa492e2b87f35a5c986f22ea9db0724354233bf0a65b721b2048a3171c795b"
        );
        assert_eq!(v2.signatures[0].signature, "kgB35LRKaf3rupvpUTh5Ap57XKmXKWGoI5QpA7PlGDx71tTBCC1gJjATJQ0k86yKPfyjoy0wN1P0q8lTz61aDQ==");
    }

    /// The vault payload's signing bytes carry their own domain tag, so a roster signature
    /// can never verify over a vault payload. `signature` is outside the signed view, which
    /// is what lets the document be signed from exactly the fields that get written.
    #[test]
    fn vault_payload_signing_bytes_are_pinned() {
        let (a, _) = identities();
        let (v1, _) = rosters();
        let doc = document(&v1, &a, "ada");

        let expected = concat!(
            "bitfort-vault-v1\n",
            r#"{"env":"development","project_id":"00112233445566778899aabbccddeeff","#,
            r#""roster_digest":"942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674","#,
            r#""roster_version":1,"schema_version":2,"#,
            r#""vars":{"API_KEY":"sk-test-123","DATABASE_URL":"postgres://localhost/app"},"#,
            r#""written_at":"2026-01-02T03:04:05Z"}"#,
        );
        assert_eq!(
            String::from_utf8(doc.signing_bytes().unwrap()).unwrap(),
            expected
        );
        assert_eq!(doc.signing_bytes().unwrap().len(), 318);
        assert_eq!(doc.signature.as_ref().unwrap().signature, "SS7wFTeeGJErailkcJIcg2cnPcit2fq9sQNUJ5m3llbpHoiR2HSnfhwp+eL/oI+CVeWqnpYeZkeOP56fQspUCw==");

        // And the plaintext that gets encrypted is the signed view plus the signature.
        let written = String::from_utf8(serde_jcs::to_vec(&doc).unwrap()).unwrap();
        assert!(written.starts_with(r#"{"env":"development","project_id":"#));
        assert!(written.contains(r#""signer":"ada""#));

        // Schema 1, which is read and no longer written: the same without the digest.
        let mut old = doc;
        old.schema_version = 1;
        let expected = expected
            .replace(r#""roster_digest":"942b87eff581d52e535fb418af569d04b5a8226d805a72ab22b4b0669c87a674","#, "")
            .replace(r#""schema_version":2"#, r#""schema_version":1"#);
        let bytes = old.signing_bytes().unwrap();
        assert_eq!(String::from_utf8(bytes.clone()).unwrap(), expected);
        assert_eq!(bytes.len(), 235);
        assert_eq!(
            Signature::create(&a, "ada", &bytes).signature,
            "3PRG0An/6Cy7DrkF8DM44HxNHY8fsSkZXLOGWkH4hXau0b7YbK/jNwka2e/2T5foqgkguN3u7xbnXTTlz8tBCg=="
        );
    }

    /// A roster and a vault of schema 3: the `pq_pubkey` of each member, `null` for one whose key the
    /// roster does not have, and two signatures over the same bytes. Both algorithms are
    /// deterministic. An SLH-DSA signature is 7,856 bytes, so its SHA-256 stands for it.
    #[test]
    fn schema_3_is_pinned() {
        use sha2::{Digest, Sha256};

        let (a, _) = identities();
        assert_eq!(
            a.pq_pubkey(),
            "slh-dsa-sha2-128s:4cWVWMXuhrPhWamVkI+aSeS0lZSftFZ5Bj+G4qKyiLg="
        );
        let roster = roster_of_schema_3();
        let ada = &roster.members[0];
        assert_eq!(ada.fingerprint(), "bfk2:e8a229e8365a45feb71cb8edebaa3837");
        assert_eq!(ada.anchor(), "bf3:240ba7d1394067b9b529472329660312");
        assert_eq!(
            roster.digest().unwrap(),
            "e7c2dfd322b1cccd6bc8034f1f6357e408ef780887226c0b1100050154f4bc6b"
        );
        let text = named(&roster.signing_bytes().unwrap());
        assert!(text.contains(r#""name":"bob","pq_pubkey":null,"role":"member""#));

        let doc = document(&roster, &a, "ada");
        let vault = doc.signing_bytes().unwrap();
        assert!(String::from_utf8_lossy(&vault).contains(r#""schema_version":3"#));
        let hash = |s: &Signature| hex::encode(Sha256::digest(s.bytes().unwrap()));
        for (signatures, ed25519, slh_dsa) in [
            (
                &roster.signatures[..],
                "047d0fd7115f43689d65e6624e7a2d1532ec9cd1417e54ab03a14df1683a4aa2",
                "c1b461ee261f4e48e58320d9d27bb16f5d192967df4dd61d5533f937232c711e",
            ),
            (
                doc.signatures().unwrap(),
                "db5310ce3ef08bfad7709eb612da0ed64c35e5dd830629780fb4edf166584f1f",
                "8259b88fb03a4e2c96346fdb0600eacfa0784d5e16c9770398f3a0a958ebdce9",
            ),
        ] {
            let [first, second] = signatures else {
                panic!("not two signatures");
            };
            assert_eq!(hash(first), ed25519);
            assert_eq!(hash(second), slh_dsa);
        }
    }

    /// The invite blob a new member hands a maintainer: the prefix, then standard base64 of
    /// the five public fields in this order. It is the one payload that travels outside the
    /// repository, so a second implementation has to encode it identically. The blob is too
    /// long to print in `docs/FORMAT.md`, which gives its JSON and this SHA-256 instead.
    #[test]
    fn the_invite_blob_is_pinned() {
        use base64::Engine;
        use sha2::{Digest, Sha256};

        let (a, _) = identities();
        let mut invite = crate::invite::Invite::from_identity(&a, "ada", Kind::PERSON);
        let blob = invite.encode().unwrap();
        let json = crate::identity::B64
            .decode(blob.strip_prefix("bfinvite3:").unwrap())
            .unwrap();
        assert_eq!(
            named(&json),
            concat!(
                r#"{"name":"ada","enc_pubkey":"<A enc_pubkey>","#,
                r#""sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI=","#,
                r#""pq_pubkey":"slh-dsa-sha2-128s:4cWVWMXuhrPhWamVkI+aSeS0lZSftFZ5Bj+G4qKyiLg=","#,
                r#""kind":"person"}"#,
            )
        );
        assert_eq!(blob.len(), 2878);
        assert_eq!(
            hex::encode(Sha256::digest(&blob)),
            "d525607842f8475f5b3bdb4534de16c1111c48682ca69a7b4681b9caadb5d5d8"
        );
        assert_eq!(crate::invite::Invite::decode(&blob).unwrap(), invite);

        // The form of 0.6, which is read and no longer written: the same without the fifth key.
        invite.pq_pubkey = None;
        let blob = invite.encode().unwrap();
        let json = crate::identity::B64
            .decode(blob.strip_prefix("bfinvite2:").unwrap())
            .unwrap();
        assert_eq!(
            named(&json),
            concat!(
                r#"{"name":"ada","enc_pubkey":"<A enc_pubkey>","#,
                r#""sign_pubkey":"ed25519:jGku5Qk3/X47h46w0HOUYZWWMQfYLuQUBNd8yMkxAYI=","#,
                r#""kind":"person"}"#,
            )
        );
        assert_eq!(blob.len(), 2778);
        assert_eq!(
            hex::encode(Sha256::digest(&blob)),
            "26b1c2c74bbaf263b7c9dedab4abc2e62c588572f19d000cbab277c446f128fe"
        );
        // And it round-trips, so the vector pins a blob a reader accepts.
        let back = crate::invite::Invite::decode(&blob).unwrap();
        assert_eq!(back.name, "ada");
        assert_eq!(back.enc_pubkey, a.enc_pubkey());
        assert_eq!(back.sign_pubkey, a.sign_pubkey());
    }

    /// The armor framing, and the stanza a counter has to ignore. `age` adds one randomly
    /// tagged `-grease` recipient stanza to every file, so a reader that counts every `-> `
    /// line sees one more recipient than the roster has members and refuses a genuine vault.
    /// This is the rule [`recipient_count`] implements and the one `docs/FORMAT.md` has to
    /// state.
    #[test]
    fn the_armor_carries_one_grease_stanza_beyond_the_members() {
        let (a, _) = identities();
        let (v1, _) = rosters();
        let mut vault = Vault::new(ENV);
        vault.set("API_KEY", "sk-test-123").unwrap();
        let armored = vault.encrypt(&v1, &a).unwrap();

        assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
        assert!(armored
            .trim_end()
            .ends_with("-----END AGE ENCRYPTED FILE-----"));

        let stanzas: Vec<String> = decoded_header(&armored)
            .iter()
            .filter_map(|line| line.strip_prefix("-> "))
            .map(|rest| rest.trim_end().to_string())
            .collect();

        assert_eq!(
            v1.members.len(),
            1,
            "this vector assumes the one-member roster"
        );
        assert_eq!(
            stanzas.len(),
            2,
            "expected one member stanza plus one grease stanza: {stanzas:?}"
        );
        assert_eq!(
            stanzas
                .iter()
                .filter(|s| s.split(' ').next().unwrap_or("").ends_with("-grease"))
                .count(),
            1,
            "expected exactly one grease stanza: {stanzas:?}"
        );
        // And the counter the format rule is written against ignores it.
        assert_eq!(recipient_count(&armored).unwrap(), 1);
    }

    /// Print every vector, for transcribing into `docs/FORMAT.md`. Ignored by default: it
    /// asserts nothing, and the tests above are what guard the format.
    ///
    /// Rerunning this after a deliberate format change is how the vectors move. Review the
    /// diff it produces in `docs/FORMAT.md`, not only the test result: a regenerated vector
    /// makes any change to the signed bytes pass.
    #[test]
    #[ignore = "generator: cargo test -p bitfort-core --lib format_vectors::print -- --ignored --nocapture"]
    fn print_the_vectors() {
        use sha2::{Digest, Sha256};

        let (a, b) = identities();
        let (v1, v2) = rosters();
        let doc = document(&v1, &a, "ada");
        println!("A enc_pubkey  = {}", a.enc_pubkey());
        println!("A sign_pubkey = {}", a.sign_pubkey());
        println!("A fingerprint = {}", a.fingerprint());
        println!("A anchor      = {}", a.anchor());
        println!("B enc_pubkey  = {}", b.enc_pubkey());
        println!("B sign_pubkey = {}", b.sign_pubkey());
        println!("B fingerprint = {}", b.fingerprint());
        println!("B anchor      = {}", b.anchor());

        let v1_bytes = v1.signing_bytes().unwrap();
        println!("\nroster v1 signing bytes ({} bytes):", v1_bytes.len());
        println!("{}", named(&v1_bytes));
        println!("roster v1 digest    = {}", v1.digest().unwrap());
        println!("roster v1 signature = {}", v1.signatures[0].signature);
        println!("roster v2 prev_digest = {:?}", v2.prev_digest);
        println!("roster v2 digest      = {}", v2.digest().unwrap());
        println!("roster v2 signature   = {}", v2.signatures[0].signature);

        let v2_bytes = v2.signing_bytes().unwrap();
        println!("\nroster v2 signing bytes ({} bytes):", v2_bytes.len());
        println!("{}", named(&v2_bytes));

        for roster in <[Roster; 2]>::from(rosters_of_schema_2()) {
            let bytes = roster.signing_bytes().unwrap();
            println!(
                "\nschema 2 roster v{} signing bytes ({} bytes):\n{}",
                roster.roster_version,
                bytes.len(),
                named(&bytes)
            );
            println!("digest    = {}", roster.digest().unwrap());
            println!("signature = {}", roster.signatures[0].signature);
        }

        let roster = roster_of_schema_3();
        let bytes = roster.signing_bytes().unwrap();
        println!(
            "\nschema 3 roster signing bytes ({} bytes):\n{}",
            bytes.len(),
            named(&bytes)
        );
        let ada = &roster.members[0];
        println!("A pq_pubkey = {}", a.pq_pubkey());
        println!("A fingerprint, three keys = {}", ada.fingerprint());
        println!("A anchor, three keys = {}", ada.anchor());
        println!("digest = {}", roster.digest().unwrap());
        let dual = document(&roster, &a, "ada");
        for (names, signatures) in [
            (
                [
                    "SHA-256 of the Ed25519 signature",
                    "SHA-256 of the SLH-DSA signature",
                ],
                &roster.signatures[..],
            ),
            (
                [
                    "SHA-256 of the vault Ed25519 signature",
                    "SHA-256 of the vault SLH-DSA signature",
                ],
                dual.signatures().unwrap(),
            ),
        ] {
            for (name, signature) in names.iter().zip(signatures) {
                let hash = Sha256::digest(signature.bytes().unwrap());
                println!("{name} = {}", hex::encode(hash));
            }
        }

        let invite = crate::invite::Invite::from_identity(&a, "ada", Kind::PERSON);
        let blob = invite.encode().unwrap();
        println!(
            "\ninvite JSON for A:\n{}",
            named(&serde_json::to_vec(&invite).unwrap())
        );
        println!("invite blob length  = {}", blob.len());
        println!(
            "invite blob SHA-256 = {}",
            hex::encode(Sha256::digest(&blob))
        );

        let doc_bytes = doc.signing_bytes().unwrap();
        println!("\nvault payload signing bytes ({} bytes):", doc_bytes.len());
        println!("{}", String::from_utf8_lossy(&doc_bytes));
        println!(
            "vault signature = {}",
            doc.signature.as_ref().unwrap().signature
        );

        // The decoded age header, so the document can show the stanzas and the grease stanza a
        // recipient counter has to ignore.
        let mut vault = Vault::new(ENV);
        vault.set("API_KEY", "sk-test-123").unwrap();
        let armored = vault.encrypt(&v1, &a).unwrap();
        println!("\ndecoded age header:");
        print!("{}", decoded_header(&armored).concat());
        println!("recipient_count = {}", recipient_count(&armored).unwrap());
        println!(
            "\nvault document as written (JCS):\n{}",
            String::from_utf8_lossy(&serde_jcs::to_vec(&doc).unwrap())
        );
    }

    /// RFC 8785 written out from the RFC, with no code shared with `serde_jcs`, for the JSON
    /// that the signed views hold: objects, arrays, strings, unsigned integers and null. Object
    /// members are sorted by the UTF-16 code units of their names (section 3.2.3). A string
    /// escapes `"`, `\` and the control characters, with the two-character form where JSON has
    /// one and lowercase `\u00xx` for the rest, and writes every other character as itself,
    /// U+007F and U+2028 included (section 3.2.2.2).
    ///
    /// A number is an IEEE-754 double written as ECMAScript writes it (section 3.2.2.3), so an
    /// integer above 2^53 is written as the nearest double: `9007199254740993` signs as
    /// `9007199254740992`. Rust prints a double the same way as ECMAScript below 1e21, and the
    /// largest `u64` is about 1.8e19.
    fn rfc8785(value: &serde_json::Value, out: &mut String) {
        use serde_json::Value;
        match value {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                let n = n
                    .as_u64()
                    .expect("a signed view holds unsigned integers only");
                out.push_str(&(n as f64).to_string());
            }
            Value::String(s) => rfc8785_string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    rfc8785(item, out);
                }
                out.push(']');
            }
            Value::Object(members) => {
                let mut members: Vec<_> = members.iter().collect();
                members.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, (name, item)) in members.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    rfc8785_string(name, out);
                    out.push(':');
                    rfc8785(item, out);
                }
                out.push('}');
            }
        }
    }

    fn rfc8785_string(s: &str, out: &mut String) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{8}' => out.push_str("\\b"),
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\u{c}' => out.push_str("\\f"),
                '\r' => out.push_str("\\r"),
                c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }

    /// Any text, or a run of the characters whose escaping RFC 8785 fixes.
    fn text() -> impl proptest::strategy::Strategy<Value = String> {
        proptest::prop_oneof![
            proptest::arbitrary::any::<String>(),
            "[a\"\\\\/\\x00-\\x1f\\x7f\u{2028}\u{2029}é😀]*",
        ]
    }

    proptest::proptest! {
        /// The vault's signing bytes are the domain tag and RFC 8785 of the signed fields, for
        /// any content. The pinned vector above holds plain ASCII; this covers the escaping of
        /// every character a secret can hold (invariant 4). The expected JSON is written out
        /// field by field, not serialized from the view, so a field that is added to the view,
        /// or left out of it for some values, fails here too.
        #[test]
        fn vault_signing_bytes_are_rfc_8785(
            vars in proptest::collection::btree_map("[A-Za-z_][A-Za-z0-9_]{0,8}", text(), 0..4),
            project_id in text(),
            env in text(),
            roster_version in proptest::arbitrary::any::<u64>(),
            roster_digest in text(),
            written_at in text(),
            schema_version in 1..=SCHEMA_VERSION,
        ) {
            let doc = Document {
                schema_version,
                project_id: Cow::Owned(project_id.clone()),
                env: Cow::Owned(env.clone()),
                roster_version,
                roster_digest: Some(Cow::Owned(roster_digest.clone())),
                vars: Cow::Owned(Secrets(vars.clone())),
                written_at: Cow::Owned(written_at.clone()),
                signature: None,
                signatures: None,
            };
            let mut view = serde_json::json!({
                "schema_version": schema_version,
                "project_id": project_id,
                "env": env,
                "roster_version": roster_version,
                "vars": vars,
                "written_at": written_at,
            });
            if schema_version > 1 {
                view["roster_digest"] = roster_digest.into();
            }
            let mut want = String::from("bitfort-vault-v1\n");
            rfc8785(&view, &mut want);
            proptest::prop_assert_eq!(String::from_utf8(doc.signing_bytes().unwrap()).unwrap(), want);
        }

        /// The same for the roster, whose text fields a client older than the name rule, or a
        /// patched one, can fill with anything. Signing does not parse the keys, so they are
        /// any text too. `prev_digest` is `null` at version 1, never left out (invariant 4).
        #[test]
        fn roster_signing_bytes_are_rfc_8785(
            members in proptest::collection::vec(
                (text(), text(), text(), proptest::arbitrary::any::<bool>(), text(), text()),
                1..4,
            ),
            project_id in text(),
            env in text(),
            roster_version in proptest::arbitrary::any::<u64>(),
            prev_digest in proptest::option::of(text()),
            schema_version in 1..=2u32,
        ) {
            let signed_by = identities().0.sign_pubkey();
            let members = members
                .into_iter()
                .map(|(name, enc_pubkey, sign_pubkey, maintainer, added_by, added_at)| Member {
                    name,
                    enc_pubkey,
                    sign_pubkey,
                    pq_pubkey: (schema_version > 2).then_some(None),
                    role: if maintainer { Role::Maintainer } else { Role::Member },
                    kind: (schema_version > 1).then_some(Kind::AGENT),
                    added_by,
                    added_at,
                })
                .collect();
            let roster = Roster {
                schema_version,
                roster_version,
                prev_digest,
                signed_at: (schema_version > 1).then(|| WRITTEN_AT.to_string()),
                signed_by: (schema_version > 1).then(|| signed_by.clone()),
                ..Roster::new_v1(project_id, env, members)
            };
            let members: Vec<serde_json::Value> = roster
                .members
                .iter()
                .map(|m| {
                    let mut member = serde_json::json!({
                        "name": m.name,
                        "enc_pubkey": m.enc_pubkey,
                        "sign_pubkey": m.sign_pubkey,
                        "role": if m.role == Role::Maintainer { "maintainer" } else { "member" },
                        "added_by": m.added_by,
                        "added_at": m.added_at,
                    });
                    if schema_version > 1 {
                        member["kind"] = "agent".into();
                    }
                    if schema_version > 2 {
                        member["pq_pubkey"] = serde_json::Value::Null;
                    }
                    member
                })
                .collect();
            let mut view = serde_json::json!({
                "schema_version": schema_version,
                "project_id": roster.project_id,
                "env": roster.env,
                "roster_version": roster.roster_version,
                "prev_digest": roster.prev_digest,
                "members": members,
            });
            if schema_version > 1 {
                view["signed_at"] = WRITTEN_AT.into();
                view["signed_by"] = signed_by.into();
            }
            let mut want = String::from("bitfort-roster-v1\n");
            rfc8785(&view, &mut want);
            proptest::prop_assert_eq!(String::from_utf8(roster.signing_bytes().unwrap()).unwrap(), want);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::{Kind, Member, Role};
    use age_core::format::{FileKey, Stanza};
    use std::collections::HashSet;

    fn sample() -> Vault {
        let mut v = Vault::new("development");
        v.set("DATABASE_URL", "postgres://localhost/app").unwrap();
        v.set("API_KEY", "sk-test-123").unwrap();
        v
    }

    /// Exactly at the limit docs/SPEC.md §4.4 gives (512 KiB), and one byte over. The boundary
    /// is `>`, so a value of exactly 512 KiB is not reported: the warning is about exceeding
    /// the limit. Spelled out rather than read from `VALUE_SIZE_WARN`, so a changed constant
    /// fails here instead of moving the test with it.
    #[test]
    fn oversized_keys_reports_only_values_past_the_limit() {
        let mut v = Vault::new("development");
        v.set("SMALL", "x").unwrap();
        v.set("AT_LIMIT", "x".repeat(512 * 1024)).unwrap();
        v.set("OVER_LIMIT", "x".repeat(512 * 1024 + 1)).unwrap();

        assert_eq!(v.oversized_keys(), vec!["OVER_LIMIT"]);
    }

    #[test]
    fn oversized_keys_is_empty_for_ordinary_values() {
        assert!(sample().oversized_keys().is_empty());
    }

    /// Several oversized values are all reported, in the map's sorted order, so the caller
    /// warns about each one rather than only the first.
    #[test]
    fn oversized_keys_reports_every_offender() {
        let mut v = Vault::new("development");
        for key in ["ZED", "ALPHA"] {
            v.set(key, "x".repeat(VALUE_SIZE_WARN + 1)).unwrap();
        }
        assert_eq!(v.oversized_keys(), vec!["ALPHA", "ZED"]);
    }

    /// A NUL cannot go into a process environment, so it is refused where a vault is
    /// written rather than at every later `run`, which would fail to spawn anything at all.
    #[test]
    fn a_value_holding_a_nul_is_refused_on_the_write_side() {
        let mut v = Vault::new("development");
        let err = v.set("TOKEN", "a\0b").unwrap_err();
        assert!(
            format!("{err}").contains("NUL"),
            "unexpected message: {err}"
        );
        assert!(
            !format!("{err}").contains("a\0b"),
            "the value was quoted back"
        );
        assert!(
            !v.vars().contains_key("TOKEN"),
            "the value was stored anyway"
        );

        let vars = BTreeMap::from([("TOKEN".to_string(), "a\0b".to_string())]);
        assert!(Vault::with_vars("development", vars).is_err());
    }

    fn member(id: &Identity, name: &str) -> Member {
        Member {
            name: name.to_string(),
            enc_pubkey: id.enc_pubkey(),
            sign_pubkey: id.sign_pubkey(),
            pq_pubkey: None,
            role: Role::Maintainer,
            kind: Some(Kind::PERSON),
            added_by: "test".to_string(),
            added_at: "2026-07-03T00:00:00Z".to_string(),
        }
    }

    /// A roster for `proj-1`/`development` holding every given identity, signed by the first.
    fn roster(members: &[(&Identity, &str)]) -> Roster {
        let mut roster = Roster::new_v1(
            "proj-1",
            "development",
            members.iter().map(|(id, name)| member(id, name)).collect(),
        );
        roster.sign(members[0].0, members[0].1).unwrap();
        roster
    }

    /// [`Vault::decrypt`] against `current` with an empty chain: the shape of a project still
    /// at v1, which is what all but the drift tests need.
    fn open(armored: &str, identity: &Identity, current: &Roster, env: &str) -> Result<Vault> {
        Vault::decrypt(armored, identity, current, &Chain::new(), env)
    }

    /// Decrypt to the raw payload, for tests that forge one field of it.
    fn document_of(armored: &str, identity: &Identity) -> Document<'static> {
        let plaintext = armor_decrypt(armored, identity.as_ref()).unwrap();
        serde_json::from_slice(&plaintext).unwrap()
    }

    fn reseal<R: age::Recipient>(document: &Document, recipients: &[R]) -> String {
        armor_encrypt(&serde_jcs::to_vec(document).unwrap(), recipients).unwrap()
    }

    #[test]
    fn a_payload_encrypted_again_keeps_its_payload_id() {
        let alice = Identity::generate().unwrap();
        let roster = roster(&[(&alice, "alice")]);
        let mut vault = Vault::new("development");
        vault.set("A", "one").unwrap();
        let armored = vault.encrypt(&roster, &alice).unwrap();
        let key = alice.as_ref();
        let mut plaintext = armor_decrypt(&armored, key).unwrap();
        let again = armor_encrypt(&plaintext, &roster.recipients().unwrap()).unwrap();
        // The signer's name is outside the signature, and white space outside the payload.
        let text = std::str::from_utf8(&plaintext).unwrap();
        let renamed = text.replacen("\"alice\"", "\"bob\" ", 1);
        assert_ne!(text, renamed);
        plaintext = Zeroizing::new(renamed.into_bytes());
        let edited = armor_encrypt(&plaintext, &roster.recipients().unwrap()).unwrap();

        let read = open(&armored, &alice, &roster, "development").unwrap();
        let file = read.file().unwrap();
        let payload_id =
            |armored: &str| open_committed(armored.as_bytes(), key).map(|file| file.payload);
        for copy in [&armored, &again, &edited] {
            assert_eq!(payload_id(copy), Some(file.payload));
        }
        assert_ne!(version(again.as_bytes()), Some(file.version));

        // The same values signed again are another payload, in the same second too.
        let signed_again = read.encrypt(&roster, &alice).unwrap();
        assert_ne!(payload_id(&signed_again), Some(file.payload));
        // A key it is not encrypted to reads nothing.
        let stranger = Identity::generate().unwrap();
        assert!(open_committed(armored.as_bytes(), stranger.as_ref()).is_none());
    }

    #[test]
    fn a_vault_is_dated_after_each_one_it_was_made_from() {
        let alice = Identity::generate().unwrap();
        let roster = roster(&[(&alice, "alice")]);
        let write = |vault: &Vault| {
            let armored = vault.encrypt(&roster, &alice).unwrap();
            open(&armored, &alice, &roster, "development").unwrap()
        };
        let date = |vault: &Vault| vault.provenance().unwrap().written_at.clone();
        let first = write(&Vault::new("development"));
        let second = write(&first);
        assert!(date(&second) > date(&first));
        // A vault built from two others, as `resolve` builds one.
        for sources in [[&first, &second], [&second, &first]] {
            let mut merged = Vault::new("development");
            for source in sources {
                merged.date_after(source);
            }
            assert!(date(&write(&merged)) > date(&second));
        }
    }

    #[test]
    fn version_reads_a_reformatted_copy_as_the_same_file() {
        // The armor parser accepts other texts for the same age file, so a vault is identified
        // by the age file inside the armor, not by its text.
        let alice = Identity::generate().unwrap();
        let armored = sample()
            .encrypt(&roster(&[(&alice, "alice")]), &alice)
            .unwrap();
        let version = version(armored.as_bytes()).unwrap();
        for copy in [
            format!("{armored}\n"),
            armored.replace('\n', "\r\n"),
            armored.trim_end().to_string(),
        ] {
            assert_eq!(super::version(copy.as_bytes()), Some(version));
        }
        // The reader passes text that is not armor through as a binary file; this refuses it.
        assert_eq!(super::version(b"not a vault"), None);
    }

    #[test]
    fn roundtrips_to_the_intended_recipient() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let vault = sample();

        let armored = vault.encrypt(&r, &alice).unwrap();
        assert!(armored.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));

        let out = open(&armored, &alice, &r, "development").unwrap();
        assert_eq!(out.vars(), vault.vars());
        let p = out.provenance().unwrap();
        assert_eq!(p.signer, "alice");
        assert_eq!(p.sign_pubkey, alice.sign_pubkey());
        assert_eq!(p.roster_version, 1);
        assert!(p.written_at.ends_with('Z'));
    }

    #[test]
    fn a_non_recipient_cannot_decrypt() {
        let alice = Identity::generate().unwrap();
        let outsider = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);

        let armored = sample().encrypt(&r, &alice).unwrap();
        assert!(matches!(
            open(&armored, &outsider, &r, "development"),
            Err(Error::NotARecipient)
        ));
    }

    /// The roster lists bob, so a vault bob cannot open is not his missing seat: it is a file
    /// addressed to somebody else, refused as such.
    #[test]
    fn a_vault_not_addressed_to_a_listed_member_is_refused_as_such() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let armored = sample()
            .encrypt(&roster(&[(&alice, "alice")]), &alice)
            .unwrap();
        let both = roster(&[(&alice, "alice"), (&bob, "bob")]);
        match open(&armored, &bob, &both, "development") {
            Err(Error::NotAddressed(why)) => assert!(why.contains("as 'bob'"), "{why}"),
            other => panic!("expected NotAddressed, got {other:?}"),
        }
    }

    #[test]
    fn every_listed_recipient_can_decrypt() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice"), (&bob, "bob")]);
        let armored = sample().encrypt(&r, &alice).unwrap();

        for id in [&alice, &bob] {
            let out = open(&armored, id, &r, "development").unwrap();
            assert_eq!(out.vars(), sample().vars());
        }
    }

    #[test]
    fn decrypt_env_mismatch_is_rejected() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();
        assert!(open(&armored, &alice, &r, "production").is_err());
    }

    #[test]
    fn decrypt_project_mismatch_is_rejected() {
        // A vault lifted from another project decrypts fine for a shared identity; only the
        // project binding catches it.
        let alice = Identity::generate().unwrap();
        let mine = roster(&[(&alice, "alice")]);
        let mut theirs = mine.clone();
        theirs.project_id = "proj-2".into();

        let armored = sample().encrypt(&theirs, &alice).unwrap();
        let err = open(&armored, &alice, &mine, "development").unwrap_err();
        assert!(
            matches!(&err, Error::VaultOrigin(m) if m.contains("project mismatch")),
            "expected a project rejection, got {err:?}"
        );
    }

    #[test]
    fn a_forged_vault_from_a_non_member_is_rejected() {
        // Finding 1.2: every `enc_pubkey` is public, so an attacker with repo write access
        // and no member key can encrypt a payload to the whole roster and overwrite
        // `vault.enc`. Without origin authentication `run` injects their values.
        let alice = Identity::generate().unwrap();
        let mallory = Identity::generate().unwrap();
        let real = roster(&[(&alice, "alice")]);
        // Mallory's own roster: alice as a recipient so she can still decrypt, mallory added
        // so his signature is accepted by his own copy of `encrypt`.
        let forged_roster = roster(&[(&alice, "alice"), (&mallory, "mallory")]);

        let mut forged = Vault::new("development");
        forged.set("LD_PRELOAD", "/tmp/evil.so").unwrap();
        let armored = forged.encrypt(&forged_roster, &mallory).unwrap();

        let err = open(&armored, &alice, &real, "development").unwrap_err();
        assert!(
            matches!(&err, Error::VaultOrigin(m) if m.contains("not in roster v1")),
            "expected an unknown-signer rejection, got {err:?}"
        );
    }

    #[test]
    fn a_vault_encrypted_to_an_extra_key_is_rejected() {
        // A member is authorized to write the vault, not to choose who else can read it. Bob
        // re-encrypts the real contents to the roster plus his own outside key: the payload is
        // his to sign, the values are correct, and every other check passes. Only the size of
        // the audience shows that somebody with no seat can open the file.
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let outsider = Identity::generate().unwrap();
        let real = roster(&[(&alice, "alice"), (&bob, "bob")]);

        let mut widened = real.clone();
        widened.members.push(member(&outsider, "outsider@nowhere"));
        let armored = sample().encrypt(&widened, &bob).unwrap();

        let err = open(&armored, &alice, &real, "development").unwrap_err();
        assert!(
            matches!(&err, Error::VaultAudience(m) if m.contains("3 key(s)")),
            "expected an audience rejection, got {err:?}"
        );
        // And the outsider really could read it, which is what the check is for.
        assert!(open(&armored, &outsider, &widened, "development").is_ok());
    }

    #[test]
    fn an_extra_recipient_of_another_type_is_counted_too() {
        // Counting only `mlkem768x25519` stanzas would miss the attack: `age` ignores a
        // recipient type it does not know rather than refusing the file, so an `X25519` or
        // `ssh-ed25519` stanza would keep the post-quantum count right and still hand the vault
        // to somebody with no seat. Only the grease stanza - always tagged `*-grease` - is
        // excluded.
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();
        assert_eq!(
            recipient_count(&armored).unwrap(),
            1,
            "a real one-member vault counts one, grease excluded"
        );

        // Hand-built, because the stanza lines are inside the armor. `age` reads an unarmored
        // document too, so the parser sees exactly these bytes.
        let smuggled = "age-encryption.org/v1\n\
             -> mlkem768x25519 QUFBQQ\n\
             QkJCQg\n\
             -> X25519 Q0ND\n\
             REREUkg\n\
             -> ssh-ed25519 Q0ND REREUkg\n\
             RUVFRQ\n\
             -> 8wKYx-grease 5{WI\n\
             RkZGRg\n\
             --- TUFD\n";
        assert_eq!(recipient_count(smuggled).unwrap(), 3);
    }

    /// Writes `inner`'s stanza and one more of type `X25519`. This binary's `age` has no code
    /// for that type and skips it; Go `age` hands it to an X25519 key, so it is a reader.
    struct PlusX25519(age::pq::Recipient);

    impl age::Recipient for PlusX25519 {
        fn wrap_file_key(
            &self,
            file_key: &FileKey,
        ) -> std::result::Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
            let (mut stanzas, labels) = self.0.wrap_file_key(file_key)?;
            stanzas.push(Stanza {
                tag: "X25519".into(),
                args: vec!["QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE".into()],
                body: vec![0; 32],
            });
            Ok((stanzas, labels))
        }
    }

    /// Guards the buffered header read in [`armor_decrypt`]: with `age::Decryptor::new` this
    /// took 34 s in a debug build. 64 stanzas for one key make a large header with one key
    /// generation.
    #[test]
    fn a_large_header_opens_quickly() {
        let alice = Identity::generate().unwrap();
        let recipient = alice.as_ref().age_identity().to_public();
        let armored = armor_encrypt(b"{}", &vec![recipient; 64]).unwrap();
        assert!(
            armored.len() > 100_000,
            "header too small: {}",
            armored.len()
        );

        let start = std::time::Instant::now();
        armor_decrypt(&armored, alice.as_ref()).unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "reading a 64-stanza header took {elapsed:?}"
        );
    }

    /// The same attack through a real file: a member signs a genuine payload and adds an
    /// `X25519` stanza beside the member's. The vault decrypts here, because `age` skips that
    /// stanza, and only the count refuses it.
    #[test]
    fn a_vault_with_an_x25519_stanza_beside_the_members_is_refused() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let document = document_of(&sample().encrypt(&r, &alice).unwrap(), &alice);
        let recipient = r.recipients().unwrap().remove(0);
        let widened = reseal(&document, &[PlusX25519(recipient)]);

        assert_eq!(recipient_count(&widened).unwrap(), 2);
        assert!(armor_decrypt(&widened, alice.as_ref()).is_ok());
        let err = open(&widened, &alice, &r, "development").unwrap_err();
        assert!(
            matches!(&err, Error::VaultAudience(m) if m.contains("2 key(s)")),
            "expected an audience rejection, got {err:?}"
        );
    }

    #[test]
    fn a_vault_is_checked_against_the_roster_it_names_not_the_current_one() {
        // A vault written before a membership change was signed by a member of the roster of
        // that moment, and encrypted to that roster's member list. Both are checked against the
        // chain link it names: bob signed this one and was then removed, which is what a crash
        // between the roster write and the vault write leaves behind. Refusing it would leave
        // the environment with no repair, since `rotate` has to read it to re-sign it.
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let v1 = roster(&[(&alice, "alice"), (&bob, "bob")]);
        let armored = sample().encrypt(&v1, &bob).unwrap();

        let mut chain = Chain::new();
        chain.append(v1).unwrap();
        let mut v2 = roster(&[(&alice, "alice")]);
        v2.roster_version = 2;

        let vault = Vault::decrypt(&armored, &alice, &v2, &chain, "development").unwrap();
        assert_eq!(vault.provenance().unwrap().signer, "bob");
        assert_eq!(
            vault.drift(&v2),
            Drift::Behind {
                vault: 1,
                roster: 2
            }
        );
        // Without the link there is nothing better to check against, so it falls back to the
        // current roster and refuses - bob is not in v2.
        assert!(open(&armored, &alice, &v2, "development").is_err());
    }

    #[test]
    fn a_signature_from_a_removed_member_is_rejected() {
        // The same check catches a stale vault: bob wrote it, then bob was removed.
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let with_bob = roster(&[(&alice, "alice"), (&bob, "bob")]);
        let armored = sample().encrypt(&with_bob, &bob).unwrap();

        let without_bob = roster(&[(&alice, "alice")]);
        assert!(open(&armored, &alice, &without_bob, "development").is_err());
    }

    #[test]
    fn tampered_vars_break_the_signature() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();

        let mut document = document_of(&armored, &alice);
        document
            .vars
            .to_mut()
            .insert("API_KEY".into(), "sk-attacker".to_string());
        let tampered = reseal(&document, &r.recipients().unwrap());

        let err = open(&tampered, &alice, &r, "development").unwrap_err();
        assert!(
            matches!(&err, Error::VaultOrigin(m) if m.contains("does not verify")),
            "expected a signature rejection, got {err:?}"
        );
    }

    #[test]
    fn a_rewritten_signer_name_does_not_change_who_signed() {
        // `signature.signer` sits outside the signed bytes, so it is malleable. Provenance
        // must report the name the signing key holds in the roster, not the payload's claim.
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();

        let mut document = document_of(&armored, &alice);
        document.signature.as_mut().unwrap().signer = "mallory".into();
        let renamed = reseal(&document, &r.recipients().unwrap());

        let out = open(&renamed, &alice, &r, "development").unwrap();
        assert_eq!(out.provenance().unwrap().signer, "alice");
    }

    #[test]
    fn a_future_schema_version_is_rejected_on_decrypt() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();

        let mut document = document_of(&armored, &alice);
        document.schema_version = SCHEMA_VERSION + 1;
        let future = reseal(&document, &r.recipients().unwrap());

        assert!(matches!(
            open(&future, &alice, &r, "development"),
            Err(Error::UnsupportedSchema("vault", 4, 3))
        ));
    }

    #[test]
    fn a_schema_version_rewrite_breaks_the_signature() {
        // `schema_version` is inside the signing view, so it cannot be edited quietly even
        // within the range this build accepts.
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();

        let mut document = document_of(&armored, &alice);
        document.schema_version = 0;
        let rewritten = reseal(&document, &r.recipients().unwrap());

        let err = open(&rewritten, &alice, &r, "development").unwrap_err();
        assert!(
            matches!(&err, Error::VaultOrigin(m) if m.contains("does not verify")),
            "expected a signature rejection, got {err:?}"
        );
    }

    /// `document` signed again as `identity`, and encrypted to `roster`.
    fn resign(mut document: Document, identity: &Identity, roster: &Roster) -> String {
        document.sign(identity, "alice").unwrap();
        reseal(&document, &roster.recipients().unwrap())
    }

    /// Two branches can each hold a roster of one version. The payload names the one it was
    /// written for by digest, so the vault of one is refused beside the other, though the signer
    /// is in both and both have one number of members.
    #[test]
    fn a_vault_of_another_roster_of_the_same_version_is_refused() {
        let [alice, bob, mallory] = [(); 3].map(|()| Identity::generate().unwrap());
        let removed = roster(&[(&alice, "alice"), (&bob, "bob")]);
        let kept = roster(&[(&alice, "alice"), (&mallory, "mallory")]);
        let armored = sample().encrypt(&removed, &alice).unwrap();
        assert!(open(&armored, &alice, &removed, "development").is_ok());
        let refused = |err: Error| {
            assert!(
                matches!(&err, Error::VaultOrigin(m) if m.contains("written for another roster v1")),
                "expected a digest rejection, got {err:?}"
            );
        };
        refused(open(&armored, &alice, &kept, "development").unwrap_err());

        // The link of the chain that the payload names is compared too.
        let mut chain = Chain::new();
        chain.append(kept).unwrap();
        let mut next = roster(&[(&alice, "alice")]);
        next.roster_version = 2;
        refused(Vault::decrypt(&armored, &alice, &next, &chain, "development").unwrap_err());
    }

    /// The payload that builds before 0.4.0 wrote has no digest, and still opens. Neither schema
    /// can pass for the other.
    #[test]
    fn a_payload_without_a_digest_opens_only_as_schema_1() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();
        let payload = |schema_version, digest: Option<&str>| {
            let mut document = document_of(&armored, &alice);
            document.schema_version = schema_version;
            document.roster_digest = digest.map(|digest| Cow::Owned(digest.to_string()));
            open(&resign(document, &alice, &r), &alice, &r, "development")
        };
        let digest = r.digest().unwrap();
        let old = payload(1, None).unwrap();
        assert_eq!(old.vars(), sample().vars());
        assert_eq!(old.file().unwrap().named_roster, None);
        let signer = |vault: Vault| vault.file().unwrap().named_roster.map(|named| named.signer);
        assert_eq!(
            signer(payload(2, Some(&digest)).unwrap()),
            Some(alice.sign_pubkey())
        );
        for (schema_version, digest) in [(1, Some(&*digest)), (2, None)] {
            let err = payload(schema_version, digest).unwrap_err();
            assert!(matches!(err, Error::VaultOrigin(_)), "{err:?}");
        }
        // Schema 1 signs no digest, so one added to it does not break the signature.
        let mut document = document_of(&armored, &alice);
        document.schema_version = 1;
        document.roster_digest = None;
        let unsigned = document.signing_bytes().unwrap();
        document.roster_digest = Some(Cow::Owned(digest));
        assert_eq!(document.signing_bytes().unwrap(), unsigned);

        // What the next write makes of it has the digest.
        let written = old.encrypt(&r, &alice).unwrap();
        assert_eq!(
            signer(open(&written, &alice, &r, "development").unwrap()),
            Some(alice.sign_pubkey())
        );
    }

    /// A payload that names a version no roster here has is left to the check of the versions.
    #[test]
    fn a_vault_ahead_of_its_roster_opens_as_ahead() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let mut next = r.clone();
        next.roster_version = 2;
        let armored = sample().encrypt(&next, &alice).unwrap();
        let vault = open(&armored, &alice, &r, "development").unwrap();
        assert!(matches!(vault.drift(&r), Drift::Ahead { .. }));
    }

    /// `roster` of the same members in schema 3, where each has a post-quantum key but those in
    /// `without`.
    fn dual_roster(members: &[(&Identity, &str)], without: &[&str]) -> Roster {
        let entries = members.iter().map(|(id, name)| Member {
            pq_pubkey: Some((!without.contains(name)).then(|| id.pq_pubkey())),
            ..member(id, name)
        });
        let mut roster = Roster::new_v1("proj-1", "development", entries.collect());
        roster.sign(members[0].0, members[0].1).unwrap();
        roster
    }

    #[test]
    fn a_vault_of_schema_3_needs_both_signatures_of_one_member() {
        let [alice, bob] = [(); 2].map(|()| Identity::generate().unwrap());
        let r = dual_roster(&[(&alice, "alice"), (&bob, "bob")], &[]);
        let armored = sample().encrypt(&r, &alice).unwrap();
        let opened = open(&armored, &bob, &r, "development").unwrap();
        assert_eq!(opened.vars(), sample().vars());
        assert_eq!(opened.provenance().unwrap().signer, "alice");
        let named = opened.file().unwrap().named_roster.unwrap();
        assert_eq!(named.pq_signer, Some(alice.pq_pubkey()));

        let genuine = document_of(&armored, &alice);
        assert!(genuine.schema_version == 3 && genuine.signature.is_none());
        let bytes = genuine.signing_bytes().unwrap();
        let [ed, pq] = Signature::create_both(&alice, "alice", &bytes);
        let [bob_ed, bob_pq] = Signature::create_both(&bob, "bob", &bytes);
        let forged = Signature {
            signature: bob_pq.signature.clone(),
            ..pq.clone()
        };
        let with = |one: Option<&Signature>, two: Option<[&Signature; 2]>| {
            let mut document = document_of(&armored, &alice);
            document.signature = one.cloned();
            document.signatures = two.map(|two| two.map(Clone::clone));
            open(
                &reseal(&document, &r.recipients().unwrap()),
                &alice,
                &r,
                "development",
            )
        };
        assert!(with(None, Some([&ed, &pq])).is_ok());
        for (one, two) in [
            (None, None),
            (Some(&ed), None),
            (Some(&ed), Some([&ed, &pq])),
            (None, Some([&pq, &ed])),
            (None, Some([&ed, &ed])),
            (None, Some([&ed, &bob_pq])),
            (None, Some([&bob_ed, &pq])),
            (None, Some([&ed, &forged])),
        ] {
            let err = with(one, two).unwrap_err();
            assert!(matches!(err, Error::VaultOrigin(_)), "{err:?}");
        }
    }

    /// A member whose post-quantum key the roster does not have reads and does not write, so an
    /// Ed25519 signature in their name is worth nothing.
    #[test]
    fn a_member_without_a_post_quantum_key_in_the_roster_reads_only() {
        let [alice, bob] = [(); 2].map(|()| Identity::generate().unwrap());
        let r = dual_roster(&[(&alice, "alice"), (&bob, "bob")], &["bob"]);
        let armored = sample().encrypt(&r, &alice).unwrap();
        assert!(open(&armored, &bob, &r, "development").is_ok());
        let err = sample().encrypt(&r, &bob).unwrap_err().to_string();
        assert!(err.contains("bitfort keygen"), "{err}");
        let mut document = document_of(&armored, &bob);
        document.sign(&bob, "bob").unwrap();
        let signed = reseal(&document, &r.recipients().unwrap());
        assert!(open(&signed, &alice, &r, "development").is_err());
    }

    /// With no git history to compare with, too.
    #[test]
    fn the_schema_of_a_vault_goes_with_that_of_its_roster() {
        let alice = Identity::generate().unwrap();
        let older = roster(&[(&alice, "alice")]);
        let dual = dual_roster(&[(&alice, "alice")], &[]);
        for (written_for, schema, beside) in [(&older, 3, &older), (&dual, 2, &dual)] {
            let armored = sample().encrypt(written_for, &alice).unwrap();
            let mut document = document_of(&armored, &alice);
            document.schema_version = schema;
            document.signature = None;
            document.signatures = None;
            document.sign(&alice, "alice").unwrap();
            let changed = reseal(&document, &beside.recipients().unwrap());
            let err = open(&changed, &alice, beside, "development").unwrap_err();
            assert!(err.to_string().contains("does not go with"), "{err}");
        }
    }

    #[test]
    fn a_payload_has_its_signatures_in_the_field_of_its_schema() {
        let alice = Identity::generate().unwrap();
        for (r, dual) in [
            (roster(&[(&alice, "alice")]), false),
            (dual_roster(&[(&alice, "alice")], &[]), true),
        ] {
            let mut document = document_of(&sample().encrypt(&r, &alice).unwrap(), &alice);
            assert!(document.signatures().is_ok());
            let bytes = document.signing_bytes().unwrap();
            document.signature = dual.then(|| Signature::create(&alice, "alice", &bytes));
            document.signatures = (!dual).then(|| Signature::create_both(&alice, "alice", &bytes));
            assert!(document.signatures().is_err());
        }
    }

    /// Whoever forges Ed25519 can sign an old payload again. It stays the same payload, so the
    /// history still shows that it was replaced.
    #[test]
    fn another_ed25519_signature_does_not_change_the_payload_id() {
        let [alice, bob] = [(); 2].map(|()| Identity::generate().unwrap());
        let r = dual_roster(&[(&alice, "alice")], &[]);
        let armored = sample().encrypt(&r, &alice).unwrap();
        let mut document = document_of(&armored, &alice);
        let bytes = document.signing_bytes().unwrap();
        let id = document.payload_id(&bytes);
        assert!(id.is_some());
        document.signatures.as_mut().unwrap()[0] = Signature::create(&bob, "bob", &bytes);
        assert_eq!(document.payload_id(&bytes), id);
        document.sign(&bob, "bob").unwrap();
        assert_ne!(document.payload_id(&bytes), id);
    }

    /// What a committed payload says of its roster counts only when the signature verifies.
    #[test]
    fn a_committed_vault_names_its_roster_only_when_the_signature_verifies() {
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();
        let named_roster = |armored: &str| {
            open_committed(armored.as_bytes(), alice.as_ref())
                .unwrap()
                .named_roster
        };
        let named = NamedRoster {
            digest: r.digest().unwrap(),
            signer: alice.sign_pubkey(),
            pq_signer: None,
        };
        assert_eq!(named_roster(&armored), Some(named));
        let mut document = document_of(&armored, &alice);
        document.roster_version += 1;
        let changed = reseal(&document, &r.recipients().unwrap());
        assert_eq!(named_roster(&changed), None);
    }

    #[test]
    fn encrypting_as_a_non_member_is_rejected() {
        let alice = Identity::generate().unwrap();
        let outsider = Identity::generate().unwrap();
        let err = sample()
            .encrypt(&roster(&[(&alice, "alice")]), &outsider)
            .unwrap_err();
        assert!(
            matches!(&err, Error::Encrypt(m) if m.contains("not a member")),
            "expected a membership rejection, got {err:?}"
        );
    }

    #[test]
    fn encrypting_against_another_environments_roster_is_rejected() {
        let alice = Identity::generate().unwrap();
        let mut production = roster(&[(&alice, "alice")]);
        production.env = "production".into();
        let err = sample().encrypt(&production, &alice).unwrap_err();
        assert!(
            matches!(&err, Error::Encrypt(m) if m.contains("env mismatch")),
            "expected an env rejection, got {err:?}"
        );
    }

    #[test]
    fn a_name_that_is_not_an_env_var_name_is_refused_on_the_way_in() {
        // Finding 1.3: `export --format shell` emits the name verbatim, so this one is a
        // second command under the documented `eval "$(bitfort export --format shell)"`.
        let mut v = Vault::new("development");
        let err = v.set("BAD; touch /tmp/PWNED #", "boom").unwrap_err();
        assert!(
            matches!(&err, Error::VaultContent(m) if m.contains("BAD; touch")),
            "expected a name rejection, got {err:?}"
        );
        assert!(v.vars().is_empty(), "the rejected name must not be stored");

        // `resolve` builds a vault from a union of two decrypted maps, so `with_vars` is the
        // second way in and applies the same rule.
        let merged = BTreeMap::from([("9lives".to_string(), "x".to_string())]);
        assert!(matches!(
            Vault::with_vars("development", merged),
            Err(Error::VaultContent(_))
        ));
    }

    #[test]
    fn a_signed_payload_with_a_crafted_name_is_refused_on_decrypt() {
        // The CLI refuses such a name before it is stored, so producing one takes a member
        // writing the payload by hand. That is exactly why the check is at this boundary too,
        // and why it runs after the signature: the report names bad content, not a forgery.
        let alice = Identity::generate().unwrap();
        let r = roster(&[(&alice, "alice")]);
        let armored = sample().encrypt(&r, &alice).unwrap();

        let mut document = document_of(&armored, &alice);
        document
            .vars
            .to_mut()
            .insert("BAD; touch /tmp/PWNED #".into(), "boom".into());
        document.sign(&alice, "alice").unwrap();
        let crafted = reseal(&document, &r.recipients().unwrap());

        let err = open(&crafted, &alice, &r, "development").unwrap_err();
        assert!(
            matches!(&err, Error::VaultContent(m) if m.contains("not a valid environment variable name")),
            "expected a content rejection, got {err:?}"
        );
    }

    #[test]
    fn debug_prints_names_but_no_values() {
        let rendered = format!("{:?}", sample());
        assert!(rendered.contains("API_KEY"), "names are useful: {rendered}");
        assert!(
            !rendered.contains("sk-test-123"),
            "value leaked: {rendered}"
        );
        assert!(
            !rendered.contains("postgres://localhost/app"),
            "value leaked: {rendered}"
        );
    }

    #[test]
    fn process_control_names_are_recognized() {
        for key in [
            "PATH",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "PERL5LIB",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "GIT_CONFIG_GLOBAL",
            "BITFORT_IDENTITY",
        ] {
            assert!(is_process_control_key(key), "{key} should be refused");
        }
        // Ordinary secrets that only look close: the prefixes need their underscore.
        for key in ["DATABASE_URL", "GITHUB_TOKEN", "PATHOLOGY", "NODE_ENV"] {
            assert!(!is_process_control_key(key), "{key} should be allowed");
        }
    }

    #[test]
    fn ciphertext_does_not_leak_plaintext() {
        let alice = Identity::generate().unwrap();
        let armored = sample()
            .encrypt(&roster(&[(&alice, "alice")]), &alice)
            .unwrap();
        assert!(!armored.contains("postgres://localhost/app"));
        assert!(!armored.contains("sk-test-123"));
    }
}
