//! The signed team roster (`keys.json`). A roster lists the public identities
//! authorized for one environment. Changes are signed with Ed25519, and from
//! schema 3 on with SLH-DSA too, over an RFC 8785 (JCS) canonicalization with a domain tag, and verified against a
//! maintainer chain rooted at the pinned trust anchor. See docs/SPEC.md §4.3, §5.

use std::borrow::Cow;
use std::collections::HashSet;

use base64::Engine;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::clock;
use crate::dual;
use crate::error::{Error, Result};
use crate::identity::{
    anchor_of, anchors_agree, fingerprint_of, is_dual_anchor, short_anchor, Identity, B64,
    SIGN_PUBKEY_PREFIX,
};

/// Current `keys.json` schema (mirrors `config`/`vault`; checked on every load).
pub const SCHEMA_VERSION: u32 = 3;
/// The first schema with two signatures: rosters, vaults and `config.toml` change to it together
/// (docs/SPEC.md §4.6).
pub(crate) const DUAL_SCHEMA: u32 = 3;
/// Domain-separation tag prepended to the JCS bytes before signing, so a roster
/// signature can never be confused with a signature over any other BitFort payload.
pub(crate) const SIGNING_DOMAIN: &[u8] = b"bitfort-roster-v1\n";

/// A member's authority within an environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Member,
    Maintainer,
}

/// What holds a member's key, as a maintainer says (docs/SPEC.md §4.3). It decides nothing.
///
/// Any word of 1 to 32 letters a-z is one, so that a kind of a later build is read, signed again as
/// it is, and shown. Commands let a user choose only the first three below.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Kind(Cow<'static, str>);

impl Kind {
    pub const PERSON: Self = Self(Cow::Borrowed("person"));
    pub const AGENT: Self = Self(Cow::Borrowed("agent"));
    pub const SERVICE: Self = Self(Cow::Borrowed("service"));
    /// No maintainer has said.
    pub const UNKNOWN: Self = Self(Cow::Borrowed("unknown"));

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&self.0)
    }
}

impl From<Kind> for String {
    fn from(kind: Kind) -> Self {
        kind.0.into_owned()
    }
}

impl TryFrom<String> for Kind {
    type Error = &'static str;

    /// The error does not quote the value, which anyone who can write the file or the invite chose.
    fn try_from(word: String) -> std::result::Result<Self, Self::Error> {
        let letters = word.bytes().all(|b| b.is_ascii_lowercase());
        if letters && (1..=32).contains(&word.len()) {
            Ok(Self(Cow::Owned(word)))
        } else {
            Err("a kind is 1 to 32 lowercase letters")
        }
    }
}

/// Read a field that some schemas do not have. With `#[serde(default)]` a missing one is `None`,
/// and `null`, which an `Option` alone reads as missing too, is an error.
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    field: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(field).map(Some)
}

/// One authorized identity (public keys only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    pub enc_pubkey: String,
    pub sign_pubkey: String,
    /// The post-quantum signing key, which schema 3 and only that has ([`Roster::check_shape`]).
    /// `Some(None)`, `null` in the file, says that the roster does not have the key: this member
    /// reads and signs nothing.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_pubkey: Option<Option<String>>,
    pub role: Role,
    /// `None` in a roster of schema 1, and only there ([`Roster::check_shape`]).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<Kind>,
    pub added_by: String,
    pub added_at: String,
}

impl Member {
    /// What holds the key: [`Kind::UNKNOWN`] for a member of a schema 1 roster.
    pub fn kind(&self) -> Kind {
        self.kind.clone().unwrap_or(Kind::UNKNOWN)
    }

    /// The post-quantum signing key, when the roster has it.
    pub fn pq_pubkey(&self) -> Option<&str> {
        self.pq_pubkey.as_ref()?.as_deref()
    }

    /// The trust anchor that this member's keys give ([`anchor_of`]).
    pub(crate) fn anchor(&self) -> String {
        anchor_of(&self.enc_pubkey, &self.sign_pubkey, self.pq_pubkey())
    }

    /// The key fingerprint, for display ([`fingerprint_of`]).
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.enc_pubkey, &self.sign_pubkey, self.pq_pubkey())
    }
}

/// The longest display name a member may carry. A name is a label inside a signed payload,
/// so its size is bounded like every other field there.
pub const MAX_MEMBER_NAME: usize = 64;

/// Reject a member display name that is not printable ASCII (docs/SPEC.md §5.2).
///
/// The name is chosen by whoever mints the invite, travels inside the signed roster, and is
/// printed back by `member list`. Three attacks follow from an unchecked name. A newline
/// renders one member as two rows, and the second row reads as a member nobody added. A bidi
/// control reorders what a reviewer reads. An invisible letter, such as U+3164 HANGUL FILLER,
/// makes two members look identical, so a maintainer who runs `member rm ci` removes the real
/// member and leaves the impostor holding a vault seat. The roster signature covers all of
/// this text, so verification cannot catch it: the name is refused before it is signed.
///
/// The rule is printable ASCII, U+0020 through U+007E. Every character in that range is
/// visible and takes one column, which no wider rule can promise.
pub fn validate_member_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::MemberName("a name is required".into()));
    }
    if name != name.trim() {
        return Err(Error::MemberName(
            "a name may not start or end with whitespace".into(),
        ));
    }
    let len = name.chars().count();
    if len > MAX_MEMBER_NAME {
        return Err(Error::MemberName(format!(
            "{len} characters; the limit is {MAX_MEMBER_NAME}"
        )));
    }
    match name.chars().find(|c| !is_printable(*c)) {
        Some(c) => Err(Error::MemberName(format!(
            "contains U+{:04X}; a name is printable ASCII, U+0020 to U+007E",
            c as u32
        ))),
        None => Ok(()),
    }
}

/// Printable ASCII: U+0020 through U+007E.
fn is_printable(c: char) -> bool {
    matches!(c, '\u{20}'..='\u{7E}')
}

/// A roster name rendered safe to print: every character [`validate_member_name`] refuses
/// becomes U+FFFD. A `keys.json` written by an older build, or by a patched client, can hold
/// a newline or an escape sequence, and a read path prints what it finds. The replacement is
/// visible, so a reviewer sees that the name carries something the rule refuses.
pub fn display_name(name: &str) -> String {
    name.chars()
        .map(|c| if is_printable(c) { c } else { '\u{FFFD}' })
        .collect()
}

/// A detached signature, Ed25519 or SLH-DSA, over a payload's signing bytes. One shape for both signed
/// payloads - the roster (`keys.json`) and the vault - so there is a single signature idiom
/// on disk and a single verification routine behind it.
///
/// `signer` is a display name only. It sits outside the signing bytes, so a tamperer can
/// rewrite it; `sign_pubkey` is what verification uses, and callers that display an author
/// resolve the name from the verified roster instead of trusting this field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub signer: String,
    pub sign_pubkey: String,
    pub signature: String,
}

/// The signing bytes for any BitFort payload: a domain-separation tag followed by the RFC
/// 8785 (JCS) canonicalization of `view`.
///
/// One function, because invariant 4 makes these bytes load-bearing: a payload that builds
/// them even slightly differently verifies against nothing, silently. The roster and the
/// vault pass their own tag and their own signing view.
pub(crate) fn signing_bytes(domain: &[u8], view: &impl Serialize) -> Result<Vec<u8>> {
    let canonical = serde_jcs::to_vec(view).map_err(Error::serde)?;
    let mut bytes = Vec::with_capacity(domain.len() + canonical.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

impl Signature {
    /// Sign `signing_bytes` with the Ed25519 key of `identity`, labelled with the signer's display
    /// name.
    pub(crate) fn create(
        identity: &Identity,
        signer: impl Into<String>,
        signing_bytes: &[u8],
    ) -> Self {
        Self {
            signer: signer.into(),
            sign_pubkey: identity.sign_pubkey(),
            signature: B64.encode(identity.sign(signing_bytes).to_bytes()),
        }
    }

    /// Sign `signing_bytes` with both keys of `identity`: the Ed25519 signature, then the SLH-DSA
    /// one.
    pub(crate) fn create_both(
        identity: &Identity,
        signer: impl Into<String>,
        signing_bytes: &[u8],
    ) -> [Self; 2] {
        let ed25519 = Self::create(identity, signer, signing_bytes);
        let slh_dsa = Self {
            signer: ed25519.signer.clone(),
            sign_pubkey: identity.pq_pubkey(),
            signature: identity.sign_pq(signing_bytes),
        };
        [ed25519, slh_dsa]
    }

    /// Whether this signature verifies over `signing_bytes`. Any parse failure means "does
    /// not verify" (never a panic), so malformed key or signature material cannot bypass
    /// the check. The algorithm is the one of the key: a caller compares the key with that of a
    /// member first.
    pub(crate) fn verifies(&self, signing_bytes: &[u8]) -> bool {
        let verifies = if self.is_pq() {
            dual::pq_verifies
        } else {
            dual::ed25519_verifies
        };
        verifies(&self.sign_pubkey, &self.signature, signing_bytes)
    }

    /// The signature itself, decoded. `None` when it is not base64 of the length its key gives.
    pub(crate) fn bytes(&self) -> Option<Vec<u8>> {
        let length = if self.is_pq() {
            dual::PQ_SIGNATURE_LEN
        } else {
            64
        };
        let bytes = B64.decode(&self.signature).ok()?;
        (bytes.len() == length).then_some(bytes)
    }

    fn is_pq(&self) -> bool {
        self.sign_pubkey.starts_with(dual::PQ_PUBKEY_PREFIX)
    }
}

/// Whether `signatures` are the two of `member` over `signing_bytes`: exactly the Ed25519 one and
/// then the SLH-DSA one, each with the key that `member` has for it. A member whose post-quantum
/// key the roster does not have signs nothing (docs/SPEC.md §4.3).
pub(crate) fn both_by(signatures: &[Signature], member: &Member, signing_bytes: &[u8]) -> bool {
    let [ed25519, slh_dsa] = signatures else {
        return false;
    };
    ed25519.sign_pubkey == member.sign_pubkey
        && member.pq_pubkey() == Some(&slh_dsa.sign_pubkey)
        && ed25519.verifies(signing_bytes)
        && slh_dsa.verifies(signing_bytes)
}

/// Whether `signatures` hold the Ed25519 one of `member` over `signing_bytes`, which is enough before
/// schema 3 only.
pub(crate) fn one_by(signatures: &[Signature], member: &Member, signing_bytes: &[u8]) -> bool {
    signatures
        .iter()
        .any(|s| s.sign_pubkey == member.sign_pubkey && s.verifies(signing_bytes))
}

/// The `keys.json` document for one environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    pub schema_version: u32,
    pub project_id: String,
    pub env: String,
    pub roster_version: u64,
    /// Hex SHA-256 of the predecessor's [`Roster::signing_bytes`], or `None` at version 1.
    /// This is what makes the chain in `chain.json` tamper-evident: a link cannot be
    /// swapped or dropped without breaking the successor's digest (docs/SPEC.md §4.3).
    pub prev_digest: Option<String>,
    /// When this version was signed, by the clock of the signer. A claim: nothing checks it, and no
    /// rule may order two rosters by it. `None` in schema 1, and in one not signed yet.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub signed_at: Option<String>,
    /// The `sign_pubkey` of the maintainer who signed this version. Only a signature by this key
    /// verifies, so no other maintainer can take the place of the signer. `None` as `signed_at` is.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub signed_by: Option<String>,
    pub members: Vec<Member>,
    #[serde(default)]
    pub signatures: Vec<Signature>,
}

/// The subset of the roster that is actually signed. Serialized via JCS; the field
/// order here is irrelevant because JCS sorts object keys.
///
/// `schema_version` is inside the signed set: leaving it out let a repo-write attacker
/// rewrite it while keeping the signature valid. `prev_digest` is always serialized, as
/// `null` at version 1 - never elided by `skip_serializing_if`, because signing bytes that
/// depend on whether a field is present are not deterministic (invariant 4). `signed_at`,
/// `signed_by` and the `kind` of a member are there from schema 2 on, and the `pq_pubkey` of a member
/// from schema 3 on, so the signed `schema_version` decides on them, never a value: [`Roster::check_shape`] refuses any other mix.
#[derive(Serialize)]
struct SigningView<'a> {
    schema_version: u32,
    project_id: &'a str,
    env: &'a str,
    roster_version: u64,
    prev_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by: Option<&'a str>,
    members: &'a [Member],
}

impl Roster {
    /// Create an unsigned version-1 roster. The caller signs it with the initializer's
    /// identity via [`Roster::sign`]; that identity's anchor becomes the pinned root. Its schema is
    /// the one whose fields the members have: schema 3 when they have a `pq_pubkey`, else 2.
    pub fn new_v1(
        project_id: impl Into<String>,
        env: impl Into<String>,
        initial_members: Vec<Member>,
    ) -> Self {
        let dual = initial_members.iter().any(|m| m.pq_pubkey.is_some());
        Self {
            schema_version: if dual { DUAL_SCHEMA } else { 2 },
            project_id: project_id.into(),
            env: env.into(),
            roster_version: 1,
            prev_digest: None,
            signed_at: None,
            signed_by: None,
            members: initial_members,
            signatures: Vec::new(),
        }
    }

    /// Parse a roster from its JSON bytes, rejecting a `schema_version` newer than this
    /// build understands. The single deserialization chokepoint for `keys.json`, mirroring
    /// [`crate::config::Config::from_toml`] and [`crate::vault::Vault::decrypt`], so every
    /// load path validates the schema without repeating the check.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let roster: Self = crate::error::from_json("roster", bytes, SCHEMA_VERSION)?;
        roster.check_shape()?;
        Ok(roster)
    }

    /// Refuse a roster that does not have exactly the fields of its schema, each in its form: a
    /// field of a later schema is one that the signature does not cover (docs/SPEC.md §4.3).
    pub(crate) fn check_shape(&self) -> Result<()> {
        crate::error::check_schema("roster", self.schema_version, SCHEMA_VERSION)?;
        let refuse = |why: &str| {
            Err(Error::Serde(format!(
                "a roster of schema v{} {why}",
                self.schema_version
            )))
        };
        let dual = self.has_two_signatures();
        if self.members.iter().any(|m| m.pq_pubkey.is_some() != dual) {
            return refuse(if dual {
                "needs a `pq_pubkey`, which can be null, for each member"
            } else {
                "has no `pq_pubkey`"
            });
        }
        match self.schema_version {
            0 => refuse("is not valid; schemas start at 1"),
            1 if self.signed_at.is_some()
                || self.signed_by.is_some()
                || self.members.iter().any(|m| m.kind.is_some()) =>
            {
                refuse("has no `kind`, `signed_at` or `signed_by`")
            }
            1 => Ok(()),
            _ => {
                if !self.signed_at.as_deref().is_some_and(clock::is_rfc3339) {
                    return refuse("needs `signed_at` in the form YYYY-MM-DDThh:mm:ssZ");
                }
                if !self
                    .signed_by
                    .as_deref()
                    .is_some_and(|key| verifying_key(key).is_ok())
                {
                    return refuse("needs the signing key of the signer in `signed_by`");
                }
                if self.members.iter().any(|m| m.kind.is_none()) {
                    return refuse("needs a `kind` for each member");
                }
                Ok(())
            }
        }
    }

    /// Whether this roster, and each vault written for it, has two signatures.
    pub fn has_two_signatures(&self) -> bool {
        self.schema_version >= DUAL_SCHEMA
    }

    /// The exact bytes signed and verified: domain tag followed by JCS of the
    /// signing view (everything except `signatures`). An error for a roster without the fields of
    /// its schema, such as one of schema 2 that is not signed yet.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.check_shape()?;
        signing_bytes(
            SIGNING_DOMAIN,
            &SigningView {
                schema_version: self.schema_version,
                project_id: &self.project_id,
                env: &self.env,
                roster_version: self.roster_version,
                prev_digest: self.prev_digest.as_deref(),
                signed_at: self.signed_at.as_deref(),
                signed_by: self.signed_by.as_deref(),
                members: &self.members,
            },
        )
    }

    /// Hex SHA-256 of this roster's signing bytes - the value a successor pins in its
    /// `prev_digest`. Two rosters share a digest only if they sign identical bytes.
    pub fn digest(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(self.signing_bytes()?)))
    }

    /// Sign this version as `identity`, now. The signed bytes name the signer and the time, so this
    /// replaces a signature that is there.
    pub fn sign(&mut self, identity: &Identity, signer_name: impl Into<String>) -> Result<()> {
        self.signed_at = Some(clock::now_rfc3339());
        self.signed_by = Some(identity.sign_pubkey());
        let bytes = self.signing_bytes()?;
        self.signatures = if self.has_two_signatures() {
            Signature::create_both(identity, signer_name, &bytes).into()
        } else {
            vec![Signature::create(identity, signer_name, &bytes)]
        };
        Ok(())
    }

    /// Begin an amendment: a clone at the next `roster_version`, pinning this roster as its
    /// predecessor and clearing the stale signatures, ready for the caller to edit `members` and
    /// re-sign. It keeps the schema, except that schema 1 becomes 2, where a member is
    /// [`Kind::UNKNOWN`]: schema 3 is for one command alone (docs/SPEC.md §4.6). Bumping the
    /// version, pinning the digest, and dropping old signatures together keep a mutation from ever
    /// producing a roster that reuses a version, skips a predecessor, or carries a signature over
    /// different bytes (docs/SPEC.md §5.2).
    pub fn amend(&self) -> Result<Roster> {
        let mut next = Roster {
            schema_version: self.schema_version.max(2),
            roster_version: self.roster_version.checked_add(1).ok_or_else(|| {
                Error::Verification("roster version would overflow; cannot amend".into())
            })?,
            prev_digest: Some(self.digest()?),
            signed_at: None,
            signed_by: None,
            signatures: Vec::new(),
            ..self.clone()
        };
        for member in &mut next.members {
            member.kind.get_or_insert(Kind::UNKNOWN);
        }
        Ok(next)
    }

    /// The next roster in schema 3, unsigned, in which `identity` alone has a post-quantum key: nobody
    /// else can derive theirs (docs/SPEC.md §4.6). `identity` must be a member.
    pub fn amend_to_two_signatures(&self, identity: &Identity) -> Result<Roster> {
        let mut next = self.amend()?;
        next.schema_version = DUAL_SCHEMA;
        let sign_pubkey = identity.sign_pubkey();
        for member in &mut next.members {
            let own = member.sign_pubkey == sign_pubkey;
            member.pq_pubkey = Some(own.then(|| identity.pq_pubkey()));
        }
        Ok(next)
    }

    /// Maintainer members.
    pub fn maintainers(&self) -> impl Iterator<Item = &Member> {
        self.members.iter().filter(|m| m.role == Role::Maintainer)
    }

    /// The maintainers of this roster whose signature makes one at `version` valid. This is the
    /// roster before that one, or for version 1 that roster itself, where only the holder of the
    /// trust anchor counts.
    pub(crate) fn authors_of<'a>(
        &'a self,
        version: u64,
        anchor: &'a str,
    ) -> impl Iterator<Item = &'a Member> {
        self.maintainers()
            .filter(move |m| version != 1 || anchors_agree(&m.anchor(), anchor))
    }

    /// The members of this roster, the first one of schema 3 in its line, whose signatures make it
    /// valid. No roster before it has a post-quantum key, so the key is the one in this roster, and
    /// only an anchor over three keys pins it. The member was a maintainer in `previous` with the
    /// same two other keys. While the project has an older anchor, the upgrade is not finished, and
    /// a maintainer alone is enough, as for each other roster of that format (docs/SPEC.md §5.1).
    fn upgraders<'a>(
        &'a self,
        previous: &'a Roster,
        anchor: &'a str,
    ) -> impl Iterator<Item = &'a Member> {
        self.maintainers().filter(move |m| {
            let same = |p: &Member| p.sign_pubkey == m.sign_pubkey && p.enc_pubkey == m.enc_pubkey;
            previous.maintainers().any(same) && (!is_dual_anchor(anchor) || m.anchor() == anchor)
        })
    }

    /// The member holding this signing public key, if any. The canonical "who is this
    /// identity in the roster" lookup, so callers don't re-scan `members` by hand.
    pub fn member_by_sign_pubkey(&self, sign_pubkey: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.sign_pubkey == sign_pubkey)
    }

    /// The member holding this encryption public key, if any: the one whose seat the vault is
    /// addressed to.
    pub fn member_by_enc_pubkey(&self, enc_pubkey: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.enc_pubkey == enc_pubkey)
    }

    /// The member holding this post-quantum public key, if any. Two members with one key make a roster
    /// that does not verify.
    pub fn member_by_pq_pubkey(&self, pq_pubkey: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|m| m.pq_pubkey().is_some_and(|own| own == pq_pubkey))
    }

    /// Parse every member's `enc_pubkey` into an `age` recipient, for encrypting the
    /// vault to the whole roster. A single malformed key fails the batch rather than
    /// silently dropping a recipient (which would lock that member out).
    pub fn recipients(&self) -> Result<Vec<age::pq::Recipient>> {
        self.members
            .iter()
            .map(|m| {
                parse_enc_pubkey(&m.enc_pubkey).map_err(|e| {
                    Error::InvalidKey(format!(
                        "member '{}' enc_pubkey: {e}",
                        display_name(&m.name)
                    ))
                })
            })
            .collect()
    }

    /// Whether one of `authors` signed this roster, with the keys that their entry gives: both
    /// signatures from schema 3 on. The entries come from the roster that decides, never from this
    /// one, except at version 1, where the trust anchor covers the keys.
    ///
    /// This is not roster verification - it answers only "did one of these members sign these
    /// bytes". The anti-rollback ceiling uses it to decide whether a committed revision is
    /// worth counting, without reconstructing a chain for a version it may have no
    /// predecessors for (see [`crate::project`]).
    pub fn is_signed_by_any<'a>(
        &self,
        authors: impl IntoIterator<Item = &'a Member>,
    ) -> Result<bool> {
        let bytes = self.signing_bytes()?;
        Ok(authors
            .into_iter()
            .filter(|m| {
                self.signed_by
                    .as_ref()
                    .is_none_or(|by| *by == m.sign_pubkey)
            })
            .any(|m| {
                if self.has_two_signatures() {
                    both_by(&self.signatures, m, &bytes)
                } else {
                    one_by(&self.signatures, m, &bytes)
                }
            }))
    }

    /// The 128-bit anchors that this roster verifies against as a version 1 and that have the short
    /// form of `anchor`. None for a later version.
    pub(crate) fn signed_anchors(&self, anchor: &str) -> Vec<String> {
        let short = short_anchor(anchor);
        self.first_anchors(|own| short_anchor(own) == short)
    }

    /// The anchor of the maintainer who signed this roster.
    pub(crate) fn signer_anchor(&self) -> Option<String> {
        self.maintainers()
            .find(|m| self.is_signed_by_any([*m]).unwrap_or(false))
            .map(Member::anchor)
    }

    /// The 128-bit anchors that `wanted` accepts and that this roster verifies against as a version 1.
    pub(crate) fn first_anchors(&self, wanted: impl Fn(&str) -> bool) -> Vec<String> {
        // Any other needs the one before it, and parsing its keys to find that out is slow.
        if self.roster_version != 1 {
            return Vec::new();
        }
        self.maintainers()
            .map(Member::anchor)
            .filter(|anchor| wanted(anchor) && self.verify(None, anchor, 0, &self.env).is_ok())
            .collect()
    }

    /// Verify this roster.
    ///
    /// - `previous`: the immediately-preceding valid roster (`None` when verifying
    ///   version 1). Must be exactly `roster_version - 1`.
    /// - `anchor_fingerprint`: the pinned trust anchor (docs/SPEC.md §5.1), of which the short
    ///   form is compared on its 64 bits.
    /// - `highest_known_version`: the anti-rollback ceiling, the greatest `roster_version`
    ///   committed for this environment (0 if unknown); a lower current version is a rejected
    ///   downgrade.
    /// - `expected_env`: the environment directory this roster was loaded from.
    pub fn verify(
        &self,
        previous: Option<&Roster>,
        anchor_fingerprint: &str,
        highest_known_version: u64,
        expected_env: &str,
    ) -> Result<()> {
        self.verify_with(
            previous,
            anchor_fingerprint,
            highest_known_version,
            expected_env,
            &mut HashSet::new(),
        )
    }

    /// [`Self::verify`], which skips the parse of each member key in `parsed` and adds each key
    /// that passes it. Whether a key string parses depends on the string alone, and the rosters of
    /// a chain repeat the keys of the ones before them. No signature check is skipped.
    pub(crate) fn verify_with<'a>(
        &'a self,
        previous: Option<&Roster>,
        anchor_fingerprint: &str,
        highest_known_version: u64,
        expected_env: &str,
        parsed: &mut HashSet<MemberKey<'a>>,
    ) -> Result<()> {
        if self.env != expected_env {
            return Err(Error::Verification(format!(
                "env mismatch: roster says '{}', loaded from '{}'",
                // Checked before any signature, so anyone who can write the file chose it.
                display_name(&self.env),
                expected_env
            )));
        }

        // Versions start at 1, so 0 is not a roster this chain can ever hold. Refused by name
        // rather than left to fall through the adjacency check, which would report it as a
        // missing predecessor and send the reader looking for the wrong problem.
        if self.roster_version == 0 {
            return Err(Error::Verification(
                "roster version 0 is not valid; versions start at 1".into(),
            ));
        }

        // Anti-rollback: never accept a roster older than one we have already seen.
        if self.roster_version < highest_known_version {
            return Err(Error::Verification(format!(
                "downgrade rejected: version {} is below the highest seen version {}",
                self.roster_version, highest_known_version
            )));
        }

        // A roster with no maintainers can never authorize a successor, permanently
        // bricking the chain; refuse to accept one in the first place.
        if self.maintainers().next().is_none() {
            return Err(Error::Verification("roster has no maintainers".into()));
        }

        if self.has_two_signatures() {
            let keys: Vec<&str> = self.members.iter().filter_map(Member::pq_pubkey).collect();
            if keys.iter().collect::<HashSet<_>>().len() < keys.len() {
                return Err(Error::Verification(
                    "two members have the same pq_pubkey".into(),
                ));
            }
            // As with no maintainer at all: nobody could sign the next roster.
            if self.maintainers().all(|m| m.pq_pubkey().is_none()) {
                return Err(Error::Verification(
                    "no maintainer has a pq_pubkey, so nobody can sign the next roster".into(),
                ));
            }
        }

        // Every check that compares keys compares strings, so each key may have one encoding.
        for m in &self.members {
            let name = display_name(&m.name);
            let enc = MemberKey::Enc(&m.enc_pubkey);
            if !parsed.contains(&enc) {
                parse_enc_pubkey(&m.enc_pubkey)
                    .map_err(|e| Error::Verification(format!("member '{name}' enc_pubkey: {e}")))?;
                parsed.insert(enc);
            }
            let sign = MemberKey::Sign(&m.sign_pubkey);
            if !parsed.contains(&sign) {
                verifying_key(&m.sign_pubkey).map_err(|e| {
                    Error::Verification(format!("member '{name}' sign_pubkey: {e}"))
                })?;
                parsed.insert(sign);
            }
            if let Some(pq) = m.pq_pubkey() {
                dual::pq_verifying_key(pq)
                    .map_err(|e| Error::Verification(format!("member '{name}' pq_pubkey: {e}")))?;
            }
        }

        // The members allowed to authorize *this* roster.
        let authorized: Vec<&Member> = if self.roster_version == 1 {
            // Bootstrapping: v1 must be self-signed by a maintainer whose identity anchor
            // (both public keys) equals the pinned anchor. Binding the signing key is what
            // stops a repo-write attacker from copying the public enc key and pairing it
            // with their own signing key.
            if self.prev_digest.is_some() {
                return Err(Error::Verification(
                    "version 1 must not pin a predecessor digest".into(),
                ));
            }
            let anchored: Vec<&Member> = self.authors_of(1, anchor_fingerprint).collect();
            if anchored.is_empty() {
                return Err(Error::Verification(
                    "version 1 has no maintainer matching the trust anchor".into(),
                ));
            }
            anchored
        } else {
            // Forward chain: authority comes from the immediately-preceding roster's
            // maintainers. Strict adjacency forces callers to walk the chain one link at
            // a time, so a stale older snapshot can't resurrect a removed maintainer.
            let prev = previous.ok_or_else(|| {
                Error::Verification("missing previous roster for version > 1".into())
            })?;
            if prev.project_id != self.project_id || prev.env != self.env {
                return Err(Error::Verification(
                    "previous roster is for a different project/environment".into(),
                ));
            }
            // Subtract on this side rather than adding on the other: a `previous` at
            // `u64::MAX` is reachable through the public API, and `prev.roster_version + 1`
            // panics on it in a debug build.
            if self.roster_version.checked_sub(1) != Some(prev.roster_version) {
                return Err(Error::Verification(format!(
                    "previous roster must be version {}, got {}",
                    self.roster_version.saturating_sub(1),
                    prev.roster_version
                )));
            }
            // Pin the predecessor by content, not just by version. Adjacency alone lets a
            // repo-write attacker substitute a different, differently-signed v(N-1) into the
            // chain file; the digest makes that substitution break this link.
            let pinned = self.prev_digest.as_deref().ok_or_else(|| {
                Error::Verification(format!(
                    "roster v{} does not pin its predecessor's digest",
                    self.roster_version
                ))
            })?;
            // Read as schema 1, a roster shows no kinds and no signer, so the line may not go back.
            if self.schema_version < prev.schema_version {
                return Err(Error::Verification(format!(
                    "roster v{} has schema v{}, older than schema v{} of the roster before it",
                    self.roster_version, self.schema_version, prev.schema_version
                )));
            }
            if pinned != prev.digest()? {
                return Err(Error::Verification(format!(
                    "roster v{} pins a different v{} than the chain holds",
                    self.roster_version, prev.roster_version
                )));
            }
            if self.has_two_signatures() && !prev.has_two_signatures() {
                self.upgraders(prev, anchor_fingerprint).collect()
            } else {
                prev.authors_of(self.roster_version, anchor_fingerprint)
                    .collect()
            }
        };

        if self.is_signed_by_any(authorized)? {
            Ok(())
        } else {
            Err(Error::Verification(
                "no valid signature from an authorized maintainer".into(),
            ))
        }
    }
}

/// A public key of a member, as the roster spells it, that [`Roster::verify_with`] has parsed. The
/// two kinds have different parsers, so a string that passed as one is no answer for the other.
#[derive(PartialEq, Eq, Hash)]
pub(crate) enum MemberKey<'a> {
    Enc(&'a str),
    Sign(&'a str),
}

/// 2^255 - 19, the X25519 field prime, as 32 little-endian bytes.
const FIELD_PRIME: [u8; 32] = {
    let mut p = [0xff; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// Parse a member's encryption public key, accepting only one string for each key.
///
/// The key is an `age::pq` recipient: an X-Wing public key, the 1,184 bytes of an ML-KEM-768
/// key followed by the 32 bytes of an X25519 key. An X25519-only key (`age1...`, from
/// bitfort 0.1.0-rc.1) is refused with its own error: this binary has no code for such keys.
///
/// The checks that find a member by key compare strings: the duplicate-key refusal in
/// `member add`, and [`Roster::member_by_enc_pubkey`] when a vault is not addressed to its
/// reader. With an X25519-only key, a second string for one key held a second seat, and
/// `member rm`, which removes by name, then left the other seat able to decrypt. X-Wing hashes
/// the public key bytes as written into the shared secret, so a second string now gives a seat
/// that opens for nobody; the checks still keep one string for each key, so those string
/// comparisons stay exact. A key has more than one string these ways, and each is refused:
///
/// - bech32 also accepts the string in uppercase. `age` accepts only lowercase, and only the
///   string `age` writes back passes.
/// - X25519 ignores bit 255 of its 32 bytes and reduces the rest mod 2^255 - 19, so a key with
///   bit 255 set, or at or above the prime, is another key's second encoding. A value below
///   the prime has bit 255 clear, so one comparison refuses both. `age` does not refuse it.
/// - ML-KEM-768 has one encoding: `age` refuses a coefficient at or above its modulus
///   (FIPS 203, the encapsulation key check).
///
/// `age` also refuses a low-order X25519 point, which no real key is.
pub(crate) fn parse_enc_pubkey(
    enc_pubkey: &str,
) -> std::result::Result<age::pq::Recipient, String> {
    let bytes = enc_pubkey_bytes(enc_pubkey)?;
    let recipient: age::pq::Recipient = enc_pubkey.parse().map_err(|e: &str| e.to_string())?;
    if recipient.to_string() != enc_pubkey {
        return Err("not in the form age writes; one key has one encoding".into());
    }
    // `age` checked the length, so the X25519 key is the last 32 bytes.
    let x25519 = bytes.last_chunk::<32>().ok_or("too short")?;
    // Little-endian, so compare from the most significant byte.
    if x25519.iter().rev().cmp(FIELD_PRIME.iter().rev()) != std::cmp::Ordering::Less {
        return Err("not the reduced encoding of its key; one key has one encoding".into());
    }
    Ok(recipient)
}

/// The bytes of a bech32 key string, which `age::pq::Recipient` does not expose. A
/// post-quantum key is longer than the bech32 length limit, so this uses the decoder `age`
/// itself uses, which has none. The human-readable part `age` is an X25519-only key, refused
/// by name.
fn enc_pubkey_bytes(enc_pubkey: &str) -> std::result::Result<Vec<u8>, String> {
    age_core::primitives::bech32_decode(
        enc_pubkey,
        |e| e.to_string(),
        |hrp| match hrp.as_str().eq_ignore_ascii_case("age") {
            true => Err(crate::identity::X25519_KEY.to_string()),
            false => Ok(()),
        },
        |_, data| Ok(data.collect()),
    )
}

/// Parse a signing public key, accepting only one encoding of a key that can sign.
///
/// The base64 has one encoding for 32 bytes, but ed25519-dalek also decodes a point from bytes
/// that are not its canonical encoding. Such bytes exist only for small-order points and for y
/// below 19, which no real key is. A small-order key can never sign: every signature check here
/// is `verify_strict`, which refuses it. So both are refused, as a second encoding of an
/// `enc_pubkey` is ([`parse_enc_pubkey`]).
pub(crate) fn verifying_key(sign_pubkey: &str) -> Result<VerifyingKey> {
    let b64 = sign_pubkey
        .strip_prefix(SIGN_PUBKEY_PREFIX)
        .ok_or_else(|| {
            Error::InvalidKey(format!("signing key missing '{SIGN_PUBKEY_PREFIX}' prefix"))
        })?;
    let bytes = B64
        .decode(b64)
        .map_err(|e| Error::InvalidKey(format!("signing key: {e}")))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidKey("signing key must be 32 bytes".into()))?;
    let key = VerifyingKey::from_bytes(&arr).map_err(|e| Error::InvalidKey(e.to_string()))?;
    if key.to_edwards().compress().to_bytes() != arr {
        return Err(Error::InvalidKey(
            "signing key: not the canonical encoding of its point".into(),
        ));
    }
    if key.is_weak() {
        return Err(Error::InvalidKey(
            "signing key: a small-order point, which can never sign".into(),
        ));
    }
    Ok(key)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The name is signed and printed back by `member list`. A newline forges a row nobody
    /// approved, a bidi control reorders the text, and an invisible letter makes two members
    /// look the same, which sends `member rm` at the wrong one.
    #[test]
    fn a_member_name_must_be_printable_ascii() {
        for ok in [
            "ci",
            "Ada Lovelace",
            "ci-bot (contractor)",
            "a b~!@#$%^&*()",
        ] {
            assert!(validate_member_name(ok).is_ok(), "rejected {ok:?}");
        }
        for bad in [
            "",
            " ",
            "ci ",
            " ci",
            "ci\nbf1:0000000000000000  maintainer  ops",
            "ci\u{1b}[31m",
            "ci\u{202E}spoof",
            "ci\u{200B}x",
            "ci\u{FEFF}",
            "ci\u{061C}x",  // bidi control outside category Cc
            "ci\u{2028}x",  // line separator, category Zl
            "ci\u{00A0}x",  // no-break space
            "ci\u{3164}",   // invisible Hangul filler: an impostor for "ci"
            "ci\u{E0041}",  // tag character
            "Jose\u{0301}", // combining mark
            "José",         // non-ASCII letter
        ] {
            assert!(validate_member_name(bad).is_err(), "accepted {bad:?}");
        }
        assert!(validate_member_name(&"a".repeat(MAX_MEMBER_NAME)).is_ok());
        assert!(validate_member_name(&"a".repeat(MAX_MEMBER_NAME + 1)).is_err());
    }

    /// A roster written by an older build can hold a name this rule refuses, and read paths
    /// still print it. The sanitizer is what keeps those bytes off a terminal.
    #[test]
    fn display_name_replaces_what_the_rule_refuses() {
        assert_eq!(display_name("ci-bot (contractor)"), "ci-bot (contractor)");
        assert_eq!(display_name("ci\nops"), "ci\u{FFFD}ops");
        assert_eq!(display_name("ci\u{1b}[31m"), "ci\u{FFFD}[31m");
        assert_eq!(display_name("ci\u{3164}"), "ci\u{FFFD}");
        assert_eq!(display_name("José"), "Jos\u{FFFD}");
    }

    fn member(id: &Identity, name: &str, role: Role) -> Member {
        Member {
            name: name.to_string(),
            enc_pubkey: id.enc_pubkey(),
            sign_pubkey: id.sign_pubkey(),
            pq_pubkey: None,
            role,
            kind: Some(Kind::PERSON),
            added_by: "test".to_string(),
            added_at: "2026-07-03T00:00:00Z".to_string(),
        }
    }

    /// Build a signed v1 roster and return it alongside the pinned anchor.
    pub(crate) fn anchored_v1(alice: &Identity) -> (Roster, String) {
        let mut r = Roster::new_v1(
            "proj-1",
            "development",
            vec![member(alice, "alice", Role::Maintainer)],
        );
        r.sign(alice, "alice").unwrap();
        (r, alice.anchor())
    }

    #[test]
    fn signed_anchors_are_those_of_the_maintainers_who_signed_version_1() {
        let [alice, bob] = std::array::from_fn(|_| Identity::generate().unwrap());
        let mut roster = Roster::new_v1(
            "proj-1",
            "development",
            vec![
                member(&alice, "alice", Role::Maintainer),
                member(&bob, "bob", Role::Maintainer),
            ],
        );
        roster.sign(&alice, "alice").unwrap();
        let short = |id: &Identity| short_anchor(&id.anchor());
        assert_eq!(roster.signed_anchors(&short(&alice)), [alice.anchor()]);
        assert_eq!(roster.signed_anchors(&alice.anchor()), [alice.anchor()]);
        // bob did not sign, and nobody has the third one.
        for other in [&short(&bob), "bf1:0000000000000000"] {
            assert!(roster.signed_anchors(other).is_empty(), "{other}");
        }
        let mut later = roster.amend().unwrap();
        later.sign(&alice, "alice").unwrap();
        assert!(later.signed_anchors(&short(&alice)).is_empty());
    }

    #[test]
    fn from_json_roundtrips_and_rejects_a_future_schema() {
        let alice = Identity::generate().unwrap();
        let (roster, _anchor) = anchored_v1(&alice);

        let bytes = serde_json::to_vec(&roster).unwrap();
        assert_eq!(Roster::from_json(&bytes).unwrap(), roster);

        let mut future = roster;
        future.schema_version = SCHEMA_VERSION + 1;
        let bytes = serde_json::to_vec(&future).unwrap();
        assert!(matches!(
            Roster::from_json(&bytes),
            Err(Error::UnsupportedSchema("roster", 4, 3))
        ));
    }

    #[test]
    fn member_by_sign_pubkey_finds_and_misses() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let stranger = Identity::generate().unwrap();
        let r = Roster::new_v1(
            "proj-1",
            "development",
            vec![
                member(&alice, "alice", Role::Maintainer),
                member(&bob, "bob", Role::Member),
            ],
        );
        assert_eq!(
            r.member_by_sign_pubkey(&bob.sign_pubkey())
                .map(|m| m.name.as_str()),
            Some("bob")
        );
        assert!(r.member_by_sign_pubkey(&stranger.sign_pubkey()).is_none());
    }

    #[test]
    fn member_by_enc_pubkey_finds_and_misses() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let stranger = Identity::generate().unwrap();
        let r = Roster::new_v1(
            "proj-1",
            "development",
            vec![
                member(&alice, "alice", Role::Maintainer),
                member(&bob, "bob", Role::Member),
            ],
        );
        assert_eq!(
            r.member_by_enc_pubkey(&bob.enc_pubkey())
                .map(|m| m.name.as_str()),
            Some("bob")
        );
        assert!(r.member_by_enc_pubkey(&stranger.enc_pubkey()).is_none());
    }

    #[test]
    fn valid_v1_verifies() {
        let alice = Identity::generate().unwrap();
        let (r, anchor) = anchored_v1(&alice);
        assert!(r.verify(None, &anchor, 1, "development").is_ok());
    }

    #[test]
    fn v1_not_matching_anchor_is_rejected() {
        let alice = Identity::generate().unwrap();
        let (r, _) = anchored_v1(&alice);
        assert!(r
            .verify(None, "bf1:deadbeefdeadbeef", 1, "development")
            .is_err());
    }

    #[test]
    fn forged_v1_with_copied_enc_key_but_attacker_sign_key_is_rejected() {
        // Security finding #1: an attacker copies the real anchor's public enc key,
        // pairs it with their own signing key, and self-signs. Must NOT verify.
        let alice = Identity::generate().unwrap();
        let mallory = Identity::generate().unwrap();
        let anchor = alice.anchor();

        let forged_member = Member {
            enc_pubkey: alice.enc_pubkey(), // public, copied
            sign_pubkey: mallory.sign_pubkey(),
            ..member(&mallory, "alice", Role::Maintainer)
        };
        let mut forged = Roster::new_v1("proj-1", "development", vec![forged_member]);
        forged.sign(&mallory, "mallory").unwrap();

        assert!(forged.verify(None, &anchor, 1, "development").is_err());
    }

    #[test]
    fn extreme_versions_are_refused_rather_than_overflowing() {
        // API hardening: `Roster` is public, so a caller can build these shapes. The version
        // arithmetic used to be unchecked, and both cases panicked in a debug build.
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);

        let mut last = v1.clone();
        last.roster_version = u64::MAX;
        assert!(last.amend().is_err(), "amending v{} must refuse", u64::MAX);

        let mut v2 = v1.amend().unwrap();
        v2.sign(&alice, "alice").unwrap();
        assert!(v2.verify(Some(&last), &anchor, 0, "development").is_err());

        let mut zero = v1;
        zero.roster_version = 0;
        assert!(zero.verify(None, &anchor, 0, "development").is_err());
    }

    #[test]
    fn env_mismatch_is_rejected() {
        let alice = Identity::generate().unwrap();
        let (r, anchor) = anchored_v1(&alice);
        assert!(r.verify(None, &anchor, 1, "production").is_err());
    }

    #[test]
    fn v2_signed_by_existing_maintainer_verifies() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);

        let mut v2 = v1.amend().unwrap();
        v2.members.push(member(&bob, "bob", Role::Member));
        v2.sign(&alice, "alice").unwrap();

        assert!(v2.verify(Some(&v1), &anchor, 2, "development").is_ok());
    }

    #[test]
    fn a_predecessor_from_another_environment_or_project_is_rejected() {
        // Each binding is checked on its own. Here the next roster really is an amendment of
        // the foreign one (its `prev_digest` names it, and a maintainer signed it), so only
        // the binding check stands between it and a chain that crosses environments.
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        for edit in [
            |r: &mut Roster| r.env = "staging".into(),
            |r: &mut Roster| r.project_id = "0".repeat(32),
        ] {
            let mut foreign = v1.clone();
            edit(&mut foreign);
            let mut v2 = foreign.amend().unwrap();
            v2.env = v1.env.clone();
            v2.project_id = v1.project_id.clone();
            v2.sign(&alice, "alice").unwrap();
            assert!(v2
                .verify(Some(&foreign), &anchor, 2, "development")
                .is_err());
        }
    }

    #[test]
    fn rogue_self_added_maintainer_is_rejected() {
        let alice = Identity::generate().unwrap();
        let mallory = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);

        let mut rogue = v1.amend().unwrap();
        rogue
            .members
            .push(member(&mallory, "mallory", Role::Maintainer));
        rogue.sign(&mallory, "mallory").unwrap();

        assert!(rogue.verify(Some(&v1), &anchor, 2, "development").is_err());
    }

    #[test]
    fn rollback_to_older_version_is_rejected() {
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let err = v1.verify(None, &anchor, 2, "development").unwrap_err();
        assert!(matches!(err, Error::Verification(m) if m.contains("downgrade")));
    }

    #[test]
    fn non_adjacent_previous_is_rejected() {
        // Security finding #2: verifying v3 against a stale v1 (not v2) must be refused,
        // so a removed maintainer can't be resurrected via an old snapshot.
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let mut v2 = v1.amend().unwrap();
        v2.sign(&alice, "alice").unwrap();
        let mut v3 = v2.amend().unwrap();
        v3.sign(&alice, "alice").unwrap();
        assert!(v3.verify(Some(&v1), &anchor, 3, "development").is_err());
    }

    #[test]
    fn removing_all_maintainers_is_rejected() {
        // Security finding #3: a validly-signed version that leaves zero maintainers
        // would brick the chain forever; refuse it.
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let mut v2 = v1.amend().unwrap();
        v2.members = vec![member(&bob, "bob", Role::Member)];
        v2.sign(&alice, "alice").unwrap();
        assert!(v2.verify(Some(&v1), &anchor, 2, "development").is_err());
    }

    #[test]
    fn tampered_members_break_the_signature() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let (mut r, anchor) = anchored_v1(&alice);
        r.members.push(member(&bob, "bob", Role::Member));
        assert!(r.verify(None, &anchor, 1, "development").is_err());
    }

    #[test]
    fn amend_bumps_version_pins_the_predecessor_and_drops_signatures() {
        let alice = Identity::generate().unwrap();
        let (v1, _anchor) = anchored_v1(&alice);
        assert!(!v1.signatures.is_empty());
        assert_eq!(v1.prev_digest, None, "v1 pins nothing");

        let next = v1.amend().unwrap();
        assert_eq!(next.roster_version, 2);
        assert!(next.signatures.is_empty());
        assert_eq!((next.signed_at, next.signed_by), (None, None));
        assert_eq!(next.prev_digest, Some(v1.digest().unwrap()));
        assert_eq!(next.members, v1.members);
        assert_eq!(next.project_id, v1.project_id);
    }

    #[test]
    fn missing_previous_for_v2_is_rejected() {
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let mut v2 = v1.amend().unwrap();
        v2.sign(&alice, "alice").unwrap();
        assert!(v2.verify(None, &anchor, 2, "development").is_err());
    }

    #[test]
    fn a_v2_without_a_prev_digest_is_rejected() {
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let mut v2 = v1.amend().unwrap();
        v2.prev_digest = None;
        v2.sign(&alice, "alice").unwrap();
        let err = v2.verify(Some(&v1), &anchor, 0, "development").unwrap_err();
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("does not pin")),
            "expected a missing-digest rejection, got {err:?}"
        );
    }

    #[test]
    fn a_v1_carrying_a_prev_digest_is_rejected() {
        let alice = Identity::generate().unwrap();
        let (mut v1, anchor) = anchored_v1(&alice);
        v1.prev_digest = Some("00".repeat(32));
        v1.signatures.clear();
        v1.sign(&alice, "alice").unwrap();
        let err = v1.verify(None, &anchor, 0, "development").unwrap_err();
        assert!(
            matches!(&err, Error::Verification(m) if m.contains("must not pin")),
            "expected a spurious-digest rejection, got {err:?}"
        );
    }

    /// `roster` as schema 1, signed again by `by`.
    fn of_schema_1(roster: &Roster, by: &Identity) -> Roster {
        let mut old = Roster {
            schema_version: 1,
            signed_at: None,
            signed_by: None,
            ..roster.clone()
        };
        for member in &mut old.members {
            member.kind = None;
        }
        let bytes = old.signing_bytes().unwrap();
        old.signatures = vec![Signature::create(by, "alice", &bytes)];
        old
    }

    #[test]
    fn schema_version_is_covered_by_the_signature() {
        // Regression: `schema_version` sat outside the signing view, so a repo-write
        // attacker could rewrite it and keep the signature valid.
        let alice = Identity::generate().unwrap();
        let (r, anchor) = anchored_v1(&alice);
        let mut old = of_schema_1(&r, &alice);
        assert!(old.verify(None, &anchor, 0, "development").is_ok());
        old.signatures = r.signatures;
        assert!(old.verify(None, &anchor, 0, "development").is_err());
    }

    /// The JSON of `roster` after `edit`.
    fn edited_json(roster: &Roster, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut json = serde_json::to_value(roster).unwrap();
        edit(&mut json);
        serde_json::to_vec(&json).unwrap()
    }

    /// Each schema has exactly its own fields: the signature of schema 1 does not cover the ones of
    /// schema 2, and a reader of schema 2 must not take a missing one for a value.
    #[test]
    fn a_roster_has_exactly_the_fields_of_its_schema() {
        let alice = Identity::generate().unwrap();
        let (new, _) = anchored_v1(&alice);
        let old = of_schema_1(&new, &alice);
        for roster in [&new, &old] {
            assert_eq!(
                &Roster::from_json(&edited_json(roster, |_| {})).unwrap(),
                roster
            );
        }

        let places = [
            ("/members/0", "kind", vec!["", "Agent", "a b", "x\n", "a1"]),
            ("", "signed_at", vec!["", "now", "10000-01-01T00:00:00Z"]),
            ("", "signed_by", vec!["", "alice", "ed25519:AAAA"]),
        ];
        for (place, field, malformed) in places {
            let refused = |roster: &Roster, value: Option<serde_json::Value>| {
                let json = edited_json(roster, |json| {
                    let object = json.pointer_mut(place).unwrap().as_object_mut().unwrap();
                    match value.clone() {
                        Some(value) => object.insert(field.into(), value),
                        None => object.remove(field),
                    };
                });
                assert!(Roster::from_json(&json).is_err(), "{field}: {value:?}");
                // A chain refuses the same entry.
                let json = String::from_utf8(json).unwrap();
                let chain = format!(r#"{{"schema_version":1,"rosters":[{json}]}}"#);
                assert!(crate::Chain::from_json(chain.as_bytes()).is_err());
            };
            let good = serde_json::to_value(&new).unwrap();
            let good = good.pointer(&format!("{place}/{field}")).unwrap().clone();
            refused(&old, Some(good));
            refused(&old, Some(serde_json::Value::Null));
            refused(&new, None);
            refused(&new, Some(serde_json::Value::Null));
            for value in malformed {
                refused(&new, Some(value.into()));
            }
            refused(&new, Some("a".repeat(33).into()));
        }

        for roster in [&old, &new] {
            let zero = edited_json(roster, |json| json["schema_version"] = 0.into());
            assert!(Roster::from_json(&zero).is_err());
        }
    }

    /// A kind that a later build adds is read, shown and signed again as it is.
    #[test]
    fn a_kind_this_build_does_not_know_survives_an_amendment() {
        let alice = Identity::generate().unwrap();
        let (v1, _) = anchored_v1(&alice);
        let json = edited_json(&v1, |json| json["members"][0]["kind"] = "robot".into());
        let next = Roster::from_json(&json).unwrap().amend().unwrap();
        assert_eq!(next.members[0].kind().as_str(), "robot");
    }

    #[test]
    fn amending_schema_1_gives_schema_2_with_unknown_kinds() {
        let alice = Identity::generate().unwrap();
        let (r, anchor) = anchored_v1(&alice);
        let v1 = of_schema_1(&r, &alice);
        assert_eq!(v1.members[0].kind(), Kind::UNKNOWN);

        let mut v2 = v1.amend().unwrap();
        v2.sign(&alice, "alice").unwrap();
        assert_eq!(v2.schema_version, 2);
        assert_eq!(v2.members[0].kind, Some(Kind::UNKNOWN));
        assert_eq!(v2.prev_digest, Some(v1.digest().unwrap()));
        assert!(v2.verify(Some(&v1), &anchor, 0, "development").is_ok());
    }

    #[test]
    fn a_roster_of_an_older_schema_than_the_one_before_it_is_refused() {
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let mut v2 = v1.amend().unwrap();
        v2.sign(&alice, "alice").unwrap();
        let old = of_schema_1(&v2, &alice);
        let err = old
            .verify(Some(&v1), &anchor, 0, "development")
            .unwrap_err();
        assert!(err.to_string().contains("older than schema v2"), "{err}");
        // After one of its own schema the same change is good.
        let before = of_schema_1(&v1, &alice);
        let mut old = Roster {
            prev_digest: Some(before.digest().unwrap()),
            ..old
        };
        old = of_schema_1(&old, &alice);
        assert!(old.verify(Some(&before), &anchor, 0, "development").is_ok());
    }

    /// The signed bytes name the signer, so another maintainer cannot take their place in
    /// `signatures`, as they can in schema 1.
    #[test]
    fn only_the_signer_that_a_roster_names_can_sign_it() {
        let [alice, bob] = std::array::from_fn(|_| Identity::generate().unwrap());
        let (mut v1, anchor) = anchored_v1(&alice);
        v1.members.push(member(&bob, "bob", Role::Maintainer));
        v1.sign(&alice, "alice").unwrap();
        let mut v2 = v1.amend().unwrap();
        v2.sign(&alice, "alice").unwrap();
        assert_eq!(v2.signed_by, Some(alice.sign_pubkey()));
        assert!(v2.verify(Some(&v1), &anchor, 0, "development").is_ok());

        let bytes = v2.signing_bytes().unwrap();
        let bobs = Signature::create(&bob, "bob", &bytes);
        let genuine = std::mem::replace(&mut v2.signatures, vec![bobs]);
        assert!(v2.verify(Some(&v1), &anchor, 0, "development").is_err());
        // Beside the genuine one it changes nothing.
        v2.signatures.extend(genuine);
        assert!(v2.verify(Some(&v1), &anchor, 0, "development").is_ok());
    }

    #[test]
    fn is_signed_by_any_matches_only_the_listed_members() {
        let alice = Identity::generate().unwrap();
        let stranger = Identity::generate().unwrap();
        let (r, _anchor) = anchored_v1(&alice);

        assert!(r
            .is_signed_by_any([&member(&alice, "alice", Role::Maintainer)])
            .unwrap());
        assert!(!r
            .is_signed_by_any([&member(&stranger, "alice", Role::Maintainer)])
            .unwrap());
        assert!(!r.is_signed_by_any([]).unwrap());
    }

    #[test]
    fn is_signed_by_any_rejects_a_forged_signature_from_a_listed_member() {
        // The key is authorized, but the signature does not verify over these bytes.
        let alice = Identity::generate().unwrap();
        let (mut r, _anchor) = anchored_v1(&alice);
        r.members[0].name = "renamed after signing".into();
        assert!(!r
            .is_signed_by_any([&member(&alice, "alice", Role::Maintainer)])
            .unwrap());
    }

    fn dual_member(id: &Identity, name: &str, role: Role) -> Member {
        Member {
            pq_pubkey: Some(Some(id.pq_pubkey())),
            ..member(id, name, role)
        }
    }

    /// A v1 of schema 3 that alice signed, with bob as a second maintainer, and its anchor.
    fn dual_v1(alice: &Identity, bob: Member) -> (Roster, String) {
        let ada = dual_member(alice, "alice", Role::Maintainer);
        let anchor = ada.anchor();
        let mut v1 = Roster::new_v1("proj-1", "development", vec![ada, bob]);
        v1.sign(alice, "alice").unwrap();
        (v1, anchor)
    }

    fn two_identities() -> [Identity; 2] {
        std::array::from_fn(|_| Identity::generate().unwrap())
    }

    /// Only a chain whose later roster pins it takes one ([`crate::chain::Chain::verify`]).
    #[test]
    fn a_version_1_with_one_signature_does_not_verify_against_an_anchor_over_three_keys() {
        let alice = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let v1 = Roster {
            schema_version: 2,
            ..v1
        };
        assert!(!v1.has_two_signatures());
        assert!(v1.verify(None, &anchor, 0, "development").is_ok());
        assert!(v1
            .verify(None, &alice.dual_anchor(), 0, "development")
            .is_err());
    }

    #[test]
    fn a_roster_of_schema_3_needs_exactly_its_two_signatures() {
        let [alice, bob] = two_identities();
        let (v1, anchor) = dual_v1(&alice, dual_member(&bob, "bob", Role::Maintainer));
        assert_eq!(v1.schema_version, 3);
        assert!(anchor.starts_with("bf3:"));
        let read = Roster::from_json(&serde_json::to_vec(&v1).unwrap()).unwrap();
        assert_eq!(read, v1);
        assert!(v1.verify(None, &anchor, 0, "development").is_ok());
        // The anchor of the two older keys says nothing about the third one.
        assert!(v1.verify(None, &alice.anchor(), 0, "development").is_err());

        let bytes = v1.signing_bytes().unwrap();
        let [ed, pq] = Signature::create_both(&alice, "alice", &bytes);
        let [bob_ed, bob_pq] = Signature::create_both(&bob, "bob", &bytes);
        // A signature of bob under the key of alice.
        let forged = |own: &Signature, by: &Signature| Signature {
            signature: by.signature.clone(),
            ..own.clone()
        };
        for wrong in [
            vec![],
            vec![ed.clone()],
            vec![pq.clone()],
            vec![pq.clone(), ed.clone()],
            vec![ed.clone(), ed.clone()],
            vec![ed.clone(), pq.clone(), pq.clone()],
            vec![ed.clone(), bob_pq.clone()],
            vec![bob_ed.clone(), pq.clone()],
            vec![ed.clone(), forged(&pq, &bob_pq)],
            vec![forged(&ed, &bob_ed), pq.clone()],
            // Both of bob: he is a maintainer, and not the one that the roster names.
            vec![bob_ed, bob_pq],
        ] {
            let changed = Roster {
                signatures: wrong,
                ..v1.clone()
            };
            assert!(changed.verify(None, &anchor, 0, "development").is_err());
        }
    }

    /// Nothing before the upgrade has the post-quantum key of its signer, so both other keys must be
    /// those of one maintainer.
    #[test]
    fn who_upgrades_has_the_two_keys_of_a_maintainer_before() {
        let [alice, mallory] = two_identities();
        let (v1, _) = anchored_v1(&alice);
        let own = v1.amend_to_two_signatures(&alice).unwrap();
        let theirs = dual_member(&mallory, "alice", Role::Maintainer);
        let mut other_enc = own.clone();
        other_enc.members[0].enc_pubkey = theirs.enc_pubkey.clone();
        let mut other_sign = own.clone();
        other_sign.members[0].sign_pubkey = theirs.sign_pubkey;
        other_sign.members[0].pq_pubkey = theirs.pq_pubkey;
        for (mut next, by, accepted) in [
            (own, &alice, true),
            (other_enc, &alice, false),
            (other_sign, &mallory, false),
        ] {
            next.sign(by, "alice").unwrap();
            let anchor = next.members[0].anchor();
            let verified = next.verify(Some(&v1), &anchor, 0, "development");
            assert_eq!(verified.is_ok(), accepted, "{verified:?}");
        }
    }

    /// Whoever forges Ed25519 signs in the name of a maintainer and brings a post-quantum key. Only
    /// the key in the roster before counts, and with `null` there nothing does.
    #[test]
    fn the_second_key_comes_from_the_roster_before() {
        let [alice, bob] = two_identities();
        let mallory = Identity::generate().unwrap();
        for known in [None, Some(bob.pq_pubkey())] {
            let entry = Member {
                pq_pubkey: Some(known.clone()),
                ..member(&bob, "bob", Role::Maintainer)
            };
            let (v1, anchor) = dual_v1(&alice, entry);
            let mut next = v1.amend().unwrap();
            assert_eq!(next.schema_version, 3);
            next.members[1].pq_pubkey = Some(Some(mallory.pq_pubkey()));
            next.signed_at = Some(clock::now_rfc3339());
            next.signed_by = Some(bob.sign_pubkey());
            let bytes = next.signing_bytes().unwrap();
            let [ed, _] = Signature::create_both(&bob, "bob", &bytes);
            let [_, pq] = Signature::create_both(&mallory, "bob", &bytes);
            next.signatures = vec![ed, pq];
            assert!(next.verify(Some(&v1), &anchor, 0, "development").is_err());

            let mut own = v1.amend().unwrap();
            own.sign(&bob, "bob").unwrap();
            let accepted = own.verify(Some(&v1), &anchor, 0, "development").is_ok();
            assert_eq!(accepted, known.is_some());
        }
    }

    #[test]
    fn a_roster_of_schema_3_with_unusable_keys_is_refused() {
        let [alice, bob] = two_identities();
        let refused = |change: &dyn Fn(&mut Roster)| {
            let (mut v1, _) = dual_v1(&alice, dual_member(&bob, "bob", Role::Member));
            change(&mut v1);
            let anchor = v1.members[0].anchor();
            v1.sign(&alice, "alice").unwrap();
            let refusal = v1.verify(None, &anchor, 0, "development").unwrap_err();
            refusal.to_string()
        };
        let same = refused(&|r| r.members[1].pq_pubkey = Some(Some(alice.pq_pubkey())));
        assert!(same.contains("the same pq_pubkey"), "{same}");
        let none = refused(&|r| r.members[0].pq_pubkey = Some(None));
        assert!(none.contains("nobody can sign the next roster"), "{none}");
        let malformed = refused(&|r| r.members[1].pq_pubkey = Some(Some("x".into())));
        assert!(malformed.contains("'bob' pq_pubkey"), "{malformed}");
    }

    /// A field that the schema does not have is one that the signature does not cover, and a missing
    /// one is no `null`.
    #[test]
    fn schema_3_and_only_that_has_a_pq_pubkey_for_each_member() {
        let [alice, bob] = two_identities();
        let (v3, _) = dual_v1(&alice, dual_member(&bob, "bob", Role::Member));
        let mut json = serde_json::to_value(&v3).unwrap();
        json["members"][1]["pq_pubkey"] = serde_json::Value::Null;
        assert!(Roster::from_json(json.to_string().as_bytes()).is_ok());
        let member = json["members"][1].as_object_mut().unwrap();
        member.remove("pq_pubkey");
        assert!(Roster::from_json(json.to_string().as_bytes()).is_err());

        let (v2, _) = anchored_v1(&alice);
        for value in [serde_json::Value::Null, alice.pq_pubkey().into()] {
            let mut json = serde_json::to_value(&v2).unwrap();
            json["members"][0]["pq_pubkey"] = value;
            assert!(Roster::from_json(json.to_string().as_bytes()).is_err());
        }
    }

    /// Where the X25519 half of a post-quantum key starts: after the 1,184 bytes of ML-KEM-768.
    const X25519_AT: usize = 1184;

    /// `key` with `edit` applied to its bytes, written the way `age` writes a key.
    fn edited(key: &str, edit: impl FnOnce(&mut [u8])) -> String {
        let (hrp, mut bytes) = age_core::primitives::bech32_decode(
            key,
            |e| e.to_string(),
            |_| Ok(()),
            |hrp, data| Ok::<_, String>((hrp, data.collect::<Vec<u8>>())),
        )
        .unwrap();
        edit(&mut bytes);
        age_core::primitives::bech32_encode(hrp, &bytes)
    }

    #[test]
    fn an_enc_pubkey_has_one_encoding() {
        let bob = Identity::generate().unwrap();
        let key = bob.enc_pubkey();
        assert!(parse_enc_pubkey(&key).is_ok());
        assert_eq!(edited(&key, |_| {}), key);
        assert_eq!(enc_pubkey_bytes(&key).unwrap().len(), X25519_AT + 32);

        assert!(parse_enc_pubkey(&key.to_uppercase()).is_err());
        assert!(parse_enc_pubkey("age1notakey").is_err());
    }

    /// An X25519-only key from bitfort 0.1.0-rc.1 is refused with an error that names it, not
    /// with a parse error: this binary has no code for such keys.
    #[test]
    fn an_x25519_enc_pubkey_is_refused_by_name() {
        let err =
            parse_enc_pubkey("age1wv5cdjkemks5sg7l06dj9ju2h9almvcll2fdud67ejd8mp9pcgpqychk7v")
                .unwrap_err();
        assert!(err.contains("X25519 key from bitfort 0.1.0-rc.1"), "{err}");
    }

    /// X25519 ignores bit 255: bob's key with it set names the same X25519 point. `age` accepts
    /// it, so this check is what refuses it.
    #[test]
    fn an_enc_pubkey_with_bit_255_set_is_refused() {
        let bob = Identity::generate().unwrap();
        let alias = edited(&bob.enc_pubkey(), |b| b[X25519_AT + 31] |= 0x80);
        assert!(alias.parse::<age::pq::Recipient>().is_ok());
        let err = parse_enc_pubkey(&alias).unwrap_err();
        assert!(err.contains("reduced encoding"), "{err}");
    }

    #[test]
    fn an_enc_pubkey_at_or_above_the_prime_is_refused() {
        let key = Identity::generate().unwrap().enc_pubkey();
        // p + 9 is the base point's second encoding, so it is refused for its encoding and not
        // for being low order.
        let mut above = FIELD_PRIME;
        above[0] += 9;
        let above = edited(&key, |b| b[X25519_AT..].copy_from_slice(&above));
        let err = parse_enc_pubkey(&above).unwrap_err();
        assert!(err.contains("reduced encoding"), "{err}");

        // p - 9 is reduced and not low order, so it passes.
        let mut below = FIELD_PRIME;
        below[0] -= 9;
        let below = edited(&key, |b| b[X25519_AT..].copy_from_slice(&below));
        assert!(parse_enc_pubkey(&below).is_ok());
    }

    /// The reduced low-order u-coordinates: 0, 1, the two of order 8, and p - 1. `age` refuses
    /// each one, which this test pins.
    #[test]
    fn a_low_order_enc_pubkey_is_refused() {
        let key = Identity::generate().unwrap().enc_pubkey();
        let decode = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let mut p_minus_1 = FIELD_PRIME;
        p_minus_1[0] -= 1;
        for point in [
            [0; 32],
            decode("0100000000000000000000000000000000000000000000000000000000000000"),
            decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            decode("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            p_minus_1,
        ] {
            let low = edited(&key, |b| b[X25519_AT..].copy_from_slice(&point));
            let err = parse_enc_pubkey(&low).unwrap_err();
            assert!(
                err.contains("non-contributory"),
                "{}: {err}",
                hex::encode(point)
            );
        }
    }

    /// An ML-KEM-768 coefficient is 12 bits and must be below the modulus 3329: a larger one
    /// reduces to another key's coefficient. `age` refuses it, which this test pins.
    #[test]
    fn an_enc_pubkey_with_an_unreduced_ml_kem_coefficient_is_refused() {
        let key = Identity::generate().unwrap().enc_pubkey();
        // The first coefficient is the low 12 bits of the first two bytes: set it to 4095.
        let unreduced = edited(&key, |b| {
            b[0] = 0xff;
            b[1] |= 0x0f;
        });
        assert!(parse_enc_pubkey(&unreduced).is_err());
    }

    /// A maintainer's signature does not make a second encoding acceptable: `verify` refuses a
    /// roster that holds one, whoever signed it.
    #[test]
    fn verify_refuses_another_encoding_of_a_member_key() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let mut v2 = v1.amend().unwrap();
        let mut upper = member(&bob, "bob", Role::Member);
        upper.enc_pubkey = upper.enc_pubkey.to_uppercase();
        v2.members.push(upper);
        v2.sign(&alice, "alice").unwrap();
        let err = v2
            .verify(Some(&v1), &anchor, 0, "development")
            .unwrap_err()
            .to_string();
        assert!(err.contains("member 'bob' enc_pubkey"), "{err}");
    }

    #[test]
    fn a_signing_key_has_one_encoding_and_can_sign() {
        let alice = Identity::generate().unwrap();
        assert!(verifying_key(&alice.sign_pubkey()).is_ok());

        // The identity point: canonical, but small order.
        let err = verifying_key("ed25519:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .unwrap_err()
            .to_string();
        assert!(err.contains("small-order"), "{err}");
        // The same point with the sign bit set, which ed25519-dalek also decodes.
        let err = verifying_key("ed25519:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIA=")
            .unwrap_err()
            .to_string();
        assert!(err.contains("canonical encoding"), "{err}");
    }

    /// A maintainer's signature does not make a key that can never sign acceptable.
    #[test]
    fn verify_refuses_a_member_whose_signing_key_can_never_sign() {
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let (v1, anchor) = anchored_v1(&alice);
        let mut v2 = v1.amend().unwrap();
        let mut weak = member(&bob, "bob", Role::Member);
        weak.sign_pubkey = "ed25519:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
        v2.members.push(weak);
        v2.sign(&alice, "alice").unwrap();
        let err = v2
            .verify(Some(&v1), &anchor, 0, "development")
            .unwrap_err()
            .to_string();
        assert!(err.contains("member 'bob' sign_pubkey"), "{err}");
    }
}
