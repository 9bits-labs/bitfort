//! A BitFort identity: a post-quantum encryption keypair (an `age::pq` recipient/identity,
//! hybrid ML-KEM-768 + X25519) plus two signing keypairs from one seed, Ed25519 and SLH-DSA
//! ([`crate::dual`]). See docs/SPEC.md §3.
//!
//! The private keys zeroize on drop (`age::pq::Identity` wraps an X-Wing decapsulation key
//! that wipes its seed, and both signing keys zeroize under the `zeroize` features of their
//! crates). The secret *export* accessors return [`Zeroizing<String>`] so callers don't leave
//! bare copies of key material in freed heap memory.

use age::secrecy::ExposeSecret;
use base64::{DecodeError, DecodeSliceError, Engine};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::dual::SigningKey;
use crate::error::{Error, Result};
use crate::keystore::{ENV_ENC, ENV_SIGN};

pub(crate) const SIGN_PUBKEY_PREFIX: &str = "ed25519:";
pub(crate) const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

/// The decryption half of an identity: the `age` key that opens a vault. Holding it alone
/// is a read-only identity: it decrypts and authenticates a vault, and it cannot write one,
/// because every vault carries a member's signature (docs/SPEC.md §3.1, invariant 7).
pub struct DecryptionKey(age::pq::Identity);

/// How an X25519-only secret key starts: the encryption key of an identity that bitfort
/// 0.1.0-rc.1 made. This binary has no code for such keys, so one gets an error that says what
/// to do. Every source of a secret key passes through [`DecryptionKey::from_secret_string`],
/// and the keystore puts the source in front of the message: the variable, the identity file,
/// or the keyring entry, which no bitfort command replaces, so the user removes it.
const X25519_SECRET_PREFIX: &str = "AGE-SECRET-KEY-1";

/// What is wrong with an X25519-only key, secret or public.
pub(crate) const X25519_KEY: &str =
    "an X25519 key from bitfort 0.1.0-rc.1; this version encrypts to post-quantum keys only";

impl DecryptionKey {
    /// Parse the `BITFORT_IDENTITY` secret string. An error names the variable, and does not
    /// quote the key.
    pub fn from_secret_string(enc: &str) -> Result<Self> {
        let enc = enc.trim();
        if enc.starts_with(X25519_SECRET_PREFIX) {
            return Err(Error::InvalidKey(format!(
                "{ENV_ENC}: {X25519_KEY}; remove it, then make a new identity with \
                 `bitfort keygen` or `bitfort identity new`"
            )));
        }
        enc.parse()
            .map(Self)
            .map_err(|e: &str| Error::InvalidKey(format!("{ENV_ENC}: {e}")))
    }

    /// Public encryption key as an `age1pq1...` string, the form the roster holds.
    pub fn enc_pubkey(&self) -> String {
        self.0.to_public().to_string()
    }

    /// Secret encryption key string (`AGE-SECRET-KEY-PQ-1...`), the value of
    /// `BITFORT_IDENTITY`.
    pub fn enc_secret(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.to_string().expose_secret().to_string())
    }

    pub(crate) fn age_identity(&self) -> &age::pq::Identity {
        &self.0
    }
}

/// A locally-held identity. The private halves never leave the process except via
/// [`Identity::enc_secret`] / [`Identity::sign_secret`], which callers persist only to
/// the OS keyring or an out-of-band `BITFORT_IDENTITY` (see docs/SPEC.md §3.1).
pub struct Identity {
    enc: DecryptionKey,
    sign: SigningKey,
}

/// Every read path takes a [`DecryptionKey`], so a full identity passes as one.
impl AsRef<DecryptionKey> for Identity {
    fn as_ref(&self) -> &DecryptionKey {
        &self.enc
    }
}

impl Identity {
    /// Generate a fresh identity from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let enc = DecryptionKey(age::pq::Identity::generate());

        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| Error::Random(e.to_string()))?;
        let sign = SigningKey::from_seed(&seed);
        seed.zeroize();

        Ok(Self { enc, sign })
    }

    /// Reconstruct an identity from its two secret strings (the keyring / env form). An error
    /// names the variable that holds the bad secret, so it does not read like an error in a
    /// roster key.
    pub fn from_secret_strings(enc: &str, sign: &str) -> Result<Self> {
        let enc = DecryptionKey::from_secret_string(enc)?;

        // Decoded into a stack buffer that is wiped on every exit path. `decode` puts the seed
        // in a heap block of its own and frees it unwiped when the key fails part way. The
        // decoder's own message quotes a byte of the key, so each kind of error gets a fixed
        // text instead, with the position of the bad character counted from 1 (invariant 6).
        let invalid =
            |why: &str| Error::InvalidKey(format!("{ENV_SIGN} is not valid base64: {why}"));
        let mut seed = Zeroizing::new([0u8; 32]);
        match B64.decode_slice(sign.trim(), seed.as_mut_slice()) {
            Ok(32) => Ok(Self {
                enc,
                sign: SigningKey::from_seed(&seed),
            }),
            Ok(_) | Err(DecodeSliceError::OutputSliceTooSmall) => Err(Error::InvalidKey(format!(
                "{ENV_SIGN} must decode to 32 bytes"
            ))),
            Err(DecodeSliceError::DecodeError(
                DecodeError::InvalidByte(at, _) | DecodeError::InvalidLastSymbol(at, _),
            )) => {
                // `at` counts bytes from the end of the leading whitespace that `trim` removes,
                // and the user counts characters from the start of the value. A multi-byte
                // character can come before the bad byte, or hold it: the decoder checks a lone
                // last byte before the rest. So count the characters up to the one that holds
                // that byte.
                let at = sign.len() - sign.trim_start().len() + at;
                let n = sign.char_indices().take_while(|&(i, _)| i <= at).count();
                Err(invalid(&format!("character {n} is wrong")))
            }
            Err(DecodeSliceError::DecodeError(DecodeError::InvalidLength(_))) => {
                Err(invalid("it has the wrong length; it may be cut short"))
            }
            Err(DecodeSliceError::DecodeError(DecodeError::InvalidPadding)) => {
                Err(invalid("the `=` padding at its end is wrong or missing"))
            }
        }
    }

    /// Public encryption key as an `age1pq1...` string (goes in the roster).
    pub fn enc_pubkey(&self) -> String {
        self.enc.enc_pubkey()
    }

    /// Public signing key as `ed25519:<base64>` (goes in the roster).
    pub fn sign_pubkey(&self) -> String {
        self.sign.ed25519_pubkey()
    }

    /// Public post-quantum signing key as `slh-dsa-sha2-128s:<base64>`.
    pub fn pq_pubkey(&self) -> String {
        self.sign.pq_pubkey()
    }

    /// The key fingerprint, e.g. `bfk1:9c2a1f...`, for display (docs/SPEC.md §3.1). This is NOT
    /// the trust anchor; use [`Identity::anchor`] for that.
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.enc_pubkey(), &self.sign_pubkey(), None)
    }

    /// The trust anchor of a project from before 0.7, binding the two older public keys
    /// (docs/SPEC.md §5.1). Binding the signing key is what makes the anchor
    /// unforgeable: a valid v1 signature requires the matching signing *private* key,
    /// which a repo-write attacker copying public keys does not have.
    pub fn anchor(&self) -> String {
        anchor_of(&self.enc_pubkey(), &self.sign_pubkey(), None)
    }

    /// The key fingerprint over all three public keys, as a roster that has them all shows it.
    pub fn dual_fingerprint(&self) -> String {
        fingerprint_of(
            &self.enc_pubkey(),
            &self.sign_pubkey(),
            Some(&self.pq_pubkey()),
        )
    }

    /// The trust anchor over all three public keys, which a project of the present format has.
    pub fn dual_anchor(&self) -> String {
        anchor_of(
            &self.enc_pubkey(),
            &self.sign_pubkey(),
            Some(&self.pq_pubkey()),
        )
    }

    /// Secret encryption key string (`AGE-SECRET-KEY-PQ-1...`). Persist only to the keyring.
    pub fn enc_secret(&self) -> Zeroizing<String> {
        self.enc.enc_secret()
    }

    /// Secret signing key as base64. Persist only to the keyring.
    pub fn sign_secret(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.sign.seed().as_slice()))
    }

    /// Sign a message with the Ed25519 signing key.
    pub fn sign(&self, msg: &[u8]) -> ed25519_dalek::Signature {
        self.sign.sign_ed25519(msg)
    }

    /// The SLH-DSA signature of `msg`, in base64.
    pub fn sign_pq(&self, msg: &[u8]) -> String {
        self.sign.sign_pq(msg)
    }

    /// Keep the decryption half and drop the signing key, which zeroizes on drop: what is left
    /// reads and cannot write.
    pub fn into_decryption_key(self) -> DecryptionKey {
        self.enc
    }
}

/// Compute the key fingerprint of a member's public keys: `bfk2:` over all three, or `bfk1:` over two
/// where the roster does not have the post-quantum key. The label keeps its digits apart from those
/// of the trust anchor, which hashes the same keys.
pub fn fingerprint_of(enc_pubkey: &str, sign_pubkey: &str, pq_pubkey: Option<&str>) -> String {
    let (prefix, keys) = match pq_pubkey {
        Some(pq) => (
            "bfk2:",
            format!("bitfort-member-key-v2\n{enc_pubkey}|{sign_pubkey}|{pq}"),
        ),
        None => (
            "bfk1:",
            format!("bitfort-member-key-v1\n{enc_pubkey}|{sign_pubkey}"),
        ),
    };
    format!("{prefix}{}", hex::encode(&Sha256::digest(keys)[..16]))
}

/// The prefix of a trust anchor over all three public keys: 128 bits of the digest, as 32 hex
/// digits.
const DUAL_ANCHOR_PREFIX: &str = "bf3:";
/// The prefix of one over the encryption key and the Ed25519 key, in the same form.
const ANCHOR_PREFIX: &str = "bf2:";
/// The prefix of the anchor's short form, which holds the first 64 bits of the same digest. A
/// `config.toml` of schema 1 has this form (docs/SPEC.md §4.6).
const SHORT_ANCHOR_PREFIX: &str = "bf1:";

/// Compute the trust anchor over an identity's public keys: `bf3:` over all three, or `bf2:` over two
/// where the roster does not have the post-quantum key.
/// The separator prevents concatenation ambiguity between the fields.
pub fn anchor_of(enc_pubkey: &str, sign_pubkey: &str, pq_pubkey: Option<&str>) -> String {
    let (prefix, keys) = match pq_pubkey {
        Some(pq) => (
            DUAL_ANCHOR_PREFIX,
            format!("bitfort-anchor-v3\n{enc_pubkey}|{sign_pubkey}|{pq}"),
        ),
        None => (ANCHOR_PREFIX, format!("{enc_pubkey}|{sign_pubkey}")),
    };
    format!("{prefix}{}", hex::encode(&Sha256::digest(keys)[..16]))
}

/// The digest bytes of `anchor`: 16, or 8 for the short form. `None` when it has no form that
/// bitfort writes.
pub(crate) fn anchor_bytes(anchor: &str) -> Option<Vec<u8>> {
    let (digits, length) = [
        (DUAL_ANCHOR_PREFIX, 32),
        (ANCHOR_PREFIX, 32),
        (SHORT_ANCHOR_PREFIX, 16),
    ]
    .into_iter()
    .find_map(|(prefix, length)| Some((anchor.strip_prefix(prefix)?, length)))?;
    let lowercase = !digits.contains(|c: char| c.is_ascii_uppercase());
    (digits.len() == length && lowercase).then(|| hex::decode(digits).ok())?
}

/// Whether `anchor` is a 128-bit one, and not the short form.
pub fn is_full_anchor(anchor: &str) -> bool {
    anchor_bytes(anchor).is_some_and(|bytes| bytes.len() == 16)
}

/// Whether `anchor` covers the post-quantum key too.
pub fn is_dual_anchor(anchor: &str) -> bool {
    anchor.starts_with(DUAL_ANCHOR_PREFIX) && is_full_anchor(anchor)
}

/// The short form of `anchor`, which is any other text itself. An anchor over three keys has none.
pub(crate) fn short_anchor(anchor: &str) -> String {
    match anchor_bytes(anchor).filter(|_| !is_dual_anchor(anchor)) {
        Some(bytes) => format!("{SHORT_ANCHOR_PREFIX}{}", hex::encode(&bytes[..8])),
        None => anchor.to_string(),
    }
}

/// Whether `a` and `b` can be anchors of one identity: the same, or one the short form of the
/// other. Two full anchors are compared in full.
pub fn anchors_agree(a: &str, b: &str) -> bool {
    a == b || short_anchor(a) == b || a == short_anchor(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_anchor_agrees_with_the_full_one_and_two_full_ones_are_compared_in_full() {
        let full = "bf2:59ecb202647caeff0123456789abcdef";
        let same_start = "bf2:59ecb202647caeff0123456789abcdee";
        let short = "bf1:59ecb202647caeff";
        assert_eq!(short_anchor(full), short);
        assert_eq!(short_anchor(short), short);
        for (a, b, agree) in [
            (full, full, true),
            (short, short, true),
            (short, full, true),
            (full, short, true),
            (full, same_start, false),
            (full, "bf1:59ecb202647caefe", false),
            (short, "bf1:59ecb202647caefe", false),
            // Neither form: only equal to itself.
            ("x", "x", true),
            (full, "bf2:59ecb202647caeff", false),
            (short, "bf2:59ecb202647caeff", false),
        ] {
            assert_eq!(anchors_agree(a, b), agree, "{a} {b}");
        }
    }

    /// Someone who changes an invite on its way can replace one key and keep the other.
    #[test]
    fn a_fingerprint_covers_both_keys_and_is_no_anchor() {
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let own = a.fingerprint();
        assert_eq!(own.len(), "bfk1:".len() + 32);
        assert_ne!(own, fingerprint_of(&a.enc_pubkey(), &b.sign_pubkey(), None));
        assert_ne!(own, fingerprint_of(&b.enc_pubkey(), &a.sign_pubkey(), None));
        assert_ne!(own["bfk1:".len()..], a.anchor()["bf2:".len()..]);
    }

    #[test]
    fn generate_produces_distinct_wellformed_keys() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();

        assert!(a.enc_pubkey().starts_with("age1pq1"));
        assert!(a.enc_secret().starts_with("AGE-SECRET-KEY-PQ-1"));
        assert!(a.sign_pubkey().starts_with("ed25519:"));
        assert!(a.fingerprint().starts_with("bfk1:"));
        assert!(is_full_anchor(&a.anchor()));
        assert_ne!(a.enc_pubkey(), b.enc_pubkey());
        assert_ne!(a.sign_pubkey(), b.sign_pubkey());
        assert_ne!(a.anchor(), b.anchor());
    }

    #[test]
    fn anchor_binds_both_keys() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        // Swapping in a different signing key must change the anchor, even with the
        // same encryption key (the core of security finding #1).
        assert_ne!(
            anchor_of(&a.enc_pubkey(), &a.sign_pubkey(), None),
            anchor_of(&a.enc_pubkey(), &b.sign_pubkey(), None)
        );
    }

    /// Someone who forges Ed25519 can sign with the public keys of another person and a post-quantum
    /// key of their own, so both forms change with that key.
    #[test]
    fn the_anchor_and_the_fingerprint_over_three_keys_bind_each_one() {
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let keys = |id: &Identity| [id.enc_pubkey(), id.sign_pubkey(), id.pq_pubkey()];
        let (own, other) = (keys(&a), keys(&b));
        for (of, prefix) in [
            (anchor_of as fn(&str, &str, Option<&str>) -> String, "bf3:"),
            (fingerprint_of, "bfk2:"),
        ] {
            let genuine = of(&own[0], &own[1], Some(&own[2]));
            assert!(genuine.starts_with(prefix));
            assert_eq!(genuine.len(), prefix.len() + 32);
            for at in 0..3 {
                let mut mixed = own.clone();
                mixed[at].clone_from(&other[at]);
                assert_ne!(of(&mixed[0], &mixed[1], Some(&mixed[2])), genuine);
            }
        }
        // No short form of the three-key anchor exists, and it is no form of the other one.
        let anchor = anchor_of(&own[0], &own[1], Some(&own[2]));
        assert_eq!(short_anchor(&anchor), anchor);
        assert!(!anchors_agree(&anchor, &a.anchor()));
    }

    #[test]
    fn the_decryption_half_keeps_the_encryption_key() {
        let id = Identity::generate().unwrap();
        let (pubkey, secret) = (id.enc_pubkey(), id.enc_secret());
        let key = id.into_decryption_key();
        assert_eq!(key.enc_pubkey(), pubkey);
        assert_eq!(key.enc_secret().as_str(), secret.as_str());
    }

    #[test]
    fn secret_string_roundtrip_preserves_identity() {
        let id = Identity::generate().unwrap();
        let restored = Identity::from_secret_strings(&id.enc_secret(), &id.sign_secret()).unwrap();

        assert_eq!(id.enc_pubkey(), restored.enc_pubkey());
        assert_eq!(id.sign_pubkey(), restored.sign_pubkey());
        assert_eq!(id.pq_pubkey(), restored.pq_pubkey());
        assert_eq!(id.anchor(), restored.anchor());
    }

    #[test]
    fn signatures_verify_and_survive_roundtrip() {
        let id = Identity::generate().unwrap();
        let restored = Identity::from_secret_strings(&id.enc_secret(), &id.sign_secret()).unwrap();
        let msg = b"bitfort-roster-v1\npayload";

        let sig = restored.sign(msg);
        let vk = crate::roster::verifying_key(&id.sign_pubkey()).unwrap();
        assert!(vk.verify_strict(msg, &sig).is_ok());
    }

    /// Each kind of error gets a fixed text that names the variable and says what is wrong,
    /// and where, without quoting the key (invariant 6). The two low bits of the last symbol
    /// are always zero, so for the first case the decoder's own text gave away the real key
    /// character.
    #[test]
    fn a_malformed_signing_key_is_named_and_not_quoted() {
        let id = Identity::generate().unwrap();
        let (enc, sign) = (id.enc_secret(), id.sign_secret());
        let invalid =
            |why: &str| format!("invalid key material: {ENV_SIGN} is not valid base64: {why}");
        let wrong_size = format!("invalid key material: {ENV_SIGN} must decode to 32 bytes");
        let cases = [
            // Offset 42 is the last data symbol; `B` (value 1) sets a low bit there.
            (
                format!("{}B{}", &sign[..42], &sign[43..]),
                invalid("character 43 is wrong"),
            ),
            (
                format!("{}!{}", &sign[..10], &sign[11..]),
                invalid("character 11 is wrong"),
            ),
            (
                format!("{}={}", &sign[..10], &sign[11..]),
                invalid("character 11 is wrong"),
            ),
            // Leading whitespace counts, in characters: a no-break space is two bytes.
            (
                format!("\u{a0} {}!{}", &sign[..10], &sign[11..]),
                invalid("character 13 is wrong"),
            ),
            // 44 characters in 45 bytes: the decoder checks a lone last byte first, so the
            // bad byte it names can come after a multi-byte character, or be inside one.
            (
                format!("{}\u{e9}{}!", &sign[..10], &sign[11..43]),
                invalid("character 44 is wrong"),
            ),
            (
                format!("{}\u{e9}", &sign[..43]),
                invalid("character 44 is wrong"),
            ),
            // Cut short: without the trailing `=`, and with one symbol in the last quad.
            (
                sign[..43].to_string(),
                invalid("the `=` padding at its end is wrong or missing"),
            ),
            (
                sign[..41].to_string(),
                invalid("it has the wrong length; it may be cut short"),
            ),
            // Well-formed base64 of the wrong length, rejected (and zeroized) after decoding.
            ("QQ==".to_string(), wrong_size.clone()),
            // Too long: refused before the decoder writes past the 32-byte buffer, also when
            // the extra characters make the padding or the length wrong.
            (format!("{}A", sign.as_str()), wrong_size.clone()),
            (format!("{}AA", &sign[..43]), wrong_size.clone()),
            (format!("{}AAAA", &sign[..43]), wrong_size),
        ];
        for (bad, expected) in cases {
            let err = Identity::from_secret_strings(&enc, &bad).err().unwrap();
            assert_eq!(err.to_string(), expected);
        }
    }

    /// An X25519-only key from bitfort 0.1.0-rc.1 gets an error that names it and says what to
    /// do, and does not quote the key.
    #[test]
    fn an_x25519_secret_key_is_refused_by_name() {
        let id = Identity::generate().unwrap();
        let old = "AGE-SECRET-KEY-1J6A8M346N442F3XU9FMF29S2XW2CPA2JG87U7XGWTWAFSF9QAFRQS4E3WR";
        let err = Identity::from_secret_strings(old, &id.sign_secret())
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains(ENV_ENC) && err.contains("0.1.0-rc.1"), "{err}");
        assert!(err.contains("make a new identity"), "{err}");
        assert!(!err.contains("J6A8M"), "{err}");
    }

    /// A malformed encryption key names its variable too. The `age` parser's error is a fixed
    /// text, so it is passed on.
    #[test]
    fn a_malformed_encryption_key_is_named() {
        let id = Identity::generate().unwrap();
        let err = Identity::from_secret_strings("not-an-age-key", &id.sign_secret())
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.starts_with(&format!("invalid key material: {ENV_ENC}: ")),
            "{err}"
        );
    }
}
