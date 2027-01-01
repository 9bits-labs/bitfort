//! Two signatures over the same bytes, Ed25519 and SLH-DSA-SHA2-128s, with keys that come from one
//! 32-byte seed (docs/SPEC.md §3). A verifier needs both, so a forger has to break the curve and
//! SHA-256.
//!
//! Rosters and vaults sign their own signing bytes ([`crate::roster`], [`crate::vault`]). Any other
//! payload goes through [`SigningKey::sign_payload`], whose label keeps it apart from those two.

use std::sync::OnceLock;

use base64::Engine;
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use sha2::Sha256;
use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::identity::{B64, SIGN_PUBKEY_PREFIX};

/// The prefix of a post-quantum signing public key: 32 bytes in base64 follow.
pub(crate) const PQ_PUBKEY_PREFIX: &str = "slh-dsa-sha2-128s:";
/// The bytes of an SLH-DSA-SHA2-128s signature.
pub(crate) const PQ_SIGNATURE_LEN: usize = 7856;
/// The HKDF info that turns the Ed25519 seed into the SLH-DSA key. Another value is another key for
/// every member, so it never changes.
const DERIVATION_INFO: &[u8] = b"bitfort-slh-dsa-sha2-128s-v1";
/// The FIPS 205 context string of every SLH-DSA signature here.
const PQ_CONTEXT: &[u8] = b"bitfort-pq-v1";
/// The tag in front of a payload that is neither a roster nor a vault.
const PAYLOAD_DOMAIN: &[u8] = b"bitfort-payload-v1\n";

/// Both signing keys of a seed. The SLH-DSA key is derived when it is first needed, which takes
/// about 10 ms: a command that only reads never pays for it. Both keys wipe themselves on drop.
pub struct SigningKey {
    ed25519: ed25519_dalek::SigningKey,
    pq: OnceLock<slh_dsa::SigningKey<Sha2_128s>>,
}

/// The two signatures of a payload, each in base64.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualSignature {
    pub ed25519: String,
    pub slh_dsa: String,
}

impl SigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(seed),
            pq: OnceLock::new(),
        }
    }

    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.ed25519.to_bytes())
    }

    fn pq(&self) -> &slh_dsa::SigningKey<Sha2_128s> {
        self.pq.get_or_init(|| {
            let mut okm = Zeroizing::new([0u8; 48]);
            Hkdf::<Sha256>::new(None, self.ed25519.as_bytes())
                .expand(DERIVATION_INFO, okm.as_mut_slice())
                .expect("48 bytes are fewer than HKDF-SHA-256 can give");
            let (sk_seed, rest) = okm.split_at(16);
            let (sk_prf, pk_seed) = rest.split_at(16);
            slh_dsa::SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
        })
    }

    /// The Ed25519 public key as `ed25519:<base64>`.
    pub fn ed25519_pubkey(&self) -> String {
        let key = self.ed25519.verifying_key().to_bytes();
        format!("{SIGN_PUBKEY_PREFIX}{}", B64.encode(key))
    }

    /// The SLH-DSA public key as `slh-dsa-sha2-128s:<base64>`.
    pub fn pq_pubkey(&self) -> String {
        let key: &slh_dsa::VerifyingKey<Sha2_128s> = self.pq().as_ref();
        format!("{PQ_PUBKEY_PREFIX}{}", B64.encode(key.to_bytes()))
    }

    pub(crate) fn sign_ed25519(&self, message: &[u8]) -> ed25519_dalek::Signature {
        self.ed25519.sign(message)
    }

    /// The SLH-DSA signature of `message` in base64. The same message gives the same signature.
    pub(crate) fn sign_pq(&self, message: &[u8]) -> String {
        let signature = self
            .pq()
            .try_sign_with_context(message, PQ_CONTEXT, None)
            .expect("the context is shorter than 256 bytes");
        B64.encode(signature.to_bytes())
    }

    /// Sign `payload` with both keys, for the use that `label` names. No signature made here is one
    /// of a roster or a vault, whatever the payload holds.
    pub fn sign_payload(&self, label: &str, payload: &[u8]) -> DualSignature {
        let bytes = payload_bytes(label, payload);
        DualSignature {
            ed25519: B64.encode(self.sign_ed25519(&bytes).to_bytes()),
            slh_dsa: self.sign_pq(&bytes),
        }
    }
}

/// Whether both signatures verify over `payload` and `label`, with the public keys in the form that
/// [`SigningKey::ed25519_pubkey`] and [`SigningKey::pq_pubkey`] give. A key or a signature that does
/// not parse does not verify.
pub fn verify_payload(
    ed25519_pubkey: &str,
    pq_pubkey: &str,
    label: &str,
    payload: &[u8],
    signature: &DualSignature,
) -> bool {
    let bytes = payload_bytes(label, payload);
    ed25519_verifies(ed25519_pubkey, &signature.ed25519, &bytes)
        && pq_verifies(pq_pubkey, &signature.slh_dsa, &bytes)
}

/// The length of the label is there so that no other label and payload give the same bytes.
fn payload_bytes(label: &str, payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let length = (label.len() as u64).to_be_bytes();
    Zeroizing::new([PAYLOAD_DOMAIN, &length, label.as_bytes(), payload].concat())
}

pub(crate) fn ed25519_verifies(pubkey: &str, signature: &str, message: &[u8]) -> bool {
    let Ok(key) = crate::roster::verifying_key(pubkey) else {
        return false;
    };
    let Some(bytes) = B64.decode(signature).ok().and_then(|b| b.try_into().ok()) else {
        return false;
    };
    let signature = ed25519_dalek::Signature::from_bytes(&bytes);
    key.verify_strict(message, &signature).is_ok()
}

pub(crate) fn pq_verifies(pubkey: &str, signature: &str, message: &[u8]) -> bool {
    let Ok(key) = pq_verifying_key(pubkey) else {
        return false;
    };
    let Ok(bytes) = B64.decode(signature) else {
        return false;
    };
    slh_dsa::Signature::try_from(bytes.as_slice()).is_ok_and(|signature| {
        key.try_verify_with_context(message, PQ_CONTEXT, &signature)
            .is_ok()
    })
}

/// Parse a post-quantum signing public key. Any 32 bytes are one, and base64 has one text for them.
pub(crate) fn pq_verifying_key(pubkey: &str) -> Result<slh_dsa::VerifyingKey<Sha2_128s>> {
    let b64 = pubkey.strip_prefix(PQ_PUBKEY_PREFIX).ok_or_else(|| {
        Error::InvalidKey(format!(
            "post-quantum signing key missing '{PQ_PUBKEY_PREFIX}' prefix"
        ))
    })?;
    let bytes = B64
        .decode(b64)
        .map_err(|e| Error::InvalidKey(format!("post-quantum signing key: {e}")))?;
    slh_dsa::VerifyingKey::try_from(bytes.as_slice())
        .map_err(|_| Error::InvalidKey("post-quantum signing key must be 32 bytes".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    fn key(byte: u8) -> SigningKey {
        SigningKey::from_seed(&[byte; 32])
    }

    /// OpenSSL 4.1 gives the same key and signature from the same 48 bytes.
    ///
    /// An update of `slh-dsa` or `hkdf` that changes the derivation gives every member another key.
    #[test]
    fn the_derived_key_and_its_signature_are_pinned() {
        assert_eq!(
            key(7).pq_pubkey(),
            "slh-dsa-sha2-128s:qlT9a2S5mgtTg8H80z43yKpcR6YuKdHJuS2KonPZ0B4="
        );
        let signature = key(7).sign_pq(b"message");
        assert_eq!(signature, key(7).sign_pq(b"message"));
        let signature = B64.decode(signature).unwrap();
        assert_eq!(signature.len(), PQ_SIGNATURE_LEN);
        assert_eq!(
            hex::encode(Sha256::digest(&signature)),
            "b1227783a33c1b4156341eb23b166a4b9b70317fefca65b643ab4768807f8b64"
        );
    }

    #[test]
    fn a_payload_needs_both_signatures_and_its_own_label() {
        let (a, b) = (key(1), key(2));
        let (ed, pq) = (a.ed25519_pubkey(), a.pq_pubkey());
        let own = a.sign_payload("receipt", b"payload");
        let other = b.sign_payload("receipt", b"payload");
        assert!(verify_payload(&ed, &pq, "receipt", b"payload", &own));

        let mixed = |ed25519: &DualSignature, slh_dsa: &DualSignature| DualSignature {
            ed25519: ed25519.ed25519.clone(),
            slh_dsa: slh_dsa.slh_dsa.clone(),
        };
        let empty = DualSignature {
            ed25519: String::new(),
            slh_dsa: String::new(),
        };
        for wrong in [
            mixed(&own, &other),
            mixed(&other, &own),
            mixed(&own, &empty),
            mixed(&empty, &own),
        ] {
            assert!(!verify_payload(&ed, &pq, "receipt", b"payload", &wrong));
        }
        assert!(!verify_payload(&ed, &pq, "receipt", b"payloae", &own));
        // The label and the payload do not run together.
        assert!(!verify_payload(&ed, &pq, "receip", b"tpayload", &own));
        assert!(!verify_payload(
            &b.ed25519_pubkey(),
            &pq,
            "receipt",
            b"payload",
            &own
        ));
        assert!(!verify_payload(
            &ed,
            &b.pq_pubkey(),
            "receipt",
            b"payload",
            &own
        ));
    }

    /// A caller can be made to sign text that somebody else wrote. The signing bytes of a roster or a
    /// vault are such a text, and neither signature may be one over those bytes.
    #[test]
    fn a_signed_payload_is_no_signature_of_a_roster_or_a_vault() {
        let key = key(1);
        for bytes in [&b"bitfort-roster-v1\n{}"[..], b"bitfort-vault-v1\n{}"] {
            for label in ["", "bitfort-roster-v1\n"] {
                let signed = key.sign_payload(label, bytes);
                assert!(!ed25519_verifies(
                    &key.ed25519_pubkey(),
                    &signed.ed25519,
                    bytes
                ));
                assert!(!pq_verifies(&key.pq_pubkey(), &signed.slh_dsa, bytes));
            }
        }
    }

    #[test]
    fn a_malformed_post_quantum_key_is_refused() {
        let good = key(1).pq_pubkey();
        assert!(pq_verifying_key(&good).is_ok());
        let b64 = &good[PQ_PUBKEY_PREFIX.len()..];
        // The last data symbol holds two bits that no key sets, so another one is a second text.
        let next = char::from(b64.as_bytes()[42] + 1);
        for bad in [
            b64.to_string(),
            format!("ed25519:{b64}"),
            format!("{PQ_PUBKEY_PREFIX}{}", &b64[..40]),
            format!("{PQ_PUBKEY_PREFIX}{}{next}=", &b64[..42]),
            format!("{PQ_PUBKEY_PREFIX}{b64} "),
        ] {
            assert!(pq_verifying_key(&bad).is_err(), "{bad}");
        }
    }
}
