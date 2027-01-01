//! The copy/paste invite blob a new developer produces with `keygen` and hands to a
//! maintainer (docs/SPEC.md §5.2). It carries only public key material, so it is safe
//! to send over Slack/email. `member add` decodes it.

use base64::{DecodeError, Engine};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{Identity, B64};
use crate::roster::{display_name, present, Kind};

/// Human-visible tag so a pasted blob is recognizable and versioned.
const INVITE_PREFIX: &str = "bfinvite3:";
/// The tag of 0.6, whose invites hold no post-quantum key.
const INVITE_PREFIX_V2: &str = "bfinvite2:";
/// The tag up to 0.5, whose invites hold no kind.
const INVITE_PREFIX_V1: &str = "bfinvite1:";

/// The public halves of an identity, plus a self-suggested display name and kind the maintainer
/// may override when adding the member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub name: String,
    pub enc_pubkey: String,
    pub sign_pubkey: String,
    /// `None` in an invite of 0.6 or older, and only there.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pq_pubkey: Option<String>,
    /// `None` in an invite of 0.5 or older, and only there.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<Kind>,
}

impl Invite {
    /// Build an invite from a local identity, a suggested name and what holds the key.
    pub fn from_identity(identity: &Identity, name: impl Into<String>, kind: Kind) -> Self {
        Self {
            name: name.into(),
            enc_pubkey: identity.enc_pubkey(),
            sign_pubkey: identity.sign_pubkey(),
            pq_pubkey: Some(identity.pq_pubkey()),
            kind: Some(kind),
        }
    }

    /// The prefix for the fields that this invite has, or `None` for a mix that no build writes.
    fn prefix(&self) -> Option<&'static str> {
        match (&self.pq_pubkey, &self.kind) {
            (Some(_), Some(_)) => Some(INVITE_PREFIX),
            (None, Some(_)) => Some(INVITE_PREFIX_V2),
            (None, None) => Some(INVITE_PREFIX_V1),
            (Some(_), None) => None,
        }
    }

    /// Encode as `bfinvite3:<base64(json)>`, or in an older form when a field of that is missing.
    pub fn encode(&self) -> Result<String> {
        let json = serde_json::to_vec(self).map_err(Error::serde)?;
        let prefix = self.prefix().ok_or_else(|| {
            Error::InvalidKey("an invite with a post-quantum key needs a kind".into())
        })?;
        Ok(format!("{prefix}{}", B64.encode(json)))
    }

    /// Decode a blob of any of the three forms, rejecting a missing/incorrect prefix. The
    /// key material inside is still untrusted at this point; [`Invite::validate_keys`] checks it.
    pub fn decode(blob: &str) -> Result<Self> {
        // A chat, a mail or a terminal pane can break the line; base64 holds no white space.
        let blob: String = blob.split_whitespace().collect();
        let (prefix, b64) = [INVITE_PREFIX, INVITE_PREFIX_V2, INVITE_PREFIX_V1]
            .into_iter()
            .find_map(|prefix| Some((prefix, blob.strip_prefix(prefix)?)))
            .ok_or_else(|| {
                Error::InvalidKey(format!(
                    "invite must start with `{INVITE_PREFIX}`, `{INVITE_PREFIX_V2}` or \
                     `{INVITE_PREFIX_V1}`"
                ))
            })?;
        let incomplete = || {
            Error::InvalidKey("the invite is not complete: a part of it was not copied".to_string())
        };
        let json = B64.decode(b64).map_err(|e| match e {
            DecodeError::InvalidByte(..) => {
                Error::InvalidKey(format!("invite is not valid base64: {e}"))
            }
            _ => incomplete(),
        })?;
        let invite: Self = serde_json::from_slice(&json).map_err(|e| {
            if e.is_eof() {
                incomplete()
            } else {
                let why = display_name(&e.to_string());
                Error::InvalidKey(format!("invite payload is malformed: {why}"))
            }
        })?;
        if invite.prefix() != Some(prefix) {
            return Err(Error::InvalidKey(format!(
                "invite payload is malformed: it does not have the fields of `{prefix}`"
            )));
        }
        // The name reaches the signed roster and `member list` from here, so this is the
        // boundary that has to refuse a name carrying a newline or a bidi character.
        crate::roster::validate_member_name(&invite.name)?;
        Ok(invite)
    }

    /// Check that the public keys actually parse, before anything is written.
    ///
    /// An invite is untrusted input pasted from a chat message. Without this, a malformed
    /// `enc_pubkey` was only caught later, while encrypting the vault - which meant the
    /// roster could already be on disk one version ahead of the vault by the time it failed.
    pub fn validate_keys(&self) -> Result<()> {
        crate::roster::parse_enc_pubkey(&self.enc_pubkey)
            .map_err(|e| Error::InvalidKey(format!("invite enc_pubkey: {e}")))?;
        crate::roster::verifying_key(&self.sign_pubkey)?;
        if let Some(pq) = &self.pq_pubkey {
            crate::dual::pq_verifying_key(pq)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blob_with_line_breaks_decodes_and_a_cut_one_says_so() {
        let id = Identity::generate().unwrap();
        let blob = Invite::from_identity(&id, "ada", Kind::PERSON)
            .encode()
            .unwrap();
        let rows: Vec<&str> = blob
            .as_bytes()
            .chunks(80)
            .map(|row| std::str::from_utf8(row).unwrap())
            .collect();
        for broken in [rows.join("\n"), rows.join("\r\n  ")] {
            assert_eq!(Invite::decode(&broken).unwrap().name, "ada");
        }
        for end in 11..blob.len() - 2 {
            let err = Invite::decode(&blob[..end]).unwrap_err().to_string();
            assert!(err.contains("not complete"), "{end}: {err}");
        }
        let hostile = B64.encode(r#"{"x\u001b[2K": 1}"#);
        let err = Invite::decode(&format!("{INVITE_PREFIX}{hostile}")).unwrap_err();
        let err = err.to_string();
        assert!(err.contains("[2K") && !err.contains('\x1b'), "{err:?}");
        assert!(Invite::decode("bfinvite1:****")
            .unwrap_err()
            .to_string()
            .contains("not valid base64"));
    }

    #[test]
    fn roundtrips_public_material() {
        let id = Identity::generate().unwrap();
        let invite = Invite::from_identity(&id, "alice", Kind::PERSON);
        let blob = invite.encode().unwrap();
        assert!(blob.starts_with(INVITE_PREFIX));

        let back = Invite::decode(&blob).unwrap();
        assert_eq!(back, invite);
        assert_eq!(back.enc_pubkey, id.enc_pubkey());
        assert_eq!(back.sign_pubkey, id.sign_pubkey());
    }

    #[test]
    fn an_invite_holds_the_fields_that_its_prefix_says() {
        let id = Identity::generate().unwrap();
        let mut invite = Invite::from_identity(&id, "ada", Kind::SERVICE);
        let third = invite.encode().unwrap();
        assert_eq!(Invite::decode(&third).unwrap(), invite);
        invite.pq_pubkey = None;
        let second = invite.encode().unwrap();
        assert!(second.starts_with(INVITE_PREFIX_V2));
        assert_eq!(Invite::decode(&second).unwrap(), invite);
        invite.kind = None;
        let first = invite.encode().unwrap();
        assert!(first.starts_with(INVITE_PREFIX_V1));
        assert_eq!(Invite::decode(&first).unwrap(), invite);

        // Each payload under the prefix of the other.
        for swapped in [
            first.replace(INVITE_PREFIX_V1, INVITE_PREFIX),
            first.replace(INVITE_PREFIX_V1, INVITE_PREFIX_V2),
            second.replace(INVITE_PREFIX_V2, INVITE_PREFIX),
            second.replace(INVITE_PREFIX_V2, INVITE_PREFIX_V1),
            third.replace(INVITE_PREFIX, INVITE_PREFIX_V2),
            third.replace(INVITE_PREFIX, INVITE_PREFIX_V1),
        ] {
            let err = Invite::decode(&swapped).unwrap_err().to_string();
            assert!(err.contains("malformed"), "{err}");
        }
        let json = serde_json::to_string(&Invite::from_identity(&id, "ada", Kind::AGENT)).unwrap();
        for bad in [r#""""#, r#""Agent""#, r#""evil\nrow""#, "null"] {
            let json = json.replace(r#""agent""#, bad);
            let err = Invite::decode(&format!("{INVITE_PREFIX}{}", B64.encode(json)))
                .unwrap_err()
                .to_string();
            assert!(err.contains("malformed") && !err.contains("evil"), "{err}");
        }
    }

    #[test]
    fn carries_no_secret_material() {
        let id = Identity::generate().unwrap();
        let blob = Invite::from_identity(&id, "alice", Kind::PERSON)
            .encode()
            .unwrap();
        // The secret encryption key is `AGE-SECRET-KEY-...`; it must never appear.
        assert!(!blob.contains("SECRET"));
    }

    /// A name is chosen by whoever mints the invite, so it is untrusted input. A newline in
    /// it would print as a second `member list` row that reads as a member nobody added.
    #[test]
    fn rejects_a_name_that_is_not_printable_text() {
        let id = Identity::generate().unwrap();
        for name in ["ci\nAAAA  maintainer", "ci\u{202E}x", "", " ci"] {
            let blob = Invite::from_identity(&id, name, Kind::PERSON)
                .encode()
                .unwrap();
            assert!(
                Invite::decode(&blob).is_err(),
                "decoded an invite named {name:?}"
            );
        }
        let blob = Invite::from_identity(&id, "ci bot (contractor)", Kind::PERSON)
            .encode()
            .unwrap();
        assert!(Invite::decode(&blob).is_ok());
    }

    #[test]
    fn rejects_bad_prefix_and_payload() {
        assert!(Invite::decode("nope").is_err());
        assert!(Invite::decode("bfinvite1:!!!not-base64").is_err());
        assert!(Invite::decode("bfinvite1:aGVsbG8=").is_err()); // valid b64, not an Invite
    }

    #[test]
    fn validate_keys_refuses_another_encoding_of_an_enc_pubkey() {
        let id = Identity::generate().unwrap();
        let mut invite = Invite::from_identity(&id, "bob", Kind::PERSON);
        assert!(invite.validate_keys().is_ok());
        invite.enc_pubkey = invite.enc_pubkey.to_uppercase();
        let err = invite.validate_keys().unwrap_err().to_string();
        assert!(err.contains("invite enc_pubkey"), "{err}");
    }
}
