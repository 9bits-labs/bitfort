//! The rosters that a commit holds, one of a schema that this build does not know included.
//!
//! The history checks count each roster that a maintainer signed (docs/SPEC.md §4.3, §4.5). A build
//! that passed over the ones it cannot read would accept an older roster that someone puts back, or
//! one that a removed maintainer signs. So a few fields, the signatures and the signing bytes keep
//! their form in every later schema (docs/SPEC.md §4.6), and this module reads those alone.

use std::borrow::Cow;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::roster::{
    both_by, one_by, signing_bytes, Member, Roster, Signature, SCHEMA_VERSION, SIGNING_DOMAIN,
};

/// A roster from a committed file.
#[derive(Debug, Clone)]
pub(crate) enum Committed {
    Known(Roster),
    Newer(NewerRoster),
}

/// What this build reads of a roster of a later schema.
#[derive(Debug, Clone)]
pub(crate) struct NewerRoster {
    pub schema_version: u64,
    pub project_id: String,
    pub env: String,
    pub roster_version: u64,
    pub prev_digest: Option<String>,
    /// The ones this build can read.
    signatures: Vec<Signature>,
    signing_bytes: Vec<u8>,
}

impl Committed {
    /// The roster in the JSON `bytes`, or `None` when it is none that this build can count: one
    /// broken file in the history must not stop every command.
    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        match Roster::from_json(bytes) {
            Ok(roster) => Some(Self::Known(roster)),
            Err(_) => NewerRoster::from_json(bytes).map(Self::Newer),
        }
    }

    pub fn project_id(&self) -> &str {
        match self {
            Self::Known(roster) => &roster.project_id,
            Self::Newer(roster) => &roster.project_id,
        }
    }

    pub fn env(&self) -> &str {
        match self {
            Self::Known(roster) => &roster.env,
            Self::Newer(roster) => &roster.env,
        }
    }

    /// The roster, when this build can read it in full.
    pub fn known(&self) -> Option<&Roster> {
        match self {
            Self::Known(roster) => Some(roster),
            Self::Newer(_) => None,
        }
    }

    pub fn version(&self) -> u64 {
        match self {
            Self::Known(roster) => roster.roster_version,
            Self::Newer(roster) => roster.roster_version,
        }
    }

    pub fn prev_digest(&self) -> Option<&str> {
        match self {
            Self::Known(roster) => roster.prev_digest.as_deref(),
            Self::Newer(roster) => roster.prev_digest.as_deref(),
        }
    }

    /// See [`Roster::digest`].
    pub fn digest(&self) -> Result<String> {
        match self {
            Self::Known(roster) => roster.digest(),
            Self::Newer(roster) => Ok(hex::encode(Sha256::digest(&roster.signing_bytes))),
        }
    }

    /// Whether `other`, a roster with the same digest, has the same signatures.
    pub fn has_signatures_of(&self, other: &Self) -> bool {
        self.signatures() == other.signatures()
    }

    fn signatures(&self) -> &[Signature] {
        match self {
            Self::Known(roster) => &roster.signatures,
            Self::Newer(roster) => &roster.signatures,
        }
    }

    /// Whether `author` signed this roster, as far as the history checks ask (docs/SPEC.md §4.6).
    /// The roster that `author` is a member of decides which signatures it takes: both when that one
    /// has schema 3 or later, whatever schema this one has, or one forged Ed25519 signature on a
    /// high version would refuse the project for good. Before that the Ed25519 one is enough, also
    /// on a roster of schema 3, whose second key no roster before it vouches for.
    ///
    /// This does not say that the roster verifies ([`Roster::verify`]).
    pub fn is_signed_by(&self, author: &Member) -> bool {
        let signed_by = self.known().and_then(|roster| roster.signed_by.as_ref());
        if signed_by.is_some_and(|by| *by != author.sign_pubkey) {
            return false;
        }
        let bytes = match self {
            Self::Known(roster) => match roster.signing_bytes() {
                Ok(bytes) => Cow::Owned(bytes),
                Err(_) => return false,
            },
            Self::Newer(roster) => Cow::Borrowed(&roster.signing_bytes[..]),
        };
        let signatures = self.signatures();
        match (self, &author.pq_pubkey) {
            (_, None) => one_by(signatures, author, &bytes),
            (Self::Known(_), Some(_)) => both_by(signatures, author, &bytes),
            // A later schema can have more entries than the two, in any order.
            (Self::Newer(_), Some(pq_pubkey)) => {
                one_by(signatures, author, &bytes)
                    && signatures
                        .iter()
                        .any(|s| Some(&s.sign_pubkey) == pq_pubkey.as_ref() && s.verifies(&bytes))
            }
        }
    }
}

impl NewerRoster {
    /// Every field comes from one parse, so two readings of a key given twice cannot differ.
    fn from_json(bytes: &[u8]) -> Option<Self> {
        let Value::Object(mut fields) = serde_json::from_slice(bytes).ok()? else {
            return None;
        };
        let signatures = match fields.remove("signatures")? {
            Value::Array(entries) => entries
                .into_iter()
                .filter_map(|entry| serde_json::from_value(entry).ok())
                .collect(),
            _ => return None,
        };
        let text = |name: &str| fields.get(name)?.as_str().map(str::to_string);
        let schema_version = fields.get("schema_version")?.as_u64()?;
        (schema_version > u64::from(SCHEMA_VERSION)).then_some(())?;
        Some(Self {
            schema_version,
            project_id: text("project_id")?,
            env: text("env")?,
            roster_version: fields.get("roster_version")?.as_u64()?,
            prev_digest: match fields.get("prev_digest")? {
                Value::Null => None,
                digest => Some(digest.as_str()?.to_string()),
            },
            signatures,
            signing_bytes: signing_bytes(SIGNING_DOMAIN, &fields).ok()?,
        })
    }
}

/// The JSON of each roster in the committed `chain.json` `bytes`, whatever the schema of the chain
/// or of another roster in it. `None` when it has no list of them.
pub(crate) fn rosters_of_chain(bytes: &[u8]) -> Option<Vec<String>> {
    let chain: Value = serde_json::from_slice(bytes).ok()?;
    let rosters = chain.get("rosters")?.as_array()?;
    Some(rosters.iter().map(Value::to_string).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::roster::tests::anchored_v1;
    use crate::Identity;

    impl From<Roster> for Committed {
        fn from(roster: Roster) -> Self {
            Self::Known(roster)
        }
    }

    /// The JSON of `roster` as a later build could write it, signed by `by`: schema 4, with fields
    /// that this build does not know.
    pub(crate) fn newer(roster: &Roster, by: &Identity) -> Value {
        let mut json = serde_json::to_value(roster).unwrap();
        json["schema_version"] = (SCHEMA_VERSION + 1).into();
        json["added_later"] = serde_json::json!({ "b": [1, null], "a": "\u{e9}" });
        json["members"] = "in another form".into();
        sign(&mut json, by);
        json
    }

    pub(crate) fn sign(json: &mut Value, by: &Identity) {
        json.as_object_mut().unwrap().remove("signatures");
        let bytes = signing_bytes(SIGNING_DOMAIN, json).unwrap();
        json["signatures"] =
            serde_json::to_value([Signature::create(by, "a name nothing signs", &bytes)]).unwrap();
    }

    pub(crate) fn read(json: &Value) -> Option<Committed> {
        Committed::from_json(json.to_string().as_bytes())
    }

    fn alices() -> (Identity, Roster) {
        let alice = Identity::generate().unwrap();
        let (roster, _) = anchored_v1(&alice);
        (alice, roster)
    }

    #[test]
    fn a_roster_of_a_later_schema_is_read_by_its_lasting_fields() {
        let (alice, roster) = alices();
        let mut json = newer(&roster, &alice);
        let read_back = read(&json).unwrap();
        assert!(matches!(&read_back, Committed::Newer(r) if r.schema_version == 4));
        assert_eq!(read_back.project_id(), "proj-1");
        assert_eq!(read_back.env(), "development");
        assert_eq!((read_back.version(), read_back.prev_digest()), (1, None));
        assert!(read_back.is_signed_by(&roster.members[0]));

        // An entry in a form this build does not know hides no other one.
        let signatures = json["signatures"].as_array_mut().unwrap();
        signatures.insert(0, serde_json::json!({ "quantum": true }));
        let read_back = read(&json).unwrap();
        assert!(read_back.is_signed_by(&roster.members[0]));

        // Every other field is in the signed bytes.
        json["added_later"]["a"] = "other".into();
        let changed = read(&json).unwrap();
        assert!(!changed.is_signed_by(&roster.members[0]));
        assert_ne!(changed.digest().unwrap(), read_back.digest().unwrap());
    }

    /// The roster that the author is a member of decides, not the schema of the one they signed.
    #[test]
    fn an_author_in_a_roster_with_two_signatures_needs_both() {
        let (alice, older) = alices();
        let mut upgraded = older.amend_to_two_signatures(&alice).unwrap();
        upgraded.sign(&alice, "alice").unwrap();
        let (before, after) = (&older.members[0], &upgraded.members[0]);
        let one = Committed::Known(older.clone());
        let both = Committed::Known(upgraded.clone());
        assert!(one.is_signed_by(before) && both.is_signed_by(before));
        assert!(!one.is_signed_by(after) && both.is_signed_by(after));

        let mut stripped = upgraded.clone();
        stripped.signatures.truncate(1);
        let stripped = Committed::Known(stripped);
        assert!(stripped.is_signed_by(before) && !stripped.is_signed_by(after));
        // One of a later schema, with the Ed25519 signature alone.
        let newer = read(&newer(&older, &alice)).unwrap();
        assert!(newer.is_signed_by(before) && !newer.is_signed_by(after));
        // A later schema can have more entries, in any order. Schema 3 has exactly the two.
        let mut json = serde_json::to_value(&upgraded).unwrap();
        json["schema_version"] = (SCHEMA_VERSION + 1).into();
        json.as_object_mut().unwrap().remove("signatures");
        let bytes = signing_bytes(SIGNING_DOMAIN, &json).unwrap();
        let [ed25519, slh_dsa] = Signature::create_both(&alice, "alice", &bytes);
        let third = Signature {
            sign_pubkey: "ml-dsa-87:AAAA".into(),
            ..ed25519.clone()
        };
        let signed = |signatures: &[&Signature]| {
            let mut json = json.clone();
            json["signatures"] = serde_json::to_value(signatures).unwrap();
            read(&json).unwrap().is_signed_by(after)
        };
        assert!(signed(&[&ed25519, &slh_dsa]));
        assert!(signed(&[&third, &slh_dsa, &ed25519]));
        assert!(!signed(&[&ed25519, &third]) && !signed(&[&slh_dsa, &third]));
        let mut more = upgraded.clone();
        more.signatures.push(third);
        assert!(!Committed::Known(more).is_signed_by(after));
        // A member whose post-quantum key is not in the roster yet signs nothing.
        let mut keyless = after.clone();
        keyless.pq_pubkey = Some(None);
        assert!(!both.is_signed_by(&keyless));
    }

    #[test]
    fn a_roster_without_the_lasting_fields_is_passed_over() {
        let (alice, roster) = alices();
        let good = newer(&roster, &alice);
        for field in [
            "schema_version",
            "project_id",
            "env",
            "roster_version",
            "prev_digest",
            "signatures",
        ] {
            let mut json = good.clone();
            json[field] = serde_json::json!({});
            assert!(read(&json).is_none(), "{field}");
            json.as_object_mut().unwrap().remove(field);
            assert!(read(&json).is_none(), "{field}");
        }
        // One of a schema that this build knows has to be whole.
        let mut json = serde_json::to_value(&roster).unwrap();
        json["added_later"] = 1.into();
        assert!(read(&json).is_none());
    }

    /// A key given twice: what counts comes from one reading, in which the last one stands.
    #[test]
    fn a_second_schema_version_decides_for_every_field() {
        let (alice, roster) = alices();
        let json = newer(&roster, &alice).to_string();
        let body = json.strip_prefix('{').unwrap();
        let first = format!(r#"{{"schema_version":2,{body}"#);
        let read_back = Committed::from_json(first.as_bytes()).unwrap();
        assert!(read_back.is_signed_by(&roster.members[0]));
        let body = json.strip_suffix('}').unwrap();
        let last = format!(r#"{body},"schema_version":2}}"#);
        assert!(Committed::from_json(last.as_bytes()).is_none());
    }

    #[test]
    fn a_chain_is_read_one_roster_at_a_time() {
        let (alice, roster) = alices();
        let chain = serde_json::json!({
            "schema_version": 9,
            "rosters": [&roster, 1, newer(&roster, &alice)],
            "more": true,
        });
        let texts = rosters_of_chain(chain.to_string().as_bytes()).unwrap();
        let read: Vec<Option<Committed>> = texts
            .iter()
            .map(|json| Committed::from_json(json.as_bytes()))
            .collect();
        assert!(matches!(&read[0], Some(Committed::Known(r)) if *r == roster));
        assert!(read[1].is_none());
        assert!(matches!(&read[2], Some(Committed::Newer(_))));
        for other in ["no chain", "[]", r#"{"rosters":{}}"#] {
            assert!(rosters_of_chain(other.as_bytes()).is_none(), "{other}");
        }
    }
}
