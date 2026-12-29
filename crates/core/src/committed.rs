//! The rosters that a commit holds, one of a schema that this build does not know included.
//!
//! The history checks count each roster that a maintainer signed (docs/SPEC.md §4.3, §4.5). A build
//! that passed over the ones it cannot read would accept an older roster that someone puts back, or
//! one that a removed maintainer signs. So a few fields, the signatures and the signing bytes keep
//! their form in every later schema (docs/SPEC.md §4.6), and this module reads those alone.

use std::collections::HashSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::roster::{signing_bytes, Roster, Signature, SCHEMA_VERSION, SIGNING_DOMAIN};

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

    /// See [`Roster::is_signed_by_any`].
    pub fn is_signed_by_any(&self, keys: &HashSet<&str>) -> Result<bool> {
        match self {
            Self::Known(roster) => roster.is_signed_by_any(keys),
            Self::Newer(roster) => Ok(keys.iter().any(|key| roster.is_signed_by(key))),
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

    pub fn is_signed_by(&self, sign_pubkey: &str) -> bool {
        self.signatures
            .iter()
            .any(|s| s.sign_pubkey == sign_pubkey && s.verifies(&self.signing_bytes))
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

    /// The JSON of `roster` as a later build could write it, signed by `by`: schema 3, with fields
    /// that this build does not know.
    pub(crate) fn newer(roster: &Roster, by: &Identity) -> Value {
        let mut json = serde_json::to_value(roster).unwrap();
        json["schema_version"] = 3.into();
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
        let key = alice.sign_pubkey();
        let mut json = newer(&roster, &alice);
        let read_back = read(&json).unwrap();
        assert!(matches!(&read_back, Committed::Newer(r) if r.schema_version == 3));
        assert_eq!(read_back.project_id(), "proj-1");
        assert_eq!(read_back.env(), "development");
        assert_eq!((read_back.version(), read_back.prev_digest()), (1, None));
        assert!(read_back.is_signed_by_any(&HashSet::from([&*key])).unwrap());

        // An entry in a form this build does not know hides no other one.
        let signatures = json["signatures"].as_array_mut().unwrap();
        signatures.insert(0, serde_json::json!({ "quantum": true }));
        let read_back = read(&json).unwrap();
        assert!(read_back.is_signed_by_any(&HashSet::from([&*key])).unwrap());

        // Every other field is in the signed bytes.
        json["added_later"]["a"] = "other".into();
        let changed = read(&json).unwrap();
        assert!(!changed.is_signed_by_any(&HashSet::from([&*key])).unwrap());
        assert_ne!(changed.digest().unwrap(), read_back.digest().unwrap());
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
        let key = alice.sign_pubkey();
        let body = json.strip_prefix('{').unwrap();
        let first = format!(r#"{{"schema_version":2,{body}"#);
        let read_back = Committed::from_json(first.as_bytes()).unwrap();
        assert!(read_back.is_signed_by_any(&HashSet::from([&*key])).unwrap());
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
