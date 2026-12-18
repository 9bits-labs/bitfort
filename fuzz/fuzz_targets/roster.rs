#![no_main]
//! `keys.json`, which anyone with write access to the repository can change. A roster that
//! parses must give the same roster, and the same signing bytes, after a round trip through
//! JSON: its signature is checked over bytes built from the parsed fields. A v2 roster is
//! verified with the seed chain's v1 as its predecessor, so the seed roster verifies.

use bitfort_core::Roster;
use bitfort_fuzz::{ANCHOR, CHAIN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(roster) = Roster::from_json(data) else {
        return;
    };
    let bytes = roster.signing_bytes().unwrap();
    let previous = if roster.roster_version > 1 {
        CHAIN.rosters.last()
    } else {
        None
    };
    let _ = roster.verify(previous, ANCHOR, 0, &roster.env);

    let again = Roster::from_json(&serde_json::to_vec(&roster).unwrap()).unwrap();
    assert_eq!(again, roster);
    assert_eq!(again.signing_bytes().unwrap(), bytes);
});
