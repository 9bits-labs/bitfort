#![no_main]
//! `chain.json`, which anyone with write access to the repository can change, verified against
//! the seed roster (v2), which needs exactly one link.

use bitfort_core::Chain;
use bitfort_fuzz::{ANCHOR, ENV, ROSTER};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(chain) = Chain::from_json(data) else {
        return;
    };
    let _ = chain.highest();
    let _ = chain.known_maintainer_keys(&ROSTER);
    let _ = chain.verify(&ROSTER, ANCHOR, 0, &ROSTER.project_id, ENV);
});
