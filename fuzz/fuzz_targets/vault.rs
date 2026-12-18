#![no_main]
//! `vault.enc`, which anyone with write access to the repository can change: the armored age
//! file, decrypted by `ada` against the seed roster and chain. Start from `seeds/vault`, which
//! decrypts, so that the fuzzer begins inside the format.
//!
//! Invariant 6 asks a binary that decrypts a vault to install the wiping allocator. This one
//! decrypts only the seed vault's sample values with a published test key, so it does not.

use bitfort_core::Vault;
use bitfort_fuzz::{ADA, CHAIN, ENV, ROSTER};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(armored) = std::str::from_utf8(data) else {
        return;
    };
    let _ = Vault::decrypt(armored, &*ADA, &ROSTER, &CHAIN, ENV);
});
