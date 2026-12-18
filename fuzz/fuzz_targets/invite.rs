#![no_main]
//! An invite blob, which a maintainer pastes from a chat message. One that decodes must encode
//! to a blob that decodes to the same invite.

use bitfort_core::Invite;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(blob) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(invite) = Invite::decode(blob) else {
        return;
    };
    let _ = invite.validate_keys();
    assert_eq!(Invite::decode(&invite.encode().unwrap()).unwrap(), invite);
});
