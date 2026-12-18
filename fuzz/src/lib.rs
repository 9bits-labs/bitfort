//! What the targets share: the seed project in `seeds/`, made by the CLI with the throwaway
//! test identities `ada` and `bob` from the format vectors in `crates/core/src/vault.rs`,
//! whose secret keys are published there. `ada` ran `init`, set two secrets and added
//! `bob`, so the roster is v2 and the chain holds v1.

use std::sync::LazyLock;

use bitfort_core::{Chain, Identity, Roster};

/// The seed project's trust anchor: the anchor of `ada`.
pub const ANCHOR: &str = "bf1:b2ef9d3c874d8377";

/// The seed project's environment.
pub const ENV: &str = "development";

/// `ada`, a maintainer of the seed roster and a recipient of the seed vault.
pub static ADA: LazyLock<Identity> = LazyLock::new(|| {
    Identity::from_secret_strings(
        "AGE-SECRET-KEY-PQ-1NL4HWTNZXYX527LXEFGQ9YD6Q9MTKK86DMXDQCP2HXJVVTGZPZWQ48H5T6",
        "l65v1wJvkVmayp0xCu1ZJSQK6J2Al4wk8GKYHMt8IG8=",
    )
    .unwrap()
});

/// The seed roster, v2: `ada` and `bob`.
pub static ROSTER: LazyLock<Roster> =
    LazyLock::new(|| Roster::from_json(include_bytes!("../seeds/roster/keys.json")).unwrap());

/// The seed chain: roster v1.
pub static CHAIN: LazyLock<Chain> =
    LazyLock::new(|| Chain::from_json(include_bytes!("../seeds/chain/chain.json")).unwrap());
