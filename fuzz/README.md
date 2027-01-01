# Fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the parsers in
`bitfort-core` that read input someone else can write. This crate is a workspace of its own, so
its `libfuzzer-sys` dependency never enters the build of the shipped CLI (invariant 5 in
`AGENTS.md`).

| Target | Input | What must hold |
|---|---|---|
| `roster` | `keys.json` | no panic; a roster that parses gives the same roster and signing bytes after a JSON round trip |
| `chain` | `chain.json` | no panic when verified against the seed roster |
| `vault` | `vault.enc` | no panic when decrypted against the seed roster and chain |
| `config` | `config.toml` | no panic; a config that parses survives a TOML round trip |
| `invite` | an invite blob | no panic; an invite that decodes survives an encode and decode |
| `dotenv` | a `.env` file | no panic; the pairs that parse survive `to_dotenv` and a second parse |

## Run

cargo-fuzz needs nightly Rust and `cargo install cargo-fuzz`. Run one target, starting from its
seeds, for a fixed time:

```sh
cargo +nightly fuzz run vault fuzz/corpus/vault fuzz/seeds/vault -- -max_total_time=300
```

New inputs go to `fuzz/corpus/<target>`, and an input that fails goes to
`fuzz/artifacts/<target>`; neither is committed. Run a saved input again with
`cargo +nightly fuzz run <target> <file>`. A failure becomes a regression test in
`bitfort-core` next to the code it found, and the fix goes with it.

## Seeds

`seeds/` holds a project that the CLI made with the throwaway test identities `ada` and `bob`
from the format vectors in `crates/core/src/vault.rs`: `ada` ran `init`, set two sample secrets
and added `bob`. That CLI was older than 0.4.0, so the vault and the roster have the format of schema 1.
`roster/keys-schema-2.json` is the next roster of that project, after `member mark agent bob`, and
`invite/invite-2.txt` is a `bfinvite2:` invite of `ada`. `roster/keys-schema-3.json`,
`config/config-schema-3.toml` and `invite/invite-3.txt` come from a second project that `ada` started
with the format of 0.7. The `roster`, `chain` and `vault` targets read the same files, so a seed vault
decrypts, and a failing input stays reproducible.
