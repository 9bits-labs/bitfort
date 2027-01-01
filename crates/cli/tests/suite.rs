//! The CLI integration tests, as one test binary. Cargo would build and link a binary for each
//! file in this folder, and link all of them again after each change in `bitfort-core`: that was
//! most of the build of a mutant. `Cargo.toml` turns that off (`autotests = false`).

mod common;

mod anchor;
mod anchor_format;
mod docs_reference;
mod e2e;
mod histories;
mod identity;
mod import_dotenvx;
mod install_dist;
mod json;
mod keyring;
mod member_kind;
mod model;
mod prompt;
mod roster_fork;
mod roster_format;
mod run_hygiene;
mod run_redact;
mod run_signals;
mod scan;
mod set_version;
mod snapshots;
mod status;
mod tables;
mod tamper_matrix;
mod team;
mod terminal;
mod two_clones;
mod upgrade;
mod vault_auth;
mod vault_format;
mod vault_ops;

/// A file that is not a module here is not compiled, so its tests would never run.
#[test]
fn every_test_file_is_a_module() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let root = std::fs::read_to_string(dir.join("suite.rs")).unwrap();
    for entry in std::fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if let Some(module) = name.strip_suffix(".rs").filter(|m| *m != "suite") {
            assert!(
                root.contains(&format!("\nmod {module};\n")),
                "add `mod {module};` to tests/suite.rs"
            );
        }
    }
}
