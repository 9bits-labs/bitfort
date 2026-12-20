//! Checks `scripts/set-version.sh`, which a version PR runs (RELEASING.md, step 1).
//!
//! Each test runs the script on a copy in a small workspace of its own, so it never changes the
//! repository. The pins it must set are the ones `install_pins_name_this_version` in
//! `docs_reference.rs` reads.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use bitfort_core::clock;
use common::NOT_INSTALL_PINS;
use predicates::prelude::*;
use tempfile::TempDir;

const CARGO_TOML: &str = "[workspace]\n\
                          resolver = \"2\"\n\
                          members = [\"pinned\"]\n\
                          \n\
                          [workspace.package]\n\
                          version = \"0.1.0\"\n\
                          edition = \"2021\"\n\
                          \n\
                          [workspace.metadata.other]\n\
                          version = \"9.9.9\"\n";

const CHANGELOG: &str = "# Changelog\n\n## Unreleased\n\n- A change.\n\n## 0.1.0 - 2026-01-01\n";

/// Every file the script changes.
const FILES: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "docs/ci.mdx",
    "CHANGELOG.md",
];

/// A workspace with one package, a README pin, a docs page pin and an Unreleased section, as the
/// repository has them, and the script in its `scripts/` folder.
fn workspace() -> TempDir {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for folder in ["scripts", "docs", "pinned/src"] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    fs::copy(
        repo.join("scripts/set-version.sh"),
        root.join("scripts/set-version.sh"),
    )
    .unwrap();
    fs::write(root.join("Cargo.toml"), CARGO_TOML).unwrap();
    fs::write(
        root.join("pinned/Cargo.toml"),
        "[package]\nname = \"pinned\"\nversion.workspace = true\nedition.workspace = true\n",
    )
    .unwrap();
    fs::write(root.join("pinned/src/lib.rs"), "").unwrap();
    let locked = StdCommand::new(env!("CARGO"))
        .args(["generate-lockfile", "--offline", "--quiet"])
        .current_dir(root)
        .status()
        .unwrap();
    assert!(locked.success());
    fs::write(
        root.join("README.md"),
        format!("TAG=v0.1.0   # the release you want\n{NOT_INSTALL_PINS}"),
    )
    .unwrap();
    fs::write(
        root.join("docs/ci.mdx"),
        "```yaml\n        env:\n          TAG: v0.1.0\n```\n",
    )
    .unwrap();
    fs::write(root.join("CHANGELOG.md"), CHANGELOG).unwrap();
    dir
}

fn read(root: &Path, file: &str) -> String {
    fs::read_to_string(root.join(file)).unwrap()
}

/// Today's UTC date, `YYYY-MM-DD`.
fn utc_date() -> String {
    clock::now_rfc3339()[..10].to_owned()
}

#[test]
fn set_version_sets_the_manifest_the_lock_file_every_pin_and_the_changelog_heading() {
    let dir = workspace();
    let root = dir.path();
    let before = utc_date();

    Command::new("bash")
        .arg(root.join("scripts/set-version.sh"))
        .arg("0.2.0-rc.1")
        .assert()
        .success()
        .stdout(predicate::str::contains("set-version: set 0.2.0-rc.1"));
    let after = utc_date();

    assert_eq!(
        read(root, "Cargo.toml"),
        CARGO_TOML.replace("version = \"0.1.0\"", "version = \"0.2.0-rc.1\"")
    );
    assert!(read(root, "Cargo.lock").contains("name = \"pinned\"\nversion = \"0.2.0-rc.1\"\n"));
    assert_eq!(
        read(root, "README.md"),
        format!("TAG=v0.2.0-rc.1   # the release you want\n{NOT_INSTALL_PINS}")
    );
    assert_eq!(
        read(root, "docs/ci.mdx"),
        "```yaml\n        env:\n          TAG: v0.2.0-rc.1\n```\n"
    );
    let changelog = read(root, "CHANGELOG.md");
    assert!(
        [before, after].iter().any(|date| changelog
            == CHANGELOG.replace("## Unreleased", &format!("## 0.2.0-rc.1 - {date}"))),
        "{changelog}"
    );
}

#[test]
fn set_version_changes_nothing_when_a_check_fails() {
    let cases = [
        // A tag name in place of a version.
        (None, "v0.2.0", "set-version: 'v0.2.0' is not a version"),
        // A manifest that has a version line in another table only.
        (
            Some((
                "Cargo.toml",
                CARGO_TOML.replace("version = \"0.1.0\"\n", ""),
            )),
            "0.2.0",
            "set-version: found no version line in the [workspace.package] table",
        ),
        // A changelog that has no section to release.
        (
            Some((
                "CHANGELOG.md",
                "# Changelog\n\n## 0.1.0 - 2026-01-01\n".to_owned(),
            )),
            "0.2.0",
            "set-version: found no '## Unreleased' heading",
        ),
    ];
    for (change, version, error) in cases {
        let dir = workspace();
        let root = dir.path();
        if let Some((file, text)) = change {
            fs::write(root.join(file), text).unwrap();
        }
        let before: Vec<String> = FILES.iter().map(|file| read(root, file)).collect();

        Command::new("bash")
            .arg(root.join("scripts/set-version.sh"))
            .arg(version)
            .assert()
            .failure()
            .stderr(predicate::str::contains(error));

        let after: Vec<String> = FILES.iter().map(|file| read(root, file)).collect();
        assert_eq!(after, before, "{error}: the script changed a file");
    }
}
