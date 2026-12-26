//! What a person at a terminal is told: the next step, the nearest name, and the look of an error
//! when only one of the two output streams is a terminal.

mod common;

use common::{init_git_project, on_terminal, raw_bf};

/// Regression: `keys.json` gives its environment name before any signature is checked, and an
/// escape sequence in it could draw a row that says "verified".
#[test]
fn a_forged_environment_name_reaches_no_terminal_raw() {
    let f = init_git_project();
    let roster = bitfort_core::Project::discover(f.dir.path())
        .unwrap()
        .roster_path("development");
    let mut keys: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&roster).unwrap()).unwrap();
    keys["env"] = "x\r\u{1b}[2K  development  verified\u{1b}[8m".into();
    std::fs::write(&roster, keys.to_string()).unwrap();
    for args in [&["env", "list"][..], &["status"], &["verify"]] {
        let mut cmd = raw_bf(f.dir.path(), &f.id);
        cmd.args(args);
        let (_, seen) = on_terminal(cmd);
        assert!(seen.contains("env mismatch"), "{args:?}: {seen:?}");
        for raw in ["\u{1b}[2K", "\u{1b}[8m", "x\r"] {
            assert!(!seen.contains(raw), "{args:?}: {seen:?}");
        }
    }
}
