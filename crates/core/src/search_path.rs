//! Where bitfort finds the programs it starts, `git` and `dotenvx`: in the absolute entries of
//! `PATH` only.
//!
//! A relative entry, such as `node_modules/.bin`, `.` or an empty one (the current folder), is a
//! folder of whatever repository the command runs in. Through one, the repository would choose
//! the `git` that answers the anti-rollback questions and the `dotenvx` whose output goes into the
//! vault. The program gets a `PATH` without those entries too: `dotenvx` starts `node` through
//! `env`, and git starts programs of its own.
//!
//! The program gets none of the identity variables either (invariant 6). git starts programs
//! that the user's config names, such as `core.fsmonitor`, a filter or a pager, and git's own
//! fsmonitor daemon keeps its environment after bitfort exits.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::keystore;

/// A command for `program`, found in an absolute entry of `PATH`, with a `PATH` of those entries
/// alone and without the identity variables.
pub fn command(program: &str) -> Command {
    let mut cmd = command_in(program, std::env::var_os("PATH"));
    for key in keystore::IDENTITY_VARS {
        cmd.env_remove(key);
    }
    cmd
}

/// The relative entries of `PATH` that hold `program` before any absolute entry does, which
/// [`command`] skips where a shell would run the program from them. Each is as written in
/// `PATH`, and an empty entry is `.`.
pub fn skipped(program: &str) -> Vec<PathBuf> {
    let Some(path) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut skipped = Vec::new();
    for dir in std::env::split_paths(&path) {
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        if is_program(&dir.join(program)) {
            if dir.is_absolute() {
                break;
            }
            skipped.push(dir);
        }
    }
    skipped
}

/// [`command`] with `path` as the `PATH`.
fn command_in(program: &str, path: Option<OsString>) -> Command {
    let Some(path) = path else {
        return Command::new(program);
    };
    let kept: Vec<PathBuf> = std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .collect();
    // By its full path, the program starts through `posix_spawn`. By its name, with a `PATH` of
    // its own, std forks and execs instead, about 1 ms more for each git call. Not found, it
    // keeps its name, so the start fails as not found.
    let found = kept
        .iter()
        .map(|dir| dir.join(program))
        .find(|file| is_program(file));
    let mut cmd = Command::new(found.as_deref().unwrap_or(Path::new(program)));
    // Each entry came from splitting at the separator, so none holds one, and the join cannot
    // fail. An empty `PATH` is one empty entry, the current folder; with none at all, the system
    // searches its own default folders, which are absolute.
    match std::env::join_paths(&kept) {
        Ok(joined) if !kept.is_empty() => cmd.env("PATH", joined),
        _ => cmd.env_remove("PATH"),
    };
    cmd
}

/// Whether `file` is one that a `PATH` search starts: a file with an execute permission bit.
fn is_program(file: &Path) -> bool {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(file).is_ok_and(|meta| {
        #[cfg(unix)]
        let runs = meta.permissions().mode() & 0o111 != 0;
        #[cfg(not(unix))]
        let runs = true;
        meta.is_file() && runs
    })
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt as _;

    fn program(dir: &Path, name: &str, mode: u32) {
        let file = dir.join(name);
        std::fs::write(&file, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn child_env<'a>(cmd: &'a Command, name: &str) -> Option<Option<&'a OsStr>> {
        cmd.get_envs()
            .find_map(|(key, value)| (key == name).then_some(value))
    }

    /// The program starts by its full path, from the first absolute entry that holds one with an
    /// execute bit, and the child's `PATH` keeps the absolute entries alone.
    #[test]
    fn a_program_starts_from_an_absolute_entry_by_its_full_path() {
        let temp = tempfile::tempdir().unwrap();
        let [plain, folder, runs] = ["plain", "folder", "runs"].map(|d| temp.path().join(d));
        for dir in [&plain, &folder, &runs] {
            std::fs::create_dir(dir).unwrap();
        }
        program(&plain, "tool", 0o644);
        std::fs::create_dir(folder.join("tool")).unwrap();
        program(&runs, "tool", 0o755);
        let path = std::env::join_paths([
            PathBuf::from("node_modules/.bin"),
            plain.clone(),
            PathBuf::new(),
            folder.clone(),
            runs.clone(),
        ])
        .unwrap();

        let cmd = command_in("tool", Some(path));
        assert_eq!(cmd.get_program(), runs.join("tool"));
        let kept = std::env::join_paths([plain, folder, runs]).unwrap();
        assert_eq!(child_env(&cmd, "PATH"), Some(Some(kept.as_os_str())));
    }

    /// A program in no absolute entry keeps its name, so it is not found. With no absolute entry
    /// the child gets no `PATH`, and with none in the parent the child's is left as it is.
    #[test]
    fn a_program_in_no_absolute_entry_keeps_its_name() {
        let temp = tempfile::tempdir().unwrap();
        let cmd = command_in("tool", Some(temp.path().as_os_str().to_owned()));
        assert_eq!(cmd.get_program(), "tool");
        assert_eq!(child_env(&cmd, "PATH"), Some(Some(temp.path().as_os_str())));

        for path in ["", ":", "node_modules/.bin", ".:bin"] {
            let cmd = command_in("tool", Some(path.into()));
            assert_eq!(cmd.get_program(), "tool", "{path:?}");
            assert_eq!(child_env(&cmd, "PATH"), Some(None), "{path:?}");
        }

        let cmd = command_in("tool", None);
        assert_eq!(cmd.get_program(), "tool");
        assert_eq!(child_env(&cmd, "PATH"), None);
    }

    /// Regression: git, and the programs git starts, got the identity variables (reproduced on
    /// 0.2.2 with a `core.fsmonitor` program).
    #[test]
    fn a_program_gets_no_identity_variable() {
        let cmd = command("tool");
        for key in keystore::IDENTITY_VARS {
            assert_eq!(child_env(&cmd, key), Some(None), "{key}");
        }
    }
}
