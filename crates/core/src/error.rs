//! Error type for `bitfort-core`.

use std::path::{Path, PathBuf};

use crate::roster::display_name;
use thiserror::Error;

/// Errors produced by the crypto, roster, and vault engine.
#[derive(Debug, Error)]
pub enum Error {
    /// A file or directory operation failed. Carries the path, because the OS error alone
    /// does not say which file. The path is quoted: it can come from the environment
    /// (`BITFORT_IDENTITY_FILE`), and the message goes to a terminal. The field is not named
    /// `source`, which would make the i/o error the source too, and a printer that walks the
    /// cause chain would show it twice.
    #[error("cannot {action} {}: {error}", crate::dotenv::quoted_path(.path))]
    File {
        action: &'static str,
        path: PathBuf,
        error: std::io::Error,
    },

    #[error("random source failed: {0}")]
    Random(String),

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    /// The identity holds `BITFORT_IDENTITY` and no `BITFORT_SIGN_IDENTITY`: it reads, and a
    /// write needs the signing key (docs/SPEC.md §3.1). Kept apart from [`Error::InvalidKey`]:
    /// nothing is malformed, and the fix is a different identity, not a corrected value.
    #[error(
        "this identity can read but not write: it has no BITFORT_SIGN_IDENTITY, and every \
         write is signed with it"
    )]
    ReadOnlyIdentity,

    #[error("encryption failed: {0}")]
    Encrypt(String),

    #[error("decryption failed: {0}")]
    Decrypt(String),

    /// The file is a well-formed `age` document, but this identity is not one of its
    /// recipients, and the roster does not list it either: it holds no seat here. Kept apart
    /// from [`Error::Decrypt`] so callers can tell "you have no seat here" from "this file is
    /// damaged", which read very differently to a user.
    #[error("this identity is not a recipient of this vault")]
    NotARecipient,

    /// The roster lists this identity, but the vault is not addressed to it. The roster says
    /// the seat exists, so this is not [`Error::NotARecipient`]: the file was replaced - anyone
    /// can encrypt to a roster's public keys - or it was written before this member was added,
    /// which a crash inside a membership change leaves. Kept apart from [`Error::VaultAudience`]
    /// because a merge reads its common ancestor too, and an ancestor written before this
    /// member joined is history, not tampering.
    #[error("vault not addressed to this member: {0}")]
    NotAddressed(String),

    #[error("serialization failed: {0}")]
    Serde(String),

    /// A signed file holds git conflict markers: a merge, rebase or cherry-pick stopped on it.
    /// Kept apart from the parse or decode error the markers cause, which names a `<` and not
    /// the merge, because the way out is a git step.
    #[error("{} holds git conflict markers", crate::dotenv::quoted_path(.path))]
    Conflicted { path: PathBuf },

    /// Git has a merge open on the vault, and the file is still one side of it with no conflict
    /// markers: `merge.default=binary` leaves it so, and so does `git checkout --ours`. It
    /// decrypts, but the changes of the other side are not in it.
    #[error("the '{env}' vault has an open merge, and the file holds only one side of it")]
    OpenMerge { env: String },

    /// Git has a merge open that stopped on the vault at `path`, where one side had it before it
    /// moved the project folder. The vault in the new folder decrypts, but the changes of the other
    /// side are not in it.
    #[error(
        "git has an open merge conflict in the '{env}' vault at {}: one side moved the project \
         folder, and the other changed the vault, so this vault does not hold those changes",
        crate::dotenv::quoted_path(.path)
    )]
    MovedInMerge { env: String, path: PathBuf },

    /// The environment's files changed while one command read them, or between its read and its
    /// write.
    #[error(
        "the files of '{env}' changed while this command ran\nAnother command, or git, wrote them \
         after this one read them. This command wrote nothing. Run it again."
    )]
    ChangedOnDisk { env: String },

    /// A merge, squash, rebase or cherry-pick that git has open brings in another roster that
    /// follows the same one as this roster, and this one did not come first. Kept apart from
    /// [`Error::Verification`] because the way out is to undo that command first. A competitor that
    /// was committed before it shows as that error then.
    #[error("roster verification failed: {0}")]
    CompetingMerge(String),

    /// `config.toml` has the anchor of the person who upgraded the project to two signatures, and
    /// the history holds an environment of the older anchor that did not move with it. A branch from
    /// before the upgrade can bring one in, and so can someone who forges Ed25519. `commit` is empty
    /// for an environment that is only in the work tree.
    #[error(
        "roster verification failed: the project was upgraded to two signatures, and the environment \
         '{}' was not: {} holds it in the older format. This stops every command, because a branch \
         from before the upgrade looks the same as an attack",
        display_name(env),
        if commit.is_empty() {
            "the work tree".to_string()
        } else {
            format!("commit {}", crate::git::short(commit))
        }
    )]
    NotMoved { env: String, commit: String },

    /// Git names no commit that holds the other side of the conflict in the vault, so the roster it
    /// was written for cannot be compared with this one.
    #[error("git does not record which commit the other side of the '{env}' vault came from")]
    UnknownSide { env: String },

    /// Roster failed verification (bad signature chain, downgrade, or env mismatch).
    #[error("roster verification failed: {0}")]
    Verification(String),

    /// A Git attributes rule applies to a signed file and changes how git stores or merges it.
    /// Kept apart from [`Error::Verification`]: nothing is wrong with the roster, and the way out
    /// is to remove the rule.
    #[error("{0}")]
    Attributes(String),

    /// A vault decrypted, but nothing authorized to write it produced those bytes: the
    /// payload signature is bad, its signer is not in the roster, or it belongs to another
    /// project or environment. Distinct from [`Error::Decrypt`], which means the local
    /// identity could not open the file at all - the two have different fixes.
    #[error("vault authentication failed: {0}")]
    VaultOrigin(String),

    /// A vault of schema 1, which does not say which roster of its version it was written for, in
    /// a history that already holds one that does. No build that reads the newer one writes the
    /// older schema, so this one was written by an older build or copied from another branch.
    ///
    /// `former_member` when only members who have left signed such a newer one, so that there is
    /// none to restore: `commit` names one of those, and `rotate` is the way out.
    #[error(
        "the '{env}' vault has the format of bitfort 0.3, but commit {} in this history holds one \
         in the format of 0.4{}",
        crate::git::short(commit),
        if *former_member { ", signed by a member who has left" } else { "" }
    )]
    OldVaultFormat {
        env: String,
        commit: String,
        former_member: bool,
    },

    /// A vault decrypted and was signed by a member of the roster it names, but its
    /// ciphertext is addressed to a different number of keys than that roster has members.
    /// Distinct from [`Error::VaultOrigin`] because the author is authentic and the fix is
    /// different: somebody with a seat wrote a file somebody without one can open.
    #[error("vault audience rejected: {0}")]
    VaultAudience(String),

    /// A vault decrypted and authenticated, but its contents are not usable as an
    /// environment: a secret's name is not an environment variable name. Distinct from
    /// [`Error::VaultOrigin`] because the signature is fine - an authorized writer produced
    /// these bytes, so the fix is to correct the vault, not to distrust its author.
    #[error("vault content rejected: {0}")]
    VaultContent(String),

    /// A member display name is not printable text. The name travels inside the signed
    /// roster and is printed back by `member list`, so a control character (a newline above
    /// all) renders one member as two rows, and a bidi or zero-width character reorders what
    /// a reviewer reads.
    #[error("invalid member name: {0}")]
    MemberName(String),

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("git error: {0}")]
    Git(String),

    /// A `.bitfort/` project could not be located, or its layout is malformed.
    #[error("{0}")]
    Project(String),

    /// The command names an environment that `config.toml` does not list.
    #[error("unknown environment '{name}'; known: {}", known.join(", "))]
    UnknownEnv { name: String, known: Vec<String> },

    /// `config.toml` is missing, unparseable, or internally inconsistent.
    #[error("config error: {0}")]
    Config(String),

    /// A dotenv line, at this 1-based number, has no `=`. Kept apart from [`Error::Config`]
    /// because it is the line a multi-line value leaves behind, so `import` can name the fix
    /// for that case alone. The line itself is withheld: it may be secret material.
    #[error("line {0}: expected KEY=VALUE (the line is withheld: it may be secret material)")]
    NotAnAssignment(usize),

    /// An on-disk payload's format version is newer than this build understands.
    #[error(
        "unsupported {0} schema v{1}: this bitfort reads up to v{2}. Upgrade bitfort to open this project."
    )]
    UnsupportedSchema(&'static str, u32, u32),
}

/// Reject an on-disk payload whose format version is newer than this build understands.
/// `found <= supported` passes (current, and any older format we still read); a newer
/// version fails closed rather than silently misparsing a format from the future. `kind`
/// names the payload for the message ("config", "roster", "vault"). This is the migration
/// chokepoint: when a format bumps, its `SCHEMA_VERSION` rises and old builds refuse it here.
pub(crate) fn check_schema(kind: &'static str, found: u32, supported: u32) -> Result<()> {
    if found > supported {
        return Err(Error::UnsupportedSchema(kind, found, supported));
    }
    Ok(())
}

/// Parse the JSON payload `bytes`, and refuse one whose `schema_version` is newer than
/// `supported` ([`check_schema`]), also when a field of the newer format does not parse here: up to
/// 0.3.1 such a file was reported as one with an unknown field, which does not say to upgrade.
pub(crate) fn from_json<'a, T: serde::Deserialize<'a>>(
    kind: &'static str,
    bytes: &'a [u8],
    supported: u32,
) -> Result<T> {
    #[derive(serde::Deserialize)]
    struct Versioned {
        schema_version: u32,
    }
    let parsed = serde_json::from_slice(bytes);
    // The version alone parses from every format.
    let found = serde_json::from_slice::<Versioned>(bytes).map_or(0, |v| v.schema_version);
    check_schema(kind, found, supported)?;
    parsed.map_err(Error::serde)
}

impl Error {
    /// The error for a failed operation on `path`. `action` completes "cannot ...".
    pub(crate) fn file(action: &'static str, path: &Path, error: std::io::Error) -> Self {
        Self::File {
            action,
            path: path.to_path_buf(),
            error,
        }
    }
    pub(crate) fn encrypt(e: impl std::fmt::Display) -> Self {
        Self::Encrypt(e.to_string())
    }
    pub(crate) fn decrypt(e: impl std::fmt::Display) -> Self {
        Self::Decrypt(e.to_string())
    }
    /// The parser quotes a field name or a word of the file, which anyone who can push chooses.
    pub(crate) fn serde(e: impl std::fmt::Display) -> Self {
        Self::Serde(display_name(&e.to_string()))
    }
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    /// The message names the file and carries the i/o error, so the error has no source to
    /// print it again. A control character in the path is escaped, not written to the
    /// terminal.
    #[test]
    fn a_file_error_names_the_file_and_prints_its_cause_once() {
        let path = Path::new("/tmp/x\x1b[31m.key");
        let err = Error::file("read", path, std::io::Error::other("gone"));
        assert_eq!(err.to_string(), r#"cannot read "/tmp/x\x1b[31m.key": gone"#);
        assert!(std::error::Error::source(&err).is_none());
    }
}
