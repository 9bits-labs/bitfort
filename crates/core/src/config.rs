//! `config.toml`: project-level settings pinned once by `init` (docs/SPEC.md §4.2).
//! Holds the stable project id, the environment list, and - load-bearing for trust -
//! the `trust_anchor_fingerprint` that every roster's version-1 self-signature is
//! checked against (§5.1).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::roster::display_name;

/// The variable that pins the trust anchor from outside the repository (docs/SPEC.md §5.1).
pub const ENV_ANCHOR: &str = "BITFORT_ANCHOR";

/// Current `config.toml` schema.
pub const SCHEMA_VERSION: u32 = 1;

/// The parsed `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub project_id: String,
    pub default_env: String,
    pub environments: Vec<String>,
    pub trust_anchor_fingerprint: String,
    /// Set by `rotate`; absent until the first rotation (docs/SPEC.md §8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at: Option<String>,
}

impl Config {
    /// Build the initial config written by `init`, seeded with the default
    /// environment and the initializer's pinned trust anchor.
    pub fn new(
        project_id: impl Into<String>,
        default_env: impl Into<String>,
        trust_anchor_fingerprint: impl Into<String>,
    ) -> Self {
        let default_env = default_env.into();
        Self {
            schema_version: SCHEMA_VERSION,
            project_id: project_id.into(),
            environments: vec![default_env.clone()],
            default_env,
            trust_anchor_fingerprint: trust_anchor_fingerprint.into(),
            rotated_at: None,
        }
    }

    /// Parse a `config.toml` document.
    pub fn from_toml(s: &str) -> Result<Self> {
        let config: Config = toml::from_str(s).map_err(|e| {
            // The message quotes a line of the file, and has line ends of its own.
            let lines: Vec<_> = e.to_string().lines().map(display_name).collect();
            Error::Config(lines.join("\n"))
        })?;
        crate::error::check_schema("config", config.schema_version, SCHEMA_VERSION)?;
        config.check_env_names()?;
        // Commands print both, and the file is unsigned: an escape sequence would change what the
        // terminal shows.
        for (field, value) in [
            ("project_id", &config.project_id),
            ("trust_anchor_fingerprint", &config.trust_anchor_fingerprint),
        ] {
            if value.contains(char::is_control) {
                return Err(Error::Config(format!(
                    "`{field}` holds a control character"
                )));
            }
        }
        Ok(config)
    }

    /// Refuse a config whose environment names are not safe path components.
    ///
    /// Every roster, chain and vault path is built by joining one of these names under
    /// `environments/`, and `config.toml` is an ordinary tracked file that a merge or a pull
    /// request can change. `environments = ["../../evil"]` therefore walks a vault write out
    /// of the project, and an absolute `default_env` walks it anywhere on the disk. The check
    /// lives in the parser, not in the one command that adds a name, so no caller can hold a
    /// `Config` whose names were never checked.
    fn check_env_names(&self) -> Result<()> {
        for name in self.environments.iter().chain([&self.default_env]) {
            check_env_name(name)?;
        }
        Ok(())
    }

    /// Serialize to `config.toml` text.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
    }

    /// Whether `env` is a declared environment of this project.
    pub fn has_env(&self, env: &str) -> bool {
        self.environments.iter().any(|e| e == env)
    }

    /// Whether `name` can be added as a new environment: a filesystem-safe single path
    /// component and not already declared. This is the guard for the `environments/<name>`
    /// directory core builds from an env name (docs/SPEC.md §4.1), so it lives here rather
    /// than in one front end - a raw name with `..` or a separator must never reach the path.
    pub fn check_env_addable(&self, name: &str) -> Result<()> {
        if self.has_env(name) {
            return Err(Error::Config(format!(
                "environment '{name}' already exists"
            )));
        }
        check_env_name(name)
    }

    /// Register a new environment after validating it (see [`Config::check_env_addable`]).
    /// The single core-owned path for adding an environment to the list.
    pub fn add_env(&mut self, name: &str) -> Result<()> {
        self.check_env_addable(name)?;
        self.environments.push(name.to_string());
        Ok(())
    }
}

/// Which project a `config.toml` names: its trust anchor and its project id. The anchor alone does
/// not name one, since every project that one identity started has the same anchor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProjectKey {
    #[serde(rename = "trust_anchor_fingerprint")]
    pub anchor: String,
    pub project_id: String,
}

impl ProjectKey {
    pub fn of(config: &Config) -> Self {
        Self {
            anchor: config.trust_anchor_fingerprint.clone(),
            project_id: config.project_id.clone(),
        }
    }

    /// The project a committed `config.toml` names, or `None` when the file names none. Only the
    /// two fields are read, so a file that another build wrote with more of them still counts.
    pub(crate) fn from_committed(bytes: &[u8]) -> Option<Self> {
        toml::from_str(std::str::from_utf8(bytes).ok()?).ok()
    }
}

/// The project that [`ENV_ANCHOR`] pins: a trust anchor, and after a `/` a project id where the
/// value gives one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorPin {
    anchor: String,
    project_id: Option<String>,
}

impl AnchorPin {
    /// The pin in the environment, `None` when the variable is not set.
    pub fn from_env() -> Result<Option<Self>> {
        std::env::var_os(ENV_ANCHOR)
            .map(|value| {
                Self::parse(&value.into_string().map_err(|_| {
                    Error::Config(format!("{ENV_ANCHOR} is set but not valid UTF-8"))
                })?)
            })
            .transpose()
    }

    /// An empty value is an error: a CI platform gives an empty string for a variable that is not
    /// set, and the check must not stop without a word.
    fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        if value.is_empty() {
            return Err(Error::Config(format!(
                "{ENV_ANCHOR} is set but empty, so there is no anchor to compare with. Set it to \
                 the value your team published, or unset it"
            )));
        }
        let (anchor, project_id) = match value.split_once('/') {
            Some((anchor, project_id)) => (anchor, Some(project_id)),
            None => (value, None),
        };
        let is_id = |id: &str| id.len() == 32 && hex::decode(id).is_ok();
        if value.contains(|c: char| c.is_ascii_uppercase())
            || crate::wordlist::anchor_bytes(anchor).is_none()
            || project_id.is_some_and(|id| !is_id(id))
        {
            return Err(Error::Config(format!(
                "{ENV_ANCHOR} is not a trust anchor. Expected `bf1:` and 16 hex digits, as \
                 `bitfort anchor` prints it, then optionally `/` and the project id"
            )));
        }
        Ok(Self {
            anchor: anchor.to_string(),
            project_id: project_id.map(str::to_string),
        })
    }

    /// Refuse a project that is not the pinned one.
    pub(crate) fn check(&self, current: &ProjectKey) -> Result<()> {
        let refuse = |what: &str, found: &str, pinned: &str| {
            let found = crate::dotenv::escaped(found.as_bytes());
            Err(Error::Verification(format!(
                "config.toml has the {what} {found}, and {ENV_ANCHOR} pins {pinned}: this \
                 `.bitfort` is not the one your team published, or the pin is out of date"
            )))
        };
        if self.anchor != current.anchor {
            return refuse("trust anchor", &current.anchor, &self.anchor);
        }
        match &self.project_id {
            Some(pinned) if *pinned != current.project_id => {
                refuse("project id", &current.project_id, pinned)
            }
            _ => Ok(()),
        }
    }

    /// Whether this pin, which matches the project in use, says that this project was meant to
    /// replace the one committed first. The anchor alone does not: it is the same for every
    /// project of one identity.
    pub(crate) fn names_the_project(&self) -> bool {
        self.project_id.is_some()
    }
}

/// [`is_valid_env_name`] as a refusal, so every rejection carries the same message.
fn check_env_name(name: &str) -> Result<()> {
    if !is_valid_env_name(name) {
        return Err(Error::Config(format!(
            "`{}` is not a valid environment name (use letters, digits, '-' or '_')",
            display_name(name)
        )));
    }
    Ok(())
}

/// A safe single path component for an environment directory: non-empty, and only ASCII
/// letters, digits, `-`, or `_` (rules out `.`, `..`, and any path separator, so an env name
/// cannot escape `environments/`). Mirrors [`crate::dotenv::is_valid_key`].
pub fn is_valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// A fresh, stable, random project id (32 hex chars over 16 random bytes).
pub fn generate_project_id() -> Result<String> {
    // Zeroizing purely for tidiness; the id is public, but the buffer is transient.
    let mut bytes = Zeroizing::new([0u8; 16]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|e| Error::Random(e.to_string()))?;
    Ok(hex::encode(bytes.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_through_toml() {
        let c = Config::new("abc123", "development", "bf1:9c2a1f00");
        let text = c.to_toml().unwrap();
        assert_eq!(Config::from_toml(&text).unwrap(), c);
        assert!(!text.contains("rotated_at")); // omitted while None
    }

    #[test]
    fn a_future_schema_version_is_rejected() {
        let text = r#"
schema_version = 2
project_id = "x"
default_env = "development"
environments = ["development"]
trust_anchor_fingerprint = "bf1:0"
"#;
        assert!(matches!(
            Config::from_toml(text),
            Err(Error::UnsupportedSchema("config", 2, 1))
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text = r#"
schema_version = 1
project_id = "x"
default_env = "development"
environments = ["development"]
trust_anchor_fingerprint = "bf1:0"
surprise = true
"#;
        assert!(Config::from_toml(text).is_err());
    }

    #[test]
    fn from_toml_rejects_an_environment_name_that_escapes_the_project() {
        // Regression: only `env add` validated a name, so a `config.toml` edited by hand or by
        // a merge could carry one. Every roster, chain and vault path is built by joining it
        // under `environments/`, so `bitfort set` wrote the vault outside the project.
        let escaping = r#"
schema_version = 1
project_id = "x"
default_env = "development"
environments = ["development", "../../evil"]
trust_anchor_fingerprint = "bf1:0"
"#;
        assert!(matches!(Config::from_toml(escaping), Err(Error::Config(_))));

        // The default is checked too: it is the name every command resolves without `--env`.
        let absolute_default = r#"
schema_version = 1
project_id = "x"
default_env = "/tmp/evil"
environments = ["development"]
trust_anchor_fingerprint = "bf1:0"
"#;
        assert!(matches!(
            Config::from_toml(absolute_default),
            Err(Error::Config(_))
        ));
    }

    #[test]
    fn from_toml_rejects_a_control_character_in_a_printed_field() {
        // Regression: `status` and `verify` printed the anchor as the file gives it.
        for (id, anchor) in [("x\\u001b[2K", "bf1:0"), ("x", "bf1:0\\r\\u001b[2K")] {
            let text = format!(
                "schema_version = 1\nproject_id = \"{id}\"\ndefault_env = \"development\"\n\
                 environments = [\"development\"]\ntrust_anchor_fingerprint = \"{anchor}\"\n"
            );
            let err = Config::from_toml(&text).unwrap_err().to_string();
            assert!(err.contains("holds a control character"), "{err}");
        }
        // The parser quotes the line of the first, and the second is no environment name.
        for text in [
            "schema_version = 1 \u{1b}[2K\r\n",
            "schema_version = 1\nproject_id = \"x\"\ndefault_env = \"d\\u001b[2K\"\n\
             environments = [\"d\"]\ntrust_anchor_fingerprint = \"bf1:0\"\n",
        ] {
            let err = Config::from_toml(text).unwrap_err().to_string();
            assert!(err.contains("[2K"), "{err:?}");
            let raw = |c: char| c.is_control() && c != '\n';
            assert!(!err.contains(raw), "{err:?}");
        }
    }

    #[test]
    fn project_ids_are_distinct_and_hex() {
        let a = generate_project_id().unwrap();
        let b = generate_project_id().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn has_env_reflects_membership() {
        let c = Config::new("x", "development", "bf1:0");
        assert!(c.has_env("development"));
        assert!(!c.has_env("production"));
    }

    #[test]
    fn env_name_validation_rejects_path_tricks() {
        assert!(is_valid_env_name("production"));
        assert!(is_valid_env_name("staging-2"));
        assert!(is_valid_env_name("dev_env"));
        assert!(!is_valid_env_name(""));
        assert!(!is_valid_env_name("..")); // traversal
        assert!(!is_valid_env_name("a/b")); // separator
        assert!(!is_valid_env_name("a.b")); // dot
    }

    #[test]
    fn add_env_validates_and_dedups() {
        let mut c = Config::new("x", "development", "bf1:0");
        c.add_env("production").unwrap();
        assert!(c.has_env("production"));
        assert!(c.add_env("development").is_err()); // duplicate
        assert!(c.add_env("../evil").is_err()); // invalid name, not registered
        assert_eq!(c.environments, vec!["development", "production"]);
    }

    #[test]
    fn a_pin_is_an_anchor_with_an_optional_project_id() {
        let (anchor, other) = ("bf1:9c2a1f0000000000", "bf1:9c2a1f0000000001");
        let (id, other_id) = ("0".repeat(32), "1".repeat(32));
        let key = |anchor: &str, id: &str| ProjectKey {
            anchor: anchor.into(),
            project_id: id.into(),
        };
        let pin = AnchorPin::parse(&format!(" {anchor}\n")).unwrap();
        assert!(pin.check(&key(anchor, &id)).is_ok());
        assert!(pin.check(&key(other, &id)).is_err());
        assert!(pin.check(&key(anchor, &other_id)).is_ok());
        assert!(!pin.names_the_project());

        let pin = AnchorPin::parse(&format!("{anchor}/{id}")).unwrap();
        assert!(pin.check(&key(anchor, &id)).is_ok());
        assert!(pin.check(&key(anchor, &other_id)).is_err());
        assert!(pin.check(&key(other, &id)).is_err());
        assert!(pin.names_the_project());
    }

    #[test]
    fn a_pin_that_is_empty_or_malformed_is_an_error() {
        for value in ["", "  "] {
            let err = AnchorPin::parse(value).unwrap_err().to_string();
            assert!(err.contains("empty"), "{err}");
        }
        for value in [
            "9c2a1f0000000000",
            "bf1:9c2a",
            "bf1:9C2A1F0000000000",
            "bf1:9c2a1f000000000g",
            "bf1:9c2a1f0000000000/",
            "bf1:9c2a1f0000000000/abc",
        ] {
            let err = AnchorPin::parse(value).unwrap_err().to_string();
            assert!(err.contains("not a trust anchor"), "{value}: {err}");
        }
    }

    #[test]
    fn a_committed_config_names_its_project_whatever_else_it_holds() {
        let named = ProjectKey::from_committed(
            b"schema_version = 9\nproject_id = \"x\"\ntrust_anchor_fingerprint = \"bf1:0\"\nlater = 1\n",
        );
        assert_eq!(
            named,
            Some(ProjectKey {
                anchor: "bf1:0".into(),
                project_id: "x".into()
            })
        );
        assert_eq!(ProjectKey::from_committed(b"project_id = \"x\"\n"), None);
        assert_eq!(ProjectKey::from_committed(b"\xff"), None);
    }
}
