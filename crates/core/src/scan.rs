//! Exact-value matching: find the decrypted values of a vault in arbitrary bytes.
//!
//! Other secret scanners guess, with entropy and regular expressions. BitFort holds the
//! plaintext, so it looks for the values themselves: a hit is a real value, never a pattern
//! that resembles one. `bitfort scan --staged` matches each file the index adds or changes
//! (docs/SPEC.md §6).
//!
//! The limit is the other side of the same choice: the match is on exact bytes. A base64,
//! URL-encoded or otherwise transformed copy of a value is not found.
//!
//! A [`Hit`] carries the key and the line, never the value (invariant 6). The matcher holds a
//! copy of each value it looks for; the CLI's global allocator wipes that copy when it is
//! freed.

use std::collections::BTreeSet;

use memchr::memmem::Finder;

use crate::vault::Vault;

/// Values shorter than this many bytes are not matched. A short value is usually config, not
/// a secret (`PORT=3000`, `DEBUG=true`), and its bytes turn up in ordinary files.
pub const MIN_VALUE_LEN: usize = 8;

/// The values to look for, collected from one or more vaults.
#[derive(Default)]
pub struct Matcher {
    needles: Vec<Needle>,
}

/// One key and value, and every environment that holds that key with that value.
struct Needle {
    key: String,
    envs: Vec<String>,
    finder: Finder<'static>,
    /// The newlines the value starts with, so a hit is reported on the line its text starts.
    leading_newlines: usize,
}

/// One value found in a haystack.
#[derive(Debug)]
pub struct Hit<'a> {
    pub key: &'a str,
    /// Every environment that holds `key` with a value found on this line.
    pub envs: Vec<&'a str>,
    /// The 1-based line on which the value starts.
    pub line: usize,
}

impl Matcher {
    /// Look for each value of `env`'s `vault`, except the keys in `ignore` and the values
    /// shorter than [`MIN_VALUE_LEN`]. Returns the keys left out for their length, so the
    /// caller can say what was not checked.
    ///
    /// A key that holds the same value in two environments is one needle, so a hit names both
    /// environments on one line instead of reporting the same line twice.
    pub fn add_vault(
        &mut self,
        env: &str,
        vault: &Vault,
        ignore: &BTreeSet<String>,
    ) -> Vec<String> {
        let mut short = Vec::new();
        for (key, value) in vault.vars() {
            if ignore.contains(key) {
                continue;
            }
            if value.len() < MIN_VALUE_LEN {
                short.push(key.clone());
                continue;
            }
            let same = self
                .needles
                .iter_mut()
                .find(|n| n.key == *key && n.finder.needle() == value.as_bytes());
            match same {
                Some(needle) => needle.envs.push(env.to_string()),
                None => self.needles.push(Needle {
                    key: key.clone(),
                    envs: vec![env.to_string()],
                    finder: Finder::new(value.as_bytes()).into_owned(),
                    leading_newlines: value
                        .bytes()
                        .take_while(|b| matches!(b, b'\r' | b'\n'))
                        .count(),
                }),
            }
        }
        short
    }

    /// Whether there is no value to look for: every value was short or ignored.
    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// Every place a value occurs in `haystack`, at most once per key and line, ordered by
    /// line and then key.
    pub fn find(&self, haystack: &[u8]) -> Vec<Hit<'_>> {
        // Built on the first hit only: most files hold no value, and they need no line count.
        let mut newlines: Option<Vec<usize>> = None;
        let mut hits = Vec::new();
        for needle in &self.needles {
            let mut last_line = 0;
            for offset in needle.finder.find_iter(haystack) {
                let newlines =
                    newlines.get_or_insert_with(|| memchr::memchr_iter(b'\n', haystack).collect());
                let start = offset + needle.leading_newlines;
                let line = newlines.partition_point(|&nl| nl < start) + 1;
                if line != last_line {
                    hits.push(Hit {
                        key: &needle.key,
                        envs: needle.envs.iter().map(String::as_str).collect(),
                        line,
                    });
                    last_line = line;
                }
            }
        }
        hits.sort_by_key(|hit| (hit.line, hit.key));
        // Two values of one key on one line are one finding that names both environments: the
        // fix is the same line either way.
        hits.dedup_by(|later, kept| {
            let same = later.line == kept.line && later.key == kept.key;
            if same {
                kept.envs.append(&mut later.envs);
                kept.envs.sort_unstable();
            }
            same
        });
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn vault(env: &str, vars: &[(&str, &str)]) -> Vault {
        let vars: BTreeMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Vault::with_vars(env, vars).unwrap()
    }

    fn matcher(vars: &[(&str, &str)]) -> Matcher {
        let mut m = Matcher::default();
        m.add_vault("development", &vault("development", vars), &BTreeSet::new());
        m
    }

    /// `(key, line)` of each hit, for compact assertions.
    fn found(m: &Matcher, haystack: &[u8]) -> Vec<(String, usize)> {
        m.find(haystack)
            .iter()
            .map(|h| (h.key.to_string(), h.line))
            .collect()
    }

    #[test]
    fn a_value_is_found_on_the_line_it_starts() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        let text = b"one\ntwo\nconst key = \"sk_live_123456\";\n";
        assert_eq!(found(&m, text), [("API_KEY".to_string(), 3)]);
    }

    #[test]
    fn a_value_at_the_first_byte_is_on_line_one() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        assert_eq!(found(&m, b"sk_live_123456"), [("API_KEY".to_string(), 1)]);
    }

    #[test]
    fn a_multi_line_value_is_found_on_its_first_line() {
        let pem = "-----BEGIN KEY-----\nAAAA\n-----END KEY-----";
        let m = matcher(&[("TLS_KEY", pem)]);
        let text = format!("x\ny\n{pem}\n");
        assert_eq!(found(&m, text.as_bytes()), [("TLS_KEY".to_string(), 3)]);
    }

    #[test]
    fn a_value_that_starts_with_a_newline_is_found_on_the_line_its_text_starts() {
        let cert = "\n-----BEGIN CERT-----\nAAAA";
        let m = matcher(&[("CERT", cert)]);
        let text = format!("one\ntwo{cert}\n");
        assert_eq!(found(&m, text.as_bytes()), [("CERT".to_string(), 3)]);
    }

    #[test]
    fn a_matcher_with_only_short_or_ignored_values_is_empty() {
        assert!(matcher(&[("PORT", "3000")]).is_empty());
        assert!(!matcher(&[("API_KEY", "sk_live_123456")]).is_empty());
    }

    #[test]
    fn each_line_is_reported_once_per_key() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        let text = b"sk_live_123456 sk_live_123456\nsk_live_123456\n";
        assert_eq!(
            found(&m, text),
            [("API_KEY".to_string(), 1), ("API_KEY".to_string(), 2)]
        );
    }

    #[test]
    fn hits_are_ordered_by_line_then_key() {
        let m = matcher(&[("B_KEY", "bbbbbbbbbb"), ("A_KEY", "aaaaaaaaaa")]);
        let text = b"bbbbbbbbbb\naaaaaaaaaa bbbbbbbbbb\n";
        assert_eq!(
            found(&m, text),
            [
                ("B_KEY".to_string(), 1),
                ("A_KEY".to_string(), 2),
                ("B_KEY".to_string(), 2)
            ]
        );
    }

    #[test]
    fn a_file_without_a_value_has_no_hit() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        assert!(m.find(b"sk_live_12345 is one byte short").is_empty());
        assert!(m.find(b"").is_empty());
    }

    #[test]
    fn binary_content_is_matched_byte_for_byte() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        let mut blob = vec![0u8, 0xff, b'\n', 0x80];
        blob.extend_from_slice(b"sk_live_123456");
        blob.push(0);
        assert_eq!(found(&m, &blob), [("API_KEY".to_string(), 2)]);
    }

    #[test]
    fn short_values_are_left_out_and_named() {
        let mut m = Matcher::default();
        let short = m.add_vault(
            "development",
            &vault(
                "development",
                &[
                    ("PORT", "3000"),
                    ("SEVEN", "1234567"),
                    ("EIGHT", "12345678"),
                ],
            ),
            &BTreeSet::new(),
        );
        assert_eq!(short, ["PORT", "SEVEN"]);
        assert_eq!(
            found(&m, b"3000 1234567 12345678"),
            [("EIGHT".to_string(), 1)]
        );
    }

    #[test]
    fn ignored_keys_are_left_out_and_not_named_as_short() {
        let mut m = Matcher::default();
        let ignore = BTreeSet::from(["NODE_ENV".to_string(), "PORT".to_string()]);
        let short = m.add_vault(
            "development",
            &vault(
                "development",
                &[("NODE_ENV", "development"), ("PORT", "3000")],
            ),
            &ignore,
        );
        assert!(short.is_empty());
        assert!(m.find(b"development 3000").is_empty());
    }

    #[test]
    fn one_value_in_two_environments_is_one_hit_naming_both() {
        let mut m = Matcher::default();
        let none = BTreeSet::new();
        m.add_vault(
            "development",
            &vault("development", &[("API_KEY", "shared-value")]),
            &none,
        );
        m.add_vault(
            "staging",
            &vault("staging", &[("API_KEY", "shared-value")]),
            &none,
        );
        m.add_vault(
            "production",
            &vault("production", &[("API_KEY", "other-value")]),
            &none,
        );
        let hits = m.find(b"shared-value");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].envs, ["development", "staging"]);
    }

    #[test]
    fn two_values_of_one_key_on_one_line_are_one_hit_naming_both() {
        let mut m = Matcher::default();
        let none = BTreeSet::new();
        m.add_vault(
            "staging",
            &vault("staging", &[("DB_URL", "postgres://stg")]),
            &none,
        );
        m.add_vault(
            "development",
            &vault("development", &[("DB_URL", "postgres://dev")]),
            &none,
        );
        let hits = m.find(b"a = 'postgres://dev', b = 'postgres://stg'\npostgres://dev\n");
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert_eq!(
            (hits[0].line, hits[0].envs.clone()),
            (1, vec!["development", "staging"])
        );
        assert_eq!(
            (hits[1].line, hits[1].envs.clone()),
            (2, vec!["development"])
        );
    }

    #[test]
    fn two_keys_with_one_value_are_two_hits() {
        let m = matcher(&[
            ("DB_PASSWORD", "hunter2hunter2"),
            ("PG_PASSWORD", "hunter2hunter2"),
        ]);
        assert_eq!(
            found(&m, b"hunter2hunter2"),
            [
                ("DB_PASSWORD".to_string(), 1),
                ("PG_PASSWORD".to_string(), 1)
            ]
        );
    }
}
