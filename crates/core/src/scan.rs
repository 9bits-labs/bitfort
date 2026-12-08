//! Exact-value matching: find the decrypted values of a vault in arbitrary bytes.
//!
//! Other secret scanners guess, with entropy and regular expressions. BitFort holds the
//! plaintext, so it looks for the values themselves: a hit is a real value, never a pattern
//! that resembles one. `bitfort scan --staged` matches each file the index adds or changes
//! (docs/SPEC.md §6), `bitfort run --redact` replaces each value in a child's output
//! ([`Redactor`], docs/SPEC.md §7), and `bitfort status` checks each plaintext `.env*` file in
//! the project root ([`Matcher::check_dotenv`]).
//!
//! The limit is the other side of the same choice: the match is on exact bytes. A base64,
//! URL-encoded or otherwise transformed copy of a value is not found.
//!
//! A [`Hit`] carries the key and the line, never the value (invariant 6). The matcher holds a
//! copy of each value it looks for; the CLI's global allocator wipes that copy when it is
//! freed.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use memchr::memmem::Finder;
use zeroize::Zeroizing;

use crate::vault::{is_process_control_key, Vault};

/// Values shorter than this many bytes are not matched. A short value is usually config, not
/// a secret (`PORT=3000`, `DEBUG=true`), and its bytes turn up in ordinary files.
pub const MIN_VALUE_LEN: usize = 8;

/// The values to look for, collected from one or more vaults.
#[derive(Default)]
pub struct Matcher {
    needles: Vec<Needle>,
    /// Every key of every vault added, the short and the ignored ones too. `None` until a
    /// vault is added, so a dotenv file's keys can be called new only against a vault.
    keys: Option<BTreeSet<String>>,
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

/// What [`Matcher::check_dotenv`] found in one plaintext dotenv file. It names keys and
/// environments, never a value (invariant 6).
#[derive(Debug, Default)]
pub struct DotenvCheck {
    /// Each key whose vault value the file holds, with the environments that hold that value.
    pub values: BTreeMap<String, BTreeSet<String>>,
    /// The keys the file assigns that the vaults lack: the ones `bitfort import` would add.
    /// `None` when no vault was added or the file is not dotenv text, so its keys are not
    /// known.
    pub new_keys: Option<BTreeSet<String>>,
    /// The names the file assigns that control how a process runs. A vault refuses them, and
    /// `bitfort import` refuses the whole file for one of them.
    pub refused: BTreeSet<String>,
    /// Whether dotenvx encrypted the file: a value in it is dotenvx ciphertext, which only
    /// `bitfort import --from dotenvx` reads.
    pub dotenvx: bool,
}

/// The keys of one vault that a [`Matcher`] does not look for.
#[derive(Debug, Default)]
pub struct Skipped {
    /// Values shorter than [`MIN_VALUE_LEN`].
    pub short: Vec<String>,
    /// Keys that `.bitfort/scan-ignore` lists.
    pub ignored: Vec<String>,
}

impl Matcher {
    /// Look for each value of `env`'s `vault`, except the keys in `ignore` and the values
    /// shorter than [`MIN_VALUE_LEN`]. Returns the keys left out, so the caller can say what
    /// was not checked.
    ///
    /// A key that holds the same value in two environments is one needle, so a hit names both
    /// environments on one line instead of reporting the same line twice.
    pub fn add_vault(&mut self, env: &str, vault: &Vault, ignore: &BTreeSet<String>) -> Skipped {
        self.keys
            .get_or_insert_default()
            .extend(vault.vars().keys().cloned());
        let mut skipped = Skipped::default();
        for (key, value) in vault.vars() {
            if ignore.contains(key) {
                skipped.ignored.push(key.clone());
                continue;
            }
            if value.len() < MIN_VALUE_LEN {
                skipped.short.push(key.clone());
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
        skipped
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

    /// What the plaintext dotenv text `content` holds: the vault values in it, and the keys it
    /// assigns that no added vault holds. The values are looked for in the bytes as they are,
    /// and in each value as the dotenv parser reads it: a quoted value with an escape, such as
    /// a PEM key with `\n`, is in the file in another form than in the vault.
    pub fn check_dotenv(&self, content: &[u8]) -> DotenvCheck {
        let pairs = std::str::from_utf8(content)
            .ok()
            .and_then(|text| crate::dotenv::parse(text).ok());
        let decoded = pairs.iter().flatten().map(|(_, value)| value.as_bytes());
        let mut values: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for hit in std::iter::once(content)
            .chain(decoded)
            .flat_map(|bytes| self.find(bytes))
        {
            values
                .entry(hit.key.to_string())
                .or_default()
                .extend(hit.envs.iter().map(|env| env.to_string()));
        }
        let dotenvx = pairs
            .iter()
            .flatten()
            .any(|(_, value)| value.starts_with(crate::dotenv::DOTENVX_CIPHERTEXT));
        let (mut new_keys, mut refused) = (None, BTreeSet::new());
        if let (Some(known), Some(pairs)) = (&self.keys, pairs) {
            let mut keys = BTreeSet::new();
            for (key, _) in pairs {
                // dotenvx's own keys: `import` never adds them, so they are not missing.
                if crate::dotenv::is_dotenvx_public_key(&key)
                    || crate::dotenv::is_dotenvx_private_key(&key)
                {
                    continue;
                }
                if is_process_control_key(&key) {
                    refused.insert(key);
                } else if !known.contains(&key) {
                    keys.insert(key);
                }
            }
            new_keys = Some(keys);
        }
        DotenvCheck {
            values,
            new_keys,
            refused,
            dotenvx,
        }
    }

    /// The length of the longest value, in bytes.
    fn longest(&self) -> usize {
        self.needles
            .iter()
            .map(|n| n.finder.needle().len())
            .max()
            .unwrap_or(0)
    }

    /// How many bytes at the end of `haystack` are the start of a value, and not yet all of it:
    /// the bytes that have to wait for the next write.
    fn started_value(&self, haystack: &[u8]) -> usize {
        self.needles
            .iter()
            .filter_map(|n| {
                let value = n.finder.needle();
                (1..value.len())
                    .rev()
                    .find(|&k| haystack.ends_with(&value[..k]))
            })
            .max()
            .unwrap_or(0)
    }
}

/// Where each value next occurs in one buffer. Callers ask from positions that never go back,
/// so a value is searched again only after a caller has moved past its last hit: each value
/// reads the buffer about once, however many values the buffer holds.
struct NextHits<'m, 'h> {
    matcher: &'m Matcher,
    haystack: &'h [u8],
    /// For each value: not searched yet (`None`), or its first hit at or after the position
    /// last searched from (`Some(None)` when there is none).
    hits: Vec<Option<Option<usize>>>,
}

impl<'m, 'h> NextHits<'m, 'h> {
    fn new(matcher: &'m Matcher, haystack: &'h [u8]) -> Self {
        Self {
            matcher,
            haystack,
            hits: vec![None; matcher.needles.len()],
        }
    }

    /// The value that starts first at or after `from`, and of those the longest: its start,
    /// its length and its key.
    fn first(&mut self, from: usize) -> Option<(usize, usize, &'m str)> {
        let mut first: Option<(usize, usize, &'m str)> = None;
        for (needle, hit) in self.matcher.needles.iter().zip(&mut self.hits) {
            let stale = match *hit {
                None => true,
                Some(None) => false,
                Some(Some(at)) => at < from,
            };
            if stale {
                *hit = Some(needle.finder.find(&self.haystack[from..]).map(|i| from + i));
            }
            if let Some(Some(at)) = *hit {
                let len = needle.finder.needle().len();
                if first.is_none_or(|(f, flen, _)| (at, Reverse(len)) < (f, Reverse(flen))) {
                    first = Some((at, len, needle.key.as_str()));
                }
            }
        }
        first
    }
}

/// The end of the run of values that starts with `key` at `start`: each value that starts
/// inside the run and ends after it makes the run longer. `keys` gets each key in the run once.
fn run_of_values<'m>(
    hits: &mut NextHits<'m, '_>,
    (start, len, key): (usize, usize, &'m str),
    keys: &mut Vec<&'m str>,
) -> usize {
    keys.clear();
    keys.push(key);
    let mut end = start + len;
    let mut probe = start + 1;
    while let Some((next, len, key)) = hits.first(probe).filter(|&(next, _, _)| next < end) {
        if next + len > end {
            end = next + len;
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        probe = next + 1;
    }
    end
}

/// Replaces each value of a [`Matcher`] in a byte stream with `[REDACTED:<key>]`.
///
/// A value can arrive split across two writes. So the bytes at the end of what has arrived that
/// are the start of a value wait for the next write, or for the end of the stream, and every
/// other byte goes out at once: a line such as `ready` is not held back, and no timer decides
/// anything. Where values overlap, the whole run is replaced, with one `[REDACTED:<key>]` for
/// each value in it; replacing only the first would write the rest of the next in the clear.
///
/// The held bytes can hold part of a value, so they live in one buffer that is wiped when it is
/// dropped. It does not move while each push is at most the size given to [`Self::new`], except
/// when a run of overlapping values waits for its end; the CLI's allocator wipes the block a
/// move leaves.
pub struct Redactor<'m> {
    matcher: &'m Matcher,
    held: Zeroizing<Vec<u8>>,
}

impl<'m> Redactor<'m> {
    /// A redactor for pushes of at most `max_push` bytes.
    pub fn new(matcher: &'m Matcher, max_push: usize) -> Self {
        // Outside a waiting run, what waits between pushes is shorter than the longest value.
        let capacity = max_push + matcher.longest();
        Self {
            matcher,
            held: Zeroizing::new(Vec::with_capacity(capacity)),
        }
    }

    /// Take the next bytes of the stream, and write out each byte that is not the start of a
    /// value.
    pub fn push(&mut self, bytes: &[u8], out: &mut impl Write) -> io::Result<()> {
        self.held.extend_from_slice(bytes);
        self.write_out(out, false)
    }

    /// The stream has ended: write out the rest.
    pub fn finish(mut self, out: &mut impl Write) -> io::Result<()> {
        self.write_out(out, true)
    }

    fn write_out(&mut self, out: &mut impl Write, at_end: bool) -> io::Result<()> {
        // A value that starts before `decided` ends inside `held`: had it run past the end,
        // what arrived of it would be a longer start of a value than the one kept. So it is
        // found if it is there, and so is the longest value that starts at the same place.
        let hold = if at_end {
            0
        } else {
            self.matcher.started_value(&self.held)
        };
        let decided = self.held.len() - hold;
        let mut hits = NextHits::new(self.matcher, &self.held);
        let mut keys = Vec::new();
        let mut at = 0;
        // Where the bytes written out stop: `decided`, or the start of a run that reaches past
        // it, because the start of a value kept there can make the run longer still.
        let mut end = decided;
        while let Some(value) = hits.first(at).filter(|&(start, _, _)| start < decided) {
            let run_end = run_of_values(&mut hits, value, &mut keys);
            if run_end > decided {
                end = value.0;
                break;
            }
            out.write_all(&self.held[at..value.0])?;
            for key in &keys {
                write!(out, "[REDACTED:{key}]")?;
            }
            at = run_end;
        }
        out.write_all(&self.held[at..end])?;
        self.held.drain(..end);
        out.flush()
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

    /// A value is found as the file has it, and as the dotenv parser reads it: a quoted value
    /// with a `\n` escape is one line in the file and two lines in the vault. Each key names
    /// every environment that holds the value.
    #[test]
    fn check_dotenv_finds_a_value_raw_and_quoted() {
        let mut m = Matcher::default();
        let development = vault(
            "development",
            &[("API_KEY", "sk_live_123456"), ("PEM", "line-one\nline-two")],
        );
        let production = vault("production", &[("API_KEY", "sk_live_123456")]);
        m.add_vault("development", &development, &BTreeSet::new());
        m.add_vault("production", &production, &BTreeSet::new());

        let found = m.check_dotenv(b"API_KEY=sk_live_123456\nPEM=\"line-one\\nline-two\"\n");

        let envs = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
        assert_eq!(
            found.values,
            BTreeMap::from([
                ("API_KEY".to_string(), envs(&["development", "production"])),
                ("PEM".to_string(), envs(&["development"])),
            ])
        );
        assert_eq!(found.new_keys, Some(BTreeSet::new()));
    }

    /// The keys the vaults lack are the ones `import` would add: not a key of an added vault,
    /// short ones included, and not a name a vault refuses, which is named apart. A file that
    /// is not dotenv text has no keys to name, but its values are still found. With no vault
    /// added, no key is known to be new.
    #[test]
    fn check_dotenv_names_the_keys_the_vaults_lack() {
        let m = matcher(&[("API_KEY", "sk_live_123456"), ("PORT", "3000")]);

        let found = m.check_dotenv(b"API_KEY=other\nPORT=1\nNEW_KEY=x\nPATH=/bin\nNEW_KEY=y\n");
        assert!(found.values.is_empty());
        assert_eq!(
            found.new_keys,
            Some(BTreeSet::from(["NEW_KEY".to_string()]))
        );
        assert_eq!(found.refused, BTreeSet::from(["PATH".to_string()]));

        for content in [&b"sk_live_123456\n"[..], b"\xff\nAPI_KEY=sk_live_123456\n"] {
            let found = m.check_dotenv(content);
            assert_eq!(found.values.keys().collect::<Vec<_>>(), ["API_KEY"]);
            assert_eq!(found.new_keys, None);
        }

        assert_eq!(
            Matcher::default().check_dotenv(b"NEW_KEY=x\n").new_keys,
            None
        );
    }

    /// A file dotenvx encrypted is marked, so `status` names `--from dotenvx`, and dotenvx's own
    /// keys are never keys the vaults lack: `import` skips the public one and refuses a private
    /// one, so naming either sent the user to an import that adds nothing.
    #[test]
    fn check_dotenv_marks_a_dotenvx_file_and_leaves_out_its_keys() {
        let m = matcher(&[("PORT", "3000")]);

        let found = m.check_dotenv(b"DOTENV_PUBLIC_KEY=\"03ab\"\nAPI_KEY=encrypted:BHkEWUg2\n");
        assert!(found.dotenvx);
        assert_eq!(
            found.new_keys,
            Some(BTreeSet::from(["API_KEY".to_string()]))
        );

        let found = m.check_dotenv(b"DOTENV_PRIVATE_KEY=\"cd7c350c\"\n");
        assert!(!found.dotenvx);
        assert_eq!(found.new_keys, Some(BTreeSet::new()));

        assert!(!m.check_dotenv(b"API_KEY=plain\n").dotenvx);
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
        assert_eq!(short.short, ["PORT", "SEVEN"]);
        assert!(short.ignored.is_empty());
        assert_eq!(
            found(&m, b"3000 1234567 12345678"),
            [("EIGHT".to_string(), 1)]
        );
    }

    #[test]
    fn ignored_keys_are_left_out_and_named_apart_from_short_ones() {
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
        assert!(short.short.is_empty());
        assert_eq!(short.ignored, ["NODE_ENV", "PORT"]);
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

    /// The stream `pushes` makes after redaction, pushed in the given pieces.
    fn redacted(m: &Matcher, pushes: &[&[u8]]) -> String {
        let mut redactor = Redactor::new(m, 1024);
        let mut out = Vec::new();
        for piece in pushes {
            redactor.push(piece, &mut out).unwrap();
        }
        redactor.finish(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_value_is_replaced_with_its_key() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        assert_eq!(
            redacted(&m, &[b"token=sk_live_123456 ok\n"]),
            "token=[REDACTED:API_KEY] ok\n"
        );
    }

    /// The child writes when it likes, so a value can end in one read and start in the last.
    #[test]
    fn a_value_split_across_pushes_is_replaced() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        let text = b"a sk_live_123456 b";
        let one_by_one: Vec<&[u8]> = text.chunks(1).collect();
        assert_eq!(redacted(&m, &one_by_one), "a [REDACTED:API_KEY] b");
        assert_eq!(
            redacted(&m, &[b"a sk_live_", b"123456 b"]),
            "a [REDACTED:API_KEY] b"
        );
    }

    /// Only the start of a value waits for more input. A line that ends output, such as a
    /// server's `ready`, goes out at once, or a caller waiting for it would wait forever.
    #[test]
    fn only_the_start_of_a_value_is_held_back() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        let mut redactor = Redactor::new(&m, 64);
        let mut out = Vec::new();
        redactor.push(b"ready\n", &mut out).unwrap();
        assert_eq!(out, b"ready\n");
        redactor.push(b"token=sk_li", &mut out).unwrap();
        assert_eq!(out, b"ready\ntoken=");
        redactor.push(b"ve_123456!", &mut out).unwrap();
        assert_eq!(out, b"ready\ntoken=[REDACTED:API_KEY]!");
    }

    /// A start of a value that never gets its end is written as it is when the stream ends.
    #[test]
    fn a_held_start_is_written_at_the_end() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        let mut redactor = Redactor::new(&m, 64);
        let mut out = Vec::new();
        redactor.push(b"x sk_live_1", &mut out).unwrap();
        assert_eq!(out, b"x ");
        redactor.finish(&mut out).unwrap();
        assert_eq!(out, b"x sk_live_1");
    }

    #[test]
    fn a_part_of_a_value_at_the_end_is_written_unchanged() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        assert_eq!(redacted(&m, &[b"x sk_live_12"]), "x sk_live_12");
    }

    #[test]
    fn of_two_values_that_start_together_the_longer_is_replaced() {
        let m = matcher(&[("SHORT", "abcdefgh"), ("LONG", "abcdefghijkl")]);
        assert_eq!(redacted(&m, &[b"<abcdefghijkl>"]), "<[REDACTED:LONG]>");
        assert_eq!(redacted(&m, &[b"<abcdefgh>"]), "<[REDACTED:SHORT]>");
        // Split before the longer value is complete: it still wins.
        assert_eq!(redacted(&m, &[b"<abcdefgh", b"ijkl>"]), "<[REDACTED:LONG]>");
    }

    #[test]
    fn every_occurrence_of_every_value_is_replaced() {
        let m = matcher(&[("A", "aaaaaaaa"), ("B", "bbbbbbbb")]);
        assert_eq!(
            redacted(&m, &[b"aaaaaaaabbbbbbbb aaaaaaaa\n"]),
            "[REDACTED:A][REDACTED:B] [REDACTED:A]\n"
        );
    }

    /// Values that overlap are one run, replaced whole. Replacing only the first would write
    /// the rest of the second in the clear: 11 of its 12 bytes in the second case.
    #[test]
    fn overlapping_values_are_replaced_as_one_run() {
        let m = matcher(&[("A", "aaaabbbb"), ("B", "bbbbcccc")]);
        assert_eq!(
            redacted(&m, &[b"xaaaabbbbccccx"]),
            "x[REDACTED:A][REDACTED:B]x"
        );

        let m = matcher(&[("K2", "ccccbacbaaab"), ("K1", "bbcbabcabcab")]);
        let text = b"zccccbacbaaabbcbabcabcabz";
        let expected = "z[REDACTED:K2][REDACTED:K1]z";
        assert_eq!(redacted(&m, &[text]), expected);
        let one_by_one: Vec<&[u8]> = text.chunks(1).collect();
        assert_eq!(redacted(&m, &one_by_one), expected);
    }

    /// A run whose next value has not arrived in full waits for it, so the run is replaced
    /// whole when it does.
    #[test]
    fn a_run_waits_for_a_value_that_has_not_arrived_in_full() {
        let m = matcher(&[("A", "aaaabbbb"), ("B", "bbbbcccc")]);
        let mut redactor = Redactor::new(&m, 64);
        let mut out = Vec::new();
        redactor.push(b"x aaaabbbbcc", &mut out).unwrap();
        assert_eq!(out, b"x ");
        redactor.push(b"cc y", &mut out).unwrap();
        assert_eq!(out, b"x [REDACTED:A][REDACTED:B] y");
    }

    #[test]
    fn a_multi_line_value_is_replaced() {
        let pem = "-----BEGIN KEY-----\nAAAA\n-----END KEY-----";
        let m = matcher(&[("TLS_KEY", pem)]);
        let text = format!("key:\n{pem}\ndone\n");
        assert_eq!(
            redacted(&m, &[text.as_bytes()]),
            "key:\n[REDACTED:TLS_KEY]\ndone\n"
        );
    }

    /// The same rules as `scan`: a short value and an ignored key stay in the output.
    #[test]
    fn short_and_ignored_values_are_not_replaced() {
        let mut m = Matcher::default();
        let v = vault(
            "development",
            &[
                ("PORT", "3000"),
                ("API_KEY", "sk_live_123456"),
                ("PUBLIC_URL", "https://example.com"),
            ],
        );
        m.add_vault(
            "development",
            &v,
            &BTreeSet::from(["PUBLIC_URL".to_string()]),
        );
        assert_eq!(
            redacted(&m, &[b"3000 https://example.com sk_live_123456"]),
            "3000 https://example.com [REDACTED:API_KEY]"
        );
    }

    #[test]
    fn with_no_value_the_stream_passes_through_at_once() {
        let m = matcher(&[("PORT", "3000")]);
        let mut redactor = Redactor::new(&m, 64);
        let mut out = Vec::new();
        redactor.push(b"port 3000\n", &mut out).unwrap();
        assert_eq!(out, b"port 3000\n");
    }

    /// Pushes no larger than the size given to `new` never move the held bytes, so no copy of a
    /// value is left behind in a freed block.
    #[test]
    fn the_held_buffer_does_not_move() {
        let m = matcher(&[("API_KEY", "sk_live_123456")]);
        let mut redactor = Redactor::new(&m, 16);
        let start = redactor.held.as_ptr();
        let mut out = Vec::new();
        for _ in 0..100 {
            redactor.push(b"0123456789abcdef", &mut out).unwrap();
            assert_eq!(redactor.held.as_ptr(), start);
        }
    }

    proptest::proptest! {
        /// The two claims `run --redact` rests on, for any input and any split of it into
        /// writes: no value is left in the output, and the output does not depend on the
        /// split. Values over `ab` overlap and repeat often, and the markers use no lowercase
        /// letter, so a value in the output can only be a value the redactor missed.
        #[test]
        fn no_value_survives_and_the_split_does_not_matter(
            values in proptest::collection::vec("[ab]{8,11}", 1..4),
            text in "[abz]{0,60}",
            cuts in proptest::collection::vec(0usize..61, 0..6),
        ) {
            let keys = ["K", "L", "M"];
            let vars: Vec<(&str, &str)> =
                keys.iter().zip(&values).map(|(k, v)| (*k, v.as_str())).collect();
            let m = matcher(&vars);
            // Each value appears at least once, next to the random text.
            let text = format!("{text}{}", values.concat());

            let mut cuts: Vec<usize> = cuts.into_iter().filter(|&c| c <= text.len()).collect();
            cuts.sort_unstable();
            cuts.dedup();
            let mut pieces = Vec::new();
            let mut from = 0;
            for cut in cuts.into_iter().chain([text.len()]) {
                pieces.push(&text.as_bytes()[from..cut]);
                from = cut;
            }

            let whole = redacted(&m, &[text.as_bytes()]);
            proptest::prop_assert_eq!(&redacted(&m, &pieces), &whole);
            for value in &values {
                proptest::prop_assert!(!whole.contains(value.as_str()), "{} in {}", value, whole);
            }
        }
    }
}
