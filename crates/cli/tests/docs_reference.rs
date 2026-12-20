//! Keeps the public docs pages honest.
//!
//! `docs/cli.mdx` is hand written, because a dump of `--help` reads badly, and the site
//! publishes it as the page search engines land on. Hand-written prose drifts: a review of the
//! first draft found it documenting a `member promote` that does not exist, which leaves a
//! reader with no way forward. These tests compare the page against the binary in both
//! directions, so the drift fails `cargo test` instead of reaching a user.
//!
//! The website copies every `docs/*.mdx` page from the release tag and builds it as MDX, so the
//! other tests hold each page to what that build accepts, and each install pin to this version.

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::{command_paths, help_for, NOT_INSTALL_PINS};

/// The root of the repository.
fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn reference_path() -> PathBuf {
    repo()
        .join("docs/cli.mdx")
        .canonicalize()
        .expect("docs/cli.mdx is missing; the CLI reference must ship with the CLI")
}

fn reference_text() -> String {
    std::fs::read_to_string(reference_path()).expect("failed to read the CLI reference")
}

/// Every command path the reference documents, read from its `### \`bitfort ...\`` headings.
fn documented_commands(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("### `bitfort ") else {
            continue;
        };
        let Some(sig) = rest.split('`').next() else {
            continue;
        };
        // Keep the leading words that name the command, and stop at the first thing that is
        // not one: an argument placeholder (`<KEY>`), or the `--` in `bitfort run -- <CMD>`.
        // A command word starts with a letter, which is what rules `--` out.
        let path: Vec<&str> = sig
            .split_whitespace()
            .take_while(|w| {
                w.starts_with(|c: char| c.is_ascii_lowercase())
                    && w.chars().all(|c| c.is_ascii_lowercase() || c == '-')
            })
            .collect();
        if !path.is_empty() {
            found.insert(path.join(" "));
        }
    }
    found
}

#[test]
fn reference_documents_every_command() {
    let missing: Vec<_> = command_paths()
        .difference(&documented_commands(&reference_text()))
        .cloned()
        .collect();
    assert!(
        missing.is_empty(),
        "the CLI reference is missing commands the binary has: {missing:?}\n\
         add a `### `bitfort <name>`` section to docs/cli.mdx"
    );
}

#[test]
fn reference_invents_no_command() {
    let invented: Vec<_> = documented_commands(&reference_text())
        .difference(&command_paths())
        .cloned()
        .collect();
    assert!(
        invented.is_empty(),
        "the CLI reference documents commands the binary does not have: {invented:?}\n\
         a reader following these has no way forward; remove them from docs/cli.mdx"
    );
}

#[test]
fn reference_names_every_long_flag() {
    let text = reference_text();
    let mut missing = Vec::new();
    for path in command_paths() {
        let args: Vec<&str> = path.split(' ').collect();
        for line in help_for(&args).lines() {
            let trimmed = line.trim_start();
            let Some(rest) = trimmed.strip_prefix("--") else {
                continue;
            };
            let flag: String = rest
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '-')
                .collect();
            if flag.is_empty() {
                continue;
            }
            let flag = format!("--{flag}");
            if !text.contains(&flag) {
                missing.push(format!("{path}: {flag}"));
            }
        }
    }
    missing.sort();
    missing.dedup();
    assert!(
        missing.is_empty(),
        "the CLI reference never names these flags: {missing:?}\n\
         document them in docs/cli.mdx, or in its global flags table"
    );
}

/// The install pins in `text`: the `v<version>` word of a line that starts with `TAG=v`, or with
/// `TAG:`, white space and `v`, after any indent. `scripts/set-version.sh` sets the same lines.
fn install_pins(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let rest = match line.strip_prefix("TAG=") {
                Some(rest) => rest,
                None => line
                    .strip_prefix("TAG:")?
                    .strip_prefix(char::is_whitespace)?
                    .trim_start(),
            };
            let pin = rest.split(char::is_whitespace).next()?;
            pin.starts_with('v').then_some(pin)
        })
        .collect()
}

/// The files whose install steps must hold a pin. A pin written in another form is not one, so
/// this list is what fails the test when an edit reshapes a pin.
const PINNED_FILES: &[&str] = &["README.md", "docs/ci.mdx", "docs/cloud-agents.mdx"];

/// The pages in `docs/` that the website copies: `docs/*.mdx`.
fn docs_pages() -> Vec<PathBuf> {
    let mut pages = Vec::new();
    for entry in std::fs::read_dir(repo().join("docs")).expect("failed to read docs/") {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "mdx") {
            pages.push(path);
        }
    }
    pages
}

/// The install steps in the README and in the docs pages pin the release this build is, so a
/// version PR cannot leave one on an older tag (the README stayed on `v0.1.0-rc.3` through rc.4
/// and rc.5). The whole word is compared, so `v0.1.0` does not match `v0.1.0-rc.5`.
#[test]
fn install_pins_name_this_version() {
    let repo = repo();
    let want = format!("v{}", env!("CARGO_PKG_VERSION"));
    let mut files = vec![repo.join("README.md")];
    files.extend(docs_pages());

    let mut wrong = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("failed to read a pinned file");
        let pins = install_pins(&text);
        let name = file.strip_prefix(&repo).unwrap().display().to_string();
        if PINNED_FILES.contains(&name.as_str()) {
            assert!(!pins.is_empty(), "{name} must pin {want}");
        }
        wrong.extend(
            pins.into_iter()
                .filter(|pin| *pin != want)
                .map(|pin| format!("{name}: {pin}")),
        );
    }
    assert!(
        wrong.is_empty(),
        "these install pins are not {want}, the workspace version: {wrong:?}\n\
         run scripts/set-version.sh {}",
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn install_pins_are_the_tag_lines_only() {
    let text = format!(
        "TAG=v0.2.1   # the release you want\n          TAG: v0.2.1\nTAG=v0.1.0-rc.5\n\
         {NOT_INSTALL_PINS}"
    );
    assert_eq!(install_pins(&text), ["v0.2.1", "v0.2.1", "v0.1.0-rc.5"]);
}

/// The number of backticks that `text` starts with.
fn backtick_run(text: &str) -> usize {
    text.len() - text.trim_start_matches('`').len()
}

/// The run of `n` backticks that closes a code span, as a byte offset into `text`.
fn closing_backticks(text: &str, n: usize) -> Option<usize> {
    let mut at = 0;
    while let Some(start) = text[at..].find('`').map(|i| at + i) {
        let len = backtick_run(&text[start..]);
        if len == n {
            return Some(start);
        }
        at = start + len;
    }
    None
}

/// `line` with its code spans taken out. A run of backticks with no closing run is text.
fn without_code_spans(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(start) = rest.find('`') {
        out.push_str(&rest[..start]);
        let ticks = backtick_run(&rest[start..]);
        let after = &rest[start + ticks..];
        match closing_backticks(after, ticks) {
            Some(end) => rest = &after[end + ticks..],
            None => {
                out.push_str(&rest[start..start + ticks]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// What in `text` the website's MDX build refuses, or reads as something other than Markdown, as
/// (line number, reason). Code blocks and code spans are exempt, because MDX keeps them as text.
fn mdx_problems(text: &str) -> Vec<(usize, &'static str)> {
    let mut problems = Vec::new();
    let mut lines = text.lines().enumerate().map(|(i, line)| (i + 1, line));

    // The frontmatter: the site reads the title and the description from it.
    let mut frontmatter = Vec::new();
    if text.starts_with("---\n") {
        lines.next();
        for (_, line) in lines.by_ref() {
            if line == "---" {
                break;
            }
            frontmatter.push(line);
        }
    }
    let has = |key| frontmatter.iter().any(|line| line.starts_with(key));
    if !(has("title: ") && has("description: ")) {
        problems.push((1, "frontmatter without a title and a description"));
    }

    let mut fence: Option<&str> = None;
    // Whether the line before, outside code, is in a block quote, and whether it opens an alert.
    let (mut quoted, mut alert) = (false, false);
    for (number, line) in lines {
        let start = line.trim_start();
        if std::mem::take(&mut alert) && !line.starts_with('>') {
            problems.push((number, "an alert with no body line"));
        }
        if let Some(marker) = fence {
            if start.starts_with(marker) {
                fence = None;
            }
            continue;
        }
        if let Some(marker) = ["```", "~~~"].into_iter().find(|m| start.starts_with(m)) {
            fence = Some(marker);
            quoted = false;
            continue;
        }
        if matches!(line.split_whitespace().next(), Some("import" | "export")) {
            problems.push((number, "an import or export line"));
        }
        if without_code_spans(line).contains(['<', '{', '}']) {
            problems.push((number, "`<`, `{` or `}` outside code"));
        }
        let opens = matches!(line, "> [!NOTE]" | "> [!WARNING]");
        if opens && quoted {
            problems.push((number, "an alert inside a block quote"));
        } else if !opens
            && start.starts_with('>')
            && start.trim_start_matches(['>', ' ']).starts_with("[!")
        {
            problems.push((
                number,
                "an alert other than a top-level > [!NOTE] or > [!WARNING]",
            ));
        }
        alert = opens;
        quoted = start.starts_with('>');
    }
    problems
}

/// Every page builds on the website as it does here: plain Markdown with no MDX import, JSX
/// component, HTML or expression, and a callout written as a GitHub alert the site maps to its
/// own. A page that breaks this would stop the website build at the release tag, where it cannot
/// change.
#[test]
fn docs_pages_are_plain_markdown() {
    let mut found = Vec::new();
    let repo = repo();
    for page in docs_pages() {
        let text = std::fs::read_to_string(&page).expect("failed to read a docs page");
        let name = page.strip_prefix(&repo).unwrap().display();
        for (line, reason) in mdx_problems(&text) {
            found.push(format!("{name}:{line}: {reason}"));
        }
    }
    assert!(
        found.is_empty(),
        "these lines break the website build of the docs pages:\n{}",
        found.join("\n")
    );
}

#[test]
fn mdx_problems_names_each_line_the_site_build_refuses() {
    let page = "---\n\
                title: A page\n\
                ---\n\
                \n\
                import { Callout } from 'fumadocs-ui/components/callout';\n\
                <Callout type=\"warn\">\n\
                A value of {name}.\n\
                <!-- a comment -->\n\
                \x20 > [!NOTE]\n\
                > [!TIP]\n\
                > > [!WARNING]\n\
                See <https://example.com>.\n\
                > [!NOTE]\n\
                A note with no body.\n\
                \n\
                > A quote.\n\
                > [!WARNING]\n\
                > A warning inside the quote.\n";
    let lines: Vec<usize> = mdx_problems(page).iter().map(|(line, _)| *line).collect();
    assert_eq!(lines, [1, 5, 5, 6, 7, 8, 9, 10, 11, 12, 14, 17]);

    let page = "---\n\
                title: A page\n\
                description: What it says.\n\
                ---\n\
                \n\
                Run `bitfort get <KEY>` or ``a `{x}` span``.\n\
                \n\
                > [!NOTE]\n\
                > A note with `<KEY>`.\n\
                >\n\
                > A second paragraph.\n\
                \n\
                > [!WARNING]\n\
                > A warning.\n\
                \n\
                ```yaml\n\
                env:\n\
                \x20 TOKEN: ${{ github.token }}   # <not a tag>\n\
                ```\n\
                \n\
                ~~~\n\
                import x\n\
                ~~~\n\
                A stray ` backtick is text.\n";
    assert_eq!(mdx_problems(page), []);
}
