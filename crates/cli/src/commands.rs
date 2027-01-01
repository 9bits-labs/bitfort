//! Command implementations. Each is a thin orchestration over `bitfort-core`: the
//! crypto, roster, and project logic lives in the core crate (docs/SPEC.md §9.1), so
//! this layer only handles argument shaping, prompting, and user-facing output.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use clap::ValueEnum;
use serde_json::json;
use zeroize::Zeroizing;

use bitfort_core::git::{self, Operation, Replacement};
use bitfort_core::keystore::LocalKey;
use bitfort_core::project::{
    read_capped, read_capped_text, AgentFile, DotenvFile, HookInstall, MergeBase, Replay, RepoView,
    RollbackGuard, VaultConflict, Verified, FILE_LIMIT,
};
use bitfort_core::resolve::Conflict;
use bitfort_core::vault::{Drift, Provenance, VALUE_SIZE_WARN};
use bitfort_core::{
    anchors_agree, clock, config, dotenv, is_dual_anchor, is_full_anchor, keystore, scan,
    search_path, wordlist, Config, DecryptionKey, Identity, Invite, Kind, Member, Role, Roster,
    Vault,
};

use crate::secret_prompt;
use crate::ui::{count, outln, Failure, Level, Ui, WRITE_FAILED};

/// What a user can say holds the key of a member. A roster can hold other kinds ([`Kind`]).
#[derive(Clone, Copy, ValueEnum)]
pub enum MemberKind {
    /// A person holds the key.
    Person,
    /// An AI agent holds the key.
    Agent,
    /// Another program holds the key: a CI job, a server, a deploy.
    Service,
}

impl From<MemberKind> for Kind {
    fn from(kind: MemberKind) -> Self {
        match kind {
            MemberKind::Person => Self::PERSON,
            MemberKind::Agent => Self::AGENT,
            MemberKind::Service => Self::SERVICE,
        }
    }
}

/// The kind to sign or propose for the local key: `given`, or what the place of the key says. A
/// person has a keyring, and a CI job or a container has a variable or a file.
fn own_kind(given: Option<MemberKind>) -> Kind {
    match given {
        Some(kind) => kind.into(),
        None if keystore::key_is_from_env() => Kind::SERVICE,
        None => Kind::PERSON,
    }
}

/// A member's name to show, with the kind right after it: a name can hold parentheses, so one that
/// ends in `(person)` must not be the last word on it.
fn name_and_kind(name: &str, kind: &Kind) -> String {
    format!("{} ({kind})", bitfort_core::roster::display_name(name))
}

/// `bitfort init`: a guided setup that creates `.bitfort/`, generates/adopts the
/// initializer identity, pins the trust anchor, and writes a signed v1 roster + empty
/// vault. On a terminal it walks the user through their name, the first environment,
/// importing an existing `.env`, and putting the project under git; off a terminal it is
/// fully non-interactive (flag/`$USER` defaults, no prompts, no git) so CI and scripts keep
/// working. `name` is the `--name` override that skips the name prompt.
pub fn init(
    ui: &Ui,
    start: Option<&Path>,
    name: Option<String>,
    kind: Option<MemberKind>,
    agents_md: bool,
) -> Result<()> {
    let root = match start {
        Some(d) => d.to_path_buf(),
        None => std::env::current_dir().context("cannot determine current directory")?,
    };
    // Guard before generating a key or prompting: don't write a fresh identity into the
    // keyring, or walk the user through the wizard, only to refuse because a project exists.
    let bitfort_dir = root.join(bitfort_core::project::DIR_NAME);
    if bitfort_dir.exists() {
        return Err(Failure::hinted(
            format!(
                "{} already exists; refusing to re-initialize",
                bitfort_dir.display()
            ),
            "bitfort status",
        ));
    }

    // The same refusal, before anything is written or asked: the commit offer below needs the
    // repository, and a `.git` git will not read would otherwise send it to `git init`.
    warn_skipped("git");
    bitfort_core::git::repo_root(&root)?;

    if ui.interactive() {
        ui.header("Set up BitFort")?;
        ui.blank()?;
    }

    // Name: a non-empty `--name` wins; otherwise prompt (default `$USER`) on a terminal, or
    // take the default silently off one. An empty/whitespace flag is treated as absent, as
    // the pre-wizard `resolve_name` did.
    // This name becomes the first roster member, so the same rule applies as for an invite.
    // A `--name` the rule refuses is an error, because the user can correct it and retry; a
    // typed answer is re-asked instead, like the environment prompt below. Off a terminal
    // `prompt` returns the default every time, so a default the rule refuses is an error
    // there too: asking again would never end. `resolve_name` checks every default except
    // its last fallback, `owner`.
    let name = match name.filter(|n| !n.trim().is_empty()) {
        Some(n) => {
            let n = n.trim().to_string();
            bitfort_core::roster::validate_member_name(&n)?;
            n
        }
        None => loop {
            let candidate = ui.prompt("Your name?", &resolve_name(None));
            match bitfort_core::roster::validate_member_name(&candidate) {
                Ok(()) => break candidate,
                Err(e) if !ui.can_prompt() => return Err(e.into()),
                Err(_) => ui.status(
                    Level::Warn,
                    "invalid",
                    "use printable ASCII, at most 64 characters",
                )?,
            }
        },
    };
    // First environment: prompt (default `development`), re-asking until it's a valid name.
    // Off a terminal `prompt` returns the default immediately, so this cannot loop.
    let env = loop {
        let candidate = ui.prompt("First environment?", "development");
        if config::is_valid_env_name(&candidate) {
            break candidate;
        }
        ui.status(Level::Warn, "invalid", "use letters, digits, '-' or '_'")?;
    };

    let (identity, _) = acquire_identity()?;
    let anchor = identity.dual_anchor();
    let kind = own_kind(kind);

    let config = Config::new(config::generate_project_id()?, &env, anchor.clone());
    let project = bitfort_core::Project::init(&root, &config)?;

    let mut roster = Roster::new_v1(
        config.project_id.clone(),
        &env,
        vec![Member {
            name: name.clone(),
            enc_pubkey: identity.enc_pubkey(),
            sign_pubkey: identity.sign_pubkey(),
            pq_pubkey: Some(Some(identity.pq_pubkey())),
            role: Role::Maintainer,
            kind: Some(kind.clone()),
            added_by: name.clone(),
            added_at: clock::now_rfc3339(),
        }],
    );
    roster.sign(&identity, &name)?;
    project.create_environment(&env, &roster, &identity)?;
    // Before the commit offer, so a file this run created goes into that commit.
    let agent_files = if agents_md {
        project.write_agent_instructions()
    } else {
        Vec::new()
    };

    // Optional guided steps - interactive only; each degrades to nothing off a TTY. Both are
    // best-effort: the project is already on disk, so a failure here warns but never aborts.
    let dotenv_path = root.join(".env");
    let mut imported = false;
    if dotenv_path.is_file()
        && ui.offer(&format!("Found .env - import it into '{env}'?")) == Some(true)
    {
        let import = open(Some(&root), Some(&env)).and_then(|opened| {
            let verified = verify_quietly_or_refuse(
                &RepoView::default(),
                &opened.project,
                &opened.env,
                "import",
            )?;
            let from = ImportFrom::Dotenv;
            store_import(
                ui,
                Some(&root),
                &opened,
                &verified,
                &dotenv_path,
                from,
                false,
            )
        });
        match import {
            Ok(()) => imported = true,
            Err(e) => ui.report(&e),
        }
    }
    let committed = offer_initial_commit(ui, &project, &agent_files)?;
    // The import gave no rollback warning, because the commit offer is what answers it. A commit
    // answers most of them, but not the one for a shallow clone.
    if imported {
        if let Err(e) = verify_or_refuse(&project, &env, "finish the setup") {
            ui.report(&e);
        }
    }

    // --- summary ---
    ui.blank()?;
    if ui.interactive() {
        ui.header(&format!("'{env}' is ready"))?;
    } else {
        ui.header(&format!("Initialized '{env}' in {}", root.display()))?;
    }
    ui.status(Level::Ok, "maintainer", &name_and_kind(&name, &kind))?;
    if kind != Kind::PERSON {
        advise_mark(ui, &project, &env, &name)?;
    }
    ui.status(Level::Ok, "anchor", &anchor)?;
    show_anchor_words(ui, &anchor)?;
    if committed {
        ui.status(Level::Ok, "git", "committed .bitfort")?;
    }
    let file_name = |path: &Path| {
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    for file in &agent_files {
        let (level, line) = match file {
            AgentFile::Created(path) => (Level::Ok, format!("wrote {}", file_name(path))),
            AgentFile::Updated(path) => {
                (Level::Ok, format!("added the block to {}", file_name(path)))
            }
            AgentFile::Unchanged(path) => (Level::Ok, format!("{} has the block", file_name(path))),
            AgentFile::Skipped(path, why) => (
                Level::Warn,
                format!("left {} alone: {why}", file_name(path)),
            ),
        };
        ui.status(level, "agents", &line)?;
    }
    // What this run changed that no commit holds.
    let mut to_commit = Vec::new();
    if !committed {
        to_commit.push(".bitfort".to_string());
        if project.gitignore_uncommitted()? {
            to_commit.push(".gitignore".to_string());
        }
    }
    to_commit.extend(
        project
            .agent_files_to_commit(&agent_files, committed)?
            .into_iter()
            .map(file_name),
    );
    if ui.interactive() {
        ui.status(
            Level::Warn,
            "solo",
            "only one maintainer: if you lose your key, the vault is lost",
        )?;
        ui.blank()?;
        ui.header("Next")?;
        let mut steps = Vec::new();
        if !to_commit.is_empty() {
            steps.push((commit_command(&project, &to_commit), ""));
        }
        if imported {
            let what = "check the import, then delete .env";
            steps.push(("bitfort list".into(), what));
        } else if dotenv_path.is_file() {
            steps.push((
                "bitfort import .env".into(),
                "move your .env into the vault",
            ));
        }
        steps.push((
            "bitfort run -- <cmd>".into(),
            "start your app with the secrets",
        ));
        let what = "publish this, and set it as BITFORT_ANCHOR in CI";
        steps.push(("bitfort anchor --share".into(), what));
        return ui.steps(&steps);
    }
    ui.blank()?;
    ui.status(
        Level::Warn,
        "solo",
        "one maintainer - a lost key loses the vault; add a second before relying on it",
    )?;
    ui.blank()?;
    ui.hint("publish the anchor out-of-band (README/Slack), and pin it in CI with BITFORT_ANCHOR")?;
    ui.hint(&format!(
        "{}   (pins the anchor in history)",
        commit_command(&project, &to_commit)
    ))?;
    if dotenv_path.is_file() {
        ui.hint("import an existing .env:  bitfort import .env")?;
    }
    ui.hint("run your app:  bitfort run -- <cmd>")?;
    Ok(())
}

/// The command that commits `names`, files in the project root.
fn commit_command(project: &bitfort_core::Project, names: &[String]) -> String {
    let git = project.printed_git();
    let paths: Vec<_> = names
        .iter()
        .map(|name| project.printed_path(&project.root().join(name)))
        .collect();
    format!("{git} add {} && {git} commit", paths.join(" "))
}

/// Offer to put the fresh project under version control (interactive only). Inside a repo
/// it offers to commit `.bitfort` + `.gitignore`; outside one it offers `git init` first.
/// Returns whether a commit was made. Best-effort: a git failure is surfaced but the
/// project is already usable, so init still succeeds. A `.git` git will not read is an error,
/// never a reason to offer `git init`.
fn offer_initial_commit(
    ui: &Ui,
    project: &bitfort_core::Project,
    agent_files: &[AgentFile],
) -> Result<bool> {
    let in_repo = project.in_git_work_tree()?;
    let question = if in_repo {
        "Commit .bitfort to git now?"
    } else {
        "Initialize a git repo and commit .bitfort now?"
    };
    if ui.offer(question) != Some(true) {
        return Ok(false);
    }
    let result = (|| {
        if !in_repo {
            project.init_git()?;
        }
        project.commit_init("bitfort: initialize project", agent_files)
    })();
    match result {
        Ok(()) => Ok(true),
        Err(e) => {
            ui.report(&anyhow!(e));
            Ok(false)
        }
    }
}

/// `bitfort keygen`: idempotently ensure a local identity exists and print its public
/// keys plus a copy/paste invite blob for a maintainer to add (docs/SPEC.md §5.2).
pub fn keygen(
    ui: &Ui,
    name: Option<String>,
    kind: Option<MemberKind>,
    invite_only: bool,
) -> Result<()> {
    let name = resolve_name(name);
    // Refuse here so a rejected name never reaches an invite blob.
    bitfort_core::roster::validate_member_name(&name)?;
    let (identity, created) = acquire_identity()?;
    let kind = own_kind(kind);
    let invite = Invite::from_identity(&identity, name, kind.clone()).encode()?;

    if invite_only {
        outln!("{invite}")?;
        // To stderr, so a pipe gets the invite and nothing else.
        let sent = format!("{} characters - send them to a maintainer", invite.len());
        ui.notice(Level::Ok, "invite", &sent);
        return Ok(());
    }

    let status = if created {
        "generated a new identity (stored in the OS keyring)"
    } else {
        "using your existing local identity"
    };
    ui.status(Level::Ok, "identity", status)?;
    // The encryption key is 1,959 characters: the invite below carries it, and the fingerprint
    // stands for all of them, as `member list` shows them.
    ui.field("fingerprint", &identity.dual_fingerprint())?;
    ui.field("before 0.7", &identity.fingerprint())?;
    ui.field("sign key", &identity.sign_pubkey())?;
    ui.field("kind", kind.as_str())?;
    ui.blank()?;
    ui.status(
        Level::Info,
        "invite",
        "send this to a maintainer to be added:",
    )?;
    // The blob is printed verbatim (no styling) so it stays copy-pasteable.
    ui.line(&invite)?;
    ui.blank()?;
    ui.hint("they run:  bitfort member add <invite>")?;
    Ok(())
}

/// `bitfort identity new`: mint a fresh identity and print both secrets.
///
/// One of the two commands that print private key material, with `member add --agent`. It
/// exists because a machine with no keyring - a CI runner, a container - needs
/// `BITFORT_IDENTITY` and `BITFORT_SIGN_IDENTITY` supplied out of band (docs/SPEC.md §3.1).
/// `keygen` cannot supply them: it is idempotent, so on a machine that already holds an
/// identity it returns that one, and it never reveals a secret.
///
/// Three things keep the blast radius small:
/// - the keyring is never touched, so this cannot overwrite the operator's own identity;
/// - it refuses a terminal without `--force`, like `export`, so the secrets do not land in
///   scrollback;
/// - the minted identity is not a member of anything until a maintainer runs `member add`
///   with the invite blob printed alongside it.
pub fn identity_new(
    ui: &Ui,
    name: Option<String>,
    kind: Option<MemberKind>,
    force: bool,
) -> Result<()> {
    // Before anything is generated: the guard is about where the output goes, not what it is.
    if ui.stdout_is_terminal() && !force {
        // `--name` keeps the invite from colliding with the caller's own roster name, which
        // `member add` refuses after the key is already on disk. The file belongs outside the
        // work tree, because `.gitignore` covers only `.env*`, and `umask 077` gives a new
        // file the 600 mode an identity file requires.
        let redirect = if ui.json() {
            "(umask 077; bitfort identity new --name ci --json > ~/ci.json)"
        } else {
            "(umask 077; bitfort identity new --name ci > ~/ci.key)"
        };
        return Err(terminal_refusal(redirect));
    }

    let name = resolve_name(name);
    // Refuse before a key exists, so a rejected name costs no minted identity on disk.
    bitfort_core::roster::validate_member_name(&name)?;
    // Deliberately not `keystore::store_identity`: this identity belongs to another machine.
    let identity = Identity::generate()?;
    let (enc, sign) = (identity.enc_secret(), identity.sign_secret());
    let kind = kind.map_or(Kind::SERVICE, Kind::from);
    let invite = Invite::from_identity(&identity, name, kind).encode()?;

    if ui.json() {
        // Keyed by the variable names, so a caller stores each value under its own name.
        ui.emit_json(&json!({
            (keystore::ENV_ENC): enc.as_str(),
            (keystore::ENV_SIGN): sign.as_str(),
            "invite": invite,
        }))?;
    } else {
        // Printed as `KEY=VALUE` so the pair can be sourced, or split into two CI secrets.
        ui.line(&format!("{}={}", keystore::ENV_ENC, enc.as_str()))?;
        ui.line(&format!("{}={}", keystore::ENV_SIGN, sign.as_str()))?;
        ui.line("")?;
        ui.line("# Send this invite to a maintainer, who runs: bitfort member add <invite>")?;
        ui.line(&format!("# {invite}"))?;
    }

    // To stderr, so the operator still sees it when stdout is redirected into a key file,
    // and so it never lands inside that file.
    eprintln!(
        "warning: this printed a private identity; put it in your CI secret store and delete \
         any file you wrote it to"
    );
    Ok(())
}

/// The refusal of the two commands that print a private identity, when stdout is a terminal
/// and `--force` is absent. `redirect` is the same command, sent to a file.
fn terminal_refusal(redirect: &str) -> anyhow::Error {
    Failure::hinted(
        "refusing to print a private identity to a terminal\nthis would leave the key in \
         scrollback; redirect it to a file or a consumer instead",
        format!("{redirect}   (or pass --force)"),
    )
}

/// The words of `anchor`, six to a row: 12 in one row can be 107 columns wide.
fn anchor_word_rows(anchor: &str) -> Vec<String> {
    let words = wordlist::anchor_words(anchor).unwrap_or_default();
    let words: Vec<&str> = words.split_whitespace().collect();
    words.chunks(6).map(|row| row.join(" ")).collect()
}

fn show_anchor(ui: &Ui, anchor: &str) -> Result<()> {
    ui.field("anchor", anchor)?;
    show_anchor_words(ui, anchor)
}

fn show_anchor_words(ui: &Ui, anchor: &str) -> Result<()> {
    for (label, row) in ["words", ""].iter().zip(anchor_word_rows(anchor)) {
        ui.field(label, &row)?;
    }
    Ok(())
}

/// What to do about a `config.toml` that still has the 64-bit form of the anchor.
fn short_anchor_note(
    project: &bitfort_core::Project,
    env: &str,
    config: &Config,
) -> Option<String> {
    (!is_full_anchor(&config.trust_anchor_fingerprint)).then(|| {
        format!(
            "this anchor has 64 bits, from bitfort 0.4 or older - `{}` writes the 128-bit one",
            suggested(project, env, "rotate")
        )
    })
}

/// After `rotate` or `env add` wrote the 128-bit form of the anchor to `config.toml`.
fn report_widened_anchor(ui: &Ui, anchor: &str) -> Result<()> {
    ui.done(
        "anchor",
        anchor,
        &format!("The trust anchor now has 128 bits: {anchor}"),
    )?;
    if ui.interactive() {
        show_anchor_words(ui, anchor)?;
    }
    let what = "publish it in place of the old one, and set BITFORT_ANCHOR to it in CI: the old pin is now refused";
    ui.advise(what, &format!("Next: {what}."))
}

/// `bitfort anchor [--share]`: print the project's trust anchor - the hex fingerprint plus
/// its BIP-39 words - so it can be published out-of-band for a fresh clone to verify
/// (docs/SPEC.md §5.1). The hex is the source of truth; the words are the human compare
/// layer. `--share` emits a plain, chrome-free block that pastes cleanly into a README or
/// Slack even from a terminal.
pub fn anchor(ui: &Ui, start: Option<&Path>, share: bool) -> Result<()> {
    let project = discover(start)?;
    let config = project.load_config()?;
    let anchor = &config.trust_anchor_fingerprint;

    if ui.json() {
        let words = wordlist::anchor_words(anchor);
        ui.emit_json(&json!({ "anchor": anchor, "anchor_words": words }))?;
        return Ok(());
    }
    if share {
        // Plain, no styling even on a TTY, so it copy-pastes into a README/Slack cleanly.
        outln!("BitFort trust anchor - verify this matches on a fresh clone:")?;
        outln!("  {anchor}")?;
        for row in anchor_word_rows(anchor) {
            outln!("  {row}")?;
        }
        return Ok(());
    }
    ui.header("Trust anchor")?;
    show_anchor(ui, anchor)?;
    ui.blank()?;
    if let Some(note) = short_anchor_note(&project, &config.default_env, &config) {
        ui.hint(&note)?;
    }
    ui.hint("publish this out-of-band (README/Slack) so teammates verify it on a fresh clone")?;
    Ok(())
}

/// Output shape for `bitfort export`.
#[derive(Clone, Copy, ValueEnum)]
pub enum ExportFormat {
    /// `KEY=VALUE` dotenv, the inverse of `import`.
    Dotenv,
    /// `export KEY=VALUE` shell assignments to `eval`/`source`.
    Shell,
    /// A single `{ "KEY": "VALUE" }` JSON object.
    Json,
}

/// `bitfort export [--format] [--force]`: decrypt and print every secret (read path) as
/// dotenv, shell, or JSON. This is the highest-exposure command - the whole vault in
/// plaintext - so it refuses to write to a terminal (where the values would linger in
/// scrollback) unless `--force`; pipe or redirect it instead. It always warns on stderr.
pub fn export(
    ui: &Ui,
    start: Option<&Path>,
    env: Option<&str>,
    format: ExportFormat,
    force: bool,
) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env) = (&opened.project, opened.env.as_str());
    let verified = opened.verified("export")?;

    // The one read path that does not use `Opened::read_vault`: this guard has to run before
    // anything is decrypted, not after.
    // Dumping every secret into terminal scrollback is a footgun; require a pipe or --force.
    if ui.stdout_is_terminal() && !force {
        return Err(Failure::hinted(
            "refusing to print all secrets to a terminal\nthis would expose every value in \
             scrollback; redirect it to a file or a consumer instead",
            format!(
                "{}   (or pass --force)",
                suggested(project, env, "export > .env")
            ),
        ));
    }

    let key = load_key()?;
    let vault = open_vault(project, env, &key, &verified, Use::Read)?;
    // Before the warning and the render: this output is `eval`ed or fed to a dotenv loader, so
    // emitting one of these names is the same injection `run` refuses, one step later.
    refuse_process_control_vars(project, env, &vault, "export it")?;

    eprintln!(
        "warning: exposing {} plaintext secret(s) from '{env}'",
        vault.vars().len()
    );
    let pairs = || vault.vars().iter().map(|(k, v)| (k.as_str(), v.as_str()));
    let rendered = match format {
        ExportFormat::Dotenv => dotenv::to_dotenv(pairs())?,
        ExportFormat::Shell => dotenv::to_shell(pairs())?,
        ExportFormat::Json => {
            let mut json = serde_json::to_string_pretty(vault.vars())
                .context("failed to serialize secrets as JSON")?;
            json.push('\n');
            json
        }
    };
    std::io::stdout()
        .write_all(rendered.as_bytes())
        .context(WRITE_FAILED)?;
    Ok(())
}

/// Where `bitfort import` reads its file from.
#[derive(Clone, Copy, ValueEnum)]
pub enum ImportFrom {
    /// A dotenv file, read directly.
    Dotenv,
    /// A file that dotenvx encrypted, read through `dotenvx get`.
    Dotenvx,
}

/// `bitfort import <path>`: migrate a dotenv-format file into the vault (write path).
pub fn import(
    ui: &Ui,
    start: Option<&Path>,
    env: Option<&str>,
    path: &Path,
    from: ImportFrom,
    delete_source: bool,
    yes: bool,
) -> Result<()> {
    let opened = open(start, env)?;
    // Write path: refuse to re-encrypt against an unverified roster. Re-use the returned
    // roster for re-encryption so `keys.json` is never read a second, unverified time
    // (closes a verify-then-use window).
    let verified = opened.verified_to_write("import")?;
    store_import(ui, start, &opened, &verified, path, from, yes)?;

    let shown = dotenv::escaped(path.as_os_str().as_encoded_bytes());
    if delete_source {
        std::fs::remove_file(path)
            .with_context(|| format!("imported, but failed to delete {}", path.display()))?;
        ui.done(
            "deleted",
            &shown,
            &format!("Deleted source file {}.", path.display()),
        )?;
    } else if ui.interactive() {
        let state = match from {
            ImportFrom::Dotenv => "still holds the secrets in plain text",
            ImportFrom::Dotenvx => "is still there",
        };
        ui.status(Level::Warn, "source", &format!("{shown} {state}"))?;
        let get = suggested(&opened.project, &opened.env, "get");
        ui.hint(&format!(
            "check the import with `{get}`, then delete the file"
        ))?;
    } else {
        let (state, note) = match from {
            ImportFrom::Dotenv => (
                "still contains plaintext secrets",
                " `.env*` is gitignored.",
            ),
            ImportFrom::Dotenvx => ("is still there", ""),
        };
        outln!(
            "Source file {} {state} - delete it once you've",
            path.display()
        )?;
        outln!("confirmed the import (or re-run with --delete-source).{note}")?;
    }
    if matches!(from, ImportFrom::Dotenvx) {
        ui.advise(
            "its dotenvx private key still opens it, and its copies in git history",
            "Anyone with its dotenvx private key can still read it and its copies in git history.",
        )?;
    }
    Ok(())
}

/// Read the file at `path` into the vault of `opened`, and report how many secrets it held.
fn store_import(
    ui: &Ui,
    start: Option<&Path>,
    opened: &Opened,
    verified: &Verified,
    path: &Path,
    from: ImportFrom,
    yes: bool,
) -> Result<()> {
    let (project, env) = (&opened.project, opened.env.as_str());
    let identity = load_identity()?;
    let mut vault = open_vault(project, env, &identity, verified, Use::Rewrite)?;

    // The command this import suggests for a file that dotenvx encrypted.
    let retry = import_command(path, start, env, " --from dotenvx");
    let hint = |command: &str| suggested(project, env, command);
    let mut pairs = match from {
        ImportFrom::Dotenv => read_dotenv(path, hint)?,
        // A cloned repository names the folders, so the question shows them escaped
        // (`dotenv::escaped`): one could rewrite or reorder the line the user reads.
        ImportFrom::Dotenvx => read_dotenvx(path, &retry, hint, |keys| {
            ui.confirm(
                &format!(
                    "dotenvx will decrypt {} with {}, and run any `$(...)` in its values. Is that \
                     key file yours?",
                    dotenv::escaped(path.as_os_str().as_encoded_bytes()),
                    dotenv::escaped(keys.as_os_str().as_encoded_bytes())
                ),
                yes,
                &import_command(path, start, env, " --from dotenvx --yes"),
            )
        })?,
    };
    // A file that dotenvx encrypted holds ciphertext in place of each value, and a plain import
    // would hand the app that ciphertext, with exit 0. The command it suggests instead keeps
    // this import's project and environment.
    let encrypted = match from {
        ImportFrom::Dotenv => pairs
            .iter()
            .find(|(_, value)| value.starts_with(dotenv::DOTENVX_CIPHERTEXT)),
        ImportFrom::Dotenvx => None,
    };
    if let Some((key, _)) = encrypted {
        return Err(Failure::hinted(
            format!(
                "{key} in {} is encrypted by dotenvx; a plain import would store the ciphertext",
                path.display()
            ),
            retry,
        ));
    }
    // dotenvx's own keys, which its files carry beside the secrets: the public one is no
    // secret, and a private one means this is `.env.keys`, not the file it decrypts.
    pairs.retain(|(key, _)| !dotenv::is_dotenvx_public_key(key));
    if let Some((key, _)) = pairs
        .iter()
        .find(|(key, _)| dotenv::is_dotenvx_private_key(key))
    {
        bail!(
            "{key} is a dotenvx private key, so {} is a dotenvx key file; import the file it \
             decrypts instead",
            path.display()
        );
    }
    if pairs.is_empty() {
        bail!("{} contained no assignments", path.display());
    }

    let (mut added, mut updated) = (0usize, 0usize);
    for (key, mut value) in pairs {
        if vault.vars().contains_key(&key) {
            updated += 1;
        } else {
            added += 1;
        }
        // Moved out of the wrapper, not copied, so no second plaintext buffer exists.
        vault.set(&key, std::mem::take(&mut *value))?;
    }
    warn_oversized(&vault);

    project.save_vault(env, &vault, verified, &identity)?;

    ui.done(
        "imported",
        &format!(
            "{} into '{env}' · {added} added, {updated} updated",
            count(added + updated, "secret")
        ),
        &format!(
            "Imported {} secret(s) into '{env}' ({added} added, {updated} updated).",
            added + updated
        ),
    )?;
    Ok(())
}

/// `bitfort <command>` for a message about `env` of `project`, as a person can paste it in the
/// current folder: with `--env` unless `env` is the default one, and with `--dir` unless the
/// command finds this project there. Without them it acts on another environment than the one the
/// message is about. [`import_command`] is apart: its placeholders have to come last.
/// A folder that has no shell word ([`dotenv::shell_word`]) shows as a quoted placeholder.
fn suggested(project: &bitfort_core::Project, env: &str, command: &str) -> String {
    let is_default = project
        .load_config()
        .is_ok_and(|config| config.default_env == env);
    let env = if is_default {
        String::new()
    } else {
        format!(" --env {env}")
    };
    let found_here = std::env::current_dir()
        .ok()
        .and_then(|cwd| bitfort_core::Project::discover(&cwd).ok())
        .is_some_and(|found| found.root() == project.root());
    let dir = if found_here {
        String::new()
    } else {
        let word = dotenv::shell_word(project.root().as_os_str());
        format!(" --dir {}", word.as_deref().unwrap_or("'<DIR>'"))
    };
    format!("bitfort{env}{dir} {command}")
}

/// The `bitfort import` command for `path`, with `flags`, and the environment and `--dir`
/// (`start`) of the command that suggests it. Where a name has no shell word
/// ([`dotenv::shell_word`]), placeholders take the place of both. The file comes last, so a
/// placeholder ends the command, where a paste of it is a syntax error and runs nothing;
/// elsewhere the shell reads `<PATH>` as two redirections.
fn import_command(path: &Path, start: Option<&Path>, env: &str, flags: &str) -> String {
    let word = |name: &Path| dotenv::shell_word(name.as_os_str());
    let (dir, file) = match (start.map(word), word(path)) {
        (Some(None), _) | (_, None) => (start.map(|_| "<DIR>".to_string()), "<PATH>".into()),
        (dir, Some(file)) => (dir.flatten(), file),
    };
    let dir = dir.map_or_else(String::new, |dir| format!(" --dir {dir}"));
    format!("bitfort import{flags} --env {env}{dir} {file}")
}

/// Warn about each relative `PATH` entry that holds the `program` a shell would run, which
/// bitfort does not run ([`search_path::skipped`]), and return those entries.
fn warn_skipped(program: &str) -> Vec<std::path::PathBuf> {
    let skipped = search_path::skipped(program);
    for dir in &skipped {
        eprintln!(
            "warning: PATH entry {} holds a {program} that bitfort does not run: it runs \
             {program} only from absolute PATH entries",
            dotenv::escaped(dir.as_os_str().as_encoded_bytes())
        );
    }
    skipped
}

/// The pairs of a dotenv file, read directly.
fn read_dotenv(
    path: &Path,
    hint: impl Fn(&str) -> String,
) -> Result<Vec<(String, Zeroizing<String>)>> {
    let contents = Zeroizing::new(
        read_capped_text(path, FILE_LIMIT)
            .with_context(|| format!("cannot read {}", path.display()))?,
    );
    // The advice is added here, not in the parser: an identity file goes through the same
    // parser, and `bitfort set` is no fix for one. It fits only a line with no `=`, the
    // shape a multi-line value's later lines take.
    let pairs = dotenv::parse(&contents).map_err(|e| match e {
        bitfort_core::Error::NotAnAssignment(_) => {
            anyhow!(
                "{e}. Multi-line values are not supported here - add them with `{}`.",
                hint("set KEY < FILE")
            )
        }
        e => e.into(),
    })?;
    Ok(pairs)
}

/// The pairs of a file that dotenvx encrypted, read through `dotenvx get` (docs/SPEC.md §6).
///
/// `dotenvx get --format json` prints the values that `dotenvx run` gives the app: decrypted,
/// with `${VAR}` expanded and `$(...)` run. Reading its `.env` syntax instead would parse the
/// file a second time by other rules (dotenvx cuts a value at `#` and keeps `\"`). `--strict`
/// makes a value it cannot decrypt fail the run with no output; without it dotenvx exits 1
/// and still prints the ciphertext. `--overload` reads the file's value of a name that is also
/// set in this environment. The values pass through a pipe, never a file (invariant 1).
/// `retry` is the import command, for a hint. `confirm_key` asks whether the `.env.keys` that
/// dotenvx would decrypt with is the user's.
fn read_dotenvx(
    path: &Path,
    retry: &str,
    hint: impl Fn(&str) -> String,
    confirm_key: impl FnOnce(&Path) -> Result<bool>,
) -> Result<Vec<(String, Zeroizing<String>)>> {
    use std::process::Stdio;

    // The file by its real folder and its own name: the checks below and dotenvx all read that
    // one. dotenvx reads `.env.keys` beside the path it is given, the key file checked below. A
    // symlinked file stops the import: dotenvx would follow it on its own (one through
    // `/proc/self/cwd` follows the working folder of the process that opens it), and resolving
    // it here would move the key file to wherever a cloned repository points it. A real path
    // never starts with `-`, so dotenvx cannot read it as an option.
    let file =
        std::path::absolute(path).with_context(|| format!("cannot read {}", path.display()))?;
    let name = file
        .file_name()
        .with_context(|| format!("{} names no file", path.display()))?;
    let dir = file.parent().unwrap_or(Path::new("/"));
    let dir =
        std::fs::canonicalize(dir).with_context(|| format!("cannot read {}", path.display()))?;
    let file = dir.join(name);
    let dir = dir.as_path();
    // The path dotenvx gets, not the one typed: a trailing slash makes the typed one follow the
    // link.
    if file.is_symlink() {
        bail!(
            "{} is a symbolic link; import the file it points to by its own path",
            path.display()
        );
    }
    // dotenvx 2.x splits the `-f` value at each comma and trims white space from each piece, and
    // node reads a name that is not UTF-8 as another one, so dotenvx would read files that none of
    // these checks read. A real folder can bring a comma from a symlink's target.
    if !file.to_str().is_some_and(|f| {
        !f.contains(',') && !f.ends_with(|c: char| c.is_whitespace() || c == '\u{feff}')
    }) {
        bail!(
            "dotenvx would not read {} as one file: its path has a comma, ends in white space, or \
             is not UTF-8. Rename it, then import it",
            file.display()
        );
    }

    // dotenvx runs each `$(...)` in the file as it reads it, in plain and decrypted values
    // alike, with no option to stop it, and `status` and a plain import suggest this command
    // for a file that a cloned repository chooses. A command in plain text is refused before
    // dotenvx starts; ciphertext is base64, so it holds none. A line that starts with `#` is
    // checked too: inside a double-quoted value that spans lines, dotenvx reads it as part of
    // the value, and runs its command. One inside an encrypted value runs when dotenvx holds
    // its key, so a key file that came with the repository is refused below.
    let text = Zeroizing::new(
        read_capped_text(&file, FILE_LIMIT)
            .with_context(|| format!("cannot read {}", path.display()))?,
    );
    if let Some(line) = text.lines().position(|line| line.contains("$(")) {
        bail!(
            "line {} of {} holds `$(`, a command that dotenvx would run as it reads the file; \
             remove it, import, then add that value with `{}`",
            line + 1,
            path.display(),
            hint("set")
        );
    }
    refuse_a_key_file_from_the_repository(dir)?;
    // A key file that git does not track may still not be the user's: a tool such as a package
    // manager can write one, and the repository decides what git ignores, so nothing in git
    // tells the two apart. The user says, with its path in front of them (`confirm_key`).
    let keys = dir.join(".env.keys");
    let has_keys = keys.is_file();
    if has_keys && !confirm_key(&keys)? {
        bail!(
            "the import stops: {} is not confirmed as your key file",
            dotenv::escaped(keys.as_os_str().as_encoded_bytes())
        );
    }

    // A dotenvx in a relative PATH entry is one the repository chose ([`search_path`]).
    let skipped = warn_skipped("dotenvx");
    // dotenvx 1.30 to 1.72 run a program or module from their working folder as they read a file
    // (`node_modules/.bin/dotenvx-pro`, `dotenvx-ops`, `dotenvx-vlt` or `dotenvx-armor`, or the
    // module `@dotenvx/dotenvx-pro`), and with a `DOTENV_PRIVATE_KEY*` variable set, dotenvx also
    // reads `.env.keys` there. So dotenvx runs in an empty folder made for it, never in the
    // repository, and reads the file by its absolute path.
    let empty = EmptyFolder::new()?;
    let dotenvx = || {
        let mut command = search_path::command("dotenvx");
        command.current_dir(&empty.0);
        // With a convention set, dotenvx 2.x also reads `.env.local` and the like from its
        // working folder, files that no check here read.
        command
            .env_remove("DOTENV_CONVENTION")
            .env_remove("DOTENV_CONFIG_CONVENTION");
        // dotenvx 2.x reads an `op://` value from the user's 1Password (`op read`) and a `bw://`
        // one from Bitwarden (`bw get`), so a value the repository wrote would put one of the
        // user's secrets in the vault; with these set it leaves them as text, and they are
        // refused below. It also finds a private key by the public key the file names, in the
        // user's OS keychain, 1Password, Bitwarden or dotenvx Armor, and dotenvx 1.56 to 1.72 in
        // dotenvx Ops, through a `dotenvx-ops`, `dotenvx-vlt` or `dotenvx-armor` program. Such a
        // key serves every folder, and a public key is public, so a repository could ship a file
        // encrypted to it with a `$(...)` in a value, which runs as dotenvx decrypts it. These
        // turn every store off: only the key file asked about above, or a `DOTENV_PRIVATE_KEY*`
        // variable the user sets, decrypts. A version without a store ignores its variable.
        for off in [
            "DOTENVX_NO_1PASSWORD",
            "DOTENVX_NO_BITWARDEN",
            "DOTENVX_NO_NATIVE",
            "DOTENVX_NO_ARMOR",
            "DOTENVX_NO_OPS",
            "DOTENVX_NO_VLT",
            "DOTENVX_OPS_OFF",
        ] {
            command.env(off, "true");
        }
        command
    };

    // dotenvx before 1.55.0 puts the `-f` path into a shell command line, where a folder name
    // runs a command, and 1.55 asks a `dotenvx-ops` on `PATH` for the key, which no variable
    // turns off.
    let probe = dotenvx()
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| {
            if e.kind() != std::io::ErrorKind::NotFound {
                return anyhow!(e).context("cannot run dotenvx");
            }
            // A project's own dotenvx, in `node_modules/.bin` say, runs from that folder's full
            // path: the user then chose it, not the repository.
            let (why, hint) = match skipped
                .iter()
                .find_map(|dir| dotenv::shell_word(dir.as_os_str()))
            {
                Some(dir) => (
                    "is only in a relative PATH entry, which bitfort does not run programs from",
                    format!("PATH=\"$PWD\"/{dir}:\"$PATH\" {retry}"),
                ),
                None => (
                    "is not on PATH",
                    "npm install --global @dotenvx/dotenvx".to_string(),
                ),
            };
            Failure::hinted(
                format!("`--from dotenvx` runs dotenvx to decrypt the file, and dotenvx {why}"),
                hint,
            )
        })?;
    let version = String::from_utf8_lossy(&probe.stdout);
    if !probe.status.success() || !dotenvx_is_supported(version.trim()) {
        return Err(Failure::hinted(
            format!(
                "`--from dotenvx` needs dotenvx 1.56.0 or later, and this dotenvx reports `{}`: \
                 an older one can run a command that the repository chose",
                dotenv::escaped(version.trim().as_bytes())
            ),
            "npm install --global @dotenvx/dotenvx@latest",
        ));
    }

    // `-f` names the file in dotenvx 1.x (`--env-file`) and 2.x (`--file`) alike. dotenvx
    // keeps the terminal, so its own errors and any question it asks reach the user.
    let output = dotenvx()
        .args(["get", "--format", "json", "--strict", "--overload", "-f"])
        .arg(&file)
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .context("cannot run dotenvx")?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        let stores = if has_keys {
            ""
        } else {
            ". dotenvx may not take a private key from your OS keychain, 1Password, Bitwarden, \
             dotenvx Armor or dotenvx Ops here: set it as DOTENV_PRIVATE_KEY with the ending of \
             the file's DOTENV_PUBLIC_KEY name (DOTENV_PRIVATE_KEY_PRODUCTION, say)"
        };
        bail!(
            "dotenvx could not read {} ({}); its message is above{stores}",
            path.display(),
            output.status
        );
    }

    // The output is never quoted in an error: it holds the values.
    let object: BTreeMap<String, String> = serde_json::from_slice(&stdout)
        .map_err(|_| anyhow!("dotenvx printed something other than a JSON object of values"))?;
    let mut pairs = Vec::with_capacity(object.len());
    for (key, value) in object {
        let value = Zeroizing::new(value);
        // Withheld, as `dotenv::parse` withholds it: dotenvx reads a line of a wrapped PEM key
        // as a name, so a name that is not one may be key material.
        if !dotenv::is_valid_key(&key) {
            bail!("dotenvx printed a name that is not an environment variable name");
        }
        if value.starts_with(dotenv::DOTENVX_CIPHERTEXT) {
            bail!("dotenvx printed {key} still encrypted; check that its private key is set");
        }
        if let Some(prefix) = SECRET_REFERENCES
            .iter()
            .find(|prefix| value.starts_with(*prefix))
        {
            bail!(
                "{key} in {} holds a reference that dotenvx reads from a password manager \
                 (`{prefix}`); bitfort imports no such value. Remove it, import, then add {key} \
                 with `{}`",
                path.display(),
                hint(&format!("set {key}"))
            );
        }
        pairs.push((key, value));
    }
    Ok(pairs)
}

/// Whether `version`, as `dotenvx --version` prints it, reads as 1.56.0 or later.
fn dotenvx_is_supported(version: &str) -> bool {
    let mut parts = version.split('.').map(str::parse::<u64>);
    matches!(
        (parts.next(), parts.next()),
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= (1, 56)
    )
}

/// An empty folder made for one process to run in, removed with what it holds when dropped.
struct EmptyFolder(std::path::PathBuf);

impl EmptyFolder {
    /// A new folder in the temp folder that only this user can open. A name is used only when
    /// it is new, so the folder is never one that something else made or links to.
    fn new() -> Result<Self> {
        let temp = std::env::temp_dir();
        for n in 0..100 {
            let path = temp.join(format!("bitfort-{}-{n}", std::process::id()));
            let mut folder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
            match folder.create(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                made => {
                    made.with_context(|| format!("cannot make a folder in {}", temp.display()))?;
                    return Ok(Self(path));
                }
            }
        }
        bail!(
            "cannot make a folder in {}: every name is taken",
            temp.display()
        )
    }
}

impl Drop for EmptyFolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The prefixes of the values that dotenvx 2.x reads from a password manager: 1Password, then
/// Bitwarden.
const SECRET_REFERENCES: [&str; 2] = ["op://", "bw://"];

/// Stop when the `.env.keys` in `dir`, a real path, which dotenvx decrypts with, came with a
/// repository.
///
/// dotenvx decrypts with the `.env.keys` beside the file, and a dotenvx user keeps that file out
/// of git. One in git came with the repository, which then chose both an encrypted command and
/// the key that opens it. Its user gives a key of their own instead, in the environment, which a
/// value encrypted for the repository's key does not open. Only a folder with no `.git` above it
/// is outside git. Every repository above it is asked, because a superproject can write its own
/// file into the folder of a submodule. Git runs from the top of each, where it uses that `.git`
/// and never a bare repository planted below it, on any git version. Where git cannot answer (a
/// repository that another user owns, say), the import stops.
fn refuse_a_key_file_from_the_repository(dir: &Path) -> Result<()> {
    let keys = dir.join(".env.keys");
    // dotenvx opens the key file by this name and follows a symlink on its own, which can lead
    // elsewhere than here (through `/proc/self/cwd`, say), so a key file must be a file.
    if keys.is_symlink() {
        bail!(
            "{} is a symbolic link, which dotenvx would follow on its own, so the import stops \
             before dotenvx reads it. Put the key file itself there",
            keys.display()
        );
    }
    if !keys.is_file() {
        return Ok(());
    }
    for root in dir.ancestors().filter(|d| d.join(".git").exists()) {
        let tracked = git_tracks_file(root, dir, &keys).with_context(|| {
            format!(
                "cannot tell whether {} is in git, so the import stops before dotenvx reads it",
                keys.display()
            )
        })?;
        if tracked {
            bail!(
                "{} is in git, so it came with the repository: dotenvx would decrypt with it and \
                 run any `$(...)` inside an encrypted value. Delete it from this folder and give \
                 your own key in the DOTENV_PRIVATE_KEY variable",
                keys.display()
            );
        }
    }
    Ok(())
}

/// Whether the repository at `root` tracks the file at `path`, which is in `dir`, under any name.
/// Tracked entries are compared with it as files, not as names, and their folders with `dir` the
/// same way: a file system that ignores case opens a committed `.ENV.KEYS` as `.env.keys`, and
/// puts a committed `app/.env.keys` into the folder `App`. macOS also folds a `k` written as the
/// Kelvin sign, which no git pathspec folds. Each folder is looked up once.
fn git_tracks_file(root: &Path, dir: &Path, path: &Path) -> Result<bool> {
    let target = entry_id(path)?;
    let folder = entry_id(dir)?;
    let mut same_folder = BTreeMap::new();
    // Every entry of the work tree, relative to `root`.
    for name in bitfort_core::git::tracked(root, &[])? {
        let entry = root.join(bitfort_core::git::path_from_bytes(&name));
        let Some(parent) = entry.parent() else {
            continue;
        };
        let here = match same_folder.get(parent) {
            Some(&here) => here,
            None => {
                let here = entry_id(parent)? == folder;
                same_folder.insert(parent.to_path_buf(), here);
                here
            }
        };
        if here && entry_id(&entry)? == target {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The identity of the file at `path`, the same for every name that opens it, or `None` where
/// nothing is there to open. Any other failure is an error: that entry could be the key file,
/// under a name too long to look up, say.
fn entry_id(path: &Path) -> Result<Option<FileId>> {
    match file_id(path) {
        Ok(id) => Ok(Some(id)),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(anyhow!(e).context(format!("cannot read {}", path.display()))),
    }
}

#[cfg(unix)]
type FileId = (u64, u64);

#[cfg(unix)]
fn file_id(path: &Path) -> std::io::Result<FileId> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
type FileId = std::path::PathBuf;

#[cfg(not(unix))]
fn file_id(path: &Path) -> std::io::Result<FileId> {
    std::fs::canonicalize(path)
}

/// `bitfort set KEY[=VALUE]`: add or update one secret (write path). With the value
/// omitted it comes from a terminal prompt without echo, so it never lands in shell
/// history, or - when stdin is not a terminal - from stdin, which is the headless path:
/// `printf %s "$SECRET" | bitfort set KEY`. Overwriting an existing key is confirmed
/// first (`--yes` to skip), before any value is read.
pub fn set(
    ui: &Ui,
    start: Option<&Path>,
    env: Option<&str>,
    assignment: &str,
    yes: bool,
) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env) = (&opened.project, opened.env.as_str());
    let hint = |command: &str| suggested(project, env, command);

    // Re-use the verified roster for re-encryption (see `import` for the rationale).
    let verified = opened.verified_to_write("set")?;

    // Split off the key first; defer reading the value until any overwrite is confirmed,
    // so the user isn't prompted to type a secret we might then decline to store.
    let (key, inline_value) = match assignment.split_once('=') {
        Some((k, v)) => (k.trim().to_string(), Some(v.to_string())),
        None => (assignment.trim().to_string(), None),
    };
    // Both rules run here, before the value is read, so the user is never asked to type a
    // secret that the write would then refuse. `Vault::set` and `Project::save_vault` are the
    // enforcement points; these two calls only move the refusal earlier.
    dotenv::check_key(&key)?;
    refuse_process_control(&key)?;

    let identity = load_identity()?;
    let mut vault = open_vault(project, env, &identity, &verified, Use::Rewrite)?;
    let existed = vault.vars().contains_key(&key);
    let question = format!("Overwrite existing secret `{key}` in '{env}'?");
    let overwrite = if !existed {
        true
    } else if inline_value.is_none() && !yes && ui.can_prompt() {
        // The value is typed next, and may be pasted here instead.
        let answer = ui.confirm_hidden(&question);
        answer
            .context("failed to read confirmation")?
            .ok_or_else(|| {
                Failure::hinted(
                "the answer has more than one line, so nothing changed\nAll of it was discarded. \
                 Read a value of several lines from a file:",
                hint(&format!("set {key} --yes < <FILE>")),
            )
            })?
    } else {
        // The `--yes` fix line stops at the key: echoing the assignment would leak an inline
        // secret value into the error output (docs/SPEC.md §6 secret hygiene).
        ui.confirm(&question, yes, &hint(&format!("set {key}=... --yes")))?
    };
    if !overwrite {
        ui.line(&ui.dim("aborted."))?;
        return Ok(());
    }

    let value = match inline_value {
        Some(v) => v,
        None => read_value(ui, &key, hint)?,
    };
    vault.set(&key, value)?;
    warn_oversized(&vault);

    project.save_vault(env, &vault, &verified, &identity)?;

    let (label, verb) = if existed {
        ("updated", "Updated")
    } else {
        ("set", "Set")
    };
    let what = format!("{key} in '{env}'");
    ui.done(label, &what, &format!("{verb} {what}."))
}

/// `bitfort verify [--strict]`: check the roster (signature chain, anchor pin, env
/// match, anti-rollback) and print the anchor fingerprint for out-of-band comparison
/// (docs/SPEC.md §5.1). A hard failure (bad chain, rollback, tampering) always exits
/// non-zero. `--strict` additionally fails on best-effort conditions - chiefly running
/// outside a git repo, where anti-rollback and the chain cannot be enforced - and on a
/// configured identity source that does not load, so CI can demand full protection (§5.5).
pub fn verify(ui: &Ui, start: Option<&Path>, env: Option<&str>, strict: bool) -> Result<i32> {
    let opened = open(start, env)?;
    let (project, env, config) = (&opened.project, opened.env.as_str(), &opened.config);

    let verified = project.verify_roster_for_vault(env);
    if let Ok(verified) = &verified {
        warn_open_merge(project, verified);
    }
    // The one check that can still be unavailable: anti-rollback needs git history.
    let guard = verified.as_ref().ok().map(|v| v.guard);
    let enforced = guard.is_some_and(|g| g.is_enforced());
    // The roster is only half of what a pull request needs checked: `vault.enc` carries a
    // signature now, and a forged one must be visible on the diff that introduced it, not
    // only later at `run`.
    let (_, vault) = VaultState::read(project, env, verified.as_ref().ok());
    let identity_fails_strict = strict && vault.fails_strict();
    let upgrade = verified
        .as_ref()
        .ok()
        .and_then(|v| upgrade_step(project, config, std::slice::from_ref(v)));
    // A hard verification failure exits 1, and so does a vault this roster did not authorize.
    // `--strict` adds the case where anti-rollback cannot be enforced (no repository, or a
    // shallow clone), and a vault left unchecked by an identity source that does not load.
    // This holds across every output mode.
    let code = i32::from(
        verified.is_err() || vault.is_failure() || (strict && !enforced) || identity_fails_strict,
    );

    if ui.json() {
        let mut obj = json!({
            "environment": env,
            "anchor": config.trust_anchor_fingerprint,
            "anchor_words": wordlist::anchor_words(&config.trust_anchor_fingerprint),
            "anchor_pinned": verified.as_ref().ok().map(|v| v.anchor_pinned),
            "rollback_enforced": enforced,
            "post_quantum_signatures": verified.as_ref().ok().map(Verified::has_two_signatures),
            "strict": strict,
            "exit_code": code,
        });
        merge_roster_json(&mut obj, verified.as_ref());
        if let Ok(v) = &verified {
            if let Some(why) = v.guard.warning() {
                obj["rollback_warning"] = json!(why);
            }
        }
        obj["vault"] = vault.json();
        ui.emit_json(&obj)?;
        return Ok(code);
    }

    if !ui.interactive() {
        // Plain machine/CI output (stable strings a pipeline or gate may match).
        outln!("environment:  {env}")?;
        outln!("trust anchor: {}", config.trust_anchor_fingerprint)?;
        if let Some(words) = wordlist::anchor_words(&config.trust_anchor_fingerprint) {
            outln!("anchor words: {words}")?;
        }
        outln!("(compare the anchor against the value published out-of-band, e.g. the README)")?;
        if let Some(note) = short_anchor_note(project, env, config) {
            outln!("({note})")?;
        }
        match &verified {
            Ok(v) => {
                outln!("anchor pin:   {}", anchor_pin_line(v))?;
                outln!(
                    "OK: roster v{} verified, {} member(s).",
                    v.roster.roster_version,
                    v.roster.members.len()
                )?
            }
            // The way out that every other command gives, under this command's `FAILED:`.
            Err(e) if is_roster_conflict(e) => {
                ui.report_as("FAILED:", &roster_conflict(project, env, e));
                return Ok(code);
            }
            Err(e) => {
                eprintln!("FAILED: {e}");
                return Ok(code);
            }
        }
        match vault.line() {
            (Level::Fail, why) => eprintln!("FAILED: {why}"),
            (_, msg) => outln!("vault: {msg}")?,
        }
        if identity_fails_strict {
            eprintln!("FAILED: --strict requires a local identity that loads");
        }
        if let Some(step) = &upgrade {
            eprintln!("warning: {step}");
        }
        if let Some(why) = guard.and_then(|g| g.warning()) {
            eprintln!("warning: {why}");
            if strict {
                eprintln!("FAILED: --strict requires git-backed rollback protection");
            }
        }
        return Ok(code);
    }

    ui.header(&format!("bitfort verify · {env}"))?;
    show_anchor(ui, &config.trust_anchor_fingerprint)?;
    ui.hint("compare the anchor with the value published out-of-band (e.g. the README)")?;
    if let Some(note) = short_anchor_note(project, env, config) {
        ui.hint(&note)?;
    }
    match &verified {
        Ok(v) => {
            let level = if v.anchor_pinned {
                Level::Ok
            } else {
                Level::Info
            };
            ui.status(level, "pin", anchor_pin_line(v))?;
            ui.status(Level::Ok, "roster", &roster_line(ui, &v.roster))?
        }
        Err(e) if is_roster_conflict(e) => {
            ui.report(&roster_conflict(project, env, e));
            return Ok(code);
        }
        Err(e) => {
            ui.status(Level::Fail, "roster", &format!("{e}"))?;
            return Ok(code);
        }
    }
    for (level, label, msg) in vault.rows(false) {
        ui.status(level, label, &msg)?;
    }
    if identity_fails_strict {
        ui.status(
            Level::Fail,
            "strict",
            "requires a local identity that loads",
        )?;
    }
    if let Some(step) = &upgrade {
        ui.status(Level::Warn, "signatures", step)?;
    }
    // The chain verified from `chain.json`. Anti-rollback is the one part that still needs
    // git history, so it is the one part that can be unavailable.
    if let Some(why) = guard.and_then(|g| g.warning()) {
        ui.status(Level::Warn, "rollback", why)?;
        if strict {
            ui.status(
                Level::Fail,
                "strict",
                "requires git-backed rollback protection",
            )?;
        }
    }
    Ok(code)
}

/// A verified roster, as `status` and `verify` show it.
fn roster_line(ui: &Ui, roster: &Roster) -> String {
    let (version, members) = (roster.roster_version, roster.members.len());
    if ui.interactive() {
        format!("v{version} verified · {}", count(members, "member"))
    } else {
        format!("v{version} verified · {members} member(s)")
    }
}

/// Who signed a vault and when, for a terminal.
fn signed_by(p: &Provenance) -> String {
    let signer = name_and_kind(&p.signer, &p.kind);
    format!("signed by {signer} · {}", to_the_minute(&p.written_at))
}

/// An RFC 3339 time in UTC without its seconds, for a terminal: `2026-12-26 19:44 UTC`. The
/// signer of a vault writes the time and nothing checks it, so any other text is shown as a name
/// is, with no control character.
fn to_the_minute(time: &str) -> String {
    if clock::is_rfc3339(time) {
        format!("{} {} UTC", &time[..10], &time[11..16])
    } else {
        bitfort_core::roster::display_name(time)
    }
}

/// Whether `BITFORT_ANCHOR` was there to compare the anchor with, for `verify`. A pin that does not
/// match is a failed verification.
fn anchor_pin_line(verified: &Verified) -> &'static str {
    if verified.anchor_pinned {
        "matches BITFORT_ANCHOR"
    } else {
        "not set - set BITFORT_ANCHOR to the published anchor, so CI compares it"
    }
}

/// `bitfort get KEY`: decrypt and print one value (read path). Guarded: it warns on
/// stderr that it is exposing a plaintext secret, and prints only the value on stdout so
/// it stays pipeable.
pub fn get(start: Option<&Path>, env: Option<&str>, key: &str) -> Result<()> {
    let opened = open(start, env)?;
    let env = opened.env.as_str();
    let vault = opened.read_vault("read a secret")?;

    let value = vault
        .vars()
        .get(key)
        .ok_or_else(|| no_secret(&vault, key, env))?;
    eprintln!("warning: exposing the plaintext value of {key}");
    outln!("{value}")?;
    Ok(())
}

/// `bitfort unset KEY`: remove a secret and re-encrypt (write path).
pub fn unset(ui: &Ui, start: Option<&Path>, env: Option<&str>, key: &str, yes: bool) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env) = (&opened.project, opened.env.as_str());
    let hint = |command: &str| suggested(project, env, command);

    // Re-use the verified roster for re-encryption (see `set` for the rationale).
    let verified = opened.verified_to_write("unset")?;

    let identity = load_identity()?;
    let mut vault = open_vault(project, env, &identity, &verified, Use::Rewrite)?;
    // Reject an absent key before asking to confirm: there is nothing to remove.
    if !vault.vars().contains_key(key) {
        return Err(no_secret(&vault, key, env));
    }
    if !ui.confirm(
        &format!("Remove secret `{key}` from '{env}'?"),
        yes,
        &hint(&format!("unset {key} --yes")),
    )? {
        ui.line(&ui.dim("aborted."))?;
        return Ok(());
    }
    vault.unset(key);
    project.save_vault(env, &vault, &verified, &identity)?;

    let what = format!("{key} from '{env}'");
    ui.done("removed", &what, &format!("Removed {what}."))
}

/// `bitfort list`: print the vault's keys, never values (read path). On a terminal it
/// shows a titled, two-column table; piped (or in CI) it stays one key per line with no
/// chrome, because scripts depend on that shape.
pub fn list(ui: &Ui, start: Option<&Path>, env: Option<&str>) -> Result<()> {
    let opened = open(start, env)?;
    let env = opened.env.as_str();
    let vault = opened.read_vault("list secrets")?;

    if ui.json() {
        ui.emit_json(&json!({
            "environment": env,
            "keys": vault.vars().keys().collect::<Vec<_>>(),
        }))?;
        return Ok(());
    }

    if !ui.interactive() {
        if vault.vars().is_empty() {
            outln!("No secrets in '{env}'.")?;
        } else {
            for key in vault.vars().keys() {
                outln!("{key}")?;
            }
        }
        return Ok(());
    }

    if vault.vars().is_empty() {
        ui.line(&ui.dim(&format!("No secrets in '{env}'.")))?;
        return Ok(());
    }

    ui.line(&format!(
        "{}   {}",
        ui.bold(&format!("SECRETS · {env}")),
        ui.dim(&count(vault.vars().len(), "key"))
    ))?;
    ui.blank()?;
    let keys: Vec<&String> = vault.vars().keys().collect();
    let colw = keys.iter().map(|k| k.chars().count()).max().unwrap_or(0) + 2;
    let half = keys.len().div_ceil(2);
    for i in 0..half {
        match keys.get(half + i) {
            Some(right) => ui.line(&format!("  {}{}{right}", keys[i], pad(keys[i], colw)))?,
            None => ui.line(&format!("  {}", keys[i]))?,
        }
    }
    Ok(())
}

/// What `list --all` and `env list` say of an environment that only the disk names.
const NOT_IN_CONFIG: &str = "not in config.toml";

/// Every environment that `config` lists, then each one that only has files on disk.
/// `config.toml` is tracked and unsigned: dropping a name from it must not hide that environment
/// from whoever looks for what the project holds, nor take its vault out of a scan.
fn every_environment(project: &bitfort_core::Project, config: &Config) -> Result<Vec<String>> {
    let mut all = config.environments.clone();
    let on_disk = project.environments_on_disk()?;
    all.extend(on_disk.into_iter().filter(|env| !config.has_env(env)));
    Ok(all)
}

/// `bitfort list --all`: which environment holds which name, never a value (read path). An
/// environment that this identity is no member of shows as locked, not as empty. Any other
/// failure stops the command, as it stops `list`. Piped: `NAME  env,env` for each name.
pub fn list_all(ui: &Ui, start: Option<&Path>) -> Result<()> {
    let project = discover(start)?;
    let config = project.load_config()?;
    let all = every_environment(&project, &config)?;
    let unlisted: Vec<&str> = all
        .iter()
        .map(String::as_str)
        .filter(|env| !config.has_env(env))
        .collect();
    let key = load_key()?;
    let mut holders: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut locked = Vec::new();
    // Listed in `config.toml` with no file on disk, as `scan` finds one.
    let mut no_files = Vec::new();
    let view = project.view(&all);
    for env in all.iter().map(String::as_str) {
        if !project.environment_exists(env) {
            no_files.push(env);
            continue;
        }
        let verified = verify_or_refuse_in(&view, &project, env, "list secrets")?;
        match open_vault(&project, env, &key, &verified, Use::Read) {
            Ok(vault) => {
                for name in vault.vars().keys() {
                    holders.entry(name.clone()).or_default().push(env);
                }
            }
            Err(e) if matches!(e.downcast_ref(), Some(bitfort_core::Error::NotARecipient)) => {
                locked.push(env);
            }
            Err(e) => return Err(e.context(format!("cannot list '{env}'"))),
        }
    }

    if ui.json() {
        let keys: Vec<_> = holders
            .iter()
            .map(|(name, envs)| json!({ "key": name, "environments": envs }))
            .collect();
        return ui.emit_json(&json!({
            "environments": all,
            "unlisted": unlisted,
            "locked": locked,
            "no_files": no_files,
            "keys": keys,
        }));
    }
    let not_listed = [
        ("you are not a member", &locked),
        ("it has no files", &no_files),
    ];
    let not_listed = not_listed.iter().filter(|(_, envs)| !envs.is_empty());
    let not_in_config =
        (!unlisted.is_empty()).then(|| format!("{NOT_IN_CONFIG}: {}", unlisted.join(", ")));
    if !ui.interactive() {
        for (name, envs) in &holders {
            outln!("{name}  {}", envs.join(","))?;
        }
        for (why, envs) in not_listed {
            eprintln!("warning: not listed, {why}: {}", envs.join(", "));
        }
        if let Some(line) = not_in_config {
            eprintln!("warning: {line}");
        }
        return Ok(());
    }

    let width = holders.keys().map(String::len).max().unwrap_or(0).max(7) + 3;
    let title = format!("{}{}", ui.bold("SECRETS"), pad("SECRETS", width));
    ui.line(&format!("  {title}{}", ui.dim(&all.join("   "))))?;
    for (name, envs) in &holders {
        let mut row = format!("  {name}{}", pad(name, width));
        for env in &all {
            let (level, word) = if envs.contains(&env.as_str()) {
                (Level::Ok, "yes")
            } else if locked.contains(&env.as_str()) || no_files.contains(&env.as_str()) {
                (Level::Info, "?")
            } else {
                (Level::Info, "-")
            };
            row.push_str(&format!(
                "{}{}",
                ui.styled(level, word),
                pad(word, env.len() + 3)
            ));
        }
        ui.line(row.trim_end())?;
    }
    if holders.is_empty() {
        ui.line(&ui.dim("  no secrets"))?;
    }
    for (why, envs) in not_listed {
        ui.hint(&format!("not listed, {why}: {}", envs.join(", ")))?;
    }
    if let Some(line) = not_in_config {
        ui.hint(&line)?;
    }
    Ok(())
}

/// `bitfort run [--clean] [--redact] -- <cmd>`: decrypt, inject secrets, and run the child,
/// propagating its exit code and forwarding signals (read path; docs/SPEC.md §7).
///
/// `--redact` passes each of the child's output streams that is not a terminal through the
/// values `scan` looks for. A terminal stream is left as it is, with a warning: redacting it
/// needs a terminal of bitfort's own, and the child then could not hold the user's terminal.
pub fn run(
    start: Option<&Path>,
    env: Option<&str>,
    clean: bool,
    redact: bool,
    command: &[String],
) -> Result<i32> {
    use std::io::IsTerminal;

    let opened = open(start, env)?;
    if command.is_empty() {
        return Err(Failure::hinted(
            "no command given to `run`",
            suggested(&opened.project, &opened.env, "run -- npm run dev"),
        ));
    }
    let vault = opened.read_vault("run")?;
    refuse_process_control_vars(
        &opened.project,
        &opened.env,
        &vault,
        "inject it into the child",
    )?;
    if !redact {
        return crate::run::exec(vault, clean, None, command);
    }

    let stdout = !std::io::stdout().is_terminal();
    let stderr = !std::io::stderr().is_terminal();
    for (name, piped) in [("stdout", stdout), ("stderr", stderr)] {
        if !piped {
            eprintln!("warning: {name} is a terminal, so `--redact` leaves it unchanged");
        }
    }
    if !(stdout || stderr) {
        return crate::run::exec(vault, clean, None, command);
    }
    // The values stay in this process until the child has exited and its output has closed
    // (invariant 6, the `--redact` exception); the allocator wipes them when the matcher is
    // dropped.
    let mut matcher = scan::Matcher::default();
    let skipped = matcher.add_vault(&opened.env, &vault, &opened.project.load_scan_ignore()?);
    // `.bitfort/scan-ignore` is tracked and unsigned, so a key it lists is named each time, as
    // `scan` does: nobody should take that value for redacted.
    let short = format!("shorter than {} bytes", scan::MIN_VALUE_LEN);
    for (why, keys) in [
        (short.as_str(), &skipped.short),
        ("listed in .bitfort/scan-ignore", &skipped.ignored),
    ] {
        if !keys.is_empty() {
            eprintln!("warning: not redacted, {why}: {}", keys.join(", "));
        }
    }
    let redaction = crate::run::Redaction {
        matcher: &matcher,
        stdout,
        stderr,
    };
    crate::run::exec(vault, clean, Some(redaction), command)
}

/// `bitfort scan --staged`: find vault values in the files staged for the next commit, and
/// exit 1 when there is one (docs/SPEC.md §6). It looks in every environment, or in `--env`
/// alone, and is a read path in each: the roster verifies and the vault authenticates before
/// its values are used. A failure in any environment is an error rather than one skipped,
/// because a vault left out is a set of values not looked for. An environment where this
/// identity holds no seat is the one exception: its vault holds nothing this user can leak, so
/// it is named and skipped. Core reports a missing seat only where the roster agrees, so a
/// vault replaced under a listed member is refused, not skipped. Prints the file, the line and
/// the key, never the value.
pub fn scan(ui: &Ui, start: Option<&Path>, env: Option<&str>) -> Result<i32> {
    let project = discover(start)?;
    let config = project.load_config()?;
    let ignore = project.load_scan_ignore()?;
    // `--env` can name one that config does not list too. Resolved before anything else, so a
    // wrong `--env` fails even when nothing is staged.
    let mut known = every_environment(&project, &config)?;
    known.sort();
    known.dedup();
    let envs = match env {
        Some(env) if known.iter().any(|k| k == env) => vec![env.to_string()],
        Some(env) => {
            return Err(unknown_env(bitfort_core::Error::UnknownEnv {
                name: env.to_string(),
                known: known.clone(),
            }));
        }
        None => known,
    };
    let staged = project.staged_files()?;

    let mut matcher = scan::Matcher::default();
    let (mut checked, mut not_recipient, mut no_files) = (Vec::new(), Vec::new(), Vec::new());
    // A key whose value is too short to match, with the environments where it is.
    let mut short: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Nothing staged needs no identity, so an empty commit asks for no keychain access.
    if !staged.is_empty() {
        let key = load_key()?;
        let view = project.view(&envs);
        for env in envs {
            // Listed in `config.toml` with no file on disk: no local file holds its values, so
            // there is nothing to match. An environment with only some of its files still fails
            // below.
            if !project.environment_exists(&env) {
                no_files.push(env);
                continue;
            }
            let verified = verify_or_refuse_in(&view, &project, &env, "scan staged files")?;
            let vault = match open_vault(&project, &env, &key, &verified, Use::Read) {
                Ok(vault) => vault,
                Err(e) if matches!(e.downcast_ref(), Some(bitfort_core::Error::NotARecipient)) => {
                    not_recipient.push(env);
                    continue;
                }
                Err(e) => {
                    return Err(e.context(format!(
                        "the '{env}' vault did not open; refusing to scan staged files"
                    )))
                }
            };
            // `scan` prints the whole ignore list on its own, so only the short keys matter here.
            for key in matcher.add_vault(&env, &vault, &ignore).short {
                short.entry(key).or_default().push(env.clone());
            }
            checked.push(env);
        }
        if checked.is_empty() {
            return Err(Failure::hinted(
                "this identity cannot open any environment's vault\nThere are no values to look \
                 for. A maintainer adds you with the invite that keygen prints.",
                "bitfort keygen",
            ));
        }
    }

    // One file's content at a time: only the findings are kept. With no value long enough to
    // match there is nothing to read the files for.
    let mut findings = Vec::new();
    if !matcher.is_empty() {
        staged.read(|path, content| {
            findings.extend(
                matcher
                    .find(content)
                    .into_iter()
                    .map(|hit| (path.to_vec(), hit)),
            )
        })?;
    }
    let code = i32::from(!findings.is_empty());

    if ui.json() {
        let found: Vec<_> = findings
            .iter()
            .map(|(path, hit)| {
                json!({ "path": json_path(path), "line": hit.line, "key": hit.key, "environments": hit.envs })
            })
            .collect();
        let short: Vec<_> = short
            .iter()
            .map(|(key, envs)| json!({ "key": key, "environments": envs }))
            .collect();
        ui.emit_json(&json!({
            "files": staged.len(),
            "findings": found,
            "environments": checked,
            "not_recipient": not_recipient,
            "no_files": no_files,
            "short_keys": short,
            "ignored_keys": ignore,
        }))?;
        return Ok(code);
    }

    if staged.is_empty() {
        ui.status(Level::Ok, "scan", "nothing staged")?;
        return Ok(0);
    }
    if findings.is_empty() {
        ui.status(
            Level::Ok,
            "scan",
            &format!("no vault value in {} staged file(s)", staged.len()),
        )?;
    } else {
        ui.status(
            Level::Fail,
            "scan",
            &format!("{} vault value(s) in staged files", findings.len()),
        )?;
        // A path from git can hold control characters, so the terminal gets it escaped.
        let rows: Vec<(String, &scan::Hit)> = findings
            .iter()
            .map(|(path, hit)| (format!("{}:{}", dotenv::escaped(path), hit.line), hit))
            .collect();
        let width = rows
            .iter()
            .map(|(place, _)| place.chars().count())
            .max()
            .unwrap_or(0)
            + 2;
        for (place, hit) in &rows {
            ui.line(&format!(
                "      {place}{}{} {}",
                pad(place, width),
                ui.bold(hit.key),
                ui.dim(&format!("({})", hit.envs.join(", ")))
            ))?;
        }
    }
    ui.status(Level::Info, "checked", &checked.join(", "))?;
    if !not_recipient.is_empty() {
        ui.status(
            Level::Info,
            "skipped",
            &format!("{}: not a recipient", not_recipient.join(", ")),
        )?;
    }
    if !no_files.is_empty() {
        ui.status(
            Level::Info,
            "skipped",
            &format!("{}: listed in config.toml, no files", no_files.join(", ")),
        )?;
    }
    // `scan-ignore` is a tracked file, so whoever edits it decides what is not looked for.
    // Every scan says what it holds.
    if !ignore.is_empty() {
        let keys: Vec<&str> = ignore.iter().map(String::as_str).collect();
        ui.status(
            Level::Info,
            "ignored",
            &format!("{}: listed in .bitfort/scan-ignore", keys.join(", ")),
        )?;
    }
    if !short.is_empty() {
        let keys: Vec<String> = short
            .iter()
            .map(|(key, envs)| format!("{key} ({})", envs.join(", ")))
            .collect();
        ui.status(
            Level::Info,
            "skipped",
            &format!(
                "{}: shorter than {} bytes",
                keys.join(", "),
                scan::MIN_VALUE_LEN
            ),
        )?;
    }
    if code != 0 {
        ui.hint(
            "remove each value from its file and stage the file again; list a key that holds \
             no secret in .bitfort/scan-ignore",
        )?;
    }
    Ok(code)
}

/// The comment line every hook `hook install` writes starts with, so a later run can tell its
/// own older hook from somebody else's.
const HOOK_MARKER: &str = "# Written by `bitfort hook install`";

/// `bitfort hook install`: write a pre-commit hook that runs `bitfort scan --staged`. It never
/// edits a hook it did not write: where one exists, it prints the line to add to it.
pub fn hook_install(ui: &Ui, start: Option<&Path>) -> Result<()> {
    let project = discover(start)?;
    // Git runs a hook from the work-tree root, so a project below it is named with `--dir`.
    let mut args = " scan --staged".to_string();
    // The same for a person to paste, in any shell: the hook itself runs with sh.
    let mut command = "bitfort scan --staged".to_string();
    let dir = project.dir_in_work_tree()?;
    if !dir.is_empty() {
        args.push_str(" --dir ");
        dotenv::shell_quote(&mut args, &dir);
        command.push_str(" --dir ");
        command.push_str(&dotenv::shell_word(dir.as_ref()).unwrap_or_else(|| "'<DIR>'".into()));
    }
    // The hook runs the binary that installed it while that binary is there: an older bitfort
    // earlier on PATH, with no `scan`, would refuse every commit, and a git GUI started from the
    // macOS Dock often has no Homebrew directory on PATH. A Homebrew upgrade keeps
    // /opt/homebrew/bin/bitfort on macOS, but on Linux the path is the versioned one that an
    // upgrade removes, so a path that is gone falls back to PATH. Only an absolute entry counts:
    // git runs the hook at the top of the work tree, where a relative entry is a folder of the
    // repository ([`search_path`]). With neither, the hook still refuses the commit.
    let exe = std::env::current_exe().context("cannot find the path of this bitfort binary")?;
    let mut installed = String::new();
    dotenv::shell_quote(
        &mut installed,
        exe.to_str()
            .context("the path of this bitfort binary is not UTF-8")?,
    );
    let script = format!(
        "#!/bin/sh\n{HOOK_MARKER}: refuse a commit whose staged files hold a vault value.\n\
         if [ -x {installed} ]; then\n  exec {installed}{args}\nfi\n\
         # A relative PATH entry is a folder of this repository: only absolute ones count.\n\
         IFS=:\nset -f\nfor dir in $PATH; do\n  case $dir in\n    \
         /*) [ -f \"$dir/bitfort\" ] && [ -x \"$dir/bitfort\" ] && exec \"$dir/bitfort\"{args} ;;\n  \
         esac\ndone\n\
         echo \"bitfort is not at \"{installed}\", and in no absolute PATH entry; install it, \
         or run 'bitfort hook install' again\" >&2\nexit 1\n"
    );
    let elsewhere = match project.install_pre_commit_hook(&script, HOOK_MARKER)? {
        HookInstall::Installed(path) => {
            ui.status(Level::Ok, "hook", &format!("installed {}", path.display()))?;
            ui.hint("each commit now runs `bitfort scan --staged`")?;
            return Ok(());
        }
        HookInstall::AlreadyInstalled(path) => {
            ui.status(
                Level::Ok,
                "hook",
                &format!("already installed at {}", path.display()),
            )?;
            return Ok(());
        }
        HookInstall::Outdated(path) => {
            // The project by its absolute path, so the hint works from any directory.
            let hook = dotenv::shell_word(path.as_os_str());
            let dir = dotenv::shell_word(project.root().as_os_str());
            return Err(Failure::hinted(
                format!(
                    "the pre-commit hook at {} was written by an earlier `bitfort hook install`, \
                     with another script\nIt is left as it is, in case it was edited. Delete it, \
                     then run this again.",
                    path.display()
                ),
                format!(
                    "rm {} && bitfort --dir {} hook install",
                    hook.as_deref().unwrap_or("'<HOOK>'"),
                    dir.as_deref().unwrap_or("'<DIR>'")
                ),
            ));
        }
        HookInstall::Occupied(path) => format!(
            "a pre-commit hook already exists at {}\nbitfort does not edit a hook it did not \
             write. Add the line below to it.",
            path.display()
        ),
        HookInstall::HooksPathSet(dir) => format!(
            "core.hooksPath is set to {dir}, so git runs no hook from .git/hooks\nA hook \
             manager such as husky usually sets it. Add the line below to its pre-commit hook."
        ),
    };
    Err(Failure::hinted(elsewhere, command))
}

/// `bitfort env add <name>`: create a new environment - its own signed v1 roster and
/// empty vault - rooted at the same trust anchor (docs/SPEC.md §4.1, §5.1). Because a
/// new env's v1 must be self-signed by the pinned anchor, only the anchor holder can
/// create one.
pub fn env_add(ui: &Ui, start: Option<&Path>, name: &str) -> Result<()> {
    let project = discover(start)?;
    let config = project.load_config()?;
    // Validate before any file I/O; `add_env` re-checks as the authoritative core guard.
    config.check_env_addable(name)?;
    // The config list is not the truth. A merge that drops an `environments` entry leaves the
    // roster, chain, and vault on disk, and writing a fresh v1 over them destroys the
    // environment: its members lose access and every later command refuses the downgrade.
    if project.environment_exists(name) {
        bail!(
            "'{name}' already has files under {}\nIt is missing from config.toml - restore \
             the entry rather than re-creating the environment.",
            project.env_dir(name).display()
        );
    }
    // Every existing roster verifies before anything is written, as on every other write path
    // (docs/SPEC.md §5.5). The holder's display name is read from them, and a write into a
    // tampered project would otherwise pass without a word.
    let verified = every_environment(&project, &config)?
        .iter()
        .map(|env| verify_or_refuse(&project, env, &format!("create '{name}'")))
        .collect::<Result<Vec<_>>>()?;

    let identity = load_identity()?;
    // v1 verification requires a maintainer whose anchor equals the pinned anchor (§5.1); only
    // that identity can produce a verifiable roster for a fresh environment. The format is that of
    // `config.toml`: `rotate --upgrade` alone moves a project to another one.
    let dual = is_dual_anchor(&config.trust_anchor_fingerprint);
    let anchor = if dual {
        identity.dual_anchor()
    } else {
        identity.anchor()
    };
    // `config.toml` can have the short form, and a verified roster gives the whole anchor.
    if !anchors_agree(&anchor, &config.trust_anchor_fingerprint)
        || verified.iter().any(|v| v.anchor != anchor)
    {
        bail!(
            "only the trust-anchor holder can create a new environment\n  your anchor:   {anchor}\n  pinned anchor: {}",
            config.trust_anchor_fingerprint
        );
    }

    // Reuse the holder's existing display name so it stays consistent across environments.
    let holder_name =
        anchor_member_name(&verified, &identity).unwrap_or_else(|| resolve_name(None));
    // This name becomes the sole member of a fresh signed roster, so the same rule applies as
    // for an invite. A name reused from an older environment can predate the rule, so the
    // message says where it came from: the repair is in that roster, not in this command.
    bitfort_core::roster::validate_member_name(&holder_name).map_err(|e| {
        anyhow!(
            "{e}\nthe name comes from an existing environment's roster, or from $USER; correct \
             it there, then create the environment"
        )
    })?;
    let kind = anchor_member_kind(&verified, &identity);
    let mut roster = Roster::new_v1(
        config.project_id.clone(),
        name,
        vec![Member {
            name: holder_name.clone(),
            enc_pubkey: identity.enc_pubkey(),
            sign_pubkey: identity.sign_pubkey(),
            pq_pubkey: dual.then(|| Some(identity.pq_pubkey())),
            role: Role::Maintainer,
            kind: Some(kind.clone()),
            added_by: holder_name.clone(),
            added_at: clock::now_rfc3339(),
        }],
    );
    roster.sign(&identity, &holder_name)?;

    // Write the env's files first, then record it in config: an orphan env dir is inert
    // (resolve_env rejects anything not in config), but a config entry with no files would
    // break every command that touches the env.
    project.create_environment(name, &roster, &identity)?;
    let widened = project.update_config(|config| {
        config.add_env(name)?;
        Ok(config.widen_anchor(&anchor))
    })?;

    ui.done(
        "created",
        &format!(
            "environment '{name}' · maintainer {}",
            name_and_kind(&holder_name, &kind)
        ),
        &format!("Created environment '{name}' with maintainer {holder_name}, marked as {kind}."),
    )?;
    if kind != Kind::PERSON {
        advise_mark(ui, &project, name, &holder_name)?;
    }
    if widened {
        report_widened_anchor(ui, &anchor)?;
    }
    warn_one_signature(&project, &config, &verified);
    let add = suggested(&project, name, "member add <invite>");
    ui.advise(
        &format!("add members to it:  {add}"),
        &format!("Add members to it with `{add}`."),
    )
}

/// `bitfort env list`: show every environment with its verification status (read path).
/// Terminal: a table with a default marker and colored status. Piped: the stable
/// `{env}{marker}  {status}` line per environment, the marker for the default one or for one that
/// `config.toml` does not list.
pub fn env_list(ui: &Ui, start: Option<&Path>) -> Result<()> {
    const NAME_W: usize = 16;
    const ROSTER_W: usize = 8;

    let project = discover(start)?;
    let config = project.load_config()?;
    let all = every_environment(&project, &config)?;
    let view = project.view(&all);

    if ui.json() {
        let envs: Vec<_> = all
            .iter()
            .map(|env| {
                let mut o = json!({
                    "name": env,
                    "default": *env == config.default_env,
                    "listed": config.has_env(env),
                });
                let verified = project.verify_roster_in(&view, env);
                merge_roster_json(&mut o, verified.as_ref());
                if let Ok(v) = &verified {
                    o["rollback_enforced"] = json!(v.guard.is_enforced());
                }
                o
            })
            .collect();
        ui.emit_json(&json!({ "environments": envs }))?;
        return Ok(());
    }

    if !ui.interactive() {
        for env in &all {
            let marker = if *env == config.default_env {
                " (default)".to_string()
            } else if !config.has_env(env) {
                format!(" ({NOT_IN_CONFIG})")
            } else {
                String::new()
            };
            let status = match project.verify_roster_in(&view, env) {
                Ok(v) => format!("verified, {} member(s)", v.roster.members.len()),
                Err(e) => format!("FAILED: {e}"),
            };
            outln!("{env}{marker}  {status}")?;
        }
        return Ok(());
    }

    ui.line(&ui.bold("ENVIRONMENTS"))?;
    ui.blank()?;
    ui.line(&ui.dim(&format!(
        "  {:<nw$} {:<rw$} STATUS",
        "NAME",
        "ROSTER",
        nw = NAME_W,
        rw = ROSTER_W
    )))?;
    for env in &all {
        let default = *env == config.default_env;
        let name_plain = if default {
            format!("{env} *")
        } else {
            env.clone()
        };
        let name = if default {
            format!("{env} {}", ui.dim("*"))
        } else {
            env.clone()
        };
        let (mut level, roster_col, mut status) = match project.verify_roster_in(&view, env) {
            Ok(v) => (
                Level::Ok,
                format!("v{}", v.roster.roster_version),
                format!("verified · {}", count(v.roster.members.len(), "member")),
            ),
            Err(e) => (Level::Fail, "-".to_string(), format!("unverified: {e}")),
        };
        if !config.has_env(env) {
            status = format!("{NOT_IN_CONFIG} · {status}");
            if matches!(level, Level::Ok) {
                level = Level::Warn;
            }
        }
        ui.line(&format!(
            "  {name}{} {roster_col}{} {} {status}",
            pad(&name_plain, NAME_W),
            pad(&roster_col, ROSTER_W),
            ui.mark(level),
        ))?;
    }
    Ok(())
}

/// What the maintainer who runs `member add` says of the member, and the invite does not decide.
pub struct SaidOfMember {
    pub maintainer: bool,
    pub name: Option<String>,
    pub kind: Option<MemberKind>,
}

/// `bitfort member add <invite>`: a maintainer adds the identity from an invite blob to
/// the target env, bumps + re-signs the roster, and re-encrypts the vault so the new
/// member becomes a recipient (docs/SPEC.md §5.2). Write path.
pub fn member_add(
    ui: &Ui,
    start: Option<&Path>,
    env: Option<&str>,
    invite_blob: &str,
    said: SaidOfMember,
    yes: bool,
) -> Result<()> {
    let SaidOfMember {
        maintainer,
        name: name_override,
        kind,
    } = said;
    let opened = open(start, env)?;
    let (identity, verified) = authorize_maintainer(&opened, "change membership")?;

    // `-` reads it from a pipe. A command line of 2,754 characters is hard to copy whole.
    let invite_blob = match invite_blob {
        "-" if ui.stdin_is_terminal() => {
            let role = if maintainer { " --maintainer" } else { "" };
            let name = name_override.map_or_else(String::new, |name| {
                let word = dotenv::shell_word(name.as_ref());
                // With `=`, because a name can start with `-`.
                format!(" --name={}", word.as_deref().unwrap_or("'<NAME>'"))
            });
            let kind =
                kind.map_or_else(String::new, |kind| format!(" --kind {}", Kind::from(kind)));
            return Err(Failure::hinted(
                "`-` reads the invite from a pipe, and standard input is a terminal",
                suggested(
                    &opened.project,
                    &opened.env,
                    &format!("member add -{role}{name}{kind} < <FILE>"),
                ),
            ));
        }
        "-" => {
            use std::io::Read as _;
            let mut blob = String::new();
            std::io::stdin()
                .take(FILE_LIMIT)
                .read_to_string(&mut blob)
                .context("cannot read the invite from standard input")?;
            blob
        }
        blob => blob.to_string(),
    };
    let mut invite = Invite::decode(&invite_blob)?;
    let present = verified
        .roster
        .members
        .iter()
        .find(|m| m.sign_pubkey == invite.sign_pubkey && m.enc_pubkey == invite.enc_pubkey);
    if let Some(member) = present.filter(|_| verified.roster.has_two_signatures()) {
        invite.validate_keys()?;
        if maintainer || name_override.is_some() || kind.is_some() {
            bail!(
                "'{}' is a member of '{}' already, so this invite can only add their post-quantum \
                 key\nRun it without `--name`, `--kind` and `--maintainer`.",
                bitfort_core::roster::display_name(&member.name),
                opened.env
            );
        }
        return add_post_quantum_key(ui, &opened, &identity, &verified, member, &invite, yes);
    }
    // Untrusted input, pasted from a chat message. Reject malformed key material now, before
    // any file is written, so a bad key cannot leave the roster one version ahead of the vault.
    invite.validate_keys()?;
    // `Invite::decode` already checked the name inside the blob; `admit` checks the override,
    // which reaches the signed roster by the same path.
    if let Some(name) = name_override {
        invite.name = name;
    }
    invite.name = invite.name.trim().to_string();
    // Nothing signs the invite, so its kind is a proposal, as its name is.
    let kind = match (kind, invite.kind) {
        (Some(kind), _) => kind.into(),
        (None, None) => Kind::UNKNOWN,
        (None, Some(kind))
            if MemberKind::value_variants()
                .iter()
                .any(|k| Kind::from(*k) == kind) =>
        {
            kind
        }
        (None, Some(kind)) => bail!(
            "the invite says that its key is held by `{kind}`, and this command signs only \
             `person`, `agent` or `service`\nSay what holds the key with `--kind`."
        ),
    };
    invite.kind = Some(kind.clone());
    let role = if maintainer {
        Role::Maintainer
    } else {
        Role::Member
    };
    let version = admit(&opened, &identity, &verified, &invite, role)?;

    let role = if maintainer { "maintainer" } else { "member" };
    let (name, env) = (&invite.name, &opened.env);
    ui.done(
        "added",
        &format!(
            "{} to '{env}' as a {role} · roster v{version}",
            name_and_kind(name, &kind)
        ),
        &format!("Added {name} as {role} to '{env}' (roster v{version}), marked as {kind}."),
    )?;
    if kind == Kind::UNKNOWN {
        advise_mark(ui, &opened.project, env, name)?;
    }
    if verified.roster.has_two_signatures() && invite.pq_pubkey.is_none() {
        let what = "this invite is from bitfort 0.6 or older and has no post-quantum key, so the \
                    member can read and not write - ask for a new one from `bitfort keygen` of 0.7, \
                    and run `member add` with it";
        ui.advise(what, &format!("Note: {what}."))?;
    }
    advise_commit(ui)
}

/// The part of `member add` for an invite of `member`, whose entry has the same two other keys: sign
/// a roster that differs in their post-quantum key (docs/SPEC.md §5.2). Nothing signs an invite, so
/// a person compares the fingerprint first.
fn add_post_quantum_key(
    ui: &Ui,
    opened: &Opened,
    identity: &Identity,
    verified: &Verified,
    member: &Member,
    invite: &Invite,
    yes: bool,
) -> Result<()> {
    let env = opened.env.as_str();
    let name = bitfort_core::roster::display_name(&member.name);
    let Some(key) = &invite.pq_pubkey else {
        bail!(
            "'{name}' is a member of '{env}' already, and this invite has no post-quantum key to add\n\
             They run `bitfort keygen` of 0.7 or later and send the new invite."
        );
    };
    match member.pq_pubkey() {
        Some(own) if own == key => bail!("that identity is already a member of '{env}'"),
        Some(_) => bail!(
            "'{name}' has another post-quantum key in '{env}' already\nThe key comes from the signing \
             key, so a different one is not theirs. Do not add it, and ask them for a new invite in \
             another way."
        ),
        None => {}
    }
    refuse_a_taken_pq_key(&verified.roster, key)?;
    let mut next = verified.roster.amend()?;
    let entry = next
        .members
        .iter_mut()
        .find(|m| m.sign_pubkey == member.sign_pubkey)
        .context("the member left the roster")?;
    entry.pq_pubkey = Some(Some(key.clone()));
    let question = format!(
        "Add the post-quantum key of '{name}' in '{env}'? Their `bitfort keygen` must show the \
         fingerprint {}",
        entry.fingerprint()
    );
    let again = suggested(&opened.project, env, "member add <invite> --yes");
    if !ui.confirm(&question, yes, &again)? {
        ui.line(&ui.dim("aborted."))?;
        return Ok(());
    }
    let signer =
        bitfort_core::roster::display_name(&acting_member_name(&verified.roster, identity));
    next.sign(identity, &signer)?;
    reencrypt_to_new_roster(&opened.project, env, identity, verified, &next)?;
    let version = next.roster_version;
    ui.done(
        "added",
        &format!("post-quantum key of {name} in '{env}' · roster v{version}"),
        &format!("Added the post-quantum key of {name} in '{env}' (roster v{version})."),
    )?;
    advise_commit(ui)
}

/// `bitfort member add --agent <name>`: mint an identity for an AI agent, add it to the target
/// environment as a plain member, and print what the agent's launcher needs (docs/SPEC.md
/// §7.2). The agent holds a key to this environment only, and `member rm <name>` revokes it
/// like any other member. Write path.
///
/// By default only `BITFORT_IDENTITY` is printed, and the signing key is dropped before it, so
/// the agent reads and no one can write a vault as it. `read_write` prints the signing key too.
///
/// What is printed is the only copy of the key, so the guard of `identity new` applies: no
/// terminal without `--force`. The guard runs before the key exists and before the roster
/// changes, so a refused run leaves nothing behind.
pub fn member_add_agent(
    ui: &Ui,
    start: Option<&Path>,
    env: Option<&str>,
    name: &str,
    read_write: bool,
    force: bool,
) -> Result<()> {
    let opened = open(start, env)?;
    let (identity, verified) = authorize_maintainer(&opened, "change membership")?;
    let env = opened.env.as_str();
    let name = name.trim();
    let mut quoted = String::new();
    dotenv::shell_quote(&mut quoted, name);

    if ui.stdout_is_terminal() && !force {
        let add = suggested(
            &opened.project,
            env,
            // With `=`, or a name that starts with `-` is read as a flag.
            &format!("member add --agent={quoted}"),
        );
        let redirect = if ui.json() {
            format!("(umask 077; {add} --json > ~/agent.json)")
        } else {
            format!("(umask 077; {add} > ~/agent.key)")
        };
        return Err(terminal_refusal(&redirect));
    }

    // Deliberately not `keystore::store_identity`: this identity belongs to the agent.
    let agent = Identity::generate()?;
    let newcomer = Invite::from_identity(&agent, name, Kind::AGENT);
    let version = admit(&opened, &identity, &verified, &newcomer, Role::Member)?;

    // Without `--read-write`, the signing key is dropped here, before anything is printed.
    let agent = if read_write {
        LocalKey::Full(agent)
    } else {
        LocalKey::ReadOnly(agent.into_decryption_key())
    };
    // `--env` always, not [`suggested`]: the key file keeps this line, and the default can change.
    let revoke = format!("bitfort --env {env} {}", member_command("rm", name, ""));
    print_agent_identity(ui, &agent, name, env, version, &revoke).with_context(|| {
        format!(
            "agent '{name}' is now a member of '{env}', but its key was not printed\nremove \
             it with: {revoke}"
        )
    })?;
    // To stderr, so that none of it lands in the key file that stdout is redirected to.
    eprintln!("Added agent {name} as member to '{env}' (roster v{version}).");
    eprintln!("Commit the change and open a PR so reviewers see the signed roster bump.");
    eprintln!(
        "warning: this printed a private identity; put it in the agent's secret store and \
         delete any file you wrote it to"
    );
    Ok(())
}

/// The output of `member add --agent`: an identity file, which a read-only agent's lacks
/// `BITFORT_SIGN_IDENTITY`, or one JSON object under `--json`, whose `read_only` says which.
fn print_agent_identity(
    ui: &Ui,
    agent: &LocalKey,
    name: &str,
    env: &str,
    version: u64,
    revoke: &str,
) -> Result<()> {
    let enc = agent.as_ref().enc_secret();
    let sign = match agent {
        LocalKey::Full(identity) => Some(identity.sign_secret()),
        LocalKey::ReadOnly(_) => None,
    };
    if ui.json() {
        let mut out = json!({
            (keystore::ENV_ENC): enc.as_str(),
            "name": name,
            "env": env,
            "roster_version": version,
            "read_only": sign.is_none(),
        });
        if let Some(sign) = &sign {
            out[keystore::ENV_SIGN] = json!(sign.as_str());
        }
        return ui.emit_json(&out);
    }
    let access = if sign.is_some() {
        "reads and writes"
    } else {
        "reads only"
    };
    // The identity-file parser skips `#` lines, so `> agent.key` needs no editing.
    ui.line(&format!(
        "# bitfort agent '{name}', a member of '{env}' (roster v{version}); this key {access}"
    ))?;
    ui.line(&format!("# Revoke it with: {revoke}"))?;
    ui.line(&format!("{}={}", keystore::ENV_ENC, enc.as_str()))?;
    if let Some(sign) = &sign {
        ui.line(&format!("{}={}", keystore::ENV_SIGN, sign.as_str()))?;
    }
    Ok(())
}

/// The part of `member add` that both of its forms share: refuse a newcomer that would make the
/// roster ambiguous, sign the next roster version with `identity`, and re-encrypt the vault to
/// it. Returns that version.
fn admit(
    opened: &Opened,
    identity: &Identity,
    verified: &Verified,
    newcomer: &Invite,
    role: Role,
) -> Result<u64> {
    let env = opened.env.as_str();
    let current = &verified.roster;
    let name = &newcomer.name;
    bitfort_core::roster::validate_member_name(name)?;
    // Reject a member that would collide on identity (same signing key) or on name (which
    // `member rm` addresses by), either of which makes the roster ambiguous.
    if current
        .member_by_sign_pubkey(&newcomer.sign_pubkey)
        .is_some()
    {
        bail!("that identity is already a member of '{env}'");
    }
    // Case-insensitively: `member rm` takes a name, and two members whose names differ only
    // in case read as one row to whoever runs it, so the wrong seat can be revoked.
    if let Some(existing) = current
        .members
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case(name))
    {
        bail!(
            "a member named '{}' already exists in '{env}'; choose another name (--name for an \
             invite, the --agent value for an agent)",
            bitfort_core::roster::display_name(&existing.name)
        );
    }
    // And on the *encryption* key. Only the signing key was checked, so one decryption key
    // could hold two seats under different names - and `member rm` of one seat then left the
    // vault readable by the other, silently failing to revoke.
    if let Some(existing) = current.member_by_enc_pubkey(&newcomer.enc_pubkey) {
        bail!(
            "that encryption key is already in '{env}' as '{}'\nAdding it twice would make \
             `member rm` unable to revoke it.",
            bitfort_core::roster::display_name(&existing.name)
        );
    }

    if let Some(key) = &newcomer.pq_pubkey {
        refuse_a_taken_pq_key(current, key)?;
    }

    // Sanitized, not validated: the acting name comes from the roster on disk, which an older
    // build may have written before the rule existed. Refusing it would leave that team unable
    // to change membership at all, while copying it raw would carry a forged row into the new
    // signed roster.
    let signer_name = bitfort_core::roster::display_name(&acting_member_name(current, identity));
    let mut next = current.amend()?;
    next.members.push(Member {
        name: name.clone(),
        enc_pubkey: newcomer.enc_pubkey.clone(),
        sign_pubkey: newcomer.sign_pubkey.clone(),
        pq_pubkey: next
            .has_two_signatures()
            .then(|| newcomer.pq_pubkey.clone()),
        role,
        kind: newcomer.kind.clone(),
        added_by: signer_name.clone(),
        added_at: clock::now_rfc3339(),
    });
    next.sign(identity, &signer_name)?;

    reencrypt_to_new_roster(&opened.project, env, identity, verified, &next)?;
    Ok(next.roster_version)
}

/// Refuse the post-quantum key of an invite when a member of `roster` has it: no command accepts a
/// roster that holds one twice, and nothing repairs it after a commit.
fn refuse_a_taken_pq_key(roster: &Roster, key: &str) -> Result<()> {
    if let Some(owner) = roster.member_by_pq_pubkey(key) {
        let owner = bitfort_core::roster::display_name(&owner.name);
        bail!(
            "that post-quantum key is already in '{}' as '{owner}'\nThe key comes from the signing \
             key, so either this invite is wrong or the entry of '{owner}' is. Ask both people for \
             the fingerprint that their `bitfort keygen` shows, and compare the one of '{owner}' with \
             `bitfort member list`. If that entry is wrong, remove it with `bitfort member rm`.",
            roster.env,
        );
    }
    Ok(())
}

/// The `member` command with the words `verb` for `name`, with `flags`, for a hint. It has to be
/// runnable: a name can hold spaces and characters that the shell acts on, or start as a flag does.
/// A sanitized name does not match the roster entry, so for one that the name rule refuses, a
/// placeholder takes its place.
fn member_command(verb: &str, name: &str, flags: &str) -> String {
    let word = dotenv::shell_word(name.as_ref())
        .filter(|_| bitfort_core::roster::validate_member_name(name).is_ok());
    match word {
        Some(word) if name.starts_with('-') => format!("member {verb}{flags} -- {word}"),
        Some(word) => format!("member {verb} {word}{flags}"),
        None => format!("member {verb} <name>{flags}"),
    }
}

/// How to correct the kind that a command signed for `name` with nobody saying it.
fn advise_mark(ui: &Ui, project: &bitfort_core::Project, env: &str, name: &str) -> Result<()> {
    let mark = suggested(project, env, &member_command("mark <kind>", name, ""));
    ui.advise(
        &format!("to say what holds the key:  {mark}"),
        &format!("If that is not what holds the key, run `{mark}`."),
    )
}

/// What is left to do after a change of the members.
fn advise_commit(ui: &Ui) -> Result<()> {
    ui.advise(
        "commit the change and open a pull request, so others see the new roster",
        "Commit the change and open a PR so reviewers see the signed roster bump.",
    )
}

/// The error of a command that names a member the roster does not hold.
fn no_member(current: &Roster, name: &str, env: &str) -> anyhow::Error {
    let shown = bitfort_core::roster::display_name(name);
    let names = current
        .members
        .iter()
        .map(|m| m.name.as_str())
        .filter(|n| bitfort_core::roster::validate_member_name(n).is_ok());
    not_found(format!("no member named '{shown}' in '{env}'"), name, names)
}

/// `bitfort member mark <kind> <name>...`: a maintainer says what holds the key of each member
/// named, in one new roster version, and the vault is re-encrypted as for each roster change
/// (docs/SPEC.md §5.4). Write path.
pub fn member_mark(
    ui: &Ui,
    start: Option<&Path>,
    env: Option<&str>,
    kind: MemberKind,
    names: &[String],
) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env) = (&opened.project, opened.env.as_str());
    let (identity, verified) = authorize_maintainer(&opened, "change membership")?;
    let current = &verified.roster;
    let kind = Kind::from(kind);

    if let Some(name) = names
        .iter()
        .find(|name| !current.members.iter().any(|m| m.name == **name))
    {
        return Err(no_member(current, name, env));
    }
    // Before the kinds are compared: an interrupted change can leave a roster that has them
    // already, beside a vault that no command reads.
    let vault = open_vault(project, env, &identity, &verified, Use::Rewrite)?;

    let signer_name = bitfort_core::roster::display_name(&acting_member_name(current, &identity));
    let mut next = current.amend()?;
    let mut marked = Vec::new();
    for member in &mut next.members {
        if names.contains(&member.name) && member.kind() != kind {
            member.kind = Some(kind.clone());
            marked.push(bitfort_core::roster::display_name(&member.name));
        }
    }
    if marked.is_empty() {
        return ui.done(
            "unchanged",
            &format!("marked as {kind} in '{env}' already"),
            &format!("Nothing to change: marked as {kind} in '{env}' already."),
        );
    }
    next.sign(&identity, &signer_name)?;
    project.commit_amendment(env, &verified, &next, &vault, &identity)?;

    let (marked, version) = (marked.join(", "), next.roster_version);
    ui.done(
        "marked",
        &format!("{marked} as {kind} in '{env}' · roster v{version}"),
        &format!("Marked {marked} as {kind} in '{env}' (roster v{version})."),
    )?;
    advise_commit(ui)
}

/// `bitfort member rm <name>`: a maintainer removes a member, bumps + re-signs the
/// roster, and re-encrypts so the removed key is no longer a recipient. Write path.
pub fn member_rm(
    ui: &Ui,
    start: Option<&Path>,
    env: Option<&str>,
    name: &str,
    yes: bool,
) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env) = (&opened.project, opened.env.as_str());
    let hint = |command: &str| suggested(project, env, command);

    let (identity, verified) = authorize_maintainer(&opened, "change membership")?;
    let current = &verified.roster;

    // Every message below echoes the argument, and a name typed here, or copied out of an
    // older roster, can carry an escape sequence. The lookup still compares the raw bytes.
    let shown = bitfort_core::roster::display_name(name);
    let target = current
        .members
        .iter()
        .find(|m| m.name == name)
        .ok_or_else(|| no_member(current, name, env))?;
    // Refuse to strip the last maintainer: a roster with none can never authorize a
    // successor and permanently bricks the chain (docs/SPEC.md §5.4). `verify` enforces
    // this too, but failing here gives a clearer message before any write.
    if target.role == Role::Maintainer && current.maintainers().count() == 1 {
        // Not "promote another": there is no command that changes an existing member's role,
        // so that advice was a dead end. A second maintainer can only arrive as a new member.
        bail!(
            "'{shown}' is the only maintainer of '{env}'; add a second one first with \
             `{}`, then remove this one",
            hint("member add <invite> --maintainer")
        );
    }
    // Removing yourself cannot work: the re-encrypted vault must be signed by a member of the
    // roster it is written for, and after this change you are not one. Revocation is someone
    // else's action anyway - a departing member should not be the last writer of the vault.
    if target.sign_pubkey == identity.sign_pubkey() {
        bail!(
            "'{shown}' is your own identity; a member cannot remove themselves from '{env}'.\n\
             Ask another maintainer to run this, so the re-encrypted vault is signed by \
             someone who stays."
        );
    }

    let try_cmd = hint(&member_command("rm", name, " --yes"));
    if !ui.confirm(
        &format!("Remove member '{shown}' from '{env}' and re-encrypt without their key?"),
        yes,
        &try_cmd,
    )? {
        ui.line(&ui.dim("aborted."))?;
        return Ok(());
    }

    // Sanitized for the same reason as in `member_add`: an older roster's name must not travel
    // into the roster this command signs.
    let signer_name = bitfort_core::roster::display_name(&acting_member_name(current, &identity));
    let mut next = current.amend()?;
    next.members.retain(|m| m.name != name);
    next.sign(&identity, &signer_name)?;

    reencrypt_to_new_roster(project, env, &identity, &verified, &next)?;

    let version = next.roster_version;
    ui.done(
        "removed",
        &format!("{shown} from '{env}' · roster v{version}"),
        &format!("Removed {shown} from '{env}' (roster v{version})."),
    )?;
    if ui.interactive() {
        let left = count(next.members.len(), "member");
        ui.status(Level::Ok, "vault", &format!("encrypted again for {left}"))?;
        ui.hint("they can still know the old values: change each credential at its source,")?;
        ui.hint(&format!("then store the new one with `{}`", hint("set")))?;
    } else {
        outln!(
            "The vault is re-encrypted without their key, but they may retain previously seen \
             values - run `{}` and change any secrets you consider compromised.",
            hint("rotate")
        )?;
    }
    report_access_elsewhere(ui, &opened, &identity, target, verified.guard.warning())
}

/// Name each other environment where `removed` can still have access, with the command that
/// removes them there, and each one that could not be checked. The removal is written by now, so
/// neither is a failure. `warned` is the rollback warning that the command printed for its own
/// environment.
///
/// Either key counts as the same member: the encryption key reads the vault, and the signing key
/// signs one. A member with the same name and other keys can be the same person, after a lost key
/// for example, or somebody else, so that has its own words.
fn report_access_elsewhere(
    ui: &Ui,
    opened: &Opened,
    identity: &Identity,
    removed: &Member,
    warned: Option<&str>,
) -> Result<()> {
    let (project, config) = (&opened.project, &opened.config);
    let name = bitfort_core::roster::display_name(&removed.name);
    let mut others = every_environment(project, config).unwrap_or_else(|e| {
        eprintln!("warning: only the environments in config.toml were checked for {name}: {e:#}");
        config.environments.clone()
    });
    others.retain(|other| *other != opened.env);
    let view = project.view(&others);
    for other in &others {
        let run = |command: &str| {
            let command = suggested(project, other, command);
            if config.has_env(other) {
                format!("run `{command}`")
            } else {
                // `--env` refuses a name that is not there.
                format!(
                    "add '{other}' to `environments` in .bitfort/config.toml, then run `{command}`"
                )
            }
        };
        let checked = if project.environment_exists(other) {
            project
                .verify_roster_in(&view, other)
                .map_err(|_| "its roster does not verify")
        } else {
            Err("it has no files")
        };
        let verified = match checked {
            Ok(verified) => verified,
            Err(why) => {
                let fact = format!("'{other}' was not checked for {name}, because {why}");
                let step = format!("to see the reason, {}", run("verify"));
                if ui.interactive() {
                    ui.status(Level::Warn, "access", &fact)?;
                    ui.hint(&step)?;
                } else {
                    eprintln!("warning: {fact}: {step}");
                }
                continue;
            }
        };
        // An older roster put back there can be one without this member.
        if let Some(why) = verified.guard.warning().filter(|why| warned != Some(*why)) {
            eprintln!("warning: in '{other}', {why}");
        }
        for member in &verified.roster.members {
            let same_key = member.enc_pubkey == removed.enc_pubkey
                || member.sign_pubkey == removed.sign_pubkey;
            // Whoever runs this cannot remove themselves there.
            let namesake = member.name.eq_ignore_ascii_case(&removed.name)
                && member.sign_pubkey != identity.sign_pubkey();
            if !same_key && !namesake {
                continue;
            }
            let there = bitfort_core::roster::display_name(&member.name);
            let remove = run(&member_command("rm", &member.name, ""));
            let (fact, step) = if same_key {
                let alias = if member.name == removed.name {
                    String::new()
                } else {
                    format!(" as '{there}'")
                };
                (
                    format!("{name} is still a member of '{other}'{alias}, with the same key"),
                    format!("to remove them there, {remove}"),
                )
            } else {
                (
                    format!("'{other}' has a member named {there} with another key"),
                    format!("if it is the same person, {remove}"),
                )
            };
            if ui.interactive() {
                ui.status(Level::Warn, "access", &fact)?;
                ui.hint(&step)?;
            } else {
                outln!("{fact}: {step}")?;
            }
        }
    }
    Ok(())
}

/// `bitfort member list`: show the target env's verified roster (read path). Terminal: a
/// table with roles colored (maintainer bold, member dim), the local identity marked
/// `(you)`, and the roster version in the title. Piped: the stable
/// `{fingerprint}  {role}  {kind}  {name}` line per member. The name is last because it can hold
/// spaces.
///
/// An unverified roster is refused, not printed with a warning: editing `keys.json` needs
/// no key, so printing it would show a row nobody signed under exit 0.
pub fn member_list(ui: &Ui, start: Option<&Path>, env: Option<&str>) -> Result<()> {
    const NAME_W: usize = 18;
    const ROLE_W: usize = 12;
    const KIND_W: usize = 8;

    let opened = open(start, env)?;
    let env = opened.env.as_str();
    let verified = opened.verified("list members")?;
    let roster = &verified.roster;
    // Mark the local identity, when one is available, without failing the listing if not. Only
    // the two listings that mark it call this, not the piped one: a keyring read can raise a
    // macOS prompt.
    // By encryption key, which a read-only key has too. `admit` refuses a second member with
    // the same one, so it names one row.
    let find_me = || {
        keystore::find_key()
            .ok()
            .flatten()
            .map(|key| key.as_ref().enc_pubkey())
    };

    if ui.json() {
        let me = find_me();
        let members: Vec<_> = roster
            .members
            .iter()
            .map(|m| {
                json!({
                    "name": m.name,
                    "role": format!("{:?}", m.role).to_lowercase(),
                    "kind": m.kind(),
                    "fingerprint": m.fingerprint(),
                    "you": me.as_ref().is_some_and(|k| *k == m.enc_pubkey),
                })
            })
            .collect();
        let mut obj = json!({ "environment": env, "members": members });
        merge_roster_json(&mut obj, Ok(&verified));
        obj["signed_at"] = json!(roster.signed_at);
        obj["signed_by"] = json!(verified.signer().map(|m| &m.name));
        ui.emit_json(&obj)?;
        return Ok(());
    }

    if !ui.interactive() {
        for m in &roster.members {
            // Sanitized at the display boundary: a roster written by an older build can hold a
            // newline, which prints as a row nobody added, or an escape that repaints the
            // terminal. anstream is no help here: it strips escapes off a TTY but never a
            // newline, and `CLICOLOR_FORCE` restores pass-through into a pipe.
            ui.line(&format!(
                "{}  {:<10}  {:<7}  {}",
                m.fingerprint(),
                format!("{:?}", m.role).to_lowercase(),
                m.kind(),
                bitfort_core::roster::display_name(&m.name)
            ))?;
        }
        return Ok(());
    }

    ui.line(&format!(
        "{}   {}  {} {}",
        ui.bold(&format!("ROSTER · {env}")),
        ui.dim(&format!("v{}", roster.roster_version)),
        ui.mark(Level::Ok),
        ui.styled(Level::Ok, "verified")
    ))?;
    ui.blank()?;
    ui.line(&ui.dim(&format!(
        "  {:<nw$} {:<rw$} {:<kw$} KEY FINGERPRINT",
        "NAME",
        "ROLE",
        "KIND",
        nw = NAME_W,
        rw = ROLE_W,
        kw = KIND_W
    )))?;

    let me = find_me();
    for m in &roster.members {
        let is_me = me.as_ref().is_some_and(|k| *k == m.enc_pubkey);
        // The table goes to a real terminal, where nothing strips an escape byte, so the
        // sanitizer is what keeps an older roster's name from repainting the screen.
        let safe = bitfort_core::roster::display_name(&m.name);
        let name_plain = if is_me {
            format!("{safe} (you)")
        } else {
            safe.clone()
        };
        let name = if is_me {
            format!("{safe} {}", ui.dim("(you)"))
        } else {
            safe.clone()
        };
        let role_str = format!("{:?}", m.role).to_lowercase();
        let role = match m.role {
            Role::Maintainer => ui.bold(&role_str),
            Role::Member => ui.dim(&role_str),
        };
        let fp = ui.dim(&m.fingerprint());
        ui.line(&format!(
            "  {name}{} {role}{} {:<KIND_W$} {fp}",
            pad(&name_plain, NAME_W),
            pad(&role_str, ROLE_W),
            m.kind()
        ))?;
    }
    Ok(())
}

/// `bitfort rotate`: re-encrypt the vault to the current roster with fresh `age`
/// ciphertext and stamp `rotated_at` (docs/SPEC.md §8). Write path. It cannot change the
/// secret *values* themselves - that is a human step at each credential's source.
pub fn rotate(ui: &Ui, start: Option<&Path>, env: Option<&str>) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env) = (&opened.project, opened.env.as_str());

    let verified = opened.verified_to_write("rotate")?;
    let identity = load_identity()?;
    // The one command that may read a vault older than the current roster: re-signing it is
    // exactly what this command is for, and it is the documented repair for an interrupted
    // membership change. It warns before it does so.
    let vault = open_vault(project, env, &identity, &verified, Use::Resign)?;

    // The anchor that this writes is the one a person publishes, so every environment has to
    // agree with it first, as for `env add`.
    if opened.config.clone().widen_anchor(&verified.anchor) {
        let mut others = every_environment(project, &opened.config)?;
        others.retain(|other| other != env);
        let view = project.view(&others);
        for other in &others {
            let action = "write the 128-bit anchor";
            let checked = verify_quietly_or_refuse(&view, project, other, action)?;
            refuse_another_anchor(&verified.anchor, other, &checked.anchor)?;
        }
    }

    // Re-encrypting produces a fresh file key and recipient stanzas for the current
    // roster, superseding any prior ciphertext. It also re-signs the payload at the current
    // `roster_version`, which is what re-syncs a vault left behind by an interrupted
    // membership change.
    project.save_vault(env, &vault, &verified, &identity)?;
    let widened = project.update_config(|config| {
        config.rotated_at = Some(clock::now_rfc3339());
        Ok(config.widen_anchor(&verified.anchor))
    })?;

    let members = verified.roster.members.len();
    ui.done(
        "rotated",
        &format!("'{env}' encrypted again for {}", count(members, "member")),
        &format!("Re-encrypted '{env}' vault to the current roster ({members} member(s))."),
    )?;
    if widened {
        report_widened_anchor(ui, &verified.anchor)?;
    }
    // Advice only, so an environment that does not verify is left to the commands that use it.
    let mut others = every_environment(project, &opened.config).unwrap_or_default();
    others.retain(|other| other != env);
    let view = project.view(&others);
    for other in &others {
        if opens_in_old_format(&view, project, other, &identity) {
            let step = old_format_step(project, other);
            ui.advise(&step, &step)?;
        }
    }
    let set = suggested(project, env, "set");
    if !ui.interactive() {
        return outln!(
            "This refreshes the ciphertext only. To invalidate values a departed member saw, \
             change the real credentials at their source, then store the new values with `{set}`."
        );
    }
    ui.hint("the values are the same: to replace one that a former member saw, change it")?;
    ui.hint(&format!(
        "at its source, then store the new one with `{set}`"
    ))
}

/// What `rotate --upgrade` has to do in one environment.
struct Pending {
    env: String,
    verified: Verified,
    vault: Vault,
}

impl Pending {
    /// Whether the command stopped before it wrote the vault: the roster has two signatures.
    fn vault_only(&self) -> bool {
        self.verified.roster.has_two_signatures()
    }
}

/// `bitfort rotate --upgrade`: move every environment to two signatures, Ed25519 and SLH-DSA, and the
/// trust anchor to the person who runs it (docs/SPEC.md §4.6). `config.toml` is written last, so a
/// run that stopped is finished by the next one. Write path.
pub fn rotate_upgrade(ui: &Ui, start: Option<&Path>, env: Option<&str>, yes: bool) -> Result<()> {
    const ACTION: &str = "upgrade the project";
    if env.is_some() {
        bail!("`rotate --upgrade` upgrades every environment at once; run it without `--env`");
    }
    let project = discover(start)?;
    let config = project.load_config()?;
    let envs = every_environment(&project, &config)?;
    let identity = load_identity()?;
    let anchor = identity.dual_anchor();
    let moved = is_dual_anchor(&config.trust_anchor_fingerprint);
    if moved && config.trust_anchor_fingerprint != anchor {
        for env in &envs {
            verify_or_refuse(&project, env, ACTION)?;
        }
        return ui.done(
            "unchanged",
            "the project has two signatures already",
            "Nothing to upgrade: the project has two signatures already.",
        );
    }

    let mut pending: Vec<Pending> = Vec::new();
    let mut older: Option<String> = None;
    let mut unwitnessed = None;
    let mut pinned = false;
    for env in &envs {
        let verified = project.verify_for_upgrade(env).map_err(|e| {
            with_way_out(&project, env, e).context(format!(
                "roster verification failed for '{env}'; refusing to {ACTION}"
            ))
        })?;
        if verified.guard == RollbackGuard::ShallowRepository {
            bail!(
                "this is a shallow clone, which can hide an environment that has to be upgraded \
                 too\nRun `{} fetch --unshallow` first.",
                project.printed_git()
            );
        }
        unwitnessed = unwitnessed.or(verified.guard.warning());
        pinned |= verified.anchor_pinned;
        let own = verified
            .roster
            .member_by_sign_pubkey(&identity.sign_pubkey());
        if own.is_none_or(|m| m.role != Role::Maintainer || m.enc_pubkey != identity.enc_pubkey()) {
            bail!(
                "you are not a maintainer of '{env}', and one maintainer of every environment \
                 upgrades the project\nAsk a maintainer of '{env}' to add you, or a person who is a \
                 maintainer everywhere to run this."
            );
        }
        let vault = if verified.roster.has_two_signatures() {
            let Some(vault) = project.load_half_upgraded_vault(env, &identity, &verified)? else {
                open_vault(&project, env, &identity, &verified, Use::Rewrite)?;
                continue;
            };
            let replaced = project.vault_replaced_by(&verified, &vault, &identity)?;
            check_replay(&project, env, replaced, Use::Read)?;
            vault
        } else {
            let first = older.get_or_insert_with(|| verified.anchor.clone());
            refuse_another_anchor(first, env, &verified.anchor)?;
            let vault = open_vault(&project, env, &identity, &verified, Use::Rewrite)?;
            if vault.has_old_format() {
                bail!("{}", old_format_step(&project, env));
            }
            vault
        };
        pending.push(Pending {
            env: env.clone(),
            verified,
            vault,
        });
    }
    let left = project.environments_left_behind(&anchor)?;
    if moved && pending.is_empty() {
        return ui.done(
            "unchanged",
            "you upgraded the project already",
            "Nothing to upgrade: you upgraded the project already.",
        );
    }
    if let Some(why) = unwitnessed {
        eprintln!("warning: {why}");
    }

    show_what_is_signed(ui, &pending)?;
    let pin = format!("{anchor}/{}", config.project_id);
    let again = suggested(&project, &config.default_env, "rotate --upgrade");
    for (env, commit) in &left {
        let commit = git::short(commit);
        let restore = format!(
            "{} checkout {commit} -- {}",
            project.printed_git(),
            project.printed_path(&project.env_dir(env))
        );
        let sign_again = suggested(&project, env, "rotate");
        confirm_by_name(
            ui,
            env,
            &format!(
                "commit {commit} holds the environment '{env}', which is not in the tree and would \
                 not be upgraded\nIf your team made it, restore it with `{restore}`, add '{env}' to \
                 `environments` in config.toml, run `{sign_again}`, and run this again. Without it, \
                 every clone and every CI job, this clone too, needs \
                 BITFORT_ANCHOR={pin}"
            ),
            &again,
        )?;
    }
    if moved {
        for Pending { env, .. } in pending.iter().filter(|p| !p.vault_only()) {
            confirm_by_name(
                ui,
                env,
                &format!(
                    "the environment '{env}' came into this history after the upgrade\nIf your team \
                     did not make this environment, do not upgrade it, and use a history without the \
                     merge, or set BITFORT_ANCHOR={pin} and remove its folder"
                ),
                &again,
            )?;
        }
    }
    if !ui.confirm(
        "Sign all of this with your key, and become the holder of the trust anchor?",
        yes,
        &format!("{again} --yes"),
    )? {
        ui.line(&ui.dim("aborted."))?;
        return Ok(());
    }

    for p in &pending {
        let Pending {
            env,
            verified,
            vault,
        } = p;
        if p.vault_only() {
            project.save_vault(env, vault, verified, &identity)?;
        } else {
            let signer = acting_member_name(&verified.roster, &identity);
            let mut next = verified.roster.amend_to_two_signatures(&identity)?;
            next.sign(&identity, bitfort_core::roster::display_name(&signer))?;
            project.commit_amendment(env, verified, &next, vault, &identity)?;
        }
        ui.done(
            "upgraded",
            &format!("'{env}'"),
            &format!("Upgraded '{env}' to two signatures."),
        )?;
    }
    project.update_config(|config| {
        config.rotated_at = Some(clock::now_rfc3339());
        config.set_anchor(&anchor);
        Ok(())
    })?;
    // An older pin refuses the result, and so does an environment left behind with no pin: both were
    // said, and the person has to act first.
    if left.is_empty() && !pinned {
        let view = project.view(&envs);
        for env in &envs {
            verify_quietly_or_refuse(&view, &project, env, "report the upgrade as done")?;
        }
    }

    ui.done(
        "anchor",
        &anchor,
        &format!("The trust anchor now names you: {anchor}"),
    )?;
    show_anchor_words(ui, &anchor)?;
    for next in [
        "commit all of .bitfort in one commit",
        "publish the anchor in place of the old one, and set BITFORT_ANCHOR to it in CI when the \
         commit is merged: the old pin is now refused",
        "each other member runs `bitfort keygen` and sends you the invite, and you run `bitfort \
         member add <invite>` in each environment: until then they can read and not write. Add a \
         second maintainer first: if you lose your key before that, nobody can change the project",
    ] {
        ui.advise(next, &format!("Next: {next}."))?;
    }
    if !left.is_empty() {
        let what = format!("set BITFORT_ANCHOR={pin} in every clone and every CI job");
        ui.advise(&what, &format!("Next: {what}."))?;
    }
    Ok(())
}

/// The members of each environment that an upgrade signs, and who wrote its vault last: the person who
/// signs it can find an entry here that the team did not make.
fn show_what_is_signed(ui: &Ui, pending: &[Pending]) -> Result<()> {
    for p in pending {
        ui.header(&format!("'{}'", p.env))?;
        for m in &p.verified.roster.members {
            let role = format!("{:?}", m.role).to_lowercase();
            let name = name_and_kind(&bitfort_core::roster::display_name(&m.name), &m.kind());
            ui.line(&format!("  {name}  {role}  {}", m.fingerprint()))?;
        }
        if let Some(wrote) = p.vault.provenance() {
            ui.line(&format!("  vault {}", signed_by(wrote)))?;
        }
    }
    Ok(())
}

/// Ask for the name of `env`, about which `why` says what is wrong. A script cannot answer, `--yes`
/// included: it would sign an environment that nobody looked at.
fn confirm_by_name(ui: &Ui, env: &str, why: &str, again: &str) -> Result<()> {
    if !ui.can_prompt() {
        return Err(Failure::hinted(
            format!("{why}\nOnly a person at a terminal can go on without that."),
            again,
        ));
    }
    eprintln!("warning: {why}");
    let shown = bitfort_core::roster::display_name(env);
    if !ui.confirm_typed(&format!("Type `{shown}` to go on"), env)? {
        bail!("the name does not match, so nothing changed");
    }
    Ok(())
}

/// Refuse when the roster v1 of the environment `other` was signed with other keys than those that
/// give `anchor`. The 64 bits in `config.toml` agree with both.
fn refuse_another_anchor(anchor: &str, other: &str, others: &str) -> Result<()> {
    if others != anchor {
        bail!(
            "the environments have two trust anchors with the same first 64 bits: {anchor} here, \
             and {others} in '{other}'\nOne of the two is not your team's. Check with the holder \
             of the trust anchor which one is, and restore the other environment from git history."
        );
    }
    Ok(())
}

/// Whether a read with `key` opens the vault of `env` and it still has the format of bitfort 0.3.
fn opens_in_old_format(
    view: &RepoView,
    project: &bitfort_core::Project,
    env: &str,
    key: &Identity,
) -> bool {
    let verified = project.verify_roster_for_vault_in(view, env);
    verified.is_ok_and(|verified| {
        open_vault(project, env, key, &verified, Use::Read)
            .is_ok_and(|vault| vault.has_old_format())
    })
}

/// What to do about a vault of `env` in the format of bitfort 0.3 (docs/SPEC.md §4.6). `rotate`
/// signs whatever that vault holds, so the check of who wrote it comes first.
fn old_format_step(project: &bitfort_core::Project, env: &str) -> String {
    format!(
        "'{env}' still has a vault in the 0.3 format - check with `{}` that your team made \
         the last change to it, then run `{}` and commit",
        vault_log(project, env),
        suggested(project, env, "rotate")
    )
}

/// The command that shows who changed the vault of `env`.
fn vault_log(project: &bitfort_core::Project, env: &str) -> String {
    let path = project.printed_path(&project.vault_path(env));
    format!("{} log -- {path}", project.printed_git())
}

/// Which side of a merge conflict `resolve` keeps for a key both sides changed.
///
/// One value rather than a `--ours`/`--theirs` pair of bools: `(true, true)` is representable
/// there, and it fell into the "neither was given" arm, so only clap's `conflicts_with` kept
/// the two flags apart.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Ours,
    Theirs,
}

/// `bitfort resolve`: after a git merge/rebase leaves `vault.enc` conflicted, merge the two
/// sides against their common ancestor and re-encrypt one clean vault (docs/SPEC.md §4.5).
/// Disjoint edits merge automatically; a key changed on both sides needs `--ours` or
/// `--theirs`, or an answer for each such key on a terminal. Write path.
///
/// All three inputs come from git's index, never from the markers in the file - see
/// [`bitfort_core::Project::load_vault_conflict`] for why. So this command resolves the
/// conflict *git* has, and refuses when git has none, however the working file looks.
pub fn resolve(ui: &Ui, start: Option<&Path>, env: Option<&str>, side: Option<Side>) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env) = (&opened.project, opened.env.as_str());

    let verified = opened.verified_to_write("resolve")?;
    let identity = load_identity()?;

    let conflict = project
        .load_vault_conflict(env, &identity, &verified)
        .map_err(|e| match e {
            e @ bitfort_core::Error::UnknownSide { .. } => unknown_side(project, env, &e),
            e @ bitfort_core::Error::MovedInMerge { .. } => moved_in_merge(project, env, &e),
            e @ bitfort_core::Error::OldVaultFormat { .. } => old_format_side(project, env, &e),
            e => with_way_out(project, env, e),
        })?;
    let (base, sides) = match conflict {
        VaultConflict::Sides {
            base,
            ours,
            theirs,
            ours_replaced_by,
            theirs_replaced_by,
        } => (
            base,
            [
                (Side::Ours, ours, ours_replaced_by),
                (Side::Theirs, theirs, theirs_replaced_by),
            ],
        ),
        VaultConflict::NoRepository | VaultConflict::None => {
            return no_conflict_to_resolve(project, env, &verified)
        }
        VaultConflict::Incomplete {
            ancestor,
            ours,
            theirs,
        } => return Err(incomplete_conflict(project, env, ancestor, ours, theirs)),
    };

    // Git keeps the unmerged entry until the path is staged, so a second `resolve` reads the
    // same stages and would rebuild the vault from them - discarding every `set` made since
    // the first one, silently. The merged file has no markers and is neither side, and that is
    // the difference: it means this conflict has already been settled in the working tree.
    if !project.vault_awaits_merge(env, &verified)? {
        outln!(
            "The '{env}' vault has already been resolved; leaving it alone.\nStage it to clear \
             the merge."
        )?;
        return Ok(());
    }

    // Both sides get the full check - signature, signer, project, environment, version and
    // replay - before anything is merged. A merge is otherwise the laundering path around every
    // other refusal: the output is re-signed at the current roster version, so a side this
    // command accepts becomes a vault every later read trusts.
    for (side, vault, replaced_by) in &sides {
        stale_side(project, env, *side, vault, &verified.roster)
            .and_then(|()| check_drift(project, vault, &verified.roster, env, Use::Rewrite))
            .and_then(|()| check_replay(project, env, replaced_by.clone(), Use::Rewrite))
            .with_context(|| {
                let side = match side {
                    Side::Ours => "our",
                    Side::Theirs => "their",
                };
                format!("{side} side of the '{env}' conflict cannot be merged")
            })?;
    }
    let [(_, ours, _), (_, theirs, _)] = &sides;
    let base = merge_base(project, base, &verified, env)?;

    let mut outcome = bitfort_core::resolve::merge_vars(
        base.as_ref().map(Vault::vars),
        ours.vars(),
        theirs.vars(),
    );
    let settled = match side {
        Some(side) => vec![side; outcome.conflicts.len()],
        None if outcome.conflicts.is_empty() => Vec::new(),
        None if ui.can_prompt() => ask_sides(ui, env, ours, theirs, &outcome.conflicts)?,
        None => {
            eprintln!("Both sides changed these keys - re-run with --ours or --theirs:");
            for c in &outcome.conflicts {
                eprintln!("  {} ({})", c.key, conflict_shape(c));
            }
            bail!("unresolved conflicting keys in '{env}'");
        }
    };
    // `merged` already holds our side for conflicts.
    for (c, side) in outcome.conflicts.iter().zip(settled) {
        match (side, &c.theirs) {
            (Side::Ours, _) => {}
            (Side::Theirs, Some(value)) => {
                outcome.merged.insert(c.key.clone(), value.clone());
            }
            // Their side deleted it, so taking their side removes it.
            (Side::Theirs, None) => {
                outcome.merged.remove(&c.key);
            }
        }
    }

    let mut vault = Vault::with_vars(env, outcome.merged)?;
    vault.date_after(ours);
    vault.date_after(theirs);
    warn_oversized(&vault);
    project.save_vault(env, &vault, &verified, &identity)?;

    let (secrets, conflicts) = (vault.vars().len(), outcome.conflicts.len());
    ui.done(
        "resolved",
        &format!(
            "'{env}' · {} · {} settled",
            count(secrets, "secret"),
            count(conflicts, "conflict")
        ),
        &format!("Resolved '{env}' vault: {secrets} secret(s), {conflicts} conflict(s) settled."),
    )?;
    report_merge_effect(ours, &vault)?;
    if ui.interactive() {
        let git = project.printed_git();
        let path = project.printed_path(&project.vault_path(env));
        ui.hint(&format!("to finish the merge, stage it:  {git} add {path}"))?;
    }
    Ok(())
}

/// Ask which side to keep for each key that both sides changed. The sides were checked before, and
/// nothing is written until every key has an answer. Names, signers and times only, never a value.
fn ask_sides(
    ui: &Ui,
    env: &str,
    ours: &Vault,
    theirs: &Vault,
    conflicts: &[Conflict],
) -> Result<Vec<Side>> {
    let keys = count(conflicts.len(), "key");
    ui.header(&format!("Both sides changed {keys} in '{env}'"))?;
    for (label, vault) in [("ours", ours), ("theirs", theirs)] {
        if let Some(p) = vault.provenance() {
            ui.field(label, &signed_by(p))?;
        }
    }
    ui.blank()?;
    conflicts
        .iter()
        .map(|c| {
            let question = format!("{} ({})?", c.key, conflict_shape(c));
            ui.choose(&question, [("ours", Side::Ours), ("theirs", Side::Theirs)])
        })
        .collect()
}

/// Name every secret the merge added to our side, every one whose value it changed, and every
/// one it took away.
///
/// This is what makes a resurrection visible, and it does not depend on trusting the common
/// ancestor. A three-way merge is only as good as its ancestor, and whoever can push chooses
/// the branch point and therefore the ancestor: branching before a secret was first set makes
/// their side read as *adding* it, which is an ordinary merge with no conflict and no warning.
/// The tool cannot tell that from a teammate legitimately adding the same name. What it can do
/// is say which names changed hands, so the user who withdrew one sees it come back.
///
/// A changed value is named too: a side can bring back an older value of a key both sides hold.
///
/// Names only. Counts alone read as success, and values would put plaintext on the terminal.
fn report_merge_effect(ours: &Vault, merged: &Vault) -> Result<()> {
    let names = |from: &Vault, missing_in: &Vault| -> Vec<String> {
        from.vars()
            .keys()
            .filter(|k| !missing_in.vars().contains_key(*k))
            .cloned()
            .collect()
    };
    let changed: Vec<String> = merged
        .vars()
        .iter()
        .filter(|(k, v)| ours.vars().get(*k).is_some_and(|before| before != *v))
        .map(|(k, _)| k.clone())
        .collect();
    for (label, keys) in [
        ("added by the other branch", names(merged, ours)),
        ("changed by the other branch", changed),
        ("removed", names(ours, merged)),
    ] {
        if !keys.is_empty() {
            outln!("  {label}: {}", keys.join(", "))?;
        }
    }
    Ok(())
}

/// `bitfort status`: a one-screen readout of the environment's security posture -
/// roster verification, vault size, and git/gitignore state - plus the
/// single most useful next action. Read path: it verifies and reports but never writes
/// (docs/SPEC.md §5.5). All output degrades to plain ASCII off a TTY, so an MCP host or
/// script consuming it never sees escape codes.
pub fn status(ui: &Ui, start: Option<&Path>, env: Option<&str>) -> Result<()> {
    let opened = open(start, env)?;
    let (project, env, config) = (&opened.project, opened.env.as_str(), &opened.config);

    // Gather every posture fact once, up front, so the human readout and the `--json`
    // payload render from the same source (and `verify_roster` for this environment, the
    // load-bearing and expensive call, runs a single time).
    let roster = project.verify_roster_for_vault(env);
    if let Ok(verified) = &roster {
        warn_open_merge(project, verified);
    }
    // Listed before any key is looked up: with no `.env*` file in the root, the plaintext
    // check needs no key and decrypts nothing.
    let dotenv_files = project.dotenv_files()?;
    // `None` outside a git work tree, where nothing commits a file.
    let not_ignored = project.dotenv_not_ignored(&dotenv_files)?;

    // The same classification `verify` gates on, so the readout and the gate can never
    // disagree about the same file. The key it looks up serves the plaintext check too, which
    // also needs one when the roster does not verify, for the other environments.
    let (mut key, vault_state) = VaultState::read(project, env, roster.as_ref().ok());
    if roster.is_err() && !dotenv_files.is_empty() {
        key = VaultState::find_key().ok();
    }
    let plaintext = Plaintext::check(project, env, &vault_state, key.as_ref(), dotenv_files)?;

    let guard = roster.as_ref().ok().map(|v| v.guard);
    let rollback_warning = guard.and_then(|g| g.warning());
    let gitignored = not_ignored.as_ref().map(Vec::is_empty);

    // The single highest-priority next action, worst posture first. Each source answers for
    // itself - `VaultState::next_step` sits beside the `match` tables the compiler already
    // checks - so a new state cannot be added here and forgotten. It was forgotten: this ran
    // as a chain of `matches!` arms, `Unreadable` had no arm, and a deleted vault printed its
    // failure line and then "all set".
    let (committed, cleanup) = (
        plaintext.committed_step(project),
        plaintext.cleanup_step(env, start),
    );
    let access = vault_state.access_step(env);
    let vault_step = vault_state.next_step(project, env);
    let old_format = vault_state
        .vault()
        .filter(|vault| vault.has_old_format())
        .map(|_| old_format_step(project, env));
    let upgrade = roster
        .as_ref()
        .ok()
        .and_then(|v| upgrade_step(project, config, std::slice::from_ref(v)));
    let all_set = format!(
        "all set - inject secrets into a process with `{}`",
        suggested(project, env, "run -- <cmd>")
    );
    let roster_step;
    let next_step = match &roster {
        Err(e) if is_roster_conflict(e) => {
            roster_step = crate::ui::one_line(&roster_conflict(project, env, e));
            &roster_step
        }
        Err(_) => {
            roster_step = format!(
                "roster does not verify - run `{}` and confirm the anchor matches the value published out-of-band",
                suggested(project, env, "verify")
            );
            &roster_step
        }
        Ok(_) => vault_step
            .as_deref()
            .or(committed.as_deref())
            .or_else(|| guard.and_then(|g| g.unavailable()).map(|u| u.fix))
            .or_else(|| {
                (gitignored == Some(false)).then_some(
                    "`.env*` is not gitignored - add `.env*` as the last line of `.gitignore` so a \
                     plaintext dotenv can't be committed",
                )
            })
            .or(old_format.as_deref())
            .or(cleanup.as_deref())
            .or(access.as_deref())
            .or(upgrade.as_deref())
            .unwrap_or(&all_set),
    };

    if ui.json() {
        let mut roster_json = json!({});
        merge_roster_json(&mut roster_json, roster.as_ref());
        ui.emit_json(&json!({
            "environment": env,
            "anchor": config.trust_anchor_fingerprint,
            "anchor_words": wordlist::anchor_words(&config.trust_anchor_fingerprint),
            "roster": roster_json,
            "vault": vault_state.json(),
            "rollback": {
                "enforced": guard.is_some_and(|g| g.is_enforced()),
                "warning": rollback_warning,
            },
            "dotenv_gitignored": gitignored,
            "plaintext": plaintext.json(),
            "next_step": next_step,
        }))?;
        return Ok(());
    }

    ui.header(&format!("BitFort · {env}"))?;
    show_anchor(ui, &config.trust_anchor_fingerprint)?;
    match &roster {
        Ok(v) => ui.status(Level::Ok, "roster", &roster_line(ui, &v.roster))?,
        Err(e) => ui.status(Level::Fail, "roster", &format!("unverified: {e}"))?,
    }
    if ui.interactive() {
        for (level, label, msg) in vault_state.rows(true) {
            ui.status(level, label, &msg)?;
        }
    } else {
        let (level, msg) = vault_state.line();
        ui.status(level, "vault", &msg)?;
    }
    let (rollback_level, rollback_msg) = match rollback_warning {
        Some(why) => (Level::Warn, why),
        None if roster.is_err() => (Level::Info, "not checked - the roster does not verify"),
        None => (Level::Ok, "enforced against committed history"),
    };
    ui.status(rollback_level, "rollback", rollback_msg)?;
    match not_ignored.as_deref() {
        None => ui.status(Level::Info, ".env", "not checked - not a git repository")?,
        Some([]) => ui.status(Level::Ok, ".env", "gitignored")?,
        // A cloned repository chooses the names, so every control character is escaped.
        Some(names) => {
            let names: Vec<String> = names
                .iter()
                .map(|name| dotenv::escaped(name.as_encoded_bytes()))
                .collect();
            ui.status(
                Level::Warn,
                ".env",
                &format!("not gitignored: {}", names.join(", ")),
            )?
        }
    }
    for (level, line) in plaintext.lines() {
        ui.status(level, "plaintext", &line)?;
    }

    ui.blank()?;
    ui.hint(next_step)?;
    Ok(())
}

/// What `status` found in the plaintext `.env*` files of the project root (docs/SPEC.md §6).
#[derive(Default)]
struct Plaintext {
    files: Vec<PlaintextFile>,
    /// The environments whose values were looked for.
    checked: Vec<String>,
    /// The environments whose vault does not open here, so their values were not looked for.
    not_checked: Vec<String>,
}

/// One plaintext `.env*` file and what it holds.
struct PlaintextFile {
    name: std::ffi::OsString,
    /// The file as a command typed in the current folder names it: by its name from the project
    /// root, and by its full path from anywhere else, where its name is another file.
    typed: std::path::PathBuf,
    /// Whether git tracks the file, so that its content is in history.
    tracked: bool,
    /// Whether it is a template, such as `.env.example`, which lists its keys on purpose.
    template: bool,
    found: scan::DotenvCheck,
    /// Why the file could not be read, when it could not. It is then not checked.
    unreadable: Option<String>,
}

impl PlaintextFile {
    /// The file name for a terminal: a cloned repository chooses it, so every control
    /// character is escaped.
    fn shown(&self) -> String {
        dotenv::escaped(self.name.as_encoded_bytes())
    }

    /// The keys to import, if there are any. A template has none.
    fn new_keys(&self) -> Option<&BTreeSet<String>> {
        let keys = self.found.new_keys.as_ref()?;
        (!self.template && !keys.is_empty()).then_some(keys)
    }
}

impl Plaintext {
    /// Check each of `files` against the vault of every environment that opens here with `key`.
    /// `env`'s vault is the one `status` already classified, in `vault_state`. Each other vault
    /// is classified the same way, and its values count only where the read paths would use
    /// it.
    fn check(
        project: &bitfort_core::Project,
        env: &str,
        vault_state: &VaultState,
        key: Option<&LocalKey>,
        files: Vec<DotenvFile>,
    ) -> Result<Self> {
        if files.is_empty() {
            return Ok(Self::default());
        }
        let ignore = project.load_scan_ignore()?;
        let mut matcher = scan::Matcher::default();
        let (mut checked, mut not_checked) = (Vec::new(), Vec::new());
        let names = project.environments_on_disk()?;
        let view = project.view(&names);
        for name in names {
            let other = (name != env).then(|| {
                key.and_then(|key| {
                    let verified = project.verify_roster_for_vault_in(&view, &name).ok()?;
                    Some(VaultState::open(project, &name, &verified, key))
                })
            });
            let vault = match &other {
                Some(state) => state.as_ref().and_then(VaultState::vault),
                None => vault_state.vault(),
            };
            match vault {
                Some(vault) => {
                    matcher.add_vault(&name, vault, &ignore);
                    checked.push(name);
                }
                None => not_checked.push(name),
            }
        }
        let files = files
            .into_iter()
            .map(|file| {
                // A file that cannot be read is a line of the readout. The error would carry
                // the name, which a cloned repository chooses, and stop the whole readout.
                let (found, unreadable) =
                    match read_capped(&file.path, FILE_LIMIT).map(Zeroizing::new) {
                        Ok(content) => (matcher.check_dotenv(&content), None),
                        Err(e) => (scan::DotenvCheck::default(), Some(e.to_string())),
                    };
                let name = file.path.file_name().unwrap_or_default().to_os_string();
                PlaintextFile {
                    typed: typed(project, &file.path),
                    name,
                    tracked: file.tracked,
                    template: file.template,
                    found,
                    unreadable,
                }
            })
            .collect();
        Ok(Self {
            files,
            checked,
            not_checked,
        })
    }

    /// The status lines: one for each finding in each file, or one that says there is no file.
    fn lines(&self) -> Vec<(Level, String)> {
        if self.files.is_empty() {
            return vec![(Level::Ok, "no .env file in the project root".to_string())];
        }
        let mut lines = Vec::new();
        for file in &self.files {
            let name = file.shown();
            let (values, new_keys) = (&file.found.values, file.new_keys());
            // History keeps what a tracked file holds, a vault value or not. A template is
            // tracked on purpose. A file with vault values gets the line below that names them.
            if file.tracked && !file.template && values.is_empty() {
                lines.push((Level::Fail, format!("{name} is in git")));
            }
            if let Some(why) = &file.unreadable {
                lines.push((Level::Warn, format!("{name} cannot be read: {why}")));
            } else if self.checked.is_empty() {
                lines.push((
                    Level::Info,
                    format!("{name} not checked - no vault opens here"),
                ));
            } else if values.is_empty() && new_keys.is_none() {
                lines.push((Level::Ok, format!("{name} holds no vault value")));
            } else {
                if !values.is_empty() {
                    let keys = Vec::from_iter(values.keys().map(String::as_str)).join(", ");
                    lines.push(if file.tracked {
                        (
                            Level::Fail,
                            format!("{name} is in git and holds vault values: {keys}"),
                        )
                    } else {
                        (Level::Warn, format!("{name} holds vault values: {keys}"))
                    });
                }
                if let Some(keys) = new_keys {
                    let keys = Vec::from_iter(keys.iter().map(String::as_str)).join(", ");
                    lines.push((
                        Level::Warn,
                        format!("{name} has keys the vaults lack: {keys}"),
                    ));
                }
            }
        }
        if !self.checked.is_empty() && !self.not_checked.is_empty() {
            lines.push((
                Level::Info,
                format!(
                    "not checked against {} - `bitfort status --env <name>` says why",
                    self.not_checked.join(", ")
                ),
            ));
        }
        lines
    }

    /// The next step for a file git tracks that holds a vault value, or that is not a
    /// template: history keeps what it holds. A file with vault values comes first.
    fn committed_step(&self, project: &bitfort_core::Project) -> Option<String> {
        let file = self
            .files
            .iter()
            .find(|f| f.tracked && !f.found.values.is_empty())
            .or_else(|| self.files.iter().find(|f| f.tracked && !f.template))?;
        let remove = format!(
            "run `{} rm --cached {}`",
            project.printed_git(),
            project.printed_path(&project.root().join(&file.name))
        );
        let (what, change) = if file.found.values.is_empty() {
            ("", "the credentials it holds")
        } else {
            (" with vault values", "those credentials")
        };
        Some(format!(
            "`{}` is in git{what} - {remove}, then change {change}, because git history keeps \
             them",
            file.shown()
        ))
    }

    /// The next step for the files once nothing more urgent is left: import the keys a file
    /// has that the vaults lack, then delete a file that holds vault values. Importing comes
    /// first, so that deleting the file does not lose a key. `start` is the `--dir` of `status`.
    fn cleanup_step(&self, env: &str, start: Option<&Path>) -> Option<String> {
        if let Some(file) = self.files.iter().find(|f| f.new_keys().is_some()) {
            // A file dotenvx encrypted holds ciphertext, which only `--from dotenvx` reads.
            let from = if file.found.dotenvx {
                " --from dotenvx"
            } else {
                ""
            };
            let import = import_command(&file.typed, start, env, from);
            // `import` refuses the whole file for one name a vault refuses.
            let first = match file.found.refused.first() {
                Some(key) => format!("remove `{key}` from it, which a vault refuses, then "),
                None => String::new(),
            };
            return Some(format!(
                "`{}` has keys the vaults lack - {first}import them: `{import}`",
                file.shown()
            ));
        }
        let file = self.files.iter().find(|f| !f.found.values.is_empty())?;
        Some(format!(
            "`{}` holds vault values in plaintext - delete it; `bitfort run` injects them",
            file.shown()
        ))
    }

    /// The `--json` payload.
    fn json(&self) -> serde_json::Value {
        let files: Vec<_> = self
            .files
            .iter()
            .map(|file| {
                let values: Vec<_> = file
                    .found
                    .values
                    .iter()
                    .map(|(key, envs)| json!({ "key": key, "environments": envs }))
                    .collect();
                json!({
                    "path": json_path(file.name.as_encoded_bytes()),
                    "tracked": file.tracked,
                    "template": file.template,
                    "vault_values": values,
                    "new_keys": file.found.new_keys,
                    "unreadable": file.unreadable,
                })
            })
            .collect();
        json!({
            "files": files,
            "environments": self.checked,
            "not_checked": self.not_checked,
        })
    }
}

/// A path for `--json`, as it is on disk: JSON escapes the C0 control characters itself, and
/// only bytes that are not UTF-8 need the `\xNN` form.
fn json_path(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).map_or_else(|_| dotenv::escaped(bytes), str::to_string)
}

/// What could be established about `vault.enc`: what it holds and who wrote it, or why not.
///
/// One classification behind two readouts. `status` reports posture and `verify` gates a pull
/// request, but they must agree about the same file - two classifiers would let `verify` pass
/// where `status` fails.
enum VaultState {
    /// Authentic, current, and holding nothing that `run` refuses: the vault the read paths
    /// use. `status` matches its values against the plaintext `.env*` files.
    Unlocked(Box<Vault>),
    /// Readable and validly signed, but written for a different roster than `keys.json`.
    /// Both directions are failures, and [`Drift`] carries which one.
    Drifted(Drift),
    /// Readable and validly signed, but holding a variable that decides how a process runs, so
    /// `run`, `export` and `resolve` all refuse it. Carries the offending name.
    ProcessControl(String),
    /// This identity holds no seat in this environment. `read_only` says that it cannot sign, so
    /// it is an agent's key, and `keygen` prints no invite for it.
    Locked {
        read_only: bool,
    },
    /// The file opened, but this roster did not authorize its contents.
    Unauthentic(String),
    /// The file is authentic, but its ciphertext is addressed to a different number of keys
    /// than the roster it was written for has members - somebody with a seat wrote a file
    /// somebody without one can open.
    WrongAudience(String),
    /// The roster lists this identity, but the file is not addressed to it: replaced, or
    /// written before this member was added. Not [`VaultState::Locked`], which would call it
    /// healthy.
    NotAddressed(String),
    /// The file repeats a version that a later commit replaced: an older file put back. With a
    /// key it is found after the file is authenticated, and without one from the encrypted file
    /// alone. A key also finds that version's signed payload encrypted again. The [`Replay`]
    /// says which commit replaced it.
    Replayed(Replay),
    /// The file is missing or damaged - not a key problem.
    Unreadable(String),
    /// Git or another command wrote the file while this one ran, so it was not checked. Kept apart
    /// from [`VaultState::Unreadable`]: the file can be good, and the way out is to run again.
    Changed(String),
    /// A 0.3 vault in a history that holds a 0.4 one ([`bitfort_core::Error::OldVaultFormat`]).
    OldFormat {
        why: String,
        former_member: bool,
    },
    /// A merge or rebase stopped on the file: it holds git conflict markers, or only one side
    /// of the merge. Kept apart from [`VaultState::Unreadable`], whose way out is git history:
    /// this one's is `resolve`.
    Conflicted {
        why: String,
        /// The conflict is at the path from before the project folder moved
        /// ([`bitfort_core::Error::MovedInMerge`]), where `resolve` cannot merge it.
        moved: bool,
    },
    /// No identity source is configured.
    NoIdentity,
    /// No env source is configured, and the OS keyring cannot be reached: the usual state of a
    /// CI runner with no identity, the reviewer on a fresh clone (docs/SPEC.md §3.1, §5.5).
    /// Carries the keyring error, and the env-source variables that are set but empty (see
    /// [`set_env_advice`]). Kept apart from [`VaultState::NoIdentity`] because `keygen` stores
    /// into the same keyring, so advising it sends the user to a second failure.
    NoKeyring {
        why: String,
        empty: Vec<&'static str>,
    },
    /// A configured identity source does not load. Carries its error, which names the variable,
    /// the identity file or the keyring entry to fix. Like [`VaultState::NoIdentity`], it says
    /// nothing about the file, so `verify` reports the vault as not checked, and
    /// `verify --strict` fails: in CI it is a broken secret, not a reviewer with no identity.
    IdentityUnusable(String),
    NoRoster,
}

impl VaultState {
    /// Read and classify the environment's vault against an already-verified roster, with the
    /// key it was opened with, when one was found.
    fn read(
        project: &bitfort_core::Project,
        env: &str,
        roster: Option<&Verified>,
    ) -> (Option<LocalKey>, Self) {
        // Without a verified roster there is nothing to authenticate the payload against, so
        // stop before touching the keyring.
        let Some(verified) = roster else {
            return (None, Self::NoRoster);
        };
        match Self::find_key() {
            Ok(key) => {
                let state = Self::open(project, env, verified, &key);
                (Some(key), state)
            }
            Err(state) => (
                None,
                state.or_replayed(project.vault_file_replaced_by(env, verified)),
            ),
        }
    }

    /// `self`, unless `replaced` names the commit that replaced the vault's version. Where the
    /// vault was not opened, the check needs no key
    /// ([`bitfort_core::Project::vault_file_replaced_by`]), so a gate with no identity, or with
    /// one that holds no seat, still refuses an older vault put back.
    fn or_replayed(self, replaced: bitfort_core::Result<Option<Replay>>) -> Self {
        match replaced {
            Ok(Some(replay)) => Self::Replayed(replay),
            Ok(None) => self,
            Err(e @ bitfort_core::Error::OldVaultFormat { former_member, .. }) => Self::OldFormat {
                why: e.to_string(),
                former_member,
            },
            Err(e) => Self::not_read(&e),
        }
    }

    /// The state for an error that says nothing about who wrote the vault.
    fn not_read(e: &bitfort_core::Error) -> Self {
        match e {
            bitfort_core::Error::ChangedOnDisk { .. } => Self::Changed(e.to_string()),
            _ => Self::Unreadable(e.to_string()),
        }
    }

    /// The vault the read paths would use, if this is one.
    fn vault(&self) -> Option<&Vault> {
        match self {
            Self::Unlocked(vault) => Some(vault),
            _ => None,
        }
    }

    /// The local key, or the state that says why there is none.
    fn find_key() -> std::result::Result<LocalKey, Self> {
        Self::classify_identity(keystore::find_key(), keystore::empty_identity_vars())
    }

    /// Open and classify the environment's vault with `key`, against `verified`.
    fn open(
        project: &bitfort_core::Project,
        env: &str,
        verified: &Verified,
        key: &LocalKey,
    ) -> Self {
        match project.load_vault(env, key, verified) {
            Ok(vault) => {
                // Ahead of drift in this readout: both are failures and both are refused, but
                // this one names a value someone put in the vault, which is the more specific
                // thing to act on. The gate has to see it either way (docs/SPEC.md §5.5).
                if let Some(key) = vault.process_control_key() {
                    return Self::ProcessControl(key.clone());
                }
                match vault.drift(&verified.roster) {
                    Drift::Current => {
                        let replaced = project.vault_replaced_by(verified, &vault, key);
                        Self::Unlocked(Box::new(vault)).or_replayed(replaced)
                    }
                    drift => Self::Drifted(drift),
                }
            }
            Err(bitfort_core::Error::VaultOrigin(why)) => Self::Unauthentic(why),
            // Authentic author, wrong audience. Kept apart from `Unauthentic` because the two
            // call for different actions: distrust the values, against remove the extra key.
            Err(bitfort_core::Error::VaultAudience(why)) => Self::WrongAudience(why),
            Err(bitfort_core::Error::NotAddressed(why)) => Self::NotAddressed(why),
            Err(
                e @ (bitfort_core::Error::Conflicted { .. }
                | bitfort_core::Error::OpenMerge { .. }
                | bitfort_core::Error::MovedInMerge { .. }),
            ) => Self::Conflicted {
                why: e.to_string(),
                moved: matches!(e, bitfort_core::Error::MovedInMerge { .. }),
            },
            // Only a missing seat is benign. A missing or damaged file is a failure, and
            // reporting it as a key problem would blame the wrong thing.
            Err(bitfort_core::Error::NotARecipient) => Self::Locked {
                read_only: matches!(key, LocalKey::ReadOnly(_)),
            }
            .or_replayed(project.vault_file_replaced_by(env, verified)),
            Err(e) => Self::not_read(&e),
        }
    }

    /// The key [`keystore::find_key`] found, or the state that says why there is none.
    /// `empty` is what [`keystore::empty_identity_vars`] returned for the same lookup.
    fn classify_identity(
        found: bitfort_core::Result<Option<LocalKey>>,
        empty: Vec<&'static str>,
    ) -> std::result::Result<LocalKey, Self> {
        match found {
            Ok(Some(key)) => Ok(key),
            Ok(None) => Err(Self::NoIdentity),
            Err(e @ bitfort_core::Error::Keyring(_)) => Err(Self::NoKeyring {
                why: e.to_string(),
                empty,
            }),
            Err(e) => Err(Self::IdentityUnusable(e.to_string())),
        }
    }

    /// Whether this state must fail `verify`. The gate reports exactly what the read paths
    /// would refuse, so every drifted vault counts: both directions are refused now.
    fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Unauthentic(_)
                | Self::WrongAudience(_)
                | Self::NotAddressed(_)
                | Self::Unreadable(_)
                | Self::Changed(_)
                | Self::OldFormat { .. }
                | Self::Conflicted { .. }
                | Self::ProcessControl(_)
                | Self::Replayed(_)
                | Self::Drifted(Drift::Behind { .. } | Drift::Ahead { .. })
        )
    }

    /// Whether this state must fail `verify --strict` only. The vault is not checked, and the
    /// cause is a configured identity source that does not load, so the gate would pass a
    /// vault it never authenticated. No source at all is the reviewer with no identity, and
    /// passes.
    fn fails_strict(&self) -> bool {
        matches!(self, Self::IdentityUnusable(_))
    }

    /// Whether no key opened the vault, so it was not checked for an older payload encrypted
    /// again ([`bitfort_core::project::Replay::encrypted_again`]).
    fn is_unopened(&self) -> bool {
        match self {
            Self::Locked { .. }
            | Self::NoIdentity
            | Self::NoKeyring { .. }
            | Self::IdentityUnusable(_) => true,
            // Opened, or refused for a reason the line gives.
            Self::Unlocked(_)
            | Self::Drifted(_)
            | Self::ProcessControl(_)
            | Self::Unauthentic(_)
            | Self::WrongAudience(_)
            | Self::NotAddressed(_)
            | Self::Replayed(_)
            | Self::Unreadable(_)
            | Self::Changed(_)
            | Self::OldFormat { .. }
            | Self::Conflicted { .. }
            | Self::NoRoster => false,
        }
    }

    /// The one-line readout: severity and message, shared by `status` and `verify`.
    fn line(&self) -> (Level, String) {
        let (level, mut line) = self.finding();
        if self.is_unopened() {
            line.push_str("; not checked for an older vault encrypted again");
        }
        (level, line)
    }

    /// The readout on a terminal, as rows that fit 80 columns: [`Self::line`] without what
    /// another row or `--json` gives. `next_step` says that the caller prints
    /// [`Self::access_step`], so a row does not repeat it.
    fn rows(&self, next_step: bool) -> Vec<(Level, &'static str, String)> {
        let (level, finding) = self.finding();
        let finding = match self {
            Self::Unlocked(vault) => {
                let secrets = count(vault.vars().len(), "secret");
                match vault.provenance() {
                    Some(p) => format!("{secrets} · {}", signed_by(p)),
                    None => secrets,
                }
            }
            Self::Locked { .. } => "locked - you are not a member of this environment".to_string(),
            Self::NoIdentity if next_step => "locked - no local identity".to_string(),
            Self::NoKeyring { why, .. } if next_step => {
                format!("locked - no local identity: {why}")
            }
            _ => finding,
        };
        let mut rows = vec![(level, "vault", finding)];
        if self.is_unopened() {
            let replay = "not checked for an older vault encrypted again".to_string();
            rows.push((Level::Info, "replay", replay));
        }
        rows
    }

    /// The next action when no key opened the vault, for when nothing else needs one: `run` and
    /// `get` fail in each of these states, so none of them is "all set". A `match` with every
    /// variant, as [`Self::next_step`], which comes first.
    fn access_step(&self, env: &str) -> Option<String> {
        match self {
            Self::Locked { read_only: true } => Some(format!(
                "this key does not open '{env}' - name the environment it was made for with \
                 `--env`"
            )),
            Self::Locked { read_only: false } => {
                Some("send the invite that `bitfort keygen` prints to a maintainer".to_string())
            }
            Self::NoIdentity => {
                Some("run `bitfort keygen`, and send the invite to a maintainer".to_string())
            }
            Self::NoKeyring { empty, .. } => {
                Some(format!("to open the vault, {}", no_keyring_advice(empty)))
            }
            // Opened, or `next_step` answers.
            Self::Unlocked(_)
            | Self::Drifted(_)
            | Self::ProcessControl(_)
            | Self::Unauthentic(_)
            | Self::WrongAudience(_)
            | Self::NotAddressed(_)
            | Self::Replayed(_)
            | Self::Unreadable(_)
            | Self::Changed(_)
            | Self::OldFormat { .. }
            | Self::Conflicted { .. }
            | Self::IdentityUnusable(_)
            | Self::NoRoster => None,
        }
    }

    /// What was found, for [`Self::line`].
    fn finding(&self) -> (Level, String) {
        match self {
            Self::Unlocked(vault) => {
                let mut msg = format!("{} secret(s)", vault.vars().len());
                // The signature is inside the ciphertext, where no diff shows it. This line is
                // where a reviewer sees who signed what they are about to trust.
                if let Some(p) = vault.provenance() {
                    msg.push_str(&format!(
                        " · signed by {} for roster v{} on {}",
                        name_and_kind(&p.signer, &p.kind),
                        p.roster_version,
                        bitfort_core::roster::display_name(&p.written_at)
                    ));
                }
                (Level::Ok, msg)
            }
            Self::Drifted(Drift::Behind { vault, roster }) => (
                Level::Fail,
                format!(
                    "written for roster v{vault}, but keys.json is v{roster} - refused by \
                     every read path"
                ),
            ),
            Self::Drifted(Drift::Ahead { vault, roster }) => (
                Level::Fail,
                format!(
                    "written for roster v{vault}, but keys.json is v{roster} - keys.json is \
                     older than the vault, so it has been rolled back or replaced"
                ),
            ),
            // `Current` never reaches here: it is classified as `Unlocked`.
            Self::Drifted(Drift::Current) => (Level::Ok, "current".to_string()),
            Self::Locked { .. } => (
                Level::Warn,
                "locked - this identity holds no seat here".to_string(),
            ),
            Self::ProcessControl(key) => (
                Level::Fail,
                format!(
                    "holds `{key}`, which controls how a process runs - refused by `run`, \
                     `export` and `resolve`"
                ),
            ),
            Self::Unauthentic(why) => (Level::Fail, why.clone()),
            Self::WrongAudience(why) => (Level::Fail, why.clone()),
            Self::NotAddressed(why) => (Level::Fail, why.clone()),
            Self::OldFormat { why, .. } => {
                (Level::Fail, format!("{why} - refused by every read path"))
            }
            Self::Replayed(replay) => (
                Level::Fail,
                format!(
                    "{} - {}; refused by every read path",
                    repeats(replay),
                    replaced(&replay.by)
                ),
            ),
            Self::Unreadable(why) => (Level::Fail, format!("unreadable - {why}")),
            Self::Changed(why) => (Level::Fail, format!("not checked - {why}")),
            Self::Conflicted { why, .. } => (Level::Fail, format!("unresolved merge - {why}")),
            Self::NoIdentity => (
                Level::Warn,
                "locked - no local identity (run `bitfort keygen`)".to_string(),
            ),
            Self::NoKeyring { why, empty } => (
                Level::Warn,
                format!(
                    "locked - no local identity: {why} ({})",
                    no_keyring_advice(empty)
                ),
            ),
            // Not `Fail`: `verify` prints a failing line as FAILED, and this state is not
            // checked. `verify --strict` adds its own failing line (see `fails_strict`).
            Self::IdentityUnusable(why) => (
                Level::Warn,
                format!("locked - the local identity does not load: {why}"),
            ),
            Self::NoRoster => (
                Level::Info,
                "not read - the roster does not verify, so the vault cannot be authenticated"
                    .to_string(),
            ),
        }
    }

    /// The single next action this state calls for, or `None` when the vault is healthy and
    /// the caller should look at the next source of advice. A `match`, not a chain, so a new
    /// variant fails to compile until it is answered here too.
    fn next_step(&self, project: &bitfort_core::Project, env: &str) -> Option<String> {
        let bitfort = |command: &str| suggested(project, env, command);
        match self {
            Self::Unauthentic(_) => Some(
                "the vault was not written by a member of this roster - restore it from git history and treat every value in it as compromised".to_string(),
            ),
            Self::WrongAudience(_) => Some(
                "the vault is encrypted to a key its roster does not list - somebody with a seat addressed it to somebody without one; treat every value in it as compromised and rotate the credentials".to_string(),
            ),
            Self::NotAddressed(_) => Some(format!(
                "the roster lists you, but the vault is not addressed to you - if it was replaced, restore it from git history; if it predates your admission, a member who can open it runs `{}`",
                bitfort("rotate")
            )),
            Self::ProcessControl(key) => Some(format!(
                "the vault holds a variable that controls how a process runs - `bitfort run` and `bitfort export` refuse it; remove it with `{}`",
                bitfort(&format!("unset {key}"))
            )),
            Self::Unreadable(_) => Some(format!(
                "the vault is missing or damaged - restore it from git history; `{}` fails on this state too",
                bitfort("verify")
            )),
            Self::Changed(_) => Some(
                "the vault changed while this command ran - run this command again".to_string(),
            ),
            Self::OldFormat {
                former_member: true,
                ..
            } => Some(format!(
                "the vault has an older format than one in the history - check with `git log` that your team made the last change to it, then sign it in the newer format with `{}`; every member must use bitfort 0.4 or later",
                bitfort("rotate")
            )),
            Self::OldFormat { .. } => Some(format!(
                "the vault has an older format than one in the history - restore the newer one from git history, then re-sign it with `{}`; every member must use bitfort 0.4 or later",
                bitfort("rotate")
            )),
            Self::Conflicted { moved: true, .. } => Some(format!(
                "a merge or rebase stopped on the vault in the folder that the project had before it moved - undo it, move the folder in the same way on the branch that did not move it, then join the branches with `git merge`, not with a rebase, and run `{}`",
                bitfort("resolve")
            )),
            Self::Conflicted { .. } => Some(format!(
                "a merge or rebase stopped on the vault - run `{}` to merge its two sides",
                bitfort("resolve")
            )),
            Self::Replayed(replay) if restores_before_rotate(replay) => Some(format!(
                "the vault repeats an older version that someone encrypted again - restore the newer one from git history, then re-sign it with `{}`; `{}` names the commit",
                bitfort("rotate"), bitfort("verify")
            )),
            Self::Replayed(Replay {
                by: Replacement::Newer(_) | Replacement::Moved { .. },
                ..
            }) => Some(format!(
                "the vault repeats an older version that a later commit replaced - restore the newer one from git history, or re-sign this one with `{}` if it is the one you want",
                bitfort("rotate")
            )),
            Self::Replayed(Replay {
                by: Replacement::Removed(_) | Replacement::Replaced(_),
                ..
            }) => Some(format!(
                "check `git log` for the vault file to see what became of it, then re-sign it with `{}` if this older version is the one you want",
                bitfort("rotate")
            )),
            Self::Drifted(Drift::Behind { .. }) => Some(format!(
                "the vault predates the current roster - re-sign it with `{}` once you have checked what it holds, or restore the vault you want from git history first",
                bitfort("rotate")
            )),
            Self::Drifted(Drift::Ahead { .. }) => Some(
                "keys.json is older than the vault - check out `.bitfort` whole, at one revision, so the roster, the chain and the vault come from the same commit".to_string(),
            ),
            Self::IdentityUnusable(_) => Some(
                "the local identity does not load - fix the identity source the vault line names; `run` and `get` fail until then".to_string(),
            ),
            // Nothing to fix, or nothing this readout can fix: a missing local identity and an
            // unverified roster are already reported by their own lines.
            Self::Unlocked(_) | Self::Drifted(Drift::Current) => None,
            Self::Locked { .. } | Self::NoIdentity | Self::NoKeyring { .. } | Self::NoRoster => None,
        }
    }

    /// The `--json` payload, one shape for both commands.
    fn json(&self) -> serde_json::Value {
        let mut state = self.state_json();
        if self.is_unopened() {
            state["encrypted_again_checked"] = json!(false);
        }
        state
    }

    /// What was found, for [`Self::json`].
    fn state_json(&self) -> serde_json::Value {
        match self {
            Self::Unlocked(vault) => {
                let provenance = vault.provenance();
                json!({
                    "unlocked": true,
                    "secrets": vault.vars().len(),
                    "written_by": provenance.map(|p| &p.signer),
                    "written_by_kind": provenance.map(|p| &p.kind),
                    "written_at": provenance.map(|p| &p.written_at),
                    "roster_version": provenance.map(|p| p.roster_version),
                })
            }
            Self::Drifted(Drift::Behind { vault, roster } | Drift::Ahead { vault, roster }) => {
                json!({
                    "unlocked": false,
                    "reason": "drifted",
                    "roster_version": vault,
                    "current_roster_version": roster,
                })
            }
            Self::Drifted(Drift::Current) => json!({ "unlocked": false, "reason": "current" }),
            Self::Locked { .. } => json!({ "unlocked": false, "reason": "locked" }),
            Self::ProcessControl(key) => {
                json!({ "unlocked": false, "reason": "process-control", "key": key })
            }
            Self::Unauthentic(why) => {
                json!({ "unlocked": false, "reason": "unauthentic", "error": why })
            }
            Self::WrongAudience(why) => {
                json!({ "unlocked": false, "reason": "wrong-audience", "error": why })
            }
            Self::NotAddressed(why) => {
                json!({ "unlocked": false, "reason": "not-addressed", "error": why })
            }
            Self::Replayed(replay) => {
                let mut state = match &replay.by {
                    Replacement::Newer(commit) => json!({ "newer_in": commit }),
                    Replacement::Moved { commit, from } => json!({
                        "newer_in": commit,
                        "newer_at": String::from_utf8_lossy(from),
                    }),
                    Replacement::Removed(commit) => json!({ "removed_in": commit }),
                    Replacement::Replaced(commit) => json!({ "replaced_in": commit }),
                };
                state["unlocked"] = json!(false);
                state["reason"] = json!("replayed");
                state["encrypted_again"] = json!(replay.encrypted_again);
                state
            }
            Self::Unreadable(why) => {
                json!({ "unlocked": false, "reason": "unreadable", "error": why })
            }
            Self::Changed(why) => {
                json!({ "unlocked": false, "reason": "changed", "error": why })
            }
            Self::OldFormat { why, .. } => {
                json!({ "unlocked": false, "reason": "old-format", "error": why })
            }
            Self::Conflicted { why, .. } => {
                json!({ "unlocked": false, "reason": "conflicted", "error": why })
            }
            Self::NoIdentity => json!({ "unlocked": false, "reason": "no-identity" }),
            Self::NoKeyring { why, .. } => {
                json!({ "unlocked": false, "reason": "no-keyring", "error": why })
            }
            Self::IdentityUnusable(why) => {
                json!({ "unlocked": false, "reason": "identity-unusable", "error": why })
            }
            Self::NoRoster => json!({ "unlocked": false, "reason": "unverified-roster" }),
        }
    }
}

// --- helpers ---------------------------------------------------------------

/// Merge the roster half of a `--json` payload into `obj`, in the one shape every command
/// emits it.
///
/// `member_count` is a count everywhere; `members` is reserved for the array `member list`
/// emits. The two used to share the key `members`, so a consumer reading it had to know which
/// command produced the payload.
fn merge_roster_json(
    obj: &mut serde_json::Value,
    verified: Result<&Verified, &bitfort_core::Error>,
) {
    obj["verified"] = json!(verified.is_ok());
    match verified {
        Ok(v) => {
            obj["roster_version"] = json!(v.roster.roster_version);
            obj["member_count"] = json!(v.roster.members.len());
        }
        Err(e) => obj["error"] = json!(e.to_string()),
    }
}

/// The three things every project command resolves before it can do anything: the project,
/// its config, and the target environment. Extracted because the prologue appeared at
/// seventeen call sites and the verify-or-refuse clause at five, differing only in a verb.
struct Opened {
    project: bitfort_core::Project,
    config: Config,
    env: String,
}

/// Locate the project and resolve the target environment.
fn open(start: Option<&Path>, env: Option<&str>) -> Result<Opened> {
    let project = discover(start)?;
    let config = project.load_config()?;
    let requested = env;
    let env = project.resolve_env(env, &config).map_err(unknown_env)?;
    if let Some(before) = project.default_env_before(&config, requested.is_none()) {
        let before = bitfort_core::roster::display_name(&before);
        eprintln!(
            "warning: `default_env` in config.toml changed from '{before}' to '{env}' since your \
             last command here, and this command uses '{env}'. \
             `{} log -p -- {}` shows who changed it; `--env {before}` selects \
             the one before",
            project.printed_git(),
            project.printed_path(&project.root().join(".bitfort/config.toml"))
        );
    }
    Ok(Opened {
        project,
        config,
        env,
    })
}

/// Verify `env`'s roster, refusing on failure, and report an anti-rollback witness that could
/// not run here. `action` names what is being refused.
///
/// Every path verifies now, reads included. The old design warned and continued on read
/// paths because the chain was reconstructed from git history, which is unavailable in a
/// shallow clone or outside a repository. The chain lives in `chain.json` now, so
/// verification always works and there is nothing left to degrade to - and a read path
/// that continues past a failed roster is exactly how a forged roster reaches `run`.
///
/// The rollback warning belongs here rather than at the read paths: `set`, `import`,
/// `rotate`, `resolve`, `env add` and the membership commands all write in a shallow clone,
/// and they used to do it with no word that anti-rollback was off.
fn verify_or_refuse(project: &bitfort_core::Project, env: &str, action: &str) -> Result<Verified> {
    verify_or_refuse_in(&RepoView::default(), project, env, action)
}

/// [`verify_or_refuse`] with the answers about the repository in `view`, for a command that
/// verifies several environments.
fn verify_or_refuse_in(
    view: &RepoView,
    project: &bitfort_core::Project,
    env: &str,
    action: &str,
) -> Result<Verified> {
    let verified = verify_quietly_or_refuse(view, project, env, action)?;
    if let Some(why) = verified.guard.warning() {
        eprintln!("warning: {why}");
    }
    warn_open_merge(project, &verified);
    Ok(verified)
}

/// Say that the project has one signature, or that an upgrade to two is not finished, which shows in
/// one of the environments in `verified`.
fn warn_one_signature(project: &bitfort_core::Project, config: &Config, verified: &[Verified]) {
    if let Some(step) = upgrade_step(project, config, verified) {
        eprintln!("warning: {step}");
    }
}

/// What to do about a project whose `config.toml` has an anchor from before 0.7. `None` for any other.
fn upgrade_step(
    project: &bitfort_core::Project,
    config: &Config,
    verified: &[Verified],
) -> Option<String> {
    if is_dual_anchor(&config.trust_anchor_fingerprint) {
        return None;
    }
    let upgrade = suggested(project, &config.default_env, "rotate --upgrade");
    Some(if verified.iter().any(|v| v.roster.has_two_signatures()) {
        format!(
            "the upgrade to two signatures is not finished - do not commit; the person who started \
             it runs `{upgrade}` again"
        )
    } else {
        format!(
            "this project has no post-quantum signatures - when every member and CI job has bitfort \
             0.7, one maintainer of all environments runs `{upgrade}`"
        )
    })
}

/// Warn about an open merge that a shallow clone cannot check ([`Verified::open_merge_warning`]).
fn warn_open_merge(project: &bitfort_core::Project, verified: &Verified) {
    if let Some(why) = verified.open_merge_warning(project) {
        eprintln!("warning: {why}");
    }
}

/// [`verify_or_refuse`] without the rollback warning, for the `init` wizard, which gives it after
/// the commit offer.
fn verify_quietly_or_refuse(
    view: &RepoView,
    project: &bitfort_core::Project,
    env: &str,
    action: &str,
) -> Result<Verified> {
    project.verify_roster_for_vault_in(view, env).map_err(|e| {
        let what = match e {
            bitfort_core::Error::Attributes(_) => {
                format!("a Git attributes rule applies to the signed files of '{env}'")
            }
            _ => format!("roster verification failed for '{env}'"),
        };
        with_way_out(project, env, e).context(format!("{what}; refusing to {action}"))
    })
}

impl Opened {
    /// [`verify_or_refuse`] for the environment this command acts on.
    fn verified(&self, action: &str) -> Result<Verified> {
        verify_or_refuse(&self.project, &self.env, action)
    }

    /// [`Self::verified`] for a command that signs what it writes: it says when the project has one
    /// signature.
    fn verified_to_write(&self, action: &str) -> Result<Verified> {
        let verified = self.verified(action)?;
        warn_one_signature(&self.project, &self.config, std::slice::from_ref(&verified));
        Ok(verified)
    }

    /// The whole prologue of a read command: verify the roster, load the identity, and open
    /// the vault against that roster. `run`, `get`, `list` and `export` differ only in the
    /// verb they name when refusing.
    fn read_vault(&self, action: &str) -> Result<Vault> {
        let verified = self.verified(action)?;
        let key = load_key()?;
        open_vault(&self.project, &self.env, &key, &verified, Use::Read)
    }
}

/// What a caller is about to do with a vault, which decides how it must treat a vault whose
/// `roster_version` is not the roster's (see [`Drift`] for what the two directions mean).
#[derive(Clone, Copy, PartialEq)]
enum Use {
    /// Decrypt and stop, re-encrypting nothing: `run`, `get`, `list`, `export`, `scan`.
    Read,
    /// Re-encrypt through this roster, or through one derived from it: `set`, `unset`,
    /// `import`, `resolve`, and both membership commands. A vault ahead of `keys.json` is
    /// refused for all of them, because the roster they would re-encrypt to is built from a
    /// `keys.json` that is not the newest one this environment has had.
    Rewrite,
    /// Deliberately re-sign an older vault against this roster. `rotate`, and only `rotate`.
    Resign,
    /// Read as the common ancestor of a merge, contributing no value to what is written:
    /// `resolve`, and only `resolve`. Its own cell because an ancestor is *expected* to
    /// predate a membership change, so the refusal the other three apply to a vault behind
    /// the roster would wedge every merge that spans one.
    Ancestor,
}

/// Apply the drift policy for `intent` to an already-decrypted vault, warning or refusing.
///
/// One definition, called by every path - the one that reads `vault.enc` from disk and the
/// one that takes a side out of a merge conflict. `resolve` is where a second copy would
/// cost the most: its output is re-signed at the current version, so a side it accepts
/// becomes a vault every later read trusts.
fn check_drift(
    project: &bitfort_core::Project,
    vault: &Vault,
    roster: &Roster,
    env: &str,
    intent: Use,
) -> Result<()> {
    // Matched as a pair rather than as guarded arms over the drift alone. The policy is a
    // table of four intents against three drift states, and written as guards the cells that
    // fell through to a catch-all were invisible - a reader had to simulate the arm order to
    // learn what `Ahead` + `Resign` did. Every cell is named here, so adding a fifth intent
    // does not compile until each one has been decided.
    match (vault.drift(roster), intent) {
        (Drift::Current, _) => Ok(()),

        // An ancestor behind the roster is the ordinary case, not a fault: it precedes both
        // sides of the merge, so it precedes any membership change between them. Accepting it
        // is safe for the reason the intent exists - no value in the merged result comes from
        // the ancestor, only the knowledge of which keys existed before the branches diverged.
        (Drift::Behind { .. }, Use::Ancestor) => Ok(()),

        // Older than the roster: an amendment publishes `keys.json` before `vault.enc`, so
        // this is the state a crash between them leaves - and it is also what an older vault
        // restored by hand looks like, which may hold values a removed member knows. A
        // deliberate re-sign is the repair for both, and it says so first.
        (
            Drift::Behind {
                vault: from,
                roster: to,
            },
            Use::Resign,
        ) => {
            eprintln!(
                "warning: re-signing the '{env}' vault from roster v{from} to v{to}; check that \
                 it does not hold values a removed member knows"
            );
            // Naming the writer matters most when they are the member who was removed, which is
            // exactly what a crash inside `member rm` leaves: their file is authentic for the
            // roster it names, and `rotate` is about to adopt its contents.
            if let Some(p) = vault.provenance() {
                if roster.member_by_sign_pubkey(&p.sign_pubkey).is_none() {
                    eprintln!(
                        "warning: it was written by '{}', who is not in roster v{to}",
                        bitfort_core::roster::display_name(&p.signer)
                    );
                }
            }
            Ok(())
        }
        (Drift::Behind { vault, roster }, Use::Read | Use::Rewrite) => Err(Failure::hinted(
            format!(
                "the '{env}' vault was written for roster v{vault}, but keys.json is \
                 v{roster}.\nIt predates a membership change, so it may hold values a removed \
                 member knows, and it is refused. Re-signing it against the current roster \
                 completes an interrupted change; if the vault you want is a different one, \
                 restore it from git history first."
            ),
            suggested(project, env, "rotate"),
        )),

        // Newer than the roster, which no write path produces: `keys.json` is not the newest
        // roster this environment has had, so it was rolled back, checked out at an older
        // revision, or substituted. Reads refuse it too, and that is the point - a roster
        // downgrade is what the anti-rollback ceiling exists to catch, and outside a git
        // repository, or in a shallow one whose history refuses nothing, the ceiling cannot run. A vault stamped for a
        // version `keys.json` does not have is the only local evidence left, so serving its
        // values would hand a removed member's file to `run`. `Resign` is refused with the
        // rest: `rotate` re-encrypts to the roster on disk, which is the rolled-back one. So
        // is `Ancestor`: no real merge produces an ancestor newer than both its sides, so this
        // is the downgrade signal rather than an ordinary old file, and the ancestor decides
        // which side of the merge wins.
        (Drift::Ahead { vault, roster }, _) => Err(Failure::hinted(
            format!(
                "the '{env}' vault was written for roster v{vault}, but keys.json is \
                 v{roster}.\nkeys.json is older than the vault, so it has been rolled back, \
                 checked out at an older revision, or replaced - and a roster that old may \
                 still list a member v{vault} removed. Check out `.bitfort` whole, at one \
                 revision, so keys.json, chain.json and vault.enc come from the same commit. \
                 Do not `rotate`: it re-encrypts to the roster on disk."
            ),
            format!(
                "{} checkout HEAD -- {}",
                project.printed_git(),
                project.printed_path(&project.root().join(".bitfort"))
            ),
        )),
    }
}

/// `why`, a refusal of `env`'s signed files that a merge or rebase stopped on, with the way out
/// that keeps a commit written for an older roster off the remote. A merge keeps both commits
/// as parents, so pushing it publishes such a commit's vault to every member of the roster it
/// was written for, a member removed since included. A rebase replays the local commits on top
/// of the remote's, and the old ones stay behind. So: abort a merge and pull with `--rebase`;
/// in the rebase, take the environment folder from `HEAD` and repeat one's own changes on top
/// of it. Not `git checkout --ours`: that takes only the files that conflict, and a `keys.json`
/// the rebase applied without a conflict would stay the local one. Any other state gets no
/// steps: `during` names no merge or rebase.
fn rebase_way_out(
    project: &bitfort_core::Project,
    env: &str,
    during: Option<Operation>,
    why: &str,
) -> anyhow::Error {
    let steps = during.map(|during| {
        let git = project.printed_git();
        let dir = project.printed_path(&project.env_dir(env));
        let redo = format!(
            "repeat your own `bitfort set` or `bitfort member` changes, then `{git} add {dir}` \
             and `{git} rebase --continue`"
        );
        match during {
            Operation::Merge => (
                format!(
                    "Do not commit this merge: abort it and pull with `--rebase`. When the rebase \
                     stops on {dir}, take the remote's side of it with `{git} checkout HEAD -- \
                     {dir}`, {redo}."
                ),
                format!("{git} merge --abort && {git} pull --rebase"),
            ),
            Operation::Rebase => (
                format!("Take the remote's side of {dir}, which is `HEAD` in a rebase, {redo}."),
                format!("{git} checkout HEAD -- {dir}"),
            ),
        }
    });
    match steps {
        Some((steps, first)) => Failure::hinted(format!("{why}\n{steps}"), first),
        None => anyhow!(
            "{why}\nFinish or abort the git command that left the markers, or restore the file \
             from git history."
        ),
    }
}

/// Whether `err` is one that [`roster_conflict`] gives the way out of.
fn is_roster_conflict(err: &bitfort_core::Error) -> bool {
    use bitfort_core::Error::{CompetingMerge, Conflicted, NotMoved};
    matches!(err, Conflicted { .. } | CompetingMerge(_) | NotMoved { .. })
}

/// `err` from a check of the roster, with the way out of a [`roster_conflict`].
fn with_way_out(
    project: &bitfort_core::Project,
    env: &str,
    err: bitfort_core::Error,
) -> anyhow::Error {
    if is_roster_conflict(&err) {
        roster_conflict(project, env, &err)
    } else {
        err.into()
    }
}

/// The refusal for `err`, a roster or chain holding git conflict markers, or a roster that an open
/// merge would join to a competing one: two membership changes met, and a signed roster cannot be
/// merged line by line.
fn roster_conflict(
    project: &bitfort_core::Project,
    env: &str,
    err: &bitfort_core::Error,
) -> anyhow::Error {
    if let bitfort_core::Error::NotMoved { .. } = err {
        return not_moved(project, err);
    }
    let during = project.operation_in_progress();
    let why = match (err, during) {
        (bitfort_core::Error::Conflicted { .. }, _) => {
            format!("{err}: two membership changes met, and bitfort cannot merge rosters.")
        }
        (err, Some(_)) => err.to_string(),
        (err, None) => {
            return Failure::hinted(
                format!(
                    "{err}\nDo not commit this cherry-pick or squash: undo it, and repeat the \
                     change with `bitfort` commands on this branch."
                ),
                format!("{} reset --merge", project.printed_git()),
            )
        }
    };
    rebase_way_out(project, env, during, &why)
}

/// The refusal for `err`, an environment in the format before 0.7 that came into an upgraded project.
/// The check comes first: `rotate --upgrade` signs what is there, a value of a forger too.
fn not_moved(project: &bitfort_core::Project, err: &bitfort_core::Error) -> anyhow::Error {
    let undo = match project.operation_in_progress() {
        Some(Operation::Merge) => format!(
            "Undo the merge with `{} merge --abort`.",
            project.printed_git()
        ),
        _ => "Take the merge that brought it in out of the history: a revert does not help.".into(),
    };
    anyhow!(
        "{err}.\nCheck first: if your team did not make this environment, do not upgrade it. {undo} \
         Where that is not possible, remove its folder, and set BITFORT_ANCHOR to `<trust \
         anchor>/<project id>`, with the published anchor, in every clone and every CI job.\nIf \
         your team made it, the holder of the trust anchor, who has to be a maintainer in it, can \
         run `bitfort rotate --upgrade`."
    )
}

/// The refusal for `err`, a conflict whose other side is in no commit that git names, as
/// `git stash pop`, `git am` and `git cherry-pick --no-commit` leave it.
fn unknown_side(
    project: &bitfort_core::Project,
    env: &str,
    err: &bitfort_core::Error,
) -> anyhow::Error {
    let why = format!(
        "{err}, so bitfort cannot check that its secrets may go to every member of this roster.\n\
         Take the environment folder from `HEAD`, and repeat your own `bitfort set` or `bitfort \
         member` changes."
    );
    let dir = project.printed_path(&project.env_dir(env));
    Failure::hinted(
        why,
        format!("{} checkout HEAD -- {dir}", project.printed_git()),
    )
}

/// The refusal for `err`, a conflict in the vault at the path it had before one side moved the
/// project folder. Once both sides have the folder in one place, git stops on the vault there, and
/// `resolve` has its two versions.
fn moved_in_merge(
    project: &bitfort_core::Project,
    env: &str,
    err: &bitfort_core::Error,
) -> anyhow::Error {
    let undo = match project.operation_in_progress() {
        Some(Operation::Merge) => "merge --abort",
        Some(Operation::Rebase) => "rebase --abort",
        None => "reset --merge",
    };
    let git = project.printed_git();
    let path = match err {
        bitfort_core::Error::MovedInMerge { path, .. } => dotenv::pathspec(path),
        _ => None,
    };
    let path = path.as_deref().unwrap_or("'<PATH>'");
    Failure::hinted(
        format!(
            "{err}.\nUndo it, move the folder in the same way on the branch that did not move it and \
             commit that. Then join the branches with `git merge`, not with a rebase, and run \
             `{}`. To keep only the vault in the new folder, run `{git} rm -- {path}` instead: the \
             changes made at the old path are then lost.",
            suggested(project, env, "resolve")
        ),
        format!("{git} {undo}"),
    )
}

/// Refuse `side` of a conflict when `vault` was written for an older roster than `roster`,
/// with the way out that keeps it off the remote. [`check_drift`]'s refusal names `bitfort
/// rotate`, which cannot open a vault that holds conflict markers.
fn stale_side(
    project: &bitfort_core::Project,
    env: &str,
    side: Side,
    vault: &Vault,
    roster: &Roster,
) -> Result<()> {
    let Drift::Behind {
        vault: written,
        roster: current,
    } = vault.drift(roster)
    else {
        return Ok(());
    };
    let during = project.operation_in_progress();
    // A merge holds the local branch as our side; a rebase replays the local commits as theirs.
    let whose = match (during, side) {
        (Some(Operation::Merge), Side::Ours) | (Some(Operation::Rebase), Side::Theirs) => format!(
            "\nIt is your commit, written before you pulled the change. Do not push it: its \
             vault opens for every member of v{written}, among them anyone v{current} removed."
        ),
        (Some(_), _) => {
            "\nIt came from the remote, written before the membership change on your side.".into()
        }
        (None, _) => String::new(),
    };
    let why = format!("it was written for roster v{written}, but keys.json is v{current}.{whose}");
    Err(rebase_way_out(project, env, during, &why))
}

/// `path`, a path in the project, as a command typed in the current folder names it: by its
/// path from the project root there, as git prints it, and by its full path from anywhere
/// else, where the shorter one names another file.
fn typed(project: &bitfort_core::Project, path: &Path) -> std::path::PathBuf {
    let at_root = git::is_current_dir(project.root());
    match path.strip_prefix(project.root()) {
        Ok(relative) if at_root => relative.to_path_buf(),
        _ => path.to_path_buf(),
    }
}

/// Report that git has no conflict for this vault, and refuse when the file says otherwise.
///
/// The two states read the same on disk and mean opposite things. A clean vault is simply
/// nothing to do. A vault carrying conflict markers that git has no unmerged entry for is a
/// merge state that was dropped (`git add` on the path, or a committed merge) or that never
/// came from a merge at all - and the inputs `resolve` needs are gone with it. Merging what
/// the file holds is what this command no longer does, because those bytes are chosen by
/// whoever wrote them, so the only honest answer is to refuse and name the way back.
fn no_conflict_to_resolve(
    project: &bitfort_core::Project,
    env: &str,
    verified: &Verified,
) -> Result<()> {
    if !project.vault_awaits_merge(env, verified)? {
        outln!("No merge conflict in the '{env}' vault; nothing to resolve.")?;
        return Ok(());
    }
    // Outside a repository there is no index to restore a merge from, so `git checkout
    // --merge` would be the wrong thing to name.
    if !project.in_git_work_tree()? {
        return Err(Failure::hinted(
            format!(
                "the '{env}' vault carries conflict markers, but this project is not in a git \
                 repository.\nA merge is resolved from what git recorded for it, never from the \
                 markers in the file, so there is nothing here to merge. Take the copy you want \
                 from wherever this file came from."
            ),
            "age -d -i <your key> vault.enc",
        ));
    }
    Err(Failure::hinted(
        format!(
            "the '{env}' vault carries conflict markers, but git has no conflict for it.\nA \
             merge is resolved from what git recorded for it, never from the markers in the \
             file, so there is nothing here to merge. Restoring the conflict brings back the \
             two sides and their common ancestor; if the merge was already committed, redo it."
        ),
        format!(
            "{} checkout --merge -- {}",
            project.printed_git(),
            project.printed_path(&project.vault_path(env))
        ),
    ))
}

/// Refuse a conflict git holds that does not have two versions to merge, naming what it does
/// hold and the git command that settles it.
///
/// Every shape here needs a decision the merge cannot make: whether the environment still
/// exists. And the "keep it" command is `git add`, not `git checkout --ours` - in a
/// modify/delete conflict the surviving side is already in the working tree, so a checkout is
/// a no-op that leaves the path unmerged and the next `git commit` refusing.
fn incomplete_conflict(
    project: &bitfort_core::Project,
    env: &str,
    ancestor: bool,
    ours: bool,
    theirs: bool,
) -> anyhow::Error {
    let what = match (ancestor, ours, theirs) {
        (true, true, false) => "it was deleted on their branch and changed on ours",
        (true, false, true) => "it was deleted on our branch and changed on theirs",
        (true, false, false) => "both branches deleted it, or renamed it apart",
        (false, true, false) => "only our branch has one",
        (false, false, true) => "only their branch has one",
        // `load_vault_conflict` builds this only from an unmerged entry that is missing a
        // side, so every reachable shape is named above.
        _ => "git holds only part of it",
    };
    // With no copy on either side there is nothing to stage, so `git rm` is the only move.
    let (decision, command) = match (ours, theirs) {
        (false, false) => (
            "Accept the deletion with `git rm`, then commit the merge.".to_string(),
            "rm",
        ),
        _ => (
            format!(
                "Decide whether the environment still exists. Keep {} copy by staging it with \
                 the command below, or accept the deletion with `git rm`, then commit the merge.",
                if ours { "our" } else { "their" }
            ),
            "add",
        ),
    };
    Failure::hinted(
        format!("there are not two versions of the '{env}' vault to merge: {what}.\n{decision}"),
        format!(
            "{} {command} {}",
            project.printed_git(),
            project.printed_path(&project.vault_path(env))
        ),
    )
}

/// Apply this layer's policy to the common ancestor core authenticated, and warn when there
/// is none to merge against.
///
/// Both no-ancestor cases warn, and neither is safe. It is tempting to read an add/add
/// conflict as harmless - both branches created the vault, so what could have been deleted
/// between them? - and that reading is wrong. Git reports no stage 1 when the *merge base
/// commit* does not hold the path, which is what any branch taken before the vault existed
/// produces. Its side can still carry a vault restored from history, and the two-way union
/// then brings back a secret the other branch withdrew (finding 1.7). Reproduced.
fn merge_base(
    project: &bitfort_core::Project,
    base: MergeBase,
    verified: &Verified,
    env: &str,
) -> Result<Option<Vault>> {
    let union = "so both sides are merged whole, and a secret `unset` on one branch can come \
                 back. Check the summary below against what you expect to be in this \
                 environment";
    match base {
        MergeBase::Found(vault) => {
            check_drift(project, &vault, &verified.roster, env, Use::Ancestor).with_context(
                || format!("the common ancestor of the '{env}' conflict cannot be merged against"),
            )?;
            Ok(Some(*vault))
        }
        MergeBase::Absent => {
            eprintln!(
                "warning: the two branches have no common version of the '{env}' vault - one of \
                 them starts before the vault existed - {union}."
            );
            Ok(None)
        }
        MergeBase::Unusable(why) => {
            eprintln!(
                "warning: the common ancestor of the '{env}' vault cannot be read ({why}), {union}."
            );
            Ok(None)
        }
    }
}

/// How a conflicting key differs, for the list a user must choose a side from. Says which
/// side deleted it, and quotes no value.
fn conflict_shape(conflict: &Conflict) -> &'static str {
    match (conflict.ours.is_some(), conflict.theirs.is_some()) {
        (false, true) => "deleted here, changed on theirs",
        (true, false) => "changed here, deleted on theirs",
        // Both present is the ordinary case; both absent agrees, so the merge never reports it.
        _ => "changed on both sides",
    }
}

/// Read the environment's vault, authenticate it against `verified`, and apply the drift
/// policy for `intent`.
fn open_vault(
    project: &bitfort_core::Project,
    env: &str,
    key: &impl AsRef<DecryptionKey>,
    verified: &Verified,
    intent: Use,
) -> Result<Vault> {
    let vault = project
        .load_vault(env, key, verified)
        .map_err(|e| match e {
            e @ bitfort_core::Error::Conflicted { .. } => {
                let resolve = suggested(project, env, "resolve");
                let why = format!(
                    "{e}: a merge or rebase stopped on it\n`{resolve}` merges its two sides from \
                     what git recorded for them."
                );
                Failure::hinted(why, resolve)
            }
            e @ bitfort_core::Error::OpenMerge { .. } => {
                Failure::hinted(e.to_string(), suggested(project, env, "resolve"))
            }
            e @ bitfort_core::Error::MovedInMerge { .. } => moved_in_merge(project, env, &e),
            e @ bitfort_core::Error::NotARecipient => anyhow!(e).context(format!(
                "you are not a member of '{env}', so its vault does not open\nA maintainer adds \
                 you with the invite that `bitfort keygen` prints.\nThe key of an agent opens \
                 only the environment it was made for."
            )),
            e => e.into(),
        })?;
    check_drift(project, &vault, &verified.roster, env, intent)?;
    match project.vault_replaced_by(verified, &vault, key) {
        Ok(replaced) => check_replay(project, env, replaced, intent)?,
        Err(
            e @ bitfort_core::Error::OldVaultFormat {
                former_member: true,
                ..
            },
        ) if intent == Use::Resign => eprintln!(
            "warning: {e}. Before you commit, check with `git log` that your team made the last \
             change to the vault: a copy from another branch can hold values that a member here \
             must not read"
        ),
        Err(e @ bitfort_core::Error::OldVaultFormat { .. }) => {
            return Err(old_format(project, env, &e))
        }
        Err(e) => return Err(e.into()),
    }
    Ok(vault)
}

/// The refusal for `err`, a conflict with a 0.3 vault on one side. A rebase done again would replay
/// the commit that holds it again, so only a merge brings in the vault that `rotate` wrote. Where
/// that branch holds no 0.4 vault, `rotate` signs one copied from another branch with no warning, so
/// the check comes first here.
fn old_format_side(
    project: &bitfort_core::Project,
    env: &str,
    err: &bitfort_core::Error,
) -> anyhow::Error {
    let git = project.printed_git();
    let log = vault_log(project, env);
    let rotate = suggested(project, env, "rotate");
    let again = |abort| {
        format!(
            "Stop with `{git} {abort} --abort`.\nOn the branch that holds the 0.3 vault, check with \
             `{log}` that your team made the last change to it: a copy from another branch \
             can hold values that a member there must not read.\nThen run `{rotate}` and \
             commit, and join the branches with `git merge`."
        )
    };
    let way_out = match project.operation_in_progress() {
        Some(Operation::Merge) => again("merge"),
        Some(Operation::Rebase) => again("rebase"),
        None => format!(
            "Undo it with `{git} reset --merge`, and repeat the change with `bitfort` commands on \
             this branch."
        ),
    };
    anyhow!("one side of the '{env}' conflict cannot be merged: {err}.\n{way_out}")
}

/// The refusal for `err`, a 0.3 vault where the history holds a 0.4 one. For `rotate` too: it
/// would encrypt the vault again to this roster, which need not be the one it was written for.
/// Where there is no 0.4 one to restore, `rotate` warns instead, and is the way out.
fn old_format(
    project: &bitfort_core::Project,
    env: &str,
    err: &bitfort_core::Error,
) -> anyhow::Error {
    let rotate = suggested(project, env, "rotate");
    let way_out = match err {
        bitfort_core::Error::OldVaultFormat {
            former_member: true,
            ..
        } => format!(
            "Check with `{}` that your team made the last change to it. Then run \
             `{rotate}` and commit.",
            vault_log(project, env)
        ),
        bitfort_core::Error::OldVaultFormat { commit, .. } => format!(
            "Restore the 0.4 one with `{} checkout {} -- {}`, then run `{rotate}`. It \
             does not hold a value that was set with 0.3 after that commit: set such a value again.",
            project.printed_git(),
            git::short(commit),
            project.printed_path(&project.vault_path(env))
        ),
        _ => format!("Restore the 0.4 one from git history, then run `{rotate}`."),
    };
    anyhow!(
        "{err}.\nA 0.3 vault does not say which roster it was written for, so it can be a copy from \
         another branch, and it is refused. {way_out} Every member must use bitfort 0.4 or later."
    )
}

/// Apply the replay policy for `intent` to a vault, given what replaced the version it repeats
/// (see [`bitfort_core::Project::vault_replaced_by`]). One that repeats a version a later
/// commit replaced is an older file put back: authentic, and written for this roster, so only
/// git history shows it, and its values may be ones changed since. Refused like a vault behind
/// the roster; `rotate` re-signs it with a warning, the repair when that older version is the
/// one wanted. Only a commit that holds a version has one to restore: `git checkout` of a
/// commit that removed the file fails. A version held only in another folder (the one the
/// project moved from, or a copy) is read from there with `git cat-file`, which writes the bytes
/// the commit holds.
fn check_replay(
    project: &bitfort_core::Project,
    env: &str,
    replay: Option<Replay>,
    intent: Use,
) -> Result<()> {
    let Some(replay) = replay else {
        return Ok(());
    };
    let repeats = repeats(&replay);
    let what = replaced(&replay.by);
    match intent {
        Use::Resign => {
            eprintln!(
                "warning: re-signing the '{env}' vault, which {repeats} ({what}); \
                 check that it holds the values you want"
            );
            Ok(())
        }
        Use::Read | Use::Rewrite | Use::Ancestor => {
            let git = project.printed_git();
            let vault = project.vault_path(env);
            let path = project.printed_path(&vault);
            // The command that restores the newer version, where there is one to restore.
            let restore = match &replay.by {
                Replacement::Newer(commit) => Some(format!(
                    "{git} checkout {} -- {path}",
                    bitfort_core::git::short(commit)
                )),
                Replacement::Moved { commit, from } => {
                    let mut object =
                        std::ffi::OsString::from(format!("{}:", bitfort_core::git::short(commit)));
                    object.push(bitfort_core::git::path_from_bytes(from));
                    // Git on macOS composes the Unicode of an argument, and a commit can hold
                    // the name decomposed.
                    let compose = if from.is_ascii() {
                        ""
                    } else {
                        " -c core.precomposeunicode=false"
                    };
                    // The shell opens the file, from the current folder, so by its full path.
                    dotenv::shell_word(&object)
                        .zip(dotenv::shell_word(vault.as_os_str()))
                        .map(|(object, path)| {
                            format!("{git}{compose} cat-file blob {object} > {path}")
                        })
                }
                _ => None,
            };
            let advice = match (&restore, &replay.by) {
                (Some(restore), _) => format!("Restore the newer one with `{restore}`."),
                (None, Replacement::Newer(_) | Replacement::Moved { .. }) => {
                    "Restore the newer one from git history.".into()
                }
                (None, _) => {
                    format!("See `{}` before you re-sign it.", vault_log(project, env))
                }
            };
            let who = if replay.encrypted_again {
                "anyone who can open the vault can encrypt an older one again"
            } else {
                "anyone who can commit can put an older file back"
            };
            let refused = format!(
                "the '{env}' vault {repeats}: {what}.\nIts values may have been changed since - a \
                 rotated credential, say - and {who}, so it is refused. {advice}"
            );
            let rotate = suggested(project, env, "rotate");
            if restores_before_rotate(&replay) {
                let refused = format!(
                    "{refused} Then run `{rotate}`: a check with no identity, as in CI, \
                     cannot see that this file is the older one."
                );
                return Err(match restore {
                    Some(restore) => Failure::hinted(refused, restore),
                    None => anyhow!(refused),
                });
            }
            Err(Failure::hinted(
                format!("{refused} If this older version is the one you want, re-sign it."),
                rotate,
            ))
        }
    }
}

/// Whether someone encrypted an older version again and there is a newer one to restore. Nobody
/// makes such a file by accident, so the way out starts with the newer version, never with
/// `rotate`, which would sign the older values again.
fn restores_before_rotate(replay: &Replay) -> bool {
    replay.encrypted_again && matches!(replay.by, Replacement::Newer(_) | Replacement::Moved { .. })
}

/// How a replayed vault repeats an older one, for the messages about it.
fn repeats(replay: &Replay) -> &'static str {
    if replay.encrypted_again {
        "repeats an older version, encrypted again"
    } else {
        "repeats an older version"
    }
}

/// What the commit that replaced a repeated version did, for the messages about it.
fn replaced(replacement: &Replacement) -> String {
    match replacement {
        Replacement::Newer(commit) => {
            format!(
                "commit {} holds a newer one",
                bitfort_core::git::short(commit)
            )
        }
        // Not the path: a commit chose it, and it can hold control characters.
        Replacement::Moved { commit, .. } => format!(
            "commit {} holds a newer one in another folder",
            bitfort_core::git::short(commit)
        ),
        Replacement::Removed(commit) => format!(
            "commit {} removed it or replaced it with a file that is no vault, and no later \
             version would pass this check",
            bitfort_core::git::short(commit)
        ),
        Replacement::Replaced(commit) => format!(
            "commit {} replaced it, and no later version would pass this check",
            bitfort_core::git::short(commit)
        ),
    }
}

fn discover(start: Option<&Path>) -> Result<bitfort_core::Project> {
    let start = match start {
        Some(d) => d.to_path_buf(),
        None => std::env::current_dir().context("cannot determine current directory")?,
    };
    let project = bitfort_core::Project::discover(&start).map_err(|e| {
        // `bitfort init` fixes a missing project, not an unresolvable `--dir`; withhold the
        // hint when the start path itself doesn't exist so we don't suggest the wrong fix.
        if start.exists() {
            Failure::hinted(e.to_string(), "bitfort init")
        } else {
            e.into()
        }
    })?;
    // Every command that opens a project asks git about it.
    warn_skipped("git");
    Ok(project)
}

/// Load the key for a read path, adding a hint about the headless path when none is configured
/// (docs/SPEC.md §3.1). Only then: a configured source that fails reports its own error, and
/// `keygen` would fail on that source too.
fn load_key() -> Result<LocalKey> {
    find_key_hinted()?.ok_or_else(|| {
        Failure::hinted(
            format!(
                "no identity available\nA local key is needed here; in CI/headless {}.",
                set_env_advice(&keystore::empty_identity_vars())
            ),
            "bitfort keygen",
        )
    })
}

/// Load the identity for a write path: [`load_key`], with a read-only key refused.
fn load_identity() -> Result<Identity> {
    Ok(load_key()?.into_identity()?)
}

/// Adopt the existing identity if one is configured, else generate and store a new one.
/// The flag says whether it was generated. A read-only key is refused, not replaced.
fn acquire_identity() -> Result<(Identity, bool)> {
    match find_key_hinted()? {
        Some(key) => Ok((key.into_identity()?, false)),
        None => {
            let id = Identity::generate()?;
            keystore::store_identity(&id)?;
            Ok((id, true))
        }
    }
}

/// [`keystore::find_key`], with a keyring backend failure (e.g. no Secret Service on a headless
/// box) surfaced with the headless-path hint rather than a raw error (docs/SPEC.md §3.1). Any
/// other error comes from a configured source and names it, so it passes as is.
/// [`VaultState::classify_identity`] sorts the same errors for the vault line.
fn find_key_hinted() -> Result<Option<LocalKey>> {
    keystore::find_key().map_err(|e| match e {
        bitfort_core::Error::Keyring(_) => anyhow!(
            "{e}\nNo usable identity source: {}.",
            no_keyring_advice(&keystore::empty_identity_vars())
        ),
        e => e.into(),
    })
}

/// What to do when no env source is configured and the OS keyring cannot be used. One text, so
/// the vault line and the error of the read and write paths give the same advice.
fn no_keyring_advice(empty: &[&str]) -> String {
    format!(
        "on a headless box {}; on a dev machine make the OS keyring available",
        set_env_advice(empty)
    )
}

/// The advice to set the env source. `empty` names the variables that are set to an empty
/// string, which counts as unset (docs/SPEC.md §3.1). A CI job from a fork gets its secrets
/// that way, and advice to set variables that its log shows as set reads as already followed.
fn set_env_advice(empty: &[&str]) -> String {
    let advice = format!("set {} and {}", keystore::ENV_ENC, keystore::ENV_SIGN);
    if empty.is_empty() {
        return advice;
    }
    format!(
        "{advice} (an empty variable counts as unset, and these are empty: {})",
        empty.join(", ")
    )
}

/// Verify the target env's roster and confirm the local identity is a maintainer in it -
/// the shared precondition for every roster-mutating command (docs/SPEC.md §5.2-§5.4).
/// Returns the local identity and the verified current roster.
fn authorize_maintainer(opened: &Opened, action: &str) -> Result<(Identity, Verified)> {
    let current = opened.verified_to_write(action)?;
    let identity = load_identity()?;
    let own = current
        .roster
        .member_by_sign_pubkey(&identity.sign_pubkey());
    if own.is_none_or(|m| m.role != Role::Maintainer) {
        bail!(
            "only a maintainer of '{}' can change its membership",
            opened.env
        );
    }
    // Before anything is asked or generated.
    if current.roster.has_two_signatures() && own.is_some_and(|m| m.pq_pubkey().is_none()) {
        bail!(
            "the roster of '{0}' does not have your post-quantum key, so you cannot sign for it \
             yet\nRun `bitfort keygen` and send the invite to another maintainer of '{0}', who \
             runs `{1}`.",
            opened.env,
            suggested(&opened.project, &opened.env, "member add <invite>")
        );
    }
    Ok((identity, current))
}

/// The display name the acting identity uses in the current roster (for the signature and
/// `added_by`), falling back to `$USER` if somehow absent.
fn acting_member_name(current: &Roster, identity: &Identity) -> String {
    let sign_pubkey = identity.sign_pubkey();
    current
        .member_by_sign_pubkey(&sign_pubkey)
        .map(|m| m.name.clone())
        .unwrap_or_else(|| resolve_name(None))
}

/// Persist a roster amendment: record the superseded roster in the chain, write the new
/// roster, and re-encrypt the vault to it. The vault is decrypted with `identity` (a current
/// recipient) and re-encrypted to `next`, so added members gain access and removed ones lose
/// it.
///
/// All three files land through one staged write, which is also where the order and the
/// crash-window reasoning live: see `Project::commit_amendment`.
///
/// `Invite::validate_keys` rejects malformed key material before any of it, so a bad
/// `enc_pubkey` fails while every file still holds its old bytes.
fn reencrypt_to_new_roster(
    project: &bitfort_core::Project,
    env: &str,
    identity: &Identity,
    current: &Verified,
    next: &Roster,
) -> Result<()> {
    // The vault on disk was written for `current`, so it authenticates against that roster;
    // it is re-signed for `next` on the way back out. Every membership command re-encrypts,
    // so every one of them treats a vault that is not `current`'s the same way.
    let vault = open_vault(project, env, identity, current, Use::Rewrite)?;
    project.commit_amendment(env, current, next, &vault, identity)?;
    Ok(())
}

/// The display name the anchor holder already uses in one of the verified `rosters` (matched
/// by signing key), so new environments reuse it instead of re-deriving from `$USER`.
fn anchor_member_name(verified: &[Verified], identity: &Identity) -> Option<String> {
    let sign_pubkey = identity.sign_pubkey();
    verified
        .iter()
        .find_map(|v| v.roster.member_by_sign_pubkey(&sign_pubkey))
        .map(|m| m.name.clone())
}

/// The kind of the anchor holder in the first of the verified `rosters` that marks them as
/// something else than a person, so that they do not become one in a new environment. Else a
/// person where one of them says so.
fn anchor_member_kind(verified: &[Verified], identity: &Identity) -> Kind {
    let sign_pubkey = identity.sign_pubkey();
    verified
        .iter()
        .filter_map(|v| v.roster.member_by_sign_pubkey(&sign_pubkey))
        .map(Member::kind)
        // The first of the ones with the lowest number.
        .min_by_key(|kind| match kind.as_str() {
            "unknown" => 2,
            "person" => 1,
            _ => 0,
        })
        .unwrap_or(Kind::UNKNOWN)
}

fn resolve_name(explicit: Option<String>) -> String {
    // Filter each source as it is tried. Filtering only the final Option let a set-but-empty
    // `USER` win the `or_else` chain and then fall straight through to "owner", never
    // reaching `USERNAME`.
    let usable = |s: String| {
        let trimmed = s.trim().to_string();
        Some(trimmed).filter(|t| !t.is_empty())
    };
    // A derived default is not something the user typed, so a `$USER` the name rule refuses
    // falls through to the next source instead of failing the command. An explicit `--name`
    // is returned as given, and the caller refuses it, because there the user can fix it.
    let derived = |var: &str| {
        std::env::var(var)
            .ok()
            .and_then(usable)
            .filter(|n| bitfort_core::roster::validate_member_name(n).is_ok())
    };
    explicit
        .and_then(usable)
        .or_else(|| derived("USER"))
        .or_else(|| derived("USERNAME"))
        .unwrap_or_else(|| "owner".to_string())
}

/// The error of a command that names a secret the vault does not hold.
fn no_secret(vault: &Vault, key: &str, env: &str) -> anyhow::Error {
    let keys = vault.vars().keys().map(String::as_str);
    not_found(format!("no secret named `{key}` in '{env}'"), key, keys)
}

/// `err`, with the nearest environment when it is [`bitfort_core::Error::UnknownEnv`].
fn unknown_env(err: bitfort_core::Error) -> anyhow::Error {
    match &err {
        bitfort_core::Error::UnknownEnv { name, known } => {
            not_found(err.to_string(), name, known.iter().map(String::as_str))
        }
        _ => err.into(),
    }
}

/// `message`, and the one of `known` that `name` looks like, where there is one. Never a command
/// to paste: after `unset` or `member rm` it could remove the wrong one.
fn not_found<'a>(
    message: String,
    name: &str,
    known: impl Iterator<Item = &'a str>,
) -> anyhow::Error {
    match nearest(name, known) {
        Some(near) => anyhow!("{message}\ndid you mean `{near}`?"),
        None => anyhow!(message),
    }
}

/// The name in `known` that differs from `name` by a typing slip: another case, a start of the
/// name that fits no other, or up to a third of its characters added, missing, wrong or swapped.
fn nearest<'a>(name: &str, known: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let typed: Vec<char> = name.to_lowercase().chars().collect();
    // A long name is no slip, and the comparison takes time with the product of the lengths.
    if typed.len() < 2 || typed.len() > 128 {
        return None;
    }
    let known: Vec<(&str, Vec<char>)> = known
        .map(|k| (k, k.to_lowercase().chars().take(128).collect()))
        .collect();
    let mut starts = known.iter().filter(|(_, k)| k.starts_with(&typed));
    if let (Some((only, _)), None) = (starts.next(), starts.next()) {
        return Some(only);
    }
    known
        .iter()
        .map(|(k, chars)| (edits(&typed, chars), *k))
        .filter(|(n, _)| *n <= (typed.len() / 3).max(1))
        .min_by_key(|(n, _)| *n)
        .map(|(_, k)| k)
}

/// How many characters to add, drop, replace or swap with the next one to turn `a` into `b`.
fn edits(a: &[char], b: &[char]) -> usize {
    let mut rows = vec![(0..=b.len()).collect::<Vec<_>>()];
    for i in 1..=a.len() {
        let mut row = vec![i];
        for j in 1..=b.len() {
            let mut n = (rows[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]))
                .min(rows[i - 1][j] + 1)
                .min(row[j - 1] + 1);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                n = n.min(rows[i - 2][j - 2] + 1);
            }
            row.push(n);
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

/// Spaces to pad `plain`'s visible width out to `width`. Used for table columns whose
/// rendered cells may carry ANSI color, which would make `{:<width$}` misalign.
fn pad(plain: &str, width: usize) -> String {
    " ".repeat(width.saturating_sub(plain.chars().count()))
}

/// Refuse to *store* a variable that decides how a process runs (docs/SPEC.md §7), for `set`
/// and `import`. The earlier, friendlier half of the rule: a name that could never be used
/// does not reach the vault in the first place.
fn refuse_process_control(key: &str) -> Result<()> {
    if !bitfort_core::vault::is_process_control_key(key) {
        return Ok(());
    }
    Err(anyhow!(
        "`{key}` controls how a process runs, not what it reads, so the vault will not hold \
         it.\nAnyone who can write the vault could otherwise run their own code in every \
         teammate's `bitfort run`. Set it in the environment you launch bitfort from instead."
    ))
}

/// Refuse to *use* a vault that already holds such a variable, for every command that turns
/// vault contents into a process environment. `action` names what is refused.
///
/// `set` and `import` cannot store one, so reaching this takes a member writing the payload
/// through `bitfort-core` directly - which is the attacker the rule exists for, since a
/// signature identifies a vault's author and does not license that author to run code on a
/// teammate's machine. Three commands qualify, not one: `run` injects the values into a child,
/// `export` emits text that `eval` or a dotenv loader turns into the same environment a step
/// later, and `resolve` would re-sign such a name out of a hostile conflict side under the
/// local identity, making it look authentic from then on.
///
/// `bitfort-core` still *stores* the name deliberately, so a vault holding one stays readable
/// and `list` and `status` can show what has to be removed.
fn refuse_process_control_vars(
    project: &bitfort_core::Project,
    env: &str,
    vault: &Vault,
    action: &str,
) -> Result<()> {
    let Some(key) = vault.process_control_key() else {
        return Ok(());
    };
    Err(Failure::hinted(
        format!(
            "the vault holds `{key}`, which controls how a process runs rather than what it \
             reads.\nWhoever wrote it could otherwise run their own code wherever these values \
             land, so bitfort refuses to {action}. Remove it from the vault; if the process \
             really needs it, set it in the environment you launch bitfort from."
        ),
        suggested(project, env, &format!("unset {key}")),
    ))
}

/// Read the value for `key` when the assignment carried none.
///
/// On a terminal, prompt without echo through `/dev/tty` - gated on stdin rather than on
/// [`Ui::can_prompt`], because the prompt does not use stdout and stays correct under
/// `bitfort set KEY > file`. Off a terminal, take the value from stdin: without this there
/// is no headless way to set a secret except putting it in argv, where the whole machine can
/// read it out of the process list. `rpassword` would fail there anyway, with
/// `Device not configured` on a host with no controlling terminal, or by ignoring the
/// redirect and reading the terminal on a host that has one.
///
/// Everything stdin holds is the value, minus one trailing newline, so a multi-line secret
/// survives and `echo "$SECRET" | bitfort set KEY` does not store the shell's newline.
fn read_value(ui: &Ui, key: &str, hint: impl Fn(&str) -> String) -> Result<String> {
    if ui.stdin_is_terminal() {
        let answer =
            secret_prompt::read(&format!("Value for {key}: ")).context("failed to read value")?;
        return match answer {
            Some(value) if value.is_empty() => Err(Failure::hinted(
                format!("no value for `{key}`, so nothing changed\nTo store an empty one, write:"),
                hint(&format!("set {key}=")),
            )),
            Some(mut value) => Ok(std::mem::take(&mut *value)),
            None => Err(Failure::hinted(
                "the value has more than one line, so nothing was stored\nThe prompt takes one \
                 line, and the other pasted lines were discarded. Read the value from a file:",
                hint(&format!("set {key} < <FILE>")),
            )),
        };
    }
    use std::io::Read as _;

    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .context("failed to read the value from stdin")?;
    // The line ending comes off before the emptiness test, not after: `echo |` and
    // `echo "$UNSET" |` both send exactly "\n", and that is the same mistake as sending
    // nothing. `\r` is only part of the ending when a `\n` followed it; a lone trailing
    // `\r` belongs to the value.
    let value = match buf.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => buf.as_str(),
    };
    if value.is_empty() {
        // Naming the key is safe; naming what stdin held is not.
        return Err(Failure::hinted(
            format!(
                "no value for `{key}` on stdin\nstdin is not a terminal, so the value has to \
                 be piped in; write `{}` to store an empty one",
                hint(&format!("set {key}="))
            ),
            format!("printf %s \"$SECRET\" | {}", hint(&format!("set {key}"))),
        ));
    }
    Ok(value.to_string())
}

fn warn_oversized(vault: &Vault) {
    for key in vault.oversized_keys() {
        eprintln!(
            "warning: {key} exceeds {} KiB; oversized values can exceed OS env limits at spawn",
            VALUE_SIZE_WARN / 1024
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_member_rm_hint_is_one_command_for_any_name() {
        for (name, command) in [
            ("bob", "member rm bob --yes"),
            ("Bob Smith", "member rm 'Bob Smith' --yes"),
            ("x; touch pwned", "member rm 'x; touch pwned' --yes"),
            ("it's", r"member rm 'it'\''s' --yes"),
            ("-dash", "member rm --yes -- -dash"),
            ("a\u{1b}[2K", "member rm <name> --yes"),
        ] {
            assert_eq!(member_command("rm", name, " --yes"), command);
        }
    }

    #[test]
    fn a_near_name_is_found_and_a_different_one_is_not() {
        let keys = ["API_KEY", "DATABASE_URL", "S3_BUCKET", "S3_REGION"];
        for (typed, want) in [
            ("api_key", Some("API_KEY")),
            ("API_KYE", Some("API_KEY")),
            ("APIKEY", Some("API_KEY")),
            ("DATABASE", Some("DATABASE_URL")),
            ("DATABSE_URL", Some("DATABASE_URL")),
            // Two names start this way, so neither is meant more than the other.
            ("S3_", None),
            ("STRIPE_SECRET", None),
            ("X", None),
            ("", None),
        ] {
            assert_eq!(nearest(typed, keys.into_iter()), want, "{typed}");
        }
        assert_eq!(nearest("API_KEY", std::iter::empty()), None);
        assert_eq!(nearest(&"A".repeat(5000), keys.into_iter()), None);
    }

    #[test]
    fn the_time_on_a_terminal_has_no_seconds() {
        assert_eq!(
            to_the_minute("2026-12-26T19:44:07Z"),
            "2026-12-26 19:44 UTC"
        );
        for other in ["2026-12-26T19:44:07+01:00", "soon", ""] {
            assert_eq!(to_the_minute(other), other);
        }
        let hostile = "2026-12-26T\u{1b}[2K\r7Z";
        assert_eq!(hostile.len(), "2026-12-26T19:44:07Z".len() - 2);
        for hostile in [hostile, "\u{1b}[2K-12-26T19:44:07Z", "é026-12-26T19:44:07Z"] {
            let shown = to_the_minute(hostile);
            assert!(shown.chars().all(|c| !c.is_control()), "{shown:?}");
        }
    }

    /// dotenvx 1.56.0 is the first that runs no command the repository chose: before it, a folder
    /// name or a key from dotenvx Ops can. A version that does not read as one is refused.
    #[test]
    fn dotenvx_from_1_56_is_supported() {
        for version in ["1.56.0", "1.75.1", "2.0.0", "2.38.2", "3.0.0-rc1", "10.0"] {
            assert!(dotenvx_is_supported(version), "{version}");
        }
        for version in [
            "1.55.1",
            "1.54.1",
            "1.9.0",
            "0.99.0",
            "1",
            "",
            "v2.38.2",
            "dotenvx 2.38.2",
        ] {
            assert!(!dotenvx_is_supported(version), "{version}");
        }
    }

    /// The folder is new, empty and private, and it goes with what it holds.
    #[cfg(unix)]
    #[test]
    fn an_empty_folder_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt as _;
        let (first, second) = (EmptyFolder::new().unwrap(), EmptyFolder::new().unwrap());
        assert_ne!(first.0, second.0);
        let path = first.0.clone();
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::write(path.join("left"), "").unwrap();
        drop(first);
        assert!(!path.exists());
    }

    /// A tracked entry with nothing on disk is not the key file; one that cannot be looked up
    /// for another reason could be, so the check stops instead of passing it.
    #[test]
    fn an_entry_that_cannot_be_looked_up_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(entry_id(&file).unwrap().is_some());
        assert!(entry_id(&dir.path().join("missing")).unwrap().is_none());
        assert!(entry_id(&file.join("below")).unwrap().is_none());
        assert!(entry_id(&dir.path().join("n".repeat(300))).is_err());
    }

    /// Each way the identity lookup gives no identity, as the vault line shows it. Only a
    /// machine with no source at all is told to run `keygen`: `keygen` stores into the keyring,
    /// so it fails where the keyring cannot be reached, and a source that does not load needs
    /// its own fix. Only that last state fails `verify --strict`. The e2e suite never reaches
    /// the keyring, so these branches are checked here.
    #[test]
    fn only_a_machine_with_no_identity_source_is_told_to_run_keygen() {
        let state = |found, empty| VaultState::classify_identity(found, empty).err().unwrap();

        let none = state(Ok(None), vec![]);
        assert!(none.line().1.contains("run `bitfort keygen`"));
        assert!(!none.fails_strict());

        let no_keyring = || Err(bitfort_core::Error::Keyring("no Secret Service".into()));
        let keyring = state(no_keyring(), vec![]);
        let (_, line) = keyring.line();
        assert!(line.contains("keyring error: no Secret Service"), "{line}");
        assert!(line.contains("BITFORT_IDENTITY"), "{line}");
        assert!(!line.contains("keygen"), "{line}");
        assert!(!line.contains("empty"), "{line}");
        assert_eq!(keyring.json()["reason"], "no-keyring");
        assert!(!keyring.fails_strict());

        // The variables the advice says to set are set, but empty: the advice says so.
        let empty = state(no_keyring(), vec![keystore::ENV_ENC, keystore::ENV_SIGN]);
        let (_, line) = empty.line();
        assert!(
            line.contains("these are empty: BITFORT_IDENTITY, BITFORT_SIGN_IDENTITY)"),
            "{line}"
        );

        let broken = state(
            Err(bitfort_core::Error::InvalidKey(
                "BITFORT_SIGN_IDENTITY is not valid base64".into(),
            )),
            vec![],
        );
        let (_, line) = broken.line();
        assert!(
            line.contains("BITFORT_SIGN_IDENTITY is not valid base64"),
            "{line}"
        );
        assert!(!line.contains("keygen"), "{line}");
        assert!(broken.fails_strict());
    }

    #[test]
    fn an_environment_with_another_anchor_of_the_same_64_bits_is_refused() {
        let (own, other) = (
            "bf2:00112233445566778899aabbccddeeff",
            "bf2:0011223344556677ffeeddccbbaa9988",
        );
        assert!(refuse_another_anchor(own, "staging", own).is_ok());
        let err = refuse_another_anchor(own, "staging", other)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("'staging'") && err.contains(own) && err.contains(other),
            "{err}"
        );
    }
}
