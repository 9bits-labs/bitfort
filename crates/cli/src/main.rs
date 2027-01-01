//! `bitfort` CLI entry point. This is the hot-path binary (invoked on every
//! `bitfort run`, in CI, in shell chains), so it must not pull in any GUI or
//! webview dependency. The full command surface is specified in docs/SPEC.md §6.

// `println!` panics when stdout cannot be written. Output goes through `outln!` or `Ui`, which
// return that failure as an error instead.
#![deny(clippy::print_stdout)]

mod commands;
mod heap;
mod run;
#[cfg(unix)]
mod secret_prompt;
#[cfg(not(unix))]
#[path = "secret_prompt_other.rs"]
mod secret_prompt;
mod ui;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::builder::styling::{AnsiColor, Style, Styles};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

/// Every heap block is wiped before it is freed, which reaches the copies `Zeroizing` cannot
/// (invariant 6). See [`heap`].
#[global_allocator]
static ALLOC: heap::WipeOnFree<std::alloc::System> = heap::WipeOnFree(std::alloc::System);

/// clap help styling coordinated with the wordmark: section headers and usage in the same
/// cyan as the banner, and command/flag names (literals) in cyan too, so `bitfort --help`
/// reads as one design. Placeholders keep the terminal's plain default foreground - no
/// fixed color and no dim, since either can fall below contrast on a light or dark theme,
/// and legibility beats a secondary tint. clap disables all of this off a terminal and
/// under `NO_COLOR` on its own.
const HELP_STYLES: Styles = Styles::styled()
    .header(AnsiColor::Cyan.on_default().bold())
    .usage(AnsiColor::Cyan.on_default().bold())
    .literal(AnsiColor::Cyan.on_default())
    .placeholder(Style::new());

/// Slant-art wordmark shown above `--version`, `--help`, and `help` on a terminal. Pure
/// ASCII so it renders in any font; [`styled_banner`] tints it (following `NO_COLOR`). The
/// literal opens on its own line so all five rows align at the left margin here in the
/// source; the leading newline is stripped before printing.
const BANNER: &str = r"
    ____  _ __  ______           __
   / __ )(_) /_/ ____/___  _____/ /_
  / __  / / __/ /_  / __ \/ ___/ __/
 / /_/ / / /_/ __/ / /_/ / /  / /_
/_____/_/\__/_/    \____/_/   \__/";

/// Render the wordmark, in bold cyan when `color` is set (a hue distinct from the status
/// palette, so it reads as branding not a status), plain otherwise. The source-readability
/// leading newline is stripped, but not the art's leading spaces.
fn styled_banner(color: bool) -> String {
    let art = BANNER.trim_start_matches('\n');
    if color {
        let style = anstyle::Style::new()
            .bold()
            .fg_color(Some(anstyle::AnsiColor::Cyan.into()));
        format!("{style}{art}{style:#}")
    } else {
        art.to_string()
    }
}

/// Print the wordmark above clap's help/version output when that is what the parse resolved
/// to, and only on a terminal - so a piped or scripted `bitfort --version` stays a clean,
/// parseable `bitfort <version>`. Keying off clap's own [`ErrorKind`](clap::error::ErrorKind)
/// (not a hand-rolled arg scan) means a wrapped child's `--help` (`bitfort run tool --help`,
/// which parses as a `run` argument) never trips it, and a bad flag prints its error with no
/// banner. Color follows `NO_COLOR`.
fn print_banner_before_help(err: &clap::Error) {
    use clap::error::ErrorKind;
    let is_help_or_version = matches!(
        err.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            | ErrorKind::DisplayVersion
    );
    if is_help_or_version && std::io::stdout().is_terminal() {
        let color = std::env::var_os("NO_COLOR").is_none();
        // A failed write is ignored, as clap ignores one for the help text that follows.
        let _ = writeln!(std::io::stdout(), "{}\n", styled_banner(color));
    }
}

#[derive(Parser)]
#[command(
    name = "bitfort",
    version,
    // `description` in Cargo.toml, which the Homebrew formula also shows.
    about,
    styles = HELP_STYLES,
    // Bare `bitfort` shows the help (with the wordmark above it) rather than a terse error.
    arg_required_else_help = true
)]
struct Cli {
    /// Environment to act on (default: config `default_env`).
    #[arg(long, global = true)]
    env: Option<String>,

    /// Start directory for locating `.bitfort/` (default: current directory).
    #[arg(long, global = true)]
    dir: Option<PathBuf>,

    /// Emit machine-readable JSON instead of human text.
    ///
    /// Honored by status, list, verify, anchor, member list, env list, identity new, member add
    /// --agent and scan. Other commands keep their text output. Under --json no command asks a
    /// question: a confirmation needs --yes, and init takes its defaults. The terminal guards on
    /// export, identity new and member add --agent still refuse a terminal. Errors become
    /// `{"error": .., "try": ..}` on stderr, except argument errors.
    #[arg(long, global = true)]
    json: bool,

    /// Skip the confirmation prompt on destructive commands.
    ///
    /// Applies to `unset`, `member rm`, a `set` that overwrites an existing key, and the key file
    /// that `import --from dotenvx` decrypts with; required to run them off an interactive
    /// terminal, where there is no one to answer.
    #[arg(long, short = 'y', global = true)]
    yes: bool,

    /// Drop decorative output, keeping the facts, data, and errors.
    ///
    /// Suppresses titles, next-step hints, and spacer lines.
    #[arg(long, short = 'q', global = true)]
    quiet: bool,

    #[command(subcommand)]
    command: Command,
}

/// The commands in `bitfort --help`, by task. clap has no headings for commands.
const HELP_GROUPS: &[(&str, &[&str])] = &[
    (
        "Every day",
        &["run", "set", "get", "unset", "list", "status"],
    ),
    ("Set up", &["init", "import", "hook"]),
    ("Team", &["keygen", "member", "env", "resolve"]),
    (
        "Trust and CI",
        &["verify", "anchor", "rotate", "scan", "export", "identity"],
    ),
    ("Shell", &["completions", "man"]),
];

/// The command line, with the commands of the top help page grouped by [`HELP_GROUPS`].
fn command() -> clap::Command {
    use std::fmt::Write as _;
    let cli = Cli::command();
    let (head, name) = (HELP_STYLES.get_header(), HELP_STYLES.get_literal());
    let mut groups = String::new();
    for (title, commands) in HELP_GROUPS {
        let _ = writeln!(groups, "{head}{title}:{head:#}");
        for command in commands.iter().filter_map(|c| cli.find_subcommand(c)) {
            let about = command.get_about().cloned().unwrap_or_default();
            let word = command.get_name();
            let _ = writeln!(groups, "  {name}{word:<11}{name:#}  {about}");
        }
        groups.push('\n');
    }
    cli.help_template(format!(
        "{{before-help}}{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{groups}\
         {head}Options:{head:#}\n{{options}}{{after-help}}"
    ))
}

#[derive(Subcommand)]
enum EnvCommand {
    /// Create a new environment (own roster + vault, same trust anchor).
    Add {
        /// Name of the environment to create (e.g. `production`).
        name: String,
    },
    /// List environments and their verification status.
    List,
}

#[derive(Subcommand)]
enum MemberCommand {
    /// Add the identity from an invite blob to the environment's roster, or mint one for an AI
    /// agent with `--agent`.
    Add {
        /// The `bfinvite3:...` blob produced by the new developer's `keygen`.
        #[arg(required_unless_present = "agent")]
        invite: Option<String>,
        /// Add as a maintainer (can sign roster changes) instead of a plain member.
        #[arg(long, conflicts_with = "agent")]
        maintainer: bool,
        /// Override the display name suggested in the invite.
        #[arg(long, conflicts_with = "agent")]
        name: Option<String>,
        /// What holds the key (default: what the invite says).
        #[arg(long, value_enum, conflicts_with = "agent")]
        kind: Option<commands::MemberKind>,
        /// Mint an identity for an AI agent, add it to this environment only, and print its
        /// `BITFORT_IDENTITY`, which reads and cannot write.
        #[arg(long, value_name = "NAME", conflicts_with = "invite")]
        agent: Option<String>,
        /// With `--agent`: also print `BITFORT_SIGN_IDENTITY`, so the agent can change secrets
        /// (default: the signing key is destroyed, and the agent can only read).
        #[arg(long, requires = "agent", conflicts_with = "invite")]
        read_write: bool,
        /// With `--agent`: print to a terminal anyway (default: refuse, to avoid scrollback
        /// exposure).
        #[arg(long, requires = "agent", conflicts_with = "invite")]
        force: bool,
    },
    /// Remove a member by name and re-encrypt without their key.
    Rm {
        /// Display name of the member to remove.
        name: String,
    },
    /// Say what holds the key of a member: a person, an AI agent or another program.
    ///
    /// The mark is shown, and it limits nothing.
    Mark {
        /// What holds the key.
        #[arg(value_enum)]
        kind: commands::MemberKind,
        /// Display name of each member to mark.
        #[arg(required = true, value_name = "NAME")]
        names: Vec<String>,
    },
    /// List the environment's roster and verification status.
    List,
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Mint a fresh identity and print its secrets, to provision a CI or container member.
    New {
        /// Display name embedded in the invite blob.
        #[arg(long)]
        name: Option<String>,
        /// What will hold the key, embedded in the invite blob (default: service).
        #[arg(long, value_enum)]
        kind: Option<commands::MemberKind>,
        /// Print to a terminal anyway (default: refuse, to avoid scrollback exposure).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum HookCommand {
    /// Write a pre-commit hook that runs `bitfort scan --staged`.
    ///
    /// Refuses when a pre-commit hook exists or `core.hooksPath` is set, and prints the line to
    /// add to that hook instead.
    Install,
}

#[derive(Subcommand)]
enum Command {
    /// Show the state of the project and the next step.
    Status,
    /// Set up BitFort in this directory.
    Init {
        /// Display name recorded for the initializer in the roster.
        #[arg(long)]
        name: Option<String>,
        /// What holds your key (default: person for a key in the OS keyring, else service).
        #[arg(long, value_enum)]
        kind: Option<commands::MemberKind>,
        /// Do not write the BitFort block for coding agents into AGENTS.md and CLAUDE.md.
        #[arg(long)]
        no_agents_md: bool,
    },
    /// Create your identity if you have none, and print your invite.
    Keygen {
        /// Suggested display name embedded in the invite.
        #[arg(long)]
        name: Option<String>,
        /// What holds your key, embedded in the invite (default: person for a key in the OS
        /// keyring, else service).
        #[arg(long, value_enum)]
        kind: Option<commands::MemberKind>,
        /// Print only the invite, for a pipe (`bitfort keygen --invite | pbcopy`).
        #[arg(long)]
        invite: bool,
    },
    /// Make an identity for a machine with no keyring (CI, containers).
    Identity {
        #[command(subcommand)]
        action: IdentityCommand,
    },
    /// Add the secrets of a `.env` file to the vault.
    ///
    /// Quoting follows the dotenv convention every loader uses, so a value is stored as the
    /// app was already reading it: a double-quoted value is un-escaped (`\n`, `\t`, `\\`,
    /// `\"`, `\xNN`, `\uNNNN`), and a single-quoted one is literal. Check an imported value
    /// with `bitfort get` before deleting the source.
    Import {
        /// Path to the dotenv-format file to import.
        path: PathBuf,
        /// Where the file comes from. `dotenvx` needs dotenvx on PATH and the file's private key.
        #[arg(long, value_enum, default_value = "dotenv")]
        from: commands::ImportFrom,
        /// Delete the source file after a successful import.
        #[arg(long)]
        delete_source: bool,
    },
    /// Print every secret in plain text, as dotenv, shell or JSON.
    Export {
        /// Output format.
        #[arg(long, value_enum, default_value = "dotenv")]
        format: commands::ExportFormat,
        /// Print to a terminal anyway (default: refuse, to avoid scrollback exposure).
        #[arg(long)]
        force: bool,
    },
    /// Check that the roster and the vault are genuine.
    Verify {
        /// Exit non-zero on any verification failure (CI gate).
        #[arg(long)]
        strict: bool,
    },
    /// Show the trust anchor, to publish outside the repository.
    Anchor {
        /// Emit a plain, copy-paste block for a README or Slack instead of styled output.
        #[arg(long)]
        share: bool,
    },
    /// Add or change a secret. Asks for the value if you give only `KEY`.
    Set {
        /// `KEY` (prompt for value) or `KEY=VALUE`.
        assignment: String,
    },
    /// Print the value of one secret in plain text.
    Get {
        /// Secret name to print.
        key: String,
    },
    /// Remove a secret.
    Unset {
        /// Secret name to remove.
        key: String,
    },
    /// List secret names (never values).
    List {
        /// Show which environment holds which name, for every environment.
        #[arg(long)]
        all: bool,
    },
    /// Manage environments (each has its own roster and vault).
    Env {
        #[command(subcommand)]
        action: EnvCommand,
    },
    /// Manage the members of an environment.
    Member {
        #[command(subcommand)]
        action: MemberCommand,
    },
    /// Encrypt the vault again for the current members.
    Rotate {
        /// Upgrade every environment to two signatures, one of them post-quantum (once per project).
        #[arg(long)]
        upgrade: bool,
    },
    /// Merge a vault that a git merge or rebase stopped on.
    Resolve {
        /// On a key changed by both sides, keep our value.
        #[arg(long, conflicts_with = "theirs")]
        ours: bool,
        /// On a key changed by both sides, keep their value.
        #[arg(long)]
        theirs: bool,
    },
    /// Find secrets in the files staged for the next commit.
    ///
    /// Matches the exact bytes of each value in every environment this identity can open (or
    /// in --env). A transformed copy, such as base64, is not found. Values shorter than 8 bytes
    /// and the keys listed in .bitfort/scan-ignore are not matched. Exits 1 when it finds one, and
    /// 2 when it cannot scan.
    Scan {
        /// Scan the files staged for the next commit.
        #[arg(long, required = true)]
        staged: bool,
    },
    /// Manage the git hook that runs `scan` before each commit.
    Hook {
        #[command(subcommand)]
        action: HookCommand,
    },
    /// Run a command with the secrets in its environment.
    Run {
        /// Start from a minimal environment instead of inheriting the parent's.
        #[arg(long)]
        clean: bool,
        /// Replace each secret value in the child's stdout and stderr with [REDACTED:KEY]. A
        /// stream that is a terminal passes through unchanged.
        #[arg(long)]
        redact: bool,
        /// The command and its arguments, after `--`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Print a completion script for your shell.
    Completions {
        /// Target shell.
        shell: clap_complete::Shell,
    },
    /// Print the man page (`bitfort man > bitfort.1`).
    Man,
}

fn main() -> ExitCode {
    // Rust starts with SIGPIPE ignored, so writing to a closed consumer returns EPIPE and the
    // stdout machinery panics: `bitfort export | head` printed a Rust panic at a normal
    // shell pipeline. Restore the default disposition, which is what every other CLI does -
    // the process dies quietly on the signal instead.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    // Parse by hand so the wordmark can print above clap's own help/version output (on a
    // terminal) before clap prints it and exits.
    let cli = match command()
        .try_get_matches()
        .and_then(|matches| Cli::from_arg_matches(&matches))
    {
        Ok(cli) => cli,
        Err(err) => {
            print_banner_before_help(&err);
            err.exit();
        }
    };
    let start = cli.dir.clone();
    let env = cli.env.clone();
    let yes = cli.yes;
    let ui = ui::Ui::detect(cli.json, cli.quiet);
    // `scan` keeps exit 1 for "found a value", so a script can tell a finding from a failure.
    let failure = if matches!(cli.command, Command::Scan { .. }) {
        2
    } else {
        1
    };

    let result = match cli.command {
        Command::Status => commands::status(&ui, start.as_deref(), env.as_deref()).map(|_| 0),
        Command::Init {
            name,
            kind,
            no_agents_md,
        } => commands::init(&ui, start.as_deref(), name, kind, !no_agents_md).map(|_| 0),
        Command::Keygen { name, kind, invite } => {
            commands::keygen(&ui, name, kind, invite).map(|_| 0)
        }
        Command::Identity { action } => match action {
            IdentityCommand::New { name, kind, force } => {
                commands::identity_new(&ui, name, kind, force).map(|_| 0)
            }
        },
        Command::Import {
            path,
            from,
            delete_source,
        } => commands::import(
            &ui,
            start.as_deref(),
            env.as_deref(),
            &path,
            from,
            delete_source,
            yes,
        )
        .map(|_| 0),
        Command::Export { format, force } => {
            commands::export(&ui, start.as_deref(), env.as_deref(), format, force).map(|_| 0)
        }
        Command::Verify { strict } => {
            commands::verify(&ui, start.as_deref(), env.as_deref(), strict)
        }
        Command::Anchor { share } => commands::anchor(&ui, start.as_deref(), share).map(|_| 0),
        Command::Set { assignment } => {
            commands::set(&ui, start.as_deref(), env.as_deref(), &assignment, yes).map(|_| 0)
        }
        Command::Get { key } => commands::get(start.as_deref(), env.as_deref(), &key).map(|_| 0),
        Command::Unset { key } => {
            commands::unset(&ui, start.as_deref(), env.as_deref(), &key, yes).map(|_| 0)
        }
        Command::List { all: true } if env.is_some() => Err(anyhow::anyhow!(
            "`--all` lists every environment; leave out `--env`"
        )),
        Command::List { all: true } => commands::list_all(&ui, start.as_deref()).map(|_| 0),
        Command::List { all: false } => {
            commands::list(&ui, start.as_deref(), env.as_deref()).map(|_| 0)
        }
        Command::Env { action } => match action {
            EnvCommand::Add { name } => commands::env_add(&ui, start.as_deref(), &name).map(|_| 0),
            EnvCommand::List => commands::env_list(&ui, start.as_deref()).map(|_| 0),
        },
        Command::Member { action } => match action {
            MemberCommand::Add {
                invite,
                maintainer,
                name,
                kind,
                agent,
                read_write,
                force,
            } => match (agent, invite) {
                (Some(agent), _) => commands::member_add_agent(
                    &ui,
                    start.as_deref(),
                    env.as_deref(),
                    &agent,
                    read_write,
                    force,
                ),
                (None, Some(invite)) => commands::member_add(
                    &ui,
                    start.as_deref(),
                    env.as_deref(),
                    &invite,
                    commands::SaidOfMember {
                        maintainer,
                        name,
                        kind,
                    },
                    yes,
                ),
                (None, None) => unreachable!("clap requires INVITE unless --agent is present"),
            }
            .map(|_| 0),
            MemberCommand::Rm { name } => {
                commands::member_rm(&ui, start.as_deref(), env.as_deref(), &name, yes).map(|_| 0)
            }
            MemberCommand::Mark { kind, names } => {
                commands::member_mark(&ui, start.as_deref(), env.as_deref(), kind, &names)
                    .map(|_| 0)
            }
            MemberCommand::List => {
                commands::member_list(&ui, start.as_deref(), env.as_deref()).map(|_| 0)
            }
        },
        Command::Rotate { upgrade: true } => {
            commands::rotate_upgrade(&ui, start.as_deref(), env.as_deref(), yes).map(|_| 0)
        }
        Command::Rotate { upgrade: false } => {
            commands::rotate(&ui, start.as_deref(), env.as_deref()).map(|_| 0)
        }
        Command::Resolve { ours, theirs } => {
            let side = ours
                .then_some(commands::Side::Ours)
                .or(theirs.then_some(commands::Side::Theirs));
            commands::resolve(&ui, start.as_deref(), env.as_deref(), side).map(|_| 0)
        }
        Command::Scan { .. } => commands::scan(&ui, start.as_deref(), env.as_deref()),
        Command::Hook { action } => match action {
            HookCommand::Install => commands::hook_install(&ui, start.as_deref()).map(|_| 0),
        },
        Command::Run {
            clean,
            redact,
            command,
        } => commands::run(start.as_deref(), env.as_deref(), clean, redact, &command),
        // Structural commands: generated from the clap definition itself, no project needed.
        Command::Completions { shell } => {
            // Rendered into memory first: `generate` panics on a failed write, and a `Vec`
            // write cannot fail.
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "bitfort", &mut script);
            std::io::stdout()
                .write_all(&script)
                .map(|()| 0)
                .context(ui::WRITE_FAILED)
        }
        Command::Man => clap_mangen::Man::new(Cli::command())
            .render(&mut std::io::stdout())
            .map(|()| 0)
            .context(ui::WRITE_FAILED),
    };

    match result {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            ui.report(&e);
            ExitCode::from(failure)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_grouped_help_names_every_command_once_and_fits_80_columns() {
        let mut grouped: Vec<&str> = HELP_GROUPS
            .iter()
            .flat_map(|(_, names)| *names)
            .copied()
            .collect();
        let cli = Cli::command();
        let mut all: Vec<&str> = cli.get_subcommands().map(|c| c.get_name()).collect();
        grouped.sort_unstable();
        all.sort_unstable();
        assert_eq!(grouped, all);

        let help = command().term_width(80).render_long_help().to_string();
        for name in all {
            assert!(help.contains(&format!("\n  {name} ")), "{name}: {help}");
        }
        for line in help.lines() {
            assert!(line.chars().count() <= 80, "{line}");
        }
    }

    /// The wordmark keys off clap's classification of the parse, so assert clap resolves each
    /// case to the kind (help/version vs a normal parse) the banner logic depends on.
    #[test]
    fn help_and_version_are_classified_but_wrapped_child_flags_are_not() {
        use clap::error::ErrorKind;
        let kind = |a: &[&str]| Cli::try_parse_from(a).err().map(|e| e.kind());
        assert_eq!(kind(&["bitfort", "--help"]), Some(ErrorKind::DisplayHelp));
        assert_eq!(
            kind(&["bitfort", "member", "-h"]),
            Some(ErrorKind::DisplayHelp)
        );
        assert_eq!(
            kind(&["bitfort", "help", "run"]),
            Some(ErrorKind::DisplayHelp)
        );
        assert_eq!(
            kind(&["bitfort", "--version"]),
            Some(ErrorKind::DisplayVersion)
        );
        assert_eq!(
            kind(&["bitfort"]), // bare -> help via arg_required_else_help
            Some(ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand)
        );
        // A wrapped child's `--help` parses as a `run` argument, not a help request.
        assert!(Cli::try_parse_from(["bitfort", "run", "tool", "--help"]).is_ok());
        // A bad flag value is its own error kind - no banner.
        assert_eq!(
            kind(&["bitfort", "export", "--format", "help"]),
            Some(ErrorKind::InvalidValue)
        );
    }

    #[test]
    fn banner_color_follows_no_color() {
        // Plain form carries no escape bytes (the NO_COLOR / non-terminal path); the colored
        // form wraps the same art in ANSI. Both keep the art's distinctive bottom-left run.
        let plain = styled_banner(false);
        assert!(
            !plain.contains('\u{1b}'),
            "plain banner carried ANSI: {plain:?}"
        );
        assert!(plain.contains("/_____/"));
        let colored = styled_banner(true);
        assert!(colored.contains('\u{1b}'), "colored banner missing ANSI");
        assert!(colored.contains("/_____/"));
    }
}
