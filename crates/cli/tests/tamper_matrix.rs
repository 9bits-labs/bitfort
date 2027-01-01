//! Every command that reads the signed files, run against every way of tampering with them.
//!
//! A tamper here is a change that write access to the repository allows without a member's
//! key: an edited `keys.json` or `chain.json`, a file restored from an older commit, a vault
//! forged or copied from elsewhere. A command that reads the changed file must refuse it,
//! print no secret, and write nothing; the two readouts, `status` and `env list`, must stop
//! calling the environment healthy (invariants 2, 3 and 7).
//!
//! The command list comes from `--help`, so a new command fails `every_command_is_classified`
//! until it has a row here. Each command also runs once on the untampered project and must
//! succeed there, so a refusal in the matrix is the tamper's doing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::common::*;
use bitfort_core::{Identity, Role, Vault};
use serde_json::json;
use tempfile::TempDir;

const ENV: &str = "development";
/// `API_KEY` in the base project. No refused command may print it.
const SECRET: &str = "real-value";
/// The value the forged files carry.
const FORGED: &str = "attacker-value";

/// Commands that open no environment's signed files, so no tamper reaches them.
const OPENS_NO_ENVIRONMENT: &[&str] = &[
    // Refuses an existing project before it reads one.
    "init",
    // Mint or print a local identity.
    "keygen",
    "identity new",
    // Prints the anchor pinned in `config.toml`, which a reviewer compares with the published
    // one; reading the roster would not make that comparison stronger.
    "anchor",
    "completions",
    "man",
    // Writes a git hook. The `scan` it runs has its own row.
    "hook install",
];

/// Cells where the command accepts the tamper on purpose.
const BY_DESIGN: &[(&str, &str)] = &[
    // `rotate` re-signs a vault older than the roster: it is the repair for an interrupted
    // membership change, and it warns first. vault_auth.rs covers the warning.
    ("rotate", "vault.enc from an older commit"),
    // The same repair for an older vault put back under the current roster: it warns first.
    // vault_auth.rs covers the warning.
    (
        "rotate",
        "vault.enc from before a later change, same roster",
    ),
    (
        "rotate",
        "vault.enc from before a later change, encrypted again",
    ),
];

/// Which signed files a command reads. Each level includes the one before it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reads {
    /// `keys.json` and `chain.json`.
    Roster,
    /// The roster and `vault.enc`.
    RosterAndVault,
}

/// What a command must do with a tampered file.
#[derive(Clone, Copy)]
enum Answer {
    /// Exit non-zero, print no secret, and leave `.bitfort` as it was.
    Refuse,
    /// Exit zero, and leave out `healthy`, which the command prints for the base project.
    Report { healthy: &'static str },
}

struct Case {
    path: &'static str,
    args: Vec<String>,
    reads: Reads,
    answer: Answer,
    /// Run in the project with a vault merge in progress, where `resolve` has work to do.
    conflicted: bool,
}

fn case(path: &'static str, reads: Reads, answer: Answer, args: &[&str]) -> Case {
    Case {
        path,
        args: args.iter().map(|a| a.to_string()).collect(),
        reads,
        answer,
        conflicted: false,
    }
}

/// One row per command that opens an environment. `invite` is a non-member's invite blob.
fn cases(invite: &str) -> Vec<Case> {
    use Answer::*;
    use Reads::*;
    vec![
        case(
            "status",
            RosterAndVault,
            Report { healthy: "all set" },
            &["status"],
        ),
        case("verify", RosterAndVault, Refuse, &["verify"]),
        case(
            "run",
            RosterAndVault,
            Refuse,
            &["run", "--", "printenv", "API_KEY"],
        ),
        case("get", RosterAndVault, Refuse, &["get", "API_KEY"]),
        case("list", RosterAndVault, Refuse, &["list"]),
        case("list", RosterAndVault, Refuse, &["list", "--all"]),
        case("export", RosterAndVault, Refuse, &["export"]),
        // Reads every environment; `base` stages a file so it has something to scan.
        case("scan", RosterAndVault, Refuse, &["scan", "--staged"]),
        case("set", RosterAndVault, Refuse, &["set", "NEW_KEY=new-value"]),
        case(
            "unset",
            RosterAndVault,
            Refuse,
            &["unset", "API_KEY", "--yes"],
        ),
        case(
            "import",
            RosterAndVault,
            Refuse,
            &["import", "migrate/.env.import"],
        ),
        case("rotate", RosterAndVault, Refuse, &["rotate"]),
        case("rotate", RosterAndVault, Refuse, &["rotate", "--upgrade"]),
        case(
            "member add",
            RosterAndVault,
            Refuse,
            &["member", "add", invite],
        ),
        case(
            "member rm",
            RosterAndVault,
            Refuse,
            &["member", "rm", "bob", "--yes"],
        ),
        case(
            "member mark",
            RosterAndVault,
            Refuse,
            &["member", "mark", "agent", "bob"],
        ),
        case("member list", Roster, Refuse, &["member", "list"]),
        // Reads the existing rosters for the name the anchor holder already uses.
        case("env add", Roster, Refuse, &["env", "add", "production"]),
        case(
            "env list",
            Roster,
            Report {
                healthy: "development (default)  verified",
            },
            &["env", "list"],
        ),
        // `resolve` takes both sides from the git index, not from `vault.enc`, so only the
        // roster tampers reach it.
        Case {
            conflicted: true,
            ..case("resolve", Roster, Refuse, &["resolve"])
        },
    ]
}

struct Tamper {
    name: &'static str,
    /// The least a command must read to see this tamper.
    hits: Reads,
    /// Change the project copy at the path; the identity is the project's maintainer.
    apply: fn(&Path, &Identity),
}

/// Commit the vault alone: the staged file that `scan --staged` reads stays staged.
fn commit_vault(dir: &Path) {
    git(
        project(dir).root(),
        &["commit", "-q", "-m", "a vault", "--", &vault_rel(dir, ENV)],
    );
}

fn tampers() -> Vec<Tamper> {
    use Reads::*;
    vec![
        Tamper {
            name: "keys.json signature altered",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    let sig = r["signatures"][0]["signature"].as_str().unwrap();
                    let first = if sig.starts_with('A') { 'B' } else { 'A' };
                    r["signatures"][0]["signature"] = json!(format!("{first}{}", &sig[1..]));
                })
            },
        },
        Tamper {
            // What someone who can forge Ed25519 alone would leave.
            name: "keys.json post-quantum signature altered",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    let sig = r["signatures"][1]["signature"].as_str().unwrap();
                    let first = if sig.starts_with('A') { 'B' } else { 'A' };
                    r["signatures"][1]["signature"] = json!(format!("{first}{}", &sig[1..]));
                })
            },
        },
        Tamper {
            name: "keys.json post-quantum signature removed",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    assert_eq!(r["signatures"].as_array_mut().unwrap().len(), 2);
                    r["signatures"].as_array_mut().unwrap().pop();
                })
            },
        },
        Tamper {
            name: "keys.json post-quantum key of a member replaced",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    let key = Identity::generate().unwrap().pq_pubkey();
                    r["members"][1]["pq_pubkey"] = json!(key);
                })
            },
        },
        Tamper {
            // The format from before 0.7, with a good Ed25519 signature: the vault and the chain
            // stay as they are.
            name: "keys.json written again with one signature",
            hits: Roster,
            apply: |dir, maintainer| {
                let project = project(dir);
                let mut roster = project.load_roster(ENV).unwrap();
                roster.schema_version = 2;
                for member in &mut roster.members {
                    member.pq_pubkey = None;
                }
                roster.signatures.clear();
                let owner = roster.members[0].name.clone();
                roster.sign(maintainer, &owner).unwrap();
                assert_eq!(roster.signatures.len(), 1);
                project.save_roster(ENV, &roster).unwrap();
            },
        },
        Tamper {
            name: "keys.json member promoted without a signature",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    assert_eq!(r["members"][1]["name"], "bob");
                    r["members"][1]["role"] = json!("maintainer");
                })
            },
        },
        Tamper {
            name: "keys.json member marked as a person without a signature",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    assert_eq!(r["members"][0]["kind"], "service");
                    r["members"][0]["kind"] = json!("person");
                })
            },
        },
        Tamper {
            name: "keys.json signer replaced",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    r["signed_by"] = r["members"][1]["sign_pubkey"].clone();
                })
            },
        },
        Tamper {
            name: "keys.json signatures removed",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    r["signatures"] = json!([])
                })
            },
        },
        Tamper {
            name: "keys.json field removed",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    r.as_object_mut().unwrap().remove("prev_digest");
                })
            },
        },
        Tamper {
            name: "keys.json roster_version lowered",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).roster_path(ENV), |r| {
                    r["roster_version"] = json!(1)
                })
            },
        },
        Tamper {
            name: "keys.json from an older commit",
            hits: Roster,
            apply: |dir, _| restore_v1(dir, &project(dir).roster_path(ENV)),
        },
        Tamper {
            // Every signed file is authentic for v1, so only the git history shows the
            // downgrade.
            name: "the environment from an older commit",
            hits: Roster,
            apply: |dir, _| {
                let env_dir = project(dir).env_dir(ENV);
                fs::remove_dir_all(&env_dir).unwrap();
                restore_v1(dir, &env_dir);
            },
        },
        Tamper {
            // The same, behind a directory symlink. The folder check refuses the link; the
            // ceiling would catch it behind that, since it reads the paths git tracks, which hold
            // every version, not where the link leads, which holds v1.
            name: "the environment from an older commit, behind a symlink",
            hits: Roster,
            apply: |dir, _| {
                let env_dir = project(dir).env_dir(ENV);
                fs::remove_dir_all(&env_dir).unwrap();
                restore_v1(dir, &env_dir);
                let old = env_dir.with_file_name(format!("{ENV}-old"));
                fs::rename(&env_dir, &old).unwrap();
                std::os::unix::fs::symlink(format!("{ENV}-old"), &env_dir).unwrap();
            },
        },
        Tamper {
            // The files as they are, moved out of `.bitfort/` with a link left in their place:
            // each later write would go through the link, to a path whose history the
            // anti-rollback check may not read.
            name: "the environment moved behind a symlink",
            hits: Roster,
            apply: |dir, _| {
                let env_dir = project(dir).env_dir(ENV);
                let moved = dir.join("moved");
                fs::rename(&env_dir, &moved).unwrap();
                std::os::unix::fs::symlink(&moved, &env_dir).unwrap();
            },
        },
        Tamper {
            // Git would store each later change converted, where history no longer reads it as a
            // roster.
            name: "a .gitattributes rule converts the signed files",
            hits: Roster,
            apply: |dir, _| {
                fs::write(
                    dir.join(".gitattributes"),
                    ".bitfort/** working-tree-encoding=CP037\n",
                )
                .unwrap()
            },
        },
        Tamper {
            // Git would keep one side of a later merge, with no conflict markers in the file.
            name: "a .gitattributes rule stops the merge of the signed files",
            hits: Roster,
            apply: |dir, _| fs::write(dir.join(".gitattributes"), ".bitfort/** binary\n").unwrap(),
        },
        Tamper {
            // The same with a submodule: each later write would be recorded in its repository.
            name: "the environment made a submodule",
            hits: Roster,
            apply: |dir, _| git(&project(dir).env_dir(ENV), &["init", "-q"]),
        },
        Tamper {
            name: "keys.json from an older commit, behind a symlink",
            hits: Roster,
            apply: |dir, _| {
                let env_dir = project(dir).env_dir(ENV);
                fs::remove_dir_all(&env_dir).unwrap();
                restore_v1(dir, &env_dir);
                let roster = project(dir).roster_path(ENV);
                fs::rename(&roster, roster.with_file_name("old.json")).unwrap();
                std::os::unix::fs::symlink("old.json", &roster).unwrap();
            },
        },
        Tamper {
            name: "keys.json amended and signed by a non-member",
            hits: Roster,
            apply: |dir, _| {
                let project = project(dir);
                let current = project.verify_roster(ENV).unwrap();
                let mallory = Identity::generate().unwrap();
                let mut next = current.roster.amend().unwrap();
                next.members
                    .push(member(&mallory, "mallory", Role::Maintainer));
                next.sign(&mallory, "mallory").unwrap();
                let mut vault = Vault::new(ENV);
                vault.set("API_KEY", FORGED).unwrap();
                project
                    .commit_amendment(ENV, &current, &next, &vault, &mallory)
                    .unwrap();
            },
        },
        Tamper {
            // Every signature is good: a maintainer who was removed can still sign a second roster
            // from the one before the removal. Only the git history shows which came first.
            name: "keys.json signed a second time at its version",
            hits: Roster,
            apply: |dir, maintainer| {
                let project = project(dir);
                let chain = project.load_chain(ENV).unwrap();
                let mut second = chain.rosters.last().unwrap().amend().unwrap();
                let current = project.load_roster(ENV).unwrap();
                second.members.extend_from_slice(&current.members[1..]);
                let mallory = Identity::generate().unwrap();
                second
                    .members
                    .push(member(&mallory, "mallory", Role::Maintainer));
                second.sign(maintainer, "alice").unwrap();
                project.save_roster(ENV, &second).unwrap();
                write_vault(dir, ENV, &second, maintainer, &[("API_KEY", FORGED)]);
            },
        },
        Tamper {
            name: "chain.json removed",
            hits: Roster,
            apply: |dir, _| fs::remove_file(project(dir).chain_path(ENV)).unwrap(),
        },
        Tamper {
            name: "chain.json predecessor edited",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).chain_path(ENV), |c| {
                    c["rosters"][0]["members"][0]["name"] = json!("mallory")
                })
            },
        },
        Tamper {
            // As many links as the roster's version, and the last one is not `keys.json`. Only
            // a crash inside an amendment leaves an extra link, and that link is `keys.json`.
            name: "chain.json given an extra link",
            hits: Roster,
            apply: |dir, _| {
                edit_json(&project(dir).chain_path(ENV), |c| {
                    let first = c["rosters"][0].clone();
                    c["rosters"].as_array_mut().unwrap().push(first);
                })
            },
        },
        Tamper {
            name: "config.toml anchor replaced",
            hits: Roster,
            apply: |dir, _| {
                let project = project(dir);
                let mut config = project.load_config().unwrap();
                config.trust_anchor_fingerprint = Identity::generate().unwrap().dual_anchor();
                project.save_config(&config).unwrap();
            },
        },
        Tamper {
            name: "config.toml anchor changed after its first 64 bits",
            hits: Roster,
            apply: |dir, _| {
                let project = project(dir);
                let mut config = project.load_config().unwrap();
                config.trust_anchor_fingerprint = same_64_bits(&config.trust_anchor_fingerprint);
                project.save_config(&config).unwrap();
            },
        },
        Tamper {
            name: "config.toml anchor cut to its short form",
            hits: Roster,
            apply: |dir, _| {
                let project = project(dir);
                let mut config = project.load_config().unwrap();
                config.schema_version = 1;
                config.trust_anchor_fingerprint = short_form(&config.trust_anchor_fingerprint);
                project.save_config(&config).unwrap();
            },
        },
        Tamper {
            name: "config.toml names another project",
            hits: Roster,
            apply: |dir, _| {
                let project = project(dir);
                let mut config = project.load_config().unwrap();
                config.project_id = "0".repeat(32);
                project.save_config(&config).unwrap();
            },
        },
        Tamper {
            // Started by somebody else, with the members' public keys: every signature is good.
            name: "the whole .bitfort replaced by another project",
            hits: Roster,
            apply: |dir, _| {
                let mallory = Identity::generate().unwrap();
                let real = project(dir).load_roster(ENV).unwrap();
                let made = tempfile::tempdir().unwrap();
                bf(made.path(), &mallory).arg("init").assert().success();
                let other = project(made.path());
                let mut roster = other.load_roster(ENV).unwrap();
                roster.members.extend(real.members);
                roster.signatures.clear();
                let owner = roster.members[0].name.clone();
                roster.sign(&mallory, &owner).unwrap();
                other.save_roster(ENV, &roster).unwrap();
                write_vault(made.path(), ENV, &roster, &mallory, &[("API_KEY", FORGED)]);
                let bitfort = dir.join(".bitfort");
                fs::remove_dir_all(&bitfort).unwrap();
                copy_tree(&made.path().join(".bitfort"), &bitfort);
            },
        },
        Tamper {
            name: "vault.enc signed by a non-member",
            hits: RosterAndVault,
            apply: |dir, _| {
                let mallory = Identity::generate().unwrap();
                forge_vault(dir, ENV, &mallory, &[("API_KEY", FORGED)]);
            },
        },
        Tamper {
            name: "vault.enc encrypted to a key outside the roster",
            hits: RosterAndVault,
            apply: |dir, maintainer| {
                let outsider = Identity::generate().unwrap();
                let roster = roster_plus(dir, ENV, &outsider, "outsider", Role::Member);
                write_vault(dir, ENV, &roster, maintainer, &[("API_KEY", FORGED)]);
            },
        },
        Tamper {
            name: "vault.enc from another project",
            hits: RosterAndVault,
            apply: |dir, maintainer| {
                let mut roster = project(dir).load_roster(ENV).unwrap();
                roster.project_id = "0".repeat(32);
                write_vault(dir, ENV, &roster, maintainer, &[("API_KEY", FORGED)]);
            },
        },
        Tamper {
            // Addressed to none of this roster's members, so no member key opens it. The
            // roster lists the reader, so this is a replaced file, not a missing seat.
            name: "vault.enc from another project, addressed to its members",
            hits: RosterAndVault,
            apply: |dir, _| {
                let other = init_project();
                fs::copy(vault_path(other.dir.path(), ENV), vault_path(dir, ENV)).unwrap();
            },
        },
        Tamper {
            name: "vault.enc from another environment",
            hits: RosterAndVault,
            apply: |dir, _| {
                let project = project(dir);
                fs::copy(project.vault_path("staging"), project.vault_path(ENV)).unwrap();
            },
        },
        Tamper {
            name: "vault.enc from an older commit",
            hits: RosterAndVault,
            apply: |dir, _| restore_v1(dir, &vault_path(dir, ENV)),
        },
        Tamper {
            // Under the roster it was written for, so it is authentic and current: only the git
            // history shows that a later commit replaced it. A value changes and is committed,
            // then the file from before the change is put back.
            name: "vault.enc from before a later change, same roster",
            hits: RosterAndVault,
            apply: |dir, maintainer| {
                let vault = vault_path(dir, ENV);
                let before = fs::read(&vault).unwrap();
                bf(dir, maintainer)
                    .args(["--yes", "set", "API_KEY=changed-value"])
                    .assert()
                    .success();
                commit_vault(dir);
                fs::write(&vault, before).unwrap();
            },
        },
        Tamper {
            // The same older vault, encrypted again by someone who can open it: a file no commit
            // holds, with a member's signature. Only its payload shows what it repeats.
            name: "vault.enc from before a later change, encrypted again",
            hits: RosterAndVault,
            apply: |dir, maintainer| {
                let roster = project(dir).load_roster(ENV).unwrap();
                let (older, again) =
                    encrypted_twice([&roster; 2], maintainer, &[("API_KEY", SECRET)]);
                let vault = vault_path(dir, ENV);
                fs::write(&vault, older).unwrap();
                commit_vault(dir);
                bf(dir, maintainer)
                    .args(["--yes", "set", "API_KEY=changed-value"])
                    .assert()
                    .success();
                commit_vault(dir);
                fs::write(&vault, again).unwrap();
            },
        },
        Tamper {
            // Whoever runs bitfort in the subfolder gets a project whose vault history starts
            // with the copy. Both folders refuse.
            name: ".bitfort copied into a subfolder",
            hits: Roster,
            apply: |dir, _| {
                let root = project(dir).root().to_path_buf();
                copy_tree(&root.join(".bitfort"), &root.join("sub/.bitfort"));
                git(&root, &["add", "sub"]);
            },
        },
        Tamper {
            // A read follows the link; git records the link, not the file.
            name: "vault.enc is a symbolic link",
            hits: Roster,
            apply: |dir, _| {
                let vault = vault_path(dir, ENV);
                let moved = dir.join("vault-elsewhere.enc");
                fs::rename(&vault, &moved).unwrap();
                std::os::unix::fs::symlink(&moved, &vault).unwrap();
            },
        },
        Tamper {
            name: "vault.enc byte altered",
            hits: RosterAndVault,
            apply: |dir, _| {
                // The first character of the last armor line, inside the ciphertext body.
                let path = vault_path(dir, ENV);
                let mut lines: Vec<String> = fs::read_to_string(&path)
                    .unwrap()
                    .lines()
                    .map(String::from)
                    .collect();
                let body = lines.len() - 2;
                let first = if lines[body].starts_with('A') {
                    "B"
                } else {
                    "A"
                };
                lines[body].replace_range(..1, first);
                fs::write(&path, lines.join("\n") + "\n").unwrap();
            },
        },
        Tamper {
            name: "vault.enc removed",
            hits: RosterAndVault,
            apply: |dir, _| fs::remove_file(vault_path(dir, ENV)).unwrap(),
        },
    ]
}

/// The projects every cell copies.
struct Base {
    /// A committed project: the initializer as maintainer, bob a member at roster v2,
    /// `API_KEY` set, a `staging` environment, and the v1 state tagged `v1`.
    clean: Fixture,
    /// The same project with a vault merge in progress.
    conflicted: TempDir,
}

fn base() -> Base {
    let f = init_git_project();
    git(f.dir.path(), &["tag", "v1"]);
    let bob = Identity::generate().unwrap();
    for args in [
        vec!["member", "add", &invite_for(&bob, "bob")],
        vec!["set", &format!("API_KEY={SECRET}")],
        vec!["env", "add", "staging"],
        vec!["--env", "staging", "set", "STAGING_KEY=staging-value"],
    ] {
        bf(f.dir.path(), &f.id).args(&args).assert().success();
    }
    git_commit_all(f.dir.path(), "v2");
    // Staged, not committed: `scan --staged` decrypts nothing when nothing is staged.
    fs::write(f.dir.path().join("notes.txt"), "no secret here\n").unwrap();
    git(f.dir.path(), &["add", "notes.txt"]);
    // Gitignored by `init`, like the file a real migration starts from. It is below the root:
    // there `status` would report it as a file still to import, not the healthy project.
    fs::create_dir(f.dir.path().join("migrate")).unwrap();
    fs::write(
        f.dir.path().join("migrate/.env.import"),
        "IMPORTED=imported-value\n",
    )
    .unwrap();

    let conflicted = Fixture {
        dir: copy_project(f.dir.path()),
        id: Identity::from_secret_strings(&f.id.enc_secret(), &f.id.sign_secret()).unwrap(),
    };
    make_vault_conflict(&conflicted, "MAIN_KEY=m", |f| {
        bf(f.dir.path(), &f.id)
            .args(["set", "FEATURE_KEY=f"])
            .assert()
            .success();
    });
    Base {
        clean: f,
        conflicted: conflicted.dir,
    }
}

#[test]
fn every_command_is_classified() {
    let classified: BTreeSet<String> = OPENS_NO_ENVIRONMENT
        .iter()
        .map(|p| p.to_string())
        .chain(cases("").iter().map(|c| c.path.to_string()))
        .collect();
    assert_eq!(
        command_paths(),
        classified,
        "add the command to `cases` with what it reads, or to OPENS_NO_ENVIRONMENT"
    );
}

#[test]
fn every_command_refuses_every_tamper_it_reads() {
    let base = base();
    let carol = invite_for(&Identity::generate().unwrap(), "carol");
    let cases = cases(&carol);
    let tampers = tampers();

    let mut failures: Vec<String> = Vec::new();
    std::thread::scope(|s| {
        let (base, cases) = (&base, &cases);
        let clean = s.spawn(move || {
            cases
                .iter()
                .filter_map(|c| run_clean(base, c))
                .collect::<Vec<_>>()
        });
        let tampered: Vec<_> = tampers
            .iter()
            .map(|tamper| {
                s.spawn(move || {
                    cases
                        .iter()
                        .filter(|c| c.reads >= tamper.hits)
                        .filter(|c| !BY_DESIGN.contains(&(c.path, tamper.name)))
                        .filter_map(|c| run_tampered(base, c, tamper))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for handle in std::iter::once(clean).chain(tampered) {
            failures.extend(handle.join().unwrap());
        }
    });
    assert!(
        failures.is_empty(),
        "{} cell(s) failed:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// On a case-insensitive disk, `KEYS.json` opens as `keys.json`, and a write to it keeps the
/// name `KEYS.json`, where git then records it. Every command refuses the file under another
/// name before it reads history.
#[cfg(target_os = "macos")]
#[test]
fn a_roster_renamed_by_case_is_refused() {
    let base = base();
    let copy = copy_project(base.clean.dir.path());
    let roster = project(copy.path()).roster_path(ENV);
    fs::rename(&roster, roster.with_file_name("KEYS.json")).unwrap();
    if !roster.exists() {
        return; // a case-sensitive disk: `keys.json` is simply gone
    }
    let out = bf(copy.path(), &base.clean.id)
        .arg("verify")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "{}",
        describe("verify", "case rename", "accepted it", &out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("a file of another name"),
        "{}",
        describe("verify", "case rename", "wrong refusal", &out)
    );
}

/// Run `case` on an untampered copy, which must succeed. Returns the failure, if any.
fn run_clean(base: &Base, case: &Case) -> Option<String> {
    let copy = copy_project(start(base, case));
    let out = bf(copy.path(), &base.clean.id)
        .args(&case.args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let problem = match case.answer {
        _ if !out.status.success() => "failed on the untampered project",
        Answer::Report { healthy } if !stdout.contains(healthy) => {
            "did not print its healthy line on the untampered project"
        }
        _ => return None,
    };
    Some(describe(case.path, "none", problem, &out))
}

/// Run `case` on a copy changed by `tamper`. Returns the failure, if any.
fn run_tampered(base: &Base, case: &Case, tamper: &Tamper) -> Option<String> {
    let copy = copy_project(start(base, case));
    (tamper.apply)(copy.path(), &base.clean.id);
    let before = snapshot(copy.path());
    let out = bf(copy.path(), &base.clean.id)
        .args(&case.args)
        .output()
        .unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let leaked = [SECRET, FORGED]
        .iter()
        .any(|v| stdout.contains(v) || stderr.contains(v));
    let problem = match case.answer {
        _ if stderr.contains("panicked") => "panicked",
        Answer::Refuse if out.status.success() => "accepted it",
        Answer::Refuse if leaked => "printed a secret value",
        Answer::Refuse if snapshot(copy.path()) != before => "refused, but wrote to .bitfort",
        Answer::Report { .. } if !out.status.success() => "failed instead of reporting",
        Answer::Report { healthy } if stdout.contains(healthy) => "reported it as healthy",
        _ => return None,
    };
    Some(describe(case.path, tamper.name, problem, &out))
}

fn start<'a>(base: &'a Base, case: &Case) -> &'a Path {
    if case.conflicted {
        base.conflicted.path()
    } else {
        base.clean.dir.path()
    }
}

fn describe(command: &str, tamper: &str, problem: &str, out: &std::process::Output) -> String {
    format!(
        "`{command}` x {tamper}: {problem}\n  stdout: {}\n  stderr: {}",
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

fn edit_json(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    edit(&mut doc);
    fs::write(path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
}

/// Check out `path`, a file or directory in the project, as it was at tag `v1`.
fn restore_v1(dir: &Path, path: &Path) {
    let project = project(dir);
    let relative = path.strip_prefix(project.root()).unwrap().to_str().unwrap();
    git(project.root(), &["checkout", "-q", "v1", "--", relative]);
}

/// `copy_project` lists the files of a repository and then copies each one, so no process
/// may still change the repository after the git command that made it returns.
#[test]
fn a_test_git_commit_starts_no_background_process() {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    let out = git_command(dir.path())
        .args(["commit", "-q", "--allow-empty", "-m", "c"])
        .env("GIT_TRACE", "1")
        .output()
        .unwrap();
    let trace = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{trace}");
    assert!(!trace.contains("maintenance"), "{trace}");
}

/// A copy of the project at `from`, its git repository included.
fn copy_project(from: &Path) -> TempDir {
    let to = tempfile::tempdir().unwrap();
    copy_tree(from, to.path());
    to
}

/// The bytes of every file under `.bitfort`, to show that a refused command wrote nothing.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    files_under(&dir.join(".bitfort"))
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect()
}
