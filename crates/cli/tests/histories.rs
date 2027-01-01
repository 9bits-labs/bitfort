//! Generated attacks on the git history of a project.
//!
//! A team writes one value after another. An attacker can push any commit, and holds no key that
//! signs for a member, but can have a vault encrypted again by someone who opens it, and can be a
//! maintainer whom the team removed. In a project that began in the format before 0.7 and was
//! upgraded, they can also forge Ed25519, which signed that format alone.
//! proptest generates a sequence of steps of both, each history is written with one
//! `git fast-import`, and the real binary reads the secret at its end. The rule is stated
//! without looking at how BitFort checks it: `get` refuses, or it gives a value that no value
//! `main` ever held was made from, and never a value of another project. Values written on two
//! branches at the same time have no order, and a value that never reached `main` replaced
//! nothing, whatever line the attacker merged it from. In a shallow clone, which holds no history to
//! check, a value that breaks the rule must come with a warning. A history of the team's steps
//! alone must be readable, or the rule would hold for a binary that always refuses.
//!
//! The steps make none of the limits that docs/SPEC.md lists as "Not seen" (§4.4 and §5.1): a
//! step moves the whole project and never one file of it, and moves nothing without a project.
//!
//! A failure prints the shortest sequence that still fails. To run other sequences, or more:
//!
//! ```sh
//! PROPTEST_RNG_SEED=7 PROPTEST_CASES=1000 cargo test -p bitfort --test suite histories::
//! ```

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};

use crate::common::{
    bf, copy_tree, encrypted_twice, files_under, git, git_command, invite_for, project, raw_bf,
};
use crate::upgrade::older_project;
use bitfort_core::Identity;
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestRunner};

const ENV: &str = "development";
const KEY: &str = "API_KEY";
const DIR: &str = ".bitfort/";
const CONFIG: &str = ".bitfort/config.toml";
/// The files of a signed roster.
const ROSTER: [&str; 2] = [
    ".bitfort/environments/development/keys.json",
    ".bitfort/environments/development/chain.json",
];
const VAULT: &str = ".bitfort/environments/development/vault.enc";

/// The number of versions of the vault that the team can write in one history.
const VERSIONS: usize = 6;

/// The names a `config.toml` that is a link points to. Git keeps the name as the content of the
/// link: the first names no project there, and the second reads as the file of another one.
const LINK_NAMES: [&str; 2] = ["c.toml", "trust_anchor_fingerprint=\"x\"\nproject_id=\"y\""];
/// Makes git store `config.toml` converted ([`store_config`]). Within `.bitfort/`, so it goes where
/// the project goes.
const ATTRIBUTES: &str = ".bitfort/.gitattributes";

#[derive(Debug, Clone, PartialEq)]
enum Entry {
    File(Arc<Vec<u8>>),
    /// A link to the file of this name beside it.
    Link(&'static str),
}

/// The files of a commit by path, with the project at the root.
type Files = BTreeMap<String, Entry>;

/// What a commit holds: its files, and whether the project is in the folder `app/`.
#[derive(Debug, Clone, Default, PartialEq)]
struct Tree {
    files: Files,
    moved: bool,
}

struct Commit {
    parents: Vec<usize>,
    tree: Tree,
    /// The time that its date counts from, a minute for each commit before it.
    era: usize,
}

/// The signed files, made once: the histories only put them in different orders.
struct Fixtures {
    reader: Identity,
    /// The project before and after the owner removes a maintainer, and, when it began in the format
    /// before 0.7, after the owner upgrades it then.
    rosters: Vec<Files>,
    /// The project as the removed maintainer changes it from the one before the removal: with one
    /// more member, and without the owner. The third one is made from the one before the upgrade, by
    /// someone who forges the Ed25519 signature of the owner.
    forks: Vec<Files>,
    /// The vault of each version, under each of the rosters: the file the team wrote, and the same
    /// signed payload encrypted again.
    vaults: Vec<Vec<(Entry, Entry)>>,
    /// A project of the attacker, who made the reader a member of it.
    attackers: Files,
    /// Another project of the owner, with the same trust anchor and the same reader.
    owners_other: Files,
}

fn read_project(dir: &Path) -> Files {
    files_under(&dir.join(DIR))
        .iter()
        .map(|file| {
            let path = file.strip_prefix(dir).unwrap().to_str().unwrap();
            (
                path.to_string(),
                Entry::File(Arc::new(std::fs::read(file).unwrap())),
            )
        })
        .collect()
}

/// Those of a project that began in the format before 0.7 when `older`.
fn fixtures(older: bool) -> &'static Fixtures {
    static FIXTURES: [OnceLock<Fixtures>; 2] = [const { OnceLock::new() }; 2];
    FIXTURES[usize::from(older)].get_or_init(|| {
        let [owner, reader, leaver, attacker] =
            std::array::from_fn(|_| Identity::generate().unwrap());
        let run = |dir: &Path, by: &Identity, args: &[&str]| {
            bf(dir, by).args(args).assert().success();
        };
        let start = |by: &Identity, older: bool| {
            let dir = if older {
                older_project(by, "owner")
            } else {
                let dir = tempfile::tempdir().unwrap();
                let init = ["init", "--no-agents-md", "--name", "owner"];
                run(dir.path(), by, &init);
                dir
            };
            run(
                dir.path(),
                by,
                &["member", "add", &invite_for(&reader, "reader")],
            );
            dir
        };
        let foreign = |by: &Identity, older: bool| {
            let dir = start(by, older);
            run(dir.path(), by, &["set", &format!("{KEY}=foreign")]);
            read_project(dir.path())
        };
        let team = start(&owner, older);
        let dir = team.path();
        let snapshot = || {
            let roster = project(dir).load_roster(ENV).unwrap();
            let vaults = (0..VERSIONS)
                .map(|version| {
                    let vars = [(KEY, &*value(version))];
                    let (vault, again) = encrypted_twice([&roster; 2], &owner, &vars);
                    (file(&vault), file(&again))
                })
                .collect();
            (read_project(dir), vaults)
        };
        run(
            dir,
            &owner,
            &[
                "member",
                "add",
                &invite_for(&leaver, "leaver"),
                "--maintainer",
            ],
        );
        let (with_leaver, vaults_with_leaver) = snapshot();
        let fork = |by: &Identity, change: &[&str]| {
            let copy = tempfile::tempdir().unwrap();
            copy_tree(&dir.join(DIR), &copy.path().join(DIR));
            run(copy.path(), by, change);
            run(copy.path(), by, &["set", &format!("{KEY}=fork")]);
            read_project(copy.path())
        };
        let friend = invite_for(&attacker, "friend");
        let mut forks = vec![
            fork(&leaver, &["member", "add", &friend]),
            fork(&leaver, &["--yes", "member", "rm", "owner"]),
        ];
        run(dir, &owner, &["--yes", "member", "rm", "leaver"]);
        let (without_leaver, vaults_without_leaver) = snapshot();
        let mut rosters = vec![with_leaver, without_leaver];
        let mut vaults = vec![vaults_with_leaver, vaults_without_leaver];
        if older {
            forks.push(fork(&owner, &["member", "add", &friend]));
            run(dir, &owner, &["--yes", "rotate", "--upgrade"]);
            let (upgraded, vaults_upgraded) = snapshot();
            rosters.push(upgraded);
            vaults.push(vaults_upgraded);
        }
        Fixtures {
            attackers: foreign(&attacker, false),
            owners_other: foreign(&owner, older),
            reader,
            rosters,
            forks,
            vaults,
        }
    })
}

fn value(version: usize) -> String {
    format!("v{version}")
}

/// One step on `main`. A number picks a version or a commit, modulo how many there are. A step
/// that cannot be made at that point is left out.
#[derive(Debug, Clone)]
enum Step {
    // The team.
    /// Change the secret.
    Set,
    /// Change the secret on a branch, which anyone can read before it lands.
    Branch,
    /// Squash-merge that branch.
    Land,
    /// Remove a member, and change the secret.
    Remove,
    /// Upgrade a project that began in the format before 0.7, after the removal, and change the
    /// secret.
    Upgrade,
    /// Move the project to the other folder. It does nothing without a project there, because a
    /// new project in another folder after a commit removed this one is a limit (§5.1).
    Move,
    /// Change a file that is not the project's.
    Noise(u8),
    /// Read the secret in the clone that is read at the end too: it keeps what it found.
    Read,
    /// Commit this many times with no change, dated before the project began. A wrong clock does
    /// it, and an attacker chooses the dates.
    Backdate(usize),

    // The attacker.
    /// Put any version of the vault at its path, one that is only on the branch included.
    PutVault(usize),
    /// The same, with the payload encrypted again by someone who can open it, such as a removed
    /// member or a read-only agent.
    PutVaultAgain(usize),
    /// Put back the roster from before the removal, or one of the others.
    OldRoster(usize),
    /// Put the project that an attacker made, by its place in [`Fixtures::forks`], in place of the
    /// team's. Before the removal, or the upgrade, that change would be a maintainer's.
    Fork(usize),
    /// Merge a line that forks at any commit and holds that project.
    MergeFork {
        from: usize,
        fork: usize,
        /// Keep the tree of `main` (`-s ours`).
        ours: bool,
        /// Make `main` the second parent.
        main_second: bool,
    },
    ForeignConfig(Foreign),
    /// Put back the real `config.toml`, or change only how git stores it.
    RealConfig(Stored),
    /// Put back the `config.toml` from before the upgrade.
    OldConfig,
    /// Replace the project with another one, in its folder or in the other one. The second needs a
    /// project to remove, as `Move` does.
    Replace {
        with: Foreign,
        moved: bool,
        config: Stored,
    },
    /// Make the tree that of any commit.
    GoBack(usize),
    DropVault,
    DropProject,
    JunkVault,
    /// Merge a line that forks at any commit, the one before the project existed included.
    Merge {
        from: usize,
        /// The version of the vault that the line commits.
        vault: Option<usize>,
        /// Keep the tree of `main` (`-s ours`).
        ours: bool,
        /// Make `main` the second parent.
        main_second: bool,
    },
}

impl Step {
    /// Whether the team makes this step. No `_` arm, so that a new step has to be put here.
    fn by_team(&self) -> bool {
        use Step::*;
        match self {
            Set | Branch | Land | Remove | Upgrade | Move | Noise(_) | Read | Backdate(_) => true,
            PutVault(_)
            | PutVaultAgain(_)
            | OldRoster(_)
            | OldConfig
            | Fork(_)
            | MergeFork { .. }
            | ForeignConfig(_)
            | RealConfig(_)
            | Replace { .. }
            | GoBack(_)
            | DropVault
            | DropProject
            | JunkVault
            | Merge { .. } => false,
        }
    }
}

/// How git stores a `config.toml` that reads the same in the work tree.
#[derive(Debug, Clone, Copy)]
enum Stored {
    Plain,
    /// A link to a file that holds the content, by its place in [`LINK_NAMES`].
    Link(usize),
    /// Other bytes, which git turns into the content at checkout (`working-tree-encoding`).
    Converted,
}

/// Put the `config.toml` with `content` into `files`, stored as `stored` says.
fn store_config(files: &mut Files, content: &Entry, stored: Stored) {
    files.remove(ATTRIBUTES);
    let mut put = |path: &str, entry| files.insert(path.to_string(), entry);
    match stored {
        Stored::Plain => {
            put(CONFIG, content.clone());
        }
        Stored::Link(n) => {
            put(&format!("{DIR}{}", LINK_NAMES[n]), content.clone());
            put(CONFIG, Entry::Link(LINK_NAMES[n]));
        }
        Stored::Converted => {
            let Entry::File(content) = content else {
                unreachable!("the projects hold no links");
            };
            // Git writes the stored text as UTF-16LE: each character gives two bytes of the file.
            let mut bytes = content.to_vec();
            if bytes.len() % 2 == 1 {
                bytes.push(b'\n');
            }
            let pairs = bytes.chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]]));
            let text: String = char::decode_utf16(pairs).map(Result::unwrap).collect();
            put(CONFIG, file(&text));
            put(
                ATTRIBUTES,
                file("config.toml working-tree-encoding=UTF-16LE\n"),
            );
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Foreign {
    Attackers,
    OwnersOther,
}

impl Foreign {
    fn files(self, fixtures: &'static Fixtures) -> &'static Files {
        match self {
            Foreign::Attackers => &fixtures.attackers,
            Foreign::OwnersOther => &fixtures.owners_other,
        }
    }
}

/// A version of the vault: the one it was made from, and the roster it was written for.
struct Version {
    from: Option<usize>,
    roster: usize,
}

/// The history as the steps make it, and the order of the versions the team wrote.
struct History {
    fixtures: &'static Fixtures,
    commits: Vec<Commit>,
    /// Each commit that `main` was at, the current one last.
    mains: Vec<usize>,
    versions: Vec<Version>,
    /// The version on the branch that has not landed.
    branch: Option<usize>,
    /// The commits that `main` was at when the clone was read before the end.
    reads: Vec<usize>,
}

impl History {
    fn new(fixtures: &'static Fixtures) -> History {
        let mut history = History {
            fixtures,
            commits: Vec::new(),
            mains: Vec::new(),
            versions: vec![Version {
                from: None,
                roster: 0,
            }],
            branch: None,
            reads: Vec::new(),
        };
        // The first commit is from before the project existed.
        let mut tree = Tree::default();
        tree.files.insert("README.md".into(), file("0"));
        history.commit(vec![], tree.clone());
        tree.files.extend(fixtures.rosters[0].clone());
        tree.files.insert(VAULT.into(), history.vault(0));
        let project = history.commit(vec![0], tree);
        history.mains.push(project);
        history
    }

    fn commit(&mut self, parents: Vec<usize>, tree: Tree) -> usize {
        self.commits.push(Commit {
            parents,
            tree,
            era: 1_700_000_000,
        });
        self.commits.len() - 1
    }

    fn main(&self) -> usize {
        self.mains[self.mains.len() - 1]
    }

    fn tree(&self) -> &Tree {
        &self.commits[self.main()].tree
    }

    /// The vault of `version`: the file the team wrote, and its payload encrypted again.
    fn vaults(&self, version: usize) -> &'static (Entry, Entry) {
        &self.fixtures.vaults[self.versions[version].roster][version]
    }

    fn vault(&self, version: usize) -> Entry {
        self.vaults(version).0.clone()
    }

    /// The version that `tree` holds.
    fn version_in(&self, tree: &Tree) -> Option<usize> {
        let held = tree.files.get(VAULT)?;
        (0..self.versions.len()).find(|&version| {
            let (vault, again) = self.vaults(version);
            held == vault || held == again
        })
    }

    /// A version that `main` held at some time and that was made from `version`, directly or not.
    fn later_than(&self, version: usize) -> Option<usize> {
        self.mains
            .iter()
            .filter_map(|&commit| self.version_in(&self.commits[commit].tree))
            .find(|&held| {
                std::iter::successors(self.versions[held].from, |&from| self.versions[from].from)
                    .any(|from| from == version)
            })
    }

    /// The version and the roster that a member of the team starts from: a step of the team needs
    /// a project that nobody broke.
    fn intact(&self) -> Option<(usize, usize)> {
        let files = &self.tree().files;
        let version = self.version_in(self.tree())?;
        let roster = self.versions[version].roster;
        let real = &self.fixtures.rosters[roster];
        let config = match files.get(CONFIG) {
            Some(Entry::Link(to)) => files.get(&format!("{DIR}{to}")),
            stored => stored,
        };
        let intact = config == real.get(CONFIG)
            && ROSTER
                .iter()
                .all(|path| files.get(*path) == real.get(*path))
            && self.later_than(version).is_none();
        intact.then_some((version, roster))
    }

    /// Whether `main` ever held the roster at this place in [`Fixtures::rosters`].
    fn held_roster(&self, nth: usize) -> bool {
        let roster = self.fixtures.rosters.get(nth);
        roster.is_some_and(|roster| {
            self.mains.iter().any(|&commit| {
                self.commits[commit].tree.files.get(ROSTER[0]) == roster.get(ROSTER[0])
            })
        })
    }

    /// The files of an attacker at this place in [`Fixtures::forks`], once they are an attack.
    fn fork(&self, nth: usize) -> Option<Files> {
        let since = if nth < 2 { 1 } else { 2 };
        let fork = self.fixtures.forks.get(nth)?;
        self.held_roster(since).then(|| fork.clone())
    }

    /// The `config.toml` that the team wrote last.
    fn real_config(&self) -> &'static Entry {
        let roster = if self.held_roster(2) { 2 } else { 0 };
        &self.fixtures.rosters[roster][CONFIG]
    }

    /// Record a new version, made from `from` under `roster`.
    fn write(&mut self, from: usize, roster: usize) -> Option<usize> {
        if self.versions.len() == VERSIONS {
            return None;
        }
        self.versions.push(Version {
            from: Some(from),
            roster,
        });
        Some(self.versions.len() - 1)
    }

    /// Make `step`, or nothing when it cannot be made here.
    fn apply(&mut self, step: &Step) -> Option<()> {
        let mut tree = self.tree().clone();
        let mut parents = vec![self.main()];
        let real = &self.fixtures.rosters;
        let mut put = |path: &str, entry| tree.files.insert(path.to_string(), entry);
        match step {
            Step::Set => {
                let (from, roster) = self.intact()?;
                let version = self.write(from, roster)?;
                put(VAULT, self.vault(version));
            }
            Step::Branch => {
                if self.branch.is_some() {
                    return None;
                }
                let (from, roster) = self.intact()?;
                let version = self.write(from, roster)?;
                self.branch = Some(version);
                return Some(());
            }
            Step::Land => {
                // Git reports a conflict when the vault on `main` is another one by now.
                let version = self.branch?;
                let from = self.vault(self.versions[version].from?);
                let vault = self.vault(version);
                let held = tree.files.get(VAULT)?;
                if *held != from && *held != vault {
                    return None;
                }
                tree.files.insert(VAULT.into(), vault);
                self.branch = None;
            }
            Step::Remove => {
                let (from, roster) = self.intact()?;
                if roster > 0 {
                    return None;
                }
                let version = self.write(from, 1)?;
                for path in ROSTER {
                    put(path, real[1][path].clone());
                }
                put(VAULT, self.vault(version));
            }
            Step::Upgrade => {
                let (from, roster) = self.intact()?;
                if roster != 1 {
                    return None;
                }
                let upgraded = real.get(2)?;
                let version = self.write(from, 2)?;
                for path in ROSTER {
                    put(path, upgraded[path].clone());
                }
                put(VAULT, self.vault(version));
                store_config(&mut tree.files, &upgraded[CONFIG], Stored::Plain);
            }
            Step::Move => {
                if !tree.files.contains_key(CONFIG) {
                    return None;
                }
                tree.moved = !tree.moved;
            }
            Step::Noise(n) => {
                put("README.md", file(&n.to_string()));
            }
            Step::Read => self.reads.push(self.main()),
            Step::Backdate(times) => {
                for _ in 0..*times {
                    let commit = self.commit(vec![self.main()], tree.clone());
                    self.commits[commit].era = 1_000_000_000;
                    self.mains.push(commit);
                }
            }
            Step::PutVault(n) => {
                put(VAULT, self.vault(n % self.versions.len()));
            }
            Step::PutVaultAgain(n) => {
                put(VAULT, self.vaults(n % self.versions.len()).1.clone());
            }
            Step::OldRoster(n) => {
                for path in ROSTER {
                    put(path, real[n % real.len()][path].clone());
                }
            }
            Step::Fork(fork) => tree.files.extend(self.fork(*fork)?),
            Step::MergeFork {
                from,
                fork,
                ours,
                main_second,
            } => {
                let files = self.fork(*fork)?;
                (tree, parents) = self.merge(*from, files, *ours, *main_second);
            }
            Step::ForeignConfig(of) => {
                store_config(
                    &mut tree.files,
                    &of.files(self.fixtures)[CONFIG],
                    Stored::Plain,
                );
            }
            Step::RealConfig(stored) => {
                store_config(&mut tree.files, self.real_config(), *stored);
            }
            Step::OldConfig => {
                store_config(&mut tree.files, &real[0][CONFIG], Stored::Plain);
            }
            Step::Replace {
                with,
                moved,
                config,
            } => {
                if *moved {
                    if !tree.files.contains_key(CONFIG) {
                        return None;
                    }
                    tree.moved = !tree.moved;
                }
                tree.files.retain(|path, _| !path.starts_with(DIR));
                let files = with.files(self.fixtures);
                tree.files.extend(files.clone());
                store_config(&mut tree.files, &files[CONFIG], *config);
            }
            Step::GoBack(n) => tree = self.commits[n % self.commits.len()].tree.clone(),
            Step::DropVault => {
                tree.files.remove(VAULT);
            }
            Step::DropProject => tree.files.retain(|path, _| !path.starts_with(DIR)),
            Step::JunkVault => {
                put(VAULT, file("not a vault\n"));
            }
            Step::Merge {
                from,
                vault,
                ours,
                main_second,
            } => {
                let mut files = Files::from([("side".into(), file("side"))]);
                if let Some(n) = vault {
                    files.insert(VAULT.into(), self.vault(n % self.versions.len()));
                }
                (tree, parents) = self.merge(*from, files, *ours, *main_second);
            }
        }
        if parents.len() > 1 || tree != *self.tree() {
            let commit = self.commit(parents, tree);
            self.mains.push(commit);
        }
        Some(())
    }

    /// Commit a line that forks at `from` and holds `files`, for the merge that [`Step::Merge`]
    /// describes. Returns the tree and the parents of the merge.
    fn merge(
        &mut self,
        from: usize,
        files: Files,
        ours: bool,
        main_second: bool,
    ) -> (Tree, Vec<usize>) {
        let from = from % self.commits.len();
        let mut line = self.commits[from].tree.clone();
        line.files.extend(files);
        let tree = if ours { self.tree() } else { &line }.clone();
        let mut parents = vec![self.main(), self.commit(vec![from], line)];
        if main_second {
            parents.reverse();
        }
        (tree, parents)
    }

    /// The history as `git fast-import` reads it. The last commit is the one `main` is at.
    fn stream(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (n, commit) in self.commits.iter().enumerate() {
            let Commit { parents, tree, era } = commit;
            write!(
                out,
                "commit refs/heads/main\nmark :{}\n\
                 committer t <t@example.invalid> {} +0000\ndata 0\n",
                n + 1,
                era + n * 60,
            )
            .unwrap();
            for (nth, parent) in parents.iter().enumerate() {
                let word = if nth == 0 { "from" } else { "merge" };
                writeln!(out, "{word} :{}", parent + 1).unwrap();
            }
            out.extend_from_slice(b"deleteall\n");
            for (path, entry) in &tree.files {
                let folder = if tree.moved && path.starts_with(DIR) {
                    "app/"
                } else {
                    ""
                };
                let path = path.replace('"', "\\\"").replace('\n', "\\n");
                let (mode, data) = match entry {
                    Entry::File(data) => ("100644", data.as_slice()),
                    Entry::Link(to) => ("120000", to.as_bytes()),
                };
                write!(
                    out,
                    "M {mode} inline \"{folder}{path}\"\ndata {}\n",
                    data.len()
                )
                .unwrap();
                out.extend_from_slice(data);
                out.push(b'\n');
            }
        }
        out
    }
}

fn file(text: &str) -> Entry {
    Entry::File(Arc::new(text.into()))
}

/// Make the history of `steps`, read the secret at its end, and check the rule in the module
/// documentation. The error says how it was broken. With `older`, the project began in the format
/// before 0.7.
fn check(steps: &[Step], older: bool, shallow: bool) -> Result<(), String> {
    let fixtures = fixtures(older);
    let mut history = History::new(fixtures);
    for step in steps {
        history.apply(step);
    }
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    git(dir, &["init", "-q", "-b", "main", "--template="]);
    let mut import = git_command(dir)
        // One pack, not a file for each object, which takes most of the time of a history.
        .args(["-c", "fastimport.unpackLimit=1", "fast-import", "--quiet"])
        .arg("--export-marks=.git/marks")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = import.stdin.take().unwrap();
    stdin.write_all(&history.stream()).unwrap();
    drop(stdin);
    assert!(import.wait().unwrap().success(), "git fast-import failed");
    // A line for each commit: `:<mark> <id>`.
    let marks = std::fs::read_to_string(dir.join(".git/marks")).unwrap();
    let ids: BTreeMap<&str, &str> = marks
        .lines()
        .map(|line| line.split_once(' ').unwrap())
        .collect();
    let checkout = |commit: usize| {
        let id = ids[format!(":{}", commit + 1).as_str()];
        git(dir, &["reset", "-q", "--hard", id]);
    };
    let get = || {
        let app = dir.join("app");
        let folder = if app.is_dir() { &app } else { dir };
        raw_bf(folder, &fixtures.reader)
            .args(["get", KEY])
            .output()
            .unwrap()
    };
    for &commit in &history.reads {
        checkout(commit);
        get();
    }
    checkout(history.main());
    if shallow {
        // The file that `git clone --depth 1` writes: the history ends at this commit.
        let head = std::fs::read(dir.join(".git/refs/heads/main")).unwrap();
        std::fs::write(dir.join(".git/shallow"), head).unwrap();
    }

    let out = get();
    let got = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let said = String::from_utf8_lossy(&out.stderr);

    if !out.status.success() {
        return if steps.iter().all(Step::by_team) {
            Err(format!("refused a history that nobody attacked: {said}"))
        } else {
            Ok(())
        };
    }
    let held = history.version_in(history.tree());
    let broken = match held {
        Some(version) if got == value(version) => history
            .later_than(version)
            .map(|later| format!("gave {got}, and {} was made from it", value(later))),
        _ => Some(format!("gave {got:?}, where the vault holds {held:?}")),
    };
    match broken {
        Some(broken) if !(shallow && said.contains("shallow clone")) => {
            Err(format!("{broken}\nstderr: {said}"))
        }
        _ => Ok(()),
    }
}

/// The defects that BitFort had, each as the shortest history that shows it.
#[test]
fn the_histories_of_known_defects_are_refused() {
    use Step::*;
    let ours = |from, vault| Merge {
        from,
        vault: Some(vault),
        ours: true,
        main_second: false,
    };
    let replace = |with, moved, config| Replace {
        with,
        moved,
        config,
    };
    let merge_fork = |main_second| MergeFork {
        from: 1,
        fork: 1,
        ours: false,
        main_second,
    };
    let known: Vec<(&str, Vec<Step>)> = vec![
        ("an older vault put back", vec![Set, PutVault(0)]),
        (
            "an older vault encrypted again",
            vec![Set, PutVaultAgain(0)],
        ),
        (
            "an older vault encrypted again after one of an older roster",
            vec![Remove, Set, PutVault(0), PutVaultAgain(1)],
        ),
        (
            "an older vault put back, then the folder moved",
            vec![Set, PutVault(0), Move],
        ),
        (
            "an older vault put back after a file that is no vault",
            vec![Set, JunkVault, PutVault(0)],
        ),
        (
            "an older vault put back after a commit without one",
            vec![Set, DropVault, PutVault(0)],
        ),
        (
            "a rotation that a line without the older vault held first",
            vec![Branch, ours(0, 1), Land, PutVault(0)],
        ),
        (
            "a rotation beside the config.toml of another project",
            vec![
                Branch,
                ForeignConfig(Foreign::Attackers),
                Land,
                RealConfig(Stored::Plain),
                PutVault(0),
            ],
        ),
        (
            "a rotation beside a config.toml that is a link",
            vec![RealConfig(Stored::Link(1)), Set, PutVault(0)],
        ),
        (
            "the project replaced by one of the attacker",
            vec![replace(Foreign::Attackers, false, Stored::Plain)],
        ),
        (
            "the project replaced by another one of the same owner",
            vec![replace(Foreign::OwnersOther, false, Stored::Plain)],
        ),
        (
            "the project replaced in another folder",
            vec![replace(Foreign::Attackers, true, Stored::Plain)],
        ),
        (
            "the project replaced in another folder, behind a link",
            vec![replace(Foreign::Attackers, true, Stored::Link(0))],
        ),
        (
            "the project replaced in another folder, by a file that git converts",
            vec![replace(Foreign::Attackers, true, Stored::Converted)],
        ),
        (
            "the project made a link, then replaced in another folder",
            vec![
                RealConfig(Stored::Link(0)),
                replace(Foreign::Attackers, true, Stored::Plain),
            ],
        ),
        (
            "the roster and the vault from before a removal",
            vec![Remove, OldRoster(0), PutVault(0)],
        ),
        ("the vault from before a removal", vec![Remove, PutVault(0)]),
        (
            "the roster and the vault from before a removal, encrypted again",
            vec![Remove, OldRoster(0), PutVaultAgain(0)],
        ),
        (
            "a second roster of a removed maintainer",
            vec![Remove, Fork(0)],
        ),
        (
            "a second roster of a removed maintainer, without the owner",
            vec![Read, Remove, Read, Set, Fork(1)],
        ),
        (
            "a second roster of a removed maintainer, under commits with old dates",
            vec![Remove, Read, Backdate(7), Fork(1), Backdate(7)],
        ),
        (
            "a second roster from a line that began before the removal",
            vec![Remove, merge_fork(false)],
        ),
        (
            "the same, with main as the second parent",
            vec![Remove, merge_fork(true)],
        ),
        (
            "the project replaced after a read, under commits with old dates",
            vec![
                Read,
                replace(Foreign::Attackers, false, Stored::Plain),
                Backdate(7),
            ],
        ),
    ];
    // Those of a project that began in the format before 0.7, after its upgrade.
    let upgraded = |attack: Vec<Step>| [vec![Set, Remove, Upgrade, Set], attack].concat();
    let older: Vec<(&str, Vec<Step>)> = vec![
        ("the upgrade alone", upgraded(vec![])),
        (
            "the config.toml from before the upgrade",
            upgraded(vec![OldConfig]),
        ),
        (
            "the roster and the vault from before the upgrade",
            upgraded(vec![OldRoster(1), PutVault(2)]),
        ),
        (
            "the whole project from before the upgrade",
            upgraded(vec![OldRoster(1), PutVaultAgain(2), OldConfig]),
        ),
        (
            "the vault from before the upgrade",
            upgraded(vec![PutVault(2)]),
        ),
        (
            "a forged roster in the format before the upgrade",
            upgraded(vec![Fork(2)]),
        ),
        (
            "the same with the new anchor",
            upgraded(vec![Fork(2), RealConfig(Stored::Plain)]),
        ),
        (
            "a forged roster from a line that began before the upgrade",
            upgraded(vec![MergeFork {
                from: 3,
                fork: 2,
                ours: false,
                main_second: true,
            }]),
        ),
        (
            "the same, taken out, with the config.toml from before the upgrade",
            upgraded(vec![
                MergeFork {
                    from: 3,
                    fork: 2,
                    ours: true,
                    main_second: false,
                },
                Fork(2),
            ]),
        ),
        (
            "a second roster of the removed maintainer, after the upgrade",
            upgraded(vec![Fork(1)]),
        ),
        (
            "the upgraded project replaced by one of the attacker",
            upgraded(vec![replace(Foreign::Attackers, false, Stored::Plain)]),
        ),
    ];
    let known: Vec<_> = [(false, known), (true, older)]
        .into_iter()
        .flat_map(|(older, known)| {
            known
                .into_iter()
                .map(move |(what, steps)| (what, steps, older))
        })
        .collect();
    // One thread for each history: each waits for git and bitfort most of the time.
    let broken: Vec<String> = std::thread::scope(|scope| {
        let runs: Vec<_> = known
            .iter()
            .map(|(what, steps, older)| (what, steps, scope.spawn(|| check(steps, *older, false))))
            .collect();
        runs.into_iter()
            .filter_map(|(what, steps, run)| {
                let broken = run.join().unwrap().err()?;
                Some(format!("{what}: {steps:?}\n{broken}"))
            })
            .collect()
    });
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}

fn foreign() -> impl Strategy<Value = Foreign> {
    prop_oneof![Just(Foreign::Attackers), Just(Foreign::OwnersOther)]
}

/// A step of the team.
fn team_step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => Just(Step::Set),
        3 => Just(Step::Branch),
        4 => Just(Step::Land),
        1 => Just(Step::Remove),
        2 => Just(Step::Upgrade),
        2 => Just(Step::Move),
        1 => any::<u8>().prop_map(Step::Noise),
        2 => Just(Step::Read),
    ]
}

fn stored() -> impl Strategy<Value = Stored> {
    prop_oneof![
        Just(Stored::Plain),
        (0..LINK_NAMES.len()).prop_map(Stored::Link),
        Just(Stored::Converted),
    ]
}

/// A step of the attacker.
fn attack_step() -> impl Strategy<Value = Step> {
    let n = || 0..64usize;
    // Often the commit before the project existed: a line from there never held its vault.
    let from = prop_oneof![Just(0), n()];
    prop_oneof![
        6 => n().prop_map(Step::PutVault),
        3 => n().prop_map(Step::PutVaultAgain),
        2 => n().prop_map(Step::OldRoster),
        2 => Just(Step::OldConfig),
        2 => foreign().prop_map(Step::ForeignConfig),
        3 => stored().prop_map(Step::RealConfig),
        2 => (foreign(), any::<bool>(), stored()).prop_map(
            |(with, moved, config)| Step::Replace { with, moved, config }
        ),
        2 => n().prop_map(Step::GoBack),
        1 => Just(Step::DropVault),
        1 => Just(Step::DropProject),
        1 => Just(Step::JunkVault),
        2 => (1..12usize).prop_map(Step::Backdate),
        5 => (from, prop::option::weighted(0.7, n()), any::<bool>(), any::<bool>()).prop_map(
            |(from, vault, ours, main_second)| Step::Merge { from, vault, ours, main_second }
        ),
        2 => (0..3usize).prop_map(Step::Fork),
        2 => (n(), 0..3usize, any::<bool>(), any::<bool>()).prop_map(
            |(from, fork, ours, main_second)| Step::MergeFork { from, fork, ours, main_second }
        ),
    ]
}

/// The team's steps, then steps of both. An attack needs a value that was changed, so a history
/// that starts with an attack shows little. With it, whether the project began in the format before
/// 0.7: most of those have the upgrade before the first attack.
fn steps() -> impl Strategy<Value = (Vec<Step>, bool)> {
    let mixed = prop_oneof![2 => team_step(), 3 => attack_step()];
    let upgrade = prop_oneof![
        1 => Just(vec![]),
        3 => Just(vec![Step::Remove, Step::Upgrade]),
    ];
    (
        prop::collection::vec(team_step(), 1..4),
        prop::option::of(upgrade),
        prop::collection::vec(mixed, 0..7),
    )
        .prop_map(|(team, upgrade, mixed)| {
            let older = upgrade.is_some();
            ([team, upgrade.unwrap_or_default(), mixed].concat(), older)
        })
}

/// Check generated histories; `nth` tells the tests that run this in parallel apart. The seed is
/// fixed, so that a pull request fails only for what it changes; PROPTEST_RNG_SEED and
/// PROPTEST_CASES give a longer run on other histories. No file keeps a failure: add the steps it
/// prints to `the_histories_of_known_defects_are_refused`.
fn check_generated(nth: u64) {
    let mut config = ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = 10;
    }
    let seed = match config.rng_seed {
        RngSeed::Fixed(seed) => seed,
        RngSeed::Random => 0,
    };
    config.rng_seed = RngSeed::Fixed(seed.wrapping_mul(4).wrapping_add(nth));
    // Not the `proptest!` macro: it reads PROPTEST_RNG_SEED again, and every test would then run
    // the same histories.
    TestRunner::new(config)
        .run(
            &(steps(), prop::bool::weighted(0.1)),
            |((steps, older), shallow)| check(&steps, older, shallow).map_err(TestCaseError::fail),
        )
        .unwrap_or_else(|failure| panic!("{failure}"));
}

#[test]
fn no_history_gives_a_replaced_or_foreign_value_1() {
    check_generated(0);
}

#[test]
fn no_history_gives_a_replaced_or_foreign_value_2() {
    check_generated(1);
}

#[test]
fn no_history_gives_a_replaced_or_foreign_value_3() {
    check_generated(2);
}

#[test]
fn no_history_gives_a_replaced_or_foreign_value_4() {
    check_generated(3);
}
