//! A model-based test of the commands that change who holds a seat and what the vault holds.
//!
//! proptest generates a sequence of operations - `set`, `unset`, `get`, `member add`,
//! `member rm`, `rotate` and `export --format shell` - each one run by one of four identities,
//! some of which are not members at that moment. Every operation runs through the real binary
//! in a git repository, and its exit status is compared with a small model of the roster and
//! the secrets: a step the model allows must succeed and leave the state the model predicts,
//! and a step it refuses must fail. A failing case shrinks to the shortest sequence that still
//! fails.
//!
//! At the end of each sequence the roster that `member list` prints must match the model,
//! `verify --strict` must pass, and every identity runs `export`: each member reads exactly the
//! model's secrets, and each identity that is not a member (never added, or removed) reads
//! nothing (invariants 2 and 7).
//!
//! Exports are read as JSON. The shell form is `dotenv::to_shell` alone, and a property test
//! next to it runs that output through a POSIX shell for any value.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;
use std::process::Output;

use bitfort_core::{Identity, Role};
use common::{git, git_commit_all, invite_for, raw_bf};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

/// The four identities, by index. Index 0 runs `init`, so it starts as the only maintainer.
const NAMES: [&str; 4] = ["owner", "dev1", "dev2", "dev3"];

/// The secret names the sequence uses. A small set, so that sets overwrite, and unsets and
/// gets find a key often. `PATH` decides how a process runs, and every write refuses it.
const KEYS: [&str; 4] = ["API_KEY", "DB_URL", "TOKEN", "PATH"];
const REFUSED: &str = "PATH";

/// An identity, chosen against the model when the step runs: the `n`th identity that holds
/// the [`Seat`]. Chosen this way, most steps come from an identity that can do what they ask,
/// and a sequence still shrinks one step at a time.
#[derive(Debug, Clone, Copy)]
struct Pick {
    seat: Seat,
    n: usize,
}

#[derive(Debug, Clone, Copy)]
enum Seat {
    Maintainer,
    /// Any member, maintainers included.
    Member,
    /// An identity that holds no seat, or any member when every identity holds one.
    Outsider,
}

/// A secret name, chosen against the model when the step runs: the `n`th name the vault holds,
/// or the `n`th of [`KEYS`].
#[derive(Debug, Clone, Copy)]
struct KeyPick {
    held: bool,
    n: usize,
}

/// One command. `Who` and `Key` are [`Pick`] and [`KeyPick`] as generated, and an identity
/// index and a name once the step is chosen.
#[derive(Debug, Clone)]
enum Action<Who, Key> {
    Set { key: Key, value: String },
    Unset { key: Key },
    Get { key: Key },
    Add { who: Who, maintainer: bool },
    Rm { who: Who },
    Rotate,
    Export,
}

#[derive(Debug, Clone)]
struct Op<Who, Key> {
    actor: Who,
    action: Action<Who, Key>,
}

type Planned = Op<Pick, KeyPick>;
type Step = Op<usize, &'static str>;

/// What the sequence should have produced so far: who holds a seat, in which role, and the
/// secrets.
struct Model {
    members: BTreeMap<usize, Role>,
    secrets: BTreeMap<String, String>,
}

impl Model {
    fn is_member(&self, who: usize) -> bool {
        self.members.contains_key(&who)
    }

    fn is_maintainer(&self, who: usize) -> bool {
        self.members.get(&who) == Some(&Role::Maintainer)
    }

    /// The identity `pick` names. Not `except` while the seat has another identity, so that a
    /// removal names someone other than the remover unless the remover is alone there.
    fn pick(&self, pick: Pick, except: Option<usize>) -> usize {
        let holds = |who| match pick.seat {
            Seat::Maintainer => self.is_maintainer(who),
            Seat::Member => self.is_member(who),
            Seat::Outsider => !self.is_member(who),
        };
        let mut pool: Vec<usize> = (0..NAMES.len()).filter(|&who| holds(who)).collect();
        // Only the outsiders can be none: a maintainer always remains, because only a
        // maintainer removes one, and never itself. With no outsider, any identity is a member.
        if pool.is_empty() {
            pool = (0..NAMES.len()).collect();
        }
        if pool.len() > 1 {
            pool.retain(|&who| Some(who) != except);
        }
        pool[pick.n % pool.len()]
    }

    fn key(&self, pick: KeyPick) -> &'static str {
        let held: Vec<&'static str> = KEYS
            .into_iter()
            .filter(|key| self.secrets.contains_key(*key))
            .collect();
        if pick.held && !held.is_empty() {
            held[pick.n % held.len()]
        } else {
            KEYS[pick.n % KEYS.len()]
        }
    }

    fn step(&self, op: &Planned) -> Step {
        let actor = self.pick(op.actor, None);
        let action = match &op.action {
            Action::Set { key, value } => Action::Set {
                key: self.key(*key),
                value: value.clone(),
            },
            Action::Unset { key } => Action::Unset {
                key: self.key(*key),
            },
            Action::Get { key } => Action::Get {
                key: self.key(*key),
            },
            Action::Add { who, maintainer } => Action::Add {
                who: self.pick(*who, None),
                maintainer: *maintainer,
            },
            Action::Rm { who } => Action::Rm {
                who: self.pick(*who, Some(actor)),
            },
            Action::Rotate => Action::Rotate,
            Action::Export => Action::Export,
        };
        Op { actor, action }
    }

    /// Whether the binary must accept `step`. Only a member can decrypt, so only a member can
    /// read or write the vault; only a maintainer can change the roster; a maintainer cannot
    /// remove itself. The last-maintainer rule never applies here: the one who removes a
    /// maintainer is a second maintainer.
    fn allows(&self, step: &Step) -> bool {
        let actor = step.actor;
        match step.action {
            Action::Set { key, .. } => self.is_member(actor) && key != REFUSED,
            Action::Unset { key } | Action::Get { key } => {
                self.is_member(actor) && self.secrets.contains_key(key)
            }
            Action::Add { who, .. } => self.is_maintainer(actor) && !self.is_member(who),
            Action::Rm { who } => self.is_maintainer(actor) && self.is_member(who) && actor != who,
            Action::Rotate | Action::Export => self.is_member(actor),
        }
    }

    /// Record the effect of a `step` that succeeded.
    fn apply(&mut self, step: &Step) {
        match &step.action {
            Action::Set { key, value } => {
                self.secrets.insert(key.to_string(), value.clone());
            }
            Action::Unset { key } => {
                self.secrets.remove(*key);
            }
            Action::Add { who, maintainer } => {
                let role = if *maintainer {
                    Role::Maintainer
                } else {
                    Role::Member
                };
                self.members.insert(*who, role);
            }
            Action::Rm { who } => {
                self.members.remove(who);
            }
            Action::Get { .. } | Action::Rotate | Action::Export => {}
        }
    }

    /// The roster as `member list` prints it off a terminal: role and name of each member.
    fn roster(&self) -> BTreeSet<(String, String)> {
        self.members
            .iter()
            .map(|(&who, role)| (format!("{role:?}").to_lowercase(), NAMES[who].to_string()))
            .collect()
    }
}

/// A [`Pick`], with the three seats in the proportions given.
fn pick(maintainer: u32, member: u32, outsider: u32) -> impl Strategy<Value = Pick> {
    let seat = prop_oneof![
        maintainer => Just(Seat::Maintainer),
        member => Just(Seat::Member),
        outsider => Just(Seat::Outsider),
    ];
    (seat, 0..NAMES.len()).prop_map(|(seat, n)| Pick { seat, n })
}

fn key(held: f64) -> impl Strategy<Value = KeyPick> {
    (prop::bool::weighted(held), 0..KEYS.len()).prop_map(|(held, n)| KeyPick { held, n })
}

/// A secret value: any text, or a short run of the characters that quoting gets wrong. A
/// process environment cannot carry NUL, and `set` refuses it, so no value holds one.
fn value() -> impl Strategy<Value = String> {
    prop_oneof![
        ".*",
        "[a' \"\\\\$`!*?;&|<>(){}#~=\n\t\r\u{1b}\u{7f}\u{a0}\u{2028}é€😀]{0,12}",
    ]
    .prop_map(|v| v.replace('\0', ""))
}

/// An operation. About one step in six comes from an identity that holds no seat, when there
/// is one, so that every refusal is tried as the roster changes. A roster change comes mostly
/// from a maintainer, the one seat that can make it.
fn op() -> impl Strategy<Value = Planned> {
    let reader = || pick(1, 4, 1);
    let maintainer = || pick(4, 1, 1);
    let op = |actor, action| Op { actor, action };
    prop_oneof![
        4 => (reader(), key(0.3), value())
            .prop_map(move |(actor, key, value)| op(actor, Action::Set { key, value })),
        1 => (reader(), key(0.8)).prop_map(move |(actor, key)| op(actor, Action::Unset { key })),
        2 => (reader(), key(0.8)).prop_map(move |(actor, key)| op(actor, Action::Get { key })),
        3 => (maintainer(), pick(1, 1, 6), any::<bool>()).prop_map(move |(actor, who, maintainer)| {
            op(actor, Action::Add { who, maintainer })
        }),
        2 => (maintainer(), pick(1, 4, 1)).prop_map(move |(actor, who)| op(actor, Action::Rm { who })),
        1 => reader().prop_map(move |actor| op(actor, Action::Rotate)),
        1 => reader().prop_map(move |actor| op(actor, Action::Export)),
    ]
}

/// A sequence of operations.
fn ops() -> impl Strategy<Value = Vec<Planned>> {
    prop::collection::vec(op(), 1..20)
}

/// The arguments that run `step`. `--yes` answers the confirmation that `unset`, `member rm`
/// and an overwriting `set` ask for off a terminal.
fn args(step: &Step, ids: &[Identity]) -> Vec<String> {
    let strs = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match &step.action {
        Action::Set { key, value } => strs(&["--yes", "set", &format!("{key}={value}")]),
        Action::Unset { key } => strs(&["--yes", "unset", key]),
        Action::Get { key } => strs(&["get", key]),
        Action::Add { who, maintainer } => {
            let mut args = strs(&["member", "add", &invite_for(&ids[*who], NAMES[*who])]);
            if *maintainer {
                args.push("--maintainer".into());
            }
            args
        }
        Action::Rm { who } => strs(&["--yes", "member", "rm", NAMES[*who]]),
        Action::Rotate => strs(&["rotate"]),
        Action::Export => strs(&["export", "--format", "json"]),
    }
}

/// The secrets an `export --format json` printed.
fn exported(out: &Output) -> BTreeMap<String, String> {
    serde_json::from_slice(&out.stdout).unwrap()
}

fn run(dir: &Path, id: &Identity, args: &[impl AsRef<OsStr>]) -> Output {
    raw_bf(dir, id).args(args).output().unwrap()
}

fn context(what: &str, out: &Output) -> String {
    format!(
        "{what}\nidentities by index: {NAMES:?}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Run `ops` against a new project and compare each outcome with the model.
fn check(ops: &[Planned]) -> Result<(), TestCaseError> {
    let ids: Vec<Identity> = NAMES
        .iter()
        .map(|_| Identity::generate().unwrap())
        .collect();
    let project = tempfile::tempdir().unwrap();
    let dir = project.path();
    let init = run(
        dir,
        &ids[0],
        &["init", "--name", NAMES[0], "--no-agents-md"],
    );
    prop_assert!(init.status.success(), "{}", context("init", &init));
    git(dir, &["init", "-q"]);
    git_commit_all(dir, "init");

    let mut model = Model {
        members: BTreeMap::from([(0, Role::Maintainer)]),
        secrets: BTreeMap::new(),
    };
    for (n, op) in ops.iter().enumerate() {
        let step = model.step(op);
        let allowed = model.allows(&step);
        let out = run(dir, &ids[step.actor], &args(&step, &ids));
        let what = format!("step {n}: {step:?}");
        prop_assert_eq!(
            out.status.success(),
            allowed,
            "{}",
            context(
                &format!("{what}: the model expected success={allowed}"),
                &out
            )
        );
        if !allowed {
            continue;
        }
        model.apply(&step);
        match step.action {
            Action::Get { key } => {
                let want = format!("{}\n", model.secrets[key]);
                prop_assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{}", what);
            }
            Action::Export => {
                prop_assert_eq!(exported(&out), model.secrets.clone(), "{}", what);
            }
            // Only `keys.json` history is read (anti-rollback), so a commit is needed only
            // where the roster changes; it records the vault too.
            Action::Add { .. } | Action::Rm { .. } => git_commit_all(dir, &what),
            Action::Set { .. } | Action::Unset { .. } | Action::Rotate => {}
        }
    }

    let reader = &ids[*model.members.keys().next().unwrap()];
    let listed = run(dir, reader, &["member", "list"]);
    prop_assert!(
        listed.status.success(),
        "{}",
        context("member list", &listed)
    );
    let roster: BTreeSet<(String, String)> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields[1].to_string(), fields[2].to_string())
        })
        .collect();
    prop_assert_eq!(roster, model.roster());

    let verified = run(dir, reader, &["verify", "--strict"]);
    prop_assert!(
        verified.status.success(),
        "{}",
        context("verify --strict", &verified)
    );

    for (who, id) in ids.iter().enumerate() {
        let out = run(dir, id, &["export", "--format", "json"]);
        let what = format!("final export by {}", NAMES[who]);
        prop_assert_eq!(
            out.status.success(),
            model.is_member(who),
            "{}",
            context(&what, &out)
        );
        if model.is_member(who) {
            prop_assert_eq!(exported(&out), model.secrets.clone(), "{}", what);
        }
    }
    Ok(())
}

proptest! {
    // Each case starts a project and runs the binary about twenty-five times, about a second in
    // all, so a test runs 8 cases, not proptest's default of 256, and three tests split the 24
    // cases, because the test harness runs them in parallel. PROPTEST_CASES does not override
    // this; change it here for a longer run.
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn commands_agree_with_the_model_1(ops in ops()) {
        check(&ops)?;
    }

    #[test]
    fn commands_agree_with_the_model_2(ops in ops()) {
        check(&ops)?;
    }

    #[test]
    fn commands_agree_with_the_model_3(ops in ops()) {
        check(&ops)?;
    }
}
