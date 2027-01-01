//! When the trust anchor of a project has moved from the holder of an older anchor to the person who
//! signed the first rosters with two signatures (docs/SPEC.md §4.6).
//!
//! Nothing signs `config.toml`, so an anchor in it proves nothing. What proves the move is that the
//! holder of the new anchor signed the first roster of schema 3 in every environment that the holder
//! of the older one began. Each of those needs a maintainer of that environment, so a maintainer of
//! one cannot make themselves the anchor holder of the others.
//!
//! Two questions are asked, and not one. [`Moves::accepts`] reads the whole history, so an
//! environment that a merge brings in can stop the commands. [`Moves::replaced`], which refuses the
//! older anchor, reads the history of the commit that shows the move and nothing after it: with one
//! question for both, such a merge would make the older format valid again.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::committed::Committed;
use crate::config::is_valid_env_name;
use crate::error::Result;
use crate::git::Parents;
use crate::identity::is_dual_anchor;
use crate::lineage::{all_after, none_before, Link};
use crate::roster::Roster;

/// The commit that stands for the files in the work tree, after HEAD.
pub(crate) const TREE: &str = "";

/// Why an anchor is not accepted in place of the older one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotMoved {
    /// No environment of the project moved to it: it is an anchor of another project.
    Nothing,
    /// This environment did not. `commit` holds its version 1, and is [`TREE`] for the files.
    Environment { env: String, commit: String },
    /// The project moved to another anchor first, or to two of them and neither came first.
    Another,
}

/// A roster of the project, by the copies that commits hold. A digest does not cover the signatures,
/// so anyone can commit a copy of a real roster that nobody signed, or that lacks one signature. Each
/// question therefore counts only the commits of the copies whose signatures answer it.
struct Held<'a> {
    /// One for each set of signatures, with the commits that wrote a file holding it. Never empty.
    copies: Vec<(&'a Committed, BTreeSet<&'a str>)>,
}

impl<'a> Held<'a> {
    /// What the digest covers, which is the same in every copy.
    fn roster(&self) -> &'a Committed {
        self.copies[0].0
    }

    /// The commits of the copies that a maintainer of `before` signed.
    fn signed_by_one_of(&self, before: &Roster) -> BTreeSet<&'a str> {
        self.commits(|copy| before.maintainers().any(|m| copy.is_signed_by(m)))
    }

    /// The commits of the copies for which `signed` holds.
    fn commits(&self, signed: impl Fn(&Committed) -> bool) -> BTreeSet<&'a str> {
        self.copies
            .iter()
            .filter(|(roster, _)| signed(roster))
            .flat_map(|(_, commits)| commits.iter().copied())
            .collect()
    }
}

/// A version 1, with the commits that hold it with the signature of its anchor holder.
type First<'a> = (&'a str, BTreeSet<&'a str>);

/// The rosters and the anchors in one history. An `older` anchor can have any form that a
/// `config.toml` before the move can hold.
pub(crate) struct Moves<'a, F> {
    /// By digest.
    rosters: BTreeMap<&'a str, Held<'a>>,
    /// The commits that wrote a `config.toml` with each anchor over three keys.
    configs: BTreeMap<String, BTreeSet<&'a str>>,
    ancestry: OnceCell<Vec<Parents>>,
    /// Asks git for the ancestry, children first. A project with nothing to compare never asks.
    ask: F,
}

impl<'a, F: Fn() -> Result<Vec<Parents>>> Moves<'a, F> {
    /// `links` are the rosters of the project in every environment, and `configs` each anchor that a
    /// `config.toml` with its project id holds, with a commit that wrote it.
    pub fn new(
        links: impl IntoIterator<Item = &'a Link<'a>>,
        configs: impl IntoIterator<Item = (String, &'a str)>,
        ask: F,
    ) -> Self {
        let mut rosters: BTreeMap<&str, Held> = BTreeMap::new();
        // No build makes a roster for a name that is not valid, and `config.toml` cannot hold one.
        for link in links
            .into_iter()
            .filter(|link| is_valid_env_name(link.roster.env()))
        {
            let held = rosters
                .entry(&link.digest)
                .or_insert_with(|| Held { copies: Vec::new() });
            let known = held
                .copies
                .iter_mut()
                .find(|(copy, _)| copy.has_signatures_of(&link.roster));
            match known {
                Some((_, commits)) => commits.extend(link.commits.keys()),
                None => held
                    .copies
                    .push((&link.roster, link.commits.keys().copied().collect())),
            }
        }
        let mut anchors: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        for (anchor, commit) in configs {
            if is_dual_anchor(&anchor) {
                anchors.entry(anchor).or_default().insert(commit);
            }
        }
        Self {
            rosters,
            configs: anchors,
            ancestry: OnceCell::new(),
            ask,
        }
    }

    /// Whether `anchor`, which the `config.toml` in use holds, takes the place of `older`, the first
    /// anchor of the project.
    pub fn accepts(&self, anchor: &str, older: &str) -> Result<std::result::Result<(), NotMoved>> {
        let Some(commits) = self.shown_by(anchor, older)? else {
            return self.why_not(anchor, older).map(Err);
        };
        // Usually there is one, and nothing to ask git about.
        let mut shown = BTreeMap::from([(anchor.to_string(), commits)]);
        for other in self.configs.keys().filter(|other| *other != anchor) {
            if let Some(commits) = self.shown_by(other, older)? {
                shown.insert(other.clone(), commits);
            }
        }
        let first = none_before(shown, || Ok(self.ancestry()?.clone()))?;
        Ok(if first.iter().eq([anchor]) {
            Ok(())
        } else {
            Err(NotMoved::Another)
        })
    }

    /// The commit that shows the move of every environment of `older` that its own history holds,
    /// and the anchor it moved to. `None` when no commit does. Nothing committed after that commit
    /// changes the answer.
    pub fn replaced(&self, older: &str) -> Result<Option<(String, String)>> {
        for anchor in self.configs.keys() {
            for commit in self.candidates(anchor)? {
                let then = self.within(commit)?;
                let environments = then.environments_of(older)?;
                let mut moved = !environments.is_empty();
                for (first, _) in environments {
                    moved = moved && then.moved(first, anchor, true)?;
                }
                if moved {
                    return Ok(Some((commit.to_string(), anchor.clone())));
                }
            }
        }
        Ok(None)
    }

    /// The name of each environment of `older` that did not move to `anchor` and is not in the tree,
    /// with the newest commit that wrote a roster of it.
    pub fn left_behind(&self, anchor: &str, older: &str) -> Result<Vec<(String, String)>> {
        let (_, unmoved) = self.unmoved(anchor, older)?;
        let mut left = Vec::new();
        for (first, _) in unmoved {
            let env = self.rosters[first].roster().env();
            let held: BTreeSet<&str> = self
                .rosters
                .values()
                .filter(|held| held.roster().env() == env)
                .flat_map(|held| self.signed(held))
                .collect();
            if held.contains(TREE) {
                continue;
            }
            let newest = self.ancestry()?.iter().find(|(id, _)| held.contains(&**id));
            left.extend(newest.map(|(commit, _)| (env.to_string(), commit.clone())));
        }
        Ok(left)
    }

    /// The commits that show the whole move from `older` to `anchor`, or `None`.
    fn shown_by(&self, anchor: &str, older: &str) -> Result<Option<BTreeSet<&'a str>>> {
        let (environments, unmoved) = self.unmoved(anchor, older)?;
        // No environment at all, or none that moved.
        if unmoved.len() == environments.len() {
            return Ok(None);
        }
        // With several anchors, the commits decide which move came first.
        if unmoved.is_empty() && self.configs.len() < 2 {
            return Ok(Some(BTreeSet::from([TREE])));
        }
        let mut shown = BTreeSet::new();
        for commit in self.candidates(anchor)? {
            let then = self.within(commit)?;
            let mut whole = true;
            for (first, commits) in &environments {
                let later = || self.after(commits, &BTreeSet::from([commit]));
                whole = whole && (then.moved(first, anchor, false)? || later()?);
            }
            if whole {
                shown.insert(commit);
            }
        }
        Ok((!shown.is_empty()).then_some(shown))
    }

    /// The environments of `older`, and those of them that did not move to `anchor`.
    fn unmoved(&self, anchor: &str, older: &str) -> Result<(Vec<First<'a>>, Vec<First<'a>>)> {
        let environments = self.environments_of(older)?;
        let mut unmoved = Vec::new();
        for first in &environments {
            if !self.moved(first.0, anchor, false)? {
                unmoved.push(first.clone());
            }
        }
        Ok((environments, unmoved))
    }

    fn why_not(&self, anchor: &str, older: &str) -> Result<NotMoved> {
        let (environments, unmoved) = self.unmoved(anchor, older)?;
        Ok(match unmoved.first() {
            Some((first, commits)) if unmoved.len() < environments.len() => {
                NotMoved::Environment {
                    env: self.rosters[first].roster().env().to_string(),
                    // A commit rather than the tree, which sorts first.
                    commit: commits.last().copied().unwrap_or(TREE).to_string(),
                }
            }
            _ => NotMoved::Nothing,
        })
    }

    /// The commits that can show a move to `anchor`: those that wrote it to `config.toml`, and those
    /// after one of them that wrote a first roster with two signatures that its holder signed. The
    /// second kind finishes a move after an older environment was merged.
    fn candidates(&self, anchor: &str) -> Result<BTreeSet<&'a str>> {
        let Some(wrote) = self.configs.get(anchor) else {
            return Ok(BTreeSet::new());
        };
        let mut found = wrote.clone();
        for digest in self.rosters.keys() {
            for commit in self.begins(digest, anchor) {
                if self.after(&BTreeSet::from([commit]), wrote)? {
                    found.insert(commit);
                }
            }
        }
        Ok(found)
    }

    /// The digest of each version 1 that the holder of `older` signed, less each that a competitor
    /// came before: a name that was used twice is one environment, the first one (docs/SPEC.md §4.5).
    /// Only another version 1 by the same holder is a competitor. Nothing vouches yet for the holder of
    /// the anchor under judgment, who could sign one early for a name that the team uses later.
    fn environments_of(&self, older: &str) -> Result<Vec<First<'a>>> {
        let by_older = |copy: &Committed| {
            copy.known().is_some_and(|roster| {
                !roster.has_two_signatures() && !roster.signed_anchors(older).is_empty()
            })
        };
        let mut found = Vec::new();
        for (digest, held) in &self.rosters {
            let commits = held.commits(by_older);
            if commits.is_empty() {
                continue;
            }
            let mut first = true;
            for (other, competitor) in &self.rosters {
                if other == digest || competitor.roster().env() != held.roster().env() {
                    continue;
                }
                first = first && !self.after(&commits, &competitor.commits(by_older))?;
            }
            if first {
                found.push((*digest, commits));
            }
        }
        Ok(found)
    }

    fn known(&self, digest: &str) -> Option<&'a Roster> {
        self.rosters.get(digest)?.roster().known()
    }

    /// The commits that hold `held` with the signature of someone who could sign it: a maintainer of
    /// the roster before it, or one of its own for a version 1.
    fn signed(&self, held: &Held<'a>) -> BTreeSet<&'a str> {
        let authors = match held.roster().prev_digest() {
            Some(before) => self.known(before),
            None => held.roster().known(),
        };
        authors.map_or_else(BTreeSet::new, |authors| held.signed_by_one_of(authors))
    }

    /// When the roster with `digest` is the first one with two signatures in its line, the commits
    /// that hold it with those of the holder of `anchor`. Empty otherwise.
    fn begins(&self, digest: &str, anchor: &str) -> BTreeSet<&'a str> {
        let previous = self
            .known(digest)
            .filter(|roster| roster.has_two_signatures())
            .and_then(|roster| self.known(roster.prev_digest.as_deref()?))
            .filter(|previous| !previous.has_two_signatures());
        previous.map_or_else(BTreeSet::new, |previous| {
            self.rosters[digest].commits(|copy| {
                copy.known().is_some_and(|roster| {
                    roster
                        .verify(Some(previous), anchor, 0, &previous.env)
                        .is_ok()
                })
            })
        })
    }

    /// Whether the environment that began with the version 1 `first` moved to `anchor`: a line from
    /// it holds a first roster with two signatures by its holder, someone who could sign each roster
    /// up to that one did, and no competitor came before any of them. The whole line counts, because a maintainer who was removed can begin
    /// their line at any version before. With `in_order`, a competitor that has no order with the
    /// line's own roster is one that came before.
    fn moved(&self, first: &str, anchor: &str, in_order: bool) -> Result<bool> {
        for digest in self.rosters.keys() {
            // A digest covers the one before it, so the line cannot come back to a roster.
            let line: Vec<_> =
                std::iter::successors(self.rosters.get_key_value(digest), |(_, held)| {
                    self.rosters.get_key_value(held.roster().prev_digest()?)
                })
                .collect();
            if line.last().is_none_or(|(digest, _)| **digest != first) {
                continue;
            }
            let upgraded = self.begins(digest, anchor);
            if upgraded.is_empty() {
                continue;
            }
            let mut clear = true;
            for ((own, held), (_, before)) in line.iter().zip(&line[1..]) {
                let commits = if *own == digest {
                    upgraded.clone()
                } else {
                    self.signed(held)
                };
                clear = clear
                    && !commits.is_empty()
                    && self.no_competitor(own, &commits, before, in_order)?;
            }
            if clear {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn no_competitor(
        &self,
        digest: &str,
        own: &BTreeSet<&str>,
        before: &Held,
        in_order: bool,
    ) -> Result<bool> {
        let Some(previous) = before.roster().known() else {
            return Ok(false);
        };
        let roster = self.rosters[digest].roster();
        for (other, held) in &self.rosters {
            if *other == digest
                || held.roster().version() != roster.version()
                || held.roster().prev_digest() != roster.prev_digest()
            {
                continue;
            }
            let competing = held.signed_by_one_of(previous);
            if competing.is_empty() {
                continue;
            }
            let came_before = if in_order {
                !self.after(&competing, own)?
            } else {
                self.after(own, &competing)?
            };
            if came_before {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn after(&self, commits: &BTreeSet<&str>, held: &BTreeSet<&str>) -> Result<bool> {
        // The usual case, which needs no history from git.
        if held.is_empty() {
            return Ok(commits.is_empty());
        }
        Ok(all_after(self.ancestry()?, commits, held))
    }

    fn ancestry(&self) -> Result<&Vec<Parents>> {
        if self.ancestry.get().is_none() {
            // Asked once: nothing else sets it.
            let _ = self.ancestry.set((self.ask)()?);
        }
        Ok(self.ancestry.get().expect("set above"))
    }

    /// The same history up to `commit`.
    fn within(&self, commit: &str) -> Result<Moves<'a, impl Fn() -> Result<Vec<Parents>>>> {
        let mut reached = HashSet::from([commit]);
        let mut ancestry: Vec<Parents> = Vec::new();
        // Children come first, so a commit is reached before its own line.
        for (id, parents) in self.ancestry()? {
            if reached.contains(&**id) {
                reached.extend(parents.iter().map(|parent| &**parent));
                ancestry.push((id.clone(), parents.clone()));
            }
        }
        let keep = |commits: &BTreeSet<&'a str>| -> BTreeSet<&'a str> {
            commits
                .iter()
                .copied()
                .filter(|c| reached.contains(c))
                .collect()
        };
        let rosters = self
            .rosters
            .iter()
            .map(|(digest, held)| {
                let copies: Vec<_> = held
                    .copies
                    .iter()
                    .map(|(roster, commits)| (*roster, keep(commits)))
                    .filter(|(_, commits)| !commits.is_empty())
                    .collect();
                (*digest, Held { copies })
            })
            .filter(|(_, held)| !held.copies.is_empty())
            .collect();
        Ok(Moves {
            rosters,
            configs: BTreeMap::new(),
            ancestry: OnceCell::from(ancestry),
            ask: || Ok(Vec::new()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::roster::{Kind, Member, Role};

    fn member(id: &Identity, name: &str) -> Member {
        Member {
            name: name.into(),
            enc_pubkey: id.enc_pubkey(),
            sign_pubkey: id.sign_pubkey(),
            pq_pubkey: None,
            role: Role::Maintainer,
            kind: Some(Kind::PERSON),
            added_by: "alice".into(),
            added_at: "2026-07-03T00:00:00Z".into(),
        }
    }

    /// Alice began the project; bob is a maintainer too.
    struct Team {
        alice: Identity,
        bob: Identity,
    }

    impl Team {
        fn new() -> Self {
            let [alice, bob] = std::array::from_fn(|_| Identity::generate().unwrap());
            Self { alice, bob }
        }

        fn begin(&self, env: &str) -> Roster {
            let members = vec![member(&self.alice, "alice"), member(&self.bob, "bob")];
            let mut v1 = Roster::new_v1("p", env, members);
            v1.sign(&self.alice, "alice").unwrap();
            v1
        }
    }

    fn upgraded(of: &Roster, by: &Identity) -> Roster {
        let mut next = of.amend_to_two_signatures(by).unwrap();
        next.sign(by, "by").unwrap();
        next
    }

    fn without(of: &Roster, name: &str, by: &Identity) -> Roster {
        let mut next = of.amend().unwrap();
        next.members.retain(|m| m.name != name);
        next.sign(by, "by").unwrap();
        next
    }

    /// A commit, its parents, the rosters it writes, and whose anchor over three keys its
    /// `config.toml` holds.
    type Commit<'a> = (
        &'a str,
        &'a [&'a str],
        &'a [&'a Roster],
        Option<&'a Identity>,
    );

    /// Ask `question` about the history `commits`, children first.
    fn asked<T>(
        commits: &[Commit],
        question: impl FnOnce(&Moves<Box<dyn Fn() -> Result<Vec<Parents>> + '_>>) -> Result<T>,
    ) -> T {
        let links: Vec<Link> = commits
            .iter()
            .flat_map(|(id, _, held, _)| {
                held.iter().map(|roster| {
                    let at = BTreeMap::from([(*id, &b"keys.json"[..])]);
                    Link::new(Committed::Known((*roster).clone()), at).unwrap()
                })
            })
            .collect();
        let anchors: Vec<(String, &str)> = commits
            .iter()
            .filter_map(|(id, _, _, of)| Some((of.as_ref()?.dual_anchor(), *id)))
            .collect();
        let ancestry = || {
            let parents = |of: &[&str]| of.iter().map(|p| p.to_string()).collect();
            Ok(commits
                .iter()
                .map(|(id, of, ..)| (id.to_string(), parents(of)))
                .collect())
        };
        let moves = Moves::new(
            &links,
            anchors,
            Box::new(ancestry) as Box<dyn Fn() -> Result<Vec<Parents>>>,
        );
        question(&moves).unwrap()
    }

    fn accepts(commits: &[Commit], new: &Identity, older: &Identity) -> Option<NotMoved> {
        asked(commits, |m| m.accepts(&new.dual_anchor(), &older.anchor())).err()
    }

    fn replaced(commits: &[Commit], older: &Identity) -> Option<(String, String)> {
        asked(commits, |m| m.replaced(&older.anchor()))
    }

    fn environment(env: &str, commit: &str) -> Option<NotMoved> {
        Some(NotMoved::Environment {
            env: env.into(),
            commit: commit.into(),
        })
    }

    #[test]
    fn a_move_of_every_environment_replaces_the_older_anchor() {
        let t = Team::new();
        let (dev, staging) = (t.begin("dev"), t.begin("staging"));
        let (dev_2, staging_2) = (upgraded(&dev, &t.bob), upgraded(&staging, &t.bob));
        let commits: [Commit; 2] = [
            ("b", &["a"], &[&dev_2, &staging_2], Some(&t.bob)),
            ("a", &[], &[&dev, &staging], None),
        ];
        assert_eq!(accepts(&commits, &t.bob, &t.alice), None);
        assert_eq!(
            replaced(&commits, &t.alice),
            Some(("b".into(), t.bob.dual_anchor()))
        );
        // The anchor of someone who upgraded nothing, and a project with no upgrade.
        assert_eq!(
            accepts(&commits, &t.alice, &t.alice),
            Some(NotMoved::Nothing)
        );
        assert_eq!(
            accepts(&commits[1..], &t.bob, &t.alice),
            Some(NotMoved::Nothing)
        );
        assert_eq!(replaced(&commits[1..], &t.alice), None);
    }

    #[test]
    fn a_move_of_one_environment_is_none_until_the_other_moves() {
        let t = Team::new();
        let (dev, staging) = (t.begin("dev"), t.begin("staging"));
        let (dev_2, staging_2) = (upgraded(&dev, &t.bob), upgraded(&staging, &t.bob));
        let commits: [Commit; 3] = [
            ("c", &["b"], &[&staging_2], None),
            ("b", &["a"], &[&dev_2], Some(&t.bob)),
            ("a", &[], &[&dev, &staging], None),
        ];
        assert_eq!(
            accepts(&commits[1..], &t.bob, &t.alice),
            environment("staging", "a")
        );
        assert_eq!(replaced(&commits[1..], &t.alice), None);
        // The commit that finishes the move shows it, though it does not write the anchor.
        assert_eq!(accepts(&commits, &t.bob, &t.alice), None);
        assert_eq!(replaced(&commits, &t.alice).unwrap().0, "c");
    }

    #[test]
    fn an_environment_merged_later_does_not_bring_back_the_older_anchor() {
        let t = Team::new();
        let (dev, late) = (t.begin("dev"), t.begin("late"));
        let dev_2 = upgraded(&dev, &t.bob);
        let commits: [Commit; 4] = [
            ("d", &["c", "side"], &[], None),
            ("side", &["a"], &[&late], None),
            ("c", &["a"], &[&dev_2], Some(&t.bob)),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(
            accepts(&commits, &t.bob, &t.alice),
            environment("late", "side")
        );
        assert_eq!(replaced(&commits, &t.alice).unwrap().0, "c");
        // One that began after the commit which shows the move asks for nothing.
        let after: [Commit; 3] = [
            ("d", &["c"], &[&late], None),
            ("c", &["a"], &[&dev_2], Some(&t.bob)),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(accepts(&after, &t.bob, &t.alice), None);
    }

    /// carol upgraded each environment on a branch of its own, so no commit of hers shows the whole
    /// move, and bob's upgrade counts. A third anchor, of someone who upgraded nothing, changes nothing.
    #[test]
    fn a_move_in_parts_on_two_branches_does_not_compete() {
        let t = Team::new();
        let [carol, dave] = std::array::from_fn(|_| Identity::generate().unwrap());
        let begin = |env: &str| {
            let mut v1 = t.begin(env);
            v1.members.push(member(&carol, "carol"));
            v1.sign(&t.alice, "alice").unwrap();
            v1
        };
        let (dev, staging) = (begin("dev"), begin("staging"));
        let [dev_2, staging_2] = [&dev, &staging].map(|v1| upgraded(v1, &t.bob));
        let [dev_c, staging_c] = [&dev, &staging].map(|v1| upgraded(v1, &carol));
        for third in [None, Some(&dave)] {
            let commits: [Commit; 5] = [
                ("e", &["b", "c", "d"], &[], third),
                ("d", &["a"], &[&staging_c], Some(&carol)),
                ("c", &["a"], &[&dev_c], Some(&carol)),
                ("b", &["a"], &[&dev_2, &staging_2], Some(&t.bob)),
                ("a", &[], &[&dev, &staging], None),
            ];
            assert_eq!(accepts(&commits, &t.bob, &t.alice), None);
        }
    }

    fn unsigned(roster: &Roster) -> Roster {
        let mut copy = roster.clone();
        copy.signatures.clear();
        copy
    }

    /// The Ed25519 signature alone.
    fn half_signed(roster: &Roster) -> Roster {
        let mut copy = roster.clone();
        copy.signatures.truncate(1);
        copy
    }

    /// Each copy has the digest of the real roster. The links come in the order of the commits here,
    /// so a copy in the newest one is seen first.
    #[test]
    fn a_copy_without_a_good_signature_counts_for_nothing() {
        let t = Team::new();
        let (dev, staging) = (t.begin("dev"), t.begin("staging"));
        let (dev_2, staging_2) = (upgraded(&dev, &t.bob), upgraded(&staging, &t.bob));
        for copy in [unsigned, half_signed] {
            // It does not hide the upgrade.
            let copies = [copy(&dev_2), copy(&staging_2)];
            let commits: [Commit; 3] = [
                ("c", &["b"], &[&copies[0], &copies[1]], None),
                ("b", &["a"], &[&dev_2, &staging_2], Some(&t.bob)),
                ("a", &[], &[&dev, &staging], None),
            ];
            assert_eq!(replaced(&commits, &t.alice).unwrap().0, "b");
            assert_eq!(accepts(&commits, &t.bob, &t.alice), None);
            // Nor is it one.
            let commits: [Commit; 2] = [
                ("b", &["a"], &[&copies[0], &copies[1]], Some(&t.bob)),
                ("a", &[], &[&dev, &staging], None),
            ];
            assert_eq!(accepts(&commits, &t.bob, &t.alice), Some(NotMoved::Nothing));
        }
        // An earlier copy does not make a later upgrade the first one.
        let alices = upgraded(&dev, &t.alice);
        let early = unsigned(&alices);
        let commits: [Commit; 4] = [
            ("d", &["c"], &[&alices], Some(&t.alice)),
            ("c", &["b"], &[&dev_2], Some(&t.bob)),
            ("b", &["a"], &[&early], Some(&t.alice)),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(accepts(&commits, &t.bob, &t.alice), None);
        assert_ne!(accepts(&commits, &t.alice, &t.alice), None);
        // It does not hide an environment that did not move.
        let hidden = unsigned(&staging);
        let commits: [Commit; 3] = [
            ("c", &["b"], &[&hidden], None),
            ("b", &["a"], &[&dev_2], Some(&t.bob)),
            ("a", &[], &[&dev, &staging], None),
        ];
        assert_eq!(
            accepts(&commits, &t.bob, &t.alice),
            environment("staging", "a")
        );
    }

    /// Whoever can push writes a version 2 that makes them a maintainer, and upgrades from it.
    #[test]
    fn a_line_with_an_unsigned_roster_shows_no_move() {
        let t = Team::new();
        let mallory = Identity::generate().unwrap();
        let dev = t.begin("dev");
        let mut next = dev.amend().unwrap();
        next.members.push(member(&mallory, "mallory"));
        next.sign(&mallory, "mallory").unwrap();
        for between in [unsigned(&next), next] {
            let mallorys = upgraded(&between, &mallory);
            let commits: [Commit; 2] = [
                ("b", &["a"], &[&between, &mallorys], Some(&mallory)),
                ("a", &[], &[&dev], None),
            ];
            assert_eq!(
                accepts(&commits, &mallory, &t.alice),
                Some(NotMoved::Nothing)
            );
            assert_eq!(replaced(&commits, &t.alice), None);
        }
    }

    /// `env` is a field of the file, so an attacker chooses it, and the upgrade prints it.
    #[test]
    fn a_roster_with_a_name_that_no_environment_can_have_does_not_count() {
        let t = Team::new();
        let (dev, odd) = (t.begin("dev"), t.begin("qa; id #\u{1b}[2K"));
        let dev_2 = upgraded(&dev, &t.bob);
        let commits: [Commit; 3] = [
            ("c", &["b"], &[&dev_2], Some(&t.bob)),
            ("b", &["a"], &[&odd], None),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(accepts(&commits, &t.bob, &t.alice), None);
        let left = asked(&commits, |m| {
            m.left_behind(&t.bob.dual_anchor(), &t.alice.anchor())
        });
        assert_eq!(left, []);
    }

    #[test]
    fn of_two_moves_the_first_counts_and_two_with_no_order_do_not() {
        let t = Team::new();
        let dev = t.begin("dev");
        let (bobs, alices) = (upgraded(&dev, &t.bob), upgraded(&dev, &t.alice));
        let ordered: [Commit; 3] = [
            ("c", &["b"], &[&alices], Some(&t.alice)),
            ("b", &["a"], &[&bobs], Some(&t.bob)),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(accepts(&ordered, &t.bob, &t.alice), None);
        assert_ne!(accepts(&ordered, &t.alice, &t.alice), None);
        assert_eq!(replaced(&ordered, &t.alice).unwrap().0, "b");
        let joined: [Commit; 4] = [
            ("d", &["b", "c"], &[], None),
            ("c", &["a"], &[&alices], Some(&t.alice)),
            ("b", &["a"], &[&bobs], Some(&t.bob)),
            ("a", &[], &[&dev], None),
        ];
        for id in [&t.alice, &t.bob] {
            assert_eq!(accepts(&joined, id, &t.alice), Some(NotMoved::Another));
        }
        // Each side alone shows a whole move, so the older format is refused in the merge.
        assert!(replaced(&joined, &t.alice).is_some());
    }

    #[test]
    fn a_line_that_a_competitor_came_before_shows_no_move() {
        let t = Team::new();
        let dev = t.begin("dev");
        // Alice removes bob, who then upgrades from the roster before.
        let team = without(&dev, "bob", &t.alice);
        let bobs = upgraded(&dev, &t.bob);
        let later: [Commit; 3] = [
            ("c", &["b"], &[&bobs], Some(&t.bob)),
            ("b", &["a"], &[&team], None),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(accepts(&later, &t.bob, &t.alice), Some(NotMoved::Nothing));
        assert_eq!(replaced(&later, &t.alice), None);
        // From a line of their own, they have no order with the removal. The older anchor stays.
        let beside: [Commit; 4] = [
            ("d", &["b", "c"], &[], None),
            ("c", &["a"], &[&bobs], Some(&t.bob)),
            ("b", &["a"], &[&team], None),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(accepts(&beside, &t.bob, &t.alice), None);
        let one_commit: [Commit; 2] = [
            ("b", &["a"], &[&bobs, &team], Some(&t.bob)),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(replaced(&one_commit, &t.alice), None);
    }

    #[test]
    fn an_environment_that_left_the_tree_is_named_with_its_newest_commit() {
        let t = Team::new();
        let (dev, qa) = (t.begin("dev"), t.begin("qa"));
        let qa_2 = without(&qa, "bob", &t.alice);
        let commits: [Commit; 4] = [
            (TREE, &["c"], &[&dev], None),
            ("c", &["b"], &[], None),
            ("b", &["a"], &[&qa_2], None),
            ("a", &[], &[&dev, &qa], None),
        ];
        let left = asked(&commits, |m| {
            m.left_behind(&t.bob.dual_anchor(), &t.alice.anchor())
        });
        assert_eq!(left, [("qa".to_string(), "b".to_string())]);
    }

    #[test]
    fn a_name_that_was_used_twice_is_the_first_environment() {
        let t = Team::new();
        let dev = t.begin("dev");
        let dev_2 = upgraded(&dev, &t.bob);
        // Begun again under the same name, by the same person, with bob gone.
        let mut again = Roster::new_v1("p", "dev", vec![member(&t.alice, "alice")]);
        again.sign(&t.alice, "alice").unwrap();
        let commits: [Commit; 3] = [
            ("c", &["b"], &[&dev_2], Some(&t.bob)),
            ("b", &["a"], &[&again], None),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(accepts(&commits, &t.bob, &t.alice), None);
        // The other way round, the environment that moved is not the project's.
        let commits: [Commit; 3] = [
            ("c", &["b"], &[&dev_2], Some(&t.bob)),
            ("b", &["a"], &[&dev], None),
            ("a", &[], &[&again], None),
        ];
        assert_eq!(accepts(&commits, &t.bob, &t.alice), Some(NotMoved::Nothing));
    }

    /// Nothing vouches for the holder of the anchor under judgment, so a version 1 of theirs, made
    /// before the team creates the environment, does not hide it.
    #[test]
    fn a_version_1_by_the_new_holder_hides_no_environment() {
        let t = Team::new();
        let (dev, staging) = (t.begin("dev"), t.begin("staging"));
        let own = Member {
            pq_pubkey: Some(Some(t.bob.pq_pubkey())),
            ..member(&t.bob, "bob")
        };
        let mut early = Roster::new_v1("p", "staging", vec![own]);
        early.sign(&t.bob, "bob").unwrap();
        assert!(early.has_two_signatures());
        let dev_2 = upgraded(&dev, &t.bob);
        let commits: [Commit; 4] = [
            ("d", &["c"], &[&dev_2], Some(&t.bob)),
            ("c", &["b"], &[&staging], None),
            ("b", &["a"], &[&early], None),
            ("a", &[], &[&dev], None),
        ];
        assert_eq!(
            accepts(&commits, &t.bob, &t.alice),
            environment("staging", "c")
        );
        assert_eq!(replaced(&commits, &t.alice), None);
    }
}
