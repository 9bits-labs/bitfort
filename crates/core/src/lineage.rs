//! Which of two rosters that follow the same one counts (docs/SPEC.md §4.5).
//!
//! Every maintainer of a roster can sign the next one, one who was removed since included: from the
//! roster before the removal they sign a second one at that version, and every signature in it is
//! good. Nothing in the two files shows which of them is the team's. The history does: the one that
//! was committed first counts, as the first `config.toml` does. First means in the ancestry of the
//! commits, never by date, which whoever pushes chooses. Where a merge joined two lines that each
//! committed one, there is no first, and both are refused.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::chain::Chain;
use crate::error::{Error, Result};
use crate::git::{self, Parents};
use crate::identity::short_anchor;
use crate::roster::Roster;

/// A roster that a `keys.json` or a `chain.json` holds in one repository's history.
pub(crate) struct Link<'a> {
    pub roster: Roster,
    pub digest: String,
    /// The commits that wrote a file holding it: every one that has no ancestor holding the same
    /// file, and maybe others.
    pub commits: BTreeSet<&'a str>,
}

impl<'a> Link<'a> {
    pub fn new(roster: Roster, commits: BTreeSet<&'a str>) -> Result<Self> {
        let digest = roster.digest()?;
        Ok(Self {
            roster,
            digest,
            commits,
        })
    }
}

/// The roster being verified and the ones it follows.
pub(crate) struct Line<'a> {
    current: &'a Roster,
    chain: &'a Chain,
    /// The short form, so that a project's version 1 competes with one whose `config.toml` holds
    /// another 128-bit anchor of the same 64 bits.
    anchor: String,
    /// The digest of each roster from version 1 to `current`.
    digests: Vec<String>,
}

impl<'a> Line<'a> {
    pub fn new(current: &'a Roster, chain: &'a Chain, anchor: &str) -> Result<Self> {
        // A crash can leave `current` in the chain too ([`Chain::verify`]).
        let digests = chain
            .rosters
            .iter()
            .filter(|roster| roster.roster_version < current.roster_version)
            .chain([current])
            .map(Roster::digest)
            .collect::<Result<_>>()?;
        Ok(Self {
            current,
            chain,
            anchor: short_anchor(anchor),
            digests,
        })
    }

    /// Whether `link` holds a roster that a maintainer of `current` signed as the next one.
    pub fn is_superseded_by(&self, link: &Link) -> bool {
        link.roster.prev_digest.as_ref() == self.digests.last() && self.fits(link)
    }

    /// Whether a maintainer of the roster before `link`'s version in this line signed `link` as the
    /// one that follows it. For version 1, whether the trust anchor did.
    fn fits(&self, link: &Link) -> bool {
        let before = link.roster.roster_version.saturating_sub(1);
        let previous = if before == self.current.roster_version {
            Some(self.current)
        } else {
            self.chain.roster_at(before)
        };
        link.roster
            .verify(previous, &self.anchor, 0, &self.current.env)
            .is_ok()
    }

    fn digest_at(&self, version: u64) -> Option<&String> {
        self.digests
            .get(usize::try_from(version.checked_sub(1)?).ok()?)
    }

    /// Refuse when a competitor of a roster in this line, another one that a maintainer of the
    /// roster before it signed, did not come later than it in one repository's history. `links` are
    /// the rosters of that history, and `ancestry` gives its commits, children first. Returns the
    /// digests of the competitors that came later. With `merging`, that history holds what an open
    /// git command brings in, and the refusal is [`Error::CompetingMerge`].
    ///
    /// A copy that nobody signed for its place counts for neither side, or anyone who can push
    /// could commit one early.
    pub fn refuse_competitors(
        &self,
        links: &[&Link],
        merging: bool,
        ancestry: impl FnOnce() -> Result<Vec<Parents>>,
    ) -> Result<Vec<String>> {
        // The commits that hold each competitor, by its version and digest.
        let mut competitors: BTreeMap<(u64, &String), BTreeSet<&str>> = BTreeMap::new();
        for link in links {
            let version = link.roster.roster_version;
            let own = self.digest_at(version);
            if own.is_some_and(|own| *own != link.digest) && self.fits(link) {
                competitors
                    .entry((version, &link.digest))
                    .or_default()
                    .extend(&link.commits);
            }
        }
        // A line that does not verify is refused for that, and its versions mean nothing.
        let verifies = || {
            self.chain
                .verify(
                    self.current,
                    &self.anchor,
                    0,
                    &self.current.project_id,
                    &self.current.env,
                )
                .is_ok()
        };
        if competitors.is_empty() || !verifies() {
            return Ok(Vec::new());
        }

        let ancestry = ancestry()?;
        let mut later = Vec::new();
        for ((version, digest), theirs) in competitors {
            let own: BTreeSet<&str> = links
                .iter()
                .filter(|link| Some(&link.digest) == self.digest_at(version) && self.fits(link))
                .flat_map(|link| link.commits.iter().copied())
                .collect();
            if !all_after(&ancestry, &theirs, &own) {
                return Err(self.refusal(version, merging, &ancestry, &own, &theirs));
            }
            later.push(digest.clone());
        }
        Ok(later)
    }

    /// The refusal of this line for a competitor of its roster at `version`. The commits `own` hold
    /// that roster, and `theirs` the competitor.
    fn refusal(
        &self,
        version: u64,
        merging: bool,
        ancestry: &[Parents],
        own: &BTreeSet<&str>,
        theirs: &BTreeSet<&str>,
    ) -> Error {
        let current = self.current.roster_version;
        // The oldest one, which no commit that holds the same roster comes before.
        let first = |of: &BTreeSet<&str>| {
            let oldest = ancestry.iter().rev().find(|(id, _)| of.contains(&**id));
            oldest.map_or("", |(id, _)| git::short(id))
        };
        let their_first = first(theirs);
        let (what, way_out) = if all_after(ancestry, own, theirs) {
            (
                format!(
                    "another roster v{version} came first in this history: commit {their_first} \
                     holds it, and this roster v{current} does not follow it."
                ),
                // Not the roster's `env`: nothing has compared it with the folder yet, and whoever
                // can push chooses it.
                "If your team did not make this change, take it out with `git revert`, then run \
                 `bitfort rotate`, with `--env` for an environment that is not the default one.",
            )
        } else {
            (
                format!(
                    "this history holds two rosters v{version}, and neither came first: commit {} \
                     holds the one that this roster v{current} follows, and commit {their_first} \
                     holds the other. Two maintainers changed the members at the same time, or \
                     someone added a roster of their own.",
                    first(own)
                ),
                "If your change is not on the remote yet, take the remote's branch and make the \
                 change again. If a merge joined the two, reset the branch to the commit before \
                 the merge and force-push it. `git revert` does not help here.",
            )
        };
        if merging {
            Error::CompetingMerge(what)
        } else {
            Error::Verification(format!("{what} {way_out}"))
        }
    }
}

/// Whether each of `commits` has an ancestor in `held`, which one in `held` is not for itself.
fn all_after(ancestry: &[Parents], commits: &BTreeSet<&str>, held: &BTreeSet<&str>) -> bool {
    let mut after: HashSet<&str> = HashSet::new();
    for (commit, parents) in ancestry.iter().rev() {
        let below = |parent: &String| held.contains(&**parent) || after.contains(&**parent);
        if parents.iter().any(below) {
            after.insert(commit);
        }
    }
    commits.iter().all(|commit| after.contains(commit))
}

/// The names in `held`, each with the commits that hold it, that no other one came before: with two
/// lines of history that a merge joined, there can be more than one. `ancestry` gives the commits,
/// children first, and is asked only when there is something to compare.
pub(crate) fn none_before(
    held: BTreeMap<String, BTreeSet<&str>>,
    ancestry: impl FnOnce() -> Result<Vec<Parents>>,
) -> Result<BTreeSet<String>> {
    if held.len() < 2 {
        return Ok(held.into_keys().collect());
    }
    let ancestry = ancestry()?;
    Ok(held
        .iter()
        // Its own first commit is not after itself, so a name does not rule itself out.
        .filter(|(_, commits)| {
            !held
                .values()
                .any(|before| all_after(&ancestry, commits, before))
        })
        .map(|(name, _)| name.clone())
        .collect())
}

/// Whether the roster with `digest` is one of `among`, or follows one through the rosters in
/// `by_digest`.
pub(crate) fn follows_one_of(
    digest: &str,
    among: &HashSet<String>,
    by_digest: &HashMap<&str, &Roster>,
) -> bool {
    // A digest covers the one before it, so the line cannot come back to a roster.
    std::iter::successors(Some(digest), |at| by_digest.get(at)?.prev_digest.as_deref())
        .any(|at| among.contains(at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::roster::{Member, Role};

    const ENV: &str = "development";

    fn member(id: &Identity, name: &str) -> Member {
        Member {
            name: name.into(),
            enc_pubkey: id.enc_pubkey(),
            sign_pubkey: id.sign_pubkey(),
            role: Role::Maintainer,
            added_by: "alice".into(),
            added_at: "2026-07-03T00:00:00Z".into(),
        }
    }

    fn next(of: &Roster, by: &Identity, without: &str) -> Roster {
        let mut next = of.amend().unwrap();
        next.members.retain(|m| m.name != without);
        next.sign(by, "by").unwrap();
        next
    }

    /// Roster v1 of alice and mallory, the v2 in which alice removes mallory, and the v2 in which
    /// mallory removes alice.
    struct Fork {
        chain: Chain,
        anchor: String,
        team: Roster,
        mallorys: Roster,
    }

    fn fork() -> Fork {
        let [alice, mallory] = std::array::from_fn(|_| Identity::generate().unwrap());
        let members = vec![member(&alice, "alice"), member(&mallory, "mallory")];
        let mut v1 = Roster::new_v1("p", ENV, members);
        v1.sign(&alice, "alice").unwrap();
        let team = next(&v1, &alice, "mallory");
        let mallorys = next(&v1, &mallory, "alice");
        let mut chain = Chain::new();
        chain.append(v1).unwrap();
        Fork {
            chain,
            anchor: alice.anchor(),
            team,
            mallorys,
        }
    }

    /// A commit, its parents, and the rosters it holds.
    type Commit<'a> = (&'a str, &'a [&'a str], &'a [&'a Roster]);

    /// Judge `current` in the history `commits`, children first.
    fn judge(
        f: &Fork,
        current: &Roster,
        commits: &[Commit],
    ) -> std::result::Result<Vec<String>, String> {
        judge_with(f, current, commits, false).map_err(|err| err.to_string())
    }

    /// The same, in the history that an open merge would leave when `merging`.
    fn judge_with(
        f: &Fork,
        current: &Roster,
        commits: &[Commit],
        merging: bool,
    ) -> Result<Vec<String>> {
        let links: Vec<Link> = commits
            .iter()
            .flat_map(|(id, _, held)| held.iter().map(|r| ((*r).clone(), BTreeSet::from([*id]))))
            .map(|(roster, commits)| Link::new(roster, commits).unwrap())
            .collect();
        let ancestry = commits
            .iter()
            .map(|(id, parents, _)| {
                let parents = parents.iter().map(|p| p.to_string()).collect();
                (id.to_string(), parents)
            })
            .collect();
        Line::new(current, &f.chain, &f.anchor)
            .unwrap()
            .refuse_competitors(&links.iter().collect::<Vec<_>>(), merging, || Ok(ancestry))
    }

    #[test]
    fn a_name_counts_when_no_other_came_before_it() {
        let ancestry: Vec<Parents> = [
            ("merge", vec!["later", "side"]),
            ("later", vec!["first"]),
            ("side", vec!["root"]),
            ("first", vec!["root"]),
            ("root", vec![]),
        ]
        .map(|(id, parents)| {
            let parents = parents.into_iter().map(str::to_string).collect();
            (id.to_string(), parents)
        })
        .to_vec();
        let judge = |held: &[(&str, &[&'static str])]| {
            let held = held
                .iter()
                .map(|(name, commits)| (name.to_string(), commits.iter().copied().collect()))
                .collect();
            let first = none_before(held, || Ok(ancestry.clone())).unwrap();
            first.into_iter().collect::<Vec<_>>().join(" ")
        };
        assert_eq!(judge(&[("x", &["first"]), ("y", &["later"])]), "x");
        assert_eq!(judge(&[("x", &["later"]), ("y", &["first"])]), "y");
        // The first of its commits decides, not one that holds it again.
        assert_eq!(judge(&[("x", &["first", "merge"]), ("y", &["later"])]), "x");
        // Neither line of a merge came first, nor either of two in one commit.
        assert_eq!(judge(&[("x", &["first"]), ("y", &["side"])]), "x y");
        assert_eq!(judge(&[("x", &["first"]), ("y", &["first"])]), "x y");
        assert_eq!(
            judge(&[("x", &["first"]), ("y", &["side"]), ("z", &["merge"])]),
            "x y"
        );
        // One alone is not compared.
        let one = BTreeMap::from([("x".to_string(), BTreeSet::from(["first"]))]);
        let first = none_before(one, || panic!("the history is not asked for")).unwrap();
        assert_eq!(first, BTreeSet::from(["x".to_string()]));
    }

    #[test]
    fn the_roster_that_came_first_counts() {
        let f = fork();
        let commits: [Commit; 3] = [
            ("c", &["b"], &[&f.mallorys]),
            ("b", &["a"], &[&f.team]),
            ("a", &[], &[&f.chain.rosters[0]]),
        ];
        assert_eq!(
            judge(&f, &f.team, &commits).unwrap(),
            [f.mallorys.digest().unwrap()]
        );
        // The second time as a roster that no commit holds yet.
        for commits in [&commits[..], &commits[1..]] {
            let err = judge(&f, &f.mallorys, commits).unwrap_err();
            assert!(
                err.contains("v2 came first") && err.contains("commit b holds it"),
                "{err}"
            );
        }
    }

    #[test]
    fn two_rosters_with_no_order_are_both_refused() {
        let f = fork();
        let joined: [Commit; 4] = [
            ("d", &["b", "c"], &[]),
            ("c", &["a"], &[&f.mallorys]),
            ("b", &["a"], &[&f.team]),
            ("a", &[], &[]),
        ];
        // One commit that holds both shows no order either.
        let together: [Commit; 1] = [("a", &[], &[&f.team, &f.mallorys])];
        for commits in [&joined[..], &together] {
            for roster in [&f.team, &f.mallorys] {
                let err = judge(&f, roster, commits).unwrap_err();
                assert!(err.contains("neither came first"), "{err}");
            }
        }
        let err = judge(&f, &f.team, &joined).unwrap_err();
        assert!(
            err.contains("commit b holds the one") && err.contains("commit c holds the other"),
            "{err}"
        );
    }

    #[test]
    fn a_refusal_before_the_merge_commit_does_not_name_the_ways_out_after_it() {
        let f = fork();
        let later: [Commit; 2] = [("b", &["a"], &[&f.mallorys]), ("a", &[], &[&f.team])];
        let together: [Commit; 1] = [("a", &[], &[&f.team, &f.mallorys])];
        for (commits, why) in [
            (&later[..], "came first"),
            (&together, "neither came first"),
        ] {
            match judge_with(&f, &f.mallorys, commits, true) {
                Err(Error::CompetingMerge(what)) => {
                    assert!(what.contains(why) && !what.contains("revert"), "{what}")
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(judge_with(&f, &f.team, &later, true).unwrap().len(), 1);
    }

    #[test]
    fn a_copy_with_no_good_signature_counts_for_neither_side() {
        // Someone who can push commits copies early: of their own roster, to make it the first
        // one, or of any roster at all, to have the team's refused.
        let f = fork();
        let early = Roster {
            signatures: Vec::new(),
            ..f.mallorys.clone()
        };
        let commits: [Commit; 3] = [
            ("c", &["b"], &[&f.mallorys]),
            ("b", &["a"], &[&f.team]),
            ("a", &[], &[&early]),
        ];
        assert_eq!(judge(&f, &f.team, &commits).unwrap().len(), 1);
        let err = judge(&f, &f.mallorys, &commits).unwrap_err();
        assert!(err.contains("v2 came first"), "{err}");
        assert!(judge(&f, &f.team, &commits[2..]).unwrap().is_empty());
    }

    #[test]
    fn a_roster_follows_the_ones_its_digests_name() {
        let f = fork();
        let v1 = &f.chain.rosters[0];
        let third = next(&f.mallorys, &Identity::generate().unwrap(), "");
        let link = |roster: &Roster| Link::new(roster.clone(), BTreeSet::new()).unwrap();
        let links = [link(&third), link(&f.mallorys), link(&f.team)];
        let by_digest: HashMap<&str, &Roster> = links
            .iter()
            .map(|link| (link.digest.as_str(), &link.roster))
            .collect();
        let third = links[0].digest.as_str();
        let among = |roster: &Roster| HashSet::from([roster.digest().unwrap()]);
        assert!(follows_one_of(third, &among(&f.mallorys), &by_digest));
        assert!(follows_one_of(third, &among(v1), &by_digest));
        assert!(!follows_one_of(third, &among(&f.team), &by_digest));
        // With the one between them unknown, nothing shows the line.
        let alone = HashMap::from([(third, &links[0].roster)]);
        assert!(!follows_one_of(third, &among(v1), &alone));
    }
}
