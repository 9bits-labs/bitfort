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
use crate::committed::Committed;
use crate::error::{Error, Result};
use crate::git::{self, Parents};
use crate::identity::{anchors_agree, is_dual_anchor, short_anchor};
use crate::roster::{self, display_name, Member, Roster};

/// A roster that a `keys.json` or a `chain.json` holds in one repository's history.
pub(crate) struct Link<'a> {
    pub roster: Committed,
    pub digest: String,
    /// The commits that wrote a file holding it, each with the path of one such file: every commit
    /// that has no ancestor holding the same file, and maybe others.
    pub commits: BTreeMap<&'a str, &'a [u8]>,
}

impl<'a> Link<'a> {
    pub fn new(roster: Committed, commits: BTreeMap<&'a str, &'a [u8]>) -> Result<Self> {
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
    /// The short form of an anchor over two keys, so that a project's version 1 competes with one
    /// whose `config.toml` holds another 128-bit anchor of the same 64 bits.
    anchor: String,
    /// `anchor`, and each one that it replaced (docs/SPEC.md §4.6). A version 1 competes when the
    /// holder of one of them signed it: with `anchor` alone, whoever upgraded a project and was
    /// removed from an environment that another person began could replace all of it.
    anchors: Vec<String>,
    /// The digest of each roster from version 1 to `current`.
    digests: Vec<String>,
}

impl<'a> Line<'a> {
    /// `older` are the anchors that the project had before `anchor`.
    pub fn new(
        current: &'a Roster,
        chain: &'a Chain,
        anchor: &str,
        older: &[String],
    ) -> Result<Self> {
        // A crash can leave `current` in the chain too ([`Chain::verify`]).
        let digests = chain
            .rosters
            .iter()
            .filter(|roster| roster.roster_version < current.roster_version)
            .chain([current])
            .map(Roster::digest)
            .collect::<Result<_>>()?;
        let anchor = short_anchor(anchor);
        let mut anchors = vec![anchor.clone()];
        anchors.extend(older.iter().map(|older| short_anchor(older)));
        if is_dual_anchor(&anchor) {
            // The history does not say it where a pin replaces that question.
            let first = chain.roster_at(1).unwrap_or(current);
            let own = first.first_anchors(|anchor| !is_dual_anchor(anchor));
            anchors.extend(own.iter().map(|own| short_anchor(own)));
        }
        Ok(Self {
            current,
            chain,
            anchor,
            anchors,
            digests,
        })
    }

    /// Whether `link` holds a roster that a maintainer of `current` signed as the next one.
    pub fn is_superseded_by(&self, link: &Link) -> bool {
        link.roster.prev_digest() == self.digests.last().map(String::as_str) && self.fits(link)
    }

    /// Whether a maintainer of the roster before `link`'s version in this line signed `link` as the
    /// one that follows it. For version 1, whether a holder of the trust anchor did.
    fn fits(&self, link: &Link) -> bool {
        let version = link.roster.version();
        let before = self.before(version);
        if let Committed::Known(roster) = &link.roster {
            let dual = roster.has_two_signatures();
            let verifies =
                |anchor: &str| roster.verify(before, anchor, 0, &self.current.env).is_ok();
            if version == 1 {
                let mut anchors = self.anchors.iter();
                return anchors.any(|anchor| is_dual_anchor(anchor) == dual && verifies(anchor));
            }
            // The first one of schema 3 can have any signer who could sign the next roster.
            if !dual || before.is_none_or(Roster::has_two_signatures) {
                return verifies(&self.anchor);
            }
        }
        // Version 1 has none before it, so it must pin none.
        link.roster.prev_digest()
            == self
                .digest_at(version.saturating_sub(1))
                .map(String::as_str)
            && self.authors(version).any(|m| link.roster.is_signed_by(m))
    }

    /// The roster in this line before `version`.
    fn before(&self, version: u64) -> Option<&Roster> {
        self.at(version.checked_sub(1)?)
    }

    fn at(&self, version: u64) -> Option<&Roster> {
        if version == self.current.roster_version {
            Some(self.current)
        } else {
            self.chain.roster_at(version)
        }
    }

    /// The members of this line whose signature makes a roster at `version` valid.
    fn authors(&self, version: u64) -> impl Iterator<Item = &Member> {
        let from = match version {
            1 => self.at(1),
            _ => self.before(version),
        };
        from.into_iter()
            .flat_map(Roster::maintainers)
            .filter(move |m| {
                let holds = |anchor: &String| anchors_agree(&m.anchor(), anchor);
                version != 1 || self.anchors.iter().any(holds)
            })
    }

    /// Whether this line verifies from the trust anchor on. One that does not is refused for that,
    /// and its versions and names mean nothing.
    fn verifies(&self) -> bool {
        self.chain
            .verify(
                self.current,
                &self.anchor,
                0,
                &self.current.project_id,
                &self.current.env,
            )
            .is_ok()
    }

    /// Whether `link` is a roster of this line.
    pub fn holds(&self, link: &Link) -> bool {
        self.digest_at(link.roster.version()) == Some(&link.digest)
    }

    /// Refuse this line for `link`, a roster that a maintainer of `current` signed at a later
    /// version, when it has a schema that this build does not know. For any other one, and in a
    /// line that does not verify, [`Chain::verify`] has the refusal.
    pub fn refuse_a_newer_schema(&self, link: &Link) -> Result<()> {
        let Committed::Newer(newer) = &link.roster else {
            return Ok(());
        };
        if !self.verifies() {
            return Ok(());
        }
        let commit = link.commits.keys().next().copied().unwrap_or_default();
        Err(Error::Verification(format!(
            "downgrade rejected: version {} is below version {}, which commit {} holds.{} If your \
             team did not put this older roster back, take the newer `keys.json`, `chain.json` and \
             `vault.enc` from the history.",
            self.current.roster_version,
            newer.roster_version,
            git::short(commit),
            self.about(link, commit),
        )))
    }

    /// What the refusal for `link`, which `commit` holds, says about a roster of a schema that this
    /// build does not know. The name of the signer comes from this line, by the key: whoever pushes
    /// chooses the one in the file.
    fn about(&self, link: &Link, commit: &str) -> String {
        let Committed::Newer(newer) = &link.roster else {
            return String::new();
        };
        let file = link.commits.get(commit).copied().unwrap_or_default();
        let signer = self
            .authors(newer.roster_version)
            .chain(self.current.maintainers())
            .find(|m| link.roster.is_signed_by(m))
            .map_or_else(String::new, |m| {
                format!(", and '{}' signed it", display_name(&m.name))
            });
        format!(
            " That roster is in {}{signer}. It has schema v{} and this bitfort reads up to v{}, so \
             this bitfort is older than the roster: a newer one refuses the same files.",
            crate::dotenv::escaped(file),
            newer.schema_version,
            roster::SCHEMA_VERSION,
        )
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
        // The files that hold each competitor, by its version and digest.
        let mut competitors: BTreeMap<(u64, &String), Vec<&Link>> = BTreeMap::new();
        for link in links {
            let version = link.roster.version();
            let own = self.digest_at(version);
            if own.is_some_and(|own| *own != link.digest) && self.fits(link) {
                competitors
                    .entry((version, &link.digest))
                    .or_default()
                    .push(link);
            }
        }
        if competitors.is_empty() || !self.verifies() {
            return Ok(Vec::new());
        }

        let ancestry = ancestry()?;
        let mut later = Vec::new();
        for ((version, digest), theirs) in competitors {
            let own: BTreeSet<&str> = links
                .iter()
                .filter(|link| Some(&link.digest) == self.digest_at(version) && self.fits(link))
                .flat_map(|link| link.commits.keys().copied())
                .collect();
            let commits = theirs
                .iter()
                .flat_map(|link| link.commits.keys().copied())
                .collect();
            if !all_after(&ancestry, &commits, &own) {
                return Err(self.refusal(version, merging, &ancestry, &own, &theirs, &commits));
            }
            later.push(digest.clone());
        }
        Ok(later)
    }

    /// The refusal of this line for a competitor of its roster at `version`. The commits `own` hold
    /// that roster, `theirs` hold the competitor, and `links` are the files with it.
    fn refusal(
        &self,
        version: u64,
        merging: bool,
        ancestry: &[Parents],
        own: &BTreeSet<&str>,
        links: &[&Link],
        theirs: &BTreeSet<&str>,
    ) -> Error {
        let current = self.current.roster_version;
        // The oldest one, which no commit that holds the same roster comes before.
        let first = |of: &BTreeSet<&str>| {
            let oldest = ancestry.iter().rev().find(|(id, _)| of.contains(&**id));
            oldest.map_or("", |(id, _)| id.as_str())
        };
        let their_commit = first(theirs);
        let their_first = git::short(their_commit);
        let about = links
            .iter()
            .find(|link| link.commits.contains_key(their_commit))
            .map_or_else(String::new, |link| self.about(link, their_commit));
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
                    git::short(first(own))
                ),
                "If your change is not on the remote yet, take the remote's branch and make the \
                 change again. If a merge joined the two, reset the branch to the commit before \
                 the merge and force-push it. `git revert` does not help here.",
            )
        };
        if merging {
            Error::CompetingMerge(format!("{what}{about}"))
        } else {
            Error::Verification(format!("{what}{about} {way_out}"))
        }
    }
}

/// Whether each of `commits` has an ancestor in `held`, which one in `held` is not for itself.
pub(crate) fn all_after(
    ancestry: &[Parents],
    commits: &BTreeSet<&str>,
    held: &BTreeSet<&str>,
) -> bool {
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
    by_digest: &HashMap<&str, &Committed>,
) -> bool {
    // A digest covers the one before it, so the line cannot come back to a roster.
    std::iter::successors(Some(digest), |at| by_digest.get(at)?.prev_digest())
        .any(|at| among.contains(at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::committed::tests::{self as committed, read};
    use crate::identity::Identity;
    use crate::roster::{Kind, Role};

    const ENV: &str = "development";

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
        alice: Identity,
        mallory: Identity,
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
            alice,
            mallory,
            team,
            mallorys,
        }
    }

    /// The file that each commit of [`judge`] writes.
    const FILE: &[u8] = b".bitfort/environments/development/keys.json";

    /// A commit, its parents, and the rosters it holds.
    type Commit<'a, R = Roster> = (&'a str, &'a [&'a str], &'a [&'a R]);

    /// Judge `current` in the history `commits`, children first.
    fn judge<R: Clone + Into<Committed>>(
        f: &Fork,
        current: &Roster,
        commits: &[Commit<R>],
    ) -> std::result::Result<Vec<String>, String> {
        judge_with(f, current, commits, false).map_err(|err| err.to_string())
    }

    fn link<'a>(roster: &Committed, commit: &'a str) -> Link<'a> {
        Link::new(roster.clone(), BTreeMap::from([(commit, FILE)])).unwrap()
    }

    /// The same, in the history that an open merge would leave when `merging`.
    fn judge_with<R: Clone + Into<Committed>>(
        f: &Fork,
        current: &Roster,
        commits: &[Commit<R>],
        merging: bool,
    ) -> Result<Vec<String>> {
        let links: Vec<Link> = commits
            .iter()
            .flat_map(|(id, _, held)| {
                held.iter()
                    .map(|roster| link(&(*roster).clone().into(), id))
            })
            .collect();
        let ancestry = commits
            .iter()
            .map(|(id, parents, _)| {
                let parents = parents.iter().map(|p| p.to_string()).collect();
                (id.to_string(), parents)
            })
            .collect();
        Line::new(current, &f.chain, &f.anchor, &[])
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
        let links = [&third, &f.mallorys, &f.team]
            .map(|roster| link(&Committed::Known(roster.clone()), "a"));
        let by_digest: HashMap<&str, &Committed> = links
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

    fn newer(roster: &Roster, by: &Identity) -> Committed {
        read(&committed::newer(roster, by)).unwrap()
    }

    /// A removed maintainer signs a second roster in the schema an older build knows. That build
    /// cannot read the team's, and still counts it.
    #[test]
    fn a_roster_of_an_unknown_schema_that_came_first_counts() {
        let f = fork();
        let team = newer(&f.team, &f.alice);
        let mallorys = Committed::Known(f.mallorys.clone());
        let commits: [Commit<Committed>; 2] = [("b", &["a"], &[&mallorys]), ("a", &[], &[&team])];
        let err = judge(&f, &f.mallorys, &commits).unwrap_err();
        for part in [
            "another roster v2 came first",
            "commit a holds it",
            ".bitfort/environments/development/keys.json",
            "'alice' signed it",
            "schema v4",
            "older than the roster",
            "git revert",
        ] {
            assert!(err.contains(part), "no {part:?} in: {err}");
        }

        // Mallory's own, later than the team's, changes nothing.
        let team = Committed::Known(f.team.clone());
        let mallorys = newer(&f.mallorys, &f.mallory);
        let commits: [Commit<Committed>; 2] = [("b", &["a"], &[&mallorys]), ("a", &[], &[&team])];
        let later = judge(&f, &f.team, &commits).unwrap();
        assert_eq!(later, [mallorys.digest().unwrap()]);
        // With no order both are refused.
        let commits: [Commit<Committed>; 1] = [("a", &[], &[&team, &mallorys])];
        let err = judge(&f, &f.team, &commits).unwrap_err();
        assert!(
            err.contains("neither came first") && err.contains("'mallory' signed it"),
            "{err}"
        );
    }

    #[test]
    fn a_roster_of_an_unknown_schema_counts_only_when_signed_for_its_place() {
        let f = fork();
        let team = Committed::Known(f.team.clone());
        let stranger = Identity::generate().unwrap();
        let mut unsigned = committed::newer(&f.mallorys, &f.mallory);
        unsigned["signatures"] = serde_json::json!([]);
        let mut elsewhere = committed::newer(&f.mallorys, &f.mallory);
        elsewhere["prev_digest"] = "00".repeat(32).into();
        committed::sign(&mut elsewhere, &f.mallory);
        // A null digest is the mark of version 1 alone.
        let mut unpinned = committed::newer(&f.mallorys, &f.mallory);
        unpinned["prev_digest"] = serde_json::Value::Null;
        committed::sign(&mut unpinned, &f.mallory);
        for other in [
            read(&unsigned).unwrap(),
            read(&elsewhere).unwrap(),
            read(&unpinned).unwrap(),
            newer(&f.mallorys, &stranger),
        ] {
            let commits: [Commit<Committed>; 2] = [("b", &["a"], &[&team]), ("a", &[], &[&other])];
            assert!(judge(&f, &f.team, &commits).unwrap().is_empty());
        }
    }

    /// The anchor holder can sign a second version 1, and nobody else can.
    #[test]
    fn a_version_1_of_an_unknown_schema_counts_when_the_anchor_holder_signed_it() {
        let f = fork();
        let v1 = Committed::Known(f.chain.rosters[0].clone());
        for (by, refused) in [(&f.alice, true), (&f.mallory, false)] {
            let other = newer(&f.chain.rosters[0], by);
            let commits: [Commit<Committed>; 2] = [("b", &["a"], &[&v1]), ("a", &[], &[&other])];
            let judged = judge(&f, &f.team, &commits);
            assert_eq!(judged.is_err(), refused, "{judged:?}");
        }
    }

    /// Someone who can push commits these early, to have the team's roster refused.
    #[test]
    fn a_roster_that_does_not_verify_in_its_place_does_not_count() {
        let f = fork();
        let mut own = Roster::new_v1("p", ENV, vec![member(&f.mallory, "mallory")]);
        own.sign(&f.mallory, "mallory").unwrap();
        // From a maintainer of v1, and with no maintainer in it.
        let mut nobody = f.chain.rosters[0].amend().unwrap();
        for member in &mut nobody.members {
            member.role = Role::Member;
        }
        nobody.sign(&f.mallory, "mallory").unwrap();
        for early in [&own, &nobody] {
            let commits: [Commit; 2] = [
                ("b", &["a"], &[&f.chain.rosters[0], &f.team]),
                ("a", &[], &[early]),
            ];
            assert!(judge(&f, &f.team, &commits).unwrap().is_empty());
        }
    }

    #[test]
    fn only_a_signed_next_roster_of_an_unknown_schema_supersedes() {
        let f = fork();
        let v1 = &f.chain.rosters[0];
        let empty = Chain::new();
        let line = Line::new(v1, &empty, &f.anchor, &[]).unwrap();
        let team = newer(&f.team, &f.alice);
        let signed = link(&team, "a");
        assert!(line.is_superseded_by(&signed));
        let err = line.refuse_a_newer_schema(&signed).unwrap_err().to_string();
        assert!(
            err.contains("downgrade rejected") && err.contains("'alice' signed it"),
            "{err}"
        );
        let stranger = Identity::generate().unwrap();
        assert!(!line.is_superseded_by(&link(&newer(&f.team, &stranger), "a")));
        // One of a known schema is left to the check of the chain.
        let known = Committed::Known(f.team.clone());
        assert!(line.refuse_a_newer_schema(&link(&known, "a")).is_ok());
        // So is a line that does not verify, here from the anchor of someone else.
        let anchor = stranger.anchor();
        let line = Line::new(v1, &empty, &anchor, &[]).unwrap();
        assert!(line.refuse_a_newer_schema(&signed).is_ok());
    }
}
