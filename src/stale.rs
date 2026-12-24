//! Finds where a second workspace's lockfile is out of step with the first.

use std::collections::{BTreeMap, BTreeSet};

use semver::Version;

use crate::Error;
use crate::diff::{Lock, Room};

/// What a crate depends on: each dependency's name with its versions, each marked as one of our own or not.
type Needs<'a> = BTreeMap<&'a str, BTreeSet<(&'a str, bool)>>;

fn needs<'a>(lock: &'a Lock, edges: &[Vec<usize>], package: usize) -> Needs<'a> {
    let mut found = Needs::new();
    for &j in &edges[package] {
        let q = &lock.packages[j];
        found.entry(q.name.as_str()).or_default().insert((q.version.as_str(), q.source.is_none()));
    }
    found
}

fn kept<'a>(versions: &BTreeSet<(&'a str, bool)>, skip_own: bool) -> BTreeSet<&'a str> {
    versions.iter().filter(|v| !(skip_own && v.1)).map(|v| v.0).collect()
}

fn own(lock: &Lock) -> BTreeMap<&str, Vec<usize>> {
    let mut found: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, p) in lock.packages.iter().enumerate().filter(|(_, p)| p.source.is_none()) {
        found.entry(&p.name).or_default().push(i);
    }
    found
}

/// Cargo's caret rule: versions with the same key are compatible. A pre-release counts as its release:
/// `1.0.0-rc.1` in a manifest accepts both `1.0.0-rc.2` and `1.0.0`.
fn class(version: &str) -> Option<(u64, u64, u64)> {
    // `Lock::parse` takes only text that is a version.
    let v = Version::parse(version).ok()?;
    Some(match (v.major, v.minor) {
        (0, 0) => (0, 0, v.patch),
        (0, minor) => (0, minor, 0),
        (major, _) => (major, 0, 0),
    })
}

fn classes(versions: &BTreeSet<&str>) -> BTreeSet<Option<(u64, u64, u64)>> {
    versions.iter().map(|v| class(v)).collect()
}

/// What [`stale`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stale {
    /// The number of your own crates that both lockfiles have.
    pub shared: usize,
    /// Where one of them is out of step, each in one line of text.
    pub problems: Vec<String>,
}

/// Where `lock`, a second workspace's lockfile, is out of step with `with`, the first's, on the crates of yours (those
/// without a source) that both have.
///
/// The problems call the first one `with_name`, as it is given: a line break in it would end up in them.
///
/// Fails if the lockfiles share no crate of yours or have several of one name, if an entry in a package's
/// `dependencies` matches no package, or several, or if the problems would hold more than 4 MB of text.
pub fn stale(lock: &Lock, with: &Lock, with_name: &str) -> Result<Stale, Error> {
    let (here, there) = (own(lock), own(with));
    let (edges, with_edges) = (lock.dependencies()?, with.dependencies()?);
    let (mut problems, mut room) = (Vec::new(), Room::new());
    let mut shared = 0;
    for (name, mine) in &here {
        let Some(theirs) = there.get(name) else { continue };
        let ([i], [j]) = (&mine[..], &theirs[..]) else {
            return Err(Error(format!("several crates of ours are named {name}")));
        };
        shared += 1;
        let (a, b) = (&lock.packages[*i], &with.packages[*j]);
        if a.version != b.version {
            room.push(&mut problems, format!("{name}: version {} here, {} in {with_name}", a.version, b.version))?;
        }
        let (mine, theirs) = (needs(lock, &edges, *i), needs(with, &with_edges, *j));
        for dep in mine.keys().filter(|d| !theirs.contains_key(*d)) {
            room.push(&mut problems, format!("{name}: depends on {dep} here, not in {with_name}"))?;
        }
        for (dep, versions) in &mine {
            let Some(other) = theirs.get(dep) else { continue };
            // Ours in both: those versions are compared as a crate, the published ones here.
            let skip = versions.iter().any(|v| v.1) && other.iter().any(|v| v.1);
            let (versions, other) = (kept(versions, skip), kept(other, skip));
            if other.is_empty() && !versions.is_empty() {
                room.push(&mut problems, format!("{name}: depends on a published {dep} here, not in {with_name}"))?;
                continue;
            }
            // A version only `with` has says nothing, like a dependency only it has.
            if !classes(&versions).is_subset(&classes(&other)) {
                let join = |v: &BTreeSet<&str>| v.iter().copied().collect::<Vec<_>>().join(", ");
                room.push(&mut problems, format!("{name}: {dep} {} here, {} in {with_name}", join(&versions), join(&other)))?;
            }
        }
    }
    if shared == 0 {
        return Err(Error("no crate of ours is in both lockfiles".into()));
    }
    Ok(Stale { shared, problems })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

    /// A package with its dependency entries; no source means one of our own crates.
    type Entry = (&'static str, &'static str, &'static str, &'static [&'static str]);

    fn lock(packages: &[Entry]) -> Lock {
        let mut text = "version = 4\n".to_owned();
        for (name, version, source, deps) in packages {
            text += &format!("[[package]]\nname = '{name}'\nversion = '{version}'\ndependencies = {deps:?}\n");
            if !source.is_empty() {
                text += &format!("source = '{source}'\nchecksum = 'x'\n");
            }
        }
        Lock::parse(&text).unwrap()
    }

    fn run(here: &[Entry], with: &[Entry]) -> Vec<String> {
        stale(&lock(here), &lock(with), "Cargo.lock").unwrap().problems
    }

    #[test]
    fn a_lockfile_in_step_has_no_problem() {
        let with = [("core", "0.1.0", "", &["a", "b"][..]), ("a", "1.0.0", REGISTRY, &[]), ("b", "1.0.0", REGISTRY, &[])];
        let here = [("core", "0.1.0", "", &["a"][..]), ("a", "1.0.5", REGISTRY, &[]), ("other", "1.0.0", "", &["a"])];
        assert_eq!(stale(&lock(&here), &lock(&with), "Cargo.lock").unwrap(), Stale { shared: 1, problems: vec![] });
    }

    #[test]
    fn a_crate_with_another_version_is_stale() {
        let here = [("core", "0.1.0", "", &[][..])];
        let with = [("core", "0.2.0", "", &[][..])];
        assert_eq!(run(&here, &with), ["core: version 0.1.0 here, 0.2.0 in Cargo.lock"]);
    }

    #[test]
    fn a_dependency_the_other_does_not_list_is_stale_and_one_only_the_other_lists_is_not() {
        let here = [("core", "0.1.0", "", &["foo", "a"][..]), ("foo", "1.0.0", REGISTRY, &[]), ("a", "1.0.0", REGISTRY, &[])];
        let with = [("core", "0.1.0", "", &["a", "bar"][..]), ("a", "1.0.0", REGISTRY, &[]), ("bar", "1.0.0", REGISTRY, &[])];
        assert_eq!(run(&here, &with), ["core: depends on foo here, not in Cargo.lock"]);
        assert_eq!(run(&with, &here), ["core: depends on bar here, not in Cargo.lock"]);
    }

    #[test]
    fn a_dependency_in_both_must_be_semver_compatible() {
        let at = |v: &'static str| [("core", "0.1.0", "", &["a"][..]), ("a", v, REGISTRY, &[])];
        let bad = |a, b| run(&at(a), &at(b));
        assert_eq!(bad("0.22.1", "0.23.1"), ["core: a 0.22.1 here, 0.23.1 in Cargo.lock"]);
        assert_eq!(bad("0.0.1", "0.0.2"), ["core: a 0.0.1 here, 0.0.2 in Cargo.lock"]);
        assert_eq!(bad("1.0.0", "2.0.0"), ["core: a 1.0.0 here, 2.0.0 in Cargo.lock"]);
        assert_eq!(bad("1.0.0-rc.1", "2.0.0-rc.1"), ["core: a 1.0.0-rc.1 here, 2.0.0-rc.1 in Cargo.lock"]);
        for (a, b) in
            [("1.0.1", "1.0.5"), ("0.22.1", "0.22.9"), ("0.0.1", "0.0.1+b"), ("1.0.0-rc.1", "1.0.0-rc.2"), ("1.0.0-rc.1", "1.0.0")]
        {
            assert_eq!(bad(a, b), [""; 0], "{a} {b}");
        }
    }

    #[test]
    fn each_version_of_a_name_needs_a_compatible_one() {
        let here = [("core", "0.1.0", "", &["a 1.0.0", "a 0.5.0"][..]), ("a", "1.0.0", REGISTRY, &[]), ("a", "0.5.0", REGISTRY, &[])];
        let same = [("core", "0.1.0", "", &["a 1.2.0", "a 0.5.3"][..]), ("a", "1.2.0", REGISTRY, &[]), ("a", "0.5.3", REGISTRY, &[])];
        let fewer = [("core", "0.1.0", "", &["a"][..]), ("a", "1.2.0", REGISTRY, &[])];
        assert_eq!(run(&here, &same), [""; 0]);
        assert_eq!(run(&here, &fewer), ["core: a 0.5.0, 1.0.0 here, 1.2.0 in Cargo.lock"]);
        assert_eq!(run(&fewer, &here), [""; 0]);
    }

    #[test]
    fn our_own_crates_as_dependencies_are_compared_by_the_dependency_rule_only() {
        let here = [("core", "0.1.0", "", &["util"][..]), ("util", "0.1.0", "", &[])];
        let with = [("core", "0.1.0", "", &["util"][..]), ("util", "0.2.0", "", &[])];
        assert_eq!(run(&here, &with), ["util: version 0.1.0 here, 0.2.0 in Cargo.lock"]);
        let without = [("core", "0.1.0", "", &[][..]), ("util", "0.1.0", "", &[])];
        assert_eq!(run(&here, &without), ["core: depends on util here, not in Cargo.lock"]);
    }

    #[test]
    fn a_dependency_that_is_ours_in_one_lockfile_only_is_compared_by_version() {
        let here = [("core", "0.1.0", "", &["util"][..]), ("util", "1.0.0", REGISTRY, &[])];
        let with = [("core", "0.1.0", "", &["util"][..]), ("util", "2.0.0", "", &[])];
        assert_eq!(run(&here, &with), ["core: util 1.0.0 here, 2.0.0 in Cargo.lock"]);
        assert_eq!(run(&with, &here), ["core: util 2.0.0 here, 1.0.0 in Cargo.lock"]);
    }

    #[test]
    fn a_published_crate_beside_our_own_of_the_same_name_is_still_compared() {
        let at = |dep: &'static [&'static str], v: &'static str| {
            [("core", "0.1.0", "", dep), ("foo", "0.1.0", "", &[][..]), ("foo", v, REGISTRY, &[])]
        };
        let (old, new, patch) =
            (at(&["foo 0.1.0", "foo 0.5.0"], "0.5.0"), at(&["foo 0.1.0", "foo 0.6.0"], "0.6.0"), at(&["foo 0.1.0", "foo 0.5.3"], "0.5.3"));
        assert_eq!(run(&old, &new), ["core: foo 0.5.0 here, 0.6.0 in Cargo.lock"]);
        assert_eq!(run(&old, &patch), [""; 0]);
        let ours = at(&["foo 0.1.0"], "0.5.0");
        assert_eq!(run(&old, &ours), ["core: depends on a published foo here, not in Cargo.lock"]);
        assert_eq!(run(&ours, &old), [""; 0]);
    }

    #[test]
    fn two_crates_of_ours_with_one_name_matter_only_when_shared() {
        let here = [("core", "0.1.0", "", &[][..]), ("x", "0.1.0", "", &[]), ("x", "0.2.0", "", &[])];
        assert_eq!(run(&here, &[("core", "0.1.0", "", &[])]), [""; 0]);
        let with = lock(&[("core", "0.1.0", "", &[]), ("x", "0.1.0", "", &[])]);
        assert_eq!(stale(&lock(&here), &with, "F").unwrap_err().to_string(), "several crates of ours are named x");
    }

    #[test]
    fn a_branch_may_hold_a_hash() {
        let deps = &["a 0.1.0 (git+https://h/a?branch=we#ird)", "a 0.1.0 (git+https://h/a?branch=main)"][..];
        let copies = |version| {
            [("a", version, "git+https://h/a?branch=we#ird#abc", &[][..]), ("a", version, "git+https://h/a?branch=main#abc", &[])]
        };
        let here = [&[("core", "0.1.0", "", deps)][..], &copies("0.1.0")].concat();
        assert_eq!(run(&here, &here), [""; 0]);
    }

    #[test]
    fn problems_come_in_crate_name_order() {
        let here = [("b", "0.1.0", "", &[][..]), ("a", "0.1.0", "", &[])];
        let with = [("b", "0.2.0", "", &[][..]), ("a", "0.2.0", "", &[])];
        assert_eq!(run(&here, &with), ["a: version 0.1.0 here, 0.2.0 in Cargo.lock", "b: version 0.1.0 here, 0.2.0 in Cargo.lock"]);
    }

    #[test]
    fn no_shared_crate_or_an_unresolved_entry_cannot_be_compared() {
        let a = lock(&[("a", "0.1.0", "", &[])]);
        let b = lock(&[("b", "0.1.0", "", &[]), ("a", "0.1.0", REGISTRY, &[])]);
        assert!(stale(&a, &b, "x").unwrap_err().to_string().contains("no crate"));
        let dangling = lock(&[("core", "0.1.0", "", &["zz"])]);
        assert!(stale(&dangling, &a, "x").is_err());
        assert!(stale(&a, &dangling, "x").is_err());
    }

    #[test]
    fn more_than_4_mb_of_problems_is_refused() {
        let text = |major: u8| {
            let deps: Vec<String> = (0..100).map(|d| format!("d{d}")).collect();
            let mut text = "version = 4\n".to_owned();
            for d in &deps {
                text += &format!("[[package]]\nname = '{d}'\nversion = '{major}.0.0+{}'\nsource = 'r'\n", "x".repeat(100));
            }
            for own in 0..500 {
                text += &format!("[[package]]\nname = '{}{own}'\nversion = '1.0.0'\ndependencies = {deps:?}\n", "n".repeat(100));
            }
            Lock::parse(&text).unwrap()
        };
        let error = stale(&text(1), &text(2), "F").unwrap_err().to_string();
        assert_eq!(error, "the answer has more than 4000000 bytes of text");
    }
}
