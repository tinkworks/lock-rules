//! Judges a lockfile by a cargo-deny configuration, in cargo-deny's words.
//!
//! The rules are those of cargo-deny 0.22.2 (`src/bans.rs` and `src/sources.rs` there). It walks the graph that cargo builds
//! for some features and targets; a lockfile holds every feature and target, so this is the answer for all of them.
#![deny(clippy::arithmetic_side_effects)]

mod config;
mod source;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use semver::Version;

pub use config::Deny;
use config::{Level, PackageSpec, shown};
use source::{Source, Spec};

use crate::diff::{Lock, cut, origin, readable};
use crate::{Error, diff::Package};

/// The most steps one lockfile can take: entries times packages can be billions in crafted files. The lockfiles and
/// configurations of 15 repositories take under 10,000.
const STEPS: usize = 20_000_000;

const DEV: &str = "the lockfile doesn't say what only dev-dependencies need, which don't count without multiple-versions-include-dev";
const GRAPH: &str = "the lockfile doesn't say what [graph] leaves out";
const TREE: &str = "how far a skip-tree with a depth reaches depends on the order cargo-deny walks in";
const MEMBER: &str = "the lockfile doesn't say whether the crate is a workspace member, which allow-workspace allows";
const URL: &str = "a URL isn't in a form that is compared here";

/// What [`deny`] found. Each entry is one line of text.
///
/// A line starts with cargo-deny's code for the finding and then has its message, as in
/// `banned: crate 'a = 1.0.0' is explicitly banned`. Names from the lockfile and text from the configuration follow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Denied {
    /// What cargo-deny reports as an error, and a skip that is of no use any more, which it only warns about.
    pub problems: Vec<String>,
    /// What cargo-deny reports as a warning because of a lint level.
    pub warnings: Vec<String>,
    /// What the lockfile can't answer, with the reason after `can't tell`. If there is any, only cargo-deny can pass the
    /// change.
    pub unsure: Vec<String>,
    /// The checks that aren't made here whatever the change is: advisories, licenses and wildcards. Run cargo-deny for them.
    pub left: Vec<String>,
}

/// What a finding is about, to find it again at the base. In the order of the report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum About {
    Banned(String),
    Duplicate(String),
    Skip(String),
    SkipTree(String),
    Underspecified(String, Spec),
    Source(String),
    UnusedSource(String),
    UnusedOrg(String),
}

#[derive(Debug)]
struct Finding {
    about: About,
    level: Level,
    /// The versions of a duplicate, else 0.
    count: usize,
    /// Why it isn't certain.
    doubt: Option<&'static str>,
    text: String,
}

struct Steps(usize);

impl Steps {
    fn take(&mut self, steps: usize) -> Result<(), Error> {
        self.0 = self.0.checked_sub(steps).ok_or_else(|| {
            Error(format!("the configuration's entries and the lockfile's packages take more than {STEPS} steps to compare"))
        })?;
        Ok(())
    }
}

/// Whether a package is in the graph that cargo-deny looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum In {
    Yes,
    Maybe,
    No,
}

/// Every package that can be reached from `roots` without passing one that `stop` holds for.
fn reachable(edges: &[Vec<usize>], roots: impl Iterator<Item = usize>, stop: impl Fn(usize) -> bool) -> Vec<bool> {
    let mut seen = vec![false; edges.len()];
    let mut todo: Vec<usize> = roots.collect();
    while let Some(i) = todo.pop() {
        if !stop(i) && !std::mem::replace(&mut seen[i], true) {
            todo.extend(edges[i].iter().filter(|&&next| !seen[next]));
        }
    }
    seen
}

/// How bad a finding at the base was, its versions, and why it wasn't certain.
type Seen = (Level, usize, Option<&'static str>);

/// What is wrong with one repository or registry: how bad it is, why that isn't certain, and the packages from there.
type Wrong = (Level, Option<&'static str>, Vec<usize>);

/// A lockfile under one configuration.
struct Judge<'a> {
    deny: &'a Deny,
    packages: &'a [Package],
    versions: Vec<Version>,
    /// The packages in the graph by name, each name's in version order.
    by_name: BTreeMap<&'a str, Vec<usize>>,
    above: Vec<Vec<usize>>,
    below: Vec<Vec<usize>>,
    graph: Vec<In>,
    /// Whether every package is surely in the graph.
    whole: bool,
    steps: Steps,
    found: Vec<Finding>,
}

impl<'a> Judge<'a> {
    fn new(lock: &'a Lock, deny: &'a Deny) -> Result<Self, Error> {
        let packages = &lock.packages[..];
        let bad = |p: &Package, e| Error(format!("the version of {} isn't one: {:?}: {e}", p.name, p.version));
        let versions: Vec<Version> =
            packages.iter().map(|p| Version::parse(&p.version).map_err(|e| bad(p, e))).collect::<Result<_, _>>()?;
        let (below, above) = (lock.dependencies()?, lock.dependents()?);
        let mut steps = Steps(STEPS);

        let mut excluded = vec![false; packages.len()];
        let mut names: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, p) in packages.iter().enumerate() {
            names.entry(&p.name).or_default().push(i);
        }
        for entry in &deny.exclude {
            let same = names.get(entry.name.as_str()).map_or_default(Vec::as_slice);
            steps.take(same.len())?;
            for &i in same {
                excluded[i] |= entry.version.as_ref().is_none_or(|version| *version == versions[i]);
            }
        }
        let own = |i: &usize| packages[*i].source.is_none();
        // One of our own that nothing depends on is a member of the workspace. Another can be a crate next to it.
        let member = |i: &usize| own(i) && above[*i].is_empty();
        let whole = !excluded.contains(&true) && !deny.exclude_dev && !deny.exclude_unpublished;
        let graph = if whole {
            vec![In::Yes; packages.len()]
        } else {
            let maybe = reachable(&below, (0..packages.len()).filter(own), |i| excluded[i]);
            // A dependency of our own crates can be one for development only.
            let sure = reachable(&below, (0..packages.len()).filter(member), |i| excluded[i] || deny.exclude_unpublished);
            let state = |i: usize| match (sure[i] && (!deny.exclude_dev || member(&i)), maybe[i]) {
                (true, _) => In::Yes,
                (false, true) => In::Maybe,
                (false, false) => In::No,
            };
            (0..packages.len()).map(state).collect()
        };
        let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, p) in packages.iter().enumerate().filter(|(i, _)| graph[*i] != In::No) {
            by_name.entry(&p.name).or_default().push(i);
        }
        for same in by_name.values_mut() {
            same.sort_by(|&a, &b| versions[a].cmp(&versions[b]));
        }
        Ok(Self { deny, packages, versions, by_name, above, below, graph, whole, steps, found: Vec::new() })
    }

    fn report(&mut self, about: About, level: Level, doubt: Option<&'static str>, text: String) -> Result<(), Error> {
        // Many entries can name one package, so without this the text would outgrow the memory.
        self.steps.take(text.len())?;
        self.found.push(Finding { about, level, count: 0, doubt, text });
        Ok(())
    }

    /// The packages in the graph that an entry names.
    fn named(&mut self, spec: &PackageSpec) -> Result<Vec<usize>, Error> {
        let same = self.by_name.get(spec.name.as_str()).map_or_default(Vec::as_slice);
        self.steps.take(same.len().saturating_add(1))?;
        Ok(same.iter().copied().filter(|&i| spec.fits(&self.versions[i])).collect())
    }

    /// The packages in the graph that depend on this one directly.
    fn parents(&self, i: usize) -> impl Iterator<Item = usize> {
        self.above[i].iter().copied().filter(|&parent| self.graph[parent] != In::No)
    }

    fn bans(&mut self) -> Result<(), Error> {
        for ban in &self.deny.bans {
            for i in self.named(&ban.spec)? {
                let p = &self.packages[i];
                let mut doubt = (self.graph[i] != In::Yes).then_some(GRAPH);
                if self.deny.allow_workspace && p.source.is_none() {
                    if self.above[i].is_empty() {
                        continue;
                    }
                    doubt = Some(MEMBER);
                }
                let mut notes: Vec<String> = ban.note.iter().cloned().collect();
                if !ban.wrappers.is_empty() {
                    self.steps.take(self.above[i].len())?;
                    let others: Vec<usize> = self.parents(i).filter(|&up| !ban.wrappers.contains(&self.packages[up].name)).collect();
                    // Also if nothing depends on it, as in cargo-deny.
                    if others.is_empty() {
                        continue;
                    }
                    if !others.iter().any(|&up| self.graph[up] == In::Yes) {
                        doubt = doubt.or(Some(GRAPH));
                    }
                    let names: BTreeSet<&str> = others.iter().map(|&up| self.packages[up].name.as_str()).collect();
                    notes.insert(0, format!("needed by {}, not marked as a wrapper", cut(&names.into_iter().collect::<Vec<_>>())));
                }
                let notes = if notes.is_empty() { String::new() } else { format!(" ({})", notes.join("; ")) };
                let text = format!("banned: crate '{} = {}' is explicitly banned{notes}", p.name, p.version);
                let about = About::Banned(format!("{} {} {}", p.name, p.version, p.source.as_deref().unwrap_or_default()));
                self.report(about, Level::Deny, doubt, text)?;
            }
        }
        Ok(())
    }

    /// For each package, whether a `skip-tree` covers it, and whether that is certain.
    fn trees(&mut self) -> Result<Vec<In>, Error> {
        let mut covered = vec![In::No; self.packages.len()];
        for (spec, depth) in &self.deny.skip_trees {
            let roots = self.named(spec)?;
            if roots.is_empty() {
                let text = format!("unmatched-skip-root: skip tree root was not found in the dependency graph: {spec}");
                self.report(About::SkipTree(spec.to_string()), Level::Deny, None, text)?;
            }
            let depth = depth.unwrap_or(usize::MAX);
            // cargo-deny goes in depth first and looks at a crate once, so a limit can stop it short of a crate that a
            // shorter way reaches. It can't for the root and what it needs directly, or if the limit is never met.
            let endless = depth > self.packages.len();
            for root in roots {
                let mut seen = vec![false; self.packages.len()];
                self.steps.take(seen.len())?;
                seen[root] = true;
                let mut todo = VecDeque::from([(root, 1_usize)]);
                while let Some((i, at)) = todo.pop_front() {
                    if endless || at <= 2 {
                        covered[i] = In::Yes;
                    } else if covered[i] == In::No {
                        covered[i] = In::Maybe;
                    }
                    if at < depth {
                        self.steps.take(self.below[i].len())?;
                        for &next in &self.below[i] {
                            if self.graph[next] != In::No && !std::mem::replace(&mut seen[next], true) {
                                todo.push_back((next, at.saturating_add(1)));
                            }
                        }
                    }
                }
            }
        }
        Ok(covered)
    }

    fn versions(&mut self) -> Result<(), Error> {
        let trees = self.trees()?;
        let mut skipped = vec![false; self.packages.len()];
        let mut single = vec![false; self.packages.len()];
        let mut unmatched = Vec::new();
        for spec in &self.deny.skips {
            let hits = self.named(spec)?;
            unmatched.push(hits.is_empty());
            for i in hits {
                skipped[i] = true;
            }
        }
        for spec in &self.deny.single {
            for i in self.named(spec)? {
                single[i] = true;
            }
        }
        // For each name, how many versions cargo-deny counts, skipped ones too: surely, and at most.
        let mut counted: HashMap<&str, (usize, usize)> = HashMap::new();
        let mut found = Vec::new();
        for (&name, same) in &self.by_name {
            // A skip-tree takes a package out altogether, unless a skip names it.
            let mut left: Vec<usize> = same.iter().copied().filter(|&i| skipped[i] || trees[i] != In::Yes).collect();
            if left.len() != 1 {
                // One that only other versions of itself depend on doesn't count, and neither does one that nothing depends on.
                left.retain(|&i| self.parents(i).any(|up| self.packages[up].name != name));
            }
            let doubtful = |i: &usize| !skipped[*i] && trees[*i] == In::Maybe;
            counted.insert(name, (left.iter().filter(|i| !doubtful(i)).count(), left.len()));
            let open: Vec<usize> = left.into_iter().filter(|&i| !skipped[i]).collect();
            let level = if open.iter().any(|&i| single[i]) { Level::Deny } else { self.deny.multiple_versions };
            if open.len() < 2 || level == Level::Allow {
                continue;
            }
            let doubt = if !self.whole {
                Some(GRAPH)
            } else if open.iter().any(doubtful) {
                Some(TREE)
            } else {
                (!self.deny.include_dev).then_some(DEV)
            };
            let listed: Vec<&str> = open.iter().map(|&i| self.packages[i].version.as_str()).collect();
            let (first, last) = listed.split_at(listed.len().saturating_sub(1));
            let text =
                format!("duplicate: found {} duplicate entries for crate '{name}': {} and {}", open.len(), first.join(", "), last.concat());
            found.push(Finding { about: About::Duplicate(name.into()), level, count: open.len(), doubt, text });
        }
        self.found.append(&mut found);
        for (spec, unmatched) in self.deny.skips.iter().zip(unmatched) {
            let (sure, most) = counted.get(spec.name.as_str()).copied().unwrap_or_default();
            // Certain without the features, targets and dev-dependencies: a smaller graph has no more versions.
            let (text, doubt) = if unmatched {
                (format!("unmatched-skip: skipped crate '{spec}' was not encountered"), None)
            } else if sure < 2 {
                (format!("unnecessary-skip: skip '{spec}' applied to a crate with only one version"), (most > 1).then_some(TREE))
            } else {
                continue;
            };
            self.report(About::Skip(spec.to_string()), Level::Deny, doubt, text)?;
        }
        Ok(())
    }

    fn sources(&mut self) -> Result<(), Error> {
        let deny = self.deny;
        if deny.unknown_registry == Level::Allow && deny.unknown_git == Level::Allow {
            return Ok(());
        }
        let (mut used, mut used_orgs) = (vec![false; deny.allowed.len()], vec![false; deny.orgs.len()]);
        let odd_entry = deny.allowed.iter().any(|entry| entry.url.is_none());
        let mut odd_source = false;
        let mut by_source: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for &i in self.by_name.values().flatten() {
            if let Some(source) = &self.packages[i].source {
                by_source.entry(source).or_default().push(i);
            }
        }
        // Many packages can share one line.
        let mut wrong: BTreeMap<(About, String), Wrong> = BTreeMap::new();
        for (text, packages) in by_source {
            self.steps.take(deny.allowed.len().saturating_add(deny.orgs.len()))?;
            let doubt = (!packages.iter().any(|&i| self.graph[i] == In::Yes)).then_some(GRAPH);
            let place = origin(text);
            let mut add = |about: About, message: String, level: Level, doubt: Option<&'static str>| {
                let line = wrong.entry((about, message)).or_insert((level, doubt, Vec::new()));
                line.1 = line.1.and(doubt);
                line.2.extend(&packages);
            };
            let git = text.starts_with("git+");
            if let Some(least) = deny.git_spec.filter(|_| git) {
                let (actual, doubt) = Spec::of(text).map_or((Spec::Any, Some(URL)), |spec| (spec, doubt));
                if actual < least {
                    let (least, name) = (least.name(), actual.name());
                    let message =
                        format!("git-source-underspecified: 'git' source is underspecified, expected '{least}', but found '{name}'");
                    add(About::Underspecified(place.into(), actual), message, Level::Deny, doubt);
                }
            }
            let (level, kind) = if git { (deny.unknown_git, "git") } else { (deny.unknown_registry, "registry") };
            let refused = format!("source-not-allowed: detected '{kind}' source not explicitly allowed");
            let Ok(source) = Source::parse(text) else {
                odd_source = true;
                add(About::Source(place.into()), refused, level, Some(URL));
                continue;
            };
            let entry = deny.allowed.iter().position(|entry| entry.url.as_ref().is_some_and(|url| source.matches(url, entry.exact)));
            let org = || {
                let (host, name) = source.org()?;
                deny.orgs.iter().position(|(at, org)| *at == host && org.eq_ignore_ascii_case(name))
            };
            if let Some(entry) = entry {
                used[entry] = true;
            } else if let Some(org) = org() {
                used_orgs[org] = true;
            } else {
                add(About::Source(place.into()), refused, level, if odd_entry { Some(URL) } else { doubt });
            }
        }
        for ((about, message), (level, doubt, packages)) in wrong {
            let names: BTreeSet<String> =
                packages.iter().map(|&i| format!("{} {}", self.packages[i].name, self.packages[i].version)).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let (About::Source(place) | About::Underspecified(place, _)) = &about else { continue };
            let text = format!("{message}: {place} ({})", cut(&names));
            self.report(about, level, doubt, text)?;
        }
        // With an odd URL on either side, an entry can have been used after all.
        let doubt = (odd_source || odd_entry).then_some(URL);
        for (entry, used) in deny.allowed.iter().zip(used) {
            let default = entry.url.as_ref().is_some_and(|url| url.is("https://github.com/rust-lang/crates.io-index"));
            if !used && !default {
                let name = shown(&entry.text);
                let text = format!("unmatched-source: allowed source was not encountered: {name}");
                self.report(About::UnusedSource(entry.text.clone()), deny.unused_source, doubt, text)?;
            }
        }
        for ((host, org), used) in deny.orgs.iter().zip(used_orgs) {
            if !used {
                let text = format!("unmatched-organization: allowed '{host}' organization was not encountered: {}", shown(org));
                self.report(About::UnusedOrg(format!("{host}/{org}")), deny.unused_org, doubt, text)?;
            }
        }
        Ok(())
    }
}

/// Everything cargo-deny would find, if its graph had every feature and target.
fn judge(lock: &Lock, deny: &Deny) -> Result<Vec<Finding>, Error> {
    let mut judge = Judge::new(lock, deny)?;
    judge.bans()?;
    judge.versions()?;
    judge.sources()?;
    Ok(judge.found)
}

/// What a change from `old` to `new` does that a cargo-deny configuration (`deny.toml`) forbids, in cargo-deny's words.
///
/// Judges `bans.deny`, `bans.multiple-versions`, `bans.skip`, `bans.skip-tree` and `[sources]` as cargo-deny 0.22.2 does for a
/// graph with every feature and target. `old_deny` is the configuration at `old`: what it already found there isn't reported,
/// nor is a duplicate that has no more versions than there. With `None`, as when the change adds the file, everything is.
///
/// What the lockfile can't answer is in [`Denied::unsure`] and never passes in silence. Without
/// `multiple-versions-include-dev` that is every new duplicate.
///
/// Fails if an entry in a package's `dependencies` matches no package, or several, if a package's version isn't one, if the
/// two texts take too many steps to compare, or if the answer would hold more than 4 MB of text.
pub fn deny(old: &Lock, old_deny: Option<&Deny>, new: &Lock, new_deny: &Deny) -> Result<Denied, Error> {
    let before = old_deny.map_or(Ok(Vec::new()), |deny| judge(old, deny))?;
    let mut known: BTreeMap<&About, BTreeSet<Seen>> = BTreeMap::new();
    for finding in &before {
        known.entry(&finding.about).or_default().insert((finding.level, finding.count, finding.doubt));
    }
    let mut report = Denied { left: new_deny.left.clone(), ..Denied::default() };
    let mut found = judge(new, new_deny)?;
    found.sort_by(|a, b| (&a.about, &a.text).cmp(&(&b.about, &b.text)));
    found.dedup_by(|a, b| a.text == b.text && a.level == b.level && a.doubt == b.doubt);
    for finding in found {
        let same = known.get(&finding.about).into_iter().flatten();
        // `None` if it wasn't there, else why that isn't certain.
        let was = same.filter(|(level, count, _)| *level >= finding.level && *count >= finding.count).map(|(_, _, doubt)| *doubt).min();
        let doubt = match (was, finding.doubt) {
            (Some(None), _) | (Some(_), Some(_)) => continue,
            (Some(doubt), None) | (None, doubt) => doubt,
        };
        let text = doubt.map_or(finding.text.clone(), |why| format!("{}; can't tell: {why}", finding.text));
        match (finding.level, doubt) {
            (Level::Allow, _) => {}
            (Level::Warn, _) => report.warnings.push(text),
            (Level::Deny, None) => report.problems.push(text),
            (Level::Deny, Some(_)) => report.unsure.push(text),
        }
    }
    let on = new_deny.unanswered.iter().map(|key| format!("can't tell: deny.toml sets {key}, which the lockfile doesn't answer"));
    report.unsure.extend(on);
    let nothing = toml::Table::new();
    let (was, is) = (old_deny.map_or(&nothing, |deny| &deny.rest), &new_deny.rest);
    let changed: BTreeSet<&str> = was.keys().chain(is.keys()).filter(|key| was.get(*key) != is.get(*key)).map(String::as_str).collect();
    if !changed.is_empty() {
        let changed: Vec<&str> = changed.into_iter().collect();
        report
            .unsure
            .push(format!("can't tell: the change to deny.toml touches {}, which the lockfile doesn't answer", changed.join(", ")));
    }
    readable(report.problems.iter().chain(&report.warnings).chain(&report.unsure))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

    /// `name version [source]` and what it depends on. `-` is crates.io, and no source means one of our own.
    fn lock(packages: &[(&str, &[&str])]) -> Lock {
        let mut text = "version = 4\n".to_owned();
        for (package, needs) in packages {
            let parts: Vec<&str> = package.split(' ').collect();
            text += &format!("[[package]]\nname = '{}'\nversion = '{}'\ndependencies = {needs:?}\n", parts[0], parts[1]);
            if let Some(source) = parts.get(2) {
                text += &format!("source = '{}'\n", if *source == "-" { REGISTRY } else { source });
            }
        }
        Lock::parse(&text).unwrap()
    }

    fn change(old: &Lock, old_deny: &str, new: &Lock, new_deny: &str) -> Denied {
        deny(old, Some(&Deny::parse(old_deny).unwrap()), new, &Deny::parse(new_deny).unwrap()).unwrap()
    }

    /// Everything there is to say about one lockfile, with `!`, `?` and `%` for what it can't tell.
    fn all(new: &Lock, text: &str) -> Vec<String> {
        let found = deny(&lock(&[]), None, new, &Deny::parse(text).unwrap()).unwrap();
        let mark = |mark: char, lines: Vec<String>| lines.into_iter().map(move |line| format!("{mark} {line}"));
        mark('!', found.problems).chain(mark('?', found.warnings)).chain(mark('%', found.unsure)).collect()
    }

    /// A workspace of `app`, which needs these.
    fn app(needs: &[&str]) -> Lock {
        let names: Vec<String> = needs.iter().map(|n| n.split(' ').take(2).collect::<Vec<_>>().join(" ")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut packages: Vec<(&str, &[&str])> = vec![("app 0.1.0", &names)];
        packages.extend(needs.iter().map(|n| (*n, &[][..])));
        lock(&packages)
    }

    const ALL: &str = "bans.multiple-versions-include-dev = true\nbans.multiple-versions = 'deny'\n";

    #[test]
    fn a_new_duplicate_is_certain_only_if_dev_dependencies_count() {
        let (one, two) = (app(&["a 1.0.0 -"]), app(&["a 1.0.0 -", "a 2.0.0 -"]));
        let text = "duplicate: found 2 duplicate entries for crate 'a': 1.0.0 and 2.0.0";
        let found = change(&one, ALL, &two, ALL);
        assert_eq!((found.problems, found.unsure), (vec![text.into()], vec![]));
        let without = "bans.multiple-versions = 'deny'";
        let found = change(&one, without, &two, without);
        assert_eq!((found.problems, found.unsure), (vec![], vec![format!("{text}; can't tell: {DEV}")]));
        let warn = "bans.multiple-versions-include-dev = true";
        let found = change(&one, warn, &two, warn);
        assert_eq!((found.problems, found.warnings), (vec![], vec![text.into()]), "cargo-deny's default level");
        assert_eq!(all(&two, "bans.multiple-versions = 'allow'"), [""; 0]);
    }

    #[test]
    fn a_duplicate_counts_only_with_more_open_versions_than_before() {
        let (two, other, three) =
            (app(&["a 1.0.0 -", "a 2.0.0 -"]), app(&["a 1.0.0 -", "a 3.0.0 -"]), app(&["a 1.0.0 -", "a 2.0.0 -", "a 3.0.0 -"]));
        assert_eq!(change(&two, ALL, &other, ALL).problems, [""; 0]);
        let found = ["duplicate: found 3 duplicate entries for crate 'a': 1.0.0, 2.0.0 and 3.0.0"];
        assert_eq!(change(&two, ALL, &three, ALL).problems, found);
        let skip = format!("{ALL}bans.skip = ['a@1']");
        assert_eq!(change(&two, &skip, &three, &skip).problems, ["duplicate: found 2 duplicate entries for crate 'a': 2.0.0 and 3.0.0"]);
        assert_eq!(change(&three, &skip, &three, ALL).problems, found, "the lockfile is the same, but the skip is gone");
        assert_eq!(change(&three, "bans.multiple-versions-include-dev = true", &three, ALL).problems, found, "it only warned before");
        assert_eq!(change(&three, "bans.multiple-versions = 'deny'", &three, ALL).unsure.len(), 1, "it wasn't certain before");
    }

    #[test]
    fn a_version_only_another_version_needs_is_no_duplicate() {
        let trick = lock(&[("app 0.1.0", &["a 1.0.0"]), ("a 1.0.0 -", &["a 2.0.0"]), ("a 2.0.0 -", &[])]);
        assert_eq!(all(&trick, ALL), [""; 0]);
    }

    #[test]
    fn a_skip_that_is_of_no_use_is_reported_once() {
        let (one, two) = (app(&["a 1.0.0 -"]), app(&["a 1.0.0 -", "a 2.0.0 -"]));
        let skip = format!("{ALL}bans.skip = ['a@1', 'b']");
        let gone = "unmatched-skip: skipped crate 'b' was not encountered";
        let single = "unnecessary-skip: skip 'a = =1' applied to a crate with only one version";
        assert_eq!(change(&two, &skip, &one, &skip).problems, [single]);
        assert_eq!(change(&one, &skip, &one, &skip).problems, [""; 0]);
        assert_eq!(change(&two, ALL, &two, &skip).problems, [gone]);
        assert_eq!(change(&one, &skip, &app(&[]), &skip).problems, [""; 0], "still of no use, for another reason");
    }

    #[test]
    fn a_ban_is_reported_with_its_reason_and_for_each_new_version() {
        let text = "bans.deny = [{ crate = 'a@1', reason = \"no\\nway ##[x]\", use-instead = 'b' }]";
        let (one, other) = (app(&["a 1.0.0 -"]), app(&["a 1.0.1 -", "a 2.0.0 -"]));
        assert_eq!(all(&one, text), ["! banned: crate 'a = 1.0.0' is explicitly banned (no way ## [x]; use b instead)"]);
        assert_eq!(change(&one, text, &other, text).problems.len(), 1);
        assert_eq!(change(&other, "", &other, text).problems.len(), 1, "the entry is new");
    }

    #[test]
    fn a_wrapper_may_need_a_banned_crate_until_another_does() {
        let text = "bans.deny = [{ crate = 'c', wrappers = ['a'] }]";
        let with = |b: &[&str]| lock(&[("app 0.1.0", &["a", "b"]), ("a 1.0.0 -", &["c"]), ("b 1.0.0 -", b), ("c 1.0.0 -", &[])]);
        let found = ["banned: crate 'c = 1.0.0' is explicitly banned (needed by b, not marked as a wrapper)"];
        assert_eq!(change(&with(&[]), text, &with(&["c"]), text).problems, found);
        assert_eq!(all(&with(&[]), text), [""; 0]);
    }

    #[test]
    fn a_second_version_of_one_crate_can_be_banned_alone() {
        let text = "bans.multiple-versions = 'allow'\nbans.multiple-versions-include-dev = true\n\
                    bans.deny = [{ crate = 'a', deny-multiple-versions = true }]";
        let two = app(&["a 1.0.0 -", "a 2.0.0 -", "b 1.0.0 -", "b 2.0.0 -"]);
        assert_eq!(all(&two, text), ["! duplicate: found 2 duplicate entries for crate 'a': 1.0.0 and 2.0.0"]);
        assert_eq!(all(&app(&["a 1.0.0 -"]), text), [""; 0]);
    }

    #[test]
    fn a_skip_tree_covers_what_its_root_needs_as_far_as_is_certain() {
        let tree = lock(&[
            ("app 0.1.0", &["r", "x 2.0.0", "y 2.0.0"]),
            ("r 1.0.0 -", &["x 1.0.0"]),
            ("x 1.0.0 -", &["y 1.0.0"]),
            ("x 2.0.0 -", &[]),
            ("y 1.0.0 -", &[]),
            ("y 2.0.0 -", &[]),
        ]);
        let with = |entry: &str| all(&tree, &format!("{ALL}bans.skip-tree = [{entry}]"));
        let (x, y) = (
            "! duplicate: found 2 duplicate entries for crate 'x': 1.0.0 and 2.0.0",
            "duplicate: found 2 duplicate entries for crate 'y': 1.0.0 and 2.0.0",
        );
        assert_eq!(with("'r'"), [""; 0]);
        assert_eq!(with("{ crate = 'r', depth = 1 }"), [x.to_owned(), format!("! {y}")]);
        assert_eq!(with("{ crate = 'r', depth = 2 }"), [format!("! {y}")]);
        assert_eq!(with("{ crate = 'r', depth = 3 }"), [format!("% {y}; can't tell: {TREE}")]);
        assert_eq!(with("'r', 'z@1'"), ["! unmatched-skip-root: skip tree root was not found in the dependency graph: z = =1"]);
    }

    #[test]
    fn what_the_graph_leaves_out_is_not_reported_and_what_it_may_leave_out_is_not_certain() {
        let text = "bans.deny = ['c']\n";
        let found = "banned: crate 'c = 1.0.0' is explicitly banned";
        let lock = lock(&[("app 0.1.0", &["a", "near"]), ("near 0.1.0", &["c"]), ("a 1.0.0 -", &["c"]), ("c 1.0.0 -", &[])]);
        let with = |graph: &str| all(&lock, &format!("{text}graph.{graph}"));
        assert_eq!(with("exclude = ['c']"), [""; 0]);
        assert_eq!(with("exclude = ['c@2.0.0']"), [format!("! {found}")]);
        assert_eq!(with("exclude = ['a']"), [format!("! {found}")], "also needed by another");
        assert_eq!(with("exclude = ['a', 'near']"), [""; 0], "only they need it");
        let maybe = [format!("% {found}; can't tell: {GRAPH}")];
        assert_eq!(with("exclude = ['app']"), maybe, "near may be a member or not");
        assert_eq!(with("exclude-dev = true"), maybe);
        assert_eq!(with("exclude-unpublished = true"), maybe);
    }

    #[test]
    fn a_workspace_member_may_be_allowed() {
        let lock = lock(&[("app 0.1.0", &["near"]), ("near 0.1.0", &[])]);
        let text = "bans.allow-workspace = true\nbans.deny = ['app', 'near']";
        assert_eq!(all(&lock, text), [format!("% banned: crate 'near = 0.1.0' is explicitly banned; can't tell: {MEMBER}")]);
    }

    #[test]
    fn a_source_is_reported_once_with_what_comes_from_it() {
        let git = "git+https://github.com/o/r?branch=main#1";
        let (a, b, c) = (format!("a 1.0.0 {git}"), format!("b 1.0.0 {git}"), "c 1.0.0 registry+https://r.example/i");
        let text = "[sources]\nunknown-git = 'deny'\n";
        let refused = "source-not-allowed: detected 'git' source not explicitly allowed: git+https://github.com/o/r";
        let registry = "? source-not-allowed: detected 'registry' source not explicitly allowed: registry+https://r.example/i (c 1.0.0)";
        assert_eq!(all(&app(&[&a, &b, c]), text), [format!("! {refused} (a 1.0.0, b 1.0.0)"), registry.into()]);
        assert_eq!(change(&app(&[&a]), text, &app(&[&a, &b]), text), Denied { left: Deny::parse("").unwrap().left, ..Denied::default() });
        for allowed in ["allow-git = ['https://github.com/o/r.git']", "private = ['https://github.com/o']", "allow-org.github = ['O']"] {
            assert_eq!(all(&app(&[&a]), &format!("{text}{allowed}")), [""; 0], "{allowed}");
        }
        let odd = all(&app(&[&a]), &format!("{text}allow-git = ['https://GitHub.com/o/r']"));
        assert_eq!(odd[1], format!("% {refused} (a 1.0.0); can't tell: {URL}"));
        let file = all(&app(&["a 1.0.0 git+file:///r#1"]), &format!("{text}required-git-spec = 'rev'"));
        assert_eq!(file.len(), 2);
        assert!(file[0].starts_with("! git-source-underspecified: 'git' source is underspecified, expected 'rev', but found 'any': "));
        assert!(file[1].ends_with(URL));
    }

    #[test]
    fn a_git_source_must_be_pinned_well_enough() {
        let at = |pin: &str| app(&[&format!("a 1.0.0 git+https://github.com/o/r?{pin}#1")]);
        let text = "[sources]\nallow-git = ['https://github.com/o/r']\nrequired-git-spec = 'tag'";
        let found = "git-source-underspecified: 'git' source is underspecified, expected 'tag', but found 'branch': git+https://github.com/o/r (a 1.0.0)";
        assert_eq!(change(&at("rev=1"), text, &at("branch=x"), text).problems, [found]);
        assert_eq!(all(&at("tag=1"), text), [""; 0]);
    }

    #[test]
    fn an_allowed_source_nothing_uses_is_a_warning_by_default() {
        let text = "[sources]\nallow-git = ['https://github.com/o/r']\nallow-org.gitlab = ['team']\n";
        let lines = [
            "unmatched-source: allowed source was not encountered: https://github.com/o/r",
            "unmatched-organization: allowed 'gitlab.com' organization was not encountered: team",
        ];
        assert_eq!(all(&app(&[]), text), lines.map(|line| format!("? {line}")));
        let deny = format!("{text}unused-allowed-source = 'deny'\nunused-allowed-org = 'allow'");
        assert_eq!(all(&app(&[]), &deny), [format!("! {}", lines[0])]);
    }

    #[test]
    fn a_change_to_what_is_not_judged_is_named() {
        let lock = app(&[]);
        let old = "graph.targets = ['x']\nlicenses.allow = ['MIT']\nbans.wildcards = 'deny'";
        let new = "graph.targets = ['x', 'y']\nlicenses.allow = [ 'MIT' ]\nadvisories.yanked = 'deny'";
        let line =
            "can't tell: the change to deny.toml touches advisories, bans.wildcards, graph.targets, which the lockfile doesn't answer";
        assert_eq!(change(&lock, old, &lock, new).unsure, [line]);
        assert_eq!(change(&lock, old, &lock, old).unsure, [""; 0]);
        assert_eq!(
            change(&lock, "bans.build = {}", &lock, "bans.build = {}").unsure,
            ["can't tell: deny.toml sets bans.build, which the lockfile doesn't answer"]
        );
    }

    #[test]
    fn crafted_text_runs_out_of_steps_and_not_of_memory() {
        let mut text = "version = 4\n".to_owned();
        (0..20_000).for_each(|i| text += &format!("[[package]]\nname = 'a'\nversion = '{i}.0.0'\n"));
        let many = Deny::parse(&format!("bans.deny = [{}]", "'a',".repeat(200_000))).unwrap();
        let error = deny(&lock(&[]), None, &Lock::parse(&text).unwrap(), &many).unwrap_err().to_string();
        assert!(error.contains("take more than 20000000 steps"), "{error}");
        let error = deny(&lock(&[]), None, &lock(&[("a x", &[])]), &Deny::parse("").unwrap()).unwrap_err().to_string();
        assert!(error.starts_with("the version of a isn't one: \"x\""), "{error}");
    }
}
