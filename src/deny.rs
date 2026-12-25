//! Judges a lockfile by a cargo-deny configuration, in cargo-deny's words.
//!
//! The rules are those of cargo-deny 0.22.2 (`src/bans.rs` and `src/sources.rs` there). It looks only at the crates that count:
//! those cargo resolves for some features and targets, without the dev-dependencies of others. A lockfile holds more, and
//! doesn't say which of them count. So a finding here can be one that cargo-deny doesn't make, and never the other way round:
//!
//! **What the lockfile can't prove to be the same before and after the change is a "can't tell", never silence.**
//!
//! Whether a crate counts follows from our own manifests, from `[graph]`, and from the crates above it with what they need:
//! a published crate's own manifest never changes. So if the manifests and `[graph]` are proven to be the same, as they were
//! written ([`Deny::same`]), and the crate and everything above it are the same packages with the same dependents, each with
//! the same versions of it, it counts now if it counted before ([`Judge::steady`]). Only then is a finding that was there
//! before left out ([`Change::silent`]).
#![deny(clippy::arithmetic_side_effects)]

mod cargo;
mod config;
mod manifest;
mod source;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

use semver::Version;

pub use cargo::cargo_config;
pub use config::Deny;
use config::{Level, PackageSpec, Part, shown};
pub use manifest::{cargo_manifests, needs_every_manifest};
use source::{Source, Spec};

use crate::diff::{Lock, Room, cut, origin, with_checksums};
use crate::{Error, diff::Package};

/// The most steps one lockfile can take: entries times packages can be billions in crafted files. The lockfiles and
/// configurations of 15 repositories take under 10,000.
const STEPS: usize = 20_000_000;

const DEV: &str = "the lockfile doesn't say what only dev-dependencies need, which don't count without multiple-versions-include-dev";
const GRAPH: &str = "the lockfile doesn't say what [graph] leaves out";
const TREE: &str = "the lockfile doesn't say how far a skip-tree reaches: only to what counts, and a depth can end it sooner";
const MEMBER: &str = "the lockfile doesn't say whether the crate is a workspace member, which allow-workspace allows";
const URL: &str = "a URL isn't in a form that is compared here";
const USED: &str = "the lockfile doesn't say whether the crates that use it still count";
const BEFORE: &str = "the lockfile doesn't say whether cargo-deny already found this before the change";

/// The only registry that `graph.exclude` without a URL means, as cargo writes it.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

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

/// Whether the change touches a manifest, which decides what of the lockfile counts and can hold a wildcard dependency. A
/// manifest here is every file that cargo takes dependencies from: each `Cargo.toml`, and each `.cargo/config.toml` and
/// `.cargo/config`, which can patch another crate in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manifests {
    /// It is proven that none differs between the two sides.
    Same,
    /// One does, or that isn't proven: nobody looked, one can't be read, or one is behind a link or in a submodule.
    Changed,
}

/// What a finding is about, to find it again at the base. In the order of the report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum About {
    /// The package. Many entries can ban one, and its source can be long.
    Banned(Rc<str>),
    Duplicate(String),
    Skip(String),
    SkipTree(String),
    Underspecified(String, Spec),
    Source(String),
    /// With how many earlier entries have the same text.
    UnusedSource(String, usize),
    UnusedOrg(String, usize),
}

impl About {
    /// Whether cargo-deny finds this if no crate does something, rather than if one does.
    fn absence(&self) -> bool {
        matches!(self, Self::UnusedSource(..) | Self::UnusedOrg(..))
    }
}

#[derive(Debug)]
struct Finding {
    about: About,
    level: Level,
    /// The versions of a duplicate, else 0.
    count: usize,
    /// Why it isn't certain.
    doubt: Option<&'static str>,
    /// The packages that cause it if they count, in order. For an absence, those that prevent it.
    on: Rc<[usize]>,
    /// For a ban with wrappers, the packages one of which must need the crate; `None` if it doesn't matter what needs it.
    by: Option<Vec<usize>>,
    /// Whether a setting may make an exception, so that it is the same only under the same setting.
    loose: bool,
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

/// What is wrong with one repository or registry: how bad it is, why that isn't certain, whether a URL there may be allowed
/// after all, and the packages from there.
type Wrong = (Level, Option<&'static str>, bool, Vec<usize>);

/// A lockfile under one configuration.
struct Judge<'a> {
    deny: &'a Deny,
    packages: &'a [Package],
    versions: &'a [Version],
    /// The packages in the graph by name, each name's in version order.
    by_name: BTreeMap<&'a str, Vec<usize>>,
    above: Vec<Vec<usize>>,
    below: Vec<Vec<usize>>,
    graph: Vec<In>,
    /// Whether every package is surely in the graph.
    whole: bool,
    /// The packages that a skip or a skip-tree covers or may cover.
    covered: Vec<bool>,
    steps: Steps,
    found: Vec<Finding>,
}

impl<'a> Judge<'a> {
    fn new(lock: &'a Lock, deny: &'a Deny) -> Result<Self, Error> {
        let packages = &lock.packages[..];
        let versions = &lock.versions[..];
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
                // Since cargo-deny 0.22.2 a crate of the same name from git or another registry stays in.
                let meant = packages[i].source.as_deref().is_none_or(|source| source == CRATES_IO);
                excluded[i] |= meant && entry.version.as_ref().is_none_or(|version| *version == versions[i]);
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
        let covered = vec![false; packages.len()];
        Ok(Self { deny, packages, versions, by_name, above, below, graph, whole, covered, steps, found: Vec::new() })
    }

    fn report(&mut self, finding: Finding) -> Result<(), Error> {
        // Many entries can name one package, so without this the text would outgrow the memory.
        self.steps.take(finding.text.len().saturating_add(finding.on.len()))?;
        self.found.push(finding);
        Ok(())
    }

    /// The name, version and source of a package. Nothing else in a lockfile has all three.
    fn id(&self, i: usize) -> (&'a str, &'a str, Option<&'a str>) {
        let p = &self.packages[i];
        (&p.name, &p.version, p.source.as_deref())
    }

    /// Our own crates, and the names of what each needs. Only an edit of a manifest changes these.
    fn manifests(&self) -> Vec<(&'a str, &'a str, Vec<&'a str>)> {
        let own = self.packages.iter().enumerate().filter(|(_, p)| p.source.is_none());
        let needs = |i: usize| {
            let mut names: Vec<&str> = self.below[i].iter().map(|&j| self.packages[j].name.as_str()).collect();
            names.sort_unstable();
            names
        };
        let mut found: Vec<_> = own.map(|(i, p)| (p.name.as_str(), p.version.as_str(), needs(i))).collect();
        found.sort_unstable();
        found
    }

    /// For each package, the same one at the base, if the lockfile proves that it counts now exactly if it counted there: it
    /// and everything above it have the same dependents as before, and each of those needs the same versions of it. Else it can
    /// need one version always and another for a feature, and they can have traded places. Holds only with the same manifests
    /// and `[graph]`.
    fn steady(&self, old: &Self) -> Vec<Option<usize>> {
        let mut before = HashMap::new();
        for i in 0..old.packages.len() {
            before.entry(old.id(i)).and_modify(|same| *same = None).or_insert(Some(i));
        }
        let same: Vec<Option<usize>> = (0..self.packages.len()).map(|i| before.get(&self.id(i)).copied().flatten()).collect();
        let sorted = |mut list: Vec<usize>| {
            list.sort_unstable();
            list.dedup();
            list
        };
        let mut traded = vec![false; self.packages.len()];
        for (needs, was) in self.below.iter().zip(&same) {
            let Some(was) = was else { continue };
            let mut versions: HashMap<&str, [BTreeSet<Option<usize>>; 2]> = HashMap::new();
            for &i in needs {
                versions.entry(&self.packages[i].name).or_default()[0].insert(same[i]);
            }
            for &i in &old.below[*was] {
                versions.entry(&old.packages[i].name).or_default()[1].insert(Some(i));
            }
            for &i in needs {
                traded[i] |= versions.get(self.packages[i].name.as_str()).is_none_or(|[now, before]| now != before);
            }
        }
        let moved = |&i: &usize| {
            let above: Option<Vec<usize>> = self.above[i].iter().map(|&up| same[up]).collect();
            traded[i] || same[i].is_none_or(|was| above.is_none_or(|above| sorted(above) != sorted(old.above[was].clone())))
        };
        let moved = reachable(&self.below, (0..self.packages.len()).filter(moved), |_| false);
        same.into_iter().zip(moved).map(|(same, moved)| same.filter(|_| !moved)).collect()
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
        let mut ids: HashMap<usize, Rc<str>> = HashMap::new();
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
                let mut by = None;
                if !ban.wrappers.is_empty() {
                    // Each is looked up by name here, and then sorted by it.
                    self.steps.take(self.above[i].len().saturating_mul(8))?;
                    let mut others: Vec<usize> = self.parents(i).filter(|&up| !ban.wrappers.contains(&self.packages[up].name)).collect();
                    // Also if nothing depends on it, as in cargo-deny.
                    if others.is_empty() {
                        continue;
                    }
                    if !others.iter().any(|&up| self.graph[up] == In::Yes) {
                        doubt = doubt.or(Some(GRAPH));
                    }
                    let names: BTreeSet<&str> = others.iter().map(|&up| self.packages[up].name.as_str()).collect();
                    notes.insert(0, format!("needed by {}, not marked as a wrapper", cut(&names.into_iter().collect::<Vec<_>>())));
                    others.sort_unstable();
                    by = Some(others);
                }
                let notes = if notes.is_empty() { String::new() } else { format!(" ({})", notes.join("; ")) };
                let text = format!("banned: crate '{} = {}' is explicitly banned{notes}", p.name, p.version);
                let id = || format!("{} {} {}", p.name, p.version, p.source.as_deref().unwrap_or_default()).into();
                let about = About::Banned(ids.entry(i).or_insert_with(id).clone());
                let loose = doubt == Some(MEMBER);
                self.report(Finding { about, level: Level::Deny, count: 0, doubt, on: [i].into(), by, loose, text })?;
            }
        }
        Ok(())
    }

    /// For each package, whether a `skip-tree` covers it, and whether that is certain if the package counts.
    fn trees(&mut self) -> Result<Vec<In>, Error> {
        let mut covered = vec![In::No; self.packages.len()];
        // The packages an entry names: all of them, those whose direct dependencies it covers, and those it covers all below.
        let [mut named, mut near, mut endless] = [(); 3].map(|()| vec![false; self.packages.len()]);
        for (spec, depth) in &self.deny.skip_trees {
            let roots = self.named(spec)?;
            if roots.is_empty() {
                let text = format!("unmatched-skip-root: skip tree root was not found in the dependency graph: {spec}");
                self.report(Finding::plain(About::SkipTree(spec.to_string()), None, text))?;
            }
            let depth = depth.unwrap_or(usize::MAX);
            for root in roots {
                named[root] = true;
                near[root] |= depth >= 2;
                endless[root] |= depth > self.packages.len();
                let mut seen = vec![false; self.packages.len()];
                self.steps.take(seen.len())?;
                seen[root] = true;
                let mut todo = VecDeque::from([(root, 1_usize)]);
                while let Some((i, at)) = todo.pop_front() {
                    covered[i] = In::Maybe;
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
        // It goes down only through what counts, depth first and once through each crate, so a limit can stop it short of a
        // crate that a shorter way reaches. But a crate that counts is one of our own or has a dependent that counts, so this
        // much is certain: if every way down to it passes the root, or if only roots need it.
        let own = |i: &usize| self.packages[*i].source.is_none();
        let around = reachable(&self.below, (0..self.packages.len()).filter(own), |i| endless[i] || self.graph[i] == In::No);
        for i in 0..covered.len() {
            let direct = !own(&i) && self.parents(i).next().is_some() && self.parents(i).all(|up| near[up]);
            if covered[i] == In::Maybe && (named[i] || direct || !around[i]) {
                covered[i] = In::Yes;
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
        self.covered = skipped.iter().zip(&trees).map(|(&skipped, &tree)| skipped || tree != In::No).collect();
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
            let loose = open.iter().any(doubtful);
            let count = open.len();
            let mut on = open;
            on.sort_unstable();
            found.push(Finding { about: About::Duplicate(name.into()), level, count, doubt, on: on.into(), by: None, loose, text });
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
            self.report(Finding::plain(About::Skip(spec.to_string()), doubt, text))?;
        }
        Ok(())
    }

    fn sources(&mut self) -> Result<(), Error> {
        let deny = self.deny;
        if deny.unknown_registry == Level::Allow && deny.unknown_git == Level::Allow {
            return Ok(());
        }
        let (mut used, mut used_orgs) = (vec![Vec::new(); deny.allowed.len()], vec![Vec::new(); deny.orgs.len()]);
        let odd_entry = deny.allowed.iter().any(|entry| entry.url.is_none());
        // The packages that may use any entry after all.
        let mut odd: Vec<usize> = Vec::new();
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
            if odd_entry {
                odd.extend(&packages);
            }
            let mut add = |about: About, message: String, level: Level, doubt: Option<&'static str>| {
                let line = wrong.entry((about, message)).or_insert((level, doubt, false, Vec::new()));
                line.1 = line.1.and(doubt);
                line.2 |= doubt == Some(URL);
                line.3.extend(&packages);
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
                odd.extend(packages.iter().filter(|_| !odd_entry));
                add(About::Source(place.into()), refused, level, Some(URL));
                continue;
            };
            let entry = deny.allowed.iter().position(|entry| entry.url.as_ref().is_some_and(|url| source.matches(url, entry.exact)));
            let org = || {
                let (host, name) = source.org()?;
                deny.orgs.iter().position(|(at, org)| *at == host && org.eq_ignore_ascii_case(name))
            };
            if let Some(entry) = entry {
                used[entry].extend(packages);
            } else if let Some(org) = org() {
                used_orgs[org].extend(packages);
            } else {
                add(About::Source(place.into()), refused, level, if odd_entry { Some(URL) } else { doubt });
            }
        }
        for ((about, message), (level, doubt, loose, mut on)) in wrong {
            let names: BTreeSet<String> = on.iter().map(|&i| format!("{} {}", self.packages[i].name, self.packages[i].version)).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let (About::Source(place) | About::Underspecified(place, _)) = &about else { continue };
            let text = format!("{message}: {place} ({})", cut(&names));
            on.sort_unstable();
            self.report(Finding { about, level, count: 0, doubt, on: on.into(), by: None, loose, text })?;
        }
        let odd: Rc<[usize]> = odd.into();
        let mut texts: HashMap<(&str, &str), usize> = HashMap::new();
        let mut earlier = |host, text| {
            let n = texts.entry((host, text)).or_default();
            std::mem::replace(n, n.saturating_add(1))
        };
        for (entry, used) in deny.allowed.iter().zip(used) {
            let about = About::UnusedSource(entry.text.clone(), earlier("", &entry.text));
            if entry.url.as_ref().is_none_or(|url| !url.is("https://github.com/rust-lang/crates.io-index")) {
                let text = format!("unmatched-source: allowed source was not encountered: {}", shown(&entry.text));
                self.unused(about, deny.unused_source, used, &odd, text)?;
            }
        }
        for ((host, org), used) in deny.orgs.iter().zip(used_orgs) {
            let about = About::UnusedOrg(format!("{host}/{org}"), earlier(host, org));
            let text = format!("unmatched-organization: allowed '{host}' organization was not encountered: {}", shown(org));
            self.unused(about, deny.unused_org, used, &odd, text)?;
        }
        Ok(())
    }

    /// An entry of an allow list, the packages that use it, and those that may.
    fn unused(&mut self, about: About, level: Level, used: Vec<usize>, odd: &Rc<[usize]>, text: String) -> Result<(), Error> {
        let (on, doubt) = match (used.is_empty(), odd.is_empty()) {
            (true, true) => (odd.clone(), None),
            (true, false) => (odd.clone(), Some(URL)),
            // They may not count. If that only warns, it isn't worth a line.
            (false, _) if level == Level::Deny => (used.into(), Some(USED)),
            (false, _) => return Ok(()),
        };
        self.report(Finding { about, level, count: 0, doubt, on, by: None, loose: doubt == Some(URL), text })
    }
}

impl Finding {
    /// One that doesn't depend on which crates count, and that cargo-deny only warns about.
    fn plain(about: About, doubt: Option<&'static str>, text: String) -> Self {
        Self { about, level: Level::Deny, count: 0, doubt, on: Rc::new([]), by: None, loose: false, text }
    }
}

/// The two sides of a change.
struct Change<'a> {
    old: &'a Judge<'a>,
    new: &'a Judge<'a>,
    /// What [`Judge::steady`] says, or nothing if a manifest or `[graph]` changed.
    steady: Vec<Option<usize>>,
    same: Written,
    steps: Steps,
}

/// Which settings are written the same on both sides.
#[expect(clippy::struct_excessive_bools, reason = "each is another setting")]
struct Written {
    deny: bool,
    skips: bool,
    skip_tree: bool,
    allow_workspace: bool,
    sources: bool,
}

impl<'a> Change<'a> {
    fn new(old: &'a Judge<'a>, new: &'a Judge<'a>, manifests: Manifests) -> Self {
        let same = manifests == Manifests::Same && old.deny.same(new.deny, Part::Graph) && old.manifests() == new.manifests();
        let steady = if same { new.steady(old) } else { vec![None; new.packages.len()] };
        let same = |part| old.deny.same(new.deny, part);
        let skip_tree = same(Part::Bans("skip-tree"));
        let same = Written {
            deny: same(Part::Bans("deny")),
            skips: skip_tree && same(Part::Bans("skip")),
            skip_tree,
            allow_workspace: same(Part::Bans("allow-workspace")),
            sources: same(Part::Sources),
        };
        Self { old, new, steady, same, steps: Steps(STEPS) }
    }

    /// Whether the settings that made a finding at the base are no milder there than now.
    fn as_strict(&self, was: &Finding) -> bool {
        let (old, new) = (self.old.deny, self.new.deny);
        match was.about {
            About::Banned(_) => !was.loose || self.same.allow_workspace,
            About::Duplicate(_) => {
                let level = old.multiple_versions == Level::Deny
                    || old.multiple_versions >= new.multiple_versions && (new.single.is_empty() || self.same.deny);
                level && (old.include_dev || !new.include_dev) && (!was.loose || self.same.skip_tree)
            }
            About::Source(_) | About::Underspecified(..) | About::UnusedSource(..) | About::UnusedOrg(..) => {
                !was.loose || self.same.sources
            }
            About::Skip(_) | About::SkipTree(_) => true,
        }
    }

    /// Whether cargo-deny surely found this at the base if it finds it now. `was` is about the same, and no milder.
    fn silent(&mut self, was: &Finding, is: &Finding) -> Result<bool, Error> {
        match was.about {
            // cargo-deny doesn't fail on these, so it is enough that the answer is no more certain than it was.
            About::Skip(_) | About::SkipTree(_) => return Ok(was.doubt.is_none() || is.doubt.is_some()),
            // Nothing uses the entry there, whatever counts.
            About::UnusedSource(..) | About::UnusedOrg(..) if was.doubt.is_none() => return Ok(true),
            _ => {}
        }
        self.steps.take(was.on.len().saturating_add(is.on.len()).saturating_add(is.by.as_ref().map_or(0, Vec::len)))?;
        if !self.as_strict(was) {
            return Ok(false);
        }
        let before = |&i: &usize| self.steady[i];
        if was.about.absence() {
            // What may have used it there still does.
            let still: BTreeSet<usize> = is.on.iter().filter_map(before).collect();
            return Ok(was.on.iter().all(|i| still.contains(i)));
        }
        let known = |list: &[usize], at: &[usize]| list.iter().all(|i| before(i).is_some_and(|i| at.binary_search(&i).is_ok()));
        let by = match (&was.by, &is.by) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(was), Some(is)) => known(is, was),
        };
        Ok(by && known(&is.on, &was.on))
    }

    /// Whether one of our own crates may have a wildcard dependency that cargo-deny didn't find at the base.
    fn wildcard(&self) -> bool {
        let new = self.new.deny;
        let own = self.new.packages.iter().zip(&self.steady).filter(|(p, _)| p.source.is_none());
        new.wildcards == Level::Deny && own.map(|(_, was)| was).any(|was| was.is_none_or(|was| !self.same.skips && self.old.covered[was]))
    }
}

/// Everything cargo-deny would find, if its graph had every feature and target.
fn judge<'a>(lock: &'a Lock, deny: &'a Deny) -> Result<Judge<'a>, Error> {
    let mut judge = Judge::new(lock, deny)?;
    judge.bans()?;
    judge.versions()?;
    judge.sources()?;
    Ok(judge)
}

/// What a change from `old` to `new` does that a cargo-deny configuration (`deny.toml`) forbids, in cargo-deny's words.
///
/// Judges `bans.deny`, `bans.multiple-versions`, `bans.skip`, `bans.skip-tree` and `[sources]` as cargo-deny 0.22.2 does for a
/// graph with every feature and target. `old_deny` is the configuration at `old`. With `None`, as when the change adds the
/// file, everything is reported, else only what is new: a duplicate is, if it has more versions than there.
///
/// What was there before is left out if the lockfile proves that it counted there as it does now, and is in
/// [`Denied::unsure`] if not: a crate can be locked for another target, a feature that is off or a dev-dependency, until the
/// change makes it count. With [`Manifests::Changed`] that is everything that was there before. A warning that may have been
/// there before is left out, since cargo-deny doesn't fail on it.
///
/// What the lockfile can't answer is in [`Denied::unsure`] and never passes in silence. Without
/// `multiple-versions-include-dev` that is every new duplicate, and with `wildcards = "deny"` every change of a manifest. Two
/// things that cargo-deny only warns about can go unseen: a skip and a skip-tree that only crates use which don't count.
///
/// Fails if an entry in a package's `dependencies` matches no package, or several, if a package's version isn't one, if the
/// two texts take too many steps to compare, or if the answer would hold more than 4 MB of text. If one of the lockfiles
/// can't be judged on its own, the error also names each checksum that changed without its version.
pub fn deny(old: &Lock, old_deny: Option<&Deny>, new: &Lock, new_deny: &Deny, manifests: Manifests) -> Result<Denied, Error> {
    let nothing = Deny::parse("")?;
    let hides_no_checksum = |why| with_checksums(why, old, new);
    let mut before = judge(old, old_deny.unwrap_or(&nothing)).map_err(hides_no_checksum)?;
    let mut after = judge(new, new_deny).map_err(hides_no_checksum)?;
    let (was, mut found) = (std::mem::take(&mut before.found), std::mem::take(&mut after.found));
    let mut known: BTreeMap<&About, Vec<&Finding>> = BTreeMap::new();
    for finding in was.iter().filter(|_| old_deny.is_some()) {
        known.entry(&finding.about).or_default().push(finding);
    }
    let mut change = Change::new(&before, &after, manifests);
    let (mut report, mut room) = (Denied { left: new_deny.left.clone(), ..Denied::default() }, Room::new());
    found.sort_by(|a, b| (&a.about, &a.text, a.doubt).cmp(&(&b.about, &b.text, b.doubt)));
    for finding in found {
        let (mut there, mut silent) = (false, false);
        for was in known.get(&finding.about).into_iter().flatten() {
            change.steps.take(1)?;
            // An entry that something uses isn't a finding yet.
            let new = was.doubt == Some(USED) && finding.doubt != Some(USED);
            if was.level >= finding.level && was.count >= finding.count && !new {
                there = true;
                silent = change.silent(was, &finding)?;
            }
            if silent {
                break;
            }
        }
        if silent || there && finding.level < Level::Deny {
            continue;
        }
        let doubt = finding.doubt.or(there.then_some(BEFORE));
        let text = doubt.map_or(finding.text.clone(), |why| format!("{}; can't tell: {why}", finding.text));
        let lines = match (finding.level, doubt) {
            (Level::Allow, _) => continue,
            (Level::Warn, _) => &mut report.warnings,
            (Level::Deny, None) => &mut report.problems,
            (Level::Deny, Some(_)) => &mut report.unsure,
        };
        if lines.last() != Some(&text) {
            room.push(lines, text)?;
        }
    }
    if change.wildcard() {
        let why = "can't tell: only a Cargo.toml shows a wildcard dependency (bans.wildcards), and the change may touch one";
        room.push(&mut report.unsure, why.into())?;
    }
    for key in &new_deny.unanswered {
        room.push(&mut report.unsure, format!("can't tell: deny.toml sets {key}, which the lockfile doesn't answer"))?;
    }
    let nothing = toml::Table::new();
    let (was, is) = (old_deny.map_or(&nothing, |deny| &deny.rest), &new_deny.rest);
    let changed: BTreeSet<&str> = was.keys().chain(is.keys()).filter(|key| was.get(*key) != is.get(*key)).map(String::as_str).collect();
    if !changed.is_empty() {
        let changed: Vec<&str> = changed.into_iter().collect();
        let line = format!("can't tell: the change to deny.toml touches {}, which the lockfile doesn't answer", changed.join(", "));
        room.push(&mut report.unsure, line)?;
    }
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
        deny(old, Some(&Deny::parse(old_deny).unwrap()), new, &Deny::parse(new_deny).unwrap(), Manifests::Same).unwrap()
    }

    /// Everything there is to say about one lockfile, with `!`, `?` and `%` for what it can't tell.
    fn all(new: &Lock, text: &str) -> Vec<String> {
        let found = deny(&lock(&[]), None, new, &Deny::parse(text).unwrap(), Manifests::Same).unwrap();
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
        let swapped = format!("duplicate: found 2 duplicate entries for crate 'a': 1.0.0 and 3.0.0; can't tell: {BEFORE}");
        assert_eq!(change(&two, ALL, &other, ALL).unsure, [swapped], "the 2.0.0 may have been off");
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
    fn many_bans_of_one_package_hold_its_source_once() {
        let source = format!("git+https://github.com/o/{}#1", "r".repeat(5000));
        let lock = app(&[&format!("a 1.0.0 {source}")]);
        let deny = Deny::parse(&format!("bans.deny = [{}]", "'a',".repeat(50))).unwrap();
        let found = judge(&lock, &deny).unwrap().found;
        let ids: Vec<&Rc<str>> = found.iter().filter_map(|f| if let About::Banned(id) = &f.about { Some(id) } else { None }).collect();
        assert_eq!((ids.len(), &**ids[0]), (50, format!("a 1.0.0 {source}").as_str()));
        assert!(ids.iter().all(|id| Rc::ptr_eq(id, ids[0])));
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
        assert_eq!(
            change(&app(&[&a, &b]), text, &app(&[&a, &b]), text),
            Denied { left: Deny::parse("").unwrap().left, ..Denied::default() }
        );
        let more = format!("{refused} (a 1.0.0, b 1.0.0); can't tell: {BEFORE}");
        assert_eq!(change(&app(&[&a]), text, &app(&[&a, &b]), text).unsure, [more], "a may have been off");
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

    /// Everything that is an error or can't be told.
    fn fails(old: &Lock, new: &Lock, text: &str, manifests: Manifests) -> Vec<String> {
        let deny_toml = Deny::parse(text).unwrap();
        let found = deny(old, Some(&deny_toml), new, &deny_toml, manifests).unwrap();
        [found.problems, found.unsure].concat()
    }

    const BANNED: &str = "banned: crate 'a = 2.0.0' is explicitly banned";
    const DUPLICATE: &str = "duplicate: found 2 duplicate entries for crate 'a': 1.0.0 and 2.0.0";

    #[test]
    fn a_crate_that_may_start_to_count_is_never_passed_in_silence() {
        // `a 2.0.0` is there for a test, for Windows or for a feature that is off, until `x` needs it.
        let old = lock(&[("app 0.1.0", &["a 1.0.0", "a 2.0.0"]), ("a 1.0.0 -", &[]), ("a 2.0.0 -", &[])]);
        let new = lock(&[("app 0.1.0", &["a 1.0.0", "a 2.0.0", "x"]), ("a 1.0.0 -", &[]), ("a 2.0.0 -", &[]), ("x 1.0.0 -", &["a 2.0.0"])]);
        let says = |text: &str, line: &str, why: &str| {
            assert_eq!(fails(&old, &new, text, Manifests::Same), [format!("{line}; can't tell: {why}")], "{text}");
            assert_eq!(fails(&new, &new, text, Manifests::Same), [""; 0], "{text}");
            assert_eq!(fails(&new, &new, text, Manifests::Changed), [format!("{line}; can't tell: {why}")], "only a Cargo.toml: {text}");
        };
        says("bans.multiple-versions = 'deny'", DUPLICATE, DEV);
        says(ALL, DUPLICATE, BEFORE);
        says("bans.deny = ['a@2']", BANNED, BEFORE);
        says("bans.deny = ['a@2']\ngraph.targets = ['x86_64-unknown-linux-gnu']", BANNED, BEFORE);
        says("bans.deny = ['a@2']\ngraph.exclude-dev = true", BANNED, GRAPH);
        let wrapped = format!("{BANNED} (needed by app, x, not marked as a wrapper)");
        says("bans.deny = [{ crate = 'a@2', wrappers = ['y'] }]", &wrapped, BEFORE);
        // A warning can't fail, so it isn't worth a line.
        assert_eq!(change(&old, "", &new, "").warnings, [""; 0]);
    }

    #[test]
    fn a_change_far_above_a_crate_can_make_it_count() {
        // Another version of `x` can turn on the feature of `y` that needs `a`.
        let with = |x: &str| {
            let (needs, x) = (format!("x {x}"), format!("x {x} -"));
            lock(&[("app 0.1.0", &[&needs]), (&x, &["y"]), ("y 1.0.0 -", &["a"]), ("a 2.0.0 -", &["z"]), ("z 1.0.0 -", &[])])
        };
        assert_eq!(
            fails(&with("1.0.0"), &with("1.0.1"), "bans.deny = ['a']", Manifests::Same),
            [format!("{BANNED}; can't tell: {BEFORE}")]
        );
        // What it needs itself doesn't matter, nor what happens beside it.
        let less = lock(&[("app 0.1.0", &["x 1.0.0"]), ("x 1.0.0 -", &["y"]), ("y 1.0.0 -", &["a"]), ("a 2.0.0 -", &[])]);
        assert_eq!(fails(&with("1.0.0"), &less, "bans.deny = ['a']", Manifests::Same), [""; 0]);
    }

    /// Case 14155 of the generated changes.
    #[test]
    fn a_crate_that_trades_places_with_another_version_can_start_to_count() {
        // `x` needs one `a` always and one for a feature that is off, and the lockfile doesn't say which is which.
        let with = |other: &str| {
            let package = format!("a {other} -");
            lock(&[("app 0.1.0", &["x"]), ("x 1.0.0 -", &["a 2.0.0", &format!("a {other}")]), ("a 2.0.0 -", &[]), (&package, &[])])
        };
        assert_eq!(
            fails(&with("3.0.0"), &with("3.0.1"), "bans.deny = ['a@2']", Manifests::Same),
            [format!("{BANNED}; can't tell: {BEFORE}")]
        );
    }

    #[test]
    fn a_milder_setting_at_the_base_hides_nothing() {
        let two = app(&["a 1.0.0 -", "a 2.0.0 -"]);
        let near = lock(&[("app 0.1.0", &["a"]), ("a 2.0.0", &[])]);
        let wrapped = "bans.deny = [{ crate = 'a@2', wrappers = ['x'] }]";
        for (lock, old, new, line) in [
            (&near, "bans.deny = ['a@2']\nbans.allow-workspace = true", "bans.deny = ['a@2']", BANNED),
            (&two, "bans.multiple-versions = 'deny'", ALL, DUPLICATE),
            (&two, "bans.deny = ['a@2']\ngraph.exclude = ['b']", "bans.deny = ['a@2']", BANNED),
            (&two, "bans.deny = ['a@2']\ngraph.exclude-dev = true", "bans.deny = ['a@2']", BANNED),
            // If `app` needs it at all.
            (&near, wrapped, "bans.deny = ['a@2']", BANNED),
        ] {
            assert_eq!(change(lock, old, lock, new).unsure, [format!("{line}; can't tell: {BEFORE}")], "{old}");
        }
    }

    #[test]
    fn a_setting_is_the_same_only_if_it_is_written_the_same() {
        let of = |old: &str, new: &str| {
            let lock = app(&["g 1.0.0 git+file:///srv/g#0123456789abcdef0123456789abcdef01234567"]);
            let ban = "bans.deny = ['g']\nsources.unknown-git = 'allow'\n";
            change(&lock, &format!("{ban}{old}"), &lock, &format!("{ban}{new}")).unsure
        };
        let line = format!("banned: crate 'g = 1.0.0' is explicitly banned; can't tell: {BEFORE}");
        // By URL, as an entry that cargo-deny ignores, by name, and at the top of the file.
        for entry in ["file:///srv/g#g", "c@1", "c"] {
            let old = format!("graph.exclude = ['{entry}']");
            assert_eq!(of(&old, "graph.exclude = []"), [line.as_str()], "{entry}");
            assert_eq!(of(&old, ""), [line.as_str()], "{entry}");
            assert_eq!(of(&old.replace("graph.", ""), ""), [line.as_str()], "{entry}");
            let url = entry.contains('/').then_some("can't tell: deny.toml sets a URL in graph.exclude, which the lockfile doesn't answer");
            assert_eq!(of(&old, &old), url.map(str::to_owned).into_iter().collect::<Vec<_>>(), "{entry}");
        }
        assert_eq!(of("", ""), [""; 0]);

        // The same holds for each key that a finding's exception rests on.
        let two = app(&["a 1.0.0 -", "a 2.0.0 -"]);
        let once = "bans.multiple-versions-include-dev = true\nbans.deny = [{ crate = 'a', deny-multiple-versions = true }]";
        let more = once.replace("[{", "['x', {");
        assert_eq!(change(&two, once, &two, once).unsure, [""; 0]);
        assert_eq!(change(&two, once, &two, &more).unsure, [format!("{DUPLICATE}; can't tell: {BEFORE}")]);
    }

    #[test]
    fn a_skip_tree_is_certain_only_for_what_nothing_else_needs() {
        // `r` needs `a 2.0.0` on Windows alone, and `x` everywhere.
        let of = |x: &[&str]| {
            let needs = [&["a 1.0.0", "r"], x].concat();
            let mut packages: Vec<(&str, &[&str])> =
                vec![("app 0.1.0", &needs), ("r 1.0.0 -", &["a 2.0.0"]), ("a 1.0.0 -", &[]), ("a 2.0.0 -", &[])];
            packages.extend(x.iter().map(|_| ("x 1.0.0 -", &["a 2.0.0"][..])));
            lock(&packages)
        };
        let text = format!("{ALL}bans.skip-tree = ['r']\ngraph.targets = ['x86_64-unknown-linux-gnu']");
        assert_eq!(change(&app(&[]), &text.replace("['r']", "[]"), &of(&[]), &text).unsure, [""; 0], "if it counts, it does through r");
        assert_eq!(fails(&of(&[]), &of(&["x"]), &text, Manifests::Same), [format!("{DUPLICATE}; can't tell: {TREE}")]);
    }

    #[test]
    fn an_exclusion_by_name_means_crates_io_and_our_own_only() {
        let text = "graph.exclude = ['a']\nbans.deny = ['a']";
        for (source, found) in [("", 0), (" -", 0), (" git+https://evil.example/o/r#1", 1), (" registry+https://r.example/i", 1)] {
            let new = app(&[&format!("a 2.0.0{source}")]);
            assert_eq!(all(&new, text).iter().filter(|line| line.contains("banned")).count(), found, "{source}");
        }
    }

    #[test]
    fn an_allowed_source_that_may_fall_out_of_use_is_not_certain() {
        let text = "[sources]\nunused-allowed-source = 'deny'\nallow-git = ['https://github.com/o/r']";
        let with = |x: &str| {
            lock(&[("app 0.1.0", &[&format!("x {x}")]), (&format!("x {x} -"), &["a"]), ("a 1.0.0 git+https://github.com/o/r#1", &[])])
        };
        let line = format!("unmatched-source: allowed source was not encountered: https://github.com/o/r; can't tell: {USED}");
        assert_eq!(fails(&with("1.0.0"), &with("1.0.1"), text, Manifests::Same), [line]);
        assert_eq!(fails(&with("1.0.0"), &with("1.0.0"), text, Manifests::Same), [""; 0]);
        assert_eq!(fails(&app(&[]), &app(&[]), text, Manifests::Changed), [""; 0], "nothing used it before either");
    }

    #[test]
    fn a_wildcard_dependency_may_come_with_any_manifest() {
        let (one, two) = (app(&["a 1.0.0 -"]), app(&["a 1.0.0 -", "b 1.0.0 -"]));
        let line = "can't tell: only a Cargo.toml shows a wildcard dependency (bans.wildcards), and the change may touch one";
        let text = "bans.wildcards = 'deny'";
        assert_eq!(fails(&one, &one, text, Manifests::Changed), [line]);
        assert_eq!(fails(&one, &two, text, Manifests::Same), [line], "app's own needs changed, whatever the caller says");
        assert_eq!(fails(&one, &app(&["a 1.0.1 -"]), text, Manifests::Same), [""; 0], "an update leaves the manifests as they are");
        assert_eq!(fails(&one, &two, "bans.wildcards = 'warn'", Manifests::Changed), [""; 0]);
        assert_eq!(change(&one, &format!("{text}\nbans.skip = ['app']"), &one, text).unsure, [line], "a skip hid it");
    }

    #[test]
    fn crafted_text_runs_out_of_steps_and_not_of_memory() {
        let mut text = "version = 4\n".to_owned();
        (0..20_000).for_each(|i| text += &format!("[[package]]\nname = 'a'\nversion = '{i}.0.0'\n"));
        let many = Deny::parse(&format!("bans.deny = [{}]", "'a',".repeat(200_000))).unwrap();
        let error = deny(&lock(&[]), None, &Lock::parse(&text).unwrap(), &many, Manifests::Same).unwrap_err().to_string();
        assert!(error.contains("take more than 20000000 steps"), "{error}");
    }
}
