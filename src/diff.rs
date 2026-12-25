//! Reads lockfiles and compares them.

use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use semver::Version;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::Error;
use crate::above::{Above, SHOWN};

/// crates.io, as a lockfile names it.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Deserialize)]
struct File {
    /// Absent in versions 1 and 2.
    version: Option<u32>,
    #[serde(default)]
    package: Vec<Package>,
    /// Two tables that cargo wrote before version 3, and still reads in any version.
    root: Option<IgnoredAny>,
    #[serde(default)]
    metadata: HashMap<String, toml::Value>,
    #[serde(default)]
    patch: Patch,
}

#[derive(Default, Deserialize)]
struct Patch {
    #[serde(default)]
    unused: Vec<Unused>,
}

/// A crate from a `[patch]` that no package uses.
#[derive(Debug, Deserialize)]
pub(crate) struct Unused {
    pub(crate) name: String,
    pub(crate) source: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) version: String,
    /// Absent for the workspace's own crates.
    pub(crate) source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

/// How a package came to be locked, from the dependents of each package and what is above them.
type How = fn(&Lock, &[Vec<usize>], &Above, usize) -> Option<String>;

/// Every version of a crate, each with where it comes from and its checksum.
type Versions = BTreeMap<(String, Option<String>), Option<String>>;

/// A parsed `Cargo.lock`.
#[derive(Debug)]
pub struct Lock {
    crates: BTreeMap<String, Versions>,
    /// The packages of each name, by version. A name can have thousands of versions in a crafted file.
    by_name: HashMap<String, BTreeMap<String, Vec<usize>>>,
    pub(crate) packages: Vec<Package>,
    pub(crate) unused: Vec<Unused>,
    /// For each package.
    pub(crate) versions: Vec<Version>,
    /// For each package, where its name comes in name order: much faster to sort by than the name.
    rank: Vec<usize>,
}

/// The longest name or version of a package, in bytes. A finding repeats the names of others, so without a limit one long
/// name turned 1 MB into 1.2 GB of text. crates.io allows 64.
const LONGEST: usize = 128;

/// The most text an answer can hold, in bytes. Many findings can still repeat the same names. Nobody reads this much, and a
/// real change is far below it.
const MOST: usize = 4_000_000;

/// How many bytes of text an answer can still take. Each line is counted when it is made, so that an answer that is too long
/// ends there, and not once all of it is in memory.
pub(crate) struct Room(usize);

impl Room {
    pub(crate) fn new() -> Self {
        Self(MOST)
    }

    fn full() -> Error {
        Error(format!("the answer has more than {MOST} bytes of text"))
    }

    /// Adds a line to the answer.
    pub(crate) fn push(&mut self, lines: &mut Vec<String>, line: String) -> Result<(), Error> {
        self.0 = self.0.checked_sub(line.len()).ok_or_else(Self::full)?;
        lines.push(line);
        Ok(())
    }

    /// Joins the parts of a line that isn't added yet. Takes no more of them than the answer has room for.
    fn join(&self, parts: impl IntoIterator<Item = String>, between: &str) -> Result<String, Error> {
        let mut line = String::new();
        for (i, part) in parts.into_iter().enumerate() {
            if i > 0 {
                line += between;
            }
            line += &part;
            if line.len() > self.0 {
                return Err(Self::full());
            }
        }
        Ok(line)
    }
}

/// Whether an inline table opens anywhere. The lexer is the one `toml` uses, and doesn't recurse: strings and comments
/// are single tokens, so a `{` inside one is no `{` token. It ends an unclosed string at the line, as `toml` does.
fn has_inline_table(text: &str) -> bool {
    toml_parser::Source::new(text).lex().any(|token| token.kind() == toml_parser::lexer::TokenKind::LeftCurlyBracket)
}

impl Lock {
    /// Reads the text of a lockfile, version 3 or 4.
    ///
    /// Fails if there is an inline table, a `{` outside a quoted string. Cargo never writes one, and nested inline tables of
    /// 12 KB can overflow the stack of a 2 MB thread, which ends the process. A `{` inside a string passes: a version 3
    /// lockfile writes a git source's branch, tag or rev as it is, so `?branch=a{b}` can occur.
    ///
    /// Fails if a package's name or version is longer than 128 bytes: a finding repeats names, and real ones are far shorter.
    ///
    /// Fails if a package has no name or a version that isn't one, or is listed twice: cargo refuses such a file, or drops the
    /// package. Fails if there is a `[root]` package or a checksum in `[metadata]`, which cargo no longer writes but still
    /// obeys: the first could hide a package, and the second makes it ignore every checksum.
    ///
    /// Fails if a package's name, version or source holds a control character or `##[`, which could forge output wherever it
    /// is printed. Other text passes, so see the [crate's page](crate) before printing a name.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if has_inline_table(text) {
            return Err(Error("the lockfile holds an inline table (a `{` outside a string), which cargo never writes".into()));
        }
        let file: File = toml::from_str(text).map_err(|e| Error(e.to_string()))?;
        // Versions 1 and 2 keep checksums elsewhere, so a changed one would go unseen.
        match file.version {
            Some(3 | 4) => {}
            Some(version) => return Err(Error(format!("lockfile version {version} isn't supported (3 and 4 are)"))),
            None => {
                let why = "the lockfile has no `version` line, so it is in cargo's old format, 1 or 2 (3 and 4 are supported)";
                return Err(Error(format!("{why}: `cargo generate-lockfile` writes a new one, and updates the dependencies too")));
            }
        }
        if file.root.is_some() {
            return Err(Error("the lockfile holds a [root] package, which cargo doesn't write in version 3 or 4".into()));
        }
        if let Some(key) = file.metadata.keys().find(|key| key.starts_with("checksum ")) {
            let start: String = key.chars().take(LONGEST).collect();
            return Err(Error(format!("[metadata] holds {start:?}, which makes cargo ignore every checksum in the lockfile")));
        }
        let mut crates: BTreeMap<String, Versions> = BTreeMap::new();
        let mut by_name: HashMap<String, BTreeMap<String, Vec<usize>>> = HashMap::new();
        let mut parsed = Vec::with_capacity(file.package.len());
        for (i, p) in file.package.iter().enumerate() {
            for (what, text) in [("name", &p.name), ("version", &p.version)] {
                if text.len() > LONGEST {
                    let start: String = text.chars().take(20).collect();
                    return Err(Error(format!("a package's {what} has {} bytes, more than {LONGEST}: {start:?}...", text.len())));
                }
            }
            // These are printed: a line break could forge a line, and GitHub obeys `##[command]` anywhere in one.
            for text in [Some(&p.name), Some(&p.version), p.source.as_ref()].into_iter().flatten() {
                let forged = text.contains(char::is_control) || text.contains("##[");
                if forged {
                    return Err(Error(format!("package {:?}: {text:?} holds a control character or a GitHub command", p.name)));
                }
            }
            if p.name.is_empty() {
                return Err(Error(format!("a package of version {:?} has no name", p.version)));
            }
            let bad = |e| Error(format!("the version of package {:?} isn't one: {:?}: {e}", p.name, p.version));
            parsed.push(Version::parse(&p.version).map_err(bad)?);
            let versions = crates.entry(p.name.clone()).or_default();
            if versions.insert((p.version.clone(), p.source.clone()), p.checksum.clone()).is_some() {
                let from = p.source.as_ref().map_or(String::new(), |source| format!(" from {source}"));
                return Err(Error(format!("package {:?} {}{from} is listed twice", p.name, p.version)));
            }
            by_name.entry(p.name.clone()).or_default().entry(p.version.clone()).or_default().push(i);
        }
        let ranks: HashMap<&str, usize> = crates.keys().enumerate().map(|(rank, name)| (name.as_str(), rank)).collect();
        let rank = file.package.iter().map(|p| ranks[p.name.as_str()]).collect();
        Ok(Self { crates, by_name, packages: file.package, unused: file.patch.unused, versions: parsed, rank })
    }

    /// A lockfile without packages.
    pub(crate) fn empty() -> Self {
        let (crates, by_name) = (BTreeMap::new(), HashMap::new());
        Self { crates, by_name, packages: Vec::new(), unused: Vec::new(), versions: Vec::new(), rank: Vec::new() }
    }

    fn sources(&self) -> BTreeSet<&str> {
        self.crates.values().flat_map(BTreeMap::keys).filter_map(|(_, source)| source.as_deref()).map(origin).collect()
    }

    /// For each package, the packages it depends on.
    pub(crate) fn dependencies(&self) -> Result<Vec<Vec<usize>>, Error> {
        let mut found = vec![Vec::new(); self.packages.len()];
        for (i, p) in self.packages.iter().enumerate() {
            for entry in &p.dependencies {
                // `name`, `name version` or `name version (source)`, the source without its commit.
                let mut parts = entry.splitn(3, ' ');
                let (name, version) = (parts.next().unwrap_or_default(), parts.next());
                // A third part that isn't wrapped in parentheses is no source at all: it matches nothing.
                let source = parts.next().map(|s| s.strip_prefix('(').and_then(|s| s.strip_suffix(')')));
                let from =
                    |&j: &usize| source.is_none_or(|s| s.is_some_and(|s| self.packages[j].source.as_deref().map(no_commit) == Some(s)));
                let versions = self.by_name.get(name);
                let mut hits: Vec<usize> = match version {
                    Some(version) => versions.and_then(|v| v.get(version)).into_iter().flatten().copied().filter(from).collect(),
                    None => versions.into_iter().flat_map(BTreeMap::values).flatten().copied().collect(),
                };
                // Our own crate and a published one can share a name and version; Cargo leaves ours without a source.
                if hits.len() > 1 && version.is_some() && source.is_none() {
                    hits.retain(|&j| self.packages[j].source.is_none());
                }
                let [j] = hits.as_slice() else {
                    let n = hits.len();
                    return Err(Error(format!("{entry:?}, a dependency of {} {}, matches {n} packages", p.name, p.version)));
                };
                found[i].push(*j);
            }
        }
        Ok(found)
    }

    /// For each package, the packages that depend on it.
    pub(crate) fn dependents(&self) -> Result<Vec<Vec<usize>>, Error> {
        let mut found = vec![Vec::new(); self.packages.len()];
        for (i, deps) in self.dependencies()?.into_iter().enumerate() {
            for j in deps {
                found[j].push(i);
            }
        }
        Ok(found)
    }

    /// How a package came in: `direct` if one of our own crates depends on it, else the direct dependencies above it.
    fn via(&self, _: &[Vec<usize>], above: &Above, package: usize) -> Option<String> {
        if above.direct(package) { Some("direct".into()) } else { self.above_it(above, package) }
    }

    /// Who holds a package: `direct`, or the crates right above it and the direct dependencies above those.
    fn holders(&self, found: &[Vec<usize>], above: &Above, package: usize) -> Option<String> {
        let via = self.via(found, above, package)?;
        if above.direct(package) {
            return Some(via);
        }
        let mut holders: Vec<&Package> = found[package].iter().map(|&d| &self.packages[d]).collect();
        holders.sort_by_cached_key(|p| (&p.name, order(&p.version)));
        // With its version if there are several, as in the lockfile: they are often why this crate has several.
        let several = |p: &Package| self.crates.get(&p.name).is_some_and(|versions| versions.len() > 1);
        // The same names as in `via` say nothing new: as many of them, each direct.
        let all_direct = found[package].iter().all(|&d| above.direct(d) && !several(&self.packages[d]));
        let mut holders: Vec<String> =
            holders.into_iter().map(|p| if several(p) { format!("{} {}", p.name, p.version) } else { p.name.clone() }).collect();
        holders.dedup();
        if all_direct && holders.len() == above.names(package).0 {
            return Some(via);
        }
        let holders: Vec<&str> = holders.iter().map(String::as_str).collect();
        Some(format!("needed by {}, {via}", cut(&holders)))
    }

    /// What is above each package.
    fn above(&self, found: &[Vec<usize>]) -> Above {
        let own: Vec<bool> = self.packages.iter().map(|p| p.source.is_none()).collect();
        Above::new(found, &own, &self.rank)
    }

    /// The direct dependencies above a package, as `via a, b, c and 2 more`. `None` if our own crate, or nothing of ours
    /// reaches the package.
    fn above_it(&self, above: &Above, package: usize) -> Option<String> {
        let (count, first) = above.names(package);
        let names: Vec<&str> = first.iter().map(|&i| self.packages[i].name.as_str()).collect();
        (count > 0 && self.packages[package].source.is_some()).then(|| format!("via {}", listed(&names, count)))
    }

    /// The package with this name, version and source.
    fn find(&self, name: &str, (version, source): &(String, Option<String>)) -> Option<usize> {
        self.by_name.get(name)?.get(version)?.iter().copied().find(|&i| self.packages[i].source == *source)
    }
}

/// Sorted names, cut after three to `and N more`.
pub(crate) fn cut(names: &[&str]) -> String {
    listed(&names[..names.len().min(SHOWN)], names.len())
}

/// The first names of `count`.
fn listed(first: &[&str], count: usize) -> String {
    let more = if count > first.len() { format!(" and {} more", count - first.len()) } else { String::new() };
    first.join(", ") + &more
}

/// The reported duplicates that only other reported ones hold, down from one that something else holds.
fn grouped<'a>(new: &'a Lock, found: &[Vec<usize>], dups: &BTreeMap<&'a str, Vec<&(String, Option<String>)>>) -> BTreeSet<&'a str> {
    let (mut todo, mut below) = (Vec::new(), BTreeMap::<&str, Vec<&str>>::new());
    for (&name, keys) in dups {
        let holders = |key| new.find(name, key).iter().flat_map(|&i| &found[i]).map(|&h| new.packages[h].name.as_str()).collect();
        let holders: Vec<Vec<&str>> = keys.iter().map(|&key| holders(key)).collect();
        if holders.iter().all(|names| !names.is_empty() && names.iter().all(|n| dups.contains_key(n))) {
            for holder in holders.concat() {
                below.entry(holder).or_default().push(name);
            }
        } else {
            todo.push(name);
        }
    }
    let mut reached = BTreeSet::new();
    while let Some(holder) = todo.pop() {
        for &name in below.get(holder).into_iter().flatten() {
            if reached.insert(name) {
                todo.push(name);
            }
        }
    }
    reached
}

/// Sorts by version. [`Lock::parse`] takes only text that is one.
fn order(version: &str) -> Option<Version> {
    Version::parse(version).ok()
}

/// A source without its commit: an entry in `dependencies` has none. The commit comes after the last `#`, since a version 3
/// lockfile writes a branch's own `#` as it is.
pub(crate) fn no_commit(source: &str) -> &str {
    source.rsplit_once('#').map_or(source, |(source, _)| source)
}

/// Each version of one crate, with where it comes from if another one here has the same version: no more of the source than
/// tells them apart.
fn told_apart(keys: &[&(String, Option<String>)]) -> Vec<String> {
    fn whole(source: &str) -> &str {
        source
    }
    let cuts = [origin, no_commit, whole];
    let mut versions: HashMap<&str, usize> = HashMap::new();
    let mut sources: [HashMap<(&str, &str), usize>; 3] = Default::default();
    for (version, source) in keys {
        *versions.entry(version).or_default() += 1;
        for (seen, cut) in sources.iter_mut().zip(cuts) {
            *seen.entry((version, source.as_deref().map_or("", cut))).or_default() += 1;
        }
    }
    let told = |(version, source): &(String, Option<String>)| match source.as_deref() {
        _ if versions[version.as_str()] == 1 => version.clone(),
        None => format!("{version} of your own"),
        Some(CRATES_IO) => format!("{version} from crates.io"),
        Some(source) => {
            let mut shorter = sources.iter().zip(cuts.map(|cut| cut(source)));
            let shortest = shorter.find(|(seen, cut)| seen[&(version.as_str(), *cut)] == 1).map_or(source, |(_, cut)| cut);
            format!("{version} from {shortest}")
        }
    };
    keys.iter().map(|&key| told(key)).collect()
}

/// A version that a change replaces with the same version from elsewhere, or from another commit, which is said in full.
fn with_source((version, source): &(String, Option<String>)) -> String {
    match source.as_deref() {
        None => format!("{version} of your own"),
        Some(CRATES_IO) => format!("{version} from crates.io"),
        Some(source) => format!("{version} from {source}"),
    }
}

/// A source without its commit: moving a git dependency's `rev` isn't a new source.
pub(crate) fn origin(source: &str) -> &str {
    source.split(['?', '#']).next().unwrap_or(source)
}

/// A finding that can be reported without failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A crate that is now locked in more versions.
    Duplicate,
    /// A package from a source the old lockfile didn't use, or from a local path where the old one had the crate only from
    /// a registry or git.
    Source,
}

/// What [`compare`] found. Each entry is one line of text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// What the change did, one line for each crate: `+ a 1.0.0 (via b)` was added, `- a 1.0.0` removed, and
    /// `~ a 1.0.0 -> 1.0.1` changed. A version on both sides of the arrow says where each came from. What is in brackets says who brought it in: `direct`, or your direct dependencies.
    pub changes: Vec<String>,
    /// Findings of a [`Kind`] that the caller wanted as warnings.
    pub warnings: Vec<String>,
    /// Findings that need a person.
    pub problems: Vec<String>,
}

impl Report {
    /// A warning if `kind` is one of `warn`, else a problem.
    fn flag(&mut self, room: &mut Room, warn: &[Kind], kind: Kind, line: String) -> Result<(), Error> {
        room.push(if warn.contains(&kind) { &mut self.warnings } else { &mut self.problems }, line)
    }
}

fn checksum_changed(name: &str, version: &str) -> String {
    format!("{name} {version}: the checksum changed but the version didn't")
}

/// Why the two can't be compared, and after it each checksum that changed without its version: finding those takes no
/// dependencies, and a reader who fixes only the reason wouldn't hear of them until the next run.
pub(crate) fn with_checksums(Error(why): Error, old: &Lock, new: &Lock) -> Error {
    let both = new.crates.iter().filter_map(|(name, is)| Some((name, old.crates.get(name)?, is)));
    let changed = both.flat_map(|(name, was, is)| {
        let changed = is.iter().filter(|(key, checksum)| was.get(*key).is_some_and(|before| before != *checksum));
        changed.map(move |((version, _), _)| checksum_changed(name, version))
    });
    Room::new().join(std::iter::once(why).chain(changed), "; ").map_or_else(|full| full, Error)
}

/// What changed from `old` to `new`, and which parts need a person. What `old` already had isn't reported.
///
/// More versions of a crate in `allow_duplicate` are accepted. Findings of a kind in `warn` become warnings; a checksum
/// that changed without the version is always a problem. If `old` had no source at all, no source counts as new.
///
/// Fails if an entry in a package's `dependencies` in `new` matches no package, or several, or if the report would hold more
/// than 4 MB of text. The error for such an entry also names each checksum that changed without its version.
pub fn compare(old: &Lock, new: &Lock, allow_duplicate: &[String], warn: &[Kind]) -> Result<Report, Error> {
    let found = new.dependents().map_err(|why| with_checksums(why, old, new))?;
    let (mut report, mut room) = (Report::default(), Room::new());
    let none = Versions::new();
    let known = old.sources();
    let above = LazyCell::new(|| new.above(&found));
    let label = |name: &str, key: &(String, Option<String>), shown: &str, how: How| match new
        .find(name, key)
        .and_then(|i| how(new, &found, &above, i))
    {
        Some(how) => format!("{shown} ({how})"),
        None => shown.to_owned(),
    };
    let names: BTreeSet<&String> = old.crates.keys().chain(new.crates.keys()).collect();
    // The duplicates to report, with their versions in order.
    let mut dups = BTreeMap::new();
    for &name in &names {
        let (was, is) = (old.crates.get(name).unwrap_or(&none), new.crates.get(name).unwrap_or(&none));
        if is.len() > 1 && is.len() > was.len() && !allow_duplicate.contains(name) {
            let mut keys: Vec<&(String, Option<String>)> = is.keys().collect();
            keys.sort_by_cached_key(|(v, _)| order(v));
            dups.insert(name.as_str(), keys);
        }
    }
    let grouped = grouped(new, &found, &dups);
    for name in names {
        let (was, is) = (old.crates.get(name).unwrap_or(&none), new.crates.get(name).unwrap_or(&none));
        let mut gone: Vec<&(String, Option<String>)> = was.keys().filter(|k| !is.contains_key(*k)).collect();
        let mut came: Vec<&(String, Option<String>)> = is.keys().filter(|k| !was.contains_key(*k)).collect();
        gone.sort_by_cached_key(|(v, _)| order(v));
        came.sort_by_cached_key(|(v, _)| order(v));
        // Without the source, a version on both sides would read as if nothing changed.
        let side = |these: &[&(String, Option<String>)], others: &[&(String, Option<String>)]| {
            let others: BTreeSet<&str> = others.iter().map(|(v, _)| v.as_str()).collect();
            let shown = these.iter().map(|&key| if others.contains(key.0.as_str()) { with_source(key) } else { key.0.clone() });
            room.join(shown, ", ")
        };
        match (gone.as_slice(), came.as_slice()) {
            ([], []) => {}
            ([], came) => {
                let versions = room.join(came.iter().map(|key| label(name, key, &key.0, Lock::via)), ", ")?;
                room.push(&mut report.changes, format!("+ {name} {versions}"))?;
            }
            (gone, []) => {
                let line = format!("- {name} {}", side(gone, &[])?);
                room.push(&mut report.changes, line)?;
            }
            (gone, came) => {
                let line = format!("~ {name} {} -> {}", side(gone, came)?, side(came, gone)?);
                room.push(&mut report.changes, line)?;
            }
        }
        // Its contents are no longer what a registry or a commit vouches for, and it has no checksum that could change.
        let from: BTreeSet<&str> = was.keys().filter_map(|(_, source)| source.as_deref()).map(origin).collect();
        let had_local = was.keys().any(|(_, source)| source.is_none());
        // The first version from a local path. The others name it and not the old sources again: those can be long, and many.
        let mut first_local: Option<&str> = None;
        for ((version, source), checksum) in is {
            if let Some(before) = was.get(&(version.clone(), source.clone()))
                && before != checksum
            {
                room.push(&mut report.problems, checksum_changed(name, version))?;
            }
            if source.is_none() && !had_local && !from.is_empty() {
                let line = if let Some(first) = first_local {
                    format!("{name} {version}: comes from a local path, like {first}")
                } else {
                    first_local = Some(version);
                    let from: Vec<&str> = from.iter().map(|&source| if source == CRATES_IO { "crates.io" } else { source }).collect();
                    format!("{name} {version}: comes from a local path, and before only from {}", cut(&from))
                };
                report.flag(&mut room, warn, Kind::Source, line)?;
            }
            if let Some(source) = source.as_deref().map(origin)
                && !known.contains(source)
                && !known.is_empty()
            {
                report.flag(&mut room, warn, Kind::Source, format!("{name} {version}: comes from a new source, {source}"))?;
            }
        }
        if let Some(keys) = dups.get(name.as_str()).filter(|_| !grouped.contains(name.as_str())) {
            let versions = keys.iter().zip(told_apart(keys)).map(|(key, shown)| label(name, key, &shown, Lock::holders));
            let line = format!("{name}: now locked in {} versions, {}", keys.len(), room.join(versions, " and ")?);
            report.flag(&mut room, warn, Kind::Duplicate, line)?;
        }
    }
    if !grouped.is_empty() {
        let names: Vec<&str> = grouped.into_iter().collect();
        let line = format!("held only by the duplicates above, and also in several versions: {}", names.join(", "));
        report.flag(&mut room, warn, Kind::Duplicate, line)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn lock(packages: &[(&str, &str, &str, &str)]) -> Lock {
        let mut text = "version = 4\n".to_owned();
        for (name, version, source, checksum) in packages {
            text += &format!("[[package]]\nname = '{name}'\nversion = '{version}'\n");
            if !source.is_empty() {
                text += &format!("source = '{source}'\nchecksum = '{checksum}'\n");
            }
        }
        Lock::parse(&text).unwrap()
    }

    fn problems(old: &Lock, new: &Lock) -> Vec<String> {
        compare(old, new, &[], &[]).unwrap().problems
    }

    #[test]
    fn ordinary_changes_are_listed_and_pass() {
        let old = lock(&[("app", "0.1.0", "", ""), ("a", "1.0.0", REGISTRY, "x"), ("b", "1.0.0", REGISTRY, "y")]);
        let new = lock(&[("app", "0.2.0", "", ""), ("a", "1.0.1", REGISTRY, "z"), ("c", "1.0.0", REGISTRY, "w")]);
        let report = compare(&old, &new, &[], &[]).unwrap();
        assert_eq!(report.changes, ["~ a 1.0.0 -> 1.0.1", "~ app 0.1.0 -> 0.2.0", "- b 1.0.0", "+ c 1.0.0"]);
        assert_eq!(report.problems, [""; 0]);
        assert_eq!(compare(&old, &old, &[], &[]).unwrap(), Report::default());
    }

    #[test]
    fn deeply_nested_text_does_not_end_the_process() {
        let many = |key: &str| vec![key; 79].join(".");
        let arrays = format!("{}{}", "[".repeat(79), "]".repeat(79));
        let tables = format!("{}1{}", format!("{{{} = ", many("a")).repeat(79), "}".repeat(79));
        let judge = |text: String| {
            // A thread's usual size. An overflow would end the whole test process.
            let parse = move || Lock::parse(&text).map(|_| ()).map_err(|e| e.to_string());
            std::thread::Builder::new().stack_size(2 << 20).spawn(parse).unwrap().join().unwrap()
        };
        assert!(judge(format!("version = 4\nx = {tables}\n")).unwrap_err().starts_with("the lockfile holds an inline table"));
        // As deep as the parser lets it get without one.
        assert_eq!(judge(format!("version = 4\n[[{}]]\n{} = {arrays}\n", many("a"), many("b"))), Ok(()));
        assert!(judge(format!("version = 4\nx = {}", "[".repeat(100_000))).unwrap_err().contains("recursion"));
    }

    #[test]
    fn a_brace_in_a_string_or_comment_is_no_inline_table() {
        let git = "git+https://github.com/o/r?branch=a{b}#0123456789abcdef0123456789abcdef01234567";
        let text = format!(
            "version = 3 # {{\n[[package]]\nname = 'a{{'\nversion = \"1.0.0\"\nsource = \"{git}\"\nchecksum = '''x{{\"'''\n\n\
             [[package]]\nname = \"b\\\"{{\"\nversion = \"1.0.0\"\n"
        );
        let lock = Lock::parse(&text).unwrap();
        assert_eq!(compare(&Lock::parse("version = 3\n").unwrap(), &lock, &[], &[]).unwrap().changes, ["+ a{ 1.0.0", "+ b\"{ 1.0.0"]);
        for text in ["x = {}", "x = \"\"\ny = {", "x = ''\ny = {", "x = \"a\ny = {", "x = \"a\" {", "x = '''a''''{", "x = \"\\\\\" {"] {
            assert!(has_inline_table(text), "{text}");
        }
    }

    #[test]
    fn a_name_or_version_is_refused_over_128_bytes() {
        let parse = |name: &str, version: &str| {
            Lock::parse(&format!("version = 4\n[[package]]\nname = '{name}'\nversion = '{version}'\n")).map_err(|e| e.to_string())
        };
        assert!(parse(&"a".repeat(128), &format!("1.0.0+{}", "1".repeat(122))).is_ok());
        let quoted = format!("{:?}...", "é".repeat(20));
        let long = "é".repeat(50_000);
        assert_eq!(parse(&long, "1.0.0").unwrap_err(), format!("a package's name has 100000 bytes, more than 128: {quoted}"));
        assert_eq!(parse("a", &long).unwrap_err(), format!("a package's version has 100000 bytes, more than 128: {quoted}"));
    }

    #[test]
    fn an_answer_over_4_mb_is_refused() {
        // Each version of `x` repeats three long names.
        let holders = ["a", "b", "c"].map(|n| n.repeat(128));
        let text = |versions: usize| {
            let deps: Vec<String> = (0..versions).map(|v| format!("x {v}.0.0")).collect();
            let package = |name: &str, version: &str, rest: &str| format!("[[package]]\nname = '{name}'\nversion = '{version}'\n{rest}\n");
            let mut text = format!("version = 4\n{}", package("app", "1.0.0", &format!("dependencies = {holders:?}")));
            for name in &holders {
                text += &package(name, "1.0.0", &format!("source = 'r'\ndependencies = {deps:?}"));
            }
            (0..versions).for_each(|v| text += &package("x", &format!("{v}.0.0"), "source = 'r'"));
            text
        };
        let size = |versions: usize| {
            let report = compare(&Lock::parse("version = 4").unwrap(), &Lock::parse(&text(versions)).unwrap(), &[], &[]);
            report.map(|r| r.changes.iter().chain(&r.problems).map(String::len).sum::<usize>())
        };
        let few = size(1000).unwrap();
        assert!((500_000..MOST).contains(&few), "{few}");
        let error = size(10_000).unwrap_err().to_string();
        assert_eq!(error, "the answer has more than 4000000 bytes of text");
    }

    #[test]
    fn text_that_does_not_fit_is_not_built() {
        let mut room = Room::new();
        assert_eq!(room.join(["a", "b"].map(str::to_owned), ", ").unwrap(), "a, b");
        // It has no end, so this returns only if the size is checked on the way.
        let mut made = 0;
        let endless = std::iter::repeat_with(|| {
            made += 1;
            "x".repeat(1000)
        });
        assert!(room.join(endless, "").is_err());
        assert_eq!(made, MOST / 1000 + 1);
        let mut lines = Vec::new();
        room.push(&mut lines, "x".repeat(MOST)).unwrap();
        room.push(&mut lines, String::new()).unwrap();
        assert!(room.push(&mut lines, "x".into()).is_err());
        assert_eq!(lines.len(), 2, "exactly as much as fits");
    }

    #[test]
    fn a_long_old_source_is_said_once_for_many_local_versions() {
        let sources = ["a", "b", "c", "d"].map(|n| format!("git+https://x/{}", n.repeat(5000)));
        let old: Vec<_> = sources.iter().map(|source| ("a", "1.0.0", source.as_str(), "x")).collect();
        let versions: Vec<String> = (0..200).map(|v| format!("{v}.0.0")).collect();
        let new: Vec<_> = versions.iter().map(|version| ("a", version.as_str(), "", "")).collect();
        let (old, new) = (lock(&old), lock(&new));
        for warn in [&[][..], &[Kind::Source]] {
            let report = warned(&old, &new, warn);
            let lines: Vec<&String> = report.problems.iter().chain(&report.warnings).filter(|l| l.contains("from a local path")).collect();
            assert_eq!(lines.len(), 200, "each version has its line");
            assert_eq!(*lines[0], format!("a 0.0.0: comes from a local path, and before only from {} and 1 more", sources[..3].join(", ")));
            assert_eq!(lines[1], "a 1.0.0: comes from a local path, like 0.0.0");
            // The four sources are once in the changes, and three of them once more here.
            let built: usize = report.changes.iter().chain(&report.problems).chain(&report.warnings).map(String::len).sum();
            assert!((35_000..60_000).contains(&built), "{built}");
        }
    }

    #[test]
    fn a_package_without_a_name_or_a_version_or_listed_twice_is_refused() {
        let parse = |packages: &[(&str, &str, &str)]| {
            let block =
                |(name, version, more): &(&str, &str, &str)| format!("[[package]]\nname = '{name}'\nversion = '{version}'\n{more}\n");
            Lock::parse(&format!("version = 4\n{}", packages.iter().map(block).collect::<String>())).map(|_| ()).map_err(|e| e.to_string())
        };
        assert_eq!(parse(&[("", "1.0.0", "")]).unwrap_err(), "a package of version \"1.0.0\" has no name");
        for version in
            ["", "not-a-version", "1", "1.0", "1.0.0.0", "01.0.0", "v1.0.0", " 1.0.0", "1.0.0-", "1.0.0-01", "99999999999999999999.0.0"]
        {
            let error = parse(&[("b", "1.0.0", ""), ("a", version, "")]).unwrap_err();
            assert!(error.starts_with(&format!("the version of package \"a\" isn't one: {version:?}: ")), "{error}");
        }
        let git = |rest: &str| format!("source = 'git+https://github.com/o/a{rest}'");
        assert_eq!(parse(&[("a", "1.0.0", ""), ("a", "1.0.0", "checksum = 'x'")]).unwrap_err(), "package \"a\" 1.0.0 is listed twice");
        assert_eq!(
            parse(&[("a", "1.0.0", &git("#1")), ("a", "1.0.0", &git("#1"))]).unwrap_err(),
            "package \"a\" 1.0.0 from git+https://github.com/o/a#1 is listed twice"
        );
        assert_eq!(parse(&[("a", "1.0.0", ""), ("a", "1.0.0", &git("#1")), ("a", "1.0.0", &git("?tag=x#1")), ("a", "1.0.1", "")]), Ok(()));
    }

    #[test]
    fn what_cargo_reads_from_an_older_format_is_refused() {
        let package = |table: &str| format!("{table}\nname = 'a'\nversion = '1.0.0'\nsource = '{REGISTRY}'\n");
        let error =
            |more: &str| Lock::parse(&format!("version = 4\n{}{more}", package("[[package]]"))).map(|_| ()).map_err(|e| e.to_string());
        assert_eq!(
            error(&package("[root]")).unwrap_err(),
            "the lockfile holds a [root] package, which cargo doesn't write in version 3 or 4"
        );
        let reason = "[metadata] holds \"checksum a 1.0.0 (x)\", which makes cargo ignore every checksum in the lockfile";
        assert_eq!(error("[metadata]\n'checksum a 1.0.0 (x)' = 'y'\n").unwrap_err(), reason);
        assert_eq!(error("[metadata]\nchecksum = 'y'\n[[patch.unused]]\nname = 'b'\nversion = '1.0.0'\n"), Ok(()), "cargo keeps these");
    }

    #[test]
    fn a_checksum_that_changes_alone_is_a_problem() {
        let (old, new) = (lock(&[("a", "1.0.0", REGISTRY, "x")]), lock(&[("a", "1.0.0", REGISTRY, "y")]));
        assert_eq!(problems(&old, &new), ["a 1.0.0: the checksum changed but the version didn't"]);
    }

    fn warned(old: &Lock, new: &Lock, warn: &[Kind]) -> Report {
        compare(old, new, &[], warn).unwrap()
    }

    #[test]
    fn a_warned_kind_moves_from_problems_to_warnings_and_the_other_stays() {
        let old = lock(&[("a", "1.0.0", REGISTRY, "x"), ("b", "1.0.0", "git+https://github.com/o/b#1", "y")]);
        let new =
            lock(&[("a", "1.0.0", REGISTRY, "x"), ("a", "2.0.0", REGISTRY, "z"), ("b", "1.0.0", "git+https://github.com/fork/b#1", "y")]);
        let dup = "a: now locked in 2 versions, 1.0.0 and 2.0.0";
        let src = "b 1.0.0: comes from a new source, git+https://github.com/fork/b";
        let both = warned(&old, &new, &[]);
        assert_eq!(both.problems, [dup, src]);
        assert_eq!(both.warnings, [""; 0]);
        let d = warned(&old, &new, &[Kind::Duplicate]);
        assert_eq!((d.warnings, d.problems), (vec![dup.to_owned()], vec![src.to_owned()]));
        let s = warned(&old, &new, &[Kind::Source]);
        assert_eq!((s.warnings, s.problems), (vec![src.to_owned()], vec![dup.to_owned()]));
        let all = warned(&old, &new, &[Kind::Duplicate, Kind::Source]);
        assert_eq!((all.warnings, all.problems), (vec![dup.to_owned(), src.to_owned()], vec![]));
    }

    #[test]
    fn a_checksum_change_stays_a_problem_with_every_kind_warned() {
        let (old, new) = (lock(&[("a", "1.0.0", REGISTRY, "x")]), lock(&[("a", "1.0.0", REGISTRY, "y")]));
        let report = warned(&old, &new, &[Kind::Duplicate, Kind::Source]);
        assert_eq!(report.problems, ["a 1.0.0: the checksum changed but the version didn't"]);
        assert_eq!(report.warnings, [""; 0]);
    }

    #[test]
    fn allowing_a_duplicate_silences_it_even_when_warned() {
        let one = lock(&[("a", "1.0.0", REGISTRY, "x")]);
        let two = lock(&[("a", "1.0.0", REGISTRY, "x"), ("a", "2.0.0", REGISTRY, "y")]);
        let report = compare(&one, &two, &["a".into()], &[Kind::Duplicate]).unwrap();
        assert_eq!((report.warnings, report.problems), (vec![], vec![]));
    }

    #[test]
    fn only_a_new_duplicate_is_a_problem() {
        let one = lock(&[("a", "1.0.0", REGISTRY, "x")]);
        let two = lock(&[("a", "1.0.0", REGISTRY, "x"), ("a", "2.0.0", REGISTRY, "y")]);
        assert_eq!(problems(&one, &two), ["a: now locked in 2 versions, 1.0.0 and 2.0.0"]);
        assert_eq!(problems(&two, &two), [""; 0]);
        assert_eq!(problems(&two, &one), [""; 0]);
        assert_eq!(compare(&one, &two, &["a".into()], &[]).unwrap().problems, [""; 0]);
    }

    #[test]
    fn a_new_source_is_a_problem_and_a_new_rev_is_not() {
        let at = |source: &str| lock(&[("a", "1.0.0", REGISTRY, "x"), ("b", "1.0.0", source, "y")]);
        let (one, two) = (at("git+https://github.com/o/b?rev=1#1"), at("git+https://github.com/o/b?rev=2#2"));
        assert_eq!(problems(&one, &two), [""; 0]);
        let moved = at("git+https://github.com/fork/b?rev=1#1");
        assert_eq!(problems(&one, &moved), ["b 1.0.0: comes from a new source, git+https://github.com/fork/b"]);
    }

    #[test]
    fn a_published_crate_that_becomes_a_local_path_is_a_problem() {
        let old = lock(&[("app", "0.1.0", "", ""), ("a", "1.0.0", REGISTRY, "x")]);
        let same = lock(&[("app", "0.1.0", "", ""), ("a", "1.0.0", "", "")]);
        let report = compare(&old, &same, &[], &[]).unwrap();
        assert_eq!(report.changes, ["~ a 1.0.0 from crates.io -> 1.0.0 of your own"]);
        assert_eq!(report.problems, ["a 1.0.0: comes from a local path, and before only from crates.io"]);
        let warned = warned(&old, &same, &[Kind::Source]);
        assert_eq!((warned.warnings, warned.problems), (report.problems, vec![]));
        // Another version at the same time hides nothing.
        let newer = lock(&[("app", "0.1.0", "", ""), ("a", "1.0.1", "", "")]);
        assert_eq!(problems(&old, &newer), ["a 1.0.1: comes from a local path, and before only from crates.io"]);
        let git = lock(&[("a", "1.0.0", "git+https://github.com/o/a?rev=1#1", "x")]);
        assert_eq!(problems(&git, &same), ["a 1.0.0: comes from a local path, and before only from git+https://github.com/o/a"]);
        // Accepting the second version doesn't accept where it comes from.
        let both = lock(&[("app", "0.1.0", "", ""), ("a", "1.0.0", REGISTRY, "x"), ("a", "1.0.0", "", "")]);
        let allowed = compare(&old, &both, &["a".into()], &[]).unwrap().problems;
        assert_eq!(allowed, ["a 1.0.0: comes from a local path, and before only from crates.io"]);
        // One that was there before, a crate of our own that is new, and the way back to a source in use.
        assert_eq!(problems(&both, &newer), [""; 0]);
        assert_eq!(problems(&same, &newer), [""; 0]);
        assert_eq!(problems(&lock(&[("b", "1.0.0", REGISTRY, "x")]), &same), [""; 0]);
        let old = lock(&[("a", "1.0.0", "", ""), ("b", "1.0.0", REGISTRY, "x")]);
        let back = lock(&[("a", "1.0.0", REGISTRY, "x"), ("b", "1.0.0", REGISTRY, "x")]);
        let report = compare(&old, &back, &[], &[]).unwrap();
        assert_eq!(report.changes, ["~ a 1.0.0 of your own -> 1.0.0 from crates.io"]);
        assert_eq!(report.problems, [""; 0]);
    }

    #[test]
    fn a_version_on_both_sides_says_where_each_came_from() {
        let changes = |old: &[&str], new: &[(&str, &str)]| {
            let old: Vec<Entry> = old.iter().map(|source| p("a", "1.0.0", source, &[])).collect();
            let new: Vec<Entry> = new.iter().map(|(version, source)| p("a", version, source, &[])).collect();
            compare(&graph(&old), &graph(&new), &[], &[]).unwrap().changes
        };
        let git = |rest: &str| format!("git+https://github.com/o/a{rest}");
        let [one, two] = [git("?branch=main#0123abc"), git("?branch=main#4567def")];
        assert_eq!(changes(&[&one], &[("1.0.0", &two)]), [format!("~ a 1.0.0 from {one} -> 1.0.0 from {two}")]);
        let [one, two] = [git("?tag=v1#0123abc"), git("?tag=v2#4567def")];
        assert_eq!(changes(&[&one], &[("1.0.0", &two)]), [format!("~ a 1.0.0 from {one} -> 1.0.0 from {two}")]);
        assert_eq!(changes(&[&one], &[("1.0.1", &two)]), ["~ a 1.0.0 -> 1.0.1"], "the versions tell");
        assert_eq!(changes(&[&one], &[("1.0.0", &two), ("1.0.1", &two)]), [format!("~ a 1.0.0 from {one} -> 1.0.0 from {two}, 1.0.1")]);
        // A copy that stays isn't part of the change.
        assert_eq!(
            changes(&[REGISTRY, &one], &[("1.0.0", REGISTRY), ("1.0.0", &two)]),
            [format!("~ a 1.0.0 from {one} -> 1.0.0 from {two}")]
        );
    }

    /// A package with its dependency entries; no source means one of our own crates.
    type Entry = (String, String, String, Vec<String>);

    fn p(name: &str, version: &str, source: &str, deps: &[&str]) -> Entry {
        (name.into(), version.into(), source.into(), deps.iter().map(|d| (*d).to_owned()).collect())
    }

    fn graph(packages: &[Entry]) -> Lock {
        let mut text = "version = 4\n".to_owned();
        for (name, version, source, deps) in packages {
            text += &format!("[[package]]\nname = '{name}'\nversion = '{version}'\ndependencies = {deps:?}\n");
            if !source.is_empty() {
                text += &format!("source = '{source}'\nchecksum = 'x'\n");
            }
        }
        Lock::parse(&text).unwrap()
    }

    /// The lines for a workspace of `app`, which had no dependencies, and now has `packages`.
    fn added(packages: &[Entry]) -> Vec<String> {
        compare(&graph(&[p("app", "0.1.0", "", &[])]), &graph(packages), &[], &[]).unwrap().changes
    }

    #[test]
    fn a_dependency_of_our_own_crate_is_direct() {
        let new = [p("app", "0.1.0", "", &["a"]), p("a", "1.0.0", REGISTRY, &[])];
        assert_eq!(added(&new), ["+ a 1.0.0 (direct)"]);
    }

    #[test]
    fn a_crate_is_via_the_direct_dependency_it_hangs_from() {
        let new = [
            p("app", "0.1.0", "", &["a"]),
            p("a", "1.0.0", REGISTRY, &["b"]),
            p("b", "1.0.0", REGISTRY, &["c"]),
            p("c", "1.0.0", REGISTRY, &[]),
        ];
        assert_eq!(added(&new), ["+ a 1.0.0 (direct)", "+ b 1.0.0 (via a)", "+ c 1.0.0 (via a)"]);
    }

    #[test]
    fn several_direct_dependencies_are_sorted_and_named_once() {
        let new = [
            p("app", "0.1.0", "", &["z", "a"]),
            p("z", "1.0.0", REGISTRY, &["c"]),
            p("a", "1.0.0", REGISTRY, &["b", "c"]),
            p("b", "1.0.0", REGISTRY, &["c"]),
            p("c", "1.0.0", REGISTRY, &[]),
        ];
        assert_eq!(added(&new)[2], "+ c 1.0.0 (via a, z)");
    }

    #[test]
    fn a_direct_dependency_in_two_versions_is_named_once() {
        let new = [
            p("app", "0.1.0", "", &["a 1.0.0", "a 2.0.0"]),
            p("a", "1.0.0", REGISTRY, &["c"]),
            p("a", "2.0.0", REGISTRY, &["c"]),
            p("c", "1.0.0", REGISTRY, &[]),
        ];
        assert_eq!(added(&new).last().unwrap(), "+ c 1.0.0 (via a)");
    }

    #[test]
    fn a_direct_dependency_above_another_or_above_our_own_crate_is_named() {
        let above = [
            p("app", "0.1.0", "", &["a", "z"]),
            p("z", "1.0.0", REGISTRY, &["a"]),
            p("a", "1.0.0", REGISTRY, &["c"]),
            p("c", "1.0.0", REGISTRY, &[]),
        ];
        assert_eq!(added(&above)[1], "+ c 1.0.0 (via a, z)");
        let patched = [
            p("app", "0.1.0", "", &["z"]),
            p("z", "1.0.0", REGISTRY, &["foo"]),
            p("foo", "1.0.0", "", &["b"]),
            p("b", "1.0.0", REGISTRY, &["c"]),
            p("c", "1.0.0", REGISTRY, &[]),
        ];
        assert_eq!(added(&patched)[1], "+ c 1.0.0 (via b, z)");
    }

    #[test]
    fn more_than_three_direct_dependencies_are_counted() {
        let names = ["a", "b", "c", "d", "e"];
        let via = |n: usize| {
            let mut new = vec![p("app", "0.1.0", "", &names[..n]), p("x", "1.0.0", REGISTRY, &[])];
            new.extend(names[..n].iter().map(|name| p(name, "1.0.0", REGISTRY, &["x"])));
            added(&new).pop().unwrap()
        };
        assert_eq!(via(3), "+ x 1.0.0 (via a, b, c)");
        assert_eq!(via(4), "+ x 1.0.0 (via a, b, c and 1 more)");
        assert_eq!(via(5), "+ x 1.0.0 (via a, b, c and 2 more)");
    }

    #[test]
    fn each_version_on_a_line_is_annotated_on_its_own() {
        let new = [
            p("app", "0.1.0", "", &["a", "x 2.0.0"]),
            p("a", "1.0.0", REGISTRY, &["x 1.0.0"]),
            p("x", "1.0.0", REGISTRY, &[]),
            p("x", "2.0.0", REGISTRY, &[]),
        ];
        assert_eq!(added(&new)[1], "+ x 1.0.0 (via a), 2.0.0 (direct)");
    }

    #[test]
    fn our_own_crates_and_crates_nothing_reaches_have_no_annotation() {
        let new = [
            p("app", "0.1.0", "", &["lib"]),
            p("lib", "0.1.0", "", &["a"]),
            p("a", "1.0.0", REGISTRY, &["b"]),
            p("b", "1.0.0", REGISTRY, &[]),
            p("orphan", "1.0.0", REGISTRY, &[]),
        ];
        assert_eq!(added(&new), ["+ a 1.0.0 (direct)", "+ b 1.0.0 (via a)", "+ lib 0.1.0", "+ orphan 1.0.0"]);
    }

    #[test]
    fn an_entry_is_a_name_a_version_or_a_version_and_a_source_without_its_commit() {
        let git = "git+https://github.com/o/g?rev=1";
        let new = [
            p("app", "0.1.0", "", &["a", "b 2.0.0", &format!("g 1.0.0 ({git})")]),
            p("a", "1.0.0", REGISTRY, &["b 1.0.0", &format!("g 1.0.0 ({REGISTRY})")]),
            p("b", "1.0.0", REGISTRY, &[]),
            p("b", "2.0.0", REGISTRY, &[]),
            p("g", "1.0.0", REGISTRY, &[]),
            p("g", "1.0.0", &format!("{git}#abc"), &[]),
        ];
        let lines = added(&new);
        assert_eq!(lines[1], "+ b 1.0.0 (via a), 2.0.0 (direct)");
        assert_eq!(lines[2], "+ g 1.0.0 (direct), 1.0.0 (via a)");
    }

    #[test]
    fn a_branch_may_hold_a_hash_that_a_version_3_lockfile_does_not_escape() {
        let git = |branch: &str| format!("git+https://github.com/o/g?branch={branch}");
        let [a, b] = ["we#ird+a", "we#ird+b"].map(git);
        let new = [
            p("app", "0.1.0", "", &["m", &format!("g 1.0.0 ({a})")]),
            p("m", "1.0.0", REGISTRY, &[&format!("g 1.0.0 ({b})")]),
            p("g", "1.0.0", &format!("{a}#abc"), &[]),
            p("g", "1.0.0", &format!("{b}#abc"), &[]),
        ];
        assert_eq!(added(&new)[0], "+ g 1.0.0 (direct), 1.0.0 (via m)");
        assert_eq!(duplicates(&new), [format!("g: now locked in 2 versions, 1.0.0 from {a} (direct) and 1.0.0 from {b} (via m)")]);
    }

    #[test]
    fn copies_of_one_version_are_named_by_as_much_of_their_source_as_tells_them_apart() {
        let git = |rest: &str| format!("git+https://github.com/o/x{rest}");
        let line = |sources: &[&str]| {
            let copies: Vec<Entry> = sources.iter().map(|source| p("x", "1.0.0", source, &[])).collect();
            let [line] = &duplicates(&[copies, vec![p("x", "2.0.0", REGISTRY, &[])]].concat())[..] else { panic!() };
            line.strip_prefix("x: now locked in ").unwrap().to_owned()
        };
        assert_eq!(line(&["", REGISTRY]), "3 versions, 1.0.0 of your own and 1.0.0 from crates.io and 2.0.0");
        assert_eq!(
            line(&["registry+https://r.example/i", &git("?rev=1#1")]),
            format!("3 versions, 1.0.0 from {} and 1.0.0 from registry+https://r.example/i and 2.0.0", git(""))
        );
        assert_eq!(
            line(&[&git("?rev=1#1"), &git("?rev=2#2")]),
            format!("3 versions, 1.0.0 from {} and 1.0.0 from {} and 2.0.0", git("?rev=1"), git("?rev=2"))
        );
        assert_eq!(line(&[&git("#1"), &git("#2")]), format!("3 versions, 1.0.0 from {} and 1.0.0 from {} and 2.0.0", git("#1"), git("#2")));
    }

    /// Walking up from each package on its own took 11 s for as many in a release build, and nextest stops a test after 30 s.
    #[test]
    fn many_new_packages_in_a_wide_graph_take_no_square_of_time() {
        const PACKAGES: usize = 40_000;
        let mut text = "version = 4\n[[package]]\nname = 'app'\nversion = '0.1.0'\ndependencies = ['p0', 'p1', 'p2', 'p3']\n".to_owned();
        for i in 0..PACKAGES {
            let needs: Vec<String> = (1..=8).map(|n| i + n * (PACKAGES / 80)).filter(|&j| j < PACKAGES).map(|j| format!("p{j}")).collect();
            let next = (i + 1 < PACKAGES).then(|| format!("p{}", i + 1));
            let needs: Vec<String> = needs.into_iter().chain(next).collect();
            text += &format!("[[package]]\nname = 'p{i}'\nversion = '1.0.0'\nsource = '{REGISTRY}'\ndependencies = {needs:?}\n");
        }
        let changes = compare(&graph(&[]), &Lock::parse(&text).unwrap(), &[], &[]).unwrap().changes;
        assert_eq!(changes.len(), PACKAGES + 1);
        assert!(changes.contains(&"+ p39999 1.0.0 (via p0, p1, p2 and 1 more)".to_owned()));
    }

    #[test]
    fn a_source_may_end_in_a_parenthesis() {
        let git = "git+https://github.com/o/g?branch=fix(x)";
        let new = [
            p("app", "0.1.0", "", &[&format!("g 1.0.0 ({git})")]),
            p("g", "1.0.0", REGISTRY, &[]),
            p("g", "1.0.0", &format!("{git}#abc"), &[]),
        ];
        assert_eq!(added(&new), ["+ g 1.0.0 (direct), 1.0.0"]);
    }

    #[test]
    fn an_entry_without_a_source_is_our_own_crate_when_a_published_one_has_the_same_version() {
        let new = [
            p("app", "0.1.0", "", &["foo 1.0.0"]),
            p("foo", "1.0.0", "", &[]),
            p("foo", "1.0.0", REGISTRY, &[]),
            p("a", "1.0.0", REGISTRY, &[&format!("foo 1.0.0 ({REGISTRY})")]),
        ];
        assert_eq!(added(&new), ["+ a 1.0.0", "+ foo 1.0.0, 1.0.0"], "neither is direct");
    }

    #[test]
    fn an_entry_that_matches_nothing_or_several_packages_is_refused() {
        let refused = |entry: &str| {
            let new = [p("app", "0.1.0", "", &[entry]), p("b", "1.0.0", REGISTRY, &[]), p("b", "2.0.0", REGISTRY, &[])];
            compare(&graph(&[]), &graph(&new), &[], &[]).unwrap_err().to_string()
        };
        assert_eq!(refused("zz"), "\"zz\", a dependency of app 0.1.0, matches 0 packages");
        assert_eq!(refused("b 3.0.0"), "\"b 3.0.0\", a dependency of app 0.1.0, matches 0 packages");
        assert_eq!(refused("b"), "\"b\", a dependency of app 0.1.0, matches 2 packages");
    }

    #[test]
    fn an_entry_that_cannot_be_resolved_hides_no_changed_checksum() {
        let old = lock(&[("a", "1.0.0", REGISTRY, "x"), ("b", "1.0.0", REGISTRY, "x"), ("c", "1.0.0", REGISTRY, "x")]);
        let new = |entry: &str| {
            let package = |name: &str, version: &str, checksum: &str| {
                format!("[[package]]\nname = '{name}'\nversion = '{version}'\nsource = '{REGISTRY}'\nchecksum = '{checksum}'\n")
            };
            let app = format!("version = 4\n[[package]]\nname = 'app'\nversion = '0.1.0'\ndependencies = ['{entry}']\n");
            // `b` only gains a version, whose checksum is no change.
            let rest = [("a", "1.0.0", "y"), ("b", "1.0.0", "x"), ("b", "2.0.0", "y"), ("c", "1.0.0", "y")];
            Lock::parse(&(app + &rest.map(|(name, version, checksum)| package(name, version, checksum)).concat())).unwrap()
        };
        let checksums = "a 1.0.0: the checksum changed but the version didn't; c 1.0.0: the checksum changed but the version didn't";
        for (entry, n) in [("b", 2), ("zz", 0)] {
            let error = compare(&old, &new(entry), &[], &[]).unwrap_err().to_string();
            assert_eq!(error, format!("\"{entry}\", a dependency of app 0.1.0, matches {n} packages; {checksums}"));
        }
    }

    #[test]
    fn an_entry_whose_third_part_is_not_in_parentheses_matches_nothing() {
        let new = [p("app", "0.1.0", "", &["a 1.0.0 x"]), p("a", "1.0.0", REGISTRY, &[])];
        let err = compare(&graph(&[]), &graph(&new), &[], &[]).unwrap_err().to_string();
        assert_eq!(err, "\"a 1.0.0 x\", a dependency of app 0.1.0, matches 0 packages");
    }

    #[test]
    fn a_cycle_ends() {
        let new = [p("app", "0.1.0", "", &["a"]), p("a", "1.0.0", REGISTRY, &["b"]), p("b", "1.0.0", REGISTRY, &["a"])];
        assert_eq!(added(&new), ["+ a 1.0.0 (direct)", "+ b 1.0.0 (via a)"]);
    }

    /// The problems for a workspace of `app` that now has `packages`, where it had none.
    fn duplicates(packages: &[Entry]) -> Vec<String> {
        compare(&graph(&[p("app", "0.1.0", "", &[])]), &graph(packages), &[], &[]).unwrap().problems
    }

    #[test]
    fn a_duplicate_says_who_holds_each_version() {
        let new = [
            p("app", "0.1.0", "", &["top", "x 2.0.0"]),
            p("top", "1.0.0", REGISTRY, &["mid"]),
            p("mid", "1.0.0", REGISTRY, &["x 1.0.0"]),
            p("x", "1.0.0", REGISTRY, &[]),
            p("x", "2.0.0", REGISTRY, &[]),
        ];
        let line = "x: now locked in 2 versions, 1.0.0 (needed by mid, via top) and 2.0.0 (direct)";
        assert_eq!(duplicates(&new), [line]);
        // The same crates above and below: only `via`.
        let new = [
            p("app", "0.1.0", "", &["top", "x 2.0.0"]),
            p("top", "1.0.0", REGISTRY, &["x 1.0.0"]),
            p("x", "1.0.0", REGISTRY, &[]),
            p("x", "2.0.0", REGISTRY, &[]),
        ];
        assert_eq!(duplicates(&new), ["x: now locked in 2 versions, 1.0.0 (via top) and 2.0.0 (direct)"]);
    }

    #[test]
    fn both_lists_are_sorted_and_cut_after_three() {
        let mut new = vec![
            p("app", "0.1.0", "", &["t4", "t3", "t2", "t1", "x 2.0.0"]),
            p("x", "1.0.0", REGISTRY, &[]),
            p("x", "2.0.0", REGISTRY, &[]),
        ];
        for i in (1..=4).rev() {
            new.push(p(&format!("t{i}"), "1.0.0", REGISTRY, &[&format!("m{i}")]));
            new.push(p(&format!("m{i}"), "1.0.0", REGISTRY, &["x 1.0.0"]));
        }
        let line = "x: now locked in 2 versions, 1.0.0 (needed by m1, m2, m3 and 1 more, via t1, t2, t3 and 1 more) and 2.0.0 (direct)";
        assert_eq!(duplicates(&new), [line]);
    }

    #[test]
    fn our_own_crate_a_crate_nothing_reaches_and_two_sources_have_no_holders() {
        let git = "git+https://github.com/o/x";
        let new = [p("app", "0.1.0", "", &["x 2.0.0"]), p("x", "1.0.0", "", &[]), p("x", "2.0.0", REGISTRY, &[])];
        assert_eq!(duplicates(&new), ["x: now locked in 2 versions, 1.0.0 and 2.0.0 (direct)"]);
        let new = [
            p("app", "0.1.0", "", &["x 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"]),
            p("x", "1.0.0", REGISTRY, &[]),
            p("x", "1.0.0", &format!("{git}#1"), &[]),
        ];
        assert_eq!(
            duplicates(&new),
            ["x: now locked in 2 versions, 1.0.0 from git+https://github.com/o/x and 1.0.0 from crates.io (direct)"]
        );
    }

    #[test]
    fn a_holder_with_several_versions_is_named_with_its_version() {
        let new = [
            p("app", "0.1.0", "", &["u", "t", "x 2.0.0"]),
            p("t", "1.0.0", REGISTRY, &["m 0.9.0"]),
            p(
                "u",
                "1.0.0",
                REGISTRY,
                &["m 0.10.0 (registry+https://github.com/rust-lang/crates.io-index)", "m 0.10.0 (git+https://github.com/o/m)"],
            ),
            p("m", "0.10.0", REGISTRY, &["x 1.0.0"]),
            p("m", "0.10.0", "git+https://github.com/o/m#1", &["x 1.0.0"]),
            p("m", "0.9.0", REGISTRY, &["x 1.0.0"]),
            p("x", "1.0.0", REGISTRY, &[]),
            p("x", "2.0.0", REGISTRY, &[]),
        ];
        let lines = [
            "m: now locked in 3 versions, 0.9.0 (via t) and 0.10.0 from git+https://github.com/o/m (via u) and 0.10.0 from crates.io (via u)",
            "x: now locked in 2 versions, 1.0.0 (needed by m 0.9.0, m 0.10.0, via t, u) and 2.0.0 (direct)",
        ];
        assert_eq!(duplicates(&new), lines);
    }

    #[test]
    fn a_warned_duplicate_has_the_same_text() {
        let new = [
            p("app", "0.1.0", "", &["top"]),
            p("top", "1.0.0", REGISTRY, &["x 1.0.0"]),
            p("x", "1.0.0", REGISTRY, &[]),
            p("x", "2.0.0", REGISTRY, &[]),
        ];
        let report = compare(&graph(&[]), &graph(&new), &[], &[Kind::Duplicate]).unwrap();
        assert_eq!(report.warnings, ["x: now locked in 2 versions, 1.0.0 (via top) and 2.0.0"]);
    }

    const GROUP: &str = "held only by the duplicates above, and also in several versions";

    /// Two versions of a crate, each with its own dependency entries.
    fn two(name: &str, one: &[&str], two: &[&str]) -> Vec<Entry> {
        vec![p(name, "1.0.0", REGISTRY, one), p(name, "2.0.0", REGISTRY, two)]
    }

    /// The problems up to their first colon, and the whole closing line.
    fn heads(lines: &[String]) -> Vec<&str> {
        lines.iter().map(|l| l.split_once(": ").filter(|_| !l.starts_with(GROUP)).map_or(l.as_str(), |(head, _)| head)).collect()
    }

    #[test]
    fn a_duplicate_held_only_by_duplicates_loses_its_line_and_is_named_at_the_end() {
        let new = [
            vec![p("app", "0.1.0", "", &["r 1.0.0", "r 2.0.0"])],
            two("r", &["c 1.0.0"], &["c 2.0.0"]),
            two("c", &["g 1.0.0"], &["g 2.0.0"]),
            two("g", &[], &[]),
        ]
        .concat();
        let lines = duplicates(&new);
        assert_eq!(lines[0], "r: now locked in 2 versions, 1.0.0 (direct) and 2.0.0 (direct)");
        assert_eq!(lines[1..], [format!("{GROUP}: c, g")]);
    }

    #[test]
    fn a_crate_held_by_two_duplicates_is_grouped_and_one_name_reads_the_same() {
        let new = [
            vec![p("app", "0.1.0", "", &["r 1.0.0", "r 2.0.0", "q 1.0.0", "q 2.0.0"])],
            two("r", &["c 1.0.0"], &["c 2.0.0"]),
            two("q", &["c 1.0.0"], &["c 2.0.0"]),
            two("c", &[], &[]),
        ]
        .concat();
        assert_eq!(heads(&duplicates(&new)), ["q", "r", &format!("{GROUP}: c")]);
    }

    #[test]
    fn a_crate_held_by_an_ordinary_crate_too_keeps_its_line() {
        let new = [
            vec![p("app", "0.1.0", "", &["r 1.0.0", "r 2.0.0", "o"]), p("o", "1.0.0", REGISTRY, &["c 1.0.0"])],
            two("r", &["c 1.0.0"], &["c 2.0.0"]),
            two("c", &[], &[]),
        ]
        .concat();
        assert_eq!(heads(&duplicates(&new)), ["c", "r"]);
    }

    #[test]
    fn a_crate_with_a_version_nothing_holds_keeps_its_line() {
        let new = [vec![p("app", "0.1.0", "", &["r 1.0.0", "r 2.0.0"])], two("r", &["c 1.0.0"], &[]), two("c", &[], &[])].concat();
        assert_eq!(heads(&duplicates(&new)), ["c", "r"]);
    }

    #[test]
    fn what_is_not_reported_does_not_explain_a_crate() {
        let tree =
            || [vec![p("app", "0.1.0", "", &["r 1.0.0", "r 2.0.0"])], two("r", &["c 1.0.0"], &["c 2.0.0"]), two("c", &[], &[])].concat();
        let new = graph(&tree());
        let before = graph(&[vec![p("app", "0.1.0", "", &[])], two("r", &[], &[])].concat());
        let problems = |old: &Lock, allow: &[String]| heads(&compare(old, &new, allow, &[]).unwrap().problems).join(" ");
        assert_eq!(problems(&before, &[]), "c", "r was a duplicate before");
        assert_eq!(problems(&graph(&[]), &["r".into()]), "c", "r is allowed");
    }

    #[test]
    fn duplicates_that_only_hold_each_other_keep_their_lines_and_so_does_what_they_hold() {
        let new = [
            vec![p("app", "0.1.0", "", &[])],
            two("a", &["b 1.0.0", "d 1.0.0"], &["b 2.0.0", "d 2.0.0"]),
            two("b", &["a 2.0.0"], &["a 1.0.0"]),
            two("d", &[], &[]),
        ]
        .concat();
        assert_eq!(heads(&duplicates(&new)), ["a", "b", "d"]);
    }

    #[test]
    fn a_crate_on_its_own_older_version_keeps_its_line() {
        let new = [vec![p("app", "0.1.0", "", &["x 2.0.0"])], two("x", &[], &["x 1.0.0"])].concat();
        assert_eq!(heads(&duplicates(&new)), ["x"]);
        let new = [vec![p("app", "0.1.0", "", &[])], two("x", &["x 2.0.0"], &["x 1.0.0"])].concat();
        assert_eq!(heads(&duplicates(&new)), ["x"]);
    }

    #[test]
    fn a_warned_duplicate_makes_the_closing_line_a_warning() {
        let new = [vec![p("app", "0.1.0", "", &["r 1.0.0", "r 2.0.0"])], two("r", &["c 1.0.0"], &["c 2.0.0"]), two("c", &[], &[])].concat();
        let report = compare(&graph(&[]), &graph(&new), &[], &[Kind::Duplicate]).unwrap();
        assert_eq!(report.problems, [""; 0]);
        assert_eq!(report.warnings.len(), 2);
        assert_eq!(report.warnings[1], format!("{GROUP}: c"));
    }

    #[test]
    fn the_names_are_sorted_and_never_cut() {
        let names = ["c4", "c3", "c2", "c1", "c5"];
        let held: Vec<String> = names.iter().map(|n| format!("{n} 1.0.0")).collect();
        let held2: Vec<String> = names.iter().map(|n| format!("{n} 2.0.0")).collect();
        let (one, two_) = (held.iter().map(String::as_str).collect::<Vec<_>>(), held2.iter().map(String::as_str).collect::<Vec<_>>());
        let mut new = vec![p("app", "0.1.0", "", &["r 1.0.0", "r 2.0.0"])];
        new.extend(two("r", &one, &two_));
        for n in names {
            new.extend(two(n, &[], &[]));
        }
        assert_eq!(duplicates(&new).last().unwrap(), &format!("{GROUP}: c1, c2, c3, c4, c5"));
    }

    fn lines(old: &[&str], new: &[&str]) -> Vec<String> {
        let at = |versions: &[&str]| graph(&versions.iter().map(|v| p("x", v, REGISTRY, &[])).collect::<Vec<_>>());
        compare(&at(old), &at(new), &[], &[]).unwrap().changes
    }

    #[test]
    fn versions_are_listed_in_version_order() {
        let new = [
            "0.100.0",
            "0.62.2",
            "1.0.0",
            "1.0.0-rc.10",
            "1.0.0-rc.2",
            "1.0.0-alpha.beta",
            "1.0.0-alpha.1",
            "1.0.0-alpha",
            "1.0.0+b",
            "1.0.0+a",
            "10.0.0",
        ];
        let sorted =
            "0.62.2, 0.100.0, 1.0.0-alpha, 1.0.0-alpha.1, 1.0.0-alpha.beta, 1.0.0-rc.2, 1.0.0-rc.10, 1.0.0, 1.0.0+a, 1.0.0+b, 10.0.0";
        assert_eq!(lines(&[], &new), [format!("+ x {sorted}")]);
        assert_eq!(lines(&new, &[]), [format!("- x {sorted}")]);
        assert_eq!(lines(&["0.100.0", "0.62.2"], &["1.0.0-rc.10", "1.0.0-rc.2"]), ["~ x 0.62.2, 0.100.0 -> 1.0.0-rc.2, 1.0.0-rc.10"]);
        let report = compare(
            &graph(&[p("app", "0.1.0", "", &[])]),
            &graph(&[p("x", "0.100.0", REGISTRY, &[]), p("x", "0.62.2", REGISTRY, &[])]),
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(report.problems, ["x: now locked in 2 versions, 0.62.2 and 0.100.0"]);
    }

    #[test]
    fn other_lines_do_not_change() {
        let old = lock(&[("a", "1.0.0", REGISTRY, "x"), ("b", "1.0.0", REGISTRY, "x"), ("c", "1.0.0", REGISTRY, "x")]);
        let new = lock(&[("a", "1.0.1", REGISTRY, "x"), ("c", "1.0.0", REGISTRY, "y")]);
        let report = compare(&old, &new, &[], &[]).unwrap();
        assert_eq!(report.changes, ["~ a 1.0.0 -> 1.0.1", "- b 1.0.0"]);
        assert_eq!(report.problems, ["c 1.0.0: the checksum changed but the version didn't"]);
    }

    #[test]
    fn a_lockfile_it_cannot_judge_is_refused() {
        for text in ["", "version = 2\n", "version = 5\n", "not toml"] {
            assert!(Lock::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn an_old_lockfile_is_refused_with_the_way_to_update_it() {
        let error = Lock::parse("[[package]]\nname = 'a'\nversion = '1.0.0'\n").unwrap_err().to_string();
        assert!(
            error.contains("no `version` line") && error.contains("old format") && error.contains("`cargo generate-lockfile`"),
            "{error}"
        );
        assert_eq!(Lock::parse("version = 2").unwrap_err().to_string(), "lockfile version 2 isn't supported (3 and 4 are)");
    }

    #[test]
    fn what_could_forge_output_in_a_name_version_or_source_is_refused() {
        for (field, value) in [
            ("name", "x\\n::error::forged"),
            ("name", "x\\u001b[0m"),
            ("name", "x\\ty"),
            ("name", "##[error]x"),
            ("source", "s##[group]"),
            ("version", "1.0.0\\n"),
            ("source", "a\\r"),
        ] {
            let mut package = [("name", "a"), ("version", "1.0.0"), ("source", "s")];
            package.iter_mut().filter(|(f, _)| *f == field).for_each(|p| p.1 = value);
            let text = format!("version = 4\n[[package]]\n{}", package.map(|(f, v)| format!("{f} = \"{v}\"\n")).concat());
            let message = format!("{:#}", Lock::parse(&text).err().unwrap_or_else(|| panic!("{field} {value}")));
            assert!(!message.contains(char::is_control), "{message:?}");
            let name = if field == "name" { value } else { "a" };
            assert!(message.contains(&format!("package \"{}", &name[..1])), "names the package: {message}");
        }
    }

    #[test]
    fn ordinary_names_pass_the_control_character_check() {
        assert!(
            Lock::parse("version = 4\n[[package]]\nname = \"a-b_c\"\nversion = \"1.0.0-rc.1+b\"\nsource = \"git+https://h/r?x=1#c\"\n")
                .is_ok()
        );
    }
}
