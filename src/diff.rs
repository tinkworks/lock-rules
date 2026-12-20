//! Reads lockfiles and compares them.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Deserialize;

use crate::Error;

#[derive(Deserialize)]
struct File {
    version: u32,
    #[serde(default)]
    package: Vec<Package>,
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

/// Every version of a crate, each with where it comes from and its checksum.
type Versions = BTreeMap<(String, Option<String>), Option<String>>;

/// A parsed `Cargo.lock`.
#[derive(Debug)]
pub struct Lock {
    crates: BTreeMap<String, Versions>,
    /// The packages of each name, by version. A name can have thousands of versions in a crafted file.
    by_name: HashMap<String, BTreeMap<String, Vec<usize>>>,
    pub(crate) packages: Vec<Package>,
    /// For each package, where its name comes in name order: much faster to sort by than the name.
    rank: Vec<usize>,
}

/// The longest name or version of a package, in bytes. A finding repeats the names of others, so without a limit one long
/// name turned 1 MB into 1.2 GB of text. crates.io allows 64.
const LONGEST: usize = 128;

/// The most text an answer can hold, in bytes. Many findings can still repeat the same names. Nobody reads this much, and a
/// real change is far below it.
const MOST: usize = 4_000_000;

/// Fails if these lines are more than anyone can use.
pub(crate) fn readable<'a>(lines: impl IntoIterator<Item = &'a String>) -> Result<(), Error> {
    let size: usize = lines.into_iter().map(String::len).sum();
    if size > MOST { Err(Error(format!("the answer has {size} bytes of text, more than {MOST}"))) } else { Ok(()) }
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
    /// Fails if a package's name, version or source holds a control character or `##[`, which could forge output wherever it
    /// is printed. Other text passes, so see the [crate's page](crate) before printing a name.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if has_inline_table(text) {
            return Err(Error("the lockfile holds an inline table (a `{` outside a string), which cargo never writes".into()));
        }
        let file: File = toml::from_str(text).map_err(|e| Error(e.to_string()))?;
        // Versions 1 and 2 keep checksums elsewhere, so a changed one would go unseen.
        if !matches!(file.version, 3 | 4) {
            return Err(Error(format!("lockfile version {} isn't supported (3 and 4 are)", file.version)));
        }
        let mut crates: BTreeMap<String, Versions> = BTreeMap::new();
        let mut by_name: HashMap<String, BTreeMap<String, Vec<usize>>> = HashMap::new();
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
            crates.entry(p.name.clone()).or_default().insert((p.version.clone(), p.source.clone()), p.checksum.clone());
            by_name.entry(p.name.clone()).or_default().entry(p.version.clone()).or_default().push(i);
        }
        let ranks: HashMap<&str, usize> = crates.keys().enumerate().map(|(rank, name)| (name.as_str(), rank)).collect();
        let rank = file.package.iter().map(|p| ranks[p.name.as_str()]).collect();
        Ok(Self { crates, by_name, packages: file.package, rank })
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
    fn via(&self, found: &[Vec<usize>], package: usize) -> Option<String> {
        let names = self.reach(found, package)?;
        Some(if names.is_empty() { "direct".into() } else { format!("via {}", cut(&names)) })
    }

    /// Who holds a package: `direct`, or the crates right above it and the direct dependencies above those.
    fn holders(&self, found: &[Vec<usize>], package: usize) -> Option<String> {
        let names = self.reach(found, package)?;
        if names.is_empty() {
            return Some("direct".into());
        }
        let mut above: Vec<&Package> = found[package].iter().map(|&d| &self.packages[d]).collect();
        above.sort_by_cached_key(|p| (&p.name, order(&p.version)));
        // With its version if there are several, as in the lockfile: they are often why this crate has several.
        let several = |p: &Package| self.crates.get(&p.name).is_some_and(|versions| versions.len() > 1);
        let mut above: Vec<String> =
            above.into_iter().map(|p| if several(p) { format!("{} {}", p.name, p.version) } else { p.name.clone() }).collect();
        above.dedup();
        let above: Vec<&str> = above.iter().map(String::as_str).collect();
        let via = format!("via {}", cut(&names));
        Some(if above == names { via } else { format!("needed by {}, {via}", cut(&above)) })
    }

    /// `None` if our own crate, or nothing of ours reaches the package; no names if it is direct.
    fn reach(&self, found: &[Vec<usize>], package: usize) -> Option<Vec<&str>> {
        let own = |i: usize| self.packages[i].source.is_none();
        if own(package) {
            return None;
        }
        if found[package].iter().any(|&d| own(d)) {
            return Some(vec![]);
        }
        let (mut direct, mut seen, mut todo) = (Vec::new(), vec![false; self.packages.len()], vec![package]);
        seen[package] = true;
        while let Some(i) = todo.pop() {
            for &d in &found[i] {
                if own(d) && !own(i) && direct.last() != Some(&i) {
                    direct.push(i);
                }
                // Past our own crates too: one can patch a crate that a published one depends on.
                if !seen[d] {
                    seen[d] = true;
                    todo.push(d);
                }
            }
        }
        direct.sort_unstable_by_key(|&i| self.rank[i]);
        direct.dedup_by_key(|i| self.rank[*i]);
        (!direct.is_empty()).then(|| direct.into_iter().map(|i| self.packages[i].name.as_str()).collect())
    }

    /// The package with this name, version and source.
    fn find(&self, name: &str, (version, source): &(String, Option<String>)) -> Option<usize> {
        self.by_name.get(name)?.get(version)?.iter().copied().find(|&i| self.packages[i].source == *source)
    }
}

/// Sorted names, cut after three to `and N more`.
pub(crate) fn cut(names: &[&str]) -> String {
    match names {
        [a, b, c, rest @ ..] if !rest.is_empty() => format!("{a}, {b}, {c} and {} more", rest.len()),
        names => names.join(", "),
    }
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

/// A pre-release identifier: numbers sort before text.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Id {
    Number(u64),
    Text(String),
}

/// Sorts versions by semver precedence; text that isn't one sorts last, by text. Build metadata only breaks ties.
fn order(version: &str) -> (bool, [u64; 3], bool, Vec<Id>, String) {
    let (rest, build) = version.split_once('+').unwrap_or((version, ""));
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(c, p)| (c, Some(p)));
    let numbers: Vec<u64> = core.split('.').map_while(|n| n.parse().ok()).collect();
    let (Ok(core), true) = (<[u64; 3]>::try_from(numbers), core.split('.').count() == 3) else {
        return (true, [0; 3], false, vec![], version.into());
    };
    let pre = pre.map_or(vec![], |p| p.split('.').map(|i| i.parse().map_or_else(|_| Id::Text(i.into()), Id::Number)).collect());
    (false, core, pre.is_empty(), pre, build.into())
}

/// A source without its commit: an entry in `dependencies` has none.
fn no_commit(source: &str) -> &str {
    source.split('#').next().unwrap_or(source)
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
    /// A package from a source the old lockfile didn't use.
    Source,
}

/// What [`compare`] found. Each entry is one line of text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// What the change did, one line for each crate: `+ a 1.0.0 (via b)` was added, `- a 1.0.0` removed, and
    /// `~ a 1.0.0 -> 1.0.1` changed. What is in brackets says who brought it in: `direct`, or your direct dependencies.
    pub changes: Vec<String>,
    /// Findings of a [`Kind`] that the caller wanted as warnings.
    pub warnings: Vec<String>,
    /// Findings that need a person.
    pub problems: Vec<String>,
}

impl Report {
    /// A warning if `kind` is one of `warn`, else a problem.
    fn flag(&mut self, warn: &[Kind], kind: Kind, line: String) {
        if warn.contains(&kind) { &mut self.warnings } else { &mut self.problems }.push(line);
    }
}

/// What changed from `old` to `new`, and which parts need a person. What `old` already had isn't reported.
///
/// More versions of a crate in `allow_duplicate` are accepted. Findings of a kind in `warn` become warnings; a checksum
/// that changed without the version is always a problem. If `old` had no source at all, no source counts as new.
///
/// Fails if an entry in a package's `dependencies` in `new` matches no package, or several, or if the report would hold more
/// than 4 MB of text.
pub fn compare(old: &Lock, new: &Lock, allow_duplicate: &[String], warn: &[Kind]) -> Result<Report, Error> {
    let found = new.dependents()?;
    let mut report = Report::default();
    let none = Versions::new();
    let known = old.sources();
    let label = |name: &str, key: &(String, Option<String>), how: fn(&Lock, &[Vec<usize>], usize) -> Option<String>| match new
        .find(name, key)
        .and_then(|i| how(new, &found, i))
    {
        Some(how) => format!("{} ({how})", key.0),
        None => key.0.clone(),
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
        let mut gone: Vec<&str> = was.keys().filter(|k| !is.contains_key(*k)).map(|(v, _)| v.as_str()).collect();
        let mut came: Vec<&(String, Option<String>)> = is.keys().filter(|k| !was.contains_key(*k)).collect();
        gone.sort_by_cached_key(|v| order(v));
        came.sort_by_cached_key(|(v, _)| order(v));
        let came_versions: Vec<&str> = came.iter().map(|(v, _)| v.as_str()).collect();
        match (gone.as_slice(), came.as_slice()) {
            ([], []) => {}
            ([], came) => {
                let versions: Vec<String> = came.iter().map(|key| label(name, key, Lock::via)).collect();
                report.changes.push(format!("+ {name} {}", versions.join(", ")));
            }
            (gone, []) => report.changes.push(format!("- {name} {}", gone.join(", "))),
            (gone, _) => report.changes.push(format!("~ {name} {} -> {}", gone.join(", "), came_versions.join(", "))),
        }
        for ((version, source), checksum) in is {
            if let Some(before) = was.get(&(version.clone(), source.clone()))
                && before != checksum
            {
                report.problems.push(format!("{name} {version}: the checksum changed but the version didn't"));
            }
            if let Some(source) = source.as_deref().map(origin)
                && !known.contains(source)
                && !known.is_empty()
            {
                report.flag(warn, Kind::Source, format!("{name} {version}: comes from a new source, {source}"));
            }
        }
        if let Some(keys) = dups.get(name.as_str()).filter(|_| !grouped.contains(name.as_str())) {
            let versions: Vec<String> = keys.iter().map(|key| label(name, key, Lock::holders)).collect();
            report.flag(warn, Kind::Duplicate, format!("{name}: now locked in {} versions, {}", keys.len(), versions.join(" and ")));
        }
    }
    if !grouped.is_empty() {
        let names: Vec<&str> = grouped.into_iter().collect();
        report.flag(
            warn,
            Kind::Duplicate,
            format!("held only by the duplicates above, and also in several versions: {}", names.join(", ")),
        );
    }
    readable(report.changes.iter().chain(&report.warnings).chain(&report.problems))?;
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
        assert!(parse(&"a".repeat(128), &"1".repeat(128)).is_ok());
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
        assert!(error.starts_with("the answer has ") && error.ends_with(" bytes of text, more than 4000000"), "{error}");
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
        assert_eq!(duplicates(&new), ["x: now locked in 2 versions, 1.0.0 and 1.0.0 (direct)"]);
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
            "m: now locked in 3 versions, 0.9.0 (via t) and 0.10.0 (via u) and 0.10.0 (via u)",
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
            "1.0",
            "10.0.0",
        ];
        let sorted =
            "0.62.2, 0.100.0, 1.0.0-alpha, 1.0.0-alpha.1, 1.0.0-alpha.beta, 1.0.0-rc.2, 1.0.0-rc.10, 1.0.0, 1.0.0+a, 1.0.0+b, 10.0.0, 1.0";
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
    fn what_could_forge_output_in_a_name_version_or_source_is_refused() {
        for (field, value) in [
            ("name", "x\\n::error::forged"),
            ("name", "x\\u001b[0m"),
            ("name", "x\\ty"),
            ("name", "##[error]x"),
            ("source", "s##[group]"),
            ("version", "1\\n"),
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
