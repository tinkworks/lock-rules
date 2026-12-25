//! Judges a change to cargo's own configuration (`.cargo/config.toml`) by `[sources]` of a cargo-deny configuration.
//!
//! A configuration can change where packages come from while the lockfile stays as it was: a source replacement, a `paths`
//! override, a `git` that follows git's own settings. The lockfile then still names the source it replaced, so neither
//! cargo-deny's `sources` check nor the lockfile sees it. So:
//!
//! **A setting that the change adds, edits or brings into use passes only if it surely does nothing to where packages come from, or if
//! `[sources]` allows the place it names. Anything else is a finding or a "can't tell".**
//!
//! Each workspace is judged by the configuration that cargo reads there: the nearest file first, then those above it. A
//! replacement is judged by where it leads in the end, if that isn't where it led before: one that leads to a
//! place that isn't explicitly allowed is `source-not-allowed`, with `unknown-registry` or `unknown-git` at `deny`, and a
//! "can't tell" at a milder level, since the lockfile won't show the place later either. A registry that `[registries]`
//! declares and a `git` or `registry` in `[patch]` do show in the lockfile once they are used, and are judged at their level.
//! A setting that is removed isn't reported, but what cargo now takes from a file farther away in its place is.
#![deny(clippy::arithmetic_side_effects)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use toml::{Table, Value};

use super::config::{LONGEST, Level, shown, too_deep};
use super::source::Source;
use super::{Denied, Deny};
use crate::Error;
use crate::diff::Room;

/// Tables that only say how cargo builds, runs, prints, caches and logs in, never where packages come from.
const HARMLESS: &[&str] = &[
    "build",
    "cache",
    "cargo-new",
    "credential-alias",
    "doc",
    "env",
    "future-incompat-report",
    "gc",
    "install",
    "profile",
    "resolver",
    "target",
    "term",
];

/// The keys of these tables that do nothing to where packages come from. A proxy, a certificate or `ssh` known hosts
/// decide whom cargo trusts to be a host, and aren't among them.
const HARMLESS_KEYS: &[(&str, &[&str])] = &[
    ("http", &["debug", "low-speed-limit", "multiplexing", "timeout", "user-agent"]),
    ("net", &["offline", "retry"]),
    ("registry", &["credential-provider", "default", "global-credential-providers", "token"]),
];

/// What a `[source]` entry can say: what it is, or what replaces it.
const SOURCE_KEYS: &[&str] = &["branch", "directory", "git", "local-registry", "registry", "replace-with", "rev", "tag"];

/// What a `[registries]` entry can say besides its `index`.
const REGISTRY_KEYS: &[&str] = &["credential-provider", "protocol", "token"];

const ANY: &str = "may change where packages come from, which isn't judged here";
const FETCH: &str = "lets git's own configuration, such as url.<base>.insteadOf, decide where a git source is fetched from";
const INCLUDE: &str = "reads another file, which isn't looked at here";
const PATHS: &str = "puts local copies in place of crates, which the lockfile doesn't show";
const HIDDEN: &str = "the lockfile still names the source it replaces, so cargo-deny doesn't see it";
const ALIAS: &str = "can pass --config to cargo, which may change where packages come from";

/// Where a source is, as a configuration names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    CratesIo,
    Registry(String),
    Git(String),
    /// A `directory` or a `local-registry`, and its path.
    Local(&'static str, String),
    /// A name that no configuration here defines, or defines without a place.
    Nowhere(String),
    /// A name that a chain of replacements reaches twice.
    Loop(String),
}

/// What cargo makes of a chain of configurations, nearest first: each setting from the nearest file that has it, and every
/// list, since cargo joins lists. Each setting with the path of its file.
struct Effective<'a> {
    settings: Vec<(Vec<&'a str>, &'a Value, &'a str)>,
}

impl<'a> Effective<'a> {
    fn of(files: &[&'a (&'a str, Table)]) -> Self {
        let (mut all, mut taken) = (Vec::new(), BTreeSet::new());
        for (path, table) in files.iter().copied() {
            let mut found = Vec::new();
            settings(table, &mut Vec::new(), &mut found);
            for (key, value) in found {
                if value.is_array() || taken.insert(key.clone()) {
                    all.push((key, value, *path));
                }
            }
        }
        Self { settings: all }
    }

    /// A setting that isn't a list, with the path of its file.
    fn get(&self, key: &[&str]) -> Option<(&'a Value, &'a str)> {
        self.settings.iter().find(|(at, value, _)| at[..] == *key && !value.is_array()).map(|(_, value, path)| (*value, *path))
    }

    /// Whether anything is set in this table.
    fn has(&self, table: &[&str]) -> bool {
        self.settings.iter().any(|(at, ..)| at.starts_with(table))
    }

    /// The name that replaces this one.
    fn replaced(&self, name: &str) -> Option<&'a str> {
        self.get(&["source", name, "replace-with"]).map(|(to, _)| to.as_str().unwrap_or(""))
    }

    /// Where a replaced source leads in the end. Empty if nothing replaces it.
    fn leads(&self, name: &'a str) -> BTreeSet<Place> {
        let (mut seen, mut found) = (BTreeSet::from([name]), BTreeSet::new());
        let Some(mut to) = self.replaced(name) else { return found };
        while seen.insert(to) {
            let Some(next) = self.replaced(to) else {
                if self.has(&["source", to]) {
                    found.insert(self.source(to));
                }
                found.extend(self.declared(to));
                if found.is_empty() {
                    found.insert(if to == "crates-io" { Place::CratesIo } else { Place::Nowhere(to.into()) });
                }
                return found;
            };
            to = next;
        }
        found.insert(Place::Loop(to.into()));
        found
    }

    /// Where a `[source]` entry is.
    fn source(&self, name: &str) -> Place {
        let keys = ["registry", "git", "directory", "local-registry"].into_iter();
        let set: Vec<(&str, &Value, &str)> =
            keys.filter_map(|key| self.get(&["source", name, key]).map(|(value, path)| (key, value, path))).collect();
        match set[..] {
            [("registry", Value::String(url), _)] => registry(url),
            [("git", Value::String(url), _)] => Place::Git(url.clone()),
            [("directory", Value::String(path), file)] => Place::Local("directory", based(file, path)),
            [("local-registry", Value::String(path), file)] => Place::Local("local-registry", based(file, path)),
            _ => Place::Nowhere(name.into()),
        }
    }

    /// Where a registry of `[registries]` is, if there is one by this name.
    fn declared(&self, name: &str) -> Option<Place> {
        self.has(&["registries", name]).then(|| match self.get(&["registries", name, "index"]) {
            Some((Value::String(url), _)) => registry(url),
            _ => Place::Nowhere(name.into()),
        })
    }
}

/// A registry at this index.
fn registry(index: &str) -> Place {
    Place::Registry(index.into())
}

/// A path that a configuration names, as cargo reads it: from the folder that holds its `.cargo` folder, or a `CARGO_HOME`.
pub(super) fn based(file: &str, path: &str) -> String {
    let base = file.rsplitn(3, '/').nth(2).unwrap_or("");
    if base.is_empty() || path.starts_with(['/', '\\']) || path.contains(':') { path.into() } else { format!("{base}/{path}") }
}

/// The folder of a path, `""` at the root.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// Whether a file has a name that cargo reads its configuration from.
pub(super) fn is_config(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.eq_ignore_ascii_case("config") || name.eq_ignore_ascii_case("config.toml")
}

/// The folder that holds the `.cargo` folder of a configuration, if it is in one.
fn holder(path: &str) -> Option<&str> {
    let mut parts = path.rsplitn(3, '/');
    let (_, cargo) = (parts.next()?, parts.next()?);
    (is_config(path) && cargo.eq_ignore_ascii_case(".cargo")).then(|| parts.next().unwrap_or(""))
}

/// Whether `inner` is the folder `outer` or inside it. Some disks don't tell capital letters from small ones.
fn holds(outer: &str, inner: &str) -> bool {
    let start = inner.get(..outer.len()).is_some_and(|start| start.eq_ignore_ascii_case(outer));
    outer.is_empty() || start && matches!(inner.as_bytes().get(outer.len()), None | Some(b'/'))
}

/// The configurations that cargo reads when it runs in the folder `start`, nearest first: one in each `.cargo` folder there
/// and above it, then `CARGO_HOME`'s. Where both are there, cargo reads `config` and not `config.toml`.
pub(super) fn chain<'a>(files: &'a [(&'a str, Table)], start: &str, home: Option<&str>) -> Vec<&'a (&'a str, Table)> {
    let mut found = Vec::new();
    for file in files {
        let toml = !file.0.rsplit('/').next().unwrap_or("").eq_ignore_ascii_case("config");
        match holder(file.0) {
            Some(at) if holds(at, start) => found.push((false, Reverse(at.len()), toml, file)),
            _ if home.is_some_and(|home| parent(file.0) == home) && is_config(file.0) => found.push((true, Reverse(0), toml, file)),
            _ => {}
        }
    }
    found.sort_by_key(|&(home, near, toml, _)| (home, near, toml));
    let mut folders = BTreeSet::new();
    found.into_iter().filter(|(.., file)| folders.insert(parent(file.0).to_ascii_lowercase())).map(|(.., file)| file).collect()
}

/// A configuration as a table, or why it can't be read.
pub(super) fn read(text: &str) -> Result<Table, String> {
    if text.len() > LONGEST {
        return Err(format!("it has {} bytes, more than {LONGEST}", text.len()));
    }
    if too_deep(text) {
        return Err("it nests deeper than is read here".into());
    }
    toml::from_str(text).map_err(|e| format!("it isn't TOML that cargo reads: {}", shown(e.message())))
}

/// Each setting with its key, in order. A list is one setting.
fn settings<'a>(table: &'a Table, key: &mut Vec<&'a str>, found: &mut Vec<(Vec<&'a str>, &'a Value)>) {
    for (name, value) in table {
        key.push(name);
        match value {
            Value::Table(table) => settings(table, key, found),
            value => found.push((key.clone(), value)),
        }
        key.pop();
    }
}

/// What a setting is about.
enum Effect<'a> {
    /// Nothing to judge here: it doesn't change where packages come from, or it is judged with the replacements, or as an
    /// `include`, through every file.
    None,
    /// A place that the lockfile shows once a package comes from it.
    Declares(Place),
    /// A `registry` of `[patch]`, by name.
    PatchRegistry(&'a str),
    Unsure(&'static str),
}

fn effect<'a>(key: &[&'a str], value: &'a Value) -> Effect<'a> {
    let text = || value.as_str().map(str::to_owned);
    match key {
        [table, ..] if HARMLESS.contains(table) => Effect::None,
        ["alias", ..] if mentions(value, "--config") => Effect::Unsure(ALIAS),
        ["alias", ..] | ["include"] => Effect::None,
        [table, name] if HARMLESS_KEYS.iter().any(|(at, names)| at == table && names.contains(name)) => Effect::None,
        ["net", "git-fetch-with-cli"] => Effect::Unsure(FETCH),
        ["paths"] => Effect::Unsure(PATHS),
        ["source", _, name] if SOURCE_KEYS.contains(name) => Effect::None,
        ["registries", _, "index"] => text().map_or(Effect::Unsure(ANY), |url| Effect::Declares(registry(&url))),
        ["registries", _, name] if REGISTRY_KEYS.contains(name) => Effect::None,
        ["patch", _, _, "git"] => text().map_or(Effect::Unsure(ANY), |url| Effect::Declares(Place::Git(url))),
        ["patch", _, _, "registry"] => value.as_str().map_or(Effect::Unsure(ANY), Effect::PatchRegistry),
        // A version, a path, what a git source is pinned by, a renamed package or its features.
        ["patch", _, _] | ["patch", _, _, _] => Effect::None,
        _ => Effect::Unsure(ANY),
    }
}

/// Whether a text, or a text in a list, holds this.
fn mentions(value: &Value, part: &str) -> bool {
    match value {
        Value::String(text) => text.contains(part),
        Value::Array(list) => list.iter().any(|value| mentions(value, part)),
        _ => false,
    }
}

/// The findings in order, without repeats.
struct Found {
    room: Room,
    seen: BTreeSet<String>,
    report: Denied,
}

impl Found {
    fn add(&mut self, level: Level, text: String) -> Result<(), Error> {
        let lines = match level {
            Level::Deny => &mut self.report.problems,
            Level::Warn => &mut self.report.warnings,
            Level::Allow => return Ok(()),
        };
        if self.seen.insert(text.clone()) { self.room.push(lines, text) } else { Ok(()) }
    }

    fn unsure(&mut self, text: String) -> Result<(), Error> {
        if self.seen.insert(text.clone()) { self.room.push(&mut self.report.unsure, text) } else { Ok(()) }
    }
}

/// Whether `[sources]` explicitly allows a place, or `None` if its URL isn't compared here.
fn allowed(deny: &Deny, place: &Place) -> Option<bool> {
    let text = match place {
        Place::CratesIo => return Some(true),
        Place::Registry(url) if url.starts_with("sparse+") => url.clone(),
        Place::Registry(url) => format!("registry+{url}"),
        Place::Git(url) => format!("git+{url}"),
        Place::Local(..) | Place::Nowhere(_) | Place::Loop(_) => return None,
    };
    let source = Source::parse(&text).ok()?;
    let entry = deny.allowed.iter().any(|entry| entry.url.as_ref().is_some_and(|url| source.matches(url, entry.exact)));
    let org = || source.org().is_some_and(|(host, name)| deny.orgs.iter().any(|(at, org)| *at == host && org.eq_ignore_ascii_case(name)));
    if source == Source::CratesIo || entry || org() {
        return Some(true);
    }
    // An entry that isn't compared here may allow it.
    deny.allowed.iter().all(|entry| entry.url.is_some()).then_some(false)
}

/// Judges a place that a setting leads to. `hidden` if the lockfile doesn't show it, as for a replacement.
fn judge(found: &mut Found, deny: &Deny, place: &Place, setting: &str, hidden: bool) -> Result<(), Error> {
    let (kind, url, level) = match place {
        Place::CratesIo => return Ok(()),
        Place::Registry(url) => ("registry", url, deny.unknown_registry),
        Place::Git(url) => ("git", url, deny.unknown_git),
        Place::Local(kind, path) => {
            let path = shown(path);
            return found.unsure(format!("can't tell: {setting} leads to the {kind} {path}, and the lockfile doesn't show what is in it"));
        }
        Place::Nowhere(name) => {
            return found.unsure(format!("can't tell: {setting} leads to {}, which no configuration here gives a place", shown(name)));
        }
        Place::Loop(name) => return found.unsure(format!("can't tell: {setting} leads to {} twice", shown(name))),
    };
    let Some(allowed) = allowed(deny, place) else {
        return found.unsure(format!("can't tell: {setting} leads to {}, a URL that isn't in a form compared here", shown(url)));
    };
    if allowed {
        return Ok(());
    }
    let text = format!("source-not-allowed: detected '{kind}' source not explicitly allowed: {} ({setting})", shown(url));
    match (level, hidden) {
        (Level::Deny, _) | (Level::Warn | Level::Allow, false) => found.add(level, text),
        (_, true) => found.unsure(format!("{text}; can't tell: {HIDDEN}")),
    }
}

/// What a change to cargo's configuration files does to where packages come from in the workspace in `folder`, judged by
/// `[sources]` of `deny`.
///
/// `old` and `new` are cargo's configuration files on each side, as their path and text. Paths start at the repository's root
/// and have `/` between their parts; `folder` is one too, `""` for the root. They are every `.cargo/config.toml` and
/// `.cargo/config` of the repository, and the `config.toml` and `config` of the `CARGO_HOME` in the folder `home`. They are
/// judged as cargo reads them when it runs in `folder`, in each folder above it up to the root (as with `--manifest-path`,
/// since cargo reads the configuration of the folder it runs in), or in a folder inside it that has a `.cargo` folder:
/// each setting from the nearest file, then those above it, then `CARGO_HOME`, and in a folder that has both, `config` and
/// not `config.toml`. A file cargo doesn't read there isn't judged, nor a setting that cargo takes from the same file as it did
/// on the old side.
///
/// A setting that the change brings in passes only if it surely doesn't change where packages come from: `[build]`,
/// `[alias]`, `[profile]` and the like. A source replacement is judged by where it leads in the end, if that isn't where it
/// led before. A `[patch]` from git or a registry and a registry of `[registries]` are judged by `unknown-registry`,
/// `unknown-git` and the allow lists of `[sources]`. A replacement with a directory, `paths`, `include`,
/// `net.git-fetch-with-cli`, a file that isn't TOML or a key it doesn't know are in [`Denied::unsure`], as is a replacement
/// that isn't allowed at a level below `deny`: the lockfile still names the source it replaces, so cargo-deny doesn't see it.
/// An `include` is in it whether it changed or not.
///
/// Fails if the answer would hold more than 4 MB of text.
pub fn cargo_config(old: &[(&str, &str)], new: &[(&str, &str)], folder: &str, home: Option<&str>, deny: &Deny) -> Result<Denied, Error> {
    let mut found = Found { room: Room::new(), seen: BTreeSet::new(), report: Denied::default() };
    let before: Vec<(&str, Table)> = old.iter().map(|(path, text)| (*path, read(text).unwrap_or_default())).collect();
    let (mut after, mut unread) = (Vec::new(), BTreeMap::new());
    for (path, text) in new {
        let table = read(text).unwrap_or_else(|why| {
            unread.insert(*path, why);
            Table::new()
        });
        after.push((*path, table));
    }
    // cargo reads the configuration of the folder it runs in, not the manifest's: `--manifest-path` from a folder above.
    let above = folder.match_indices('/').map(|(at, _)| &folder[..at]).chain(["", folder]);
    let inside = before.iter().chain(&after).filter_map(|(path, _)| holder(path)).filter(|at| holds(folder, at));
    let starts: BTreeSet<&str> = inside.chain(above).collect();
    for start in starts {
        let (was, is) = (chain(&before, start, home), chain(&after, start, home));
        for (path, table) in &is {
            if let Some(why) = unread.get(path) {
                found.unsure(format!("can't tell: {} can't be read: {why}", shown(path)))?;
            }
            if table.contains_key("include") {
                found.unsure(format!("can't tell: include in {} {INCLUDE}", shown(path)))?;
            }
        }
        changed(&mut found, deny, &Effective::of(&was), &Effective::of(&is))?;
    }
    Ok(found.report)
}

/// Judges what cargo takes from other files or with other values than before, in one folder.
fn changed(found: &mut Found, deny: &Deny, was: &Effective, is: &Effective) -> Result<(), Error> {
    let mut then: BTreeMap<(&[&str], &str), Vec<&Value>> = BTreeMap::new();
    for (key, value, path) in &was.settings {
        then.entry((&key[..], *path)).or_default().push(*value);
    }
    for (key, value, path) in &is.settings {
        if then.get(&(&key[..], *path)).is_some_and(|values| values.contains(value)) {
            continue;
        }
        let setting = format!("{} in {}", shown(&key.join(".")), shown(path));
        match effect(key, value) {
            Effect::None | Effect::PatchRegistry("crates-io") => {}
            Effect::Declares(place) => judge(found, deny, &place, &setting, false)?,
            Effect::PatchRegistry(name) => {
                let place = is.declared(name).unwrap_or_else(|| Place::Nowhere(name.into()));
                judge(found, deny, &place, &setting, false)?;
            }
            Effect::Unsure(why) => found.unsure(format!("can't tell: {setting} {why}"))?,
        }
    }
    for (key, value, path) in &is.settings {
        let ["source", name, "replace-with"] = key[..] else { continue };
        if value.is_array() {
            continue;
        }
        let then = was.leads(name);
        let setting = format!("source.{}.replace-with in {}", shown(name), shown(path));
        for place in is.leads(name).difference(&then) {
            judge(found, deny, place, &setting, true)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLACED: &str = "[source.crates-io]\nreplace-with = 'mirror'\n[source.mirror]\nregistry = 'https://mirror.example/index'\n";

    fn judged(old: &[(&str, &str)], new: &[(&str, &str)], deny: &str) -> Vec<String> {
        judged_in("", old, new, deny)
    }

    fn judged_in(folder: &str, old: &[(&str, &str)], new: &[(&str, &str)], deny: &str) -> Vec<String> {
        let found = cargo_config(old, new, folder, Some("home"), &Deny::parse(deny).unwrap()).unwrap();
        let mark = |mark: char, lines: Vec<String>| lines.into_iter().map(move |line| format!("{mark} {line}"));
        mark('!', found.problems).chain(mark('?', found.warnings)).chain(mark('%', found.unsure)).collect()
    }

    fn added(text: &str, deny: &str) -> Vec<String> {
        judged(&[], &[(".cargo/config.toml", text)], deny)
    }

    #[test]
    fn an_answer_over_4_mb_is_refused() {
        // Each of 300 sources leads somewhere else in each folder.
        let name = |i: usize| format!("{i:0>150}");
        let root = (0..300).map(|i| format!("[source.{}]\nreplace-with = 'm'\n", name(i))).collect::<Vec<_>>().concat();
        let judge = |folders: usize| {
            let mut files = vec![(".cargo/config.toml".to_owned(), root.clone())];
            files.extend(
                (0..folders)
                    .map(|i| (format!("{i}/.cargo/config.toml"), format!("[source.m]\nregistry = 'https://r.example/{}'\n", name(i)))),
            );
            let files: Vec<(&str, &str)> = files.iter().map(|(path, text)| (path.as_str(), text.as_str())).collect();
            cargo_config(&[], &files, "", None, &Deny::parse("sources.unknown-registry = 'deny'").unwrap()).map_err(|e| e.to_string())
        };
        // The root's own folder has no `m`.
        assert_eq!(judge(3).unwrap().problems.len(), 900);
        assert_eq!(judge(50).unwrap_err(), "the answer has more than 4000000 bytes of text");
    }

    #[test]
    fn a_setting_that_does_nothing_to_sources_passes() {
        for text in [
            "[build]\njobs = 4\n",
            "[alias]\nb = 'build --release'\nxtask = ['run', '-p', 'xtask', '--']\n",
            "[target.'cfg(unix)']\nrustflags = ['-C', 'force-frame-pointers']\n",
            "[env]\nRUST_LOG = 'debug'\n[net]\nretry = 3\n[http]\ntimeout = 30\n[registry]\ndefault = 'mine'\n",
            "[profile.release.package.foo]\nopt-level = 3\n",
            "[patch.crates-io]\na = { path = 'a' }\nb = { git = 'https://github.com/rust-lang/b', branch = 'x' }\n",
        ] {
            assert_eq!(added(text, "[sources]\nallow-git = ['https://github.com/rust-lang/b']\n"), [""; 0], "{text}");
        }
    }

    #[test]
    fn what_is_set_as_before_is_not_reported() {
        let text = "paths = ['../a']\n[net]\ngit-fetch-with-cli = true\n";
        let file = [(".cargo/config.toml", text)];
        assert_eq!(judged(&file, &file, ""), [""; 0]);
        let more = format!("{text}[build]\njobs = 4\n");
        assert_eq!(judged(&file, &[(".cargo/config.toml", &more)], ""), [""; 0], "only the new setting counts");
        let moved = [("a/.cargo/config.toml", text)];
        assert_eq!(judged(&file, &moved, "").len(), 2, "a setting in another file is new there");
        assert_eq!(judged(&file, &[], ""), [""; 0], "a removed setting brings nothing in");
        assert_eq!(judged(&[(".cargo/config.toml", REPLACED)], &[(".cargo/config.toml", REPLACED)], ""), [""; 0]);
    }

    #[test]
    fn a_replacement_is_judged_by_where_it_leads() {
        let line = "source-not-allowed: detected 'registry' source not explicitly allowed: https://mirror.example/index \
                    (source.crates-io.replace-with in .cargo/config.toml)";
        let deny = "[sources]\nunknown-registry = 'deny'\n";
        assert_eq!(added(REPLACED, deny), [format!("! {line}")]);
        let warn = format!("% {line}; can't tell: the lockfile still names the source it replaces, so cargo-deny doesn't see it");
        assert_eq!(added(REPLACED, ""), std::slice::from_ref(&warn), "below deny, it is never a mere warning");
        assert_eq!(added(REPLACED, "[sources]\nunknown-registry = 'allow'\n"), [warn]);
        let allowed = "[sources]\nunknown-registry = 'deny'\nallow-registry = ['https://mirror.example/index']\n";
        assert_eq!(added(REPLACED, allowed), [""; 0]);

        let split = [(".cargo/config.toml", "[source.crates-io]\nreplace-with = 'mirror'\n")];
        let place = [("ws/.cargo/config.toml", "[source.mirror]\nregistry = 'https://mirror.example/index'\n")];
        let both = [split[0], place[0]];
        let found = judged_in("ws", &place, &both, deny);
        assert_eq!(found.len(), 2, "the place is in a file that didn't change, and isn't in the root's chain: {found:?}");
        let elsewhere = [("ws/.cargo/config.toml", "[source.mirror]\nregistry = 'https://other.example/index'\n")];
        assert_eq!(judged_in("ws", &both, &[split[0], elsewhere[0]], deny).len(), 1, "only the place changed");
        let found = judged_in("ws", &both, &split, deny);
        let nowhere = "leads to mirror, which no configuration here gives a place";
        assert_eq!(found, [format!("% can't tell: source.crates-io.replace-with in .cargo/config.toml {nowhere}")]);

        let registry = "[source.crates-io]\nreplace-with = 'corp'\n[registries.corp]\nindex = 'sparse+https://corp.example/'\n";
        assert_eq!(added(registry, deny).len(), 2, "the replacement and the registry");
        let git = "[source.crates-io]\nreplace-with = 'g'\n[source.g]\ngit = 'https://github.com/o/index'\nrev = '1'\n";
        assert_eq!(added(git, "[sources]\nunknown-git = 'deny'\nallow-org = { github = ['o'] }\n"), [""; 0]);
        assert_eq!(added(git, "[sources]\nunknown-git = 'deny'\n").len(), 1);
    }

    #[test]
    fn a_place_the_lockfile_cannot_show_is_a_cant_tell() {
        let vendored = "[source.crates-io]\nreplace-with = 'vendored'\n[source.vendored]\ndirectory = 'vendor'\n";
        assert_eq!(
            added(vendored, ""),
            ["% can't tell: source.crates-io.replace-with in .cargo/config.toml leads to the directory vendor, and the lockfile \
              doesn't show what is in it"]
        );
        let looped = "[source.a]\nreplace-with = 'b'\n[source.b]\nreplace-with = 'a'\n";
        assert_eq!(added(looped, "").len(), 2, "each name leads to itself");
        for (text, key) in [
            ("paths = ['../a']\n", "paths"),
            ("[net]\ngit-fetch-with-cli = true\n", "net.git-fetch-with-cli"),
            ("[http]\nproxy = 'http://p.example'\n", "http.proxy"),
            ("[unstable]\nx = true\n", "unstable.x"),
            ("[source.a]\nnew-key = 1\n", "source.a.new-key"),
            ("[alias]\nb = 'build --config source.crates-io.replace-with=\"x\"'\n", "alias.b"),
        ] {
            let found = added(text, "");
            assert_eq!(found.len(), 1, "{text}");
            assert!(found[0].starts_with(&format!("% can't tell: {key} in .cargo/config.toml ")), "{found:?}");
        }
        let include = [(".cargo/config.toml", "include = ['more.toml']\n")];
        let line = "% can't tell: include in .cargo/config.toml reads another file, which isn't looked at here";
        assert_eq!(judged(&include, &include, ""), [line], "whether it changed or not");
        let broken = judged(&[], &[(".cargo/config", "[build")], "");
        assert!(broken[0].starts_with("% can't tell: .cargo/config can't be read: it isn't TOML"), "{broken:?}");
    }

    #[test]
    fn a_declared_registry_or_patch_is_judged_at_its_level() {
        let declared = "[registries.corp]\nindex = 'https://corp.example/index'\n";
        let line = "source-not-allowed: detected 'registry' source not explicitly allowed: https://corp.example/index \
                    (registries.corp.index in .cargo/config.toml)";
        assert_eq!(added(declared, ""), [format!("? {line}")]);
        assert_eq!(added(declared, "[sources]\nunknown-registry = 'deny'\n"), [format!("! {line}")]);
        assert_eq!(added(declared, "[sources]\nunknown-registry = 'allow'\n"), [""; 0]);
        let patched = format!("{declared}[patch.crates-io]\na = {{ version = '1', registry = 'corp' }}\n");
        assert_eq!(added(&patched, "[sources]\nunknown-registry = 'deny'\n").len(), 2);
        let git = "[patch.crates-io]\na = { git = 'https://example.com/a' }\n";
        assert_eq!(added(git, "[sources]\nunknown-git = 'deny'\n").len(), 1);
        assert_eq!(added("[patch.crates-io]\na = { registry = 'nowhere' }\n", "").len(), 1, "a registry that isn't defined");
    }

    const DENY: &str = "[sources]\nunknown-registry = 'deny'\nallow-registry = ['https://ok.example/index']\n";

    fn mirror(name: &str, url: &str) -> String {
        format!("[source.crates-io]\nreplace-with = '{name}'\n[source.{name}]\nregistry = '{url}'\n")
    }

    fn not_allowed(file: &str) -> String {
        format!(
            "! source-not-allowed: detected 'registry' source not explicitly allowed: https://mirror.example/index \
             (source.crates-io.replace-with in {file})"
        )
    }

    #[test]
    fn a_replacement_that_another_workspace_had_is_new_here() {
        let a = ("a/.cargo/config.toml", REPLACED);
        let m2 = mirror("m2", "https://mirror.example/index");
        let b = ("b/.cargo/config.toml", m2.as_str());
        assert_eq!(judged_in("b", &[a], &[a, b], DENY), [not_allowed("b/.cargo/config.toml")]);
        assert_eq!(judged_in("a", &[a], &[a, b], DENY), [""; 0], "a's replacement is as it was");
        assert_eq!(judged_in("", &[a], &[a, b], DENY), [not_allowed("b/.cargo/config.toml")], "cargo may run in b");
    }

    #[test]
    fn a_replacement_moved_up_is_new_below() {
        let (a, root) = (("a/.cargo/config.toml", REPLACED), (".cargo/config.toml", REPLACED));
        assert_eq!(judged_in("b", &[a], &[root], DENY), [not_allowed(".cargo/config.toml")]);
        let found = judged_in("a", &[a], &[root], DENY);
        assert_eq!(found, [not_allowed(".cargo/config.toml")], "it leads where it led in a, but now also at the root");
    }

    #[test]
    fn a_replacement_above_the_lockfile_counts_since_cargo_may_run_there() {
        let ok = mirror("ok", "https://ok.example/index");
        let a = ("a/.cargo/config.toml", ok.as_str());
        let root = (".cargo/config.toml", REPLACED);
        let found = judged_in("a", &[a], &[a, root], DENY);
        assert_eq!(found, [not_allowed(".cargo/config.toml")], "cargo build --manifest-path a/Cargo.toml at the root");
        let (c, middle) = (("a/b/c/.cargo/config.toml", ok.as_str()), ("a/b/.cargo/config.toml", REPLACED));
        assert_eq!(judged_in("a/b/c", &[c], &[c, middle], DENY), [not_allowed("a/b/.cargo/config.toml")], "or in a/b");
        assert_eq!(judged_in("a", &[a, root], &[a, root], DENY), [""; 0], "as it was");
    }

    #[test]
    fn a_replacement_farther_away_counts_once_a_nearer_one_is_gone() {
        let ok = mirror("ok", "https://ok.example/index");
        let (root, b) = ((".cargo/config.toml", REPLACED), ("b/.cargo/config.toml", ok.as_str()));
        assert_eq!(judged_in("b", &[root, b], &[root, b], DENY), [""; 0], "the nearer one wins");
        assert_eq!(judged_in("b", &[root, b], &[root], DENY), [not_allowed(".cargo/config.toml")]);
        let edited = ("b/.cargo/config.toml", "[source.ok]\nregistry = 'https://ok.example/index'\n");
        assert_eq!(judged_in("b", &[root, b], &[root, edited], DENY), [not_allowed(".cargo/config.toml")], "or edited");
        let home = ("home/config.toml", REPLACED);
        assert_eq!(judged_in("b", &[home, b], &[home], DENY), [not_allowed("home/config.toml")], "CARGO_HOME comes last");
        assert_eq!(judged_in("b", &[home], &[home, b], DENY), [""; 0]);
    }

    #[test]
    fn cargo_reads_config_and_not_config_toml_beside_it() {
        let ok = mirror("ok", "https://ok.example/index");
        let (plain, toml) = ((".cargo/config", ok.as_str()), (".cargo/config.toml", REPLACED));
        assert_eq!(judged(&[], &[toml], DENY), [not_allowed(".cargo/config.toml")]);
        assert_eq!(judged(&[], &[plain, toml], DENY), [""; 0]);
        assert_eq!(judged(&[plain, toml], &[toml], DENY), [not_allowed(".cargo/config.toml")], "now cargo reads it");
    }

    #[test]
    fn a_configuration_cargo_does_not_read_there_is_not_judged() {
        let (a, b) = (("a/.cargo/config.toml", "paths = ['x']\n"), ("b/Cargo.toml/.cargo/config", "[build"));
        assert_eq!(judged_in("b", &[], &[a], ""), [""; 0]);
        assert_eq!(judged_in("B", &[], &[("b/.cargo/config.toml", "paths = ['x']\n")], "").len(), 1, "B may be b");
        assert_eq!(judged_in("ab", &[], &[a, b], ""), [""; 0]);
        assert_eq!(judged_in("", &[], &[("home/.cargo/config.toml", "[build")], "").len(), 1, "cargo may run in home");
        assert_eq!(judged_in("x", &[], &[("home/x/config.toml", REPLACED), ("x/config", REPLACED)], DENY), [""; 0]);
    }

    #[test]
    fn two_files_that_name_one_place_are_no_loop() {
        let (a, b) = (("a/.cargo/config.toml", REPLACED), ("b/.cargo/config.toml", REPLACED));
        assert_eq!(judged(&[], &[a, b], DENY), [not_allowed("a/.cargo/config.toml"), not_allowed("b/.cargo/config.toml")]);
        let diamond = "[source.crates-io]\nreplace-with = 'b'\n[source.b]\nreplace-with = 'd'\n[source.d]\nregistry = \
                       'https://ok.example/index'\n";
        assert_eq!(judged(&[], &[("a/.cargo/config.toml", diamond), b], DENY), [not_allowed("b/.cargo/config.toml")]);
    }

    #[test]
    fn a_relative_place_is_read_from_the_folder_of_its_configuration() {
        let vendored = "[source.crates-io]\nreplace-with = 'v'\n[source.v]\ndirectory = 'vendor'\n";
        let found = judged_in("a", &[], &[("a/.cargo/config.toml", vendored)], "");
        assert!(found[0].contains("leads to the directory a/vendor,"), "{found:?}");
        let moved = judged_in("a", &[("a/.cargo/config.toml", vendored)], &[(".cargo/config.toml", vendored)], "");
        assert!(moved[0].contains("leads to the directory vendor,"), "{moved:?}");
        assert_eq!(based("home/config.toml", "/v"), "/v");
    }
}
