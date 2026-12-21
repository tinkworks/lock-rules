//! Judges a change to cargo's own configuration (`.cargo/config.toml`) by `[sources]` of a cargo-deny configuration.
//!
//! A configuration can change where packages come from while the lockfile stays as it was: a source replacement, a `paths`
//! override, a `git` that follows git's own settings. The lockfile then still names the source it replaced, so neither
//! cargo-deny's `sources` check nor the lockfile sees it. So:
//!
//! **A setting that the change adds or edits passes only if it surely does nothing to where packages come from, or if
//! `[sources]` allows the place it names. Anything else is a finding or a "can't tell".**
//!
//! A replacement is judged by where it leads in the end, through every configuration of the repository: one that leads to a
//! place that isn't explicitly allowed is `source-not-allowed`, with `unknown-registry` or `unknown-git` at `deny`, and a
//! "can't tell" at a milder level, since the lockfile won't show the place later either. A registry that `[registries]`
//! declares and a `git` or `registry` in `[patch]` do show in the lockfile once they are used, and are judged at their level.
//! A setting that is removed can't bring a package from anywhere new and isn't reported.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use toml::{Table, Value};

use super::config::{LONGEST, Level, shown, too_deep};
use super::source::Source;
use super::{Denied, Deny};
use crate::Error;
use crate::diff::readable;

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

/// The configurations of one side, by name.
#[derive(Default)]
struct Names<'a> {
    /// Each `[source]` entry, with the file it is in.
    sources: BTreeMap<&'a str, Vec<(&'a str, &'a Table)>>,
    /// Each `index` of `[registries]`.
    registries: BTreeMap<&'a str, Vec<Place>>,
}

impl<'a> Names<'a> {
    fn of(files: &'a [(&'a str, Table)]) -> Self {
        let mut names = Self::default();
        for (path, table) in files {
            for (name, entry) in table.get("source").and_then(Value::as_table).into_iter().flatten() {
                if let Some(entry) = entry.as_table() {
                    names.sources.entry(name).or_default().push((path, entry));
                }
            }
            for (name, entry) in table.get("registries").and_then(Value::as_table).into_iter().flatten() {
                let index = entry.get("index").and_then(Value::as_str);
                names.registries.entry(name).or_default().push(index.map_or_else(|| Place::Nowhere(name.clone()), registry));
            }
        }
        names
    }

    /// The names that replace this one.
    fn replaced(&self, name: &str) -> Vec<&'a str> {
        let entries = self.sources.get(name).into_iter().flatten();
        entries.filter_map(|(_, entry)| entry.get("replace-with")).map(|to| to.as_str().unwrap_or("")).collect()
    }

    /// Every place a replaced source may lead to, through every configuration. Empty if nothing replaces it.
    fn leads(&self, name: &'a str) -> BTreeSet<Place> {
        let (mut found, mut seen) = (BTreeSet::new(), BTreeSet::from([name]));
        let mut next = self.replaced(name);
        while let Some(to) = next.pop() {
            if !seen.insert(to) {
                found.insert(Place::Loop(to.into()));
                continue;
            }
            let more = self.replaced(to);
            let entries = self.sources.get(to).into_iter().flatten().filter(|(_, entry)| !entry.contains_key("replace-with"));
            let mut places: Vec<Place> = entries.map(|(_, entry)| place(to, entry)).collect();
            places.extend(self.registries.get(to).into_iter().flatten().cloned());
            if places.is_empty() && more.is_empty() {
                places.push(if to == "crates-io" { Place::CratesIo } else { Place::Nowhere(to.into()) });
            }
            found.extend(places);
            next.extend(more);
        }
        found
    }
}

/// A registry at this index.
fn registry(index: &str) -> Place {
    Place::Registry(index.into())
}

/// Where a `[source]` entry is.
fn place(name: &str, entry: &Table) -> Place {
    let text = |key| entry.get(key).map(|value| value.as_str().map(str::to_owned));
    match (text("registry"), text("git"), text("directory"), text("local-registry")) {
        (Some(Some(url)), None, None, None) => registry(&url),
        (None, Some(Some(url)), None, None) => Place::Git(url),
        (None, None, Some(Some(path)), None) => Place::Local("directory", path),
        (None, None, None, Some(Some(path))) => Place::Local("local-registry", path),
        _ => Place::Nowhere(name.into()),
    }
}

/// A configuration as a table, or why it can't be read.
fn read(text: &str) -> Result<Table, String> {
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
#[derive(Default)]
struct Found {
    seen: BTreeSet<String>,
    report: Denied,
}

impl Found {
    fn add(&mut self, level: Level, text: String) {
        if self.seen.insert(text.clone()) {
            match level {
                Level::Deny => self.report.problems.push(text),
                Level::Warn => self.report.warnings.push(text),
                Level::Allow => {}
            }
        }
    }

    fn unsure(&mut self, text: String) {
        if self.seen.insert(text.clone()) {
            self.report.unsure.push(text);
        }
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
fn judge(found: &mut Found, deny: &Deny, place: &Place, setting: &str, hidden: bool) {
    let (kind, url, level) = match place {
        Place::CratesIo => return,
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
        return;
    }
    let text = format!("source-not-allowed: detected '{kind}' source not explicitly allowed: {} ({setting})", shown(url));
    match (level, hidden) {
        (Level::Deny, _) | (Level::Warn | Level::Allow, false) => found.add(level, text),
        (_, true) => found.unsure(format!("{text}; can't tell: {HIDDEN}")),
    }
}

/// What a change to cargo's configuration files does to where packages come from, judged by `[sources]` of `deny`.
///
/// `old` and `new` are every configuration that cargo may read for the workspace on each side, as their path and text:
/// `.cargo/config.toml` and `.cargo/config` in the workspace and above it, and a `CARGO_HOME`'s `config.toml`. What a file
/// sets as it did on the old side isn't reported. A setting that the change adds or edits passes only if it surely doesn't
/// change where packages come from: `[build]`, `[alias]`, `[profile]` and the like. A source replacement, a `[patch]` from git
/// or a registry, and a registry of `[registries]` are judged by `unknown-registry`, `unknown-git` and the allow lists of
/// `[sources]`. A replacement with a directory, `paths`, `include`, `net.git-fetch-with-cli`, a file that isn't TOML or a key
/// it doesn't know are in [`Denied::unsure`], as is a replacement that isn't allowed at a level below `deny`: the lockfile
/// still names the source it replaces, so cargo-deny doesn't see it. An `include` is in it whether it changed or not.
///
/// Fails if the answer would hold more than 4 MB of text.
pub fn cargo_config(old: &[(&str, &str)], new: &[(&str, &str)], deny: &Deny) -> Result<Denied, Error> {
    let mut found = Found::default();
    let before: Vec<(&str, Table)> = old.iter().map(|(path, text)| (*path, read(text).unwrap_or_default())).collect();
    let mut after = Vec::new();
    for (path, text) in new {
        match read(text) {
            Ok(table) => after.push((*path, table)),
            Err(why) => found.unsure(format!("can't tell: {} can't be read: {why}", shown(path))),
        }
    }
    for (path, table) in &after {
        if table.contains_key("include") {
            found.unsure(format!("can't tell: include in {} {INCLUDE}", shown(path)));
        }
    }
    let (was, is) = (Names::of(&before), Names::of(&after));
    let same: BTreeSet<&str> = new.iter().filter(|file| old.contains(file)).map(|(path, _)| *path).collect();
    let nothing = Table::new();
    for (path, table) in after.iter().filter(|(path, _)| !same.contains(path)) {
        let old_table = before.iter().find(|(at, _)| at == path).map_or(&nothing, |(_, table)| table);
        let (mut now, mut then) = (Vec::new(), Vec::new());
        settings(table, &mut Vec::new(), &mut now);
        settings(old_table, &mut Vec::new(), &mut then);
        let then: BTreeMap<Vec<&str>, &Value> = then.into_iter().collect();
        for (key, value) in now.into_iter().filter(|(key, value)| then.get(key) != Some(value)) {
            let setting = format!("{} in {}", shown(&key.join(".")), shown(path));
            match effect(&key, value) {
                Effect::None | Effect::PatchRegistry("crates-io") => {}
                Effect::Declares(place) => judge(&mut found, deny, &place, &setting, false),
                Effect::PatchRegistry(name) => {
                    let nowhere = [Place::Nowhere(name.into())];
                    for place in is.registries.get(name).map_or(&nowhere[..], Vec::as_slice) {
                        judge(&mut found, deny, place, &setting, false);
                    }
                }
                Effect::Unsure(why) => found.unsure(format!("can't tell: {setting} {why}")),
            }
        }
    }
    for (name, entries) in &is.sources {
        let Some((path, _)) = entries.iter().find(|(_, entry)| entry.contains_key("replace-with")) else { continue };
        let then = was.leads(name);
        let setting = format!("source.{}.replace-with in {}", shown(name), shown(path));
        for place in is.leads(name).difference(&then) {
            judge(&mut found, deny, place, &setting, true);
        }
    }
    let report = found.report;
    readable(report.problems.iter().chain(&report.warnings).chain(&report.unsure))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLACED: &str = "[source.crates-io]\nreplace-with = 'mirror'\n[source.mirror]\nregistry = 'https://mirror.example/index'\n";

    fn judged(old: &[(&str, &str)], new: &[(&str, &str)], deny: &str) -> Vec<String> {
        let found = cargo_config(old, new, &Deny::parse(deny).unwrap()).unwrap();
        let mark = |mark: char, lines: Vec<String>| lines.into_iter().map(move |line| format!("{mark} {line}"));
        mark('!', found.problems).chain(mark('?', found.warnings)).chain(mark('%', found.unsure)).collect()
    }

    fn added(text: &str, deny: &str) -> Vec<String> {
        judged(&[], &[(".cargo/config.toml", text)], deny)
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
        assert_eq!(judged(&place, &both, deny).len(), 1, "the place is in a file that didn't change");
        let elsewhere = [("ws/.cargo/config.toml", "[source.mirror]\nregistry = 'https://other.example/index'\n")];
        assert_eq!(judged(&both, &[split[0], elsewhere[0]], deny).len(), 1, "only the place changed");
        let found = judged(&both, &split, deny);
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
}
