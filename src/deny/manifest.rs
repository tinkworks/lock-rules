//! Whether the lockfile still fits the manifests that a change touches.
//!
//! cargo-deny lets cargo bring the lockfile up to date first, or fails with `--locked`. A lockfile that wasn't updated with its
//! `Cargo.toml` doesn't hold what the change brings in, and nothing else here would say so. So:
//!
//! **What a changed manifest asks for and its package's entry in the lockfile doesn't have is a "can't tell".**
//!
//! Only what the change did counts: a manifest that didn't fit before in the same way isn't reported. That a feature is turned
//! on doesn't show in the lockfile at all if cargo needed nothing more for it, so it is a "can't tell" too, unless the entry of
//! the crate changed with it.
//!
//! A `[patch]` counts wherever cargo reads it for this workspace: in the manifest beside the lockfile, or in cargo's
//! configuration.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use semver::{Version, VersionReq};
use toml::{Table, Value};

use super::cargo::{based, chain, is_config, read};
use super::config::{LONGEST, nests_deeper, shown};
use super::{CRATES_IO, Denied, STEPS, Steps};
use crate::Error;
use crate::diff::{Lock, Room, cut, no_commit};

/// The most parts of a dotted key and the most brackets inside each other: other tools keep their settings in `metadata`.
const PARTS: usize = 8;
const DEEP: usize = 16;

/// The kinds of dependencies, each with its old spelling. cargo leaves out the first kind for a crate that isn't a member.
const KINDS: &[&str] = &["dev-dependencies", "dev_dependencies", "dependencies", "build-dependencies", "build_dependencies"];

/// Where a dependency comes from, as a manifest says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum From<'a> {
    Path,
    /// Its URL, and the key and the value it is pinned by.
    Git(&'a str, Option<(&'static str, &'a str)>),
    /// `None` for crates.io, else the name of a registry, which only cargo's configuration gives a place.
    Registry(Option<&'a str>),
}

impl<'a> From<'a> {
    fn of(spec: &'a Value) -> Self {
        let text = |key| spec.get(key).and_then(Value::as_str);
        if let Some(url) = text("git") {
            let pin = ["branch", "tag", "rev"].into_iter().find_map(|key| Some((key, text(key)?)));
            Self::Git(url, pin)
        } else if spec.get("path").is_some() {
            Self::Path
        } else {
            // `crates-io` is the name that cargo itself gives to it.
            Self::Registry(text("registry").or_else(|| text("registry-index")).filter(|name| *name != "crates-io"))
        }
    }

    /// Whether a package with this source in the lockfile can be the one that is meant.
    fn fits(self, source: Option<&str>) -> bool {
        match (self, source) {
            (Self::Path, source) => source.is_none(),
            (_, None) => false,
            (Self::Registry(None), Some(source)) => source == CRATES_IO,
            (Self::Registry(Some(_)), Some(source)) => !source.starts_with("git+") && source != CRATES_IO,
            (Self::Git(url, pin), Some(source)) => {
                let Some(source) = source.strip_prefix("git+") else { return false };
                let (at, query) = no_commit(source).split_once('?').unwrap_or((no_commit(source), ""));
                let pinned = match (pin, query.split_once('=')) {
                    (None, None) => query.is_empty(),
                    // A version 4 lockfile escapes the value, and version 3 doesn't.
                    (Some((key, value)), Some((is, locked))) => key == is && (value == locked || unescaped(locked) == value.as_bytes()),
                    _ => false,
                };
                pinned && plain(url) == plain(at)
            }
        }
    }
}

/// A repository's URL without what cargo doesn't tell apart.
fn plain(url: &str) -> String {
    let url = url.trim_end_matches('/');
    let url = url.strip_suffix(".git").unwrap_or(url);
    if url.to_ascii_lowercase().contains("//github.com/") { url.to_ascii_lowercase() } else { url.into() }
}

/// The value of a query, without its `%` escapes and with a `+` as a space.
fn unescaped(text: &str) -> Vec<u8> {
    let mut found = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, more @ ..] = rest {
        let hex = more.get(..2).and_then(|two| std::str::from_utf8(two).ok()).and_then(|two| u8::from_str_radix(two, 16).ok());
        (rest, ()) = match (first, hex) {
            (b'%', Some(byte)) => (more.get(2..).unwrap_or_default(), found.push(byte)),
            (b'+', _) => (more, found.push(b' ')),
            _ => (more, found.push(*first)),
        };
    }
    found
}

/// A dependency as a manifest asks for it, with what it takes from the workspace.
#[derive(Debug)]
struct Need<'a> {
    /// Its name in the manifest, which `package` can change.
    key: &'a str,
    name: &'a str,
    version: Option<&'a str>,
    from: From<'a>,
    /// The path of a local one, after the folder that it starts at.
    path: Option<(&'a str, &'a str)>,
    optional: bool,
    /// What it turns on, `default` too unless that is turned off.
    features: BTreeSet<&'a str>,
}

impl<'a> Need<'a> {
    /// `at` is the folder of the manifest, and `home` the folder and the manifest of the workspace it belongs to.
    fn of(key: &'a str, spec: &'a Value, at: &'a str, home: Option<(&'a str, &'a Table)>) -> Self {
        let inherits = spec.get("workspace").and_then(Value::as_bool) == Some(true);
        let shared = || home.and_then(|(at, home)| Some((at, home.get("workspace")?.get("dependencies")?.get(key)?)));
        // cargo doesn't read a manifest that takes what its workspace doesn't have.
        let (at, base) = if inherits { shared().unwrap_or((at, spec)) } else { (at, spec) };
        let mut features: BTreeSet<&str> = [base, spec].into_iter().flat_map(|spec| texts(spec.get("features"))).collect();
        let default = |spec: &Value| ["default-features", "default_features"].iter().find_map(|key| spec.get(key)?.as_bool());
        if default(base) != Some(false) || inherits && default(spec) == Some(true) {
            features.insert("default");
        }
        Self {
            key,
            name: base.get("package").and_then(Value::as_str).unwrap_or(key),
            version: base.as_str().or_else(|| base.get("version")?.as_str()),
            from: From::of(base),
            path: base.get("path").and_then(Value::as_str).map(|path| (at, path)),
            optional: spec.get("optional").and_then(Value::as_bool) == Some(true),
            features,
        }
    }

    /// The manifest that a path leads to, if that is in the repository.
    fn leads(&self) -> Option<String> {
        let (at, to) = self.path?;
        let mut at = joined(at, to)?;
        at.push("Cargo.toml".into());
        Some(at.join("/"))
    }

    /// Whether a version is one that it takes. A requirement that isn't one takes none.
    fn takes(&self, version: &Version) -> bool {
        self.version.is_none_or(|req| VersionReq::parse(req).is_ok_and(|req| req.matches(version)))
    }

    fn shown(&self) -> String {
        let version = self.version.map_or(String::new(), |version| format!(" {version}"));
        let from = match self.from {
            From::Path => " from a local path".into(),
            From::Git(url, pin) => format!(" from {url}{}", pin.map_or(String::new(), |(key, value)| format!("?{key}={value}"))),
            From::Registry(name) => name.map_or(String::new(), |name| format!(" from the registry {name}")),
        };
        shown(&format!("{}{version}{from}", self.name))
    }
}

/// The texts of a list.
fn texts(list: Option<&Value>) -> impl Iterator<Item = &str> {
    list.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
}

/// The folder of a manifest, `""` at the root.
fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// A path from the folder `base`, from the repository's root. `None` if it leads out of it.
fn joined(base: &str, path: &str) -> Option<Vec<String>> {
    let mut parts: Vec<String> = base.split('/').filter(|part| !part.is_empty()).map(str::to_owned).collect();
    for part in path.split('/').filter(|part| !matches!(*part, "" | ".")) {
        if part == ".." {
            parts.pop()?;
        } else {
            parts.push(part.into());
        }
    }
    Some(parts)
}

/// Whether a folder is one that a pattern in `members` names. Only `*`, `?` and `**` are told apart: a part with a `[` may be
/// anything.
fn matches(pattern: &[String], folder: &[String]) -> bool {
    match pattern {
        [] => folder.is_empty(),
        [first, rest @ ..] if first == "**" => {
            (0..=folder.len()).any(|skip| folder.get(skip..).is_some_and(|folder| matches(rest, folder)))
        }
        [first, rest @ ..] => match folder {
            [name, more @ ..] => (first.contains('[') || fits(first, name)) && matches(rest, more),
            [] => false,
        },
    }
}

/// Whether a name fits a pattern with `*` and `?`.
fn fits(pattern: &str, name: &str) -> bool {
    // Where each start of the pattern can end in the name, so that many stars don't take ever longer.
    let name: Vec<char> = name.chars().collect();
    let mut ends = BTreeSet::from([0_usize]);
    for c in pattern.chars() {
        ends = match c {
            '*' => ends.first().map_or_else(BTreeSet::new, |&first| (first..=name.len()).collect()),
            _ => {
                ends.iter().filter(|&&at| name.get(at).is_some_and(|&is| c == '?' || c == is)).filter_map(|at| at.checked_add(1)).collect()
            }
        };
    }
    ends.contains(&name.len())
}

/// `[patch]` of cargo's configuration when it runs in `folder`: each setting from the nearest file that has it. A path starts at
/// the folder of its file there, and at the repository's root here. A file that can't be read has none.
fn patch_tables(configs: &[(&str, &str)], folder: &str, home: Option<&str>) -> Table {
    let configs: Vec<(&str, Table)> = configs.iter().map(|(path, text)| (*path, read(text).unwrap_or_default())).collect();
    let mut found = Table::new();
    for (file, table) in chain(&configs, folder, home) {
        let Some(mut patch) = table.get("patch").and_then(Value::as_table).cloned() else { continue };
        let entries = patch.iter_mut().filter_map(|(_, table)| table.as_table_mut()).flat_map(|table| table.iter_mut());
        for path in entries.filter_map(|(_, spec)| spec.get_mut("path")) {
            if let Value::String(path) = path {
                *path = based(file, path);
            }
        }
        fill(&mut found, patch);
    }
    found
}

/// Adds the settings that a table doesn't have yet.
fn fill(table: &mut Table, more: Table) {
    for (key, value) in more {
        match (table.get_mut(&key), value) {
            (Some(Value::Table(there)), Value::Table(more)) => fill(there, more),
            (Some(_), _) => {}
            (None, value) => drop(table.insert(key, value)),
        }
    }
}

/// The manifests of one side that were given, and the lockfile there.
struct Side<'a> {
    lock: &'a Lock,
    below: Vec<Vec<usize>>,
    /// The folder of the lockfile.
    folder: &'a str,
    manifests: BTreeMap<&'a str, Table>,
    unread: Vec<(&'a str, String)>,
    /// `[patch]` of cargo's configuration, with its paths from the repository's root.
    configured: Table,
    /// The `members` and `exclude` of the workspace, from the repository's root.
    listed: Vec<Vec<String>>,
    left_out: Vec<Vec<String>>,
    /// The manifests of the workspace's members, and with them those of every crate that a path or a `[patch]` leads to.
    members: BTreeSet<String>,
    used: BTreeSet<String>,
}

/// What a manifest asks for that the lockfile doesn't have, or the other way round.
type Misfits = BTreeSet<String>;

/// A locked version, its source, and the names and versions that it needs.
type Entry<'a> = (&'a str, Option<&'a str>, BTreeSet<(&'a str, &'a str)>);

impl<'a> Side<'a> {
    fn new(files: &[(&'a str, &str)], folder: &'a str, home: Option<&str>, lock: &'a Lock) -> Result<Self, Error> {
        let below = lock.dependencies()?;
        let (manifests, unread) = (BTreeMap::new(), Vec::new());
        let (listed, left_out, members, used) = (Vec::new(), Vec::new(), BTreeSet::new(), BTreeSet::new());
        let (configs, files): (Vec<_>, Vec<_>) = files.iter().copied().partition(|(path, _)| is_config(path));
        let configured = patch_tables(&configs, folder, home);
        let mut side = Self { lock, below, folder, manifests, unread, configured, listed, left_out, members, used };
        for &(path, text) in &files {
            let table = if text.len() > LONGEST {
                Err(format!("it has {} bytes, more than {LONGEST}", text.len()))
            } else if nests_deeper(text, PARTS, DEEP) {
                Err("it nests deeper than is read here".into())
            } else {
                toml::from_str(text).map_err(|e| format!("it isn't TOML that cargo reads: {}", shown(e.message())))
            };
            match table {
                Ok(table) => drop(side.manifests.insert(path, table)),
                Err(why) => side.unread.push((path, why)),
            }
        }
        let folders = |key| texts(side.workspace().and_then(|workspace| workspace.get(key))).filter_map(|at| joined(folder, at)).collect();
        (side.listed, side.left_out) = (folders("members"), folders("exclude"));
        side.members = side.reached(files.iter().map(|(path, _)| (*path).to_owned()).filter(|path| side.named(path)).collect(), true);
        let patches = side.patches().into_iter().filter_map(|patch| patch.leads());
        side.used = side.reached(side.members.iter().cloned().chain(patches).collect(), false);
        Ok(side)
    }

    /// These manifests, and those that their path dependencies lead to. With `members`, only what cargo makes a member of the
    /// workspace: what is in its folder, isn't excluded and has no other workspace.
    fn reached(&self, mut todo: Vec<String>, members: bool) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        while let Some(path) = todo.pop() {
            if let Some((at, table)) = self.manifests.get_key_value(path.as_str()).filter(|_| !seen.contains(&path)) {
                let needs = self.asked(at, table, members || self.members.contains(&path));
                let next = needs.iter().filter_map(Need::leads);
                todo.extend(next.filter(|next| !members || self.named(next) || self.joins(next)));
            }
            seen.insert(path);
        }
        seen
    }

    /// Whether a path dependency of a member is one too.
    fn joins(&self, path: &str) -> bool {
        self.home(path).is_some_and(|(at, _)| at == self.folder)
    }

    /// The folder and the manifest of the workspace that a manifest belongs to: its own, the one it names, or the nearest one
    /// above it, if that doesn't exclude it.
    fn home(&self, path: &str) -> Option<(&str, &Table)> {
        let own = self.manifests.get_key_value(path).filter(|(_, table)| table.contains_key("workspace"));
        if let Some((path, table)) = own {
            return Some((folder(path), table));
        }
        let at = joined(folder(path), "")?;
        let root = |folder: &[String]| {
            let path = folder.iter().map(String::as_str).chain(["Cargo.toml"]).collect::<Vec<_>>().join("/");
            self.manifests.get_key_value(path.as_str()).filter(|(_, table)| table.contains_key("workspace"))
        };
        let package = |table: &Table| table.get("package")?.get("workspace")?.as_str().and_then(|to| joined(folder(path), to));
        if let Some(named) = self.manifests.get(path).and_then(package) {
            return root(&named).map(|(path, table)| (folder(path), table));
        }
        let (found, table) = (0..at.len()).rev().find_map(|parts| root(at.get(..parts)?))?;
        let found = folder(found);
        let excluded = || {
            let workspace = table.get("workspace");
            let lists = |key, whole: bool| {
                let mut entries = texts(workspace.and_then(|workspace| workspace.get(key))).filter_map(|entry| joined(found, entry));
                entries.any(|entry| if whole { at == entry } else { at.starts_with(&entry) })
            };
            lists("exclude", false) && !lists("members", true)
        };
        (!excluded()).then_some((found, table))
    }

    /// The manifest beside the lockfile.
    fn root(&self) -> Option<&Table> {
        self.manifests.iter().find(|(path, _)| self.is_root(path)).map(|(_, table)| table)
    }

    fn is_root(&self, path: &str) -> bool {
        folder(path) == self.folder
    }

    fn workspace(&self) -> Option<&Value> {
        self.root()?.get("workspace")
    }

    /// Whether the workspace names this manifest itself, and doesn't leave it to a path dependency.
    fn named(&self, path: &str) -> bool {
        let Some(at) = joined(folder(path), "") else { return false };
        self.is_root(path) || self.listed.contains(&at) || !self.excluded(path) && self.listed.iter().any(|member| matches(member, &at))
    }

    fn excluded(&self, path: &str) -> bool {
        joined(folder(path), "").is_some_and(|at| self.left_out.iter().any(|entry| at.starts_with(entry)))
    }

    /// The name and the version of the package in a manifest; no version if its workspace, which should have it, doesn't.
    fn package<'t>(&'t self, path: &str, table: &'t Table) -> Option<(&'t str, Option<&'t str>)> {
        let package = table.get("package").or_else(|| table.get("project"))?;
        let version = match package.get("version") {
            None => Some("0.0.0"),
            Some(Value::String(version)) => Some(version.as_str()),
            Some(_) => self.home(path).and_then(|(_, home)| home.get("workspace")?.get("package")?.get("version")?.as_str()),
        };
        Some((package.get("name")?.as_str()?, version))
    }

    /// The packages of our own by this name.
    fn own(&self, name: &str) -> Vec<usize> {
        let packages = self.lock.packages.iter().enumerate();
        packages.filter(|(_, p)| p.source.is_none() && p.name == name).map(|(i, _)| i).collect()
    }

    /// The dependencies that a manifest asks for, as far as they count for its crate.
    fn needs<'t>(&'t self, path: &'t str, table: &'t Table) -> Vec<Need<'t>> {
        self.asked(path, table, self.members.contains(path))
    }

    /// The dependencies in a manifest, with those for development or without.
    fn asked<'t>(&'t self, path: &'t str, table: &'t Table, dev: bool) -> Vec<Need<'t>> {
        let targets = table.get("target").and_then(Value::as_table).into_iter().flat_map(Table::values).filter_map(Value::as_table);
        let kinds = if dev { KINDS } else { KINDS.get(2..).unwrap_or_default() };
        let tables = std::iter::once(table).chain(targets);
        let lists = tables.flat_map(|table| kinds.iter().filter_map(|kind| table.get(*kind)?.as_table()));
        let (at, home) = (folder(path), self.home(path));
        let mut found: Vec<Need> = lists.flatten().map(|(key, spec)| Need::of(key, spec, at, home)).collect();
        // `serde/derive`, and `serde?/derive`, turns on a feature of a dependency.
        let lists = table.get("features").and_then(Value::as_table).into_iter().flat_map(Table::values);
        let mut more: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (key, feature) in lists.flat_map(|list| texts(Some(list))).filter_map(|text| text.split_once('/')) {
            more.entry(key.strip_suffix('?').unwrap_or(key)).or_default().insert(feature);
        }
        for need in &mut found {
            need.features.extend(more.get(need.key).into_iter().flatten());
        }
        found
    }

    /// The `[patch]` entries of the workspace. A dependency of the same name can be locked as one says. For one source and key,
    /// cargo takes the entry of its configuration and not the manifest's.
    fn patches(&self) -> Vec<Need<'_>> {
        fn entries(patch: &Table) -> impl Iterator<Item = (&String, &String, &Value)> {
            let tables = patch.iter().filter_map(|(source, table)| Some((source, table.as_table()?)));
            tables.flat_map(|(source, table)| table.iter().map(move |(key, spec)| (source, key, spec)))
        }
        let configured = entries(&self.configured).map(|(_, key, spec)| Need::of(key, spec, "", None));
        let written = self.root().and_then(|root| root.get("patch")?.as_table()).into_iter().flat_map(entries);
        let written = written.filter(|(source, key, _)| self.configured.get(*source).and_then(|table| table.get(*key)).is_none());
        configured.chain(written.map(|(_, key, spec)| Need::of(key, spec, self.folder, None))).collect()
    }

    /// Whether the lockfile holds what a `[patch]` entry names, used or not.
    fn patched(&self, patch: &Need) -> bool {
        let used = self.lock.packages.iter().filter(|p| p.name == patch.name).any(|p| patch.from.fits(p.source.as_deref()));
        used || self.lock.unused.iter().any(|p| p.name == patch.name && patch.from.fits(p.source.as_deref()))
    }

    /// Whether the lockfile has a crate as this entry says though no `[patch]` does any more: a published crate can't need a
    /// local one or one from git by itself, and one from git can't need a local one. Manifests say what our own crates need.
    ///
    /// One from git can name another repository itself, so it is a trace only while the versions of the crate stayed the same.
    fn leftover(&self, patch: &Need, was: &Self) -> bool {
        let is = |name: &str, source: Option<&str>| name == patch.name && patch.from.fits(source);
        let same = self.versions(patch.name) == was.versions(patch.name);
        let odd = |source: &str| patch.from == From::Path || !source.starts_with("git+") || same && !patch.from.fits(Some(source));
        let above = self.lock.packages.iter().zip(&self.below).filter(|(p, _)| p.source.as_deref().is_some_and(odd));
        let held = above.flat_map(|(_, below)| below).map(|&j| &self.lock.packages[j]).any(|p| is(&p.name, p.source.as_deref()));
        held || self.lock.unused.iter().any(|p| is(&p.name, p.source.as_deref()))
    }

    /// The locked versions of a crate, each with its source.
    fn versions(&self, name: &str) -> BTreeSet<(&Version, Option<&str>)> {
        let packages = self.lock.packages.iter().zip(&self.lock.versions).filter(|(p, _)| p.name == name);
        packages.map(|(p, version)| (version, p.source.as_deref())).collect()
    }

    /// Whether a published version is locked that this new entry should have replaced, since they are compatible.
    fn passed_over(&self, patch: &Need, was: &Self) -> bool {
        let locked = self.versions(patch.name);
        let (there, others): (Vec<_>, Vec<_>) = locked.iter().partition(|(_, source)| patch.from.fits(*source));
        let takes = |other: &Version| VersionReq::parse(&other.to_string()).is_ok_and(|req| there.iter().any(|(is, _)| req.matches(is)));
        let published = |source: Option<&str>| source.is_some_and(|source| !source.starts_with("git+"));
        locked == was.versions(patch.name) && others.iter().any(|(other, source)| published(*source) && takes(other))
    }

    /// Where a manifest and the lockfile don't fit together.
    fn misfits(&self, path: &str, table: &Table, steps: &mut Steps) -> Result<Misfits, Error> {
        let mut found = Misfits::new();
        if self.is_root(path) {
            let missing = self.patches().into_iter().filter(|patch| !self.patched(patch));
            found.extend(missing.map(|patch| format!("[patch] has {}", patch.shown())));
        }
        let Some((name, version)) = self.package(path, table) else { return Ok(found) };
        let own = self.own(name);
        let same = own.iter().copied().find(|&i| version.is_none_or(|version| self.lock.packages[i].version == version));
        if same.is_none() && (!own.is_empty() || self.named(path)) {
            found.insert(shown(&format!("{name} is {}", version.unwrap_or("new"))));
        }
        let Some(i) = same.or(own.first().copied()) else { return Ok(found) };
        let mut locked: BTreeMap<&str, Vec<(usize, bool)>> = BTreeMap::new();
        for &j in &self.below[i] {
            locked.entry(&self.lock.packages[j].name).or_default().push((j, false));
        }
        let patches = self.patches();
        for need in self.needs(path, table) {
            let mut there = false;
            let from: Vec<From> =
                std::iter::once(need.from).chain(patches.iter().filter(|p| p.name == need.name).map(|p| p.from)).collect();
            steps.take(patches.len())?;
            for (j, asked) in locked.get_mut(need.name).into_iter().flatten() {
                steps.take(from.len())?;
                let source = self.lock.packages[*j].source.as_deref();
                if need.takes(&self.lock.versions[*j]) && from.iter().any(|from| from.fits(source)) {
                    (there, *asked) = (true, true);
                }
            }
            // Only a feature that is on makes cargo lock an optional dependency of a crate that isn't a member.
            let off = need.optional && !self.members.contains(path) && !locked.contains_key(need.name);
            if !there && !off {
                found.insert(format!("{} needs {}", shown(name), need.shown()));
                // It is said once, not also of what is locked in its place.
                locked.remove(need.name);
            }
        }
        for (dependency, versions) in locked {
            if versions.iter().any(|(_, asked)| !asked) {
                found.insert(format!(
                    "{} doesn't need {dependency}{}",
                    shown(name),
                    if versions.len() > 1 { " in each version" } else { "" }
                ));
            }
        }
        Ok(found)
    }

    /// The names, versions and sources that a package of our own needs.
    fn below(&self, package: &str) -> BTreeSet<(&str, &str, Option<&str>)> {
        let below = self.own(package).into_iter().flat_map(|i| &self.below[i]).map(|&j| &self.lock.packages[j]);
        below.map(|p| (p.name.as_str(), p.version.as_str(), p.source.as_deref())).collect()
    }

    /// What cargo locks of a crate that isn't a member and the lockfile doesn't explain: its features, what is optional, and
    /// whether that all counted because it was a member.
    fn features(&self, path: &str, table: &Table) -> (Option<Value>, BTreeSet<String>, bool) {
        let needs = self.needs(path, table).into_iter();
        let optional: BTreeSet<String> = needs.filter(|need| need.optional).map(|need| need.key.to_owned()).collect();
        let all = self.members.contains(path) && !optional.is_empty();
        (table.get("features").cloned(), optional, all)
    }

    /// The manifest of a crate that is used here: at the same path, or else in another folder.
    fn before(&self, path: &str, name: Option<&str>) -> Option<(&str, &Table)> {
        let used = || self.manifests.iter().filter(|(at, _)| self.used.contains(**at)).map(|(at, table)| (*at, table));
        let same = |at: &str, table: &Table| name.is_some() && self.package(at, table).map(|(name, _)| name) == name;
        used().find(|(at, _)| *at == path).or_else(|| used().find(|(at, table)| same(at, table)))
    }

    /// What the lockfile says about a dependency of a package: each version that fits, its source and what it needs.
    fn entries(&self, package: &str, need: &Need) -> BTreeSet<Entry<'_>> {
        let patches: Vec<From> = self.patches().iter().filter(|patch| patch.name == need.name).map(|patch| patch.from).collect();
        let fits = |j: usize| {
            let (p, version) = (&self.lock.packages[j], &self.lock.versions[j]);
            let from = || std::iter::once(&need.from).chain(&patches).any(|from| from.fits(p.source.as_deref()));
            p.name == need.name && need.takes(version) && from()
        };
        let below = self.own(package).into_iter().flat_map(|i| &self.below[i]).copied().filter(|&j| fits(j));
        let needs =
            |j: usize| self.below[j].iter().map(|&k| &self.lock.packages[k]).map(|p| (p.name.as_str(), p.version.as_str())).collect();
        below.map(|j| (j, &self.lock.packages[j])).map(|(j, p)| (p.version.as_str(), p.source.as_deref(), needs(j))).collect()
    }
}

/// One dependency can be in several tables, and then all its features count.
fn joined_up(needs: Vec<Need<'_>>) -> Vec<Need<'_>> {
    let mut found: Vec<Need> = Vec::new();
    let mut at = BTreeMap::new();
    for need in needs {
        let i = *at.entry((need.key, need.name, need.version)).or_insert(found.len());
        match found.get_mut(i) {
            Some(there) => there.features.extend(need.features),
            None => found.push(need),
        }
    }
    found
}

/// What a manifest changes about its dependencies without a trace in the lockfile, which would look the same if it was right
/// and if nobody updated it.
fn unseen(path: &str, after: &Table, was: &Side, is: &Side) -> Vec<String> {
    let Some((name, _)) = is.package(path, after) else { return Vec::new() };
    let Some((from, before)) = was.before(path, Some(name)) else { return Vec::new() };
    let old = joined_up(was.needs(from, before));
    // A member has all its features on already.
    let member = |need: &Need| need.leads().is_some_and(|to| is.members.contains(&to));
    let now = joined_up(is.needs(path, after)).into_iter().filter(|need| !member(need));
    let mut found = Vec::new();
    let same = !was.own(name).is_empty() && !is.own(name).is_empty() && was.below(name) == is.below(name);
    if same && !is.members.contains(path) && was.features(from, before) != is.features(path, after) {
        found.push(shown(&format!("other features or optional dependencies in {name}")));
    }
    for need in now {
        // One key can be in several tables with a version each. So it is the one with the same key and version, or else one that
        // is locked as the same crate, first by the same key, or else any with that key.
        let entries = is.entries(name, &need);
        let same = |other: &&Need| (other.key, other.name) == (need.key, need.name);
        let locked = |other: &Need| !was.entries(name, other).is_disjoint(&entries);
        let keyed: Vec<&Need> = old.iter().filter(same).collect();
        let exact: Vec<&Need> = keyed.iter().copied().filter(|other| other.version == need.version).collect();
        let alike: Vec<&Need> = keyed.iter().copied().filter(|other| locked(other)).collect();
        let named: Vec<&Need> = old.iter().filter(|other| other.name == need.name && locked(other)).collect();
        let had = [exact, alike, named, keyed].into_iter().find(|had| !had.is_empty()).unwrap_or_default();
        if had.is_empty() || entries.is_empty() || entries != was.entries(name, &need) {
            continue;
        }
        let new: Vec<&str> =
            need.features.iter().copied().filter(|feature| !had.iter().any(|had| had.features.contains(feature))).collect();
        if !new.is_empty() {
            found.push(shown(&format!("{} with {}", need.name, cut(&new))));
        }
        let moved = |had: &&Need| matches!((had.from, need.from), (From::Registry(Some(was)), From::Registry(Some(is))) if was != is);
        if had.iter().all(moved) {
            found.push(shown(&format!("{} from another registry", need.name)));
        }
    }
    found
}

/// Whether [`cargo_manifests`] has to be given every `Cargo.toml` of the repository, and not only those that differ.
///
/// `old` and `new` are the manifests that differ and the one in `folder`, with cargo's configuration files, on each side, as for
/// that function. The others matter if that one or a `[patch]` of the configuration differs, since that can change what they
/// take, or if only they say which crates belong to the workspace: a manifest differs that `members` doesn't name, or one asks
/// for other local crates or other features of them.
///
/// It is `true` if one of them can't be read.
pub fn needs_every_manifest(old: &[(&str, &str)], new: &[(&str, &str)], folder: &str, home: Option<&str>) -> bool {
    let none = Lock::empty();
    let (Ok(was), Ok(is)) = (Side::new(old, folder, home, &none), Side::new(new, folder, home, &none)) else { return true };
    let local = |side: &Side, path: &str| -> BTreeSet<(Option<String>, Vec<String>)> {
        let needs = side.manifests.get_key_value(path).map_or_default(|(path, table)| side.asked(path, table, true));
        let local = needs.iter().filter(|need| need.path.is_some());
        local.map(|need| (need.leads(), need.features.iter().map(|&name| name.to_owned()).collect())).collect()
    };
    let text = |files: &[(&str, &str)], path: &str| files.iter().find(|(at, _)| *at == path).map(|(_, text)| (*text).to_owned());
    let paths: BTreeSet<&str> = old.iter().chain(new).map(|(path, _)| *path).filter(|path| !is_config(path)).collect();
    let mut differ = paths.into_iter().filter(|path| text(old, path) != text(new, path));
    let broken = !was.unread.is_empty() || !is.unread.is_empty();
    broken
        || was.configured != is.configured
        || differ.any(|path| is.is_root(path) || !was.named(path) || !is.named(path) || local(&was, path) != local(&is, path))
}

/// Whether `new` still fits the manifests that a change touches, for the workspace of the lockfile in `folder`.
///
/// `old` and `new` are manifests on each side, as their path and text, with `old_lock` and `new_lock` the lockfile there. Paths
/// start at the repository's root and have `/` between their parts; `folder` is one too, `""` for the root. Give every
/// `Cargo.toml` that the change adds, edits or removes, and the one in `folder`, on each side that has them, or every
/// `Cargo.toml` of the repository if [`needs_every_manifest`] says so.
///
/// Give cargo's configuration files among them, whether they differ or not, with `home` the folder of a `CARGO_HOME` in the
/// repository, both as for [`cargo_config`](crate::cargo_config): a `[patch]` can be in one. It counts as cargo reads it when it
/// runs in `folder`. Only that function reports a configuration that can't be read or that includes another.
///
/// Everything it finds is in [`Denied::unsure`], since cargo would update the lockfile, and what it then holds isn't known here:
/// a dependency that the package's entry doesn't have in a version and from a source that the manifest asks for, one that it
/// has and the manifest doesn't, a package or a version of one that isn't locked, a `[patch]` that isn't, a feature that is
/// turned on for a crate whose entry stayed the same, other features of a path crate that isn't a member, and a manifest that
/// can't be read. What was so before isn't reported, nor is a manifest that is gone: cargo takes a lockfile that still has its
/// package, or refuses it only to take away what nothing else needs. Only the manifests count that cargo reads for this
/// workspace: its members, and the crates that a path or a `[patch]` leads to.
///
/// Fails if an entry in a package's `dependencies` matches no package, or several, in either lockfile, or if the answer would hold
/// more than 4 MB of text.
pub fn cargo_manifests(
    old: &[(&str, &str)],
    new: &[(&str, &str)],
    folder: &str,
    home: Option<&str>,
    old_lock: &Lock,
    new_lock: &Lock,
) -> Result<Denied, Error> {
    let (was, is) = (Side::new(old, folder, home, old_lock)?, Side::new(new, folder, home, new_lock)?);
    let (mut found, mut room, mut steps) = (Denied::default(), Room::new(), Steps(STEPS));
    for (path, why) in &is.unread {
        // Another can be a template.
        if !is.used.contains(*path) {
            continue;
        }
        room.push(&mut found.unsure, format!("can't tell: {} can't be read: {why}", shown(path)))?;
    }
    for (path, table) in is.manifests.iter().filter(|(path, _)| is.used.contains(**path)) {
        let mut misfits = is.misfits(path, table, &mut steps)?;
        if let Some((from, before)) = was.before(path, is.package(path, table).map(|(name, _)| name)) {
            let before = was.misfits(from, before, &mut steps)?;
            misfits.retain(|misfit| !before.contains(misfit));
            if is.is_root(path) {
                let (then, now) = (was.patches(), is.patches());
                let within = |patch: &Need, list: &[Need]| list.iter().any(|other| (other.name, other.from) == (patch.name, patch.from));
                let gone = then.iter().filter(|patch| !within(patch, &now) && is.leftover(patch, &was));
                misfits.extend(gone.map(|patch| format!("[patch] no longer has {}", patch.shown())));
                let new = now.iter().filter(|patch| !within(patch, &then) && is.passed_over(patch, &was));
                misfits.extend(new.map(|patch| format!("[patch] has {}", patch.shown())));
                if was.root().and_then(|root| root.get("replace")) != table.get("replace") {
                    misfits.insert("[replace] changed".into());
                }
            }
        }
        if !misfits.is_empty() {
            let misfits: Vec<&str> = misfits.iter().map(String::as_str).collect();
            let line = format!("can't tell: the lockfile doesn't fit {}, so cargo would change it: {}", shown(path), cut(&misfits));
            room.push(&mut found.unsure, line)?;
        }
        let unseen = unseen(path, table, &was, &is);
        if !unseen.is_empty() {
            let unseen: Vec<&str> = unseen.iter().map(String::as_str).collect();
            let why = "and the lockfile doesn't say whether that needs another crate";
            room.push(&mut found.unsure, format!("can't tell: {} now asks for {}, {why}", shown(path), cut(&unseen)))?;
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "[package]\nname = 'app'\nversion = '0.1.0'\n";

    /// A lockfile where `app` needs these, each with what it needs itself.
    fn lock(crates: &[(&str, &[&str])]) -> Lock {
        let names: Vec<&str> = crates.iter().map(|(name, _)| *name).collect();
        let mut text = format!("version = 4\n[[package]]\nname = 'app'\nversion = '0.1.0'\ndependencies = {names:?}\n");
        let below = crates.iter().flat_map(|(_, below)| below.iter()).map(|name| (*name, &[][..]));
        for (name, below) in crates.iter().copied().chain(below) {
            text += &format!("[[package]]\nname = '{name}'\nversion = '1.0.0'\nsource = '{CRATES_IO}'\ndependencies = {below:?}\n");
        }
        Lock::parse(&text).unwrap()
    }

    fn unsure(old: &str, new: &str, was: &Lock, is: &Lock) -> Vec<String> {
        let found = cargo_manifests(&[("Cargo.toml", old)], &[("Cargo.toml", new)], "", None, was, is).unwrap();
        assert_eq!((found.problems.len(), found.warnings.len()), (0, 0));
        found.unsure
    }

    fn app(more: &str) -> String {
        format!("{APP}{more}")
    }

    #[test]
    fn a_dependency_that_is_not_locked_is_named() {
        let (lock, plain) = (lock(&[]), app(""));
        let line = |what: &str| format!("can't tell: the lockfile doesn't fit Cargo.toml, so cargo would change it: {what}");
        let new = app("[dependencies]\nitoa = '1'\n");
        assert_eq!(unsure(&plain, &new, &lock, &lock), [line("app needs itoa 1")]);
        assert_eq!(unsure(&new, &(new.clone() + "a = '1'"), &lock, &lock), [line("app needs a 1")], "what was so before isn't reported");
        assert_eq!(unsure(&new, &(new.clone() + "# b"), &lock, &lock), [""; 0]);
        let many = app("[dependencies]\na = '1'\nb = '1'\nc = { git = 'https://x.example/c', tag = 'v1' }\nd = '1'\n");
        let found = line("app needs a 1, app needs b 1, app needs c from https://x.example/c?tag=v1 and 1 more");
        assert_eq!(unsure(&plain, &many, &lock, &lock), [found]);
        let odd = app("[dependencies]\na = \"##[error]\\n::error::x\"\n");
        assert_eq!(unsure(&plain, &odd, &lock, &lock), [line("app needs a ## [error] ::error::x")]);
    }

    #[test]
    fn a_feature_is_a_doubt_unless_the_lockfile_changed_with_it() {
        let (bare, full) = (lock(&[("serde", &[])]), lock(&[("serde", &["serde_derive"])]));
        let serde = |spec: &str| app(&format!("[dependencies]\nserde = {spec}\n"));
        let (old, derive) = (serde("'1'"), serde("{ version = '1', features = ['derive'] }"));
        let line = |what: &str| {
            format!("can't tell: Cargo.toml now asks for serde with {what}, and the lockfile doesn't say whether that needs another crate")
        };
        assert_eq!(unsure(&old, &derive, &bare, &bare), [line("derive")]);
        assert_eq!(unsure(&old, &derive, &bare, &full), [""; 0], "cargo updated it");
        assert_eq!(unsure(&derive, &old, &full, &full), [""; 0], "one less");
        assert_eq!(unsure(&app(""), &derive, &lock(&[]), &full), [""; 0], "a new dependency is locked with its features");
        assert_eq!(unsure(&serde("{ version = '1', default-features = false }"), &old, &bare, &bare), [line("default")]);
        for feature in ["serde/derive", "serde?/derive"] {
            assert_eq!(unsure(&old, &(old.clone() + &format!("[features]\nx = ['{feature}']\n")), &bare, &bare), [line("derive")]);
        }
        let shared = "[workspace.dependencies]\nserde = { version = '1', features = ['derive'] }\n[dependencies]\nserde.workspace = true\n";
        assert_eq!(unsure(&derive, &app(shared), &full, &full), [""; 0], "the same, but written elsewhere");
        assert_eq!(unsure(&old, &app(shared), &bare, &bare), [line("derive")]);
    }

    #[test]
    fn another_registry_by_name_is_a_doubt() {
        let text = "version = 4\n[[package]]\nname = 'app'\nversion = '0.1.0'\ndependencies = ['a']\n\
                    [[package]]\nname = 'a'\nversion = '1.0.0'\nsource = 'sparse+https://one.example/'\n";
        let lock = Lock::parse(text).unwrap();
        let from = |name: &str| app(&format!("[dependencies]\na = {{ version = '1', registry = '{name}' }}\n"));
        assert_eq!(unsure(&app(""), &from("one"), &lock, &lock), [""; 0]);
        let [line] = &unsure(&from("one"), &from("two"), &lock, &lock)[..] else { panic!() };
        assert!(line.contains("a from another registry"), "{line}");
        assert_eq!(unsure(&from("one"), &app("[dependencies]\na = '1'\n"), &lock, &lock).len(), 1, "crates.io");
    }

    #[test]
    fn a_manifest_that_cannot_be_read_is_never_passed() {
        let lock = lock(&[]);
        for text in ["[package", &app(&format!("x = {}{}", "[".repeat(20), "]".repeat(20))), &" ".repeat(LONGEST + 1)] {
            let found = unsure(APP, text, &lock, &lock);
            assert!(found.len() == 1 && found[0].starts_with("can't tell: Cargo.toml can't be read: "), "{found:?}");
        }
        assert_eq!(unsure(APP, &app("[package.metadata.a.b.c.d]\nx = 1\n"), &lock, &lock), [""; 0], "other tools nest deeper");
    }

    #[test]
    fn a_manifest_nobody_touched_is_no_doubt_when_it_cannot_be_read() {
        let lock = lock(&[]);
        let judged = |root: &str, old: &str, new: &str| {
            let root = app(root);
            let edited = format!("{root}[lints.rust]\nunsafe_code = 'forbid'\n");
            let was = [("Cargo.toml", root.as_str()), ("templates/x/Cargo.toml", old)];
            let is = [("Cargo.toml", edited.as_str()), ("templates/x/Cargo.toml", new)];
            cargo_manifests(&was, &is, "", None, &lock, &lock).unwrap().unsure.len()
        };
        let broken = "[package]\nname = {{name}}\n";
        assert_eq!(judged("", broken, broken), 0);
        assert_eq!(judged("", "", broken), 0, "nothing leads to it");
        let deep = format!("[package]\nname = 'x'\n[package.metadata]\nx = {}{}\n", "[".repeat(20), "]".repeat(20));
        for text in [broken, &deep] {
            assert_eq!(judged("[workspace]\nmembers = ['templates/*']\n", text, text), 1, "a member may take what the root changed");
            assert_eq!(judged("[workspace]\n[dependencies]\nx = { path = 'templates/x' }\n", text, text), 1, "as may a path crate");
        }
    }

    #[test]
    fn every_manifest_is_needed_only_if_the_others_matter() {
        let root = "[workspace]\nmembers = ['a', 'b']\n";
        let a = |more: &str| format!("[package]\nname = 'a'\n[dependencies]\n{more}");
        let needs = |path: &str, old: &str, new: &str| {
            needs_every_manifest(&[("Cargo.toml", root), (path, old)], &[("Cargo.toml", root), (path, new)], "", None)
        };
        assert!(!needs("a/Cargo.toml", &a(""), &a("x = '1'")));
        assert!(!needs("a/Cargo.toml", &a("b = { path = '../b' }"), &a("b = { path = '../b' }\nx = '1'")));
        assert!(needs("a/Cargo.toml", &a(""), &a("b = { path = '../b' }")));
        assert!(needs("a/Cargo.toml", &a("b = { path = '../b' }"), &a("b = { path = '../b', features = ['x'] }")));
        assert!(needs("c/Cargo.toml", &a(""), &a("x = '1'")), "only another manifest leads there");
        assert!(needs("a/Cargo.toml", &a(""), "[broken"));
        assert!(needs_every_manifest(&[("Cargo.toml", root)], &[("Cargo.toml", "[workspace]\n")], "", None));
    }

    #[test]
    fn a_git_source_is_the_same_by_url_and_pin() {
        let git = |url, pin| From::Git(url, pin);
        let locked = Some("git+https://github.com/o/r?branch=a%2Fb#0123");
        assert!(git("https://github.com/O/r.git", Some(("branch", "a/b"))).fits(locked));
        assert!(git("https://github.com/o/r/", Some(("branch", "a%2Fb"))).fits(locked));
        assert!(!git("https://github.com/o/r", None).fits(locked));
        assert!(!git("https://github.com/o/r", Some(("tag", "a/b"))).fits(locked));
        assert!(!git("https://github.com/fork/r", Some(("branch", "a/b"))).fits(locked));
        assert!(git("https://github.com/o/r", None).fits(Some("git+https://github.com/o/r#0123")));
    }

    #[test]
    fn a_pattern_names_folders() {
        let named = |pattern: &str, path: &str| matches(&joined("", pattern).unwrap(), &joined("", path).unwrap());
        for (pattern, path) in [("crates/*", "crates/a"), ("./a*c/", "abbc"), ("a?", "ab"), ("**/x", "a/b/x"), ("[ab]", "a"), ("a", "a")] {
            assert!(named(pattern, path), "{pattern} {path}");
        }
        for (pattern, path) in [("crates/*", "crates"), ("crates/*", "crates/a/b"), ("a*c", "abcd"), ("a?", "a"), ("a", "A")] {
            assert!(!named(pattern, path), "{pattern} {path}");
        }
    }
}
