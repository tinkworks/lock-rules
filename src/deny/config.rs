//! Reads the part of a cargo-deny configuration that a lockfile can answer, as cargo-deny 0.22.2 reads it.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::HashSet;

use semver::{Op, Version, VersionReq};
use toml::{Table, Value};
use toml_parser::lexer::TokenKind;

use super::source::{Spec, Unread, Url};
use crate::Error;

/// The longest configuration it reads, in bytes. The largest of 15 of ours has 5 KB.
pub(super) const LONGEST: usize = 1 << 20;

/// The most parts of a dotted key, and the most brackets and braces inside each other. cargo-deny has no key of more than 3
/// parts and nests 4 deep. `toml` stops at 80 nested tables, but each can have a dotted key, which nests once more for each
/// part: 78 tables with 4 parts each overflowed a stack of 1 MB.
const PARTS: usize = 4;
const DEEP: usize = 8;

/// The longest text from the configuration that a finding repeats, in characters.
const SHOWN: usize = 200;

/// A lint level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Level {
    Allow,
    Warn,
    Deny,
}

const LEVELS: &[(&str, Level)] = &[("allow", Level::Allow), ("warn", Level::Warn), ("deny", Level::Deny)];

/// A crate, and which of its versions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PackageSpec {
    pub(super) name: String,
    pub(super) versions: Option<VersionReq>,
}

impl PackageSpec {
    pub(super) fn fits(&self, version: &Version) -> bool {
        self.versions.as_ref().is_none_or(|req| req.matches(version))
    }
}

impl std::fmt::Display for PackageSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&shown(&self.name))?;
        self.versions.as_ref().map_or(Ok(()), |req| write!(f, " = {req}"))
    }
}

/// An entry of `bans.deny` that bans a crate.
#[derive(Debug)]
pub(super) struct Ban {
    pub(super) spec: PackageSpec,
    /// The crates that may depend on it directly; none means nothing may.
    pub(super) wrappers: HashSet<String>,
    /// `reason` and `use-instead`.
    pub(super) note: Option<String>,
}

/// An entry of `graph.exclude`: one version, not a range.
#[derive(Debug)]
pub(super) struct Exclude {
    pub(super) name: String,
    pub(super) version: Option<Version>,
}

/// An entry of `allow-registry`, `allow-git` or `private`.
#[derive(Debug)]
pub(super) struct Allowed {
    pub(super) text: String,
    /// `None` for a URL that isn't compared here.
    pub(super) url: Option<Url>,
    pub(super) exact: bool,
}

/// The part of a cargo-deny configuration (`deny.toml`) that a lockfile can answer.
#[derive(Debug)]
#[expect(clippy::struct_excessive_bools, reason = "each is a key of the file")]
pub struct Deny {
    pub(super) bans: Vec<Ban>,
    /// Entries of `bans.deny` with `deny-multiple-versions`, which ban only a second version.
    pub(super) single: Vec<PackageSpec>,
    pub(super) skips: Vec<PackageSpec>,
    /// Each with its `depth`.
    pub(super) skip_trees: Vec<(PackageSpec, Option<usize>)>,
    pub(super) multiple_versions: Level,
    pub(super) include_dev: bool,
    pub(super) wildcards: Level,
    pub(super) allow_workspace: bool,
    pub(super) exclude: Vec<Exclude>,
    pub(super) exclude_dev: bool,
    pub(super) exclude_unpublished: bool,
    pub(super) unknown_registry: Level,
    pub(super) unknown_git: Level,
    pub(super) allowed: Vec<Allowed>,
    /// The host and the name.
    pub(super) orgs: Vec<(&'static str, String)>,
    pub(super) git_spec: Option<Spec>,
    pub(super) unused_source: Level,
    pub(super) unused_org: Level,
    /// Settings that are on and that a lockfile doesn't answer.
    pub(super) unanswered: Vec<String>,
    /// Checks that are left to cargo-deny.
    pub(super) left: Vec<String>,
    /// All that isn't judged here, to tell whether a change touches it.
    pub(super) rest: Table,
    /// The whole file as it was read, for [`Deny::same`].
    raw: Table,
}

/// A part of the configuration that decides about a finding together with others.
#[derive(Debug, Clone, Copy)]
pub(super) enum Part {
    /// All that decides what counts: `[graph]`, and what is outside the tables, where cargo-deny still accepts its keys.
    Graph,
    Sources,
    /// A key of `[bans]`.
    Bans(&'static str),
}

/// Text from the configuration as a finding repeats it: one line, not long, and nothing GitHub would obey.
pub(super) fn shown(text: &str) -> String {
    let mut short: String = text.chars().take(SHOWN).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if short.len() < text.len() {
        short += "...";
    }
    short.replace("##[", "## [")
}

/// Whether the text nests deeper than any configuration does.
pub(super) fn too_deep(text: &str) -> bool {
    nests_deeper(text, PARTS, DEEP)
}

/// Whether a dotted key has more parts, or brackets are deeper inside each other. The lexer is the one `toml` uses, and
/// doesn't recurse.
pub(super) fn nests_deeper(text: &str, parts: usize, deep: usize) -> bool {
    let (mut dots, mut open) = (0_usize, Vec::new());
    toml_parser::Source::new(text).lex().any(|token| {
        let kind = token.kind();
        match kind {
            TokenKind::Dot => dots = dots.saturating_add(1),
            TokenKind::Atom | TokenKind::BasicString | TokenKind::LiteralString | TokenKind::Whitespace => {}
            _ => dots = 0,
        }
        // One that closes nothing doesn't count, so broken text can't look flatter than the parser takes it.
        let pair = match kind {
            TokenKind::RightCurlyBracket => Some(TokenKind::LeftCurlyBracket),
            TokenKind::RightSquareBracket => Some(TokenKind::LeftSquareBracket),
            _ => None,
        };
        if matches!(kind, TokenKind::LeftCurlyBracket | TokenKind::LeftSquareBracket) {
            open.push(kind);
        } else if pair.is_some() && open.last().copied() == pair {
            open.pop();
        }
        dots >= parts || open.len() > deep
    })
}

/// A table whose known keys are taken one by one. What is left at the end is an error, as in cargo-deny.
struct Keys {
    at: String,
    table: Table,
}

impl Keys {
    fn new(at: impl Into<String>, value: Value) -> Result<Self, Error> {
        let at = at.into();
        match value {
            Value::Table(table) => Ok(Self { at, table }),
            other => Err(wrong(&at, "a table", &other)),
        }
    }

    /// The table under `key`, empty if there is none.
    fn section(&mut self, key: &str) -> Result<Self, Error> {
        let at = self.path(key);
        Self::new(at, self.table.remove(key).unwrap_or_else(|| Value::Table(Table::new())))
    }

    fn path(&self, key: &str) -> String {
        if self.at.is_empty() { key.into() } else { format!("{}.{key}", self.at) }
    }

    fn text(&mut self, key: &str) -> Result<Option<String>, Error> {
        self.table.remove(key).map(|value| string(&self.path(key), value)).transpose()
    }

    fn flag(&mut self, key: &str) -> Result<bool, Error> {
        match self.table.remove(key) {
            None => Ok(false),
            Some(Value::Boolean(flag)) => Ok(flag),
            Some(other) => Err(wrong(&self.path(key), "true or false", &other)),
        }
    }

    fn list(&mut self, key: &str) -> Result<Vec<Value>, Error> {
        match self.table.remove(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(list)) => Ok(list),
            Some(other) => Err(wrong(&self.path(key), "an array", &other)),
        }
    }

    fn texts(&mut self, key: &str) -> Result<Vec<String>, Error> {
        let at = self.path(key);
        self.list(key)?.into_iter().map(|value| string(&at, value)).collect()
    }

    fn choice<T: Copy>(&mut self, key: &str, choices: &[(&str, T)]) -> Result<Option<T>, Error> {
        let Some(text) = self.text(key)? else { return Ok(None) };
        let found = choices.iter().find(|(name, _)| *name == text).map(|(_, choice)| *choice);
        let names = || choices.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(", ");
        found.map(Some).ok_or_else(|| Error(format!("{} is {:?}, not one of {}", self.path(key), shown(&text), names())))
    }

    fn level(&mut self, key: &str, default: Level) -> Result<Level, Error> {
        Ok(self.choice(key, LEVELS)?.unwrap_or(default))
    }

    fn done(self) -> Result<(), Error> {
        match self.table.keys().next() {
            None => Ok(()),
            Some(key) => Err(Error(format!("{} isn't a key that cargo-deny knows", shown(&self.path(key))))),
        }
    }
}

fn wrong(at: &str, wanted: &str, found: &Value) -> Error {
    Error(format!("{} is a {}, not {wanted}", shown(at), found.type_str()))
}

fn string(at: &str, value: Value) -> Result<String, Error> {
    match value {
        Value::String(text) => Ok(text),
        other => Err(wrong(at, "a string", &other)),
    }
}

fn range(text: &str) -> Result<VersionReq, Error> {
    VersionReq::parse(text).map_err(|e| Error(format!("{:?} isn't a version requirement: {e}", shown(text))))
}

/// `name`, `name@version`, where the version is exact as far as it goes, or `name:requirement`.
fn spec(text: &str) -> Result<PackageSpec, Error> {
    let bad = |why: &str| Err(Error(format!("{:?} isn't a crate with a version: {why}", shown(text))));
    let (split, exact) = text.split_once('@').map_or_else(|| (text.split_once(':'), false), |split| (Some(split), true));
    let Some((name, versions)) = split else {
        return if text.is_empty() { bad("it is empty") } else { Ok(PackageSpec { name: text.into(), versions: None }) };
    };
    if versions.is_empty() {
        return bad("the version is empty");
    }
    if exact && !versions.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return bad("`@` already means exactly this version, so no comparator can follow it");
    }
    let mut versions = range(versions)?;
    // Only the first, as cargo-deny does.
    if let Some(first) = versions.comparators.first_mut().filter(|_| exact) {
        first.op = Op::Exact;
    }
    Ok(PackageSpec { name: name.into(), versions: Some(versions) })
}

/// An entry that names a crate: a string, or a table with `crate`, or with `name` and perhaps `version`. Returns the table's
/// other keys, if it has any.
fn entry(at: &str, value: Value) -> Result<(PackageSpec, Option<Keys>), Error> {
    if let Value::String(text) = value {
        return Ok((spec(&text)?, None));
    }
    let mut keys = Keys::new(at, value)?;
    let found = if let Some(text) = keys.text("crate")? {
        spec(&text)?
    } else {
        let name = keys.text("name")?.ok_or_else(|| Error(format!("an entry of {at} has no `crate`")))?;
        PackageSpec { name, versions: keys.text("version")?.map(|text| range(&text)).transpose()? }
    };
    Ok((found, Some(keys).filter(|keys| !keys.table.is_empty())))
}

fn required_reason(keys: &mut Keys) -> Result<(), Error> {
    keys.text("reason")?.map(|_| ()).ok_or_else(|| Error(format!("an entry of {} has other keys than `crate` but no `reason`", keys.at)))
}

/// `None` for an entry cargo-deny warns about and ignores.
fn exclude(text: &str) -> Option<Exclude> {
    let (name, version) = text.split_once([':', '@']).map_or((text, None), |(name, version)| (name, Some(version)));
    let known = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let version = version.map(Version::parse).transpose().ok()?;
    known.then(|| Exclude { name: name.into(), version })
}

/// The crates that `[bans]` names.
struct Crates {
    bans: Vec<Ban>,
    single: Vec<PackageSpec>,
    skips: Vec<PackageSpec>,
    skip_trees: Vec<(PackageSpec, Option<usize>)>,
}

fn crates(bans: &mut Keys) -> Result<Crates, Error> {
    let mut found = Crates { bans: Vec::new(), single: Vec::new(), skips: Vec::new(), skip_trees: Vec::new() };
    for value in bans.list("deny")? {
        let (spec, more) = entry("bans.deny", value)?;
        let (mut wrappers, mut single, mut notes) = (HashSet::new(), false, Vec::new());
        if let Some(mut more) = more {
            wrappers = more.texts("wrappers")?.into_iter().collect();
            single = more.flag("deny-multiple-versions")?;
            notes.extend(more.text("reason")?.map(|reason| shown(&reason)));
            notes.extend(more.text("use-instead")?.map(|other| format!("use {} instead", shown(&other))));
            more.done()?;
        }
        if single && !wrappers.is_empty() {
            return Err(Error(format!("the ban of {spec} has both `wrappers` and `deny-multiple-versions`")));
        }
        if single {
            found.single.push(spec);
        } else {
            found.bans.push(Ban { spec, wrappers, note: (!notes.is_empty()).then(|| notes.join("; ")) });
        }
    }
    for value in bans.list("skip")? {
        let (spec, more) = entry("bans.skip", value)?;
        // cargo-deny doesn't look at further keys here.
        more.map_or(Ok(()), |mut more| required_reason(&mut more))?;
        found.skips.push(spec);
    }
    for value in bans.list("skip-tree")? {
        let (spec, more) = entry("bans.skip-tree", value)?;
        let mut depth = None;
        if let Some(mut more) = more {
            more.text("reason")?;
            depth = match more.table.remove("depth") {
                None => None,
                Some(Value::Integer(n)) if n >= 0 => Some(usize::try_from(n).unwrap_or(usize::MAX)),
                Some(other) => return Err(wrong("the `depth` of bans.skip-tree", "a number from 0 on", &other)),
            };
            more.done()?;
        }
        found.skip_trees.push((spec, depth));
    }
    Ok(found)
}

/// Takes the settings of `[bans]` that a lockfile doesn't answer, and names those that are on.
fn unanswered(bans: &mut Keys, rest: &mut Table) -> Result<Vec<String>, Error> {
    let mut on = Vec::new();
    for key in ["external-default-features", "workspace-default-features"] {
        if bans.choice(key, LEVELS)?.is_some_and(|level| level != Level::Allow) {
            on.push(bans.path(key));
        }
    }
    for key in ["allow", "allow-build-scripts", "features"] {
        // An empty list of crates that may have a build script bans them all.
        let listed = bans.table.contains_key(key) && key == "allow-build-scripts";
        if !bans.list(key)?.is_empty() || listed {
            on.push(bans.path(key));
        }
    }
    for key in ["build", "std-replacements", "workspace-dependencies"] {
        if let Some(value) = bans.table.remove(key) {
            Keys::new(bans.path(key), value)?;
            on.push(bans.path(key));
        }
    }
    // These three stay with cargo-deny on main, so only a change of them matters.
    for key in ["allow-wildcard-paths", "wildcards"] {
        if let Some(value) = bans.table.get(key) {
            rest.insert(bans.path(key), value.clone());
        }
    }
    bans.flag("allow-wildcard-paths")?;
    bans.choice("highlight", &[("simplest-path", ()), ("lowest-version", ()), ("all", ())])?;
    Ok(on)
}

/// `[graph]`, with its keys that cargo-deny still accepts at the top.
fn graph(root: &mut Keys, rest: &mut Table) -> Result<(Vec<String>, bool, bool), Error> {
    let mut graph = root.section("graph")?;
    for key in ["targets", "exclude", "features", "all-features", "no-default-features", "exclude-dev"] {
        if let Some(value) = root.table.remove(key) {
            graph.table.insert(key.into(), value);
        }
    }
    for key in ["targets", "features", "all-features", "no-default-features"] {
        if let Some(value) = graph.table.get(key) {
            rest.insert(graph.path(key), value.clone());
        }
    }
    for value in graph.list("targets")? {
        if let Value::Table(_) = value {
            let mut target = Keys::new("graph.targets", value)?;
            target.text("triple")?.ok_or_else(|| Error("an entry of graph.targets has no `triple`".into()))?;
            target.texts("features")?;
            target.done()?;
        } else {
            string("graph.targets", value)?;
        }
    }
    graph.texts("features")?;
    graph.flag("all-features")?;
    graph.flag("no-default-features")?;
    let found = (graph.texts("exclude")?, graph.flag("exclude-dev")?, graph.flag("exclude-unpublished")?);
    graph.done()?;
    Ok(found)
}

impl Deny {
    /// Whether a part of the configuration is the same in both, so that it leaves nothing open about a finding.
    ///
    /// **This compares the TOML values as they were read, and never what was understood of them.** An entry that is skipped,
    /// ignored or only counted on the way into the other fields would be lost there, and a change of it would look like none.
    /// So two ways to write one thing are a change too, which costs a "can't tell" and hides nothing. Only whether a lint
    /// level or a flag is milder is asked of the fields, since its value is all there is to such a key.
    pub(super) fn same(&self, other: &Self, part: Part) -> bool {
        const APART: &[&str] = &["advisories", "bans", "licenses", "output", "sources"];
        let (one, two) = (&self.raw, &other.raw);
        match part {
            Part::Graph => {
                let decides = |(key, _): &(&String, &Value)| !APART.contains(&key.as_str());
                one.iter().filter(decides).eq(two.iter().filter(decides))
            }
            Part::Sources => one.get("sources") == two.get("sources"),
            Part::Bans(key) => {
                let [one, two] = [one, two].map(|raw| raw.get("bans").and_then(|bans| bans.get(key)));
                one == two
            }
        }
    }

    /// The checks that are left to cargo-deny whatever a change does, as in [`Denied::left`](crate::Denied::left).
    pub fn left(&self) -> &[String] {
        &self.left
    }

    /// Reads the text of a `deny.toml`.
    ///
    /// Fails if it isn't TOML, has more than 1 MB, nests more than 8 deep or holds a key of more than 4 parts, or if `[graph]`, `[bans]`, `[sources]` or the
    /// top level holds what cargo-deny 0.22.2 refuses: an unknown key, a value of another type, a version requirement that
    /// isn't one, or a crate that is both denied and skipped. What is inside `[advisories]`, `[licenses]`, `[output]` and the
    /// settings of `[bans]` that [`deny`](crate::deny) can't answer isn't looked at.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > LONGEST {
            return Err(Error(format!("the configuration has {} bytes, more than {LONGEST}", text.len())));
        }
        if too_deep(text) {
            return Err(Error(format!("the configuration nests more than {DEEP} deep, or holds a key of more than {PARTS} parts")));
        }
        let root: Table = toml::from_str(text).map_err(|e| Error(e.to_string()))?;
        let raw = root.clone();
        let mut root = Keys { at: String::new(), table: root };
        let mut rest = Table::new();
        for key in ["advisories", "licenses"] {
            if let Some(value) = root.table.remove(key) {
                rest.insert(key.into(), Value::Table(Keys::new(key, value)?.table));
            }
        }
        root.section("output")?;
        if let Some(other) = root.table.remove("feature-depth").filter(|value| !value.is_integer()) {
            return Err(wrong("feature-depth", "a number", &other));
        }
        let (excluded, exclude_dev, exclude_unpublished) = graph(&mut root, &mut rest)?;

        let mut bans = root.section("bans")?;
        let mut unanswered = unanswered(&mut bans, &mut rest)?;
        let mut left = vec!["advisories".to_owned(), "licenses".to_owned()];
        let wildcards = bans.level("wildcards", Level::Allow)?;
        if wildcards != Level::Allow {
            left.push("bans.wildcards".into());
        }
        let Crates { bans: banned, single, skips, skip_trees } = crates(&mut bans)?;
        let multiple_versions = bans.level("multiple-versions", Level::Warn)?;
        let include_dev = bans.flag("multiple-versions-include-dev")?;
        let allow_workspace = bans.flag("allow-workspace")?;
        bans.done()?;
        let skipped: HashSet<&PackageSpec> = skips.iter().collect();
        if let Some(both) = banned.iter().find(|ban| skipped.contains(&ban.spec)) {
            return Err(Error(format!("a crate was specified in both `skip` and `deny`: {}", both.spec)));
        }

        let mut sources = root.section("sources")?;
        let registries = if sources.table.contains_key("allow-registry") {
            sources.texts("allow-registry")?
        } else {
            vec!["https://github.com/rust-lang/crates.io-index".into()]
        };
        let mut allowed = Vec::new();
        let lists = [(registries, true, false), (sources.texts("allow-git")?, true, true), (sources.texts("private")?, false, false)];
        for (texts, exact, git) in lists {
            for text in texts {
                let url = match Url::allowed(&text, git) {
                    Ok(url) => Some(url),
                    Err(Unread::Odd) => None,
                    Err(Unread::Broken) => return Err(Error(format!("failed to parse url: {:?} has no scheme", shown(&text)))),
                };
                allowed.push(Allowed { text, url, exact });
            }
        }
        let mut lists = sources.section("allow-org")?;
        let mut orgs = Vec::new();
        for (key, host) in [("github", "github.com"), ("gitlab", "gitlab.com"), ("bitbucket", "bitbucket.org")] {
            orgs.extend(lists.texts(key)?.into_iter().map(|name| (host, name)));
        }
        lists.done()?;
        let found = Self {
            bans: banned,
            single,
            skips,
            skip_trees,
            multiple_versions,
            include_dev,
            wildcards,
            allow_workspace,
            exclude: excluded.iter().filter(|text| !text.contains('/')).filter_map(|text| exclude(text)).collect(),
            exclude_dev,
            exclude_unpublished,
            unknown_registry: sources.level("unknown-registry", Level::Warn)?,
            unknown_git: sources.level("unknown-git", Level::Warn)?,
            allowed,
            orgs,
            git_spec: sources.choice("required-git-spec", &Spec::ALL)?,
            unused_source: sources.level("unused-allowed-source", Level::Warn)?,
            unused_org: sources.level("unused-allowed-org", Level::Warn)?,
            unanswered: {
                // An exclusion by URL.
                unanswered.extend(excluded.iter().any(|text| text.contains('/')).then(|| "a URL in graph.exclude".to_owned()));
                unanswered
            },
            left,
            rest,
            raw,
        };
        sources.done()?;
        root.done()?;
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> String {
        Deny::parse(text).map(|_| ()).unwrap_err().to_string()
    }

    #[test]
    fn a_crate_is_written_in_five_ways() {
        let text = "bans.skip = ['a', 'b@1.2', 'c:>=1, <3', { crate = 'd@1', reason = 'r', more = 1 }, { name = 'e', version = '1' }, { name = 'f' }]";
        let names: Vec<String> = Deny::parse(text).unwrap().skips.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["a", "b = =1.2", "c = >=1, <3", "d = =1", "e = ^1", "f"]);
        let fits = |text: &str, version: &str| spec(text).unwrap().fits(&Version::parse(version).unwrap());
        assert!(fits("a@1.2", "1.2.9") && !fits("a@1.2", "1.3.0") && !fits("a@1.2", "1.2.0-rc.1"));
        assert!(fits("a:1.2", "1.3.0") && !fits("a:1.2", "2.0.0"));
        assert!(fits("a", "0.0.1-rc.1"));
    }

    #[test]
    fn a_bad_crate_is_refused() {
        // The first two thirds are cargo-deny's own list.
        for text in [
            "",
            "blah@",
            "blah:",
            "blah:-",
            "blah:1-",
            "blah:a",
            "blah:b-",
            "blah@c",
            "blah@=1.0",
            "blah@^1.0",
            "blah@~1.0",
            "blah@*",
            "blah@<1.1",
            "blah@>1.2",
            "blah@1.2.3.4",
        ] {
            assert!(spec(text).is_err(), "{text}");
        }
    }

    #[test]
    fn what_cargo_deny_refuses_is_refused() {
        for (text, why) in [
            ("x", "TOML parse error"),
            ("bans = 1", "bans is a integer, not a table"),
            ("[ban]", "ban isn't a key that cargo-deny knows"),
            ("[bans]\ndenny = []", "bans.denny isn't a key"),
            ("[graph]\ntarget = []", "graph.target isn't a key"),
            ("[sources]\nallow-gitt = []", "sources.allow-gitt isn't a key"),
            ("[sources.allow-org]\nhub = []", "sources.allow-org.hub isn't a key"),
            ("[bans]\nmultiple-versions = 'no'", "bans.multiple-versions is \"no\", not one of allow, warn, deny"),
            ("[bans]\ndeny = 'a'", "bans.deny is a string, not an array"),
            ("[bans]\ndeny = [1]", "bans.deny is a integer, not a table"),
            ("[bans]\ndeny = [{ reason = 'x' }]", "an entry of bans.deny has no `crate`"),
            ("[bans]\ndeny = [{ crate = 'a', foo = 1 }]", "bans.deny.foo isn't a key"),
            ("[bans]\ndeny = [{ crate = 'a', wrappers = ['b'], deny-multiple-versions = true }]", "the ban of a has both"),
            ("[bans]\nskip = [{ crate = 'a', foo = 1 }]", "an entry of bans.skip has other keys than `crate` but no `reason`"),
            ("[bans]\nskip-tree = [{ crate = 'a', depth = -1 }]", "the `depth` of bans.skip-tree"),
            ("[bans]\ndeny = ['a@1']\nskip = ['a@1']", "a crate was specified in both `skip` and `deny`: a = =1"),
            ("[sources]\nallow-git = ['github.com/o/r']", "failed to parse url: \"github.com/o/r\" has no scheme"),
            ("[sources]\nrequired-git-spec = 'sha'", "sources.required-git-spec is \"sha\""),
        ] {
            let found = refused(text);
            assert!(found.contains(why), "{text}: {found}");
        }
        assert!(Deny::parse("[bans]\ndeny = ['a@1']\nskip = ['a@2']").is_ok());
    }

    #[test]
    fn the_settings_a_lockfile_does_not_answer_are_named() {
        let of = |text: &str| Deny::parse(text).unwrap();
        for text in [
            "bans.allow = ['a']",
            "bans.features = [{ crate = 'a' }]",
            "bans.build = {}",
            "bans.allow-build-scripts = []",
            "bans.std-replacements = {}",
            "bans.workspace-dependencies = {}",
            "bans.external-default-features = 'warn'",
            "bans.workspace-default-features = 'deny'",
        ] {
            assert_eq!(of(text).unanswered, [text.split(' ').next().unwrap()]);
        }
        assert_eq!(of("graph.exclude = ['https://x.example/a#b@1.0.0']").unanswered, ["a URL in graph.exclude"]);
        assert_eq!(of("[bans]\nallow = []\nfeatures = []\nexternal-default-features = 'allow'").unanswered, [""; 0]);
        assert_eq!(of("").left, ["advisories", "licenses"]);
        assert_eq!(of("bans.wildcards = 'deny'").left, ["advisories", "licenses", "bans.wildcards"]);
    }

    #[test]
    fn the_graph_keys_are_read_at_the_top_too() {
        let deny = Deny::parse("exclude = ['a@1.0.0', 'b', 'c@1', 'd.e']\nexclude-dev = true\nfeature-depth = 1").unwrap();
        let names: Vec<&str> = deny.exclude.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b"], "cargo-deny ignores an entry it can't read");
        assert!(deny.exclude_dev);
    }

    #[test]
    fn text_is_repeated_on_one_short_line() {
        assert_eq!(shown("a\n::error::b ##[c]"), "a ::error::b ## [c]");
        assert_eq!(shown(&"é".repeat(201)), format!("{}...", "é".repeat(200)));
    }

    #[test]
    fn deeply_nested_text_does_not_end_the_process() {
        let key = |parts: usize| vec!["a"; parts].join(".");
        let tables = |parts: usize, deep: usize| format!("{}1{}", format!("{{{} = ", key(parts)).repeat(deep), "}".repeat(deep));
        let judge = |text: String| {
            // A quarter of a thread's usual size. An overflow would end the whole test process.
            let parse = move || Deny::parse(&text).map(|_| ()).map_err(|e| e.to_string());
            std::thread::Builder::new().stack_size(1 << 19).spawn(parse).unwrap().join().unwrap()
        };
        // As deep as it gets.
        assert_eq!(judge(format!("licenses.x = {}", tables(4, 8))), Ok(()));
        let closed = "{a = [ } ".repeat(1000);
        for text in [tables(5, 1), tables(1, 9), "[".repeat(100_000), "{a = ".repeat(100_000), closed] {
            assert!(judge(format!("x = {text}")).unwrap_err().contains("nests more than 8 deep"));
        }
        assert!(judge(" ".repeat(LONGEST + 1)).unwrap_err().contains("more than 1048576"));
    }
}
