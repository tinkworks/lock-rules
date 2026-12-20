//! Holds `--deny-toml`'s rules against cargo-deny itself, on generated graphs and configurations.
//!
//! A graph is written twice: as a `Cargo.lock` for this crate, and as the output of `cargo metadata` for cargo-deny, which then
//! needs no registry. One test judges a whole lockfile. The other judges changes, where crates are locked that don't count,
//! for another target, a feature that is off or development only, and may start to. The generator is a few lines here, not a library: tear is a git
//! dependency, which `deny.toml` doesn't allow, and all that is needed is the same cases on every run and the number of the
//! one that failed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use lock_rules::{Denied, Deny, Lock, Manifests, deny};

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// The version whose rules `src/deny.rs` follows. Another one can have others.
const CARGO_DENY: &str = "cargo-deny 0.22.2";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// `SplitMix64`.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }

    /// Up to `most` of them, in any order, some of them twice.
    fn some<'a>(&mut self, most: usize, from: &[&'a str]) -> Vec<&'a str> {
        (0..self.below(most + 1)).map(|_| self.pick(from)).collect()
    }
}

/// How a crate needs another. All of it is in the manifest, and none of it in the lockfile.
#[derive(Clone, Copy, Default, PartialEq)]
#[expect(clippy::struct_excessive_bools, reason = "each is a key of the manifest, and they combine freely")]
struct Need {
    dev: bool,
    windows: bool,
    /// Behind the feature `f` of the crate that has the need.
    optional: bool,
    /// Turns on the feature `f` of the crate that is needed.
    wants: bool,
    /// Asks for version `*`.
    star: bool,
}

#[derive(Clone)]
struct Crate {
    name: &'static str,
    version: &'static str,
    /// `None` for a member of the workspace.
    source: Option<String>,
    needs: BTreeMap<usize, Need>,
    unpublished: bool,
}

fn graph(random: &mut Random) -> Vec<Crate> {
    let member = |name, unpublished| Crate { name, version: "0.1.0", source: None, needs: BTreeMap::new(), unpublished };
    let mut crates = vec![member("app", false)];
    if random.one_in(2) {
        crates.push(member("lib", random.one_in(3)));
    }
    let members = crates.len();
    let mut seen = BTreeSet::new();
    for _ in 0..=random.below(9) {
        let name = random.pick(&["a", "b", "c", "a-b", "d_e"]);
        let version = random.pick(&["0.1.0", "1.0.0", "1.2.0", "1.2.3", "2.0.0-rc.1", "2.0.0", "2.0.0+build"]);
        let source = match random.below(16) {
            0 => format!("git+https://github.com/o/r.git?branch=main#{COMMIT}"),
            1 => format!("git+https://github.com/o/r?tag=v1#{COMMIT}"),
            2 => format!("git+https://gitlab.com/Team/r?rev=0123456#{COMMIT}"),
            3 => format!("git+ssh://git@git.example/x/y#{COMMIT}"),
            4 => "registry+https://r.example/index".into(),
            5 => "sparse+https://s.example/index/".into(),
            6 if random.one_in(3) => format!("git+file:///srv/r#{COMMIT}"),
            _ => CRATES_IO.into(),
        };
        if seen.insert((name, version, source.clone())) {
            crates.push(Crate { name, version, source: Some(source), needs: BTreeMap::new(), unpublished: false });
        }
    }
    for i in members..crates.len() {
        // One that comes before, so that there is no cycle and everything is reached.
        for _ in 0..=random.below(3) {
            let parent = random.below(i);
            let dev = parent < members && random.one_in(4);
            let old = crates[parent].needs.get(&i).is_none_or(|need| need.dev);
            crates[parent].needs.insert(i, Need { dev: dev && old, ..Need::default() });
        }
    }
    if members == 2 && random.one_in(2) {
        crates[0].needs.insert(1, Need::default());
    }
    crates
}

/// The crates that are reached, over every need or only over those that cargo resolves, and those whose feature `f` is on.
fn reached(crates: &[Crate], all: bool) -> (BTreeSet<usize>, BTreeSet<usize>) {
    let mut reached: BTreeSet<usize> = (0..crates.len()).filter(|&i| crates[i].source.is_none()).collect();
    let mut on = BTreeSet::new();
    loop {
        let before = (reached.len(), on.len());
        for p in reached.clone() {
            let every = all || on.contains(&p);
            for (&i, need) in crates[p].needs.iter().filter(|(_, need)| every || !need.optional) {
                reached.insert(i);
                on.extend(need.wants.then_some(i));
            }
        }
        if before == (reached.len(), on.len()) {
            return (reached, on);
        }
    }
}

fn lockfile(crates: &[Crate]) -> String {
    let mut text = "version = 4\n".to_owned();
    for c in reached(crates, true).0.into_iter().map(|i| &crates[i]) {
        let entry = |&i: &usize| {
            let Crate { name, version, source, .. } = &crates[i];
            let source = source.as_ref().map_or(String::new(), |s| format!(" ({})", s.split('#').next().unwrap()));
            format!("{name} {version}{source}")
        };
        let needs: Vec<String> = c.needs.keys().map(entry).collect();
        write!(text, "[[package]]\nname = '{}'\nversion = '{}'\ndependencies = {needs:?}\n", c.name, c.version).unwrap();
        if let Some(source) = &c.source {
            writeln!(text, "source = '{source}'").unwrap();
        }
    }
    text
}

/// What `cargo metadata` would print, as far as cargo-deny reads it.
fn metadata(crates: &[Crate], root: &str) -> String {
    let id = |c: &Crate| match &c.source {
        Some(source) => format!("{source}#{}@{}", c.name, c.version),
        None => format!("path+file://{root}/{0}#{0}@{1}", c.name, c.version),
    };
    let (mut packages, mut nodes) = (Vec::new(), Vec::new());
    let (built, on) = reached(crates, false);
    for (i, c) in built.iter().map(|&i| (i, &crates[i])) {
        let featured = on.contains(&i);
        let quoted = |text: &Option<String>| text.as_ref().map_or("null".into(), |text| format!("{text:?}"));
        let kind = |dev: bool| if dev { "\"dev\"" } else { "null" };
        let target = |need: &Need| if need.windows { "\"cfg(windows)\"" } else { "null" };
        let feature = |on: bool| if on { "\"f\"" } else { "" };
        let dependency = |(&i, need): (&usize, &Need)| {
            let Crate { name, version, source, .. } = &crates[i];
            format!(
                r#"{{"name":"{name}","source":{},"req":"{}","kind":{},"rename":"r{i}","optional":{},"uses_default_features":true,"features":[{}],"target":{},"registry":null}}"#,
                quoted(&source.as_ref().map(|s| s.split('#').next().unwrap().to_owned())),
                if need.star { "*".into() } else { format!("={version}") },
                kind(need.dev),
                need.optional,
                feature(need.wants),
                target(need),
            )
        };
        let dependencies: Vec<String> = c.needs.iter().map(dependency).collect();
        packages.push(format!(
            r#"{{"name":"{}","version":"{}","id":"{}","source":{},"dependencies":[{}],"targets":[],"features":{{"f":[{}]}},"manifest_path":"{root}/{}/Cargo.toml","publish":{},"authors":[],"categories":[],"keywords":[],"edition":"2021","license":null,"license_file":null,"description":null,"metadata":null,"readme":null,"repository":null,"homepage":null,"documentation":null,"links":null,"default_run":null,"rust_version":null}}"#,
            c.name,
            c.version,
            id(c),
            quoted(&c.source),
            dependencies.join(","),
            c.needs.iter().filter(|(_, need)| need.optional).map(|(i, _)| format!("\"dep:r{i}\"")).collect::<Vec<_>>().join(","),
            c.name,
            if c.unpublished { "[]" } else { "null" },
        ));
        let resolved = || c.needs.iter().filter(|(_, need)| featured || !need.optional);
        let ids: Vec<String> = resolved().map(|(&i, _)| format!("\"{}\"", id(&crates[i]))).collect();
        let dependency = |(&i, need): (&usize, &Need)| {
            let (pkg, kind, target) = (id(&crates[i]), kind(need.dev), target(need));
            format!(r#"{{"name":"r{i}","pkg":"{pkg}","dep_kinds":[{{"kind":{kind},"target":{target}}}]}}"#)
        };
        let (ids, needs) = (ids.join(","), resolved().map(dependency).collect::<Vec<_>>().join(","));
        nodes.push(format!(r#"{{"id":"{}","dependencies":[{ids}],"deps":[{needs}],"features":[{}]}}"#, id(c), feature(featured)));
    }
    let members: Vec<String> = crates.iter().filter(|c| c.source.is_none()).map(|c| format!("\"{}\"", id(c))).collect();
    let members = members.join(",");
    format!(
        r#"{{"packages":[{}],"workspace_members":[{members}],"workspace_default_members":[{members}],"resolve":{{"nodes":[{}],"root":null}},"target_directory":"{root}/target","version":1,"workspace_root":"{root}","metadata":null}}"#,
        packages.join(","),
        nodes.join(",")
    )
}

/// The `Cargo.toml` of one of our own crates.
fn manifest(crates: &[Crate], c: &Crate) -> String {
    let mut text =
        format!("[package]\nname = '{}'\nversion = '{}'\nedition = '2021'\n\n[workspace]\n\n[features]\nf = []\n", c.name, c.version);
    for (i, need) in &c.needs {
        let Crate { name, version, source, .. } = &crates[*i];
        let place = match source.as_deref().map(|source| source.split(['?', '#']).next().unwrap()) {
            None => format!("path = '../{name}', "),
            Some(source) => source.strip_prefix("git+").map_or(String::new(), |url| format!("git = '{url}', ")),
        };
        let target = if need.windows { "target.'cfg(windows)'." } else { "" };
        let kind = if need.dev { "dev-dependencies" } else { "dependencies" };
        let version = if need.star { "*".into() } else { format!("={version}") };
        let optional = need.optional;
        writeln!(
            text,
            "[{target}{kind}.r{i}]\npackage = '{name}'\n{}version = '{version}'\noptional = {optional}",
            place.replace(", ", "\n")
        )
        .unwrap();
    }
    text
}

/// A configuration, and whether it counts what only development needs among the duplicates.
fn configuration(random: &mut Random) -> (String, bool) {
    const SPECS: &[&str] = &[
        "'a'",
        "'b'",
        "'a@1'",
        "'a@1.2'",
        "'a:1.2'",
        "'b:>=1, <2'",
        "'c@2.0.0-rc.1'",
        "'a-b:*'",
        "'d_e@0.1.0'",
        "'lib'",
        "'nothing'",
        "{ crate = 'a@2', reason = 'why' }",
        "{ name = 'b', version = '1.0' }",
        "{ name = 'c' }",
    ];
    const DENIED: &[&str] = &[
        "{ crate = 'a', wrappers = ['b', 'app'] }",
        "{ crate = 'b', wrappers = ['a'], reason = 'why' }",
        "{ crate = 'c', wrappers = [], use-instead = 'b' }",
        "{ crate = 'c', deny-multiple-versions = true }",
        "{ crate = 'a@1', deny-multiple-versions = true }",
    ];
    const TREES: &[&str] =
        &["'a'", "'app'", "'nothing@1'", "{ crate = 'b', depth = 1 }", "{ crate = 'app', depth = 2 }", "{ crate = 'app', depth = 3 }"];
    const URLS: &[&str] = &[
        "'https://github.com/rust-lang/crates.io-index'",
        "'https://github.com/o/r'",
        "'https://github.com/o/r.git'",
        "'https://gitlab.com/Team/r/'",
        "'ssh://git.example/x/y'",
        "'https://r.example/index'",
        "'sparse+https://s.example/index'",
        "'https://s.example'",
        "'https://unused.example/r'",
    ];
    const LEVELS: &[&str] = &["'allow'", "'warn'", "'deny'", "'deny'"];
    let mut text = String::new();
    let include_dev = random.one_in(2);
    let mut lines = |lines: &[(&str, String)]| {
        for (key, value) in lines {
            if !value.is_empty() {
                writeln!(text, "{key} = {value}").unwrap();
            }
        }
    };
    let list = |entries: Vec<&str>| if entries.is_empty() { String::new() } else { format!("[{}]", entries.join(", ")) };
    let yes = |yes: bool| if yes { "true".to_owned() } else { String::new() };
    let rare = random.one_in(4);
    lines(&[
        ("graph.exclude", if rare { list(random.some(2, &["'a'", "'b@1.0.0'", "'c:1'", "'lib'"])) } else { String::new() }),
        ("graph.exclude-dev", yes(rare && random.one_in(3))),
        ("graph.exclude-unpublished", yes(rare && random.one_in(3))),
        ("bans.multiple-versions", random.pick(LEVELS).into()),
        ("bans.multiple-versions-include-dev", yes(include_dev)),
        ("bans.allow-workspace", yes(random.one_in(4))),
        ("bans.deny", list([random.some(3, SPECS), random.some(1, DENIED)].concat())),
        ("bans.skip", list(random.some(3, SPECS))),
        ("bans.skip-tree", if random.one_in(3) { list(random.some(2, TREES)) } else { String::new() }),
        ("bans.denny", if random.one_in(40) { "[]".into() } else { String::new() }),
        ("sources.unknown-registry", random.pick(LEVELS).into()),
        ("sources.unknown-git", random.pick(LEVELS).into()),
        ("sources.allow-registry", if random.one_in(2) { list(random.some(3, URLS)) } else { String::new() }),
        ("sources.allow-git", list(random.some(3, URLS))),
        ("sources.private", list(random.some(1, URLS))),
        ("sources.allow-org.github", list(random.some(1, &["'O'", "'other'"]))),
        ("sources.allow-org.gitlab", list(random.some(1, &["'team'", "'other'"]))),
        (
            "sources.required-git-spec",
            if random.one_in(3) { random.pick(&["'any'", "'branch'", "'tag'", "'rev'"]).into() } else { String::new() },
        ),
        ("sources.unused-allowed-source", if random.one_in(2) { random.pick(LEVELS).into() } else { String::new() }),
        ("sources.unused-allowed-org", if random.one_in(2) { random.pick(LEVELS).into() } else { String::new() }),
    ]);
    (text, include_dev)
}

fn field<'a>(line: &'a str, start: &str) -> &'a str {
    let rest = line.split_once(start).map_or("", |(_, rest)| rest);
    rest.split('"').next().unwrap_or_default()
}

/// The start of the line that says the same here, and whether it is an error. `None` for what isn't a finding, or isn't
/// looked for here: a note, and the warnings that go with a ban with wrappers.
fn said(line: &str) -> Option<(String, bool)> {
    let code = field(line, "\"code\":\"");
    // The labels have messages too, so this is the last one.
    let message = field(&line[line.rfind("\"message\":\"")?..], "\"message\":\"");
    let error = match field(&line[line.rfind("\"severity\":\"")?..], "\"severity\":\"") {
        "error" => true,
        "warning" => false,
        _ => return None,
    };
    let span = field(line, "\"span\":\"");
    let about = match code {
        "banned" | "unmatched-skip" | "unnecessary-skip" => String::new(),
        "duplicate" | "unmatched-skip-root" => ":".into(),
        "source-not-allowed" | "git-source-underspecified" => format!(": {} (", span.split(['?', '#']).next()?),
        "unmatched-source" | "unmatched-organization" => format!(": {span}"),
        "unmatched-wrapper" | "unused-wrapper" => return None,
        "wildcard" => " ".into(),
        other => panic!("cargo-deny says {other}: {line}"),
    };
    // These only warn in cargo-deny, and fail here.
    Some((format!("{code}: {message}{about}"), error || code.contains("-skip")))
}

/// What cargo-deny says about a graph, or nothing if it refuses the configuration.
fn cargo_deny(root: &Path, crates: &[Crate], configuration: &str) -> Option<BTreeSet<(String, bool)>> {
    let file = |name: &str| root.join(name).display().to_string();
    std::fs::write(file("metadata.json"), metadata(crates, &file(""))).expect("write");
    std::fs::write(file("deny.toml"), configuration).expect("write");
    for c in crates.iter().filter(|c| c.source.is_none()) {
        std::fs::write(root.join(c.name).join("Cargo.toml"), manifest(crates, c)).expect("write");
    }
    let out = Command::new("cargo-deny")
        .args(["--format", "json", "--offline", "--workspace", "--metadata-path", &file("metadata.json")])
        .args(["--manifest-path", &file("app/Cargo.toml"), "--config", &file("deny.toml"), "check", "bans", "sources"])
        .env("CARGO_HOME", file("home"))
        .output()
        .expect("run cargo-deny");
    let out = String::from_utf8(out.stderr).expect("UTF-8");
    if out.contains("failed to deserialize config") || out.contains("failed to validate configuration") {
        return None;
    }
    assert!(out.contains(r#""type":"summary""#), "cargo-deny didn't finish:\n{out}");
    Some(out.lines().filter(|line| line.contains(r#""type":"diagnostic""#) && line.contains("\"code\":")).filter_map(said).collect())
}

/// Whether a line here says what a line of cargo-deny starts with.
fn same(line: &str, start: &str) -> bool {
    line.strip_prefix(start).is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ';']) || start.ends_with('('))
}

/// The crate and the number of versions of a duplicate.
fn duplicate(line: &str) -> Option<(&str, usize)> {
    let (count, rest) = line.strip_prefix("duplicate: found ")?.split_once(" duplicate entries for crate ")?;
    Some((rest.split(':').next()?, count.parse().ok()?))
}

/// Whether a line here is about the same duplicate, and says it can't tell.
fn doubted(line: &str, start: &str) -> bool {
    let name = |line| duplicate(line).map(|(name, _)| name);
    line.contains("; can't tell: ") && name(line).is_some() && name(line) == name(start)
}

/// Compares one case, and adds the codes that both found to `agreed`.
fn compare(root: &Path, case: u64, agreed: &mut BTreeSet<String>) {
    let mut random = Random(case);
    let crates = graph(&mut random);
    let (configuration, include_dev) = configuration(&mut random);
    let lock = lockfile(&crates);
    let about = format!("case {case}\n{configuration}\n{lock}");

    let theirs = cargo_deny(root, &crates, &configuration);
    let ours =
        Deny::parse(&configuration).and_then(|is| deny(&Lock::parse("version = 4")?, None, &Lock::parse(&lock)?, &is, Manifests::Same));
    let (theirs, ours) = match (theirs, ours) {
        (Some(theirs), Ok(ours)) => (theirs, ours),
        (None, Err(_)) => return,
        (theirs, ours) => panic!("only one refuses: {theirs:?} {ours:?}\n{about}"),
    };
    // cargo-deny's graph can be smaller than the lockfile. Then an entry that looks used here can be of no use there, and a
    // skip that is of no use here can be so there for the other reason.
    let smaller = configuration.contains("graph.") || (!include_dev && crates.iter().any(|c| c.needs.values().any(|need| need.dev)));
    let skip = |line: &str| line.split('\'').nth(1).filter(|_| line.contains("-skip: ")).map(str::to_owned);
    let unused = |start: &str| start.starts_with("unmatched-") || start.starts_with("unnecessary-");

    for (lines, error) in [(&ours.problems, true), (&ours.warnings, false)] {
        for line in lines.iter().filter(|line| !line.contains("; can't tell: ")) {
            let found = theirs.iter().find(|(start, level)| *level == error && same(line, start));
            let other = smaller && skip(line).is_some_and(|spec| theirs.iter().any(|(start, _)| skip(start).as_ref() == Some(&spec)));
            assert!(found.is_some() || other, "only here: {line}\nthere: {theirs:#?}\n{about}");
            agreed.extend(found.map(|(start, _)| start.split(':').next().unwrap().to_owned()));
        }
    }
    let all: Vec<&String> = ours.problems.iter().chain(&ours.warnings).chain(&ours.unsure).collect();
    for (start, _) in &theirs {
        let found = all.iter().any(|line| same(line, start) || doubted(line, start));
        assert!(found || (smaller && unused(start)), "only in cargo-deny: {start}\nhere: {ours:#?}\n{about}");
    }
}

/// A change: the crates before and after it. They are one list, so that a published crate is the same on both sides.
fn change(random: &mut Random) -> (Vec<Crate>, Vec<Crate>) {
    let mut old = graph(random);
    let members = old.iter().filter(|c| c.source.is_none()).count();
    let any = |random: &mut Random, dev: bool| Need {
        dev,
        windows: random.one_in(4),
        optional: !dev && random.one_in(4),
        wants: random.one_in(3),
        star: random.one_in(20),
    };
    for (p, c) in old.iter_mut().enumerate() {
        for need in c.needs.values_mut() {
            *need = Need { star: p < members && random.one_in(20), ..any(random, need.dev) };
        }
        // Else everything is locked from the start.
        c.needs.retain(|_, _| p >= members || !random.one_in(3));
    }
    let mut new = old.clone();
    // Half of them leave the manifests as they are.
    for _ in 0..random.below(6).saturating_sub(2) {
        let (p, i) = (random.below(members), random.below(new.len()));
        let dev = random.one_in(3);
        if i >= members {
            let need = any(random, dev);
            new[p].needs.insert(i, need);
        }
        if random.one_in(4) {
            let gone = random.below(new.len());
            new[p].needs.remove(&gone);
        }
    }
    // Another version of what a crate needs, as `cargo update` gives.
    for _ in 0..random.below(8) {
        let (p, to) = (random.below(new.len()), random.below(new.len()));
        let from = new[p].needs.keys().copied().find(|&i| i != to && new[i].name == new[to].name);
        if let Some(from) = from.filter(|_| to > p && !new[p].needs.contains_key(&to)) {
            let need = new[p].needs.remove(&from).unwrap();
            new[p].needs.insert(to, need);
        }
    }
    (old, new)
}

/// Two configurations, more often than not the same.
fn configurations(random: &mut Random) -> (String, String) {
    let mut old = configuration(random).0;
    if random.one_in(3) {
        // What a skip-tree covers shows only where a duplicate is an error and few other settings apply.
        let other = |line: &&str| !["bans.multiple", "bans.skip", "graph."].iter().any(|key| line.starts_with(key));
        old = old.lines().filter(other).flat_map(|line| [line, "\n"]).collect();
        let tree = random.pick(&["'a'", "'b'", "'c'", "'a-b'", "{ crate = 'b', depth = 2 }", "{ crate = 'a', depth = 3 }"]);
        writeln!(old, "bans.multiple-versions = 'deny'\nbans.multiple-versions-include-dev = true\nbans.skip-tree = [{tree}]").unwrap();
    }
    if random.one_in(2) {
        old += "graph.targets = ['x86_64-unknown-linux-gnu']\n";
    }
    if random.one_in(4) {
        old += "bans.wildcards = 'deny'\n";
    }
    let mut less: Vec<&str> = old.lines().collect();
    less.remove(random.below(less.len()));
    let less = less.join("\n");
    match random.below(8) {
        0 => (old, less),
        1 => (less, old),
        2 => (old, configuration(random).0),
        _ => (old.clone(), old),
    }
}

/// What cargo-deny fails on after a change and not before it, and what of that goes unsaid here.
fn unsaid(root: &Path, case: u64) -> (BTreeSet<String>, Option<String>) {
    let mut random = Random(case);
    let ((old, new), (was, is)) = (change(&mut random), configurations(&mut random));
    let (Some(before), Some(after)) = (cargo_deny(root, &old, &was), cargo_deny(root, &new, &is)) else { return Default::default() };
    let wanted = |crates: &[Crate]| -> Vec<Vec<(&str, Need)>> {
        let own = crates.iter().filter(|c| c.source.is_none());
        own.map(|c| c.needs.iter().map(|(&i, need)| (crates[i].name, *need)).collect()).collect()
    };
    let manifests = if wanted(&old) == wanted(&new) { Manifests::Same } else { Manifests::Changed };
    let locks = (lockfile(&old), lockfile(&new));
    let parse = |lock: &str, deny: &str| (Lock::parse(lock).unwrap(), Deny::parse(deny).unwrap());
    let ((old, old_deny), (new, new_deny)) = (parse(&locks.0, &was), parse(&locks.1, &is));
    let ours = deny(&old, Some(&old_deny), &new, &new_deny, manifests).unwrap();

    // Not what is expected, which the setting says: a source that was too vague before is no more so now.
    let wrong =
        |start: &str| start.split_once(", expected ").map_or(start.to_owned(), |(_, rest)| rest.split_once(", but ").unwrap().1.into());
    let more = |start: &String| {
        let Some((name, count)) = duplicate(start) else {
            return !before.iter().any(|(was, error)| *error && wrong(was) == wrong(start));
        };
        !before.iter().any(|(start, error)| *error && duplicate(start).is_some_and(|(was, n)| was == name && n >= count))
    };
    // cargo-deny only warns about a skip.
    let found: BTreeSet<&String> =
        after.iter().filter(|(start, error)| *error && !start.contains("-skip") && more(start)).map(|(start, _)| start).collect();
    let about = |line: &str, start: &str| match duplicate(start) {
        // The lockfile can hold more of its versions than count.
        Some((name, _)) => duplicate(line).is_some_and(|(is, _)| is == name),
        None => same(line, start) || start.starts_with("wildcard: ") && line.contains("bans.wildcards"),
    };
    let said = |start: &str| ours.problems.iter().chain(&ours.unsure).any(|line| about(line, start));
    let missed: Vec<&&String> = found.iter().filter(|start| !said(start)).collect();
    let missed = (!missed.is_empty()).then(|| {
        format!("case {case}, {manifests:?}: {missed:#?}\nhere: {ours:#?}\n--- before\n{was}{}\n--- after\n{is}{}", locks.0, locks.1)
    });
    (found.iter().map(|start| start.split(':').next().unwrap().to_owned()).collect(), missed)
}

/// Whether to run every case, as CI does. Each starts cargo-deny once or twice, and so many short processes slow a desktop down.
fn every_case() -> bool {
    std::env::var("CARGO_DENY_CASES").is_ok_and(|cases| cases == "all")
}

/// Runs the first `cases` and those in `named`, each with its number and a folder that no other uses at the time.
fn on_threads<T: Send>(name: &str, cases: u64, named: &[u64], run: impl Fn(&Path, u64) -> T + Sync) -> Vec<T> {
    // For each of the two tests.
    const THREADS: usize = 2;
    let version = Command::new("cargo-deny").arg("--version").output().expect("run cargo-deny").stdout;
    assert_eq!(String::from_utf8_lossy(&version).trim(), CARGO_DENY, "the installed cargo-deny");
    let cases: Vec<u64> = (0..cases).chain(named.iter().copied()).collect();
    let start = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&start);
    let run = |thread: usize| {
        let root = start.join(thread.to_string());
        for member in ["app", "lib"] {
            std::fs::create_dir_all(root.join(member).join("src")).expect("mkdir");
            std::fs::write(root.join(member).join("src/lib.rs"), "").expect("write");
        }
        cases.iter().skip(thread).step_by(THREADS).map(|&case| run(&root, case)).collect::<Vec<T>>()
    };
    let run = &run;
    let found = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS).map(|thread| scope.spawn(move || run(thread))).collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });
    std::fs::remove_dir_all(&start).expect("clean up");
    found
}

#[test]
#[ignore = "needs cargo-deny; CI runs it with --run-ignored only"]
fn every_finding_is_one_cargo_deny_makes_and_none_of_its_own_is_missing() {
    let agreed = on_threads("cargo-deny", if every_case() { 200 } else { 40 }, &[], |root, case| {
        let mut agreed = BTreeSet::new();
        compare(root, case, &mut agreed);
        agreed
    });
    let agreed: BTreeSet<String> = agreed.into_iter().flatten().collect();
    // Else the cases are too tame to show anything.
    if !every_case() {
        assert!(agreed.contains("banned") && agreed.contains("duplicate"), "{agreed:?}");
        return;
    }
    let all = [
        "banned",
        "duplicate",
        "git-source-underspecified",
        "source-not-allowed",
        "unmatched-organization",
        "unmatched-skip",
        "unmatched-skip-root",
        "unmatched-source",
        "unnecessary-skip",
    ];
    assert_eq!(agreed.iter().map(String::as_str).collect::<Vec<_>>(), all);
}

#[test]
#[ignore = "needs cargo-deny; CI runs it with --run-ignored only"]
fn what_a_change_makes_cargo_deny_fail_on_is_never_passed_in_silence() {
    // Two versions of a crate traded places.
    const NAMED: &[u64] = &[14155];
    let (found, missed): (Vec<_>, Vec<_>) =
        on_threads("cargo-deny-changes", if every_case() { 600 } else { 110 }, NAMED, unsaid).into_iter().unzip();
    let missed: Vec<String> = missed.into_iter().flatten().collect();
    assert!(missed.is_empty(), "{} cases, such as {}", missed.len(), missed[0]);
    let found: BTreeSet<String> = found.into_iter().flatten().collect();
    if !every_case() {
        assert!(found.contains("banned") && found.contains("duplicate"), "{found:?}");
        return;
    }
    let all = [
        "banned",
        "duplicate",
        "git-source-underspecified",
        "source-not-allowed",
        "unmatched-organization",
        "unmatched-source",
        "wildcard",
    ];
    assert_eq!(found.iter().map(String::as_str).collect::<Vec<_>>(), all);
}

#[test]
fn what_was_there_before_is_never_reported() {
    for case in 0..2000 {
        let mut random = Random(case);
        let lock = Lock::parse(&lockfile(&graph(&mut random))).unwrap();
        let Ok(is) = Deny::parse(&configuration(&mut random).0) else { continue };
        let Denied { problems, warnings, unsure, .. } = deny(&lock, Some(&is), &lock, &is, Manifests::Same).unwrap();
        assert_eq!([problems, warnings, unsure].concat(), [""; 0], "case {case}");
    }
}

#[test]
fn broken_text_is_an_error_and_never_a_panic() {
    for case in 0..20_000 {
        let mut random = Random(case);
        let (lock, configuration) = (lockfile(&graph(&mut random)), configuration(&mut random).0);
        let mut broken = |text: &str| {
            let mut text = text.as_bytes().to_vec();
            for _ in 0..random.below(4) {
                let at = random.below(text.len().max(1));
                if text.is_empty() {
                    break;
                }
                match random.below(3) {
                    0 => text[at] = b"'\"{}[]=.,@:#?/+ \n\0aZ019"[random.below(23)],
                    1 => drop(text.remove(at)),
                    _ => text.truncate(at + 1),
                }
            }
            String::from_utf8(text).unwrap()
        };
        let (lock, is) = (Lock::parse(&broken(&lock)), Deny::parse(&broken(&configuration)));
        if let (Ok(lock), Ok(is)) = (lock, is) {
            let _ = deny(&Lock::parse("version = 4").unwrap(), None, &lock, &is, Manifests::Changed);
        }
    }
}
