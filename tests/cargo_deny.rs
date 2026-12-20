//! Holds `--deny-toml`'s rules against cargo-deny itself, on generated graphs and configurations.
//!
//! A graph is written twice: as a `Cargo.lock` for this crate, and as the output of `cargo metadata` with every feature and
//! target on for cargo-deny, which then needs no registry. The generator is a few lines here, not a library: tear is a git
//! dependency, which `deny.toml` doesn't allow, and all that is needed is the same cases on every run and the number of the
//! one that failed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use lock_rules::{Denied, Deny, Lock, deny};

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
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

struct Crate {
    name: &'static str,
    version: &'static str,
    /// `None` for a member of the workspace.
    source: Option<String>,
    /// Each with whether it is for development only.
    needs: BTreeMap<usize, bool>,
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
            let old = crates[parent].needs.get(&i).copied().unwrap_or(true);
            crates[parent].needs.insert(i, dev && old);
        }
    }
    if members == 2 && random.one_in(2) {
        crates[0].needs.insert(1, false);
    }
    crates
}

fn lockfile(crates: &[Crate]) -> String {
    let mut text = "version = 4\n".to_owned();
    for c in crates {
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
    for c in crates {
        let quoted = |text: &Option<String>| text.as_ref().map_or("null".into(), |text| format!("{text:?}"));
        let kind = |dev: bool| if dev { "\"dev\"" } else { "null" };
        let dependency = |(&i, &dev): (&usize, &bool)| {
            let Crate { name, version, source, .. } = &crates[i];
            format!(
                r#"{{"name":"{name}","source":{},"req":"={version}","kind":{},"rename":"r{i}","optional":false,"uses_default_features":true,"features":[],"target":null,"registry":null}}"#,
                quoted(&source.as_ref().map(|s| s.split('#').next().unwrap().to_owned())),
                kind(dev),
            )
        };
        let dependencies: Vec<String> = c.needs.iter().map(dependency).collect();
        packages.push(format!(
            r#"{{"name":"{}","version":"{}","id":"{}","source":{},"dependencies":[{}],"targets":[],"features":{{}},"manifest_path":"{root}/{}/Cargo.toml","publish":{},"authors":[],"categories":[],"keywords":[],"edition":"2021","license":null,"license_file":null,"description":null,"metadata":null,"readme":null,"repository":null,"homepage":null,"documentation":null,"links":null,"default_run":null,"rust_version":null}}"#,
            c.name,
            c.version,
            id(c),
            quoted(&c.source),
            dependencies.join(","),
            c.name,
            if c.unpublished { "[]" } else { "null" },
        ));
        let ids: Vec<String> = c.needs.keys().map(|&i| format!("\"{}\"", id(&crates[i]))).collect();
        let dependency = |(&i, &dev): (&usize, &bool)| {
            format!(r#"{{"name":"r{i}","pkg":"{}","dep_kinds":[{{"kind":{},"target":null}}]}}"#, id(&crates[i]), kind(dev))
        };
        let needs: Vec<String> = c.needs.iter().map(dependency).collect();
        nodes.push(format!(r#"{{"id":"{}","dependencies":[{}],"deps":[{}],"features":[]}}"#, id(c), ids.join(","), needs.join(",")));
    }
    let members: Vec<String> = crates.iter().filter(|c| c.source.is_none()).map(|c| format!("\"{}\"", id(c))).collect();
    let members = members.join(",");
    format!(
        r#"{{"packages":[{}],"workspace_members":[{members}],"workspace_default_members":[{members}],"resolve":{{"nodes":[{}],"root":null}},"target_directory":"{root}/target","version":1,"workspace_root":"{root}","metadata":null}}"#,
        packages.join(","),
        nodes.join(",")
    )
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

/// Compares one case, and adds the codes that both found to `agreed`.
fn compare(root: &Path, case: u64, agreed: &mut BTreeSet<String>) {
    let mut random = Random(case);
    let crates = graph(&mut random);
    let (configuration, include_dev) = configuration(&mut random);
    let lock = lockfile(&crates);
    let about = format!("case {case}\n{configuration}\n{lock}");

    let theirs = cargo_deny(root, &crates, &configuration);
    let ours = Deny::parse(&configuration).and_then(|is| deny(&Lock::parse("version = 4")?, None, &Lock::parse(&lock)?, &is));
    let (theirs, ours) = match (theirs, ours) {
        (Some(theirs), Ok(ours)) => (theirs, ours),
        (None, Err(_)) => return,
        (theirs, ours) => panic!("only one refuses: {theirs:?} {ours:?}\n{about}"),
    };
    let same = |line: &str, start: &str| {
        line.strip_prefix(start).is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ';']) || start.ends_with('('))
    };
    // cargo-deny's graph can be smaller than the lockfile. Then an entry that looks used here can be of no use there, and a
    // skip that is of no use here can be so there for the other reason.
    let smaller = configuration.contains("graph.") || (!include_dev && crates.iter().any(|c| c.needs.values().any(|&dev| dev)));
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
        let named = |line: &str| line.split_once("entries for crate ").map(|(_, rest)| rest.split(':').next().unwrap().to_owned());
        let doubted = |line: &&&String| line.contains("; can't tell: ") && named(line).is_some() && named(line) == named(start);
        let found = all.iter().any(|line| same(line, start)) || all.iter().any(|line| doubted(&line));
        assert!(found || (smaller && unused(start)), "only in cargo-deny: {start}\nhere: {ours:#?}\n{about}");
    }
}

#[test]
#[ignore = "needs cargo-deny; CI runs it with --run-ignored only"]
fn every_finding_is_one_cargo_deny_makes_and_none_of_its_own_is_missing() {
    const CASES: u64 = 200;
    const THREADS: u64 = 8;
    let start = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cargo-deny");
    let _ = std::fs::remove_dir_all(&start);
    let run = |thread: u64| {
        let root = start.join(thread.to_string());
        for member in ["app", "lib"] {
            std::fs::create_dir_all(root.join(member).join("src")).expect("mkdir");
            std::fs::write(root.join(member).join("src/lib.rs"), "").expect("write");
            let manifest = format!("[package]\nname = '{member}'\nversion = '0.1.0'\nedition = '2021'\n\n[workspace]\n");
            std::fs::write(root.join(member).join("Cargo.toml"), manifest).expect("write");
        }
        let mut agreed = BTreeSet::new();
        (thread..CASES).step_by(THREADS.try_into().unwrap()).for_each(|case| compare(&root, case, &mut agreed));
        agreed
    };
    let agreed: BTreeSet<String> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS).map(|thread| scope.spawn(move || run(thread))).collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });
    std::fs::remove_dir_all(&start).expect("clean up");
    // Else the cases are too tame to show anything.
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
fn what_was_there_before_is_never_reported() {
    for case in 0..2000 {
        let mut random = Random(case);
        let lock = Lock::parse(&lockfile(&graph(&mut random))).unwrap();
        let Ok(is) = Deny::parse(&configuration(&mut random).0) else { continue };
        let Denied { problems, warnings, unsure, .. } = deny(&lock, Some(&is), &lock, &is).unwrap();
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
            let _ = deny(&Lock::parse("version = 4").unwrap(), None, &lock, &is);
        }
    }
}
