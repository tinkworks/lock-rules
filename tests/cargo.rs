//! Holds the reading of a lockfile against cargo's own.
//!
//! The crates, two git branches and the workspaces are written here, so what each lockfile must say is known. cargo writes the
//! lockfile, and what is made of it is compared with that. Then the lockfile is broken, and whatever cargo refuses must be
//! refused here too. The generator is a few lines and not tear, as in `tests/cargo_deny.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use lock_rules::{Lock, compare, stale};

const CASES: usize = 12;
const NAMES: [&str; 5] = ["a", "b", "c", "d-e", "f_g"];
/// No two of them are compatible, so cargo can lock them all.
const VERSIONS: [&str; 4] = ["0.1.3", "1.0.0", "2.0.0-rc.1", "3.0.0+build.7"];
/// A version 3 lockfile writes these as they are, and version 4 escapes them.
const BRANCHES: [&str; 2] = ["main", "we#ird+(a)"];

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

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

/// A crate that a workspace can need, and the published ones that it needs itself, by their place in the list.
struct Crate {
    name: &'static str,
    version: &'static str,
    /// `None` for a published one.
    branch: Option<&'static str>,
    needs: BTreeSet<usize>,
}

struct World {
    root: PathBuf,
    crates: Vec<Crate>,
}

fn run(program: &str, args: &[&str], at: &Path, root: &Path) -> Output {
    // One home for all, so that nothing is read from or left in the user's.
    Command::new(program).args(args).current_dir(at).env("CARGO_HOME", root.join("home")).output().expect(program)
}

fn cargo(args: &[&str], at: &Path, root: &Path) -> Output {
    run(&std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()), args, at, root)
}

fn git(args: &[&str], at: &Path) {
    let id = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"];
    let out = run("git", &[&id[..], args].concat(), at, at);
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

impl World {
    /// The dependencies of a manifest, each under a name of its own, since one crate can need several versions.
    fn manifest(&self, name: &str, version: &str, needs: &BTreeSet<usize>, more: &str) -> String {
        let mut text = format!("[package]\nname = '{name}'\nversion = '{version}'\nedition = '2021'\n{more}\n[dependencies]\n");
        for &i in needs {
            let Crate { name, version, branch, .. } = &self.crates[i];
            let from = match branch {
                Some(branch) => format!("git = 'file://{}', branch = '{branch}'", self.root.join("repo").display()),
                None => format!("version = '={}'", version.split('+').next().unwrap()),
            };
            writeln!(text, "x{i} = {{ package = '{name}', {from} }}").unwrap();
        }
        text
    }

    fn new(root: PathBuf, random: &mut Random) -> Self {
        let _ = std::fs::remove_dir_all(&root);
        let mut world = Self { root, crates: Vec::new() };
        for name in NAMES {
            for version in VERSIONS {
                // Only those before it, so that there is no cycle.
                let before = world.crates.len();
                let needs: BTreeSet<usize> = (0..random.below(4).min(before)).map(|_| random.below(before)).collect();
                let at = world.root.join(format!("vendor/{name}-{version}"));
                write(&at.join("Cargo.toml"), &world.manifest(name, version, &needs, ""));
                write(&at.join("src/lib.rs"), "");
                write(&at.join(".cargo-checksum.json"), &format!("{{\"files\":{{}},\"package\":\"{:064x}\"}}", world.crates.len()));
                world.crates.push(Crate { name, version, branch: None, needs });
            }
        }
        // The same name and version as a published one, on each branch.
        let repo = world.root.join("repo");
        write(&repo.join("Cargo.toml"), &world.manifest("a", "1.0.0", &BTreeSet::new(), ""));
        write(&repo.join("src/lib.rs"), "");
        git(&["init", "-q", "-b", BRANCHES[0]], &repo);
        git(&["add", "-A"], &repo);
        git(&["commit", "-qm", "one"], &repo);
        git(&["branch", BRANCHES[1]], &repo);
        for branch in BRANCHES {
            world.crates.push(Crate { name: "a", version: "1.0.0", branch: Some(branch), needs: BTreeSet::new() });
        }
        let source = format!("[source.crates-io]\nreplace-with = 'v'\n[source.v]\ndirectory = '{}'\n", world.root.join("vendor").display());
        write(&world.root.join(".cargo/config.toml"), &source);
        world
    }

    /// What the lines on added crates must say, for a workspace of `app` and `lib`: for each name, how each version came in.
    fn expected(&self, members: &[BTreeSet<usize>; 2]) -> BTreeMap<&str, Vec<String>> {
        let direct: BTreeSet<usize> = members.iter().flatten().copied().collect();
        let mut via: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
        for &top in &direct {
            let mut todo = vec![top];
            while let Some(i) = todo.pop() {
                if via.entry(i).or_default().insert(self.crates[top].name) || i == top {
                    todo.extend(self.crates[i].needs.iter().filter(|&&j| j != i));
                }
            }
        }
        let mut lines: BTreeMap<&str, Vec<String>> = ["app", "lib"].map(|name| (name, vec!["0.1.0".to_owned()])).into();
        for (i, names) in via {
            let names: Vec<&str> = names.into_iter().collect();
            let how = match &names[..] {
                _ if direct.contains(&i) => "direct".to_owned(),
                [a, b, c, rest @ ..] if !rest.is_empty() => format!("via {a}, {b}, {c} and {} more", rest.len()),
                names => format!("via {}", names.join(", ")),
            };
            lines.entry(self.crates[i].name).or_default().push(format!("{} ({how})", self.crates[i].version));
        }
        for versions in lines.values_mut() {
            versions.sort();
        }
        lines
    }
}

fn judged(text: &str) -> Result<Vec<String>, String> {
    let new = Lock::parse(text).map_err(|e| e.to_string())?;
    Ok(compare(&Lock::parse("version = 4").unwrap(), &new, &[], &[]).map_err(|e| e.to_string())?.changes)
}

/// `+ a 1.0.0 (via b, c), 2.0.0 (direct)`, apart.
fn read(lines: &[String]) -> BTreeMap<&str, Vec<String>> {
    let read = |line: &'_ String| -> (usize, Vec<String>) {
        let rest = line.strip_prefix("+ ").unwrap();
        let (name, versions) = rest.split_once(' ').unwrap();
        let mut versions: Vec<String> = versions.replace("), ", ")\n").lines().map(str::to_owned).collect();
        versions.sort();
        (name.len(), versions)
    };
    lines.iter().map(|line| (line, read(line))).map(|(line, (name, versions))| (&line[2..2 + name], versions)).collect()
}

/// The lockfile with one thing wrong, or odd, somewhere.
fn broken(text: &str, random: &mut Random) -> String {
    let mut blocks: Vec<String> = text.split("\n\n").map(|block| block.trim_end().to_owned()).collect();
    let at = 1 + random.below(blocks.len() - 1);
    match random.below(4) {
        0 => {
            let odd = [
                "",
                "1",
                "1.0",
                "1.0.0.0",
                "01.0.0",
                "v1.0.0",
                " 1.0.0",
                "1.0.0-",
                "1.0.0-01",
                "1.0.0+",
                "1.0.0-é",
                "99999999999999999999.0.0",
            ];
            let line = format!("version = \"{}\"", random.pick(&odd));
            blocks[at] = blocks[at].lines().map(|l| if l.starts_with("version = ") { &line } else { l }).collect::<Vec<_>>().join("\n");
        }
        1 => blocks.push(blocks[at].clone()),
        kind => {
            let mut lines: Vec<&str> = blocks[at].lines().collect();
            let line = random.below(lines.len());
            let twice = lines[line];
            lines.splice(line..=line, vec![twice; if kind == 2 { 0 } else { 2 }]);
            blocks[at] = lines.join("\n");
        }
    }
    blocks.join("\n\n") + "\n"
}

#[test]
fn a_lockfile_reads_as_cargo_wrote_it_and_what_cargo_refuses_is_refused() {
    let mut random = Random(71);
    let world = World::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join("cargo"), &mut random);
    let (mut refused, mut raw) = (0, 0);
    for case in 0..CASES {
        let at = world.root.join(format!("case{case}"));
        let members = [(); 2].map(|()| (0..random.below(5)).map(|_| random.below(world.crates.len())).collect::<BTreeSet<usize>>());
        let [mut app, lib] = members.clone();
        // Both branches in every other pair, so that an entry has to name its source.
        if case % 4 < 2 {
            app.extend([world.crates.len() - 1, world.crates.len() - 2]);
        }
        // cargo writes the newest version that this Rust can read.
        let (rust, version) = if case % 2 == 0 { ("1.70", 3) } else { ("1.90", 4) };
        let more = format!("rust-version = '{rust}'\n[workspace]\nmembers = ['lib']\n[dev-dependencies]\nlib = {{ path = 'lib' }}");
        write(&at.join("Cargo.toml"), &world.manifest("app", "0.1.0", &app, &more));
        write(&at.join("src/lib.rs"), "");
        // Each needs the other, as development dependencies may.
        let more = format!("rust-version = '{rust}'\n[dev-dependencies]\napp = {{ path = '..' }}");
        write(&at.join("lib/Cargo.toml"), &world.manifest("lib", "0.1.0", &lib, &more));
        write(&at.join("lib/src/lib.rs"), "");
        let out = cargo(&["generate-lockfile"], &at, &world.root);
        assert!(out.status.success(), "case {case}: {}", String::from_utf8_lossy(&out.stderr));
        let lockfile = at.join("Cargo.lock");
        let text = std::fs::read_to_string(&lockfile).unwrap();
        assert!(text.contains(&format!("\nversion = {version}\n")), "case {case}: {text}");
        raw += usize::from(text.contains(" 1.0.0 (git+") && text.contains("?branch=we#ird+(a)#"));

        let metadata = ["metadata", "--offline", "--format-version", "1"];
        let out = cargo(&[&metadata[..], &["--locked"]].concat(), &at, &world.root);
        assert!(out.status.success(), "case {case}: {}", String::from_utf8_lossy(&out.stderr));
        let lines = judged(&text).unwrap_or_else(|e| panic!("case {case}: {e}\n{text}"));
        assert_eq!(read(&lines), world.expected(&[app, lib]), "case {case}\n{text}");
        let lock = Lock::parse(&text).unwrap();
        let found = stale(&lock, &lock, "itself").unwrap();
        assert_eq!((found.shared, found.problems.len()), (2, 0), "case {case}");

        for _ in 0..4 {
            let text = broken(&text, &mut random);
            std::fs::write(&lockfile, &text).unwrap();
            let out = cargo(&metadata, &at, &world.root);
            let said = String::from_utf8_lossy(&out.stderr);
            if said.contains("failed to parse lock file") {
                refused += 1;
                assert!(judged(&text).is_err(), "case {case}: cargo refuses this: {said}\n{text}");
            }
        }
    }
    assert!(refused >= CASES && raw > 0, "too little was tried: {refused} refused, {raw} with a raw branch");
}
