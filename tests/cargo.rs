//! Holds the reading of a lockfile against cargo's own.
//!
//! The crates, two git branches and the workspaces are written here, so what each lockfile must say is known. cargo writes the
//! lockfile, and what is made of it is compared with that. Then the lockfile is broken, and whatever cargo refuses must be
//! refused here too. Then the manifests are changed, and where cargo would change the lockfile, that must be said here. The generator is a few lines and not tear, as in `tests/cargo_deny.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use lock_rules::{Lock, cargo_manifests, compare, stale};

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

/// The manifests of a workspace, as paths and texts.
type Files = BTreeMap<&'static str, String>;

/// Whether cargo takes the lockfile as it is for these manifests, and what is said here about the change from `old`.
fn fits(world: &World, at: &Path, old: &Files, new: &Files, lock: &str) -> (bool, Vec<String>, String) {
    fits_in(world, at, "", old, new, [lock, lock])
}

/// The same for the workspace in a folder, with its lockfile on each side.
fn fits_in(world: &World, at: &Path, folder: &str, old: &Files, new: &Files, locks: [&str; 2]) -> (bool, Vec<String>, String) {
    let _ = std::fs::remove_dir_all(at);
    for (path, text) in new {
        write(&at.join(path), text);
        write(&at.join(path).with_file_name("src/lib.rs"), "");
    }
    write(&at.join(folder).join("Cargo.lock"), locks[1]);
    // Nothing here is on the network, and cargo has to look at the repository again for another branch.
    let out = cargo(&["metadata", "--locked", "--format-version", "1"], &at.join(folder), &world.root);
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success() || said.contains("--locked"), "refused for another reason: {said}\n{new:?}");
    let [old, new] = [old, new].map(|files| files.iter().map(|(path, text)| (*path, text.as_str())).collect::<Vec<_>>());
    let [was, is] = locks.map(|lock| Lock::parse(lock).unwrap());
    (out.status.success(), cargo_manifests(&old, &new, folder, None, &was, &is).unwrap().unsure, said)
}

/// The lockfile that cargo writes for these manifests.
fn locked(world: &World, at: &Path, files: &Files) -> String {
    locked_in(world, at, "", files)
}

fn locked_in(world: &World, at: &Path, folder: &str, files: &Files) -> String {
    let _ = std::fs::remove_dir_all(at);
    for (path, text) in files {
        write(&at.join(path), text);
        write(&at.join(path).with_file_name("src/lib.rs"), "");
    }
    let out = cargo(&["generate-lockfile"], &at.join(folder), &world.root);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    std::fs::read_to_string(at.join(folder).join("Cargo.lock")).unwrap()
}

#[test]
fn a_manifest_that_cargo_would_change_the_lockfile_for_is_reported() {
    let mut random = Random(92);
    let world = World::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join("cargo-fits"), &mut random);
    let at = world.root.join("ws");
    let git = format!("git = 'file://{}'", world.root.join("repo").display());
    let app = "[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n\
               [workspace]\nmembers = ['crates/*', 'one']\nexclude = ['crates/out', 'out']\n\
               [workspace.package]\nversion = '0.3.0'\n\
               [workspace.dependencies]\nb = '1'\nshared = { package = 'c', version = '3' }\n\
               [dependencies]\na = '1'\nb.workspace = true\none = { path = 'one' }\nout = { path = 'out' }\n\
               [dev-dependencies]\nd-e = '0.1'\n";
    let one = format!(
        "[package]\nname = 'one'\nversion.workspace = true\nedition = '2021'\n[dependencies]\nshared.workspace = true\n\
         g = {{ package = 'a', {git}, branch = 'we#ird+(a)' }}\n[target.'cfg(windows)'.dependencies]\nf_g = '=1.0.0'\n"
    );
    let two = "[package]\nname = 'two'\nversion = '0.1.0'\nedition = '2021'\n[dev-dependencies]\napp = { path = '../..' }\n";
    let out = "[package]\nname = 'out'\nversion = '0.1.0'\nedition = '2021'\n[dependencies]\na = '1'\n\
               e = { package = 'c', version = '1', optional = true }\n[dev-dependencies]\nb = '0.1'\n[features]\nx = ['e']\n";
    let base: Files =
        [("Cargo.toml", app.into()), ("one/Cargo.toml", one), ("crates/two/Cargo.toml", two.into()), ("out/Cargo.toml", out.into())].into();
    let lock = locked(&world, &at, &base);
    let (taken, unsure, said) = fits(&world, &at, &base, &base, &lock);
    assert!(taken && unsure.is_empty(), "{said}{unsure:?}");

    // The file, a text in it, what replaces it, and whether the lockfile still fits.
    let git_main = format!("{git}, branch = 'main'");
    let edits: &[(&str, &str, &str, bool)] = &[
        ("Cargo.toml", "a = '1'", "a = '>=0.5, <2'", true),
        ("Cargo.toml", "a = '1'", "a = '2.0.0-rc.1'", false),
        ("Cargo.toml", "a = '1'", "a = '1'\nc = '1'", false),
        ("Cargo.toml", "a = '1'\n", "", false),
        ("Cargo.toml", "a = '1'", "z = { package = 'a', version = '1', optional = true }", true),
        ("Cargo.toml", "a = '1'", &format!("a = {{ {git} }}"), false),
        ("Cargo.toml", "b = '1'", "b = '3'", false),
        ("Cargo.toml", "b = '1'", "b = '1.0'\nd-e = '3'", true),
        ("Cargo.toml", "package = 'c', version = '3'", "package = 'b', version = '1'", false),
        ("Cargo.toml", "version = '0.3.0'", "version = '0.4.0'", false),
        ("Cargo.toml", "version = '0.1.0'", "version = '0.2.0'", false),
        ("Cargo.toml", "d-e = '0.1'", "d-e = '3'", false),
        ("Cargo.toml", "d-e = '0.1'", "d-e = '0.1'\n[build-dependencies]\nb = '1'", true),
        ("Cargo.toml", "d-e = '0.1'", "d-e = '0.1'\n[target.'cfg(unix)'.build-dependencies]\nb = '3'", false),
        ("Cargo.toml", "d-e = '0.1'", &format!("d-e = '0.1'\n[patch.crates-io]\na = {{ {git_main} }}"), false),
        ("one/Cargo.toml", "we#ird+(a)", "main", false),
        ("one/Cargo.toml", "f_g = '=1.0.0'", "f_g = '1'", true),
        ("one/Cargo.toml", "f_g = '=1.0.0'", "f_g = '3'", false),
        ("one/Cargo.toml", "shared.workspace = true", "c = '3'", true),
        ("one/Cargo.toml", "version.workspace = true", "version = '0.3.0'", true),
        ("crates/two/Cargo.toml", "'../..' }", "'../..' }\ntwo = { path = '.' }", false),
        ("crates/two/Cargo.toml", "name = 'two'", "name = 'three'", false),
        // Outside the workspace, only cargo there needs what is for development.
        ("out/Cargo.toml", "b = '0.1'", "b = '3'", true),
        ("out/Cargo.toml", "a = '1'", "a = '3'", false),
        // Its features count only if something turns them on.
        ("Cargo.toml", "path = 'out' }", "path = 'out', features = ['x'] }", false),
        ("out/Cargo.toml", "[features]", "[features]\ndefault = ['x']", false),
        (
            "out/Cargo.toml",
            ", optional = true }\n[dev-dependencies]\nb = '0.1'\n[features]\nx = ['e']\n",
            " }\n[dev-dependencies]\nb = '0.1'\n",
            false,
        ),
        ("out/Cargo.toml", "a = '1'", "a = { version = '1', optional = true }", false),
        ("Cargo.toml", "a = '1'", "a = { version = '1', registry = 'crates-io' }", true),
    ];
    for (path, from, to, ok) in edits {
        let mut new = base.clone();
        let text = new.get_mut(path).unwrap();
        assert!(text.contains(from), "{path}: {from}");
        *text = text.replacen(from, to, 1);
        let (taken, unsure, said) = fits(&world, &at, &base, &new, &lock);
        assert_eq!(taken, *ok, "{path}: {from} -> {to}: {said}");
        assert_eq!(unsure.is_empty(), *ok, "{path}: {from} -> {to}: {unsure:?}");
    }

    // A new member, two that aren't one, and a member that is gone.
    let plain = |name: &str| format!("[package]\nname = '{name}'\nversion = '0.1.0'\nedition = '2021'\n");
    for (path, ok) in [("crates/new/Cargo.toml", false), ("crates/out/Cargo.toml", true), ("tests/new/Cargo.toml", true)] {
        let mut new = base.clone();
        new.insert(path, plain("new"));
        let (taken, unsure, said) = fits(&world, &at, &base, &new, &lock);
        assert_eq!((taken, unsure.is_empty()), (ok, ok), "{path}: {said}{unsure:?}");
    }
    let mut more = base.clone();
    more.insert("crates/new/Cargo.toml", plain("new"));
    let with = locked(&world, &at, &more);
    let (taken, unsure, said) = fits(&world, &at, &more, &base, &with);
    assert!(taken && unsure.is_empty(), "{said}{unsure:?}");
    // A known limit: with a published crate that only this member needed, cargo does refuse it, but it would only take that away.
    *more.get_mut("crates/new/Cargo.toml").unwrap() += "[dependencies]\nc = '1'\n";
    let with = locked(&world, &at, &more);
    let (taken, unsure, said) = fits(&world, &at, &more, &base, &with);
    assert!(!taken && unsure.is_empty(), "{said}{unsure:?}");

    // With a patch, a crate is locked from where it says. Taking the patch away changes that.
    let mut patched = base.clone();
    *patched.get_mut("Cargo.toml").unwrap() += &format!("[patch.crates-io]\na = {{ {git_main} }}\n");
    let with = locked(&world, &at, &patched);
    let (taken, unsure, said) = fits(&world, &at, &base, &patched, &with);
    assert!(taken && unsure.is_empty(), "{said}{unsure:?}\n{with}");
    let (taken, unsure, said) = fits(&world, &at, &patched, &base, &with);
    assert!(!taken && !unsure.is_empty(), "{said}{unsure:?}");

    // A patch to a folder: the crate there isn't a member, so cargo leaves out what it needs for development, and what is
    // optional until a feature turns it on.
    let log = |version: &str, more: &str| {
        format!(
            "[package]\nname = 'b'\nversion = '{version}'\nedition = '2021'\n[dependencies]\na = {{ version = '2.0.0-rc.1', optional = true }}\n\
             [dev-dependencies]\nz = {{ package = 'a', version = '3' }}\n[features]\nx = ['a']\n{more}"
        )
    };
    let to = |folder: &str| {
        let mut files = base.clone();
        *files.get_mut("Cargo.toml").unwrap() += &format!("[patch.crates-io]\nb = {{ path = 'vendor/{folder}' }}\n");
        files.insert("vendor/one/Cargo.toml", log("1.0.0", ""));
        files.insert("vendor/two/Cargo.toml", log("1.0.1", ""));
        files.insert("vendor/same/Cargo.toml", log("1.0.0", ""));
        files.insert("vendor/more/Cargo.toml", log("1.0.0", "default = ['x']\n"));
        files
    };
    let vendored = to("one");
    let with = locked(&world, &at, &vendored);
    let mut turned = vendored.clone();
    turned.insert("vendor/one/Cargo.toml", log("1.0.0", "default = ['x']\n"));
    let mut development = vendored.clone();
    development.insert("vendor/one/Cargo.toml", log("1.0.0", "").replace("version = '3'", "version = '1'"));
    for (what, old, new, ok) in [
        ("vendored", &base, &vendored, true),
        ("a feature", &vendored, &turned, false),
        ("for development", &vendored, &development, true),
        ("another version", &vendored, &to("two"), false),
        ("the same elsewhere", &vendored, &to("same"), true),
        ("other features elsewhere", &vendored, &to("more"), false),
    ] {
        let (taken, unsure, said) = fits(&world, &at, old, new, &with);
        assert_eq!((taken, unsure.is_empty()), (ok, ok), "{what}: {said}{unsure:?}\n{with}");
    }

    // The same for a path dependency of a member: a folder that moves, and one that was there with another version.
    let mut moved = base.clone();
    let text = moved.remove("one/Cargo.toml").unwrap();
    moved.insert("uno/Cargo.toml", text.clone());
    let root = moved.get_mut("Cargo.toml").unwrap();
    *root = root.replace("'one']", "'uno']").replace("path = 'one'", "path = 'uno'");
    let (taken, unsure, said) = fits(&world, &at, &base, &moved, &lock);
    assert!(taken && unsure.is_empty(), "{said}{unsure:?}");
    let mut before = base.clone();
    before.insert("out2/Cargo.toml", out.replace("0.1.0", "0.2.0"));
    let mut after = before.clone();
    let root = after.get_mut("Cargo.toml").unwrap();
    *root = root.replace("path = 'out'", "path = 'out2'").replace("'crates/out', 'out'", "'crates/out', 'out2'");
    let (taken, unsure, said) = fits(&world, &at, &before, &after, &lock);
    assert!(!taken && !unsure.is_empty(), "{said}{unsure:?}");

    // A patch to a member, which nothing asks for but by its path: with it and without, the lockfile is the same.
    let mut member = base.clone();
    *member.get_mut("Cargo.toml").unwrap() += "[patch.crates-io]\none = { path = 'one' }\n";
    for (old, new) in [(&base, &member), (&member, &base)] {
        let (taken, unsure, said) = fits(&world, &at, old, new, &lock);
        assert!(taken && unsure.is_empty(), "{said}{unsure:?}");
    }

    // But a published crate takes the member instead, once there is such a patch, and can't without it.
    let user = world.crates.iter().find(|c| c.name != "a" && c.needs.contains(&1)).unwrap();
    let with_patch = |patch: &str| {
        let needs = format!("[dependencies]\na = {{ path = 'a' }}\n{} = '={}'\n", user.name, user.version.split('+').next().unwrap());
        let root = plain("app") + "[workspace]\n" + &needs + patch;
        Files::from([("Cargo.toml", root), ("a/Cargo.toml", plain("a").replace("0.1.0", "1.0.0"))])
    };
    let (without, with) = (with_patch(""), with_patch("[patch.crates-io]\na = { path = 'a' }\n"));
    for (old, new) in [(&without, &with), (&with, &without)] {
        let lock = locked(&world, &at, old);
        let (taken, unsure, said) = fits(&world, &at, old, new, &lock);
        assert!(!taken && !unsure.is_empty(), "{said}{unsure:?}\n{lock}");
    }

    // Two versions of one crate, each with its own features, under two keys or under one in two tables.
    let two = |needs: &str| {
        let mut files = base.clone();
        let root = files.get_mut("Cargo.toml").unwrap();
        *root = root.replace("a = '1'\n", "").replace("[dev-dependencies]\nd-e = '0.1'\n", needs);
        *root += "[patch.crates-io]\nv1 = { package = 'a', path = 'vendor/a1' }\nv3 = { package = 'a', path = 'vendor/a3' }\n";
        for (path, version) in [("vendor/a1/Cargo.toml", "1.0.0"), ("vendor/a3/Cargo.toml", "3.0.0")] {
            let optional = "nothing = { path = '../nothing', optional = true }";
            let package = format!("[package]\nname = 'a'\nversion = '{version}'\nedition = '2021'\n");
            files.insert(path, format!("{package}[dependencies]\n{optional}\n[features]\nx = ['nothing']\n"));
        }
        files.insert("vendor/nothing/Cargo.toml", plain("nothing"));
        files
    };
    let (z1, z3) = ("z1 = { package = 'a', version = '1' }\n", "z3 = { package = 'a', version = '3', features = ['x'] }\n");
    let (a1, a3) = ("a = { version = '1' }\n", "a = { version = '3', features = ['x'] }\n");
    let on = |need: &str| need.replace(" }", ", features = ['x'] }");
    let (dev, windows, unix) = ("[dev-dependencies]\n", "[target.'cfg(windows)'.dependencies]\n", "[target.'cfg(unix)'.dependencies]\n");
    for (what, old, new, ok) in [
        ("two keys", format!("{z1}{z3}"), on(z1) + z3, false),
        ("one key", format!("{a1}{dev}{a3}"), on(a1) + dev + a3, false),
        ("one key, and another requirement", format!("{a1}{dev}{a3}"), on(a1).replace("'1'", "'1.0'") + dev + a3, false),
        ("one key, and only another requirement", format!("{a1}{dev}{a3}"), a1.replace("'1'", "'1.0'") + dev + a3, true),
        ("one key by platform", format!("{windows}{a1}{unix}{a3}"), windows.to_owned() + &on(a1) + unix + a3, false),
        ("one key, the other way round", format!("{a1}{dev}{a3}"), format!("{a3}{dev}{a1}"), true),
        ("two keys that become one", format!("{z1}{dev}{a3}"), on(a1) + dev + a3, false),
    ] {
        let (old, new) = (two(&old), two(&new));
        let with = locked(&world, &at, &old);
        let (taken, unsure, said) = fits(&world, &at, &old, &new, &with);
        assert_eq!((taken, unsure.is_empty()), (ok, ok), "{what}: {said}{unsure:?}\n{with}");
    }

    // Any dependencies before, and any after.
    let (mut same, mut other) = (0, 0);
    for case in 0..CASES * 2 {
        let before: BTreeSet<usize> = (0..=random.below(4)).map(|_| random.below(world.crates.len())).collect();
        let mut after = before.clone();
        match random.below(4) {
            0 => drop(after.pop_first()),
            1 => drop(after.insert(random.below(world.crates.len()))),
            _ => {}
        }
        let files = |needs: &BTreeSet<usize>, more: &str| Files::from([("Cargo.toml", world.manifest("app", "0.1.0", needs, more))]);
        let (old, new) = (files(&before, ""), files(&after, "description = 'x'"));
        let lock = locked(&world, &at, &old);
        let (taken, unsure, said) = fits(&world, &at, &old, &new, &lock);
        assert_eq!(taken, unsure.is_empty(), "case {case}: {said}{unsure:?}\n{old:?}\n{new:?}\n{lock}");
        *(if taken { &mut same } else { &mut other }) += 1;
    }
    assert!(same > 3 && other > 3, "too little was tried: {same} fit and {other} don't");
}

#[test]
fn a_crate_from_git_that_names_another_repository_is_no_trace_of_a_patch() {
    let mut random = Random(92);
    let world = World::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join("cargo-git"), &mut random);
    let at = world.root.join("ws");
    let from = |repo: &str| format!("git = 'file://{}', branch = 'main'", world.root.join(repo).display());
    // One names the repository of `a` itself, and the other takes `a` from there only with the patch.
    let other = world.root.join("other");
    for (name, need) in [("names", from("repo")), ("asks", "version = '=1.0.0'".into())] {
        let text = format!("[package]\nname = '{name}'\nversion = '0.1.0'\nedition = '2021'\n[dependencies]\na = {{ {need} }}\n");
        write(&other.join(name).join("Cargo.toml"), &text);
        write(&other.join(name).join("src/lib.rs"), "");
    }
    git(&["init", "-q", "-b", "main"], &other);
    git(&["add", "-A"], &other);
    git(&["commit", "-qm", "one"], &other);
    let published = world.crates.iter().find(|c| c.name != "a" && c.needs.contains(&1)).unwrap();
    let published = format!("{} = '={}'\n", published.name, published.version.split('+').next().unwrap());
    let (names, asks) = (format!("names = {{ {} }}\n", from("other")), format!("asks = {{ {} }}\n", from("other")));
    let files = |needs: &str, patch: &str| {
        Files::from([(
            "Cargo.toml",
            format!("[package]\nname = 'app'\nversion = '0.1.0'\nedition = '2021'\n[dependencies]\n{needs}{patch}"),
        )])
    };
    let patch = format!("[patch.crates-io]\na = {{ {} }}\n", from("repo"));
    for (what, needs) in [("published", published.clone() + &names), ("from git", asks.clone() + &names), ("from git alone", asks)] {
        let (old, new) = (files(&needs, &patch), files(&needs, ""));
        let (lock, updated) = (locked(&world, &at, &old), locked(&world, &at, &new));
        for (now, ok) in [(&updated, true), (&lock, false)] {
            let (taken, unsure, said) = fits_in(&world, &at, "", &old, &new, [&lock, now]);
            assert_eq!((taken, unsure.is_empty()), (ok, ok), "{what}: {said}{unsure:?}\n{now}");
        }
    }
}

#[test]
fn a_crate_of_another_workspace_takes_its_dependencies_from_there() {
    let mut random = Random(94);
    let world = World::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join("cargo-second"), &mut random);
    let at = world.root.join("ws");
    let files = |b: &str, version: &str, needs: &str| {
        let root = format!(
            "[package]\nname = 'app'\nversion.workspace = true\nedition = '2021'\n[workspace]\nexclude = ['fuzz']\n\
             [workspace.package]\nversion = '{version}'\n[workspace.dependencies]\nb = '{b}'\ncore1 = {{ path = 'core' }}\n\
             [dependencies]\nb.workspace = true\n{needs}"
        );
        let core = "[package]\nname = 'core1'\nversion = '0.1.0'\nedition = '2021'\n";
        let fuzz = "[package]\nname = 'fuzz'\nversion = '0.1.0'\nedition = '2021'\n[workspace]\n[dependencies]\napp = { path = '..' }\n";
        Files::from([("Cargo.toml", root), ("core/Cargo.toml", core.into()), ("fuzz/Cargo.toml", fuzz.into())])
    };
    let base = files("1", "0.1.0", "");
    let lock = locked_in(&world, &at, "fuzz", &base);
    let more = files("1", "0.1.0", "core1.workspace = true\n");
    let updated = locked_in(&world, &at, "fuzz", &more);
    for (what, new, lock_now, ok) in [
        ("the same", &base, &lock, true),
        ("a dependency, and the lockfile with it", &more, &updated, true),
        ("a dependency", &more, &lock, false),
        ("another version", &files("3", "0.1.0", ""), &lock, false),
        ("its own version", &files("1", "0.2.0", ""), &lock, false),
    ] {
        let (taken, unsure, said) = fits_in(&world, &at, "fuzz", &base, new, [&lock, lock_now]);
        assert_eq!((taken, unsure.is_empty()), (ok, ok), "{what}: {said}{unsure:?}\n{lock_now}");
    }
}

#[test]
fn a_patch_in_the_configuration_counts_as_one_in_the_manifest() {
    let mut random = Random(95);
    let world = World::new(Path::new(env!("CARGO_TARGET_TMPDIR")).join("cargo-configured"), &mut random);
    let at = world.root.join("ws");
    let package = |name: &str, version: &str| format!("[package]\nname = '{name}'\nversion = '{version}'\nedition = '2021'\n");
    let vendored = |version: &str, more: &str| {
        let optional = "nothing = { path = '../nothing', optional = true }";
        package("b", version) + &format!("[dependencies]\n{optional}\n[features]\nx = ['nothing']\n{more}")
    };
    let patch = |to: &str| format!("[patch.crates-io]\nb = {{ path = '{to}' }}\n");
    // The workspace is in a folder, so that a configuration above it counts too.
    let files = |b: &str, configs: &[(&'static str, String)]| {
        let root = package("app", "0.1.0") + &format!("[workspace]\nmembers = ['one']\n[dependencies]\nb = '{b}'\n");
        let mut files = Files::from([
            ("sub/Cargo.toml", root),
            ("sub/one/Cargo.toml", package("one", "0.1.0")),
            ("vendor/one/Cargo.toml", vendored("1.0.0", "")),
            ("vendor/two/Cargo.toml", vendored("1.0.1", "")),
            ("vendor/nothing/Cargo.toml", package("nothing", "0.1.0")),
        ]);
        files.extend(configs.iter().cloned());
        files
    };
    let edited = |files: &Files, path: &'static str, more: &str| {
        let mut files = files.clone();
        *files.get_mut(path).unwrap() += more;
        files
    };
    let (top, beside) = (".cargo/config.toml", "sub/.cargo/config.toml");
    let plain = files("1", &[]);
    let one = files("1", &[(top, patch("vendor/one"))]);
    let two = files("1", &[(top, patch("vendor/two"))]);
    let nearer = files("1", &[(top, patch("vendor/two")), (beside, patch("../vendor/one"))]);
    let mut both = one.clone();
    *both.get_mut("sub/Cargo.toml").unwrap() += &patch("../vendor/two");
    let mut written = plain.clone();
    *written.get_mut("sub/Cargo.toml").unwrap() += &patch("../vendor/one");
    let member = edited(&one, "sub/one/Cargo.toml", "[dependencies]\nb = '1'\n");
    // A patch that nothing uses is in the lockfile too.
    let unused = files("3", &[(top, patch("vendor/one"))]);

    // What it was, what it is, whether the lockfile was updated with it, and whether it fits.
    for (what, old, new, updated, ok) in [
        ("the same", &one, &one, false, true),
        ("another requirement", &one, &files("1.0.0", &[(top, patch("vendor/one"))]), false, true),
        ("one that it isn't", &one, &files("3", &[(top, patch("vendor/one"))]), false, false),
        ("a member that asks for it", &one, &member, true, true),
        ("a member that asks for it alone", &one, &member, false, false),
        ("a feature", &one, &edited(&one, "vendor/one/Cargo.toml", "default = ['x']\n"), false, false),
        ("another setting", &one, &edited(&one, top, "[term]\nquiet = false\n"), false, true),
        ("a new patch", &plain, &one, false, false),
        ("a new patch, and the lockfile with it", &plain, &one, true, true),
        ("no patch", &one, &plain, false, false),
        ("no patch, and the lockfile with it", &one, &plain, true, true),
        ("another version", &one, &two, false, false),
        ("the nearer one", &one, &nearer, false, true),
        ("the farther one", &nearer, &two, false, false),
        ("one in the manifest that doesn't count", &one, &both, false, true),
        ("one in the manifest that now counts", &both, &edited(&plain, "sub/Cargo.toml", &patch("../vendor/two")), false, false),
        ("from the manifest", &written, &one, false, true),
        ("unused", &plain, &unused, true, true),
        ("unused before", &unused, &files("=3.0.0", &[(top, patch("vendor/one"))]), false, true),
    ] {
        let lock = locked_in(&world, &at, "sub", old);
        let now = if updated { locked_in(&world, &at, "sub", new) } else { lock.clone() };
        let (taken, unsure, said) = fits_in(&world, &at, "sub", old, new, [&lock, &now]);
        assert_eq!((taken, unsure.is_empty()), (ok, ok), "{what}: {said}{unsure:?}\n{now}");
    }
}
