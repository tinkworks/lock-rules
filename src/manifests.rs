//! Whether the manifests are the same on both sides of a change.
//!
//! **They are the same only if that is proven. Whatever can't be read, listed or followed is a change.**
//!
//! The proof: every `Cargo.toml`, `.cargo/config.toml` and `.cargo/config` of the repository has the same path and the same
//! blob id on both sides, and nothing else in it leads cargo to a manifest. So these prove nothing, even if they didn't
//! change:
//!
//! - a submodule, whose files git doesn't list;
//! - a symlink that is one of these files or may lead to one: any but those to another file, or to a folder without a manifest;
//! - a configuration that may `include` a file of another name;
//! - a path that isn't UTF-8, a folder or file that can't be read, a file that is missing from the disk, and any error of git.
//!
//! git only lists trees and names contents here, for the whole repository and without the caller's `GIT_*` variables. `git
//! diff` would answer by the user's settings: `diff.relative`, pathspec variables, attributes, what the index assumes.
//!
//! On the disk every file counts, also one that git ignores, as cargo reads it all the same. Only a folder that is marked as a
//! cache, such as cargo's `target`, is left out, but never a `.cargo` folder, the current folder or one above it, or a
//! `CARGO_HOME`: cargo reads its configuration there whatever marks it. A file's mode doesn't count: cargo reads the same bytes.
//!
//! The same lists give the texts of cargo's configuration on both sides, for [`lock_rules::cargo_config`]: every
//! `.cargo/config.toml` and `.cargo/config`, and the `config.toml` and `config` of a `CARGO_HOME` inside the repository. And they
//! give the texts of each `Cargo.toml` that differs, for [`lock_rules::cargo_manifests`], with those of the configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, anyhow, bail, ensure};
use lock_rules::needs_every_manifest;

/// How a `CACHEDIR.TAG` starts. cargo writes one into the folder it builds in.
const CACHE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// What a configuration with an `include` holds: the key, or an escape that can spell it.
const INCLUDES: &[&str] = &["include", "\\u", "\\U", "\\x"];

/// Where cargo reads its configuration besides `.cargo` folders, and where a cache mark doesn't hide it. Paths start at the
/// repository's root, without a `/` at the end.
#[derive(Default, Clone)]
struct Names {
    /// A `CARGO_HOME` inside the repository.
    home: Option<String>,
    /// The current folder, on the disk.
    here: Option<String>,
}

impl Names {
    /// Whether cargo reads a file with this path as its configuration.
    fn config(&self, path: &str) -> bool {
        let (folder, _) = path.rsplit_once('/').unwrap_or(("", path));
        let home = self.home.as_deref() == Some(folder) && (is(path, "config.toml") || is(path, "config"));
        home || is_manifest(path) && !is(path, "Cargo.toml")
    }

    fn manifest(&self, path: &str) -> bool {
        is_manifest(path) || self.config(path)
    }

    /// Whether a folder is one that cargo reads a configuration in, or on the way to one, whatever marks it as a cache.
    fn kept(&self, folder: &str) -> bool {
        let within = |to: &String| to == folder || to.strip_prefix(folder).is_some_and(|rest| rest.starts_with('/'));
        is(folder, ".cargo") || self.home.iter().chain(&self.here).any(within)
    }
}

/// cargo's configuration on both sides, as paths and texts.
#[derive(Default)]
pub(crate) struct Configs {
    pub(crate) old: Vec<(String, String)>,
    pub(crate) new: Vec<(String, String)>,
    /// What can't be judged, as lines that say why.
    pub(crate) unread: Vec<String>,
    /// The folder of a `CARGO_HOME` inside the repository.
    pub(crate) home: Option<String>,
}

/// The `Cargo.toml` files that differ, and those beside the lockfiles, as paths and texts, or all of them if the others matter
/// too ([`needs_every_manifest`]), with cargo's configuration. Empty if none of all these differs.
#[derive(Default)]
pub(crate) struct Changed {
    pub(crate) old: Vec<(String, String)>,
    pub(crate) new: Vec<(String, String)>,
    /// What can't be judged, as lines that say why.
    pub(crate) unread: Vec<String>,
    /// The folder of a `CARGO_HOME` inside the repository.
    pub(crate) home: Option<String>,
}

/// Whether the manifests are proven to be the same, or why that can't be proven, and on both sides cargo's configuration and
/// the manifests that differ.
pub(crate) struct Found {
    pub(crate) same: anyhow::Result<bool>,
    pub(crate) configs: anyhow::Result<Configs>,
    pub(crate) changed: anyhow::Result<Changed>,
}

/// The files of one side. Paths start at the repository's root and have `/` between their parts.
#[derive(Default)]
struct Side {
    names: Names,
    /// The repository's folder, for the files on the disk.
    root: Option<PathBuf>,
    /// Why the manifests can't be proven the same, for this side alone.
    doubts: Vec<String>,
    /// Each with its blob id.
    manifests: BTreeMap<String, String>,
    /// Each with where it leads, as written.
    links: Vec<(String, String)>,
    others: BTreeSet<String>,
}

/// Whether the manifests are proven to be the same at `start` and at `head`, or on the disk without one, and cargo's
/// configuration on both. `home` is `CARGO_HOME`, which counts if it is inside the repository. `folders` are those of the
/// lockfiles.
pub(crate) fn compare(start: &str, head: Option<&str>, home: Option<&Path>, folders: &[String]) -> Found {
    match sides(start, head, home) {
        Ok((old, new)) => Found { same: same(&old, &new), configs: configs(&old, &new), changed: changed(&old, &new, folders) },
        Err(e) => Found { configs: Err(anyhow!("{e:#}")), changed: Err(anyhow!("{e:#}")), same: Err(e) },
    }
}

fn sides(start: &str, head: Option<&str>, home: Option<&Path>) -> anyhow::Result<(Side, Side)> {
    let mut names = Names::default();
    let mut root = None;
    if head.is_none() || home.is_some() {
        let out =
            String::from_utf8(git(&["rev-parse", "--show-toplevel", "--show-prefix"], "")?).context("the repository's path isn't UTF-8")?;
        let mut lines = out.lines();
        let (top, prefix) = (lines.next().context("git rev-parse printed nothing")?, lines.next().unwrap_or_default());
        names.here = head.is_none().then(|| prefix.trim_end_matches('/').to_owned());
        names.home = home.and_then(|home| inside(Path::new(top), home));
        root = Some(PathBuf::from(top));
    }
    // Side by side, since starting git is most of the time.
    let (old, new) = std::thread::scope(|scope| {
        let new = scope.spawn(|| match head {
            Some(head) => tree(head, &names),
            None => disk(root.as_deref().unwrap_or(Path::new(".")), &names),
        });
        (tree(start, &names), new.join())
    });
    Ok((old?, new.map_err(|_| anyhow!("reading the new side stopped"))??))
}

/// A folder's path from the repository's root, if it is inside it.
fn inside(root: &Path, folder: &Path) -> Option<String> {
    let (root, folder) = (root.canonicalize().ok()?, folder.canonicalize().ok()?);
    Some(folder.strip_prefix(root).ok()?.to_str()?.to_owned())
}

/// Whether the manifests are proven to be the same on both sides. An error says why that can't be proven.
fn same(old: &Side, new: &Side) -> anyhow::Result<bool> {
    if let Some(doubt) = old.doubts.iter().chain(&new.doubts).next() {
        bail!("{doubt}");
    }
    if old.manifests != new.manifests {
        return Ok(false);
    }
    for side in [old, new] {
        if let Some((path, to)) = side.links.iter().find(|(path, to)| side.may_lead(path, to)) {
            bail!("{path} is a link to {to}");
        }
    }
    let (paths, ids): (Vec<&String>, Vec<&str>) =
        old.manifests.iter().filter(|(path, _)| !is(path, "Cargo.toml")).map(|(path, id)| (path, id.as_str())).unzip();
    for (path, text) in paths.iter().zip(contents(&ids)?) {
        ensure!(!INCLUDES.iter().any(|key| text.contains(key)), "{path} may include another file");
    }
    Ok(true)
}

/// cargo's configuration on both sides. A configuration behind a link on the new side can't be judged.
fn configs(old: &Side, new: &Side) -> anyhow::Result<Configs> {
    let mut found = Configs { old: old.configs()?, new: new.configs()?, unread: Vec::new(), home: new.names.home.clone() };
    for (path, to) in &new.links {
        if new.names.config(path) || is(path, ".cargo") || new.names.home.as_ref() == Some(path) {
            found.unread.push(format!("can't tell: {path} is a link to {to}, and cargo reads its configuration through it"));
        }
    }
    Ok(found)
}

/// The path and text of each file, borrowed.
pub(crate) fn borrowed(files: &[(String, String)]) -> Vec<(&str, &str)> {
    files.iter().map(|(path, text)| (path.as_str(), text.as_str())).collect()
}

/// The manifests that differ, read on both sides, with those beside the lockfiles and cargo's configuration, whose `[patch]`
/// counts as the manifest's does.
fn changed(old: &Side, new: &Side, folders: &[String]) -> anyhow::Result<Changed> {
    let differs = |path: &str| old.manifests.get(path) != new.manifests.get(path);
    let beside = |path: &str| folders.iter().any(|folder| path.rsplit_once('/').map_or("", |(at, _)| at) == folder);
    let config = |path: &str| new.names.config(path);
    let mut found = Changed { home: new.names.home.clone(), ..Changed::default() };
    for (path, to) in new.links.iter().filter(|link| is(&link.0, "Cargo.toml") && !old.links.contains(link)) {
        found.unread.push(format!("can't tell: {path} is a link to {to}, and the manifest behind it isn't looked at here"));
    }
    if old.manifests != new.manifests {
        let wanted = |path: &str| config(path) || beside(path) || differs(path);
        (found.old, found.new) = (old.texts(wanted)?, new.texts(wanted)?);
        let every = |folder: &String| needs_every_manifest(&borrowed(&found.old), &borrowed(&found.new), folder, found.home.as_deref());
        if folders.iter().any(every) {
            (found.old, found.new) = (old.texts(|_| true)?, new.texts(|_| true)?);
        }
    }
    Ok(found)
}

impl Side {
    /// The path and text of each configuration.
    fn configs(&self) -> anyhow::Result<Vec<(String, String)>> {
        self.texts(|path| self.names.config(path))
    }

    /// The path and text of each manifest or configuration that is wanted.
    fn texts(&self, wanted: impl Fn(&str) -> bool) -> anyhow::Result<Vec<(String, String)>> {
        let (paths, ids): (Vec<&String>, Vec<&str>) =
            self.manifests.iter().filter(|(path, _)| wanted(path)).map(|(path, id)| (path, id.as_str())).unzip();
        let texts = match &self.root {
            Some(root) => {
                paths.iter().map(|path| std::fs::read_to_string(root.join(path)).with_context(|| format!("read {path}"))).collect()
            }
            None => contents(&ids),
        };
        Ok(paths.into_iter().cloned().zip(texts?).collect())
    }

    /// Whether cargo may find a manifest behind a link.
    fn may_lead(&self, path: &str, to: &str) -> bool {
        if self.names.manifest(path) || is(path, ".cargo") || to.starts_with('/') {
            return true;
        }
        let mut at: Vec<&str> = path.split('/').collect();
        at.pop();
        let mut down = false;
        for part in to.split('/').filter(|part| !matches!(*part, "" | ".")) {
            if part != ".." {
                at.push(part);
                down = true;
            } else if down || at.pop().is_none() {
                // Out of the repository, or back out of a folder that can itself be a link.
                return true;
            }
        }
        let place = at.join("/");
        if self.others.contains(&place) {
            return false;
        }
        let folder = if place.is_empty() { place } else { place + "/" };
        let from = (Bound::Included(folder.as_str()), Bound::Unbounded);
        let holds = |first: Option<&String>| first.is_some_and(|path| path.starts_with(&folder));
        // One that holds nothing isn't there, is a link itself, or wasn't listed.
        holds(self.manifests.range::<str, _>(from).next().map(|(path, _)| path)) || !holds(self.others.range::<str, _>(from).next())
    }
}

/// Whether a path ends in this name. Some disks don't tell capital letters from small ones, and cargo then finds either.
fn is(path: &str, name: &str) -> bool {
    path.rsplit('/').next().is_some_and(|last| last.eq_ignore_ascii_case(name))
}

/// Whether cargo reads a file with this path as a manifest or as a configuration, which can patch one in.
fn is_manifest(path: &str) -> bool {
    let config = is(path, "config.toml") || is(path, "config");
    is(path, "Cargo.toml") || config && path.rsplit_once('/').is_some_and(|(folder, _)| is(folder, ".cargo"))
}

/// The files of a commit.
fn tree(commit: &str, names: &Names) -> anyhow::Result<Side> {
    let list = git(&["ls-tree", "-r", "-z", "--full-tree", commit], "")?;
    let (mut side, mut links) = (Side { names: names.clone(), ..Side::default() }, Vec::new());
    for entry in list.split(|&b| b == 0).filter(|entry| !entry.is_empty()) {
        let entry = std::str::from_utf8(entry).context("a path isn't UTF-8")?;
        let (what, path) = entry.split_once('\t').with_context(|| format!("git ls-tree printed {entry:?}"))?;
        let [mode, kind, id] = what.split(' ').collect::<Vec<_>>()[..] else { bail!("git ls-tree printed {entry:?}") };
        match (mode, kind) {
            ("120000", "blob") => links.push((path, id)),
            (_, "blob") if names.manifest(path) => drop(side.manifests.insert(path.into(), id.into())),
            (_, "blob") => drop(side.others.insert(path.into())),
            // cargo doesn't read the configuration in one unless it runs there, and then that is the repository.
            (_, "commit") => side.doubts.push(format!("{path} is a submodule")),
            _ => bail!("git ls-tree printed {entry:?}"),
        }
    }
    let ids: Vec<&str> = links.iter().map(|(_, id)| *id).collect();
    side.links = links.iter().map(|(path, _)| (*path).to_owned()).zip(contents(&ids)?).collect();
    Ok(side)
}

/// The files on the disk, in the whole repository at `root`.
fn disk(root: &Path, names: &Names) -> anyhow::Result<Side> {
    let mut side = Side { names: names.clone(), root: Some(root.to_owned()), ..Side::default() };
    let mut manifests = Vec::new();
    let mut folders = vec![String::new()];
    while let Some(folder) = folders.pop() {
        let unread = || format!("read the folder {:?}", if folder.is_empty() { "." } else { &folder });
        for entry in std::fs::read_dir(root.join(&folder)).with_context(unread)? {
            let entry = entry.with_context(unread)?;
            let name = entry.file_name().into_string().map_err(|name| anyhow!("{folder}{} isn't UTF-8", name.display()))?;
            if folder.is_empty() && name == ".git" {
                continue;
            }
            let (path, at) = (format!("{folder}{name}"), entry.path());
            let kind = entry.file_type().with_context(|| format!("read {path}"))?;
            if kind.is_dir() {
                if names.kept(&path) || !is_cache(&at) {
                    folders.push(path + "/");
                }
            } else if kind.is_symlink() {
                let read = names.manifest(&path) || is(&path, ".cargo");
                if !read && at.is_file() {
                    // Also if that file is outside the repository: cargo reads none by this name.
                    side.others.insert(path);
                } else if read || !is_cache(&at) {
                    let to = std::fs::read_link(&at).with_context(|| format!("read the link {path}"))?;
                    let to = to
                        .into_os_string()
                        .into_string()
                        .map_err(|to| anyhow!("{path} is a link to {}, which isn't UTF-8", to.display()))?;
                    side.links.push((path, to));
                }
            } else if names.manifest(&path) {
                // git is given one path per line. It would wait for ever on a pipe.
                ensure!(kind.is_file() && !path.contains(['\n', '\r']), "{path:?} isn't a file git can be asked for");
                manifests.push(path);
            } else {
                side.others.insert(path);
            }
        }
    }
    // From the root's own path: git takes these from the current folder, and one with a quote in front as quoted.
    let paths: Vec<String> = manifests.iter().map(|path| root.join(path).display().to_string() + "\n").collect();
    ensure!(!root.display().to_string().contains(['\n', '\r']), "{} isn't a path git can be asked for", root.display());
    let ids = String::from_utf8(git(&["hash-object", "--no-filters", "--stdin-paths"], &paths.concat())?)?;
    let ids: Vec<&str> = ids.lines().collect();
    ensure!(ids.len() == manifests.len(), "git hash-object named {} of {} files", ids.len(), manifests.len());
    side.manifests = manifests.into_iter().zip(ids.into_iter().map(str::to_owned)).collect();
    Ok(side)
}

/// Whether a folder, or the one a link leads to, is marked as a cache.
fn is_cache(folder: &Path) -> bool {
    let tag = folder.join("CACHEDIR.TAG");
    // Most have none, and reading a pipe would wait for ever.
    tag.is_file() && std::fs::read(tag).is_ok_and(|text| text.starts_with(CACHE))
}

/// The text of each blob.
fn contents(ids: &[&str]) -> anyhow::Result<Vec<String>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let out = git(&["cat-file", "--batch"], &(ids.join("\n") + "\n"))?;
    let (mut rest, mut found) = (&out[..], Vec::new());
    for id in ids {
        let odd = || format!("git has no file {id}");
        let end = rest.iter().position(|&b| b == b'\n').with_context(odd)?;
        let size = std::str::from_utf8(&rest[..end])?.strip_prefix(&format!("{id} blob ")).with_context(odd)?.parse::<usize>()?;
        rest = &rest[end + 1..];
        let text = rest.get(..size).with_context(odd)?;
        found.push(String::from_utf8(text.to_vec()).with_context(|| format!("{id} isn't UTF-8"))?);
        rest = rest.get(size + 1..).with_context(odd)?;
    }
    Ok(found)
}

/// What git prints when it is given `input`, whatever the caller's environment says: a hook or a user can set another index,
/// folder, configuration or way to read paths, and a replaced object isn't the one that was committed.
fn git(args: &[&str], input: &str) -> anyhow::Result<Vec<u8>> {
    let mut git = Command::new("git");
    for (name, _) in std::env::vars_os().filter(|(name, _)| name.to_string_lossy().starts_with("GIT_")) {
        git.env_remove(name);
    }
    git.args(args).env("GIT_NO_REPLACE_OBJECTS", "1");
    let mut git = git.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().context("start git")?;
    let mut stdin = git.stdin.take().context("git has no input")?;
    // Beside reading, since git answers before it has read everything. If it stops early, its exit code says so.
    let out = std::thread::scope(|scope| {
        scope.spawn(move || drop(stdin.write_all(input.as_bytes())));
        git.wait_with_output()
    })?;
    ensure!(out.status.success(), "git {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim());
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_is_known_by_its_path() {
        for path in ["Cargo.toml", "a/Cargo.toml", "a/cargo.TOML", ".cargo/config", "a/.cargo/config.toml"] {
            assert!(is_manifest(path), "{path}");
        }
        for path in ["Cargo.lock", "a/xCargo.toml", "Cargo.toml/a", "config.toml", "a/config", ".cargo/audit.toml", "x.cargo/config"] {
            assert!(!is_manifest(path), "{path}");
        }
    }

    #[test]
    fn only_a_link_that_surely_leads_to_no_manifest_is_harmless() {
        let others = ["README.md", "docs/a", "docs/b/c", "app-x/a"].map(str::to_owned).into();
        let manifests = [("app/Cargo.toml".to_owned(), String::new())].into();
        let side = Side { manifests, others, ..Side::default() };
        for (path, to) in [("x", "README.md"), ("x", "./docs"), ("app/x", "../docs/b/"), ("docs/b/x", "../../README.md"), ("x", "app-x")] {
            assert!(!side.may_lead(path, to), "{path} -> {to}");
        }
        for (path, to) in [
            ("x", "app"),
            ("x", "app/"),
            ("x", "app/Cargo.toml"),
            ("docs/x", ".."),
            ("x", ".."),
            ("x", "/docs"),
            ("x", "docs/../docs"),
            ("x", "nowhere"),
            ("x", "doc"),
            ("x/Cargo.toml", "../README.md"),
            (".cargo", "docs"),
            (".cargo/config", "../README.md"),
        ] {
            assert!(side.may_lead(path, to), "{path} -> {to}");
        }
    }
}
