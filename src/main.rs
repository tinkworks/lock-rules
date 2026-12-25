//! Shows what a change did to Cargo.lock, and fails on the parts that need a person.

mod manifests;

use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode, Output, Stdio};
use std::thread::JoinHandle;

use anyhow::{Context, anyhow, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use lock_rules::{Denied, Deny, Kind, Lock, Manifests, cargo_config, cargo_manifests, compare, deny, stale};

#[derive(Parser)]
#[command(
    name = "lock-rules",
    version,
    args_conflicts_with_subcommands = true,
    about,
    after_help = "Fails when a package's checksum changes without its version, when a crate gains another \
                  version, and when a package comes from a source the old lockfile didn't use, or from a \
                  local path instead of a registry or git.\n\n\
                  Exit codes: 0 nothing needs a person, 1 something does, 2 can't compare or can't tell."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Sub>,
    /// The commit to compare with, at its merge base with the new side: what it gained since doesn't count.
    #[arg(long, default_value = "HEAD")]
    base: String,
    /// The commit to check; the file on disk if not given.
    #[arg(long)]
    head: Option<String>,
    /// The lockfile, relative to the current directory (repeatable: each is checked, whatever the others show).
    #[arg(long, default_value = "Cargo.lock")]
    lock: Vec<PathBuf>,
    /// A cargo-deny configuration, relative to the current directory: report what the change does that its bans, skips and
    /// sources forbid, or that only cargo-deny can tell. Another version and a new source are then warnings, since it decides
    /// about them.
    #[arg(long, value_name = "PATH")]
    deny_toml: Option<PathBuf>,
    /// Accept another version of this crate (repeatable).
    #[arg(long, value_name = "CRATE")]
    allow_duplicate: Vec<String>,
    /// Report this kind of finding as a warning, which doesn't fail (repeatable).
    #[arg(long, value_name = "KIND")]
    warn: Vec<Warn>,
    /// Print findings, and the reason for exit 2, as GitHub workflow commands, which show on the pull request.
    #[arg(long)]
    github: bool,
}

/// A finding that can be reported without failing.
#[derive(Clone, Copy, ValueEnum)]
enum Warn {
    /// A crate that is now locked in more versions.
    Duplicate,
    /// A package from a source the old lockfile didn't use, or from a local path instead of a registry or git.
    Source,
}

impl From<Warn> for Kind {
    fn from(warn: Warn) -> Self {
        match warn {
            Warn::Duplicate => Self::Duplicate,
            Warn::Source => Self::Source,
        }
    }
}

#[derive(Subcommand)]
enum Sub {
    /// Where a second workspace's lockfile is out of step with the first.
    Stale {
        /// The second workspace's lockfile, which should follow the first.
        #[arg(long)]
        lock: PathBuf,
        /// The first workspace's lockfile.
        #[arg(long)]
        with: PathBuf,
        /// Print findings, and the reason for exit 2, as GitHub workflow commands.
        #[arg(long)]
        github: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err(e) => {
            complain(&e, cli.github || matches!(cli.command, Some(Sub::Stale { github: true, .. })));
            ExitCode::from(2)
        }
    }
}

/// Says why it can't compare.
fn complain(why: &anyhow::Error, github: bool) {
    let reason = harmless(&format!("{why:#}"));
    if github {
        eprintln!("::error title=lock-rules::{}", escape(&reason, false));
    } else {
        eprintln!("lock-rules: {reason}");
    }
}

fn run(cli: &Cli) -> anyhow::Result<ExitCode> {
    match &cli.command {
        Some(Sub::Stale { lock, with, github }) => check_stale(lock, with, *github),
        None => check_change(cli),
    }
}

fn check_stale(lock: &Path, with: &Path, github: bool) -> anyhow::Result<ExitCode> {
    let read = |path: &Path| -> anyhow::Result<Lock> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Lock::parse(&text).with_context(|| format!("{}", path.display()))
    };
    let (here, there) = (read(lock)?, read(with)?);
    ensure!(lock.canonicalize()? != with.canonicalize()?, "--lock and --with are the same file, {}", lock.display());
    let found = stale(&here, &there, &with.display().to_string()).with_context(|| format!("{} and {}", lock.display(), with.display()))?;
    for problem in &found.problems {
        println!("{}", finding(Level::Problem, problem, github.then_some(lock)));
    }
    eprintln!("lock-rules: {} shared crate(s), {} problem(s)", found.shared, found.problems.len());
    Ok(if found.problems.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// What `--deny-toml` judges by.
struct Policies {
    /// The configuration at the base, if it was there.
    before: Option<Deny>,
    now: Deny,
    /// Whether a manifest changed.
    manifests: Manifests,
    /// cargo's own configuration on both sides, or a line that says why it can't be judged.
    configs: Result<manifests::Configs, String>,
    /// The manifests that differ, or such a line.
    changed: Result<manifests::Changed, String>,
}

fn check_change(cli: &Cli) -> anyhow::Result<ExitCode> {
    // Started first, so that it's ready when the merge base is known: most of git's time here is starting.
    let mut files = Command::new("git");
    files.args(["cat-file", "--batch"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let files = files.spawn().context("start git")?;
    let (start, head, prefix) = merge_base(&cli.base, cli.head.as_deref())?;
    let sides = if cli.head.is_some() { vec![&start, &head] } else { vec![&start] };
    // Beside the other one, like everything git is asked here.
    let manifests = cli.deny_toml.as_ref().map(|_| {
        let (start, head) = (start.clone(), cli.head.as_ref().map(|_| head.clone()));
        let home = std::env::var_os("CARGO_HOME").map(PathBuf::from);
        let folders: Vec<String> = cli.lock.iter().filter_map(|lock| workspace(&prefix, lock)).collect();
        std::thread::spawn(move || manifests::compare(&start, head.as_deref(), home.as_deref(), &folders))
    });
    let paths: Vec<&PathBuf> = cli.deny_toml.iter().chain(&cli.lock).collect();
    let files = said_about(files, &sides, &paths)?;
    let mut files = &files[..];
    let mut worst = 0;
    let policies = match (&cli.deny_toml, manifests) {
        (Some(path), Some(manifests)) => Some(policies(cli, path, &mut files, &start, &head, manifests)?),
        _ => None,
    };
    if let Some(Policies { now, .. }) = &policies {
        eprintln!("lock-rules: left to cargo-deny: {}", now.left().join(", "));
    }
    for lock in &cli.lock {
        // Both are taken before either is judged, so that the next lockfile starts at its own.
        let old = next_file(&mut files, &start, lock).and_then(|text| there(text, &start, lock));
        let new = new_side(cli, &mut files, &head, lock);
        let old = old.and_then(|text| Ok(Lock::parse(&text)?));
        let old = old.with_context(|| format!("{} at {start}, the merge base with {}", lock.display(), cli.base));
        let new = new.and_then(|text| Lock::parse(&text).with_context(|| format!("{}", lock.display())));
        worst = worst.max(match judge(cli, lock, old, new, policies.as_ref(), &prefix) {
            Ok(code) => code,
            Err(e) => {
                complain(&e, cli.github);
                2
            }
        });
    }
    Ok(ExitCode::from(worst))
}

/// A file on the new side: from the commit, or from the disk without one.
fn new_side(cli: &Cli, files: &mut &[u8], head: &str, path: &Path) -> anyhow::Result<String> {
    match &cli.head {
        Some(_) => next_file(files, head, path).and_then(|text| there(text, head, path)),
        None => std::fs::read_to_string(path).with_context(|| format!("read {}", path.display())),
    }
}

/// The path and text of each file, borrowed.
fn texts(files: &[(String, String)]) -> Vec<(&str, &str)> {
    files.iter().map(|(path, text)| (path.as_str(), text.as_str())).collect()
}

/// Both configurations, and what the manifests and cargo's configuration say. Manifests that aren't proven to be the same count
/// as changed.
fn policies(
    cli: &Cli,
    path: &Path,
    files: &mut &[u8],
    start: &str,
    head: &str,
    manifests: JoinHandle<manifests::Found>,
) -> anyhow::Result<Policies> {
    let stopped = || anyhow!("it stopped");
    let found = manifests.join();
    let found = found.unwrap_or_else(|_| manifests::Found { same: Err(stopped()), configs: Err(stopped()), changed: Err(stopped()) });
    let manifests = match found.same {
        Ok(true) => Manifests::Same,
        Ok(false) => Manifests::Changed,
        Err(e) => {
            eprintln!("lock-rules: can't prove that the manifests are the same: {}", harmless(&format!("{e:#}")));
            Manifests::Changed
        }
    };
    let old = next_file(files, start, path)?;
    let new = new_side(cli, files, head, path)?;
    let old = old.map(|text| Deny::parse(&text)).transpose();
    let old = old.with_context(|| format!("{} at {start}, the merge base with {}", path.display(), cli.base))?;
    let now = Deny::parse(&new).with_context(|| format!("{}", path.display()))?;
    let unsure = |what: &str, e: anyhow::Error| format!("can't tell what the change does to {what}: {}", harmless(&format!("{e:#}")));
    let configs = found.configs.map_err(|e| unsure("cargo's configuration", e));
    let changed = found.changed.map_err(|e| unsure("the manifests", e));
    Ok(Policies { before: old, now, manifests, configs, changed })
}

/// What the change to cargo's own configuration does to the workspace of a lockfile. `prefix` is the current folder's path
/// from the repository's root.
fn configured(configs: &Result<manifests::Configs, String>, now: &Deny, prefix: &str, lock: &Path) -> anyhow::Result<Denied> {
    let mut found = Denied::default();
    let configs = match configs {
        Ok(configs) => configs,
        Err(line) => {
            found.unsure.push(line.clone());
            return Ok(found);
        }
    };
    let Some(folder) = workspace(prefix, lock) else {
        found.unsure.push("can't tell which of cargo's configurations it reads: its path doesn't lead from the current folder to a folder of the repository".into());
        return Ok(found);
    };
    let home = configs.home.as_deref();
    found = cargo_config(&texts(&configs.old), &texts(&configs.new), &folder, home, now).context("cargo's configuration")?;
    found.unsure.extend(configs.unread.iter().map(|line| harmless(line)));
    Ok(found)
}

/// Whether a lockfile still fits the manifests that the change touches.
fn fitting(changed: &Result<manifests::Changed, String>, prefix: &str, lock: &Path, old: &Lock, new: &Lock) -> anyhow::Result<Denied> {
    let mut found = Denied::default();
    match changed {
        Err(line) => found.unsure.push(line.clone()),
        // Without a folder in the repository, `configured` says that it can't tell.
        Ok(changed) => {
            if let Some(folder) = workspace(prefix, lock).filter(|_| !(changed.old.is_empty() && changed.new.is_empty())) {
                found = cargo_manifests(&texts(&changed.old), &texts(&changed.new), &folder, old, new).context("the manifests")?;
            }
            found.unsure.extend(changed.unread.iter().map(|line| harmless(line)));
        }
    }
    Ok(found)
}

/// The folder of a lockfile from the repository's root, if it is a relative path inside it. `prefix` is the current folder's.
fn workspace(prefix: &str, lock: &Path) -> Option<String> {
    let mut parts: Vec<&str> = prefix.split('/').filter(|part| !part.is_empty()).collect();
    for part in lock.parent()?.components() {
        match part {
            Component::Normal(name) => parts.push(name.to_str()?),
            Component::CurDir => {}
            Component::ParentDir => drop(parts.pop()?),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

/// Prints what changed in one lockfile, and gives its exit code.
fn judge(
    cli: &Cli,
    lock: &Path,
    old: anyhow::Result<Lock>,
    new: anyhow::Result<Lock>,
    policies: Option<&Policies>,
    prefix: &str,
) -> anyhow::Result<u8> {
    let (new, old) = (new?, old?);
    let mut warn: Vec<Kind> = cli.warn.iter().map(|&kind| kind.into()).collect();
    let mut denied = Denied::default();
    if let Some(Policies { before, now, manifests, configs, changed }) = policies {
        // These two are the configuration's to judge, by its own exceptions.
        warn.extend([Kind::Duplicate, Kind::Source]);
        denied = deny(&old, before.as_ref(), &new, now, *manifests).with_context(|| format!("{}", lock.display()))?;
        let mut configured = configured(configs, now, prefix, lock)?;
        denied.problems.append(&mut configured.problems);
        denied.warnings.append(&mut configured.warnings);
        denied.unsure.append(&mut configured.unsure);
        denied.unsure.append(&mut fitting(changed, prefix, lock, &old, &new)?.unsure);
    }
    let mut report = compare(&old, &new, &cli.allow_duplicate, &warn).with_context(|| format!("{}", lock.display()))?;
    report.warnings.append(&mut denied.warnings);
    report.problems.append(&mut denied.problems);
    let several = cli.lock.len() > 1;
    let nothing = [&report.changes, &report.warnings, &report.problems, &denied.unsure].iter().all(|lines| lines.is_empty());
    if several && !nothing {
        println!("{}:", harmless(&lock.display().to_string()));
    }
    for line in &report.changes {
        println!("{line}");
    }
    for (level, found) in [(Level::Warning, &report.warnings), (Level::Problem, &report.problems), (Level::Problem, &denied.unsure)] {
        for text in found {
            println!("{}", finding(level, text, cli.github.then_some(lock)));
        }
    }
    let name = if several { format!("{}: ", harmless(&lock.display().to_string())) } else { String::new() };
    let warnings = if report.warnings.is_empty() { String::new() } else { format!(", {} warning(s)", report.warnings.len()) };
    let unsure = if denied.unsure.is_empty() { String::new() } else { format!(", {} it can't tell", denied.unsure.len()) };
    eprintln!("lock-rules: {name}{} change(s), {} problem(s){warnings}{unsure}", report.changes.len(), report.problems.len());
    Ok(if denied.unsure.is_empty() { u8::from(!report.problems.is_empty()) } else { 2 })
}

#[derive(Clone, Copy)]
enum Level {
    Warning,
    Problem,
}

/// A finding as a line to print, or, with a lockfile to put it on, as a GitHub workflow command. An empty path puts it on
/// no file.
fn finding(level: Level, text: &str, github: Option<&Path>) -> String {
    let (mark, name) = match level {
        Level::Warning => ('?', "warning"),
        Level::Problem => ('!', "error"),
    };
    match github {
        Some(none) if none.as_os_str().is_empty() => format!("::{name} title=lock-rules::{}", escape(text, false)),
        Some(lock) => format!("::{name} file={},title=lock-rules::{}", escape(&lock.display().to_string(), true), escape(text, false)),
        None => format!("{mark} {text}"),
    }
}

/// An error can quote a broken lockfile: without what a terminal or GitHub would obey, which is `##[command]` anywhere.
fn harmless(reason: &str) -> String {
    let plain = |c: char| if c.is_control() && c != '\n' { c.escape_default().to_string() } else { c.to_string() };
    reason.chars().map(plain).collect::<String>().replace("##[", "## [")
}

/// GitHub's escapes, the percent first; a property also holds no `:` or `,`.
fn escape(text: &str, property: bool) -> String {
    let text = text.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    if property { text.replace(':', "%3A").replace(',', "%2C") } else { text }
}

/// The commit where `base` and the new side split, and the new side's commit. Without `head`, the new side is the file on
/// disk, which during a merge also has what is being merged.
fn merge_base(base: &str, head: Option<&str>) -> anyhow::Result<(String, String, String)> {
    let new = head.unwrap_or("HEAD");
    // git reads a missing side as HEAD, a leading dash as an option, and splits the range at its first `..`.
    let plain = !base.is_empty() && !new.is_empty() && !base.starts_with('-') && !base.contains("..");
    ensure!(plain, "{base:?} and {new:?} don't name two commits");
    let range = format!("{base}...{new}");
    let out = said(&git(&["rev-parse", "--is-shallow-repository", "--git-path", "MERGE_HEAD", "--show-prefix", &range, "--"])?)?;
    let lines: Vec<&str> = out.lines().collect();
    let odd = || format!("git rev-parse {range} printed {out:?}");
    let [shallow, merging, prefix, new_tip, base_tip, found @ .., "--"] = &lines[..] else { bail!(odd()) };
    // Two commits, then each merge base after a `^`. A side that isn't one commit can print something else.
    ensure!([new_tip, base_tip].iter().all(|tip| tip.bytes().all(|b| b.is_ascii_hexdigit())), odd());
    let found: Option<Vec<String>> = found.iter().map(|line| line.strip_prefix('^').map(str::to_owned)).collect();
    let mut found = found.with_context(odd)?;
    let merging = if head.is_none() && Path::new(merging).exists() { std::fs::read_to_string(merging)? } else { String::new() };
    if !merging.is_empty() {
        let sides: Vec<&str> = [*base_tip, *new_tip].into_iter().chain(merging.lines()).collect();
        let out = git(&[&["merge-base", "--all"], &sides[..]].concat())?;
        found = if out.status.code() == Some(1) { Vec::new() } else { said(&out)?.lines().map(str::to_owned).collect() };
    }
    ensure!(!found.is_empty(), "{base} and {new} have no merge base; a shallow clone can cause this");
    ensure!(found.len() == 1, "{base} and {new} have several merge bases; give --base the commit to compare with");
    let found = found.remove(0);
    // Missing history can make git answer an older commit, but not when one side is an ancestor of the other.
    if *shallow == "true" {
        // A tip can be a tag; this prints its commit.
        let whole = if merging.is_empty() { &[*base_tip, *new_tip][..] } else { &[*base_tip] };
        let tips = said(&git(&[&["rev-list", "--no-walk"], whole].concat())?)?;
        let sure = tips.lines().any(|tip| tip == found);
        ensure!(sure, "a shallow clone can't tell where {base} and {new} split; fetch the full history");
    }
    Ok((found, (*new_tip).to_owned(), prefix.trim_end_matches('/').to_owned()))
}

/// What `git cat-file --batch` says about each file at each commit.
fn said_about(mut files: Child, commits: &[&String], paths: &[&PathBuf]) -> anyhow::Result<Vec<u8>> {
    // git takes one object per line, and drops a carriage return at its end.
    for path in paths.iter().map(|path| path.display().to_string()) {
        ensure!(!path.contains(['\n', '\r']), "{path:?} isn't a path git can be asked for");
    }
    let objects: String = paths.iter().flat_map(|path| commits.iter().map(|commit| object(commit, path) + "\n")).collect();
    // More could fill the pipe while git waits for us to read.
    ensure!(objects.len() < 16384, "the paths of the {} file(s) are too long to ask git for", paths.len());
    let mut stdin = files.stdin.take().context("git has no input")?;
    stdin.write_all(objects.as_bytes()).context("write to git")?;
    drop(stdin);
    let out = files.wait_with_output()?;
    ensure!(out.status.success(), "git cat-file: {}", String::from_utf8_lossy(&out.stderr).trim());
    Ok(out.stdout)
}

/// What [`next_file`] gave, if git had the file.
fn there(text: Option<String>, commit: &str, path: &Path) -> anyhow::Result<String> {
    text.with_context(|| format!("git has no file {}", object(commit, path)))
}

/// Takes the next answer off `files`: `<id> <type> <size>`, the content and a line break, or one line if git has none, which
/// is `None` if that is because there is no such file.
fn next_file(files: &mut &[u8], commit: &str, path: &Path) -> anyhow::Result<Option<String>> {
    let object = object(commit, path);
    let end = files.iter().position(|&b| b == b'\n').with_context(|| format!("git said nothing about {object}"))?;
    let line = String::from_utf8_lossy(&files[..end]).into_owned();
    *files = &files[end + 1..];
    if line.strip_suffix(" missing") == Some(object.as_str()) {
        return Ok(None);
    }
    let parts: Vec<&str> = line.split(' ').collect();
    let (kind, size) = match parts[..] {
        [_, kind @ ("blob" | "tree" | "commit" | "tag"), size] => (kind, size.parse::<usize>()?),
        _ => bail!("git has no file {object}"),
    };
    let content = files.get(..size).with_context(|| format!("git stopped inside {object}"))?;
    *files = files.get(size + 1..).unwrap_or_default();
    ensure!(kind == "blob", "git has no file {object}");
    String::from_utf8(content.to_vec()).map(Some).with_context(|| format!("{object} isn't UTF-8"))
}

/// `./` makes git read the path from the current directory, not from the repository's root.
fn object(commit: &str, path: &Path) -> String {
    format!("{commit}:./{}", path.display())
}

fn git(args: &[&str]) -> anyhow::Result<Output> {
    Command::new("git").args(args).output().context("start git")
}

/// What git printed, or its error.
fn said(out: &Output) -> anyhow::Result<String> {
    ensure!(out.status.success(), "git: {}", String::from_utf8_lossy(&out.stderr).trim());
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finding_is_a_marked_line_or_a_command() {
        let lock = Some(Path::new("Cargo.lock"));
        assert_eq!(finding(Level::Warning, "a: x", None), "? a: x");
        assert_eq!(finding(Level::Problem, "a: x", None), "! a: x");
        assert_eq!(finding(Level::Warning, "a: x", lock), "::warning file=Cargo.lock,title=lock-rules::a: x");
        assert_eq!(finding(Level::Problem, "a: x", lock), "::error file=Cargo.lock,title=lock-rules::a: x");
    }

    #[test]
    fn a_lockfile_is_in_its_folder_from_the_root() {
        let at = |prefix, lock: &str| workspace(prefix, Path::new(lock));
        assert_eq!(at("", "Cargo.lock").as_deref(), Some(""));
        assert_eq!(at("", "./b/Cargo.lock").as_deref(), Some("b"));
        assert_eq!(at("a/b", "../c/Cargo.lock").as_deref(), Some("a/c"));
        assert_eq!(at("a", "Cargo.lock").as_deref(), Some("a"));
        assert_eq!(at("", "../Cargo.lock"), None, "outside the repository");
        assert_eq!(at("", "/r/Cargo.lock"), None);
    }

    #[test]
    fn an_error_holds_nothing_to_obey() {
        assert_eq!(harmless("a\n1 | \u{1b}[0m\r::error::x ###[error]é"), "a\n1 | \\u{1b}[0m\\r::error::x ### [error]é");
    }

    #[test]
    fn escapes_the_text_and_the_file() {
        let line = finding(Level::Problem, "100% a\r\nb: c,d", Some(Path::new("x:y,z%\n/Cargo.lock")));
        assert_eq!(line, "::error file=x%3Ay%2Cz%25%0A/Cargo.lock,title=lock-rules::100%25 a%0D%0Ab: c,d");
        let line = finding(Level::Problem, "%0A", Some(Path::new("l")));
        assert_eq!(line, "::error file=l,title=lock-rules::%250A", "a percent isn't escaped twice");
    }
}
