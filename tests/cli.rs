//! Runs the built binary on a throwaway git repository.

use std::path::Path;
use std::process::Command;

fn git(root: &Path, args: &[&str]) {
    let id = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"];
    assert!(Command::new("git").args(id).args(args).current_dir(root).status().expect("git").success(), "{args:?}");
}

#[test]
fn compares_a_commit_with_the_file_on_disk_or_another_commit() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("repo");
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("desktop");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).args(args).current_dir(&dir).output().expect("run lock-rules");
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let package = |version: &str| format!("[[package]]\nname = \"a\"\nversion = \"{version}\"\n");
    let write = |text: String| std::fs::write(dir.join("Cargo.lock"), format!("version = 4\n{text}")).expect("write");

    git(&root, &["init", "-q"]);
    write(package("1.0.0"));
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);
    assert_eq!(run(&[]), (Some(0), String::new()));

    write(package("1.0.0") + &package("2.0.0"));
    let found = "+ a 2.0.0\n! a: now locked in 2 versions, 1.0.0 and 2.0.0\n";
    assert_eq!(run(&[]), (Some(1), found.into()), "a lockfile below the repository's root");
    assert_eq!(run(&["--allow-duplicate", "a"]).0, Some(0));
    assert_eq!(run(&["--warn", "source"]), (Some(1), found.into()), "another kind doesn't help");
    git(&root, &["commit", "-qam", "two"]);
    assert_eq!(run(&["--base", "HEAD^", "--head", "HEAD"]), (Some(1), found.into()));

    assert_eq!(run(&["--base", "no-such-commit"]).0, Some(2));
    assert_eq!(run(&["--lock", "missing.lock"]).0, Some(2));
}

#[test]
fn warns_without_failing() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("warn");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir");
    let package = |version: &str| format!("[[package]]\nname = \"a\"\nversion = \"{version}\"\n");
    let write = |text: String| std::fs::write(root.join("Cargo.lock"), format!("version = 4\n{text}")).expect("write");
    git(&root, &["init", "-q"]);
    write(package("1.0.0"));
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);
    write(package("1.0.0") + &package("2.0.0"));
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).args(args).current_dir(&root).output().expect("run lock-rules");
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (code, out, err) = run(&["--warn", "duplicate"]);
    assert_eq!(code, Some(0));
    assert_eq!(out, "+ a 2.0.0\n? a: now locked in 2 versions, 1.0.0 and 2.0.0\n");
    assert_eq!(err, "lock-rules: 1 change(s), 0 problem(s), 1 warning(s)\n");
    assert_eq!(run(&[]).2, "lock-rules: 1 change(s), 1 problem(s)\n");
    let sourced = |version: &str, source: &str| package(version) + &format!("source = \"{source}\"\n");
    write(sourced("1.0.0", "git+https://github.com/o/a#1"));
    git(&root, &["commit", "-qam", "two"]);
    write(sourced("1.0.0", "git+https://github.com/o/a#1") + &sourced("2.0.0", "git+https://github.com/fork/a#1"));
    let (code, out, err) = run(&["--warn", "duplicate"]);
    assert_eq!(code, Some(1), "a warning doesn't hide a problem");
    let source = "! a 2.0.0: comes from a new source, git+https://github.com/fork/a\n";
    assert_eq!(out, format!("+ a 2.0.0\n? a: now locked in 2 versions, 1.0.0 and 2.0.0\n{source}"));
    assert_eq!(err, "lock-rules: 1 change(s), 1 problem(s), 1 warning(s)\n");
    assert_eq!(run(&["--warn", "nonsense"]).0, Some(2), "an unknown kind is a usage error");
}

#[test]
fn says_which_dependency_brought_a_crate_in() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("via");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir");
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let package = |name: &str, dependencies: &str, source: bool| {
        let source = if source { format!("source = \"{registry}\"\n") } else { String::new() };
        format!("[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\ndependencies = [{dependencies}]\n{source}")
    };
    let write = |text: String| std::fs::write(root.join("Cargo.lock"), format!("version = 4\n{text}")).expect("write");

    git(&root, &["init", "-q"]);
    write(package("app", "", false));
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);
    write(package("app", "\"a\"", false) + &package("a", "\"b\"", true) + &package("b", "", true));
    let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).current_dir(&root).output().expect("run lock-rules");
    assert_eq!(
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned()),
        (Some(0), "+ a 1.0.0 (direct)\n+ b 1.0.0 (via a)\n".into())
    );
}

#[test]
fn says_where_a_second_lockfile_is_out_of_step() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("stale");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir");
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let lock = |version: &str, dep: &str| {
        format!(
            "version = 4\n[[package]]\nname = \"core\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n\
             [[package]]\nname = \"a\"\nversion = \"{version}\"\nsource = \"{registry}\"\nchecksum = \"x\"\n{dep}"
        )
    };
    std::fs::write(root.join("first.lock"), lock("0.23.1", "")).expect("write");
    std::fs::write(root.join("same.lock"), lock("0.23.2", "")).expect("write");
    std::fs::write(root.join("old.lock"), lock("0.22.1", "")).expect("write");
    std::fs::write(root.join("dangling.lock"), lock("0.23.1", "dependencies = [\"zz\"]\n")).expect("write");
    std::fs::write(root.join("other.lock"), "version = 4\n[[package]]\nname = \"x\"\nversion = \"1.0.0\"\n").expect("write");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).args(args).current_dir(&root).output().expect("run lock-rules");
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let stale = |lock: &str| run(&["stale", "--lock", lock, "--with", "first.lock"]);

    assert_eq!(stale("same.lock"), (Some(0), String::new(), "lock-rules: 1 shared crate(s), 0 problem(s)\n".into()));
    assert_eq!(
        stale("old.lock"),
        (Some(1), "! core: a 0.22.1 here, 0.23.1 in first.lock\n".into(), "lock-rules: 1 shared crate(s), 1 problem(s)\n".into())
    );
    assert_eq!(stale("other.lock").0, Some(2), "no shared crate");
    assert_eq!(stale("dangling.lock").0, Some(2), "an entry that matches nothing");
    assert_eq!(stale("missing.lock").0, Some(2), "no such file");
    assert_eq!(run(&["stale", "--lock", "same.lock"]).0, Some(2), "--with is required");
    assert_eq!(stale("./first.lock").0, Some(2), "a file against itself");
    let mixed = run(&["--base", "HEAD", "stale", "--lock", "same.lock", "--with", "first.lock"]);
    assert_eq!(mixed.0, Some(2), "compare flags don't mix with stale");
    let warn = run(&["--warn", "duplicate", "stale", "--lock", "same.lock", "--with", "first.lock"]);
    assert_eq!(warn.0, Some(2), "--warn doesn't mix with stale");
}

/// A repository whose Cargo.lock lists the given crates (`name`, or `name@version`); committed as "start" on `main`.
fn repo(name: &str, crates: &[&str]) -> std::path::PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir");
    git(&root, &["init", "-q", "-b", "main"]);
    commit(&root, crates, "start");
    root
}

fn commit(root: &Path, crates: &[&str], message: &str) {
    let mut text = String::from("version = 4\n");
    for c in crates {
        let (name, version) = c.split_once('@').unwrap_or((c, "1.0.0"));
        text += &format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n");
    }
    std::fs::write(root.join("Cargo.lock"), text).expect("write");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", message]);
}

fn lock_rules(root: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).args(args).current_dir(root).output().expect("run lock-rules");
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn leaves_out_what_the_base_gained_since_the_branch_began() {
    // `main` drops the duplicate `a`; the branch, which still has it, adds `b`.
    let root = repo("behind", &["a", "a@2.0.0"]);
    git(&root, &["switch", "-qc", "side"]);
    commit(&root, &["a", "a@2.0.0", "b"], "side");
    git(&root, &["switch", "-q", "main"]);
    commit(&root, &["a"], "main drops the duplicate");
    git(&root, &["switch", "-q", "side"]);
    let own = (Some(0), "+ b 1.0.0\n".to_string(), "lock-rules: 1 change(s), 0 problem(s)\n".to_string());
    assert_eq!(lock_rules(&root, &["--base", "main"]), own, "the file on disk");
    git(&root, &["switch", "-q", "main"]);
    assert_eq!(lock_rules(&root, &["--base", "main", "--head", "side"]), own, "--head");

    // A branch with no commit of its own changed nothing.
    git(&root, &["branch", "idle", "main^"]);
    git(&root, &["switch", "-q", "idle"]);
    assert_eq!(lock_rules(&root, &["--base", "main"]), (Some(0), String::new(), "lock-rules: 0 change(s), 0 problem(s)\n".into()));
}

#[test]
fn still_compares_with_the_first_parent_of_a_merge() {
    let root = repo("merged", &["a"]);
    git(&root, &["switch", "-qc", "side"]);
    commit(&root, &["a", "b"], "side");
    git(&root, &["switch", "-q", "main"]);
    std::fs::write(root.join("README"), "x").expect("write");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "main moves"]);
    git(&root, &["merge", "-q", "--no-ff", "-m", "merge", "side"]);
    let (code, out, _) = lock_rules(&root, &["--base", "HEAD^"]);
    assert_eq!((code, out.as_str()), (Some(0), "+ b 1.0.0\n"));
}

#[test]
fn cant_compare_without_a_merge_base_or_a_commit() {
    let root = repo("unrelated", &["a"]);
    git(&root, &["switch", "-q", "--orphan", "other"]);
    commit(&root, &["a", "b"], "other");
    let (code, out, err) = lock_rules(&root, &["--base", "main"]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("merge base") && err.contains("shallow"), "{err}");
    assert_eq!(lock_rules(&root, &["--base", "no-such-commit"]).0, Some(2));
    assert_eq!(lock_rules(&root, &["--base=--octopus"]).0, Some(2), "not an option");
}

#[test]
fn an_empty_commit_or_an_option_is_an_error() {
    let root = repo("empty", &["a"]);
    commit(&root, &["a", "b"], "add b");
    // git takes a missing side of `...` as HEAD, which would compare HEAD with itself and pass.
    for args in [
        &["--base", ""][..],
        &["--base", "HEAD^", "--head", ""],
        &["--base=--all"],
        &["--base", "HEAD^", "--head", "HEAD", "--lock", "Cargo.lock\r"],
    ] {
        let (code, out, err) = lock_rules(&root, args);
        assert!(code == Some(2) && out.is_empty() && !err.is_empty(), "{args:?}: {out}{err}");
    }
    assert_eq!(lock_rules(&root, &["--base", "HEAD^", "--head", ":/add b"]).1, "+ b 1.0.0\n", "a commit by its message");
}

#[test]
fn a_commit_whose_message_looks_like_a_range_is_no_merge_base() {
    let root = repo("range-message", &["a"]);
    git(&root, &["switch", "-qc", "side"]);
    commit(&root, &["a", "b"], "side");
    for other in ["one", "two"] {
        git(&root, &["switch", "-qc", other, "main"]);
        git(&root, &["commit", "-q", "--allow-empty", "-m", other]);
    }
    git(&root, &["switch", "-q", "main"]);
    git(&root, &["merge", "-q", "--no-ff", "-m", "docs v1...HEAD", "side"]);
    git(&root, &["merge", "-q", "--no-ff", "-m", "docs v2...HEAD", "one", "two"]);
    for (base, head) in [(":/docs v1", "HEAD^!"), (":/docs v2", "HEAD^@"), (":/start...:/docs v1", "HEAD")] {
        let (code, out, err) = lock_rules(&root, &["--base", base, "--head", head]);
        assert!(code == Some(2) && out.is_empty() && !err.contains("change(s)"), "{base} {head}: {out}{err}");
    }
}

#[test]
fn says_which_side_has_no_lockfile() {
    let root = repo("no-lockfile", &["a"]);
    let old = root.join("old.lock");
    std::fs::copy(root.join("Cargo.lock"), &old).expect("copy");
    git(&root, &["add", "old.lock"]);
    git(&root, &["commit", "-q", "-m", "another lockfile"]);
    git(&root, &["rm", "-q", "old.lock"]);
    git(&root, &["commit", "-q", "-m", "and without it"]);
    for (args, at_base) in [(["--base", "HEAD~2", "--head", "HEAD^"], true), (["--base", "HEAD^", "--head", "HEAD"], false)] {
        let (code, _, err) = lock_rules(&root, &[&args[..], &["--lock", "old.lock"]].concat());
        assert!(code == Some(2) && err.contains("old.lock") && err.contains("the merge base") == at_base, "{args:?}: {err}");
    }
}

#[test]
fn a_path_git_does_not_know_is_never_compared() {
    let root = repo("unknown-path", &["a"]);
    let lock = |checksum: u8| {
        std::fs::write(
            root.join("Cargo.lock"),
            format!("version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"r\"\nchecksum = \"{checksum}\"\n"),
        )
        .expect("write");
    };
    lock(1);
    git(&root, &["commit", "-qam", "sourced"]);
    lock(2);
    assert_eq!(lock_rules(&root, &[]).0, Some(1));
    std::fs::copy(root.join("Cargo.lock"), root.join("new.lock")).expect("copy");
    let absolute = root.join("Cargo.lock");
    // A folder between two lockfiles doesn't shift git's answers, and a wrong path doesn't hide the right one.
    std::fs::create_dir(root.join("folder")).expect("mkdir");
    std::fs::write(root.join("folder/file"), "").expect("write");
    git(&root, &["add", "folder"]);
    git(&root, &["commit", "-qm", "folder"]);
    let (code, out, _) = lock_rules(&root, &["--lock", "folder", "--lock", "Cargo.lock"]);
    assert_eq!(
        (code, out.as_str()),
        (
            Some(2),
            "Cargo.lock:
! a 1.0.0: the checksum changed but the version didn't
"
        )
    );
    for path in ["new.lock", absolute.to_str().expect("text")] {
        let (code, out, _) = lock_rules(&root, &["--lock", path]);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{path}");
    }
}

#[test]
fn leaves_out_what_an_unfinished_merge_brings_in() {
    let root = repo("merging", &["a"]);
    git(&root, &["switch", "-qc", "side"]);
    std::fs::write(root.join("README"), "x").expect("write");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "docs"]);
    git(&root, &["switch", "-q", "main"]);
    commit(&root, &["a", "a@2.0.0"], "main adds a duplicate");
    git(&root, &["switch", "-q", "side"]);
    git(&root, &["merge", "-q", "--no-ff", "--no-commit", "main"]);
    assert_eq!(lock_rules(&root, &["--base", "main"]).2, "lock-rules: 0 change(s), 0 problem(s)\n");
    assert_eq!(lock_rules(&root, &[]).0, Some(1), "HEAD doesn't have it yet");

    // Two at once, with the base second.
    git(&root, &["merge", "--abort"]);
    git(&root, &["switch", "-qc", "other", "main^"]);
    git(&root, &["commit", "-q", "--allow-empty", "-m", "other"]);
    git(&root, &["switch", "-q", "side"]);
    git(&root, &["merge", "-q", "--no-ff", "--no-commit", "other", "main"]);
    assert_eq!(lock_rules(&root, &["--base", "main"]).2, "lock-rules: 0 change(s), 0 problem(s)\n");
}

#[test]
fn cant_compare_with_several_merge_bases() {
    let root = repo("crossed", &["a"]);
    git(&root, &["switch", "-qc", "side"]);
    git(&root, &["commit", "-q", "--allow-empty", "-m", "side"]);
    git(&root, &["switch", "-q", "main"]);
    git(&root, &["commit", "-q", "--allow-empty", "-m", "main"]);
    git(&root, &["tag", "before"]);
    git(&root, &["merge", "-q", "--no-ff", "-m", "side into main", "side"]);
    git(&root, &["switch", "-q", "side"]);
    git(&root, &["merge", "-q", "--no-ff", "-m", "main into side", "before"]);
    let (code, _, err) = lock_rules(&root, &["--base", "main"]);
    assert!(code == Some(2) && err.contains("several merge bases"), "{err}");
    assert_eq!(lock_rules(&root, &["--base", "before"]).0, Some(0));
}

#[test]
fn a_shallow_clone_compares_only_with_an_ancestor() {
    let root = repo("deep", &["a"]);
    git(&root, &["switch", "-qc", "side"]);
    commit(&root, &["a", "b"], "side");
    git(&root, &["switch", "-q", "main"]);
    git(&root, &["commit", "-q", "--allow-empty", "-m", "main"]);
    git(&root, &["switch", "-q", "side"]);
    let shallow = root.join("shallow");
    let url = format!("file://{}", root.display());
    git(&root, &["clone", "-q", "--depth", "2", "--no-single-branch", &url, shallow.to_str().expect("UTF-8")]);
    assert_eq!(lock_rules(&shallow, &["--base", "HEAD^"]).1, "+ b 1.0.0\n");
    git(&shallow, &["branch", "docs", "HEAD^"]);
    std::fs::create_dir(shallow.join("docs")).expect("mkdir");
    assert_eq!(lock_rules(&shallow, &["--base", "docs"]).1, "+ b 1.0.0\n", "a branch named like a directory");
    git(&shallow, &["-c", "tag.gpgsign=false", "tag", "-a", "-m", "old", "old", "HEAD^"]);
    assert_eq!(lock_rules(&shallow, &["--base", "old"]).1, "+ b 1.0.0\n", "an annotated tag");
    assert_eq!(lock_rules(&shallow, &["--base", "HEAD", "--head", "old"]).0, Some(0), "the new side is the ancestor");
    let (code, _, err) = lock_rules(&shallow, &["--base", "origin/main"]);
    assert!(code == Some(2) && err.contains("shallow"), "git finds the start, but can't be sure: {err}");
}

#[test]
fn names_the_duplicates_that_only_other_duplicates_hold_on_one_line() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("group");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir");
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let package = |name: &str, version: &str, dependencies: &str| {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\ndependencies = [{dependencies}]\nsource = \"{registry}\"\nchecksum = \"x\"\n"
        )
    };
    let app = |dependencies: &str| format!("[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [{dependencies}]\n");
    let write = |text: String| std::fs::write(root.join("Cargo.lock"), format!("version = 4\n{text}")).expect("write");
    git(&root, &["init", "-q"]);
    write(app(""));
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);
    write(
        app("\"r 1.0.0\", \"r 2.0.0\"")
            + &package("r", "1.0.0", "\"c 1.0.0\"")
            + &package("r", "2.0.0", "\"c 2.0.0\"")
            + &package("c", "1.0.0", "")
            + &package("c", "2.0.0", ""),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).current_dir(&root).output().expect("run lock-rules");
    let lines = "+ c 1.0.0 (via r), 2.0.0 (via r)\n+ r 1.0.0 (direct), 2.0.0 (direct)\n\
        ! r: now locked in 2 versions, 1.0.0 (direct) and 2.0.0 (direct)\n\
        ! held only by the duplicates above, and also in several versions: c\n";
    assert_eq!(String::from_utf8_lossy(&out.stdout), lines);
    assert_eq!(String::from_utf8_lossy(&out.stderr), "lock-rules: 2 change(s), 2 problem(s)\n");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn prints_findings_as_github_commands() {
    let root = repo("github", &["a"]);
    commit(&root, &["a", "a@2.0.0", "b"], "two");
    let plain = lock_rules(&root, &["--base", "HEAD^", "--warn", "source"]);
    let github = lock_rules(&root, &["--base", "HEAD^", "--warn", "source", "--github"]);
    assert_eq!(plain.0, Some(1));
    assert_eq!(github.0, plain.0, "same exit code");
    assert_eq!(github.2, plain.2, "same summary");
    assert_eq!(plain.1, "+ a 2.0.0\n+ b 1.0.0\n! a: now locked in 2 versions, 1.0.0 and 2.0.0\n");
    let error = "::error file=Cargo.lock,title=lock-rules::a: now locked in 2 versions, 1.0.0 and 2.0.0\n";
    assert_eq!(github.1, format!("+ a 2.0.0\n+ b 1.0.0\n{error}"));

    // A warning and an error together, the warning first.
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let lock = |source: &str, checksum: &str| {
        format!("version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{source}\"\nchecksum = \"{checksum}\"\n")
    };
    std::fs::write(root.join("Cargo.lock"), lock(registry, "x")).expect("write");
    git(&root, &["commit", "-qam", "three"]);
    let both =
        format!("{}[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"git+https://h/b\"\nchecksum = \"y\"\n", lock(registry, "z"));
    std::fs::write(root.join("Cargo.lock"), both).expect("write");
    let (code, out, _) = lock_rules(&root, &["--warn", "source", "--github"]);
    assert_eq!(code, Some(1));
    let (warning, error) = (
        "::warning file=Cargo.lock,title=lock-rules::b 1.0.0: comes from a new source, git+https://h/b",
        "::error file=Cargo.lock,title=lock-rules::a 1.0.0: the checksum changed but the version didn't",
    );
    assert!(out.ends_with(&format!("{warning}\n{error}\n")), "{out}");
    assert_eq!(lock_rules(&root, &["--warn", "source"]).0, Some(1));
}

#[test]
fn stale_prints_github_commands_too() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("stale-github");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir");
    let lock = |version: &str| format!("version = 4\n[[package]]\nname = \"core\"\nversion = \"{version}\"\n");
    std::fs::write(root.join("a.lock"), lock("0.1.0")).expect("write");
    std::fs::write(root.join("b.lock"), lock("0.2.0")).expect("write");
    let (code, out, err) = lock_rules(&root, &["stale", "--lock", "a.lock", "--with", "b.lock", "--github"]);
    assert_eq!(code, Some(1));
    assert_eq!(out, "::error file=a.lock,title=lock-rules::core: version 0.1.0 here, 0.2.0 in b.lock\n");
    assert_eq!(err, "lock-rules: 1 shared crate(s), 1 problem(s)\n");
}

#[test]
fn an_error_is_one_command_on_stderr_with_github() {
    let root = repo("github-error", &["a"]);
    let plain = lock_rules(&root, &["--base", "no-such-commit"]);
    let (code, out, err) = lock_rules(&root, &["--base", "no-such-commit", "--github"]);
    assert_eq!((plain.0, code, out.as_str()), (Some(2), Some(2), ""));
    assert!(plain.2.starts_with("lock-rules: ") && !plain.2.contains("::"), "{}", plain.2);
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(err.starts_with("::error title=lock-rules::") && err.contains("no-such-commit"), "{err}");
    let (_, _, err) = lock_rules(&root, &["stale", "--lock", "missing.lock", "--with", "Cargo.lock", "--github"]);
    assert!(err.starts_with("::error title=lock-rules::") && err.lines().count() == 1, "{err}");
}

#[test]
fn an_ambiguous_dependency_hides_no_changed_checksum() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ambiguous");
    let _ = std::fs::remove_dir_all(&root);
    let package = |name: &str, version: &str, checksum: &str| {
        let source = "registry+https://github.com/rust-lang/crates.io-index";
        format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{source}\"\nchecksum = \"{checksum}\"\n")
    };
    let app = "version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"mio\", \"smallvec\"]\n";
    let good = app.to_owned() + &package("mio", "0.8.0", "a") + &package("smallvec", "1.13.2", "b");
    let bad = app.to_owned() + &package("mio", "0.8.0", "a") + &package("mio", "1.0.0", "c") + &package("smallvec", "1.13.2", "d");
    put(&root, "deny.toml", "");
    put(&root, "Cargo.lock", &good);
    git(&root, &["init", "-q"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);
    put(&root, "Cargo.lock", &bad);
    git(&root, &["commit", "-qam", "two"]);

    let reason = "\"mio\", a dependency of app 0.1.0, matches 2 packages; \
                  smallvec 1.13.2: the checksum changed but the version didn't\n";
    let args = ["--base", "HEAD^", "--head", "HEAD"];
    assert_eq!(lock_rules(&root, &args), (Some(2), String::new(), format!("lock-rules: Cargo.lock: {reason}")));
    let (code, out, err) = lock_rules(&root, &[&args[..], &["--github"]].concat());
    assert_eq!((code, out, err), (Some(2), String::new(), format!("::error title=lock-rules::Cargo.lock: {reason}")));
    let (code, _, err) = lock_rules(&root, &[&args[..], &["--deny-toml", "deny.toml"]].concat());
    assert_eq!(code, Some(2));
    assert!(err.ends_with(&format!("lock-rules: Cargo.lock: {reason}")), "{err}");

    // The way back: only --deny-toml reads the dependencies of the old side.
    put(&root, "Cargo.lock", &good);
    let (code, _, err) = lock_rules(&root, &["--deny-toml", "deny.toml"]);
    assert_eq!(code, Some(2));
    assert!(err.ends_with(&format!("lock-rules: Cargo.lock: {reason}")), "{err}");
}

#[test]
fn a_lockfile_with_a_forged_command_in_a_name_is_refused() {
    let root = repo("forged", &["a"]);
    std::fs::write(root.join("Cargo.lock"), "version = 4\n[[package]]\nname = \"x\\n::error::forged\"\nversion = \"1.0.0\"\n")
        .expect("write");
    for args in [&["--github"][..], &[], &["stale", "--lock", "Cargo.lock", "--with", "Cargo.lock", "--github"]] {
        let (code, out, err) = lock_rules(&root, args);
        assert_eq!(code, Some(2), "{args:?}");
        assert!(out.lines().all(|l| !l.starts_with("::")), "{out}");
        assert!(err.lines().filter(|l| l.starts_with("::")).all(|l| l.starts_with("::error title=lock-rules::")), "{err}");
        assert!(err.contains(r#""x\n::error::forged""#), "{err}");
        assert!(!err.lines().any(|l| l.starts_with("::error::")), "{err}");
    }
}

#[test]
fn a_lockfile_cargo_refuses_is_refused_on_either_side() {
    let good = "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n";
    for (name, bad, reason) in [
        ("bad_version", good.replace("1.0.0", "not-a-version"), "the version of package \"a\" isn't one: \"not-a-version\": "),
        ("bad_name", good.replace("\"a\"", "\"\""), "a package of version \"1.0.0\" has no name"),
        ("bad_twice", good.to_owned() + &good["version = 4\n".len()..], "package \"a\" 1.0.0 is listed twice"),
        ("bad_root", good.to_owned() + "[root]\nname = \"b\"\nversion = \"1.0.0\"\n", "the lockfile holds a [root] package"),
        ("bad_sums", good.to_owned() + "[metadata]\n\"checksum a 1.0.0 (x)\" = \"y\"\n", "[metadata] holds \"checksum a 1.0.0 (x)\""),
    ] {
        let root = repo(name, &["a"]);
        for (before, after) in [(good, &bad[..]), (&bad, good), (&bad, &bad)] {
            std::fs::write(root.join("Cargo.lock"), before).expect("write");
            git(&root, &["commit", "-qam", "before", "--allow-empty"]);
            std::fs::write(root.join("Cargo.lock"), after).expect("write");
            let (code, out, err) = lock_rules(&root, &[]);
            assert_eq!((code, out.as_str()), (Some(2), ""), "{name}: {err}");
            assert!(err.contains(reason), "{name}: {err}");
        }
    }
}

#[test]
fn github_has_no_old_style_command_to_obey() {
    let root = repo("forged-old", &["a"]);
    // As a name, and in text that isn't TOML, which the error quotes.
    for text in
        ["version = 4\n[[package]]\nname = \"##[stop-commands]x\"\nversion = \"1.0.0\"\n", "version = 4 ##[stop-commands]x\r::error::y"]
    {
        std::fs::write(root.join("Cargo.lock"), text).expect("write");
        for args in [&["--github"][..], &[], &["stale", "--lock", "Cargo.lock", "--with", "missing.lock"]] {
            let (code, out, err) = lock_rules(&root, args);
            assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}");
            assert!(err.contains("## [stop-commands]x") && !err.contains("##[") && !err.contains('\r'), "{err:?}");
        }
    }
}

#[test]
fn checks_every_lockfile_it_is_given() {
    let root = repo("several", &["a"]);
    let write = |dir: &str, crates: &[&str]| {
        std::fs::create_dir_all(root.join(dir)).expect("mkdir");
        let package = |c: &&str| format!("[[package]]\nname = \"a\"\nversion = \"{c}\"\n");
        std::fs::write(root.join(dir).join("Cargo.lock"), format!("version = 4\n{}", crates.iter().map(package).collect::<String>()))
            .expect("write");
    };
    for dir in ["one", "same", "two"] {
        write(dir, &["1.0.0"]);
    }
    // A directory's content isn't a lockfile, and what follows it still is.
    write("folder/Cargo.lock", &["1.0.0"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "several"]);
    write("one", &["1.0.0", "2.0.0"]);
    write("two", &["3.0.0"]);

    let [one, same, two] = ["one/Cargo.lock", "same/Cargo.lock", "two/Cargo.lock"];
    let all = ["--lock", one, "--lock", same, "--lock", two];
    let out = "one/Cargo.lock:\n+ a 2.0.0\n! a: now locked in 2 versions, 1.0.0 and 2.0.0\ntwo/Cargo.lock:\n~ a 1.0.0 -> 3.0.0\n";
    let err = "lock-rules: one/Cargo.lock: 1 change(s), 1 problem(s)\nlock-rules: same/Cargo.lock: 0 change(s), 0 problem(s)\n\
               lock-rules: two/Cargo.lock: 1 change(s), 0 problem(s)\n";
    assert_eq!(lock_rules(&root, &all), (Some(1), out.into(), err.into()));
    assert_eq!(lock_rules(&root, &[&all[2..], &["--warn", "duplicate"]].concat()).0, Some(0));
    let (_, github, _) = lock_rules(&root, &[&all[..], &["--github"]].concat());
    assert!(github.contains("::error file=one/Cargo.lock,title=lock-rules::a: now locked"), "{github}");

    git(&root, &["commit", "-qam", "changed"]);
    assert_eq!(lock_rules(&root, &[&all[..], &["--base", "HEAD^", "--head", "HEAD"]].concat()), (Some(1), out.into(), err.into()));
    // One that can't be compared doesn't hide the others.
    for lost in ["missing.lock", "folder/Cargo.lock"] {
        let (code, out, err) = lock_rules(&root, &["--base", "HEAD^", "--head", "HEAD", "--lock", lost, "--lock", two, "--lock", one]);
        assert_eq!(code, Some(2));
        assert!(out.starts_with("two/Cargo.lock:\n~ a 1.0.0 -> 3.0.0\none/Cargo.lock:\n"), "{out}");
        assert!(err.contains(&format!(":./{lost}\n")) && err.lines().count() == 3, "{err}");
    }
}

/// What `stale` says of a lockfile with this text; the process may not crash, so a regression fails here alone.
fn stale_of(name: &str, text: &str) -> (Option<i32>, String) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nested").join(name);
    std::fs::create_dir_all(&root).expect("mkdir");
    std::fs::write(root.join(format!("{name}.lock")), text).expect("write");
    std::fs::write(root.join("first.lock"), "version = 4\n").expect("write");
    let args = ["stale", "--lock", &format!("{name}.lock"), "--with", "first.lock"];
    let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).args(args).current_dir(&root).output().expect("run lock-rules");
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn deeply_nested_inline_tables_are_refused_not_a_crash() {
    let deep = "{a = ".repeat(5000) + "1" + &"}".repeat(5000);
    // Whatever comes first, a string or comment that ends, or fails to, must not hide the table after it.
    for (name, before) in [
        ("plain", ""),
        ("empty", "x = \"\"\n"),
        ("empty_literal", "x = ''\n"),
        ("ml_empty", "x = \"\"\"\"\"\"\n"),
        ("ml_literal", "x = \'\'\'{\'\'\'\n"),
        ("ml_basic", "x = \"\"\"{\"\"\"\n"),
        ("unclosed", "x = \"a\n"),
        ("unclosed_literal", "x = 'a\n"),
        ("comment", "# {\n"),
    ] {
        let (code, err) = stale_of(name, &format!("version = 4\n{before}y = {deep}\n"));
        // A crash of the process has no exit code.
        assert!(code == Some(2) && err.contains("inline table"), "{name}: {code:?} {err}");
    }
}

#[test]
fn a_brace_in_a_string_or_comment_is_no_inline_table() {
    let git = "git+https://github.com/o/r?branch=a{b}#0123456789abcdef0123456789abcdef01234567";
    for (name, text) in [
        ("ends_empty", "version = 4\nx = \"\"".to_string()),
        ("ends_empty_literal", "version = 4\nx = ''".to_string()),
        ("comment_ok", "version = 4 # {\n".to_string()),
        ("ml", "version = 4\nx = \"\"\"{\"\"\"\ny = \'\'\'{\'\'\'\n".to_string()),
        ("git", format!("version = 3\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{git}\"\n")),
    ] {
        let (code, err) = stale_of(name, &text);
        assert!(code.is_some() && !err.contains("inline table") && !err.contains("panicked"), "{name}: {code:?} {err}");
    }
}

#[test]
fn license_is_fsl_everywhere() {
    assert!(include_str!("../Cargo.toml").contains("license = \"FSL-1.1-ALv2\""));
    assert!(include_str!("../LICENSE-FSL.md").contains("Copyright 2026 Jason Pearson"));
    assert!(include_str!("../README.md").contains("FSL-1.1-ALv2"));
    for old in ["LICENSE-MIT", "LICENSE-APACHE", "LICENSE"] {
        assert!(!std::path::Path::new(old).exists(), "{old}");
    }
}

#[test]
fn judges_the_change_by_a_cargo_deny_configuration() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("deny-toml");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("mkdir");
    let package = |name: &str, version: &str| {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        )
    };
    let app = |deps: &str| format!("version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [{deps}]\n");
    let write = |file: &str, text: &str| std::fs::write(root.join(file), text).expect("write");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_lock-rules")).args(args).current_dir(&root).output().expect("run lock-rules");
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let left = "lock-rules: left to cargo-deny: advisories, licenses\n";
    let policy =
        "[bans]\nmultiple-versions = \"deny\"\nmultiple-versions-include-dev = true\ndeny = [{ crate = \"evil\", reason = \"no\" }]\n";
    git(&root, &["init", "-q"]);
    write("Cargo.lock", &(app("\"a\"") + &package("a", "1.0.0")));
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);

    // A new file: it is all this change's, and there is nothing in it the lockfile can't answer.
    write("deny.toml", policy);
    assert_eq!(run(&["--deny-toml", "deny.toml"]), (Some(0), String::new(), format!("{left}lock-rules: 0 change(s), 0 problem(s)\n")));
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "two"]);

    write(
        "Cargo.lock",
        &(app("\"a 1.0.0\", \"a 2.0.0\", \"evil\"") + &package("a", "1.0.0") + &package("a", "2.0.0") + &package("evil", "1.2.3")),
    );
    let found = "+ a 2.0.0 (direct)\n+ evil 1.2.3 (direct)\n\
                 ? a: now locked in 2 versions, 1.0.0 (direct) and 2.0.0 (direct)\n\
                 ! banned: crate 'evil = 1.2.3' is explicitly banned (no)\n\
                 ! duplicate: found 2 duplicate entries for crate 'a': 1.0.0 and 2.0.0\n";
    let summary = "lock-rules: 2 change(s), 2 problem(s), 1 warning(s)\n";
    assert_eq!(run(&["--deny-toml", "deny.toml"]), (Some(1), found.into(), format!("{left}{summary}")));
    git(&root, &["commit", "-qam", "three"]);
    assert_eq!(run(&["--deny-toml", "deny.toml", "--base", "HEAD^", "--head", "HEAD"]).1, found, "both files from commits");
    assert_eq!(run(&["--deny-toml", "deny.toml"]).0, Some(0), "what was there before isn't this change's");

    write(
        "deny.toml",
        &policy.replace("multiple-versions-include-dev = true\n", "skip = [\"a@1\", \"b\"]\nfeatures = [{ crate = \"a\" }]\n"),
    );
    let (code, out, err) = run(&["--deny-toml", "deny.toml"]);
    assert_eq!(code, Some(2), "what it can't tell is no success");
    assert_eq!(
        out,
        "! unmatched-skip: skipped crate 'b' was not encountered\n\
         ! can't tell: deny.toml sets bans.features, which the lockfile doesn't answer\n"
    );
    assert_eq!(err, format!("{left}lock-rules: 0 change(s), 1 problem(s), 1 it can't tell\n"));

    // Only a Cargo.toml shows a wildcard dependency, and here any of them may have one now.
    write("deny.toml", "[bans]\nwildcards = \"deny\"\n");
    std::fs::create_dir_all(root.join("crates/app")).expect("mkdir");
    write("crates/app/Cargo.toml", "[dependencies]\na = \"1\"\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "four"]);
    assert_eq!(run(&["--deny-toml", "deny.toml"]).0, Some(0));
    write("crates/app/Cargo.toml", "[dependencies]\na = \"*\"\n");
    let wildcard = "! can't tell: only a Cargo.toml shows a wildcard dependency (bans.wildcards), and the change may touch one\n";
    let (code, out, _) = run(&["--deny-toml", "deny.toml"]);
    assert_eq!((code, out.as_str()), (Some(2), wildcard), "from the disk");
    git(&root, &["commit", "-qam", "five"]);
    let (code, out, _) = run(&["--deny-toml", "deny.toml", "--base", "HEAD^", "--head", "HEAD"]);
    assert_eq!((code, out.as_str()), (Some(2), wildcard), "from commits");
    assert_eq!(run(&["--deny-toml", "deny.toml"]).0, Some(0));

    write("deny.toml", "[bans]\ndenny = []\n");
    assert_eq!(run(&["--deny-toml", "deny.toml"]).0, Some(2), "a key cargo-deny doesn't know");
    assert_eq!(run(&["--deny-toml", "missing.toml"]).0, Some(2));
}

/// A repository whose lockfile holds a banned crate that `app` needs only for a feature, so that nothing but a manifest says
/// whether it counts. `more` adds to it before the commit.
fn banned(name: &str, more: impl Fn(&Path)) -> std::path::PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("manifests").join(name);
    let _ = std::fs::remove_dir_all(&root);
    put(&root, "app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\na = { version = \"1\", optional = true }\n");
    put(&root, "ws/ci/note", "");
    put(&root, "docs/note", "");
    put(&root, ".gitignore", "target\nlocal\n");
    put(&root, "ws/deny.toml", "[bans]\ndeny = [\"a\"]\n");
    let a = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let lock = format!("version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n{a}");
    put(&root, "ws/Cargo.lock", &lock);
    more(&root);
    git(&root, &["init", "-q"]);
    git(&root, &["config", "core.fileMode", "true"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);
    root
}

fn put(root: &Path, file: &str, text: &str) {
    let path = root.join(file);
    std::fs::create_dir_all(path.parent().expect("a folder")).expect("mkdir");
    std::fs::write(path, text).expect("write");
}

fn link(root: &Path, to: &str, file: &str) {
    std::os::unix::fs::symlink(to, root.join(file)).expect("link");
}

/// The exit code for the folder `ws`, and what it says on stderr.
fn judged(root: &Path, args: &[&str]) -> (Option<i32>, String) {
    let mut run = Command::new(env!("CARGO_BIN_EXE_lock-rules"));
    let out = run.args(["--deny-toml", "deny.toml"]).args(args).current_dir(root.join("ws")).output().expect("run lock-rules");
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The exit codes after `edit`: from the disk, and then from commits.
fn after(name: &str, more: impl Fn(&Path), edit: impl Fn(&Path)) -> [Option<i32>; 2] {
    let root = banned(name, more);
    edit(&root);
    let disk = judged(&root, &[]).0;
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "--allow-empty", "-qm", "two"]);
    [disk, judged(&root, &["--base", "HEAD^", "--head", "HEAD"]).0]
}

const NEEDED: &str = "[package]\nname = \"app\"\n[dependencies]\na = \"1\"\n";
const PROVEN: [Option<i32>; 2] = [Some(0); 2];
const UNSURE: [Option<i32>; 2] = [Some(2); 2];

#[test]
fn the_same_manifests_are_proven_to_be_the_same() {
    let plain = |_: &Path| {};
    assert_eq!(after("nothing", plain, plain), PROVEN);
    assert_eq!(after("other", plain, |root| put(root, "app/src/lib.rs", "")), PROVEN, "another file");
    let mode = |root: &Path| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("app/Cargo.toml"), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    };
    assert_eq!(after("mode", plain, mode), PROVEN, "cargo reads the same bytes");
    let links = |root: &Path| {
        link(root, "ws/deny.toml", "deny.toml");
        link(root, "../docs", "ws/docs");
    };
    assert_eq!(after("harmless", links, plain), PROVEN, "links that lead to no manifest");
    let built = |root: &Path| {
        put(root, "target/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n");
        put(root, "target/package/x/Cargo.toml", "");
    };
    assert_eq!(after("built", plain, built), PROVEN, "what cargo built");
}

#[test]
fn a_manifest_that_is_not_the_same_is_never_passed_in_silence() {
    let plain = |_: &Path| {};
    assert_eq!(after("changed", plain, |root| put(root, "app/Cargo.toml", NEEDED)), UNSURE);
    assert_eq!(after("added", plain, |root| put(root, "new/Cargo.toml", NEEDED)), UNSURE);
    assert_eq!(after("deleted", plain, |root| std::fs::remove_file(root.join("app/Cargo.toml")).expect("remove")), UNSURE);
    assert_eq!(after("renamed", plain, |root| std::fs::rename(root.join("app"), root.join("app2")).expect("rename")), UNSURE);
    assert_eq!(after("ignored", plain, |root| put(root, "local/Cargo.toml", NEEDED))[0], Some(2), "git ignores it and cargo doesn't");

    for file in [".cargo/config.toml", "ws/.cargo/config"] {
        let patch = |to: &str| format!("[patch.crates-io]\nx = {{ path = \"{to}\" }}\n");
        let name = format!("patch-{}", file.len());
        assert_eq!(after(&name, |root| put(root, file, &patch("one")), |root| put(root, file, &patch("two"))), UNSURE, "{file}");
    }
    let include = |root: &Path| put(root, ".cargo/config.toml", "include = [\"more.toml\"]\n");
    assert_eq!(after("include", include, |root| put(root, ".cargo/more.toml", "x = 1")), UNSURE, "a file of any name");
}

#[test]
fn a_manifest_behind_a_link_or_a_submodule_is_never_passed_in_silence() {
    let manifest = |root: &Path| {
        put(root, "manifests/b.toml", "");
        put(root, "b/note", "");
        link(root, "../manifests/b.toml", "b/Cargo.toml");
    };
    assert_eq!(after("link", manifest, |root| put(root, "manifests/b.toml", NEEDED)), UNSURE);
    let same = |_: &Path| {};
    assert_eq!(
        after("link-swapped", same, |root| {
            std::fs::rename(root.join("app/Cargo.toml"), root.join("app/real")).expect("rename");
            link(root, "real", "app/Cargo.toml");
        }),
        UNSURE
    );
    for (name, to, file) in [
        ("folder", "app", "b"),
        ("config", "docs", ".cargo"),
        ("outside", "../../x", "b"),
        ("absolute", "/nowhere", "b"),
        ("dangling", "nowhere", "b"),
        ("through", "ws/ci/../..", "b"),
        ("root", ".", "b"),
    ] {
        assert_eq!(after(name, |root| link(root, to, file), same), UNSURE, "{name}: {file} -> {to}");
    }
    let chain = |root: &Path| {
        link(root, "docs", "one");
        link(root, "one", "two");
    };
    assert_eq!(after("chain", chain, same), UNSURE, "a link to a link");

    let root = banned("submodule", same);
    git(&root, &["update-index", "--add", "--cacheinfo", "160000,0123456789012345678901234567890123456789,sub"]);
    git(&root, &["commit", "-qm", "two"]);
    let (code, err) = judged(&root, &[]);
    assert_eq!(code, Some(2));
    assert!(err.contains("can't prove that the manifests are the same: sub is a submodule"), "{err}");
}

#[test]
fn the_users_git_settings_change_no_answer() {
    let root = banned("settings", |root| put(root, ".gitattributes", "Cargo.toml -diff\n"));
    git(&root, &["config", "diff.relative", "true"]);
    git(&root, &["update-index", "--assume-unchanged", "app/Cargo.toml"]);
    assert_eq!(judged(&root, &[]).0, Some(0));
    put(&root, "app/Cargo.toml", NEEDED);
    assert_eq!(judged(&root, &[]).0, Some(2), "diff.relative, in a folder beside the manifest");

    let root = banned("pathspecs", |_| {});
    put(&root, "app/Cargo.toml", NEEDED);
    for name in ["GIT_LITERAL_PATHSPECS", "GIT_ICASE_PATHSPECS", "GIT_NOGLOB_PATHSPECS"] {
        let mut run = Command::new(env!("CARGO_BIN_EXE_lock-rules"));
        let out = run.args(["--deny-toml", "deny.toml"]).env(name, "1").current_dir(root.join("ws")).output().expect("run lock-rules");
        assert_eq!(out.status.code(), Some(2), "{name}");
    }
}

#[test]
fn a_shallow_clone_answers_only_for_the_commits_it_has() {
    let root = banned("whole", |_| {});
    put(&root, "ws/ci/note", "new");
    git(&root, &["commit", "-qam", "two"]);
    let from = format!("file://{}", root.display());
    for (depth, code) in [("2", 0), ("1", 2)] {
        let name = format!("../shallow-{depth}");
        let _ = std::fs::remove_dir_all(root.join(&name));
        git(&root, &["clone", "-q", "--depth", depth, &from, &name]);
        assert_eq!(judged(&root.join(&name), &["--base", "HEAD^"]).0, Some(code), "depth {depth}");
    }
}

/// A repository with one crate from crates.io and a `deny.toml` that denies unknown registries, committed.
fn configured(name: &str, more: impl Fn(&Path)) -> std::path::PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("configs").join(name);
    let _ = std::fs::remove_dir_all(&root);
    let a = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    put(&root, "Cargo.lock", &format!("version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n{a}"));
    put(&root, "Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\na = \"1\"\n");
    put(&root, "deny.toml", "[sources]\nunknown-registry = \"deny\"\n");
    more(&root);
    git(&root, &["init", "-q"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "one"]);
    root
}

/// The exit code and what is printed, from the disk and then from commits, after `edit`. `home` is `CARGO_HOME`.
fn configured_after(root: &Path, home: Option<&str>, edit: impl Fn(&Path)) -> [(Option<i32>, String); 2] {
    configured_runs(root, home, &[], edit).map(|(code, out, _)| (code, out))
}

/// The exit code, stdout and stderr, from the disk and then from commits, after `edit`, with these arguments.
fn configured_runs(root: &Path, home: Option<&str>, args: &[&str], edit: impl Fn(&Path)) -> [(Option<i32>, String, String); 2] {
    edit(root);
    let run = |more: &[&str]| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_lock-rules"));
        run.args(["--deny-toml", "deny.toml"]).args(args).args(more).current_dir(root).env_remove("CARGO_HOME");
        if let Some(home) = home {
            run.env("CARGO_HOME", root.join(home));
        }
        let out = run.output().expect("run lock-rules");
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let disk = run(&[]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "--allow-empty", "-qm", "two"]);
    [disk, run(&["--base", "HEAD~1", "--head", "HEAD"])]
}

const MIRROR: &str = "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nregistry = \"https://mirror.example/index\"\n";

fn not_allowed(file: &str) -> String {
    format!(
        "! source-not-allowed: detected 'registry' source not explicitly allowed: https://mirror.example/index \
         (source.crates-io.replace-with in {file})\n"
    )
}

#[test]
fn a_new_cargo_config_beside_a_cache_tag_is_reported() {
    let root = configured("cache-tag", |_| {});
    let found = configured_after(&root, None, |root| {
        put(root, ".cargo/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n");
        put(root, ".cargo/config.toml", MIRROR);
    });
    let line = not_allowed(".cargo/config.toml");
    assert_eq!(found, [(Some(1), line.clone()), (Some(1), line)], "from the disk and from commits");
}

#[test]
fn a_new_cargo_config_in_a_plain_folder_is_reported() {
    let vendored = "[source.crates-io]\nreplace-with = \"vendored\"\n[source.vendored]\ndirectory = \"vendor\"\n";
    for (name, file) in [("plain", ".cargo/config.toml"), ("old-name", ".cargo/config"), ("below", "crates/x/.cargo/config.toml")] {
        let root = configured(name, |_| {});
        let found = configured_after(&root, None, |root| put(root, file, MIRROR));
        let line = not_allowed(file);
        assert_eq!(found, [(Some(1), line.clone()), (Some(1), line)], "{file}");
        let root = configured(&format!("{name}-vendored"), |_| {});
        let [(disk, out), (commits, _)] = configured_after(&root, None, |root| put(root, file, vendored));
        assert_eq!((disk, commits), (Some(2), Some(2)), "{file}");
        let vendor = file.replace(".cargo/config.toml", "vendor").replace(".cargo/config", "vendor");
        assert!(out.contains(&format!("leads to the directory {vendor}, and the lockfile doesn't show what is in it")), "{out}");
    }
}

#[test]
fn a_tracked_cargo_home_is_read_when_it_is_cargo_home() {
    let root = configured("cargo-home", |root| put(root, "cargo-home/env", ""));
    let found = configured_after(&root, Some("cargo-home"), |root| put(root, "cargo-home/config.toml", MIRROR));
    let line = not_allowed("cargo-home/config.toml");
    assert_eq!(found, [(Some(1), line.clone()), (Some(1), line)]);
    let root =
        configured("cargo-home-tagged", |root| put(root, "cargo-home/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n"));
    let [(disk, _), _] = configured_after(&root, Some("cargo-home"), |root| put(root, "cargo-home/config.toml", MIRROR));
    assert_eq!(disk, Some(1), "a cache tag doesn't hide it");
}

#[test]
fn a_cargo_config_change_that_does_nothing_to_sources_passes() {
    let root = configured("harmless-config", |root| put(root, ".cargo/config.toml", "[alias]\nc = \"check\"\n"));
    let found =
        configured_after(&root, None, |root| put(root, ".cargo/config.toml", "[alias]\nc = \"check --all-targets\"\n[build]\njobs = 4\n"));
    assert_eq!(found, [(Some(0), String::new()), (Some(0), String::new())]);
}

#[test]
fn an_unchanged_cargo_config_is_not_reported() {
    let root = configured("unchanged-config", |root| {
        put(root, ".cargo/config.toml", MIRROR);
        put(root, "cargo-home/config.toml", "paths = [\"../a\"]\n");
    });
    let found = configured_after(&root, Some("cargo-home"), |root| put(root, "src/lib.rs", ""));
    assert_eq!(found, [(Some(0), String::new()), (Some(0), String::new())]);
}

/// A second workspace in `b`, with the same lockfile.
fn workspace_b(root: &Path) {
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
    put(root, "b/Cargo.lock", &lock);
    put(root, "b/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\na = \"1\"\n");
}

/// Whatever another folder had, the configuration that cargo reads in `b` is what counts for `b/Cargo.lock`.
fn in_b(name: &str, more: impl Fn(&Path), edit: impl Fn(&Path)) -> [(Option<i32>, String, String); 2] {
    let root = configured(name, |root| {
        workspace_b(root);
        more(root);
    });
    configured_runs(&root, None, &["--lock", "b/Cargo.lock"], edit)
}

fn reported(file: &str) -> [(Option<i32>, String, String); 2] {
    let line = format!(
        "! source-not-allowed: detected 'registry' source not explicitly allowed: https://mirror.example/index \
                        (source.crates-io.replace-with in {file})\n"
    );
    let summary = "lock-rules: left to cargo-deny: advisories, licenses\n\
                   lock-rules: 0 change(s), 1 problem(s)\n";
    let one = (Some(1), line, summary.to_owned());
    [one.clone(), one]
}

#[test]
fn a_replacement_another_workspace_had_is_reported_in_this_one() {
    let m2 = "[source.crates-io]\nreplace-with = \"m2\"\n[source.m2]\nregistry = \"https://mirror.example/index\"\n";
    let found = in_b("two-workspaces", |root| put(root, "a/.cargo/config.toml", MIRROR), |root| put(root, "b/.cargo/config.toml", m2));
    assert_eq!(found, reported("b/.cargo/config.toml"));
}

#[test]
fn a_replacement_moved_up_to_the_root_is_reported_below_it() {
    let found = in_b(
        "moved-to-root",
        |root| put(root, "a/.cargo/config.toml", MIRROR),
        |root| {
            std::fs::remove_dir_all(root.join("a/.cargo")).unwrap();
            put(root, ".cargo/config.toml", MIRROR);
        },
    );
    assert_eq!(found, reported(".cargo/config.toml"));
}

#[test]
fn a_replacement_farther_away_is_reported_once_the_nearer_one_is_gone() {
    let ok = "[source.crates-io]\nreplace-with = \"ok\"\n[source.ok]\nregistry = \"https://ok.example/index\"\n";
    let more = |root: &Path| {
        put(
            root,
            "deny.toml",
            "[sources]\nunknown-registry = \"deny\"\nallow-registry = [\"https://ok.example/index\", \"https://github.com/rust-lang/crates.io-index\"]\n",
        );
        put(root, ".cargo/config.toml", MIRROR);
        put(root, "b/.cargo/config.toml", ok);
    };
    let found = in_b("nearer-gone", more, |root| std::fs::remove_dir_all(root.join("b/.cargo")).unwrap());
    assert_eq!(found, reported(".cargo/config.toml"));
}

#[test]
fn a_manifest_that_the_lockfile_no_longer_fits_is_never_passed_in_silence() {
    let toml = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\na = \"1\"\n";
    let policy = "[bans]\ndeny = [\"itoa\"]\n";
    let start = |name: &str| {
        configured(name, |root| {
            put(root, "Cargo.toml", toml);
            put(root, "deny.toml", policy);
        })
    };
    let line = "! can't tell: the lockfile doesn't fit Cargo.toml, so cargo would change it: app needs itoa 1\n";
    let root = start("unfit");
    let runs = configured_after(&root, None, |root| put(root, "Cargo.toml", &format!("{toml}itoa = \"1\"\n")));
    assert_eq!(runs, [(Some(2), line.into()), (Some(2), line.into())]);
    let fits = |root: &Path| put(root, "Cargo.toml", &format!("{toml}[lints.rust]\nunsafe_code = \"forbid\"\n"));
    assert_eq!(configured_after(&start("still-fits"), None, fits), [(Some(0), String::new()), (Some(0), String::new())]);

    // A member takes a dependency from the workspace: only the root's manifest changes, and not the member's.
    let root = configured("unfit-shared", |root| {
        put(root, "deny.toml", policy);
        put(root, "Cargo.toml", "[workspace]\nmembers = [\"app\"]\n[workspace.dependencies]\na = \"1\"\n");
        put(root, "app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\na.workspace = true\n");
    });
    let line = "! can't tell: the lockfile doesn't fit app/Cargo.toml, so cargo would change it: app needs a 2\n";
    let edit = "[workspace]\nmembers = [\"app\"]\n[workspace.dependencies]\na = \"2\"\n";
    assert_eq!(configured_after(&root, None, |root| put(root, "Cargo.toml", edit)), [(Some(2), line.into()), (Some(2), line.into())]);

    // Only the root's `[patch]` says that the lockfile holds this crate, and the root doesn't change.
    let vendored = |more: &str| {
        let optional = "[dependencies]\nitoa = { version = \"1\", optional = true }\n";
        format!("[package]\nname = \"a\"\nversion = \"1.0.0\"\n{optional}[features]\nx = [\"itoa\"]\n{more}")
    };
    let root = configured("unfit-vendored", |root| {
        put(root, "deny.toml", policy);
        put(root, "Cargo.toml", &format!("[workspace]\n{toml}[patch.crates-io]\na = {{ path = \"vendor/a\" }}\n"));
        put(root, "vendor/a/Cargo.toml", &vendored(""));
        let app = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n";
        put(root, "Cargo.lock", &format!("version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n{app}"));
    });
    for (code, out) in configured_after(&root, None, |root| put(root, "vendor/a/Cargo.toml", &vendored("default = [\"x\"]\n"))) {
        assert_eq!(code, Some(2));
        assert!(out.contains("vendor/a/Cargo.toml now asks for other features"), "{out}");
    }

    let root = start("unfit-link");
    let runs = configured_after(&root, None, |root| {
        put(root, "b/real", "");
        link(root, "real", "b/Cargo.toml");
    });
    for (code, out) in runs {
        assert_eq!(code, Some(2));
        assert!(out.contains("b/Cargo.toml is a link to real"), "{out}");
    }
}

#[test]
fn a_patch_in_cargos_configuration_says_what_the_lockfile_holds() {
    let app = |a: &str| {
        format!("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\na = \"{a}\"\n[workspace]\nexclude = [\"vendor\"]\n")
    };
    let vendored = |more: &str| {
        let optional = "[dependencies]\nitoa = { version = \"1\", optional = true }\n";
        format!("[package]\nname = \"a\"\nversion = \"1.0.0\"\n{optional}[features]\nx = [\"itoa\"]\n{more}")
    };
    let patch = "[patch.crates-io]\na = { path = \"vendor/a\" }\n";
    // In a `CARGO_HOME` too, whose paths start at the folder that it is in.
    for (config, home) in [(".cargo/config.toml", None), ("home/config.toml", Some("home"))] {
        let start = |name: &str| {
            configured(&format!("patched-{name}-{}", home.unwrap_or("folder")), |root| {
                put(root, "deny.toml", "[bans]\ndeny = [\"itoa\"]\n");
                put(root, "Cargo.toml", &app("1"));
                put(root, "vendor/a/Cargo.toml", &vendored(""));
                put(root, config, patch);
                let ours = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n";
                put(root, "Cargo.lock", &format!("version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n{ours}"));
            })
        };
        let runs = configured_after(&start("fits"), home, |root| put(root, "Cargo.toml", &app("1.0.0")));
        assert_eq!(runs, [(Some(0), String::new()), (Some(0), String::new())]);
        for (code, out) in
            configured_after(&start("feature"), home, |root| put(root, "vendor/a/Cargo.toml", &vendored("default = [\"x\"]\n")))
        {
            assert_eq!(code, Some(2));
            assert!(out.contains("vendor/a/Cargo.toml now asks for other features"), "{out}");
        }
        // No manifest changes.
        for (code, out) in configured_after(&start("gone"), home, |root| put(root, config, "")) {
            assert_eq!(code, Some(2));
            assert!(out.contains("app needs a 1"), "{out}");
        }
    }
}
