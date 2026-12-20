//! The public API, used as another crate would: nothing here runs the command.

use std::error::Error;

use lock_rules::{Deny, Kind, Lock, Manifests, compare, deny, stale};

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// A lockfile with a crate of ours, `app`, and the versions of `a` it depends on, each with its checksum.
fn lock(app: &str, versions: &[(&str, &str)]) -> Lock {
    let entries: Vec<String> = versions.iter().map(|(version, _)| format!("a {version}")).collect();
    let mut text = format!("version = 4\n[[package]]\nname = 'app'\nversion = '{app}'\ndependencies = {entries:?}\n");
    for (version, checksum) in versions {
        text += &format!("[[package]]\nname = 'a'\nversion = '{version}'\nsource = '{REGISTRY}'\nchecksum = '{checksum}'\n");
    }
    Lock::parse(&text).unwrap()
}

#[test]
fn a_change_is_judged_without_the_command() {
    let (old, new) = (lock("0.1.0", &[("1.0.0", "x")]), lock("0.1.0", &[("1.0.0", "y"), ("2.0.0", "z")]));
    let duplicate = "a: now locked in 2 versions, 1.0.0 (direct) and 2.0.0 (direct)";
    let checksum = "a 1.0.0: the checksum changed but the version didn't";

    let report = compare(&old, &new, &[], &[]).unwrap();
    assert_eq!(report.changes, ["+ a 2.0.0 (direct)"]);
    assert_eq!(report.warnings, [""; 0]);
    assert_eq!(report.problems, [checksum, duplicate]);

    let report = compare(&old, &new, &[], &[Kind::Duplicate, Kind::Source]).unwrap();
    assert_eq!(report.warnings, [duplicate]);
    assert_eq!(report.problems, [checksum]);

    let report = compare(&old, &new, &["a".to_owned()], &[]).unwrap();
    assert_eq!(report.problems, [checksum]);
}

#[test]
fn a_second_lockfile_is_held_against_the_first() {
    let (second, first) = (lock("0.1.0", &[("1.0.0", "x")]), lock("0.2.0", &[("2.0.0", "z")]));
    let found = stale(&second, &first, "the first").unwrap();
    assert_eq!(found.shared, 1);
    assert_eq!(found.problems, ["app: version 0.1.0 here, 0.2.0 in the first", "app: a 1.0.0 here, 2.0.0 in the first"]);
    assert_eq!(stale(&first, &first, "the first").unwrap().problems, [""; 0]);
}

#[test]
fn what_cannot_be_judged_is_an_error_that_a_caller_can_pass_on() {
    let parse = |text: &str| -> Result<Lock, Box<dyn Error + Send + Sync>> { Ok(Lock::parse(text)?) };
    assert_eq!(parse("version = 2").unwrap_err().to_string(), "lockfile version 2 isn't supported (3 and 4 are)");
    assert!(parse("version = ").is_err());

    let dangling = Lock::parse("version = 4\n[[package]]\nname = 'app'\nversion = '0.1.0'\ndependencies = ['b']").unwrap();
    let reason = "\"b\", a dependency of app 0.1.0, matches 0 packages";
    assert_eq!(compare(&dangling, &dangling, &[], &[]).unwrap_err().to_string(), reason);
    assert_eq!(stale(&dangling, &dangling, "x").unwrap_err().to_string(), reason);
}

#[test]
fn a_change_is_judged_by_a_cargo_deny_configuration() {
    let (old, new) = (lock("0.1.0", &[("1.0.0", "x")]), lock("0.1.0", &[("1.0.0", "x"), ("2.0.0", "z")]));
    let policy = Deny::parse("[bans]\nmultiple-versions = \"deny\"\ndeny = [\"a@2\"]").unwrap();
    let found = deny(&old, Some(&policy), &new, &policy, Manifests::Same).unwrap();
    assert_eq!(found.problems, ["banned: crate 'a = 2.0.0' is explicitly banned"]);
    let [unsure] = &found.unsure[..] else { panic!("{found:?}") };
    assert!(unsure.starts_with("duplicate: found 2 duplicate entries for crate 'a': 1.0.0 and 2.0.0; can't tell: "), "{unsure}");
    assert_eq!(found.left, ["advisories", "licenses"]);
    assert_eq!(policy.left(), found.left);
    assert!(Deny::parse("[bans]\nskpi = []").is_err());
}
