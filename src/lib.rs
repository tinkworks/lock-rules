//! Shows what a change did to `Cargo.lock`, and finds the parts that need a person.
//!
//! This is the library behind the `lock-rules` command. It takes the text of lockfiles, and of a `deny.toml` for
//! [`deny`], and returns its answer: it doesn't read files, run git, print or exit. Turn the default features off to leave
//! out what only the command needs.
//!
//! Changes, findings and errors are lines for people, and a later version may word them differently. They hold names from
//! the lockfile, and one from [`compare`] or [`stale`] starts with one. A package can be called `::error::x`, which GitHub
//! obeys at the start of a line, or hold markup. So put something in front of a line in a log, as the command does, and
//! escape it for anything else.
//!
//! The time can grow with the number of packages times the number of dependencies. A real lockfile takes milliseconds, but
//! limit the size of one that you don't trust: a crafted one of 1 MB can take seconds. An answer never holds more than 4 MB.
//!
//! ```
//! use lock_rules::{Kind, Lock, compare};
//!
//! let package = |version| format!("[[package]]\nname = 'a'\nversion = '{version}'\nsource = 'registry+https://x'\n");
//! let old = Lock::parse(&format!("version = 4\n{}", package("1.0.0")))?;
//! let new = Lock::parse(&format!("version = 4\n{}{}", package("1.0.0"), package("2.0.0")))?;
//!
//! let report = compare(&old, &new, &[], &[])?;
//! assert_eq!(report.changes, ["+ a 2.0.0"]);
//! assert_eq!(report.problems, ["a: now locked in 2 versions, 1.0.0 and 2.0.0"]);
//!
//! // The same finding as a warning, or not at all.
//! assert_eq!(compare(&old, &new, &[], &[Kind::Duplicate])?.warnings, report.problems);
//! assert!(compare(&old, &new, &["a".to_owned()], &[])?.problems.is_empty());
//! # Ok::<(), lock_rules::Error>(())
//! ```

#![warn(missing_docs)]
#![warn(clippy::print_stdout, clippy::print_stderr, clippy::exit)]

mod above;
mod deny;
mod diff;
mod stale;

pub use deny::{Denied, Deny, Manifests, cargo_config, cargo_manifests, deny, needs_every_manifest};
pub use diff::{Kind, Lock, Report, compare};
pub use stale::{Stale, stale};

/// Why a lockfile or a configuration can't be read or compared.
///
/// Its text can quote any part of either, control characters too, so escape it before you print it.
#[derive(Debug)]
pub struct Error(String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
