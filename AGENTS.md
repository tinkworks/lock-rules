# lock-rules

Shows what a change did to Cargo.lock, and fails on the parts that need a person.

## Map

- `src/lib.rs`: the public API, for tools that call this crate. Text in, answer out: no git, files or printing.
- `src/diff.rs`: parses lockfiles and compares them.
- `src/above.rs`: which direct dependencies each package hangs from, for all of them in a few passes.
- `src/stale.rs`: finds where a second workspace's lockfile is out of step with the first.
- `src/deny.rs`: judges a change by a cargo-deny configuration. `src/deny/config.rs` reads the `deny.toml`, `src/deny/source.rs`
  compares URLs, `src/deny/manifest.rs` holds the lockfile against the manifests that changed (`tests/cargo.rs` holds that
  against cargo). `tests/cargo_deny.rs` holds it against cargo-deny. A new cargo-deny version in `ci.yml` (two places) can change
  the rules: read its changelog, then change the version named in that test, `src/deny.rs` and the README, and run the test.
- `src/main.rs`: the command, a user of the library, and all that clap and anyhow are for. Finds the merge base and
  reads lockfiles from commits with git, in two processes side by side, since starting git is most of the run time.
- `src/manifests.rs`: a module of the command. Proves that no manifest changed, for `--deny-toml`: what isn't proven is a change.

It reports only what the change did. A problem that was there before isn't this change's fault, and belongs to a
check that runs on main. Don't grow into cargo-deny: no advisories, licenses or network, and what the lockfile can't answer
is a "can't tell", never a pass: that includes whether a crate that was locked before already counted.

## Rules

- Work on a branch and open a pull request. Never push to `main`.
- A check answers in under a second. Work grows with the change or the named target, never with the
  size of the repository.
- Never report success for work that didn't happen: no match, no input or an unreadable file is an
  error with its own exit code.
- A new dependency needs a reason: `default-features = false`, only the features used, one version
  of every crate (`deny.toml`).
- No `unsafe`.
- What is `pub` in the library is a promise. Breaking it needs the middle version number raised. CI compares a new
  version with the last release, but doesn't notice a changed type: look for that yourself.
- `tests/cargo.rs` holds the reading of a lockfile against cargo's own: cargo writes some, and what it refuses must be
  refused here.
- Unit tests live in the module. `tests/cli.rs` runs the built binary, `tests/library.rs` uses only the public API.
  Tests write only under `CARGO_TARGET_TMPDIR`.
- A number in the README names the machine, the date and the command that reproduces it.

## Validate

```bash
cargo fmt --check && cargo lint && cargo t
cargo t --run-ignored only   # against cargo-deny 0.22.2, which has to be installed; CARGO_DENY_CASES=all for CI's 800 cases
```

CI also runs the example in the library's docs (`cargo test --doc`), `cargo semver-checks` on a version that isn't
released yet, `cargo deny`, `cargo shear`, actionlint, zizmor, shellcheck, typos and `repo-rules check`, which holds
the rules here that text can check (`repo-rules.toml`). On a pull request that changes the version,
`release-plan` says whether merging it releases. On every pull request, `nagz` looks for clippy's lints in what
the change adds: it is advisory, only warns and never fails the job. `ci` is the one check to require.

## Releasing

Dispatching the Release workflow publishes main's newest green commit, and its bump pull request moves main to the
next version. Do it without asking once the version is ready and has proven its value:
[RELEASING.md](RELEASING.md), which is the same in every tool, says what that takes. The workflow runs the released
release-plan that `ci/tools.txt` pins (`scripts/pinned-binary.sh`), never the one in the tree.

## Main is red

The `ci` job's last step (`ci-verdict/red-main`) reports on a red main the merges since the last green run and the command
that reruns each failed test alone; the run summary lists the merges too. Find the one that broke the test with
[one-unit](https://github.com/tinkworks/one-unit), then fix forward. Name the test as nextest prints it:

```bash
one-unit test lock-rules::cli <name> --range <last green sha>..<red sha>
```

If it passes here at every commit, run it alone in CI, at a commit in that range:

```bash
gh workflow run ci.yml -f job=rust -f ref=<full sha> -f test='test(=name)'
```
