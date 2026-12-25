# lock-rules

Shows what a change did to `Cargo.lock`, and fails on the parts that need a person. It reads two lockfiles and
nothing else, or also a `deny.toml` if you name one and whether a manifest changed: no network, no compiling.

```console
$ lock-rules --base origin/main
~ hyper 1.12.0 -> 1.13.1
+ rand 0.10.0 (via hyper)
! rand: now locked in 2 versions, 0.9.2 (needed by tokio-util, via tokio) and 0.10.0 (via hyper)
lock-rules: 2 change(s), 1 problem(s)
```

## Install

```bash
cargo binstall lock-rules           # a prebuilt binary
cargo install --locked lock-rules   # from source
```

Or unpack `lock-rules-<target>-v<version>.tar.gz` from a [release](https://github.com/tinkworks/lock-rules/releases):
Linux (static, x86-64 and ARM) and macOS (Apple silicon), each with a `.sha256`.

## Use

```bash
lock-rules                                    # the file on disk against HEAD
lock-rules --base origin/main                 # ... against another commit
lock-rules --base v1.0.0 --head v1.1.0        # two commits
lock-rules --lock Cargo.lock --lock desktop/Cargo.lock   # several lockfiles
lock-rules --allow-duplicate syn              # accept a second version of one crate
lock-rules --warn duplicate --warn source     # report those two as warnings, which don't fail
lock-rules --deny-toml deny.toml              # judge duplicates, bans and sources by cargo-deny's configuration
lock-rules --github                           # findings as GitHub annotations
lock-rules stale --lock desktop/Cargo.lock --with Cargo.lock   # a second workspace's lockfile against the first
```

`--base` is compared at its merge base with the new side (`--head`, or `HEAD` for the file on disk), so a branch behind
`main` isn't blamed for what `main` changed since. A new side that is already part of the base has 0 changes, so swapping
the two reports nothing. In a shallow clone the base has to be an ancestor of the new side, as `HEAD^` is on a pull
request's merge commit with `fetch-depth: 2`; anything else needs the full history.

With several `--lock`, each is checked even if another one fails. The changes of each come after a line with its path, and
its summary names it. The highest exit code counts.

A lockfile that the change adds has nothing to be compared with: exit 2. List it in CI once it is on `main`.

Use `--warn` where cargo-deny decides duplicates and sources by its own list of exceptions: the change is still shown,
and the verdict is left to cargo-deny. A changed checksum can't be a warning, and neither can anything `stale` finds.
`--allow-duplicate` still silences a crate altogether.

### By cargo-deny's configuration

`--deny-toml` reports what the change does that a [cargo-deny](https://embarkstudios.github.io/cargo-deny/) configuration
forbids, with cargo-deny's code and words. "Another version" and "a new source" are then warnings, since the configuration
decides about them, and `--allow-duplicate` doesn't change what it decides.

```console
$ lock-rules --base origin/main --deny-toml deny.toml
+ openssl-sys 0.9.111 (via native-tls)
! banned: crate 'openssl-sys = 0.9.111' is explicitly banned (TLS uses rustls)
lock-rules: left to cargo-deny: advisories, licenses, bans.wildcards
lock-rules: 1 change(s), 1 problem(s)
```

| Key | What is reported |
| --- | --- |
| `bans.deny` | `banned`, with `wrappers`, `reason` and `use-instead`; `deny-multiple-versions` |
| `bans.multiple-versions`, `bans.skip-tree` | `duplicate`, at its lint level; `unmatched-skip-root` |
| `bans.skip` | `unmatched-skip` and `unnecessary-skip`. cargo-deny only warns about these two and `unmatched-skip-root`; here they fail |
| `[sources]` | `source-not-allowed`, `git-source-underspecified`, and `unmatched-source` and `unmatched-organization`, at their lint levels |
| `graph.exclude`, `exclude-dev`, `exclude-unpublished` | What they leave out isn't reported. As in cargo-deny 0.22.2, `exclude = ["a"]` means `a` from crates.io and your own `a`, not one from git or another registry |
| `bans.wildcards = "deny"` | `can't tell`, if the change may touch a manifest |
| None: every changed `Cargo.toml` | `can't tell`, if the lockfile no longer fits it |
| `[sources]`, for cargo's configuration | `source-not-allowed` for a source replacement, a registry or a `[patch]`; `can't tell` for what else may change where packages come from |

Both files are compared with the base, so only what the change adds counts: a banned version, a skip that is now of no use,
a repository that isn't allowed, or a duplicate with more uncovered versions than before. If the base has no such file,
everything is new.

cargo-deny looks only at the crates that count. One for another target, for a feature that is off or, among duplicates, for
development only is locked all the same, and a change can make it count. The lockfile doesn't say which do, so the rule is:
**what the lockfile can't prove to be the same before and after is a `can't tell`**. It is proven if no manifest changed, `[graph]`
is written as before, and the crate and everything above it have the same dependents as before, each with the same versions
of it. So a `cargo update` beside a banned crate that was there before passes. One above it, or an edit of any manifest,
doesn't.

The manifests are every `Cargo.toml`, `.cargo/config.toml` and `.cargo/config` in the repository, also one that git ignores.
They didn't change if both sides have the same paths with the same contents. What can't be proven counts as changed, and a
line on stderr says why: one behind a symlink, a symlink to a folder with manifests or out of the repository, a submodule, an
`include` in a configuration, or a file that can't be read. Another worktree or clone inside the repository's folder has
manifests too, so with one there everything on the disk counts as changed; `--head` compares commits only.

cargo's own configuration can change where packages come from while the lockfile stays as it was. So every
`.cargo/config.toml` and `.cargo/config` in the repository, and the `config.toml` and `config` of a `CARGO_HOME` inside it,
are read on both sides, also in a folder marked as a cache. Each lockfile is judged by what cargo reads when it runs in the
lockfile's folder, in each folder above it up to the root (cargo reads the configuration of the folder it runs in, so
`--manifest-path a/Cargo.toml` from the root reads the root's and not `a`'s), or in a folder inside it that has a `.cargo`
folder: each setting from the nearest file, then those above it, then `CARGO_HOME`, and `config` instead of `config.toml`
beside it. A file in another workspace's folder doesn't count, and a file that moves, or one farther away that counts once
a nearer one is gone, is judged where it now counts.
What cargo takes from the same file as before isn't reported. A setting that the change brings in passes only if it does
nothing to where packages come from, as in `[build]`, `[alias]`, `[profile]`, `[target]` and `[env]`. Otherwise:

- A source replacement (`replace-with` in `[source]`) is judged by where it leads in the end, if that isn't where it led
  before. A place that `[sources]` doesn't explicitly allow is `source-not-allowed` with `unknown-registry` or
  `unknown-git` at `deny`, and a `can't tell` at a milder level: the lockfile goes on naming the source it replaces, so
  cargo-deny never sees it. A `directory` or `local-registry`, or a name that no configuration here defines, is a `can't tell`.
- A registry in `[registries]` and a `git` or `registry` in `[patch]` are judged at their level, as the lockfile shows them
  once they are used.
- `paths`, `include` (whether it changed or not), `net.git-fetch-with-cli`, a proxy, a certificate or `ssh` hosts, an alias
  that passes `--config`, a key it doesn't know, a file that isn't TOML and a configuration behind a symlink are a `can't tell`.

These lines come with the lockfile's own, and with `--github` on that lockfile.

A `Cargo.toml` that changes without its lockfile brings in crates that the lockfile doesn't show. cargo-deny lets cargo update
the lockfile first, or fails with `--locked`. Here it is a `can't tell`, for the workspace whose root is in the lockfile's
folder, if the change makes a manifest

- ask for a dependency that its package's entry in the lockfile doesn't have, in that version and from that source, or no
  longer ask for one that is there;
- hold a package or a version of one that isn't locked, or a `[patch]` that isn't;
- turn on a feature of a dependency whose own entry stays the same: the lockfile looks alike whether that needs no other crate
  or nobody updated it. For a path crate that isn't a member, a change to its own `[features]` or to what is optional counts
  too.

Only the manifests that cargo reads for that workspace count: its members, and the crates that a path or a `[patch]` leads to.
A `[patch]` in cargo's configuration counts like one in the manifest, as cargo reads it in the lockfile's folder, and a change
to it alone is looked at too.

```console
$ lock-rules --base origin/main --deny-toml deny.toml
! can't tell: the lockfile doesn't fit Cargo.toml, so cargo would change it: app needs itoa 1
lock-rules: left to cargo-deny: advisories, licenses
lock-rules: 0 change(s), 0 problem(s), 1 it can't tell
```

What can't be told ends in `can't tell` and a reason, and the exit code is 2: run cargo-deny for the answer.

- A ban, a duplicate or a source that was there before, unless it is proven to be the same.
- A new duplicate, unless `multiple-versions-include-dev = true`: cargo-deny doesn't count a version that only
  dev-dependencies need, and the lockfile doesn't say which do.
- `bans.allow`, `features`, `build`, `allow-build-scripts`, `std-replacements`, `workspace-dependencies` and the two
  `default-features` levels, on every change, if they are on.
- A change to `[advisories]`, `[licenses]`, wildcards, or the targets and features of `[graph]`.
- A duplicate that a `skip-tree` covers only if its crate needs it for your targets and features: one that something else
  needs too, or that is further down than a `depth` over 2 surely reaches.
- With `unused-allowed-source = "deny"` or `unused-allowed-org = "deny"`, an entry whose crates may no longer count.
- A crate that `exclude-dev` or the like may leave out, a URL with an IP address, capital
  letters in the host, `%` or another unusual part, and a `file:` repository.

Advisories, licenses and wildcards themselves are never checked, as the line on stderr says: keep cargo-deny on `main` for
them. A change that only edits a manifest is compared too, so run it on those. A key that cargo-deny doesn't know is an error, except inside the sections that aren't read.

The rules are those of cargo-deny 0.22.2 for a graph with every feature and target. Two tests hold them against cargo-deny
(`cargo nextest run --run-ignored only`): on generated lockfiles, and on generated changes, where nothing that cargo-deny
starts to fail on may pass in silence. In a fresh clone of [mek](https://github.com/tinkworks/mek), with
396 packages and 588 files, the check takes 46 and 51 ms and `cargo-deny --offline --locked check bans sources` (0.22.1) 0.61 s
(means of 15 runs each, on a busy M3 Max, 2026-12-20, `hyperfine -N --warmup 2`). It reads every folder of the repository, so
more files take longer.

Most changes end in `can't tell`. Of the last 325 changes to a lockfile, a manifest or a `deny.toml` in 16 of our
repositories, each by its own `deny.toml`, 319 did (2026-12-20, `--base <commit>^ --head <commit>` on up to 60 of each): all 309
that touch a `Cargo.toml`, since each of those files denies wildcards. That was
before symlinks and `.cargo/config.toml` counted, which can only add to it.

### On GitHub

`--github`, on the plain command and on `stale`, prints each `?` line as a `warning` and each `!` line as an `error`
on the path given to `--lock`, so run it from the repository's root. GitHub shows them on the pull request's checks, at
most 10 of each kind per step. Change lines, the summary and the exit codes stay the same. The reason why it can't
compare becomes one `::error title=lock-rules::` line on stderr; a wrong argument is reported as usual.

```console
$ lock-rules --warn duplicate --github
~ hyper 1.12.0 -> 1.13.1
+ rand 0.10.0 (via hyper)
::warning file=Cargo.lock,title=lock-rules::rand: now locked in 2 versions, 0.9.2 (...) and 0.10.0 (via hyper)
::error file=Cargo.lock,title=lock-rules::base64 0.22.1: the checksum changed but the version didn't
```

`stale` takes only `--lock`, `--with` and `--github`, and reads both files from disk. For each crate of yours (no `source`) that both
lockfiles have, it says where `--lock` has fallen behind `--with`.

| Line | Meaning |
| --- | --- |
| `+` `-` `~` | Added, removed, changed. A version on both sides of a `~` line's arrow says where each came from, with the git commit: `~ a 1.0.0 from git+https://github.com/o/a#<commit> -> 1.0.0 from git+https://github.com/o/a#<commit>` |
| `+ ... (direct)` `(via a, b)` | An added crate is a direct dependency of one of yours, or is reached from the direct ones named; more than three are cut to `and N more` |
| `! ... the checksum changed but the version didn't` | The same release now has other contents |
| `! ... now locked in 2 versions` | The change added a duplicate; ones already there don't count. Each version says who holds it: `needed by` the crates right above it, with their version if they have several and left out when `via` says the same, and `direct` or `via` as on a `+` line. Copies of one version say where they come from: `1.0.15 from crates.io (direct) and 1.0.15 from git+https://github.com/o/itoa (via a)` |
| `! held only by the duplicates above, and also in several versions: a, b` | New duplicates that only other new duplicates hold, all on this one line: look at the ones above first |
| `! ... comes from a new source` | A registry or git repository the old lockfile didn't use |
| `! ... comes from a local path, and before only from crates.io` | A crate that the old lockfile had only from a registry or git now has no source, as after a `[patch]` with a `path` or once it is a crate of your own. The lockfile then holds no checksum or commit for it, so look at what is in that folder. Its other versions from a local path say `comes from a local path, like 1.0.0`, the first one. `--warn source` makes it a warning, and so does `--deny-toml` |
| `? ...` | A duplicate or new source that `--warn` turned into a warning; listed after the changes, before the problems, and counted in the summary only when there are some |
| `! banned: ...`, `! duplicate: ...` | `--deny-toml`: what cargo-deny would say, starting with its code |
| `! ...; can't tell: ...` | `--deny-toml`: only cargo-deny can answer this one; exit 2 |
| `! crate: version 0.1.0 here, 0.2.0 in F` | `stale`: the crate's own version differs |
| `! crate: depends on foo here, not in F` | `stale`: `--lock` lists a dependency of the crate that `--with` doesn't |
| `! crate: depends on a published foo here, not in F` | `stale`: both list your own `foo`, but only `--lock` also lists a published `foo` |
| `! crate: base64 0.22.1 here, 0.23.1 in F` | `stale`: both list a dependency at versions that aren't semver-compatible (`0.22` and `0.23`, not `1.0.1` and `1.0.5`) |

`F` is the `--with` path as given. A dependency that is one of your own crates in both is only checked for being
listed; its version is checked as a crate. A published crate of the same name is still compared. If a crate depends on one name at several versions, each needs a
compatible one in `F`. `stale` ends with `lock-rules: N shared crate(s), M problem(s)`.

## As a library

From version 0.4:

```toml
lock-rules = { version = "0.5", default-features = false }   # without what only the command needs
```

```rust
use lock_rules::{Kind, Lock, compare};

let (old, new) = (Lock::parse(&old_text)?, Lock::parse(&new_text)?);
let report = compare(&old, &new, &["syn".to_owned()], &[Kind::Duplicate])?;
// report.changes, report.warnings and report.problems hold one line of text per entry
```

`deny(&old, Some(&Deny::parse(&old_toml)?), &new, &Deny::parse(&new_toml)?, Manifests::Changed)` judges by a cargo-deny
configuration. Pass `None` if the base had none, and `Manifests::Same` only if it is proven that no
`Cargo.toml`, `.cargo/config.toml` or `.cargo/config` differs between the two sides. Its `problems` and `warnings` are cargo-deny's, `unsure` is what only cargo-deny can answer, and
`left` names the checks that are never made here. `cargo_config(&old, &new, "crates/x", None, &deny)` judges a change to cargo's configuration
files, given as their paths and texts on each side. `cargo_manifests(&old, &new, "crates/x", None, &old_lock, &new_lock)` finds
where the lockfile no longer fits the manifests that changed, given in the same way with cargo's configuration files among them;
`needs_every_manifest` says when it has to be given the others too.

`stale(&lock, &with, "Cargo.lock")` is the other check. The library takes text and returns its answer: it doesn't read
files, run git, print or exit.

A finding comes without the `?` or `!` in front, so it starts with a name from the lockfile, which can look like a
GitHub command (`::error::`) or hold markup. Put something in front of it in a log, and escape it elsewhere. An error can
quote any part of the lockfile.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Nothing needs a person |
| 1 | Something does |
| 2 | Can't tell, with `--deny-toml`, whatever else was found; or a configuration that cargo-deny would refuse, at the base too, that has more than 1 MB, nests more than 8 deep, or takes more than 20 million steps to compare. Can't compare: no such commit or file, no merge base of `--base` and the new side, several, or a shallow clone that can't tell, a lockfile version other than 3 and 4 (one without a `version` line is older: `cargo generate-lockfile` writes a new one, and updates the dependencies too), or a `dependencies` entry in the new lockfile that matches no package or several (the reason then also names each checksum that changed without its version). `stale`: such an entry in either lockfile, no crate of yours in both, several of one name, or one file given twice. Either, in any lockfile it reads, the base's too: a package without a name, with a version that isn't one, or listed twice; a `[root]` package or a checksum in `[metadata]`, which cargo hasn't written since version 3 but still obeys, the second by ignoring every checksum; a control character or `##[` in a package's name, version or source, which could forge output, a name or version longer than 128 bytes, an answer of more than 4 MB, or an inline table (a `{` outside a quoted string), which cargo never writes and which can crash the parser |

## Limits

- It doesn't know about advisories or licenses, and about bans and sources only with `--deny-toml`. Keep
  [cargo-deny](https://embarkstudios.github.io/cargo-deny/) on `main`, and without `--deny-toml` on every dependency change.
- `--deny-toml` takes everything in the lockfile for built, so it can report a crate that your features and targets never
  build. It doesn't see what cargo-deny only warns about: that a skip is of use only to such a crate, or an allowed source
  with a level below `deny`, or that a warning is new where there may have been one before. On the 21 of 31 lockfiles of our repositories that cargo-deny
  could load offline (2026-12-20), with every feature, target and dev-dependency on, it found 7 duplicates of 4 crates that
  cargo-deny didn't, all of crates that cargo locks and nothing turns on, and missed none.
- `--deny-toml` sees only the manifests and cargo's configuration in the repository. An edit of these goes unseen: a path
  dependency outside it, cargo's configuration in your home folder (`~/.cargo/config.toml`), in a folder above the
  repository, in `CARGO_*` variables or in `--config`, a `CARGO_HOME` in the repository unless `CARGO_HOME` names it where
  lock-rules runs, and, for the files on disk, a manifest in a folder marked as a cache (`CACHEDIR.TAG`), as cargo's `target`
  is. A `.cargo` folder, a `CARGO_HOME` and the current folder and those above it count whatever marks them.
- Whether the lockfile fits is looked at only with `--deny-toml`, and only for what changed in the manifests and in a `[patch]` of
  cargo's configuration: a lockfile that was edited by hand beside the same manifests passes, and so does one that no longer
  fitted before the change. A manifest behind a symlink that stays the same isn't looked at, nor is a `[patch]` in a `.cargo`
  folder below the lockfile's. Nor is it reported when a removed member leaves crates in the lockfile that nothing else needs:
  an update would only take them away. A build with `--locked` in CI finds these, if it runs where that configuration counts.
- Without `--deny-toml`, cargo's configuration isn't read: a source replacement leaves the lockfile as it was, and passes.
- "Locked in 2 versions" doesn't always mean compiled twice: cargo also locks packages that nothing turns on.
  `cargo tree --workspace --all-features --target all -i num-bigint@0.4.8` prints nothing for one that is never built. With
  `cargo tree` on 18 lockfiles of 9 repositories (2026-12-13), 26 of 259 duplicates are never built in two versions
  ([which, and the command](https://github.com/tinkworks/lock-rules/issues/40#issuecomment-7672353987)).
- The lockfile doesn't say whether a dependency is for dev, build or one platform, so all of them count when naming what brought a crate in.
- A crate reached only through a `[replace]` isn't explained.
- In a `pre-merge-commit` hook, git doesn't say yet what is being merged, so it counts as the branch's change. A
  `pre-commit` hook, and a merge stopped by a conflict or `--no-commit`, are fine.
- The first registry or git source in a lockfile that had none isn't reported.
- `stale`: a dependency `--with` gained and `--lock` needs isn't reported; the lockfile can't tell it from a dev-dependency.
- `stale` takes a crate of yours in each lockfile with one name for the same crate, with the same features: a path crate
  outside the first workspace can list a dependency there that the first doesn't.
- `stale` compares versions, not requirements: a range such as `>=0.14, <0.17` can be reported though both versions fit it,
  and another source or git commit at the same version isn't reported.
- `stale` names a mismatch whoever caused it, so run it when either lockfile changed. It has no base commit, so it can't leave out the mismatches that were there before.

## License

Licensed under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE-FSL.md)
(FSL-1.1-ALv2): the source is available, you may use it for anything except a competing service, and
each version becomes Apache-2.0 two years after its release. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this project by you is licensed the same way.
