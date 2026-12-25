# Trial on five public repositories

lock-rules on the last 50 commits, merges left out, that changed each lockfile of five Rust repositories outside
tinkworks. Run on 2026-12-23 on a busy M3 Max, with lock-rules built from
[47f93be](https://github.com/tinkworks/lock-rules/commit/47f93be) (0.5.5 before its release), on local clones. Nothing was
pushed or opened there, and none of their code was built or run.

| Repository, at | Why this one | Packages in `Cargo.lock` |
| --- | --- | --- |
| [sharkdp/fd](https://github.com/sharkdp/fd) d5e5384 | A single crate | 89 |
| [sharkdp/bat](https://github.com/sharkdp/bat) 61398f0 | A build script | 300 |
| [rustls/rustls](https://github.com/rustls/rustls) e3b09ee | Two lockfiles in use, and a `deny.toml` | 293, and 23 in `fuzz/` |
| [GitoxideLabs/gitoxide](https://github.com/GitoxideLabs/gitoxide) 3f41593 | A workspace of 76 crates, and a `deny.toml` | 651 |
| [nushell/nushell](https://github.com/nushell/nushell) b943278 | A git dependency in its recent history | 1,045 |

## Without configuration

Each commit was compared with its parent. The time is the median and the slowest commit, each commit being the median of 3 runs.

| Lockfile | Commits | Exit 0 | Exit 1 | Exit 2 | Median | Slowest |
| --- | --- | --- | --- | --- | --- | --- |
| fd | 50 | 47 | 3 | 0 | 17 ms | 18 ms |
| bat | 50 | 45 | 2 | 3 | 18 ms | 19 ms |
| rustls | 50 | 46 | 4 | 0 | 19 ms | 23 ms |
| rustls, `fuzz/` | 50 | 47 | 3 | 0 | 16 ms | 17 ms |
| gitoxide | 50 | 46 | 4 | 0 | 21 ms | 22 ms |
| gitoxide, `tests/it/` | 1 | 0 | 0 | 1 | 17 ms | 17 ms |
| gitoxide, `tests/tools/` | 1 | 0 | 0 | 1 | 19 ms | 19 ms |
| nushell | 50 | 45 | 2 | 3 | 25 ms | 27 ms |
| Together | 302 | 276 | 18 | 8 | | |

### What needed a person

18 commits, about 1 in 17, were reported. 17 of them bring in a second or third version of a crate
(the main ones are named here):

| Repository | Commits |
| --- | --- |
| fd | 00fb23ae2 (`syn`), d766e7635 (`hashbrown`), 74c389f84 (`nix`) |
| bat | 2b3d6badd (`defmt`, `syn`), e34595b53 (`bitflags`, `windows-sys`) |
| rustls | 1ac54e354 (`windows-sys` and `windows-link`), 73650cc7f (`synstructure`), 91aebe5d6 (`bindgen`), 852ead088 (`brotli-decompressor` and two more) |
| rustls, `fuzz/` | c1089b2a6 (`getrandom`, `windows-targets`), 5223b307f (`windows-sys`) |
| gitoxide | ecd4606e8 (`windows`), 04886302c (`walkdir`), ff70660df (`windows-sys` and three more), 4b5d3f45a (`brotli`, `env_logger`, `tower-http`, `zstd`) |
| nushell | fc42973b4 (`notify-debouncer-full`), 0925dd1fc (`windows`) |

The other one, 06a704e3c in rustls' `fuzz/Cargo.lock`, takes `rustls-webpki` from a git repository instead of crates.io.

### What it refused to compare

- **bat** c5e6f6aae, 6e6137ce1 and 69f40d9d8: `crossterm` depends on `mio`, and the lockfile has two versions of `mio` without
  saying which.
- **nushell** 868f317b1, 18ff7bc78 and 2402590b8: a dependency names a version of `syn` or `rand` that the lockfile doesn't have.
- **gitoxide**, `tests/it/` and `tests/tools/`: lockfiles in cargo's old format, without a `version` line. Each has one commit.

The first six are lockfiles that contradict themselves, so exit 2 is the right answer. It is also all that lock-rules says about them: in
c5e6f6aae the checksum of `smallvec` 1.13.2 changes too, to one that isn't the one on crates.io, and the message names only
`mio`. The checksum is gone again in 69f40d9d8, which regenerates the lockfile. Since this trial, the message names such a
checksum too ([#84](https://github.com/tinkworks/lock-rules/issues/84)).

### Checked by a second program

A separate Python script read both lockfiles of each commit with a TOML parser and looked for new duplicates, new sources and changed
checksums. For the 294 commits that lock-rules compared, both agree on which crates are duplicated and on whether there is a new
source or a changed checksum. There were no crashes.

## With `--deny-toml`

rustls and gitoxide have a `deny.toml`. The same 50 commits of each main lockfile, judged by it:

| Lockfile | Exit 0 | Exit 1 | Exit 2 | Median | Slowest |
| --- | --- | --- | --- | --- | --- |
| rustls | 50 | 0 | 0 | 67 ms | 144 ms |
| gitoxide | 48 | 0 | 2 | 53 ms | 64 ms |

The two it can't tell, ff70660df and d0e5a138a, change the licenses in `deny.toml`, which a lockfile doesn't answer. The duplicates above
are warnings here, since neither file forbids them.

**Did it pass something that cargo-deny refused?** Not where the answer is known. cargo-deny wasn't run for this trial: it
starts cargo inside the repository, whose configuration can name programs to run. Both projects run it in their own CI, so
their published results were read instead (rustls' `audit` job and gitoxide's `policy` job). 42 of the 100 commits have a finished
one, 30 in rustls and 12 in gitoxide. cargo-deny passed all 42, and so did lock-rules. The other 58 have none, since CI doesn't run on
every commit of a branch, or it was cancelled. No commit that cargo-deny refused was among them, so this shows no false alarm
but doesn't test a miss. `tests/cargo_deny.rs` does, on generated changes.

## What came of it

- 9 commits in nushell and 1 in rustls' `fuzz/` change where a package comes from and not its version. lock-rules 0.5.4 printed them
  as `reedline 0.53.0 -> 0.53.0`. Now both sources are shown, with their commits
  ([#80](https://github.com/tinkworks/lock-rules/issues/80)).
- No answer was wrong and no run was slow: the slowest took 144 ms.

## Run it again

In a clone of one of them, for one lockfile:

```bash
lock=Cargo.lock
git log --no-merges --format=%H -50 -- "$lock" | while read -r c; do
  lock-rules --base "$c^" --head "$c" --lock "$lock" >/dev/null 2>&1   # add --deny-toml deny.toml for the second table
  echo "$? $c"
done
```

The published results of a commit: `gh api --paginate repos/rustls/rustls/commits/<commit>/check-runs`.
