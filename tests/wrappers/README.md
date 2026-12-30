# Host wrapper checks

Run the [CLI fixture](host.py) as described in [TESTS.md](../../TESTS.md).
Its fake tools log individual arguments and return a distinctive exit code.
It exercises the installer, launcher, verifier and remover in a temporary
home. It exercises the agent default without system writes by disabling
both system exports and selecting `--home-only`. A local agent launches a
second command to check PATH ordering and argument preservation. Direct
and symlinked project tools must stop activation. The local `sfw` stand-in records calls and delegates to the selected
executable without contacting Socket. The [Go cases](../../internal/wrapper/args_test.go)
cover subcommands, aliases, flag values, passthrough arguments and policy
parsing. Run them with `go test ./internal/wrapper`.

## Manual checks with real tools

Measured on Ubuntu 24.04.5 amd64 as an ordinary user on 2026-12-29,
using the wrapper changes based on `d9aa4c84`. The underlying tools were
staged outside the worktree. A personal apply in a disposable home used
`--wrappers --release-age-hours=71`. The control PATH omitted the wrapper
directory and the test PATH placed it first. All package registry fixtures
used loopback. The tests used fresh working directories and empty caches
for package fetches.

| Tool | Fixture | Control | With wrappers |
|---|---|---|---|
| Bun 1.4.5 | `bun run index.ts` importing a missing package, `bun x` and `bunx` for a missing executable, local registry returning 404 | One registry request per command | Zero requests for all three commands |
| Deno 2.9.2 | `deno x npm:sch-fixture` for a seven-day-old package with a CLI and a postinstall marker | CLI ran and marker appeared | CLI ran and marker was absent |
| Deno 2.9.2 | Same package advertised as one day old | CLI ran and marker appeared | Only metadata requested, tarball never fetched |
| Composer 2.11.4, PHP 8.3.6 | `dump-autoload` with a `post-autoload-dump` marker, and `composer test` with a separate marker | Automatic hook ran | Automatic hook skipped, explicit test ran |
| Cargo 1.75.0 | Offline build of a local crate without dependencies | The explicit `generate-lockfile --offline` operation remained available | Missing lockfile stopped the build, then the build passed with the generated lockfile |

After refresh, a home-only dry run and removal left the original tools
in place. The fixture separately checks preservation of an edited copy.
These fixtures do not establish runtime behavior on macOS, results from a live
Socket service or coverage of versions outside this table. The [pip
comparison](../../docs/v3/pip-compatibility.md) has its own reproducible test.

## Deno flag compatibility

On 2026-12-30, Deno 2.8.2 on Ubuntu 22.04 and 24.04, Debian 12 and 13,
and AlmaLinux 9 rejected `--ignore-scripts` on `deno x` and
`--minimum-dependency-age` on `deno info local.ts`. Both commands stopped
before any download. A version check based on the native npmrc setting
alone misses this distinction.

On Debian 12 amd64, versions 2.8.3, 2.9.0, 2.9.1, 2.9.2, 2.9.3 and
2.9.10 passed the local info check and both age cases for the loopback
package above. Use a fresh Deno cache for each case. Check both the
registry request log and the hook marker. A flag error by itself does
not establish that Deno evaluated the age.
