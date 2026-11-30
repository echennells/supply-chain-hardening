# supply-chain-hardening v3: the Go core

v3 is a rewrite of this project in Go: one static binary, `sch`. It is being
built in gated steps; v2 (the bash scripts and the Ansible role) stays on main,
unchanged, until v3 reaches parity. **Nothing here hardens a host yet.** This
milestone (step 2) is the core every later step builds on.

## What exists

| Package | What it does |
|---|---|
| `internal/trust` | The one trust rule. A path is trusted for root when it and every directory above it are owned by root and not writable by group or others, and every link on the way is root's; for a non-root caller, the caller's own components count too. Checked by walking from `/` with `openat(O_NOFOLLOW)` and `fstat` on descriptors, links read and followed by the code (at most 40, never `..` above the root). Returns an open handle; a refusal names the component, its owner and its mode. |
| `internal/safefs` | File changes inside trusted directory handles only: create-or-replace (a 0600 `O_EXCL\|O_NOFOLLOW` temporary file, synced, owner and mode set on the descriptor, then `renameat2(RENAME_NOREPLACE)`, or a rename over our own earlier version), move-aside (`tool` to `tool-real`, refused if `tool-real` is anything but our own earlier regular file), a 0600 copy beside the original, a directory maker, and the hard-link rule (no chmod or chown of a file with more than one link that this run did not create). macOS uses `renameatx_np(RENAME_EXCL)`. |
| `internal/plan` | The plan schema (`sch.plan/v1`, JSON) and the executors. The root step applies only steps on the root allowlist (exact `/etc` paths, wrappers for the wrapped tools in root-owned bin directories, our libexec directory and record) whose directory, as the trust walk finds it, is the allowlisted one. A user's steps run in a child process running as that user. `merge_npmrc` is a stub that is always refused. |
| `internal/runas` | Runs user-side work as the user: root re-executes `sch` (`/proc/self/exe` on Linux) with `SysProcAttr.Credential`, a fixed environment and `/` as its directory; root's groups are dropped. No setuid inside the Go runtime. |
| `internal/wrapper` | argv[0] dispatch: under a wrapped tool's name (`npm`, `pip`, `cargo`, ...) `sch` is that tool's wrapper. For now every wrapper refuses, runs nothing, and exits 126. |
| `cmd/sch` | `sch version`, `sch preflight` (prints a small built-in demo plan; writes nothing), `sch apply --plan <file\|-> [--dry-run]`, and a hidden internal subcommand for the runas child. |

Run as root, `sch apply` applies a user's steps only for the account that ran
sudo (`SUDO_UID`); without it, user steps are refused.

## Build

Go 1.25.14, the standard library and `golang.org/x/sys` only. The release
build is reproducible:

```bash
GOTOOLCHAIN=go1.25.14 CGO_ENABLED=0 go build -trimpath -o sch ./cmd/sch
./sch version
./sch preflight | ./sch apply --plan - --dry-run
```

Set `GOOS`/`GOARCH` for `linux/amd64`, `linux/arm64`, `darwin/amd64` or
`darwin/arm64`. Other systems are not supported: the packages do not build there.

## Test

Most tests build fake root trees with files owned by uid 1000 and 65534 and
re-execute the test binary as uid 1000, so they need root. Run as a normal user
they skip; with `SCH_REQUIRE_ROOT_TESTS=1` a skip is a failure. Run them as root
only in a container or a throwaway VM; they touch nothing outside their own
directory under `/tmp`.

```bash
go vet ./...
go test -race ./...                                    # as a user: root tests skip
SCH_REQUIRE_ROOT_TESTS=1 go test -race -count=1 ./...  # as root, in a container
go test -run '^$' -fuzz FuzzLinkTarget -fuzztime 60s ./internal/trust   # as root
```

The fuzz targets are `FuzzOpenPath` and `FuzzLinkTarget` (`internal/trust`),
and `FuzzParse` and `FuzzAllowlistMatch` (`internal/plan`). CI
(`.github/workflows/go.yml`) runs vet for every target, gofmt, the dependency
check, the tests as the runner user and again as root on Linux and macOS, and
builds every target twice from two checkouts with two empty caches, failing if
the two binaries differ.
