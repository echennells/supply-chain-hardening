# Offline uv precedence check

This checks the Linux amd64 Go CLI with uv 0.13.15. It runs twice, once
per standard system file location. Both runs use a fresh home and project,
an unprivileged account and loopback networking only. No host configuration
or credentials are needed.

Prepare the following inputs before running the test.

* A local sch binary for Linux amd64, for example from `make build`.
* The uv executable from the Linux x86-64 glibc wheel for 0.13.15.
  The runner checks the executable digest. Review the version, digest
  and settings output together before updating the fixture.
* A preloaded minimal Debian 13 image with `/usr/bin/python3` (3.13),
  its standard library, no pip or other package managers detected by
  sch, and no preexisting uv configuration. A minimal Debian image
  with only python3 installed without recommended packages works for
  this purpose. The image needs no sch or uv installation.

From the repository root, use rootless Podman with absolute paths.
The image can be supplied by local ID.

```sh
SCH_BIN="$PWD/sch" UV_BIN="$PWD/uv" IMAGE="$IMAGE" sh tests/uv/run.sh
```

The test applies the default policy twice. It checks the rendered UTC
cutoff and reads the actual settings of both `uv lock` and `uv pip compile`.
The [shared pip fixture](../pip/offline.py) serves empty wheels dated
ten days and one day ago. Each resolution must contact this index.

| Session | Expected wheel | Required age row | Ordinary and config exits |
|---|---|---|---|
| Inherited zero-hour system `[pip]` cutoff | 2.0 (one day) | GAP naming the command and system file | 1 and 1 |
| System file disabled | 1.0 (ten days) | WEAK | 0 and 0 |
| Session cutoff of 48 hours | 1.0 (ten days) | WEAK | 0 and 0 |

The test applies with `--block-source-builds`, after it has checked that an
ordinary apply does not write the block. A fourth control adds
`UV_NO_BUILD=false` to the system-disabled case. Both commands must still show the file's build restriction and
the verifier must keep the source-build row at WEAK with PRESENT evidence.

The test fails on unrelated gaps. WEAK with PRESENT evidence reflects
what the verifier can establish from the settings. Only the test actually
resolves a package. It covers this command, version and source combination.
