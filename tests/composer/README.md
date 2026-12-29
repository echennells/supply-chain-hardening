# Offline Composer compatibility check

Use a disposable Linux container. The test runs as a regular user with
a synthetic home, no network, no host credentials and no host configuration
mounts. Only the test environment needs Python 3, PHP CLI and strace.
The deployed Go binary embeds the release table. It needs no copy of
the test harness.

## Inputs and execution

1. Build the Linux sch binary at the revision being tested. Use the
   [privilege test image](../privsep/Dockerfile) or an equivalent local
   image with the tools above, a writable home for uid 1000, and a
   working unprivileged strace. Prepare that image separately.
2. Stage the [official Composer release archives](https://getcomposer.org/download/)
   in a dedicated directory as `<version>/composer.phar`. Review the
   published digests and signatures before adding a new release to
   [composer.sha256](../../internal/composer/composer.sha256). Each line
   contains the version, a space and its lowercase SHA-256.
3. From the repository root, set `IMAGE` to the local image name and
   `ARCHIVES` to the absolute path of the staged directory. Run the
   following command with rootless Podman. Only these inputs are mounted.

```sh
podman run --rm --pull=never --network none --user 1000:1000 \
  --cap-drop=all --security-opt=no-new-privileges --pids-limit 120 \
  --cpus 2 --memory 1g --workdir / --env HOME=/home/dev \
  -v "$PWD/sch:/opt/sch:ro" \
  -v "$PWD/internal/composer/composer.sha256:/manifest:ro" \
  -v "$PWD/tests/composer/offline.py:/check.py:ro" \
  -v "$ARCHIVES:/archives:ro" --entrypoint /usr/bin/python3 \
  "$IMAGE" -I -B /check.py /opt/sch /manifest /archives
```

## Reading the results

Every archive must pass the digest check and report the expected version
inside the laboratory container. The test then traces sch during preview,
two home-only applications, repeated verification, a weakened setting,
a modified archive and removal. The 2.11.4 case also checks that a
repeat apply after a build change leaves the file with the managed audit
settings as it is and says so. It checks for Composer and PHP launches,
changes to the home during reads and exposure of synthetic credentials.

A separate test installs a local path plugin into a disposable directory.
Its activation touches a marker in that directory.
The explicitly approved control must run. With the original plugin policy
Composer must refuse that plugin and leave the marker absent. For versions
with a cooldown, `WAIT` records fresh resolution at 48, 71, 72 and 73 hours
using the [five-release test](../offline/matrix/README.md#wait-boundaries).

The other reference commands use a copy of the settings written by sch.
The project has only local metapackages. Packagist is disabled. Composer
resolves dependencies and writes a temporary lock file without installing
packages. Columns give the release, the version selected with a seven-day
cutoff, the version selected without a cutoff, the result with the newest
version marked abandoned, and whether the synthetic pre-update script ran
when asked to skip it. The control requires the script to run when allowed.

The releases are ten, four and one day old, from 1.0.0 to 1.2.0.
With the settings sch writes, Composer must choose the abandoned 1.2.0
and name it in its output. The control adds `audit.block-abandoned`,
which sch does not write. Composer 2.9.0 then rejected the entire set.
Only the specific blocking diagnostic with no resulting lock file counts
as that outcome. Other tested releases with this feature chose 1.1.0.
Blocking of releases with a known advisory needs a repository that
serves advisories and is not exercised here.
These checks cover the tested settings and operation. They do not exercise
third-party plugins, live registries or arbitrary PHP installations.

## Packaged Composer on Linux

Use an image with its native Composer and PHP packages, Python 3.10 or
later, strace and an empty writable /home/lab owned by uid 1001. Run
once per fresh container for each directory layout. The container
must have only the loopback interface and no host configuration mounts.

```sh
for mode in native xdg; do
  podman run --rm --pull=never --network none --http-proxy=false --user 1001 \
    --cap-drop=all --security-opt=no-new-privileges --pids-limit 120 \
    --cpus 2 --memory 1g --workdir /home/lab --env HOME=/home/lab \
    -v "$PWD/sch:/opt/sch:ro" \
    -v "$PWD/internal/composer/linux.sha256:/packages:ro" \
    -v "$PWD/tests/composer/fingerprint.py:/fingerprint.py:ro" \
    -v "$PWD/tests/composer/offline.py:/tracing.py:ro" \
    -v "$PWD/tests/composer/packages.py:/check.py:ro" \
    --entrypoint /usr/bin/python3 "$IMAGE" -I -B /check.py packaged "$mode"
done
```

The reference phase invokes the packaged tool in separate synthetic
homes. It compares the reported version, home selection with both
directories present, release selection, abandoned release handling and
dispatch of a harmless pre-operations-exec marker with the sch results.
The test supplies the full script skip list and a control omitting that
event. A home-only apply by itself cannot set a parent shell variable.

To review a new package, run /fingerprint.py in the same isolated image.
Check the distribution package provenance separately. Each row in
[linux.sha256](../../internal/composer/linux.sha256) contains version,
layout, interpreter, launcher SHA-256 and implementation SHA-256. The
split layout hashes /usr/share/php/Composer. The legacy layout hashes
/usr/share/composer/src and requires the dot home. The phar layout
hashes /usr/bin/composer.phar. Review the loader and interpreter paths.
Require the behavior checks to pass with the candidate row before
acceptance. A hash match cannot establish PHP compatibility or cover
unrelated dependencies.

Measured on Linux amd64 on 2026-12-19 with Debian 12 and 13, Ubuntu
22.04, 24.04 and 26.04, Alpine 3.23 and 3.24, Fedora 44 and 45. The
two Fedora builds share a row. The release list records specific builds.
A distribution name alone never establishes a match.
