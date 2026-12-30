#!/usr/bin/env bats
# .github/workflows/release.yml and release-sch.yml: which tag starts which of them,
# what they refuse, what they publish, and which release moves the tag that @v2 or
# @v3 stands for. Runs the scripts of the steps, read from the files, with a git
# repository of its own in the place of GitHub's and stubs for gh and go.

load helpers

setup() {
  common_setup
  WF="$BATS_TEST_DIRNAME/../../.github/workflows"
  ORIGIN="$BATS_TEST_TMPDIR/github/o/r"; REPO="$BATS_TEST_TMPDIR/repo"
  export HOME="$TEST_HOME" GIT_CONFIG_NOSYSTEM=1 PATH="$TEST_BIN:$PATH" CALLS="$BATS_TEST_TMPDIR/calls"
  export RUNNER_TEMP="$TEST_TMP" GITHUB_SERVER_URL="file://$BATS_TEST_TMPDIR/github" GITHUB_REPOSITORY=o/r
  : > "$CALLS"
  git init -q --bare "$ORIGIN"; git init -q "$REPO"; cd "$REPO"
  git config user.name t; git config user.email t@example.invalid
  git remote add origin "$ORIGIN"
  # gh answers with the commit of a tag at GitHub and writes down everything else.
  cat > "$TEST_BIN/gh" <<'SH'
#!/bin/sh
echo "$*" >> "$CALLS"
case "$1 $2" in "api repos/o/r/commits/"*) git --git-dir="$ORIGIN" rev-parse "${2#*/commits/}^{commit}" ;; esac
SH
  chmod +x "$TEST_BIN/gh"; export ORIGIN
}

step() { # <workflow> <name of the step>: its script
  python3 -I - "$WF/$1" "$2" <<'PY'
import sys, textwrap
step = open(sys.argv[1], encoding="utf-8").read().split(f"- name: {sys.argv[2]}\n", 1)[1].split("\n      - ", 1)[0]
step = step.split("\n  v3:\n", 1)[0].split("\n  publish:\n", 1)[0]
print(textwrap.dedent(step.split("run: |\n", 1)[1]))
PY
}
version() { # <tag>: a commit of its own with that tag, here and at GitHub
  git commit -q --allow-empty -m "$1"; git tag -a "$1" -m "$1"; git push -q origin "$1"
}
points_at() { git --git-dir="$ORIGIN" log -1 --format=%s "refs/tags/$1"; }

# --- which tag starts what ---------------------------------------------------

@test "the guide and --suggest name the Action of this version" {
  # GitHub only warns about an input that an action does not know, so somebody who copies
  # an example with @v2 gets the older Action without a word.
  run grep -hoE 'uses: echennells/supply-chain-hardening/action(/verify)?@v[0-9]' "$BATS_TEST_DIRNAME/../../action/README.md" "$BATS_TEST_DIRNAME/../../action/harden.sh"
  [ "$status" -eq 0 ]
  [[ "$output" != *"@v2"* && "$output" == *"@v3"* ]]
}

@test "the two readers of a package.yaml are the same, and read what pnpm reads" {
  local d="$BATS_TEST_TMPDIR" r="$BATS_TEST_DIRNAME/../.."
  sed -n "/^PNPM_MANIFEST_PY='/,/^'$/p" "$r/action/harden.sh" | sed "1s/^[^']*'//;\$d" > "$d/a.py"
  sed -n "/^SCV_PNPM_MANIFEST_PY='/,/^'$/p" "$r/files/verify-probes.sh" | sed "1s/^[^']*'//;\$d" > "$d/b.py"
  [ "$(wc -l < "$d/a.py")" -gt 60 ]
  diff "$d/a.py" "$d/b.py"
  run python3 -I "$BATS_TEST_DIRNAME/pnpm-manifest.py" "$d/a.py"
  [ "$status" -eq 0 ] || { echo "$output"; false; }
}

@test "release: a tag starts one of the two workflows and never both, and a stable v3 is not published by its tag" {
  python3 -I - "$WF/release.yml" "$WF/release-sch.yml" <<'PY'
import re, sys

def starts(path, tag):
    """GitHub's rules for tag filters: the last pattern that matches decides."""
    block = open(path, encoding="utf-8").read().split("\n    tags:\n", 1)[1]
    hit = False
    for line in block.split("\n"):
        m = re.fullmatch(r"      - '(!?)(.+)'", line)
        if not m:
            break
        rx = m[2].replace(".", r"\.").replace("*", "[^/]*")
        if re.fullmatch(rx, tag):
            hit = not m[1]
    return hit

def condition(job, **v):
    """The `if:` of a job of release-sch.yml."""
    text = open(sys.argv[2], encoding="utf-8").read().split(f"\n  {job}:\n", 1)[1]
    c = re.search(r"\n    if: (.+)", text)[1]
    for a, b in (("&&", "and"), ("||", "or"), ("!contains", "not contains"), ("github.", ""), ("inputs.", "")):
        c = c.replace(a, b)
    return bool(eval(c, {"contains": lambda s, x: x in s, **v}))

for tag, want in {
    "v2.3.0": "release", "v2.3.0-rc.1": "release", "v4.0.0": "release", "v30.1.2": "release", "v30.1.2-rc.1": "release",
    "v3.0.0": "sch", "v3.10.12": "sch", "v3.0.0-rc.1": "sch", "v3.0.0-": "sch",
    "v3": "", "v2": "", "v3.0": "", "3.0.0": "", "v3.0.0+x": "", "v3.0.0.1": "", "x-v3.0.0": "",
}.items():
    got = [n for n, p in (("release", sys.argv[1]), ("sch", sys.argv[2])) if starts(p, tag)]
    assert got == ([want] if want else []), f"{tag} starts {got}, want {want!r}"

for kind, name, stable, want in (
    ("branch", "v3/main", None, ""), ("branch", "v3/main", True, ""), ("branch", "fix/a-b", False, ""),
    ("tag", "v3.0.0-rc.1", None, "publish"), ("tag", "v3.0.0-rc.1", False, "publish"),
    ("tag", "v3.0.0", None, ""), ("tag", "v3.0.0", False, ""), ("tag", "v3.0.0", True, "publish v3"),
    ("tag", "v3.0.0-rc.1", True, "publish"),
):
    v = dict(ref_type=kind, ref_name=name, stable=stable)
    got = "publish" if condition("publish", **v) else ""
    if got and condition("v3", **v):   # it needs publish
        got += " v3"
    assert got == want, f"{v}: {got!r}, want {want!r}"
PY
}

@test "release: no job that can write checks out the repository of v3, and only one can sign" {
  python3 -I - "$WF/release-sch.yml" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
assert "\npermissions: {}\n" in text
jobs = re.split(r"\n  (?=[a-z0-9]+:\n)", text.split("\njobs:", 1)[1])[1:]
can = {j.split(":", 1)[0]: sorted(re.findall(r"^      ([a-z-]+): write", j, re.M)) for j in jobs}
assert can == {"build": [], "compare": [], "publish": ["attestations", "contents", "id-token"], "v3": ["contents"]}, can
for j in jobs:
    assert not (": write" in j and "actions/checkout" in j), j[:40]
PY
}

# --- release.yml -------------------------------------------------------------

@test "release.yml: only vX.Y.Z and its pre-releases count as a tag to publish, and not those of v3" {
  step release.yml "Resolve the tag being published" > "$TEST_TMP/resolve.sh"
  git commit -q --allow-empty -m x
  local t out="$BATS_TEST_TMPDIR/out" pre
  for t in v2.1.0 v2.10.0-rc.1 v4.0.0; do
    git tag "$t"; : > "$out"
    INPUT_TAG="$t" REF_NAME="" GITHUB_OUTPUT="$out" bash "$TEST_TMP/resolve.sh"
    pre=false; case "$t" in *-*) pre=true ;; esac
    [ "$(cat "$out")" = "$(printf 'tag=%s\nmajor=%s\nprerelease=%s' "$t" "${t%%.*}" "$pre")" ]
  done
  for t in v3.0.0 v3.0.0-rc.1 v2x.1.0 v2.1.0.4 v2.1.0x v2.1 v2..1.0 v02.1.0 v2.01.0 v2.1.0- v2.1.0-a_b 'v2$(id).1.0' not-a-tag; do
    git tag "$t" 2>/dev/null || true
    : > "$out"
    run env INPUT_TAG="" REF_NAME="$t" GITHUB_OUTPUT="$out" bash "$TEST_TMP/resolve.sh"
    echo "$t: $output"
    [ "$status" -eq 1 ]
    [ ! -s "$out" ]
  done
  run env INPUT_TAG=v2.9.9 REF_NAME="" GITHUB_OUTPUT="$out" bash "$TEST_TMP/resolve.sh"
  [ "$status" -eq 1 ]
  # The same tag on a commit of v3, where cmd/sch is.
  mkdir -p cmd/sch; echo 'package main' > cmd/sch/main.go; git add cmd; git commit -q -m v3; git tag v2.1.1
  run env INPUT_TAG=v2.1.1 REF_NAME="" GITHUB_OUTPUT="$out" bash "$TEST_TMP/resolve.sh"
  echo "$output"
  [ "$status" -eq 1 ]
  [ "$output" = "::error::'v2.1.1' is on a commit of v3" ]
  [ ! -s "$out" ]
}

@test "release.yml: the newest release of a major moves its tag, a fix for an older one does not" {
  step release.yml "Move the floating major tag" > "$TEST_TMP/move.sh"
  release() { version "$1"; TAG="$1" MAJOR="${1%%.*}" bash "$TEST_TMP/move.sh"; }
  release v2.2.0
  [ "$(points_at v2)" = v2.2.0 ]
  # A version, not a word: 2.10 is newer than 2.9.
  release v2.9.0; release v2.10.0
  [ "$(points_at v2)" = v2.10.0 ]
  run release v2.9.1
  [ "$status" -eq 0 ]
  printf '%s\n' "$output" | grep -qF "v2.10.0 is newer than v2.9.1"
  [ "$(points_at v2)" = v2.10.0 ]
  # A release candidate of the next version does not hold the tag back.
  version v2.11.0-rc.1
  release v2.10.1
  [ "$(points_at v2)" = v2.10.1 ]
  # Another major has its own tag.
  release v4.0.0
  [ "$(points_at v4)" = v4.0.0 ]
  [ "$(points_at v2)" = v2.10.1 ]
}

# --- release-sch.yml ---------------------------------------------------------

targets() { sed -n 's/^  SCH_TARGETS: //p' "$WF/release-sch.yml"; }
# go build writes what it was asked for, and `go env` names the first target.
stub_go() {
  cat > "$TEST_BIN/go" <<'SH'
#!/bin/sh
case "$1 $2" in "env GOOS") echo linux; exit ;; "env GOARCH") echo amd64; exit ;; "env GOEXE") echo; exit ;; esac
echo "$GOOS/$GOARCH $*" >> "$CALLS"
while [ "$1" != -o ]; do shift; done
printf '#!/bin/sh\necho %s/%s\n' "$GOOS" "$GOARCH" > "$2"; chmod +x "$2"
SH
  chmod +x "$TEST_BIN/go"
  command -v sha256sum >/dev/null || { printf '#!/bin/sh\nexec shasum -a 256 "$@"\n' > "$TEST_BIN/sha256sum"; chmod +x "$TEST_BIN/sha256sum"; }
}
build() { # <ref type> <ref name>
  rm -rf "$RUNNER_TEMP/sch"; : > "$CALLS"
  SCH_TARGETS="$(targets)" GITHUB_REF_TYPE="$1" GITHUB_REF_NAME="$2" bash "$TEST_TMP/build.sh"
}

@test "release-sch.yml: six programs with the names of the guides, each with the version of the tag; no other tag" {
  stub_go
  step release-sch.yml "Build all six" > "$TEST_TMP/build.sh"
  build tag v3.0.0-rc.1
  local six="sch-darwin-amd64 sch-darwin-arm64 sch-linux-amd64 sch-linux-arm64 sch-windows-amd64.exe sch-windows-arm64.exe"
  [ "$(cd "$RUNNER_TEMP/sch" && echo *)" = "$six" ]
  [ "$(grep -c -- '-X main.version=v3.0.0-rc.1 ' "$CALLS")" -eq 6 ]
  # What the guides tell a person to download is among them.
  local n
  for n in $(cd "$WF/../.." && grep -ohE 'sch-(linux|darwin|windows)-(amd64|arm64)(\.exe)?' README.md docs/v3/README.md docs/v3/windows.md | sort -u); do
    case " $six " in *" $n "*) ;; *) echo "$n is in a guide and is not built"; false ;; esac
  done
  build tag v3.10.0
  [ "$(grep -c -- '-X main.version=v3.10.0 ' "$CALLS")" -eq 6 ]
  build branch v3/main
  [ "$(grep -c -- '-X main.version=dev ' "$CALLS")" -eq 6 ]
  for n in v2.3.0 v4.0.0 v3.0 v3.0.0- v3.0.0x v3.00.0 v3.0.01-rc.1 v3.0.0-a_b 'v3.0.0-$(id)'; do
    run build tag "$n"
    echo "$n: $output"
    [ "$status" -eq 1 ]
    [ ! -s "$CALLS" ]
  done
}

@test "release-sch.yml: two builds that differ, a missing program or one too many stop it" {
  stub_go
  step release-sch.yml "Build all six" > "$TEST_TMP/build.sh"
  step release-sch.yml "The same six files, byte for byte" > "$TEST_TMP/compare.sh"
  build branch x >/dev/null
  compare() { SCH_TARGETS="$(targets)" bash "$TEST_TMP/compare.sh"; }
  fresh() { rm -rf builds want; mkdir builds; cp -R "$RUNNER_TEMP/sch" builds/ubuntu-24.04; cp -R "$RUNNER_TEMP/sch" builds/windows-2025; }
  fresh; compare
  [ "$(wc -l < builds/ubuntu-24.04/SHA256SUMS)" -eq 6 ]
  (cd builds/ubuntu-24.04 && sha256sum -c SHA256SUMS)
  fresh; echo x >> builds/windows-2025/sch-linux-arm64
  run compare; [ "$status" -ne 0 ]
  fresh; rm builds/windows-2025/sch-linux-arm64
  run compare; [ "$status" -ne 0 ]
  fresh; rm builds/*/sch-windows-arm64.exe
  run compare; [ "$status" -ne 0 ]
  fresh; cp builds/ubuntu-24.04/sch-linux-arm64 builds/ubuntu-24.04/extra; cp builds/ubuntu-24.04/extra builds/windows-2025/extra
  run compare; [ "$status" -ne 0 ]
  [ ! -e builds/ubuntu-24.04/SHA256SUMS ]
}

@test "release-sch.yml: it publishes all files as a prerelease or a stable version, and nothing for a tag that was moved" {
  step release-sch.yml "Publish the release" > "$TEST_TMP/publish.sh"
  mkdir release; for n in sch-linux-amd64 sch-windows-amd64.exe SHA256SUMS; do echo x > "release/$n"; done
  echo '{}' > "$TEST_TMP/bundle.json"
  publish() { : > "$CALLS"; GH_REPO=o/r BUNDLE="$TEST_TMP/bundle.json" GITHUB_RUN_ID=1 GITHUB_REF_NAME="$1" GITHUB_SHA="$2" bash "$TEST_TMP/publish.sh"; }
  version v3.0.0-rc.1
  publish v3.0.0-rc.1 "$(git rev-parse HEAD)"
  grep -q '^release create v3.0.0-rc.1 --verify-tag --prerelease ' "$CALLS"
  for n in sch-linux-amd64 sch-windows-amd64.exe SHA256SUMS attestation.json; do grep -qE "^release create .* release/$n( |\$)" "$CALLS"; done
  version v3.0.0
  publish v3.0.0 "$(git rev-parse HEAD)"
  grep -q '^release create v3.0.0 --verify-tag ' "$CALLS"
  run grep -c -- --prerelease "$CALLS"; [ "$output" = 0 ]
  # Built from one commit, and the tag is at another by now.
  run publish v3.0.0 "$(git rev-parse HEAD~1)"
  echo "$output"
  [ "$status" -eq 1 ]
  run grep -c '^release' "$CALLS"; [ "$output" = 0 ]
  # A tag that is gone.
  run publish v3.0.9 "$(git rev-parse HEAD)"
  [ "$status" -ne 0 ]
  run grep -c '^release' "$CALLS"; [ "$output" = 0 ]
}

@test "release-sch.yml: the newest stable v3 moves v3, an older one or a tag that was moved does not" {
  step release-sch.yml "Move the tag v3" > "$TEST_TMP/v3.sh"
  move() { rm -rf "$RUNNER_TEMP/tags"; GITHUB_REF_NAME="$1" GITHUB_SHA="$2" bash "$TEST_TMP/v3.sh"; }
  stable() { version "$1"; move "$1" "$(git rev-parse HEAD)"; }
  version v2.9.0; version v3.0.0-rc.1
  stable v3.0.0
  [ "$(points_at v3)" = v3.0.0 ]
  [ "$(git --git-dir="$ORIGIN" cat-file -t v3)" = tag ]
  # Once more, as in a re-run.
  move v3.0.0 "$(git rev-parse HEAD)"
  [ "$(points_at v3)" = v3.0.0 ]
  stable v3.9.0; stable v3.10.0
  [ "$(points_at v3)" = v3.10.0 ]
  run stable v3.9.1
  [ "$status" -eq 0 ]
  printf '%s\n' "$output" | grep -qF "v3.10.0 is newer than v3.9.1"
  [ "$(points_at v3)" = v3.10.0 ]
  # A release candidate of the next version does not hold the tag back.
  version v3.11.0-rc.1
  stable v3.10.1
  [ "$(points_at v3)" = v3.10.1 ]
  version v3.10.2
  run move v3.10.2 "$(git rev-parse HEAD~1)"
  echo "$output"
  [ "$status" -eq 1 ]
  [ "$(points_at v3)" = v3.10.1 ]
}
