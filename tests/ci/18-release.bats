#!/usr/bin/env bats
# .github/workflows/release.yml and release-sch.yml:
#   - release.yml handles pre-v3 Action releases (v2.x) and rejects v3.*
#   - release-sch.yml handles unified v3 releases (sch binaries + Action @v3)
# Runs the real scripts extracted from both workflow files in isolated temp dirs.

load helpers

extract_step() {
  local workflow="$1" step_name="$2" out="$3"
  python3 - "$workflow" "$step_name" > "$out" <<'PY'
import sys, textwrap
text = open(sys.argv[1], encoding="utf-8").read()
marker = f"- name: {sys.argv[2]}\n"
step = text.split(marker, 1)[1].split("\n      - name:", 1)[0]
print(textwrap.dedent(step.split("run: |\n", 1)[1]))
PY
}

setup() {
  common_setup
  WF_DIR="$BATS_TEST_DIRNAME/../../.github/workflows"
  RESOLVE_STEP="$BATS_TEST_TMPDIR/resolve.sh"
  MOVE_STEP="$BATS_TEST_TMPDIR/move.sh"
  MOVE_V3_STEP="$BATS_TEST_TMPDIR/move-v3.sh"
  extract_step "$WF_DIR/release.yml" "Resolve the tag being published" "$RESOLVE_STEP"
  extract_step "$WF_DIR/release.yml" "Move the floating major tag" "$MOVE_STEP"
  extract_step "$WF_DIR/release-sch.yml" "Move the floating v3 tag" "$MOVE_V3_STEP"

  ORIGIN="$BATS_TEST_TMPDIR/origin.git"; REPO="$BATS_TEST_TMPDIR/repo"
  export HOME="$TEST_HOME" GIT_CONFIG_NOSYSTEM=1
  git init -q --bare "$ORIGIN"; git init -q "$REPO"; cd "$REPO"
  git config user.name t; git config user.email t@example.invalid
  git remote add origin "$ORIGIN"
}

release() { # <tag>: a commit of its own with that tag, then the move step for it
  git commit -q --allow-empty -m "$1"; git tag "$1"
  TAG="$1" MAJOR="${1%%.*}" GH_TOKEN="" bash "$MOVE_STEP"
}
points_at() { git --git-dir="$ORIGIN" log -1 --format=%s "refs/tags/$1"; }

@test "release.yml: resolves pre-v3 tags and rejects v3 and malformed tags" {
  git commit -q --allow-empty -m "base"
  git tag v2.2.0
  git tag v2.3.0-rc.1
  git tag v3.0.0
  git tag v3.0.0-rc.1

  GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out1" REF_NAME="v2.2.0" INPUT_TAG="" bash "$RESOLVE_STEP"
  grep -qx "tag=v2.2.0" "$BATS_TEST_TMPDIR/out1"
  grep -qx "major=v2" "$BATS_TEST_TMPDIR/out1"
  grep -qx "prerelease=false" "$BATS_TEST_TMPDIR/out1"

  GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out2" REF_NAME="v2.3.0-rc.1" INPUT_TAG="" bash "$RESOLVE_STEP"
  grep -qx "prerelease=true" "$BATS_TEST_TMPDIR/out2"

  run env GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out3" REF_NAME="v3.0.0" INPUT_TAG="" bash "$RESOLVE_STEP"
  [ "$status" -ne 0 ]
  [[ "$output" == *"release-sch.yml"* ]]

  run env GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out4" REF_NAME="v3.0.0-rc.1" INPUT_TAG="" bash "$RESOLVE_STEP"
  [ "$status" -ne 0 ]
  [[ "$output" == *"release-sch.yml"* ]]

  for bad in v2.1.x v2.1.0foo v2.1 not-a-tag v2x.1.0 v2.1.0.4 v2..1.0 'v2$(id).1.0'; do
    git tag "$bad" 2>/dev/null || true
    : > "$BATS_TEST_TMPDIR/out_bad"
    run env GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out_bad" REF_NAME="" INPUT_TAG="$bad" bash "$RESOLVE_STEP"
    echo "$bad: $output"
    [ "$status" -eq 1 ]
    [ ! -s "$BATS_TEST_TMPDIR/out_bad" ]
  done
}

@test "release.yml: the newest release of a major moves its tag, a fix for an older one does not" {
  release v2.2.0
  [ "$(points_at v2)" = v2.2.0 ]
  # A version, not a word: 2.10 is newer than 2.9.
  release v2.9.0; release v2.10.0
  [ "$(points_at v2)" = v2.10.0 ]
  run release v2.9.1
  [ "$status" -eq 0 ]
  [[ "$output" == *"v2.10.0 is newer than v2.9.1"* ]]
  [ "$(points_at v2)" = v2.10.0 ]
  # A release candidate of the next version does not hold the tag back.
  git tag v2.11.0-rc.1
  release v2.10.1
  [ "$(points_at v2)" = v2.10.1 ]
  # Another non-v3 major has its own tag.
  release v4.0.0
  [ "$(points_at v4)" = v4.0.0 ]
  [ "$(points_at v2)" = v2.10.1 ]
}

@test "release-sch.yml: unified v3 release moves floating v3 only for newest stable v3.Y.Z" {
  API_DIR="$BATS_TEST_TMPDIR/api"
  MOCK_BIN="$BATS_TEST_TMPDIR/bin"
  mkdir -p "$API_DIR" "$MOCK_BIN"
  : > "$API_DIR/tags.txt"

  cat > "$MOCK_BIN/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
state="$MOCK_API_DIR"
[ "$1" = api ] || { echo "unexpected gh subcommand: $*" >&2; exit 2; }
shift
method=GET
endpoint=""
sha_arg=""
force_arg=""
while [ $# -gt 0 ]; do
  case "$1" in
    -X) method="$2"; shift 2 ;;
    --jq|--input) shift 2 ;;
    -f|-F)
      case "$2" in
        sha=*) sha_arg="${2#sha=}" ;;
        force=*) force_arg="${2#force=}" ;;
      esac
      shift 2
      ;;
    *) endpoint="$1"; shift ;;
  esac
done
case "$method $endpoint" in
  "GET repos/"*"/git/matching-refs/tags/v3.")
    cat "$state/tags.txt"
    ;;
  "POST repos/"*"/git/tags")
    payload=$(cat)
    PAYLOAD="$payload" python3 -I -c '
import json, os, sys
state = sys.argv[1]
p = json.loads(os.environ["PAYLOAD"])
assert p["tag"] == "v3", p["tag"]
assert p["type"] == "commit", p["type"]
assert p["tagger"]["name"] == "github-actions[bot]"
sha = "tagsha-" + p["object"]
with open(os.path.join(state, "obj-" + sha), "w", encoding="utf-8") as f:
    f.write(p["message"] + "|" + p["object"] + "\n")
print(sha)
' "$state"
    ;;
  "GET repos/"*"/git/ref/tags/v3")
    [ -f "$state/ref-v3" ] || exit 1
    cat "$state/ref-v3"
    ;;
  "POST repos/"*"/git/refs")
    [ -n "$sha_arg" ] || exit 2
    printf '%s\n' "$sha_arg" > "$state/ref-v3"
    printf 'POST %s\n' "$sha_arg" >> "$state/ops.log"
    ;;
  "PATCH repos/"*"/git/refs/tags/v3")
    [ -n "$sha_arg" ] && [ "$force_arg" = true ] || exit 2
    printf '%s\n' "$sha_arg" > "$state/ref-v3"
    printf 'PATCH %s\n' "$sha_arg" >> "$state/ops.log"
    ;;
  *)
    echo "unexpected api call: $method $endpoint" >&2
    exit 2
    ;;
esac
SH
  chmod +x "$MOCK_BIN/gh"

  run_v3() {
    local tag="$1" sha="$2"
    printf 'refs/tags/%s\n' "$tag" >> "$API_DIR/tags.txt"
    PATH="$MOCK_BIN:$PATH" MOCK_API_DIR="$API_DIR" \
      GH_TOKEN=test GH_REPO=owner/repo TAG="$tag" COMMIT_SHA="$sha" \
      bash "$MOVE_V3_STEP"
  }
  v3_target() { cat "$API_DIR/obj-$(cat "$API_DIR/ref-v3")"; }

  # Pre-release does not create or move v3.
  run run_v3 v3.0.0-rc.1 deadbeef01
  [ "$status" -eq 0 ]
  [[ "$output" == *"pre-release"* ]]
  [ ! -f "$API_DIR/ref-v3" ]

  # First stable release creates refs/tags/v3 via POST.
  run_v3 v3.0.0 deadbeef02
  [ "$(v3_target)" = "v3 -> v3.0.0|deadbeef02" ]
  grep -qx "POST tagsha-deadbeef02" "$API_DIR/ops.log"

  # Numeric version sort: v3.10.0 beats v3.9.0 and updates via PATCH.
  run_v3 v3.9.0 deadbeef03
  run_v3 v3.10.0 deadbeef04
  [ "$(v3_target)" = "v3 -> v3.10.0|deadbeef04" ]
  grep -qx "PATCH tagsha-deadbeef04" "$API_DIR/ops.log"

  # Older patch must not roll v3 backwards.
  run run_v3 v3.9.1 deadbeef05
  [ "$status" -eq 0 ]
  [[ "$output" == *"v3.10.0 is newer than v3.9.1"* ]]
  [ "$(v3_target)" = "v3 -> v3.10.0|deadbeef04" ]

  # Pre-release of next minor does not hold back v3.10.1.
  printf 'refs/tags/v3.11.0-rc.1\n' >> "$API_DIR/tags.txt"
  run_v3 v3.10.1 deadbeef06
  [ "$(v3_target)" = "v3 -> v3.10.1|deadbeef06" ]

  # Non-v3 or malformed tags are rejected.
  for bad in v2.1.0 v3.0.0foo not-a-tag; do
    run env PATH="$MOCK_BIN:$PATH" MOCK_API_DIR="$API_DIR" \
      GH_TOKEN=test GH_REPO=owner/repo TAG="$bad" COMMIT_SHA=deadbeef07 \
      bash "$MOVE_V3_STEP"
    [ "$status" -ne 0 ]
  done
}

@test "release.yml and release-sch.yml tag triggers partition cleanly without v3 overlap" {
  python3 -I - "$WF_DIR/release.yml" "$WF_DIR/release-sch.yml" <<'PY'
import re, sys

def extract_push_tags(path):
    lines = open(path, encoding="utf-8").read().splitlines()
    tags, in_push, in_tags = [], False, False
    for line in lines:
        if re.match(r"^  push:\s*$", line):
            in_push, in_tags = True, False
        elif in_push and re.match(r"^  \S", line):
            break
        elif in_push and re.match(r"^    tags:\s*$", line):
            in_tags = True
        elif in_tags:
            m = re.match(r"^      -\s*['\"]?([^'\"]+)['\"]?\s*$", line)
            if m:
                tags.append(m.group(1))
            elif line.strip() and not line.lstrip().startswith("#"):
                break
    return tags

rel_tags = extract_push_tags(sys.argv[1])
sch_tags = extract_push_tags(sys.argv[2])
assert "!v3.[0-9]+.[0-9]+" in rel_tags, f"release.yml must exclude stable v3: {rel_tags}"
assert "!v3.[0-9]+.[0-9]+-*" in rel_tags, f"release.yml must exclude prerelease v3: {rel_tags}"
assert "v3.[0-9]+.[0-9]+" in sch_tags, f"release-sch.yml must build stable v3: {sch_tags}"
assert "v3.[0-9]+.[0-9]+-*" in sch_tags, f"release-sch.yml must build prerelease v3: {sch_tags}"
PY
}
