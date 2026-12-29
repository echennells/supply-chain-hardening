#!/usr/bin/env bash
# tests/env/run.sh [-o DIR] [scenario...]: the environment scenarios of
# reports/v3/environments.md. Each builds the shape of one target environment
# in a container and judges sch by the outcome: what npm and pip report, and
# whether a project's install script runs. With no scenario, all of them.
#
#   linux    persistent installation, two accounts, home-only and full operations
#   hatch    root in a user namespace, HOME other than its passwd home, a home
#            whose group is outside the id map; sch kept under the home;
#            sch apply --home-only
#   grokbot  an ordinary user with passwordless sudo; sch apply; then a new
#            container that keeps only the home
#
# Environment:
#   ENV_ENGINE   podman or docker (default: podman if present)
#   ENV_IMAGE    image with npm, pip, sudo and a "dev" user with passwordless
#                sudo (default localhost/privsep-harness:latest, the image
#                tests/privsep/run.sh builds)
#   ENV_SCH_BIN  a prebuilt static linux/amd64 sch (built with go if unset)
#   ENV_PREFIX   container and volume name prefix (default sch-env)
#   ENV_RUN_ARGS extra arguments for "run" (the hatch scenario makes a user
#                namespace inside the container; rootless podman allows that)
#
# No network is used. Exit status: 0 every scenario passed; 1 one failed;
# 2 one could not run.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out=""
scenarios=()
die() { echo "run.sh: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    -o) [ $# -ge 2 ] || die "-o needs a directory"; out=$2; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) scenarios+=("$1"); shift ;;
  esac
done
[ ${#scenarios[@]} -gt 0 ] || scenarios=(linux hatch grokbot)
engine=${ENV_ENGINE:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
image=${ENV_IMAGE:-localhost/privsep-harness:latest}
prefix=${ENV_PREFIX:-sch-env}
out=${out:-$here/results-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$out/bin" || die "cannot make $out"
"$engine" image inspect "$image" >/dev/null 2>&1 || die "no image $image (tests/privsep/run.sh builds it)"
if [ -n "${ENV_SCH_BIN:-}" ]; then
  [ -f "$ENV_SCH_BIN" ] && [ -x "$ENV_SCH_BIN" ] || die "ENV_SCH_BIN '$ENV_SCH_BIN' is not an executable file"
  cp "$ENV_SCH_BIN" "$out/bin/sch" || die "cannot copy sch"
else
  command -v go >/dev/null 2>&1 || die "ENV_SCH_BIN is unset and go is not in PATH"
  (cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o "$out/bin/sch" ./cmd/sch) || die "sch did not build"
fi
chmod 755 "$out/bin/sch"
# shellcheck disable=SC2206
extra=(${ENV_RUN_ARGS:-})
run() { # run <name> <log> [engine args...] -- <script args...>
  local name=$1 log=$2; shift 2
  local args=()
  while [ "$1" != -- ]; do args+=("$1"); shift; done
  shift
  timeout 600 "$engine" run --rm --network none --name "$prefix-$name" "${extra[@]}" "${args[@]}" \
    -v "$out/bin:/in-bin:ro" -v "$here/in:/in:ro" --entrypoint /bin/bash "$image" "$@" > "$log" 2>&1
}
rc=0
verdict() { # verdict <scenario> <container status> <log>
  if [ "$2" = 0 ] && tail -1 "$3" | grep -q '^RESULT: PASS$'; then echo "$1: PASS"
  elif [ "$2" = 1 ] && grep -q '^RESULT: FAIL' "$3"; then echo "$1: FAIL (see $3)"; [ "$rc" = 2 ] || rc=1
  else echo "$1: DID NOT RUN (container status $2, see $3)"; rc=2; fi
}
for s in "${scenarios[@]}"; do
  case "$s" in
    linux)
      run linux "$out/linux.log" -- -c 'exec python3 -B /in/linux.py'
      verdict linux $? "$out/linux.log" ;;
    hatch)
      run hatch "$out/hatch.log" -- /in/hatch.sh
      verdict hatch $? "$out/hatch.log" ;;
    grokbot)
      vol="$prefix-grokbot-home-$$"
      "$engine" volume create "$vol" >/dev/null || die "cannot make a volume"
      run grokbot-first "$out/grokbot-first.log" -v "$vol:/home/dev" -- /in/grokbot.sh first
      first=$?
      verdict "grokbot (first apply)" $first "$out/grokbot-first.log"
      if [ "$first" = 0 ]; then
        run grokbot-rebuilt "$out/grokbot-rebuilt.log" -v "$vol:/home/dev" -- /in/grokbot.sh rebuilt
        verdict "grokbot (after a rebuild)" $? "$out/grokbot-rebuilt.log"
      else
        echo "grokbot (after a rebuild): not run, the first apply did not pass"; [ "$rc" = 2 ] || rc=1
      fi
      "$engine" volume rm "$vol" >/dev/null 2>&1 || echo "run.sh: volume $vol was not removed" >&2 ;;
    *) die "unknown scenario '$s' (linux, hatch, grokbot)" ;;
  esac
done
echo "results: $out"
exit "$rc"
