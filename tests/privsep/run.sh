#!/usr/bin/env bash
# tests/privsep/run.sh [options] [scenario...]: build the harness image and run
# scenarios, each twice (a control run without traps, a run with them), each
# run in a fresh container. With no scenario, all of tests/privsep/scenarios.
#
#   -o DIR      results directory (default: tests/privsep/results-<UTC time>)
#   -j N        containers at a time (default 2)
#   -m MODES    control,traps (default both)
#   --no-build  use the image as it is
#
# Environment:
#   PRIVSEP_ENGINE  podman or docker (default: podman if present)
#   PRIVSEP_IMAGE   image name (default localhost/privsep-harness:latest)
#   PRIVSEP_PREFIX  container name prefix (default privsep)
#   PRIVSEP_MEMORY  per-container memory limit (default 6g)
#
# Results: DIR/<scenario>/<mode>/{run.log,entry.log,setup.log,trace.txt.gz,
# markers.log,planted.json,violations.json,report.txt,summary.json}, and
# DIR/SUMMARY.md, a table of every run. Exit status: 0 when every control run
# passed its checks and no run has a violation, 1 otherwise, 2 on a harness
# error.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out="" jobs=2 modes="control,traps" build=1
scenarios=()
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -j) jobs=$2; shift 2 ;;
    -m) modes=$2; shift 2 ;;
    --no-build) build=0; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    -*) echo "run.sh: unknown option $1" >&2; exit 2 ;;
    *) scenarios+=("$1"); shift ;;
  esac
done
engine=${PRIVSEP_ENGINE:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
image=${PRIVSEP_IMAGE:-localhost/privsep-harness:latest}
prefix=${PRIVSEP_PREFIX:-privsep}
memory=${PRIVSEP_MEMORY:-6g}
[ -n "$out" ] || out="$here/results-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"
out=$(cd "$out" && pwd)

if [ ${#scenarios[@]} -eq 0 ]; then
  for f in "$here"/scenarios/*.sh; do scenarios+=("$(basename "$f" .sh)"); done
fi
for s in "${scenarios[@]}"; do
  [ -f "$here/scenarios/$s.sh" ] || { echo "run.sh: no scenario $s" >&2; exit 2; }
done

if [ "$build" = 1 ]; then
  echo "[run.sh] building $image"
  "$engine" build -t "$image" -f "$here/Dockerfile" "$here" > "$out/build.log" 2>&1 \
    || { tail -30 "$out/build.log"; echo "run.sh: image build failed" >&2; exit 2; }
fi

run_one() {
  local s=$1 m=$2 name="$prefix-$1-$2"
  "$engine" rm -f "$name" >/dev/null 2>&1
  "$engine" run --rm --name "$name" --memory "$memory" \
    --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
    -v "$repo:/src:ro" -v "$out:/results" \
    "$image" bash /src/tests/privsep/lib/incontainer.sh "$s" "$m" > "$out/$s.$m.console" 2>&1
  echo "[run.sh] $s/$m done (container rc=$?)"
}

IFS=, read -r -a modelist <<< "$modes"
running=0
for s in "${scenarios[@]}"; do
  for m in "${modelist[@]}"; do
    echo "[run.sh] starting $s/$m"
    run_one "$s" "$m" &
    running=$((running + 1))
    if [ "$running" -ge "$jobs" ]; then
      wait -n
      running=$((running - 1))
    fi
  done
done
wait

python3 - "$out" "${scenarios[@]}" <<'EOF'
import json, os, sys
out, scns = sys.argv[1], sys.argv[2:]
rows, bad = [], False
hdr = "| scenario | mode | setup rc | entry rc | control | R1 | R2 | R3 | R4 | R5 | distinct | traps planted |"
rows.append(hdr)
rows.append("|" + "---|" * (hdr.count("|") - 1))
for s in scns:
    for m in ("control", "traps"):
        p = os.path.join(out, s, m, "summary.json")
        if not os.path.isdir(os.path.join(out, s, m)):
            continue
        if not os.path.exists(p):
            rows.append("| %s | %s | - | - | HARNESS ERROR (see %s.%s.console) | | | | | | | |" % (s, m, s, m))
            bad = True
            continue
        j = json.load(open(p))
        br = j["by_rule"]
        rows.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            s, m, j["setup_rc"], j["entry_rc"], j["control"], br.get("R1", 0), br.get("R2", 0),
            br.get("R3", 0), br.get("R4", 0), br.get("R5", 0), j["distinct"],
            j["traps_planted"] if m == "traps" else "-"))
        if j["control"] == "FAIL" or j["distinct"]:
            bad = True
text = "\n".join(rows) + "\n\nViolations: each run's report.txt (one line each) and violations.json.\n"
open(os.path.join(out, "SUMMARY.md"), "w").write(text)
print(text)
sys.exit(1 if bad else 0)
EOF
