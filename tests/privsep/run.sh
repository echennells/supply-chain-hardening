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
#   PRIVSEP_RULES   v2, v3, or v3-deny (default: each scenario's SCENARIO_RULES,
#                   falling back to v2; v3-* scenarios default to v3-deny)
#   PRIVSEP_SCH_BIN path to a prebuilt linux/amd64 static sch binary to install
#                   as /usr/local/bin/sch inside the container (built with go if
#                   unset and a v3-* scenario is requested)
#
# Results: DIR/<scenario>/<mode>/ (run.log, entry.log, setup.log, trace.txt.gz,
# snapshot.jsonl.gz, markers.log, planted.json, violations.json, report.txt,
# summary.json, harness-errors.txt) and DIR/SUMMARY.md.
#
# FAILS CLOSED. Every requested (scenario, mode) must produce a complete
# result: a container that did not run or exited non-zero, a missing
# summary.json, or any harness error recorded in it is a HARNESS ERROR.
# Exit status: 0 every run complete, every control passed, no violation;
# 1 violations or a failed control; 2 a harness error (overrides 1).
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out="" jobs=2 modes="control,traps" build=1
scenarios=()
die() { echo "run.sh: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    -o) [ $# -ge 2 ] || die "-o needs a directory"; out=$2; shift 2 ;;
    -j) [ $# -ge 2 ] || die "-j needs a number"; jobs=$2; shift 2 ;;
    -m) [ $# -ge 2 ] || die "-m needs modes"; modes=$2; shift 2 ;;
    --no-build) build=0; shift ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) scenarios+=("$1"); shift ;;
  esac
done
case "$jobs" in ''|*[!0-9]*|0) die "-j must be a positive number" ;; esac
IFS=, read -r -a modelist <<< "$modes"
[ ${#modelist[@]} -gt 0 ] || die "no mode given"
for m in "${modelist[@]}"; do
  case "$m" in control|traps) ;; *) die "unknown mode '$m' (control, traps)" ;; esac
done
engine=${PRIVSEP_ENGINE:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
image=${PRIVSEP_IMAGE:-localhost/privsep-harness:latest}
prefix=${PRIVSEP_PREFIX:-privsep}
memory=${PRIVSEP_MEMORY:-6g}
rules=${PRIVSEP_RULES:-}
if [ -n "$rules" ]; then
  case "$rules" in v2|v3|v3-deny) ;; *) die "PRIVSEP_RULES must be v2, v3, or v3-deny" ;; esac
fi
sch_bin=${PRIVSEP_SCH_BIN:-}
[ -n "$out" ] || out="$here/results-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out" || die "cannot create $out"
out=$(cd "$out" && pwd)

if [ ${#scenarios[@]} -eq 0 ]; then
  for f in "$here"/scenarios/*.sh; do scenarios+=("$(basename "$f" .sh)"); done
fi
[ ${#scenarios[@]} -gt 0 ] || die "no scenario to run"
need_sch=0
for s in "${scenarios[@]}"; do
  [ -f "$here/scenarios/$s.sh" ] || die "no scenario $s"
  if [[ "$s" == v3-* ]] || grep -Eq '^[[:space:]]*NEED_SCH=1([[:space:]]|#|$)' "$here/scenarios/$s.sh"; then
    need_sch=1
  fi
done
if [ -n "$sch_bin" ]; then
  [ -f "$sch_bin" ] && [ -x "$sch_bin" ] || die "PRIVSEP_SCH_BIN '$sch_bin' is not an executable file"
  sch_bin=$(cd "$(dirname "$sch_bin")" && pwd)/$(basename "$sch_bin")
elif [ "$need_sch" = 1 ]; then
  if command -v go >/dev/null 2>&1; then
    echo "[run.sh] building static linux/amd64 sch binary"
    (cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o "$out/sch-bin" ./cmd/sch) \
      > "$out/sch-build.log" 2>&1 || { tail -30 "$out/sch-build.log"; die "sch build failed"; }
    chmod 0755 "$out/sch-bin"
    sch_bin="$out/sch-bin"
  else
    die "v3 scenario requested but PRIVSEP_SCH_BIN is unset and go is not in PATH"
  fi
fi

if [ "$build" = 1 ]; then
  echo "[run.sh] building $image"
  "$engine" build -t "$image" -f "$here/Dockerfile" "$here" > "$out/build.log" 2>&1 \
    || { tail -30 "$out/build.log"; die "image build failed"; }
fi

run_one() {
  local s=$1 m=$2 name="$prefix-$1-$2" rc
  local d="$out/$s/$m"
  rm -rf "$d" && mkdir -p "$d" || { echo 99 > "$out/$s.$m.rc"; return; }
  "$engine" rm -f "$name" >/dev/null 2>&1
  local extra_mounts=() caps=()
  [ -n "$sch_bin" ] && extra_mounts+=(-v "$sch_bin:/opt/sch-bin/sch:ro")
  # A scenario with PRIVSEP_MOUNT=1 makes a mount in its untraced prepare()
  # (a read-only bind that stands in for one an ordinary user can make).
  # Only the harness mounts: the checker denies every mount the product or
  # a tool makes. AppArmor's docker-default profile refuses mount even with
  # the capability.
  if grep -Eq '^[[:space:]]*PRIVSEP_MOUNT=1([[:space:]]|#|$)' "$here/scenarios/$s.sh"; then
    caps+=(--cap-add=SYS_ADMIN --security-opt apparmor=unconfined)
  fi
  # The engine's DEFAULT seccomp profile, on purpose: it blocks io_uring, so
  # node/libuv and anything else fall back to syscalls strace sees (the checker
  # flags an io_uring_setup that succeeds). SYS_PTRACE is for strace.
  "$engine" run --rm --name "$name" --memory "$memory" \
    --cap-add=SYS_PTRACE "${caps[@]}" \
    -e RULES="$rules" \
    -v "$repo:/src:ro" -v "$d:/results" "${extra_mounts[@]}" \
    "$image" bash /src/tests/privsep/lib/incontainer.sh "$s" "$m" > "$out/$s.$m.console" 2>&1
  rc=$?
  echo "$rc" > "$out/$s.$m.rc"
  echo "[run.sh] $s/$m done (container rc=$rc)"
}

running=0
for s in "${scenarios[@]}"; do
  for m in "${modelist[@]}"; do
    rm -f "$out/$s.$m.rc"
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

python3 - "$out" "$modes" "${scenarios[@]}" <<'EOF'
import json, os, sys
out, modes, scns = sys.argv[1], sys.argv[2].split(","), sys.argv[3:]
rows = ["| scenario | mode | complete | setup rc | entry rc | control | R1 | R1b | R2 | R3 | R4 | R5 | V3D | distinct | info | traps planted |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
herrs, bad = [], False
for s in scns:
    for m in modes:
        d = os.path.join(out, s, m)
        why = []
        try:
            crc = int(open(os.path.join(out, "%s.%s.rc" % (s, m))).read().strip())
        except (OSError, ValueError):
            crc = None
        if crc is None:
            why.append("the container did not run")
        elif crc != 0:
            why.append("the container exited %d" % crc)
        try:
            j = json.load(open(os.path.join(d, "summary.json")))
        except (OSError, ValueError):
            j = None
            why.append("no summary.json")
        if j is not None:
            why += j.get("harness_errors", [])
            if j.get("check_rc") not in (0, 1):
                why.append("checker rc %s" % j.get("check_rc"))
            if m == "control" and j.get("control") not in ("PASS", "FAIL"):
                why.append("control run did not execute control_check (got %r)" % j.get("control"))
        if why:
            herrs.append((s, m, why))
            if j is None:
                rows.append("| %s | %s | **HARNESS ERROR** | | | | | | | | | | | | | |" % (s, m))
                continue
        br = j["by_rule"]
        rows.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            s, m, "**HARNESS ERROR**" if why else "yes", j["setup_rc"], j["entry_rc"], j["control"],
            br.get("R1", 0), br.get("R1b", 0), br.get("R2", 0), br.get("R3", 0), br.get("R4", 0), br.get("R5", 0),
            br.get("V3D", 0),
            j["distinct"], j.get("info", 0), j["traps_planted"] if m == "traps" else "-"))
        if j["control"] == "FAIL" or j["distinct"]:
            bad = True
text = "\n".join(rows) + "\n"
if herrs:
    text += "\n## HARNESS ERRORS (the run did not prove it observed the product)\n\n"
    for s, m, why in herrs:
        text += "- %s/%s:\n" % (s, m) + "".join("  - %s\n" % w for w in why[:12])
text += "\nViolations: each run's report.txt (one line each) and violations.json.\n"
open(os.path.join(out, "SUMMARY.md"), "w").write(text)
print(text)
sys.exit(2 if herrs else (1 if bad else 0))
EOF
