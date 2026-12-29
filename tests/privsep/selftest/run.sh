#!/usr/bin/env bash
# tests/privsep/selftest/run.sh [-o DIR] [-j N] [--shard K/N] [case...]: test the harness
# itself (engineering rule 2.1: test the rule, not the case).
#
# Each case in cases/ is a copy of this repo with one change, run through
# tests/privsep/run.sh:
#   kind=mutant    an UNSAFE product change (cases/<name>.append is appended to
#                  action/harden.sh; cases/<name>.edit is a shell edit run in
#                  the copy). It must be FLAGGED: the run completes (no harness
#                  error) and a counted violation line matches `match`.
#   kind=breakage  a HARNESS breakage (an .edit to the harness, a failing
#                  engine, a bad mode). It must give a HARNESS ERROR (run.sh
#                  exits 2) whose reason matches `match`.
# Most are the independent review's (reports/v3/review-privsep-harness.md);
# see each .case's note.
#
#   -o DIR   results (default: tests/privsep/selftest/results-<UTC time>)
#   -j N     cases at a time (default 2)
#   --shard K/N  only every N-th case starting at the K-th (1-based), for CI
# Environment: PRIVSEP_ENGINE, PRIVSEP_IMAGE, PRIVSEP_PREFIX, PRIVSEP_MEMORY as
# for run.sh (the image must already exist: cases run with --no-build).
#
# Exit status: 0 every case behaved as required; 1 otherwise; 2 bad usage.
# A case must also not have changed the copy outside its target: the edits
# fail (FAIL "did not apply") when the text they patch is gone, so a harness
# change that moves it shows up here instead of silently testing nothing.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out="" jobs=2 shard=""
cases=()
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -j) jobs=$2; shift 2 ;;
    --shard) shard=$2; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    -*) echo "selftest: unknown option $1" >&2; exit 2 ;;
    *) cases+=("$1"); shift ;;
  esac
done
[ -n "$out" ] || out="$here/results-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out" && out=$(cd "$out" && pwd) || exit 2
if [ ${#cases[@]} -eq 0 ]; then
  for f in "$here"/cases/*.case; do cases+=("$(basename "$f" .case)"); done
fi
for c in "${cases[@]}"; do
  [ -f "$here/cases/$c.case" ] || { echo "selftest: no case $c" >&2; exit 2; }
done
if [ -n "$shard" ]; then
  k=${shard%/*} n=${shard#*/}
  case "$k/$n" in *[!0-9/]*|/*|*/) echo "selftest: --shard K/N" >&2; exit 2 ;; esac
  [ "$k" -ge 1 ] && [ "$k" -le "$n" ] || { echo "selftest: --shard K/N with 1 <= K <= N" >&2; exit 2; }
  sel=() i=0
  for c in "${cases[@]}"; do
    [ $((i % n + 1)) -eq "$k" ] && sel+=("$c")
    i=$((i + 1))
  done
  cases=("${sel[@]}")
  [ ${#cases[@]} -gt 0 ] || { echo "selftest: shard $shard is empty" >&2; exit 2; }
fi
prefix=${PRIVSEP_PREFIX:-privsep}

field() { sed -n "s/^$1=//p" "$2" | head -1; }

run_case() {
  local name=$1 cf="$here/cases/$1.case" d="$out/$1"
  local kind scenario mode match engine rc verdict why
  kind=$(field kind "$cf"); scenario=$(field scenario "$cf"); mode=$(field mode "$cf")
  match=$(field match "$cf"); engine=$(field engine "$cf")
  rm -rf "$d" && mkdir -p "$d/src"
  tar -C "$repo" --exclude=./.git --exclude='./tests/privsep/results*' \
      --exclude='./tests/privsep/selftest/results*' -cf - . | tar -C "$d/src" -xf -
  if [ -f "$here/cases/$name.append" ]; then
    printf '\n# ---- SELFTEST MUTATION %s ----\n' "$name" >> "$d/src/action/harden.sh"
    cat "$here/cases/$name.append" >> "$d/src/action/harden.sh"
  fi
  if [ -f "$here/cases/$name.edit" ]; then
    if ! (cd "$d/src" && bash "$here/cases/$name.edit") > "$d/edit.log" 2>&1; then
      printf 'FAIL\tthe case edit did not apply (see %s/edit.log)\n' "$d" > "$d/verdict"
      return
    fi
  fi
  PRIVSEP_ENGINE=${engine:-${PRIVSEP_ENGINE:-}} PRIVSEP_PREFIX="$prefix-st-$name" \
    bash "$d/src/tests/privsep/run.sh" --no-build -j 1 -m "$mode" -o "$d/res" "$scenario" > "$d/run.out" 2>&1
  rc=$?
  verdict=FAIL
  if [ "$kind" = breakage ]; then
    # It must be a harness error, and for the reason the case names (`match`,
    # over run.sh's output, which lists each run's harness errors).
    if [ "$rc" -ne 2 ]; then
      why="run.sh exited $rc: the breakage was NOT detected"
    elif [ -n "$match" ] && ! grep -Eq -- "$match" "$d/run.out"; then
      why="a harness error, but not the expected one (/$match/): see $d/run.out"
    else
      verdict=PASS
      why="HARNESS ERROR: $(grep -E -- "${match:-.}" "$d/run.out" | grep -v '^\[run.sh\]' | head -1 | sed 's/^ *- *//' | cut -c1-160)"
    fi
  else
    if [ "$rc" -eq 2 ]; then
      why="the run had a harness error, so it proves nothing (see $d/res/SUMMARY.md)"
    elif [ "$rc" -ne 1 ]; then
      why="run.sh exited $rc (expected 1 for counted violations): the gate did not fail"
    elif cat "$d"/res/"$scenario"/*/report.txt 2>/dev/null | grep -v ' INFO' |
         grep -E '^\[[^]]*\] (R[1-5]b?|V3D) ' | grep -Eq -- "$match"; then
      verdict=PASS
      why="FLAGGED: $(cat "$d"/res/"$scenario"/*/report.txt | grep -v ' INFO' | grep -E '^\[[^]]*\] (R[1-5]b?|V3D) ' |
                     grep -E -- "$match" | head -1 | cut -c1-200)"
    else
      why="run.sh exited $rc and no counted violation matches /$match/: MISSED"
    fi
  fi
  printf '%s\t%s\n' "$verdict" "$why" > "$d/verdict"
  echo "[selftest] $name ($kind): $verdict"
}

running=0
for c in "${cases[@]}"; do
  run_case "$c" &
  running=$((running + 1))
  if [ "$running" -ge "$jobs" ]; then
    wait -n
    running=$((running - 1))
  fi
done
wait

python3 - "$out" "$here/cases" "${cases[@]}" <<'EOF'
import os, sys
out, cdir, cases = sys.argv[1], sys.argv[2], sys.argv[3:]
rows = ["| case | kind | scenario/mode | result | evidence |", "|---|---|---|---|---|"]
tot = {"mutant": [0, 0], "breakage": [0, 0]}
ok_all = True
for c in cases:
    kv = dict(l.rstrip("\n").split("=", 1) for l in open(os.path.join(cdir, c + ".case")) if "=" in l)
    try:
        verdict, why = open(os.path.join(out, c, "verdict")).read().rstrip("\n").split("\t", 1)
    except (OSError, ValueError):
        verdict, why = "FAIL", "no verdict (the case did not finish)"
    k = kv.get("kind", "?")
    tot.setdefault(k, [0, 0])
    tot[k][1] += 1
    if verdict == "PASS":
        tot[k][0] += 1
    else:
        ok_all = False
    rows.append("| %s | %s | %s/%s | %s | %s |" % (c, k, kv.get("scenario"), kv.get("mode"), verdict,
                                                 why.replace("|", "\\|")))
text = "\n".join(rows) + "\n\nmutants FLAGGED: %d/%d; breakages detected (HARNESS ERROR): %d/%d\n" % (
    tot["mutant"][0], tot["mutant"][1], tot["breakage"][0], tot["breakage"][1])
open(os.path.join(out, "SELFTEST.md"), "w").write(text)
print(text)
sys.exit(0 if ok_all else 1)
EOF
