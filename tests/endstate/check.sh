#!/bin/bash
# check.sh linux <engine> <image> <out> [only]   |   check.sh macos <out> [only]
# Runs the end-state checks on the product (out/bin/sch: every check must
# pass), then on each mutant build.sh made (out/bin/sch-<name>: the check
# named for it in endstate.py MUTANTS must fail, and the run's controls
# pass). only: "product" or one mutant's name. Exit 0 only if all of that holds.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
plat=$1
shift
if [ "$plat" = linux ]; then
  engine=$1 image=$2 out=$3
  shift 3
  run() { python3 -I -B "$here/endstate.py" run-linux --engine "$engine" --image "$image" "$@"; }
else
  out=$1
  shift
  run() { python3 -I -B "$here/endstate.py" run-macos "$@"; }
fi
only=${1:-}
out=$(cd "$out" && pwd)
mkdir -p "$out/res"
fail=0
summary=()
if [ -z "$only" ] || [ "$only" = product ]; then
  scns=(main links)
  [ "$plat" = macos ] && scns+=(inherit)
  if run --sch "$out/bin/sch" --allow "$out/allow.json" --out "$out/res/product" --scenarios "${scns[@]}" < /dev/null; then
    summary+=("PASS  product: every check passes (${scns[*]})")
  else
    summary+=("FAIL  product"); fail=1
  fi
fi
matched=
while read -r name check scns; do
  [ -z "$only" ] || [ "$only" = "$name" ] || continue
  matched=1
  [ -x "$out/bin/sch-$name" ] || { summary+=("FAIL  mutant $name: not built"); fail=1; continue; }
  # shellcheck disable=SC2086
  if run --sch "$out/bin/sch-$name" --allow "$out/allow.json" --out "$out/res/$name" --scenarios $scns \
       --expect "$check" --mutant "$name" < /dev/null; then
    summary+=("PASS  mutant $name caught by $check")
  else
    summary+=("FAIL  mutant $name NOT caught by $check (or a control failed)"); fail=1
  fi
done < "$out/mutants.txt"
# POL1-12: a run name that is neither the product nor one of this
# platform's mutants ran nothing, and must not pass.
if [ -n "$only" ] && [ "$only" != product ] && [ -z "$matched" ]; then
  summary+=("FAIL  $only: no mutant of that name for $plat"); fail=1
fi
printf '%s\n' "${summary[@]}" | tee "$out/res/summary.txt"
exit $fail
