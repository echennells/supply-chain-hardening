#!/bin/bash
# build.sh <tree> <out> [mutant...]: sch from the tree (CGO_ENABLED=0,
# -trimpath), the tree's root allowlist for this platform (allowlist/), and
# one sch per mutant (all of this platform's when none is named), each built
# from a copy of the tree with the mutant's edits (endstate.py mutate). The
# allowlist always comes from the tree itself, never from a mutant.
set -euo pipefail
tree=$(cd "$1" && pwd)
out=$2
shift 2
here=$(cd "$(dirname "$0")" && pwd)
plat=$(go env GOOS)
mkdir -p "$out/bin" "$out/mut"
out=$(cd "$out" && pwd)
(cd "$tree" && CGO_ENABLED=0 go build -trimpath -o "$out/bin/sch" ./cmd/sch && go run ./tests/endstate/allowlist > "$out/allow.json")
python3 -I -B "$here/endstate.py" mutants "$plat" > "$out/mutants.txt"
while read -r name check scns; do
  if [ $# -gt 0 ] && ! printf '%s\n' "$@" | grep -qx "$name"; then continue; fi
  dst=$(mktemp -d "$out/mut/$name.XXXXXX")
  python3 -I -B "$here/endstate.py" mutate "$name" "$tree" "$dst/src"
  (cd "$dst/src" && CGO_ENABLED=0 go build -trimpath -o "$out/bin/sch-$name" ./cmd/sch)
  echo "built mutant $name (caught by: $check; scenarios: $scns)"
done < "$out/mutants.txt"
