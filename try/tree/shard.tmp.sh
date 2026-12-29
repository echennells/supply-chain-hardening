#!/bin/bash
# shard.sh PKG N: every test of one package, in N groups at the same time (in the Go container)
set -m # otherwise a job in the background starts with SIGINT ignored
D=$(mktemp -d); cd /src/$1 && go test -c -o $D/pkg.test . && mapfile -t L < <($D/pkg.test -test.list . | grep -E '^(Test|Fuzz|Example)'); echo "$1: ${#L[@]} tests in $2 groups"
for ((i=0;i<$2;i++)); do p=; for ((j=i;j<${#L[@]};j+=$2)); do p="$p|${L[j]}"; done; ($D/pkg.test -test.run "^(${p#|})\$" > $D/shard.$i 2>&1; echo "group $i: exit $?" >> $D/shard.$i) & done; wait
cat $D/shard.* 2>/dev/null | grep -av "^PASS$" | cut -c1-420 | head -${LINES_MAX:-90}
