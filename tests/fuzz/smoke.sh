#!/usr/bin/env bash
# Short unprivileged smoke run. Any Go failure fails this check.
set -euo pipefail
test "$(id -u)" != 0
log=$(mktemp)
trap 'rm -f "$log"' EXIT
smoke() {
    local package="$1" target="$2"
    go test -list "^${target}$" "./$package" > "$log"
    grep -Fxq "$target" "$log"
    echo "Testing $package/$target"
    go test -run '^$' -parallel 2 -fuzz "^${target}$" -fuzztime 30s "./$package" | tee "$log"
    grep -Eq 'execs: [1-9][0-9]* ' "$log"
}

smoke internal/verify FuzzVerifierSettings
smoke internal/verify FuzzVerifierOutput
smoke internal/probe FuzzYarnStartup
