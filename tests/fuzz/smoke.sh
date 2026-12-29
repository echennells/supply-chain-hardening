#!/usr/bin/env bash
# Short unprivileged smoke run. Any Go failure fails this check.
set -euo pipefail
(( EUID != 0 ))
log=$(mktemp)
trap 'rm -f "$log"' EXIT
smoke() {
    local package="$1" target="$2" count="${3:-100000}"
    go test -list "^${target}$" "./$package" > "$log"
    grep -Fxq "$target" "$log"
    echo "Testing $package/$target"
    # Bound work by execution count to avoid the timed coordinator race.
    go test -run '^$' -parallel 2 -fuzz "^${target}$" -fuzztime "${count}x" -fuzzminimizetime 100x "./$package" | tee "$log"
    grep -Eq 'execs: [1-9][0-9]* ' "$log"
}

if [[ "${OS:-}" == Windows_NT ]]; then
    # Paths and access lists. The targets with fewer runs make files.
    smoke internal/sys FuzzPaths
    smoke internal/sys FuzzText
    smoke internal/sys FuzzReparse
    smoke internal/sys FuzzAccessList
    smoke internal/sys FuzzRawAccessList
    smoke internal/sys FuzzNames 5000
    smoke internal/probe FuzzSession
    smoke internal/verify FuzzLauncherPython 20000
    smoke internal/verify FuzzBatchProgram 10000
    exit
fi

smoke internal/verify FuzzVerifierSettings
smoke internal/verify FuzzVerifierOutput
smoke internal/probe FuzzYarnStartup
