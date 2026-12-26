#!/bin/bash
# This is the only phase with network access. No sch binary is mounted.
set -euo pipefail
cd "$(dirname "$0")"
family=$1
cases=$(python3 -I -B matrix.py "$family")
case "$family" in
    cooldown)
        read -r _ _ image <<< "$cases"
        podman build --pull=missing --memory 2g --build-arg RUST_IMAGE="$image" \
            -t "localhost/${TEST_PREFIX:-sch}-b22:cooldown" -f Cooldown.Containerfile .
        ;;
    js|python|ruby)
        podman build --pull=missing --target "$family" -t "localhost/${TEST_PREFIX:-sch}-b22:$family" .
        ;;
    *)
        while read -r _ _ image; do
            podman image exists "$image" || podman pull "$image" </dev/null
        done <<< "$cases"
        ;;
esac
