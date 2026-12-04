#!/bin/bash
# The npm differential for internal/npmrc: npm's own config reader (ini +
# @npmcli/config, from the npm releases pinned below) reads every ~/.npmrc of
# the corpus and every file Merge makes of them; the result is
# internal/npmrc/testdata/npm/resolve.json.gz, which TestMergeOutputsInNpm and
# TestNpmModelMatchesNpm read. The exact command:
#
#   tests/npmini/run.sh <scratch-dir>
#
# It needs podman and network access (npm pack), writes only under
# <scratch-dir>, and leaves the testdata in <scratch-dir>/resolve.json.gz.
# Pinned: golang:1.25 (mkcorpus), node:22 (resolve.js), npm 10.9.9, 11.21.3
# and 12.2.3. A change to internal/npmrc changes Merge's output, which the test
# notices (by sha256); run this again then.
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mkdir -p "$1" && cd "$1" && pwd)
rm -rf "$scratch/c" && mkdir -p "$scratch/c" "$scratch/npm"
podman run --rm --name "sch-v220-s3c-npmini-go-$$" -e GOTOOLCHAIN=local -e GOFLAGS=-mod=mod \
  -v "$here:/src:ro,Z" -v "$scratch:/s:Z" -w /src docker.io/library/golang:1.25 \
  go run ./tests/npmini/mkcorpus -out /s/c
podman run --rm --name "sch-v220-s3c-npmini-node-$$" -v "$here:/src:ro,Z" -v "$scratch:/s:Z" -w /s \
  docker.io/library/node:22 bash -euo pipefail -c '
    for v in 10.9.9 11.21.3 12.2.3; do
      [ -f "/s/npm/npm-$v/package/package.json" ] || {
        (cd /s/npm && npm pack -q "npm@$v" >/dev/null && mkdir -p "npm-$v" && tar -xzf "npm-$v.tgz" -C "npm-$v")
      }
      node /src/tests/npmini/resolve.js "/s/npm/npm-$v/package" /s/c/files.json "/s/c/res-$v.json"
    done
    node /src/tests/npmini/assemble.js /s/c/corpus.json /s/resolve.json.gz /s/c/res-10.9.9.json /s/c/res-11.21.3.json /s/c/res-12.2.3.json
  '
