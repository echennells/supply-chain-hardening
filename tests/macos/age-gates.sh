#!/bin/bash
# Run in a dedicated macOS job. Leave the runner's npm and Yarn installs alone.
set -euo pipefail
work="${RUNNER_TEMP:?}/age-gates"

stage() {
  local name=$1 url=$2 sha=$3
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 -o "$name.tgz" "$url"
  printf '%s  %s\n' "$sha" "$name.tgz" | shasum -a 256 -c -
  mkdir "$name"
  tar -xzf "$name.tgz" -C "$name" --strip-components 1
}

if [[ $1 == before ]]; then
  mkdir "$work"
  cd "$work"
  stage npm https://registry.npmjs.org/npm/-/npm-11.21.3.tgz \
    ee5fc68e724c4bdba38db9d96d9c661d4e736e4be7001ae44d2fbbaa52159514
  stage yarn https://registry.npmjs.org/@yarnpkg/cli-dist/-/cli-dist-4.19.0.tgz \
    96a5c3ec72472c44e16042caded154ad4c5cf267ab42ed337a9aa1f501a4f735
  mkdir bin
  ln -s ../npm/bin/npm-cli.js bin/npm
  ln -s ../npm/bin/npx-cli.js bin/npx
  ln -s ../yarn/bin/yarn.js bin/yarn
  echo "$work/bin" >> "$GITHUB_PATH"

  # Copy only the input files. A lockfile from the control build could
  # exempt the very version this test is meant to exercise.
  mkdir -p control/src
  printf '%s\n' '[package]' 'name = "age_check"' 'version = "0.1.0"' 'edition = "2021"' \
    '[dependencies]' 'itoa = "=1.0.11"' > control/Cargo.toml
  echo 'fn main() {}' > control/src/main.rs
  cp -R control candidate
  cd control
  cargo build
  exit 0
fi

[[ $1 == after ]]
cd "$work/candidate"
expect_value() {
  local expected=$1 actual
  shift
  actual=$("$@")
  printf '%s reported %s (expected %s)\n' "$*" "$actual" "$expected"
  [[ $actual == "$expected" ]]
}
expect_value 11.21.3 npm --version
expect_value 4.19.0 yarn --version
expect_value 3650 npm config get min-release-age
expect_value true npm config get ignore-scripts
expect_value 5256000 env YARN_ENABLE_COLORS=0 yarn config get npmMinimalAgeGate
expect_value false env YARN_ENABLE_COLORS=0 yarn config get enableScripts
[[ ! -e Cargo.lock ]]
if cargo build > "$work/build.log" 2>&1; then
  echo "::error::Cargo accepted the control dependency inside the age window"
  exit 1
fi
cat "$work/build.log"
grep -Fq 'blocked fresh versions that could not be cooled further' "$work/build.log"
grep -Fq 'itoa' "$work/build.log"
[[ ! -e Cargo.lock ]]

# A lockfile fallback or a broken backend cannot satisfy the refusal above.
# The verifier itself can only attest to routing, so retain its WEAK grade.
"$GITHUB_WORKSPACE/action/verify.sh" --fail-on=config | tee "$work/report"
for tool in npm yarn; do
  grep -Eq "^OK +PARSED +$tool age gate " "$work/report"
  grep -Eq "^OK +PARSED +$tool lifecycle scripts blocked " "$work/report"
done
grep -Eq '^WEAK +FUNCTIONAL +cargo publish-age gate .*COOLDOWN_MINUTES=5256000 ' "$work/report"
grep -Eq "^WEAK +FUNCTIONAL +cargo age-gate refuses .*incompatible-publish-age='deny'" "$work/report"
