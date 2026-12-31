#!/usr/bin/env bats
# The Action and sch, the host program, may differ in a setting only where
# docs/v3/action-and-host.md says why (host-differences.py).

load helpers

setup() {
  common_setup
  [ "$(uname -s)" = Linux ] || skip "the list of sch's settings is the one of Linux"
}

# The versions of cmd/sch/hostsettings_test.go: a current one of each tool, and none
# of this machine's own. A real go or dotnet writes more files. Composer's folder is
# given because it depends on whether the machine has /etc/xdg.
current_tools() {
  bare_path
  stub_bin npm 'echo 12.2.3'
  stub_bin pnpm 'echo 12.29.0'
  stub_bin yarn 'echo 4.19.0'
  stub_bin bun 'echo 1.4.5'
  stub_bin composer 'echo "Composer version 2.11.4"'
  stub_bin bundle 'echo "Bundler version 4.1.2"'
  stub_bin uv 'echo "uv 0.13.9"'
  stub_bin pip 'echo "pip 26.1 from /x (python 3.13)"'
  stub_bin poetry 'echo "Poetry (version 2.5.3)"'
  stub_bin cargo 'echo "cargo 1.100.0"'
}

@test "every setting in which the Action and sch differ has a reason in the document" {
  current_tools
  run harden PATH="$BARE_PATH" COMPOSER_HOME="$TEST_HOME/.composer" -- --emit=plain
  [ "$status" -eq 0 ]
  run python3 "$BATS_TEST_DIRNAME/host-differences.py" "$TEST_HOME" "$ENV_FILE"
  echo "$output"
  [ "$status" -eq 0 ]
}

@test "the comparison sees a setting that changes, one that goes and one that is new" {
  current_tools
  run harden PATH="$BARE_PATH" COMPOSER_HOME="$TEST_HOME/.composer" -- --emit=plain
  [ "$status" -eq 0 ]
  sed -i 's/^minimumReleaseAge: .*/minimumReleaseAge: 1/' "$PNPM_DIR/config.yaml"
  sed -i '/^min-release-age=/d' "$TEST_HOME/.npmrc"
  echo 'export NPM_CONFIG_STRICT_SSL=false' >> "$ENV_FILE"
  mkdir -p "$TEST_HOME/.dotnet"; echo 70f63431 > "$TEST_HOME/.dotnet/11.0.100_MachineId.dotnetUserLevelCache" # .NET 11
  run python3 "$BATS_TEST_DIRNAME/host-differences.py" "$TEST_HOME" "$ENV_FILE"
  echo "$output"
  [ "$status" -eq 1 ]
  [[ "$output" == *"not in the table: .config/pnpm/config.yaml | minimumReleaseAge | 2880 | 1"* ]]
  [[ "$output" == *"not in the table: .npmrc | min-release-age | 2 | -"* ]]
  [[ "$output" == *"not in the table: env | NPM_CONFIG_STRICT_SSL | - | false"* ]]
}
