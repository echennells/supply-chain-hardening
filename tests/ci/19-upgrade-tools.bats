#!/usr/bin/env bats

# upgrade_tools: npm and pip replaced by a pinned release where the one here is too old for
# the wait. Off unless asked for. What must never happen is that a download which is not the
# pinned file is run.
#
# Stubs throughout, so what a real npm and pip do with the commands is not seen here: the
# smoke job `action-upgrade-tools` runs them. A curl hands out PAYLOAD and notes the
# address, and a copy of harden.sh has PAYLOAD's digest where a test needs it accepted.

load helpers

setup() {
  common_setup
  CALLS="$BATS_TEST_TMPDIR/calls"
  : > "$CALLS"
  PAYLOAD="$BATS_TEST_TMPDIR/payload.tgz"
  mkdir -p "$BATS_TEST_TMPDIR/npm/package/bin"
  echo '// npm' > "$BATS_TEST_TMPDIR/npm/package/bin/npm-cli.js"
  tar -czf "$PAYLOAD" -C "$BATS_TEST_TMPDIR/npm" package
  stub_bin curl 'o="" u=""
while [ $# -gt 0 ]; do case "$1" in -o) o=$2; shift ;; http*) u=$1 ;; esac; shift; done
echo "curl $u" >> "'"$CALLS"'"
[ ! -e "'"$BATS_TEST_TMPDIR"'/down" ] || { echo "curl: (22) error: 503" >&2; exit 22; }
cp "'"$PAYLOAD"'" "$o"'
  PREFIX="$BATS_TEST_TMPDIR/prefix"
  mkdir -p "$PREFIX/bin" "$PREFIX/lib/node_modules"
  old_npm 10.9.9
  # node: where it is, and the new npm's installation of itself
  stub_bin node 'case "$1" in
  -p) case "$2" in *process.execPath*) [ -e "'"$BATS_TEST_TMPDIR"'/node18" ] || echo "$0" ;; *) echo 22 ;; esac ;;
  */package/bin/npm-cli.js)
    echo "npm-cli as=${AS_ROOT:-me} $*" >> "'"$CALLS"'"
    [ ! -e "'"$BATS_TEST_TMPDIR"'/broken" ] || { echo "npm error EACCES"; echo "npm error A complete log of this run can be found in: /tmp/x"; exit 1; }
    printf "#!/bin/sh\n[ \"\$1\" != --version ] || echo 11.21.3\n" > "'"$TEST_BIN"'/npm" ;;
esac'
}

old_npm() { stub_bin npm 'case "$*" in --version) echo '"$1"' ;; "prefix -g") echo "'"$PREFIX"'" ;; *) echo STUB ;; esac'; }

# fake_python <3.10 or later> <packages writable> <ensurepip writable> <pip> <ensurepip pip or -> <pip elsewhere>
fake_python() {
  P="$BATS_TEST_TMPDIR/py"; mkdir -p "$P"; echo "$4" > "$P/pip"; echo "$5" > "$P/seed"
  stub_bin python3 'P="'"$P"'"
case "$*" in
  "-m pip --version") v=$(cat "$P/pip"); [ "$v" = none ] || echo "pip $v from /x (python 3.12)" ;;
  "-I -c "*sys.version_info*) printf "%s\n" '"$1 $2 $3"' "$(cat "$P/seed")" '"$6"' ;;
  "-I -c "*run_module*) shift 3; echo "pip-install as=${AS_ROOT:-me} $*" >> "'"$CALLS"'"
    [ ! -e "'"$BATS_TEST_TMPDIR"'/broken" ] || { echo "error: no"; exit 1; }
    echo 26.3.1 > "$P/pip" ;;
  "-I -c "*_WHEEL_PKG_DIR*copyfile*) shift 3; echo "ensurepip as=${AS_ROOT:-me} $*" >> "'"$CALLS"'"; echo "$2" > "$P/seed" ;;
  "-I -c import ensurepip; print(ensurepip.version())") cat "$P/seed" ;;
esac'
  stub_bin pip 'case "$*" in *--version*) echo "pip $(cat "'"$P"'/pip") from /x (python 3.12)" ;; esac'
}

pin_the_payload() {
  local sum
  sum=$(if have sha256sum; then sha256sum < "$PAYLOAD"; else shasum -a 256 < "$PAYLOAD"; fi | cut -d' ' -f1)
  sed "s/^\(UPGRADE_[A-Z]*_SHA256\)=\"[0-9a-f]*\"/\1=\"$sum\"/" "$HARDEN_SH" > "$BATS_TEST_TMPDIR/harden-payload.sh"
  [ "$(grep -c "^UPGRADE_[A-Z]*_SHA256=\"$sum\"" "$BATS_TEST_TMPDIR/harden-payload.sh")" -eq 2 ]
  HARDEN_SH="$BATS_TEST_TMPDIR/harden-payload.sh"
}

up() { run harden "$@" -- --emit=plain; echo "$output"; cat "$CALLS"; [ "$status" -eq 0 ]; }

@test "upgrade_tools: anything but npm and pip is rejected before anything is written" {
  local v
  for v in pnpm npm,bun NPM all npm,npm 'npm pip' "$(printf 'npm\npip')"; do
    run harden UPGRADE_TOOLS="$v" ECOSYSTEMS=npm -- --emit=plain
    [ "$status" -eq 2 ] || { echo "'$v': $status"; echo "$output"; return 1; }
    [[ "$output" == *"upgrade_tools takes npm, pip or both"* ]]
    [ ! -e "$TEST_HOME/.npmrc" ]
  done
}

@test "upgrade_tools: without it nothing is downloaded, and the warning about an old npm and pip names it" {
  fake_python yes yes yes 24.0 24.0 no
  up ECOSYSTEMS=npm,pip
  [ ! -s "$CALLS" ]
  [[ "$output" == *"npm 10.9.9 does NOT implement min-release-age"*"or set upgrade_tools: npm,"* ]]
  [[ "$output" == *"pip 24.0 does NOT implement uploaded-prior-to"*"or set upgrade_tools: pip,"* ]]
}

@test "upgrade_tools: an old npm is replaced, from the pinned file and without the network or scripts" {
  pin_the_payload
  up UPGRADE_TOOLS=npm ECOSYSTEMS=npm
  [ "$(grep -c '^curl ' "$CALLS")" -eq 1 ]
  grep -qx 'curl https://registry.npmjs.org/npm/-/npm-11.21.3.tgz' "$CALLS"
  grep '^npm-cli as=me ' "$CALLS" | grep -q -- "install -g --prefix $PREFIX .*--offline --ignore-scripts .*/npm.tgz\$"
  [[ "$output" == *"npm 11.21.3 installed in $PREFIX, its SHA-256 checked (it was 10.9.9)"* ]]
  [[ "$output" != *"does NOT implement"* ]]
  assert_file_contains "$OUT_FILE" "ecosystems_effective=npm"
  # nothing is left of the download
  [ -z "$(find "$TEST_TMP" -name 'npm.tgz' -o -name npm-cli.js)" ]
}

@test "upgrade_tools: a file that is not the pinned one is not run, for npm and for pip" {
  fake_python yes yes yes 24.0 24.0 no
  up UPGRADE_TOOLS=npm,pip ECOSYSTEMS=npm,pip
  [ "$(grep -c '^curl ' "$CALLS")" -eq 2 ]
  [ -z "$(grep -v '^curl ' "$CALLS")" ]
  [ "$(grep -c 'not the pinned' <<<"$output")" -eq 2 ]
  [[ "$output" == *"npm 10.9.9 does NOT implement"* ]]
  [[ "$output" == *"pip 24.0 does NOT implement"* ]]
  assert_file_contains "$OUT_FILE" "ecosystems_degraded=npm,pip"
}

@test "upgrade_tools: a failed download or installation leaves the tools and the run as they were" {
  fake_python yes yes yes 24.0 - no
  touch "$BATS_TEST_TMPDIR/down"
  up UPGRADE_TOOLS=npm,pip ECOSYSTEMS=npm,pip
  [ "$(grep -c 'downloading https://.* failed (exit 22' <<<"$output")" -eq 2 ]
  rm "$BATS_TEST_TMPDIR/down"; touch "$BATS_TEST_TMPDIR/broken"
  pin_the_payload
  up UPGRADE_TOOLS=npm,pip ECOSYSTEMS=npm,pip
  [[ "$output" == *"npm 11.21.3 was not installed: npm error EACCES"* ]]
  [[ "$output" == *"pip 26.3.1 was not installed: error: no"* ]]
  assert_file_contains "$OUT_FILE" "ecosystems_degraded=npm,pip"
}

@test "upgrade_tools: tools that know the wait stay" {
  pin_the_payload
  fake_python yes yes yes 26.0 26.1 no
  old_npm 11.10.0
  up UPGRADE_TOOLS=pip,npm ECOSYSTEMS=npm,pip
  [ ! -s "$CALLS" ]
  [[ "$output" == *"npm 11.10.0 knows the wait and stays"* ]]
}

@test "upgrade_tools: Node and Python that are too old for the new ones are named" {
  pin_the_payload
  fake_python no yes yes 21.0 21.0 no
  touch "$BATS_TEST_TMPDIR/node18"
  up UPGRADE_TOOLS=npm,pip ECOSYSTEMS=npm,pip
  [ ! -s "$CALLS" ]
  [[ "$output" == *"needs Node 20.17 or later"* ]]
  [[ "$output" == *"needs Python 3.10 or later"* ]]
}

@test "upgrade_tools: where this account cannot write, sudo does it, and without sudo it says so" {
  [ "$(id -u)" -ne 0 ] || skip "root can write everywhere"
  pin_the_payload
  fake_python yes no no 24.0 24.0 yes
  chmod a-w "$PREFIX/bin"
  stub_bin sudo '[ "$1" != -n ] || shift; AS_ROOT=root exec "$@"'
  up UPGRADE_TOOLS=npm,pip ECOSYSTEMS=npm,pip
  grep -q '^npm-cli as=root ' "$CALLS"
  grep -q '^pip-install as=root .*--ignore-installed .*/pip-26.3.1-py3-none-any.whl$' "$CALLS"
  grep -q '^ensurepip as=root .*/pip-26.3.1-py3-none-any.whl 26.3.1$' "$CALLS"
  assert_file_contains "$OUT_FILE" "ecosystems_effective=npm,pip"

  : > "$CALLS"; old_npm 10.9.9; fake_python yes no no 24.0 24.0 yes
  stub_bin sudo 'exit 1'
  up UPGRADE_TOOLS=npm,pip ECOSYSTEMS=npm,pip
  chmod u+w "$PREFIX/bin"
  [ ! -s "$CALLS" ]
  [ "$(grep -c 'no sudo without a password' <<<"$output")" -eq 2 ]
  [[ "$output" == *"a new virtual environment still gets pip 24.0, which has no wait"* ]]
}

@test "upgrade_tools: the pip of new virtual environments is replaced too, also where only that one is old" {
  pin_the_payload
  # as actions/setup-python has it: a new pip, and the one that came with Python 3.12
  fake_python yes yes yes 26.2.2 25.0.1 no
  up UPGRADE_TOOLS=pip ECOSYSTEMS=pip
  [ -z "$(grep '^pip-install' "$CALLS")" ]
  grep -q '^ensurepip as=me .* 26.3.1$' "$CALLS"
  [[ "$output" == *"a new virtual environment of $TEST_BIN/python3 gets pip 26.3.1 too (it was 25.0.1)"* ]]
  : > "$CALLS"
  fake_python yes yes yes 24.0 - no
  up UPGRADE_TOOLS=pip ECOSYSTEMS=pip
  grep -q '^pip-install as=me ' "$CALLS"
  [ -z "$(grep 'ensurepip\|ignore-installed' "$CALLS")" ]
}

@test "upgrade_tools: what is done to ensurepip, in both of its forms" {
  local real code d="$BATS_TEST_TMPDIR/ens"
  real=$(command -v python3) || skip "no python3"
  code=$(sed -n "/^ENSUREPIP_TAKES='\$/,/^'\$/p" "$HARDEN_SH" | sed '1d;$d')
  [ -n "$code" ]
  mkdir -p "$d/ensurepip/_bundled" "$d/wheels"
  echo new > "$d/pip-26.3.1-py3-none-any.whl"; echo old > "$d/wheels/pip-24.0-py3-none-any.whl"
  takes() { "$real" -c "import sys; sys.path.insert(0, '$d')
$code" "$d/pip-26.3.1-py3-none-any.whl" 26.3.1; }
  # Python's own: the version is a line of the file, and the wheel has to be there first
  printf '_PIP_VERSION = "24.0"\n_WHEEL_PKG_DIR = None\nA = "_PIP_VERSION = 1"\n' > "$d/ensurepip/__init__.py"
  takes
  [ "$(cat "$d/ensurepip/__init__.py")" = "$(printf '_PIP_VERSION = "26.3.1"\n_WHEEL_PKG_DIR = None\nA = "_PIP_VERSION = 1"\n')" ]
  [ "$(cat "$d/ensurepip/_bundled/pip-26.3.1-py3-none-any.whl")" = new ]
  # a distribution's: a further file in its folder, and no change to Python
  printf '_PIP_VERSION = "24.0"\n_WHEEL_PKG_DIR = "%s"\n' "$d/wheels" > "$d/ensurepip/__init__.py"
  takes
  grep -q '"24.0"' "$d/ensurepip/__init__.py"
  [ "$(ls "$d/wheels")" = "$(printf 'pip-24.0-py3-none-any.whl\npip-26.3.1-py3-none-any.whl')" ]
  # another form than these: no change
  printf 'VERSION = "24.0"\n' > "$d/ensurepip/__init__.py"; rm "$d/ensurepip/_bundled/"*
  run takes
  [ "$status" -ne 0 ]
  [ "$(cat "$d/ensurepip/__init__.py")" = 'VERSION = "24.0"' ]
  [ -z "$(ls "$d/ensurepip/_bundled")" ]
}

@test "upgrade_tools: a tool that is not among the ecosystems stays, and --home-only ignores the input" {
  pin_the_payload
  up UPGRADE_TOOLS=npm ECOSYSTEMS=pnpm
  [ ! -s "$CALLS" ]
  [[ "$output" == *"upgrade_tools names npm, but npm is not among the hardened ecosystems"* ]]
  run harden_agent UPGRADE_TOOLS=npm ECOSYSTEMS=npm
  [ "$status" -eq 0 ]
  [ ! -s "$CALLS" ]
  [[ "$output" == *"Ignored in this mode: UPGRADE_TOOLS=npm."* ]]
}
