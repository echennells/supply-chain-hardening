# tests/env/in/common.sh: helpers for the scenarios, sourced inside the
# container. A scenario prints one PASS or FAIL line per check and exits 1 if
# any check failed.
FAILS=0
say() { printf '%s\n' "$*"; }
# expect <what> <command...>: PASS when the command succeeds.
expect() {
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then say "PASS  $what"; else say "FAIL  $what"; FAILS=$((FAILS + 1)); fi
}
# expect_eq <what> <want> <got>
expect_eq() {
  if [ "$2" = "$3" ]; then say "PASS  $1 ($3)"; else say "FAIL  $1: want '$2', got '$3'"; FAILS=$((FAILS + 1)); fi
}
# has_line <regex> <text>, no_line <regex> <text>: is there such a line?
has_line() { grep -Eq -- "$1" <<< "$2"; }
no_line() { ! grep -Eq -- "$1" <<< "$2"; }
# your_files <sch output>: the lines of the caller's own half.
your_files() { sed -n '/^== your files/,/^== root/p' <<< "$1" | grep -v '^== '; }
# all_unchanged <lines>: there are lines, and each starts with "unchanged".
all_unchanged() { [ -n "$1" ] && ! grep -qv '^unchanged' <<< "$1"; }
finish() {
  if [ "$FAILS" = 0 ]; then say "RESULT: PASS"; exit 0; fi
  say "RESULT: FAIL ($FAILS)"; exit 1
}
# postinstall <run...>: make a project whose install script leaves a marker,
# run "npm install" in it through <run...> (a command that runs its arguments
# as the account under test), and print RAN or blocked. No network is used:
# the project has no dependencies.
postinstall() {
  local t; t=$(mktemp -d /tmp/proj.XXXXXX); chmod 777 "$t"
  printf '{"name":"p","version":"1.0.0","scripts":{"postinstall":"touch %s/RAN"}}\n' "$t" > "$t/package.json"
  chmod 666 "$t/package.json"
  "$@" "cd $t && npm install --offline --no-audit --no-fund" >/dev/null 2>&1
  if [ -e "$t/RAN" ]; then echo RAN; else echo blocked; fi
}
