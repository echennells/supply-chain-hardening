#!/bin/bash
# tests/env/in/grokbot.sh first|rebuilt: the shape of Grokbot's VM
# (reports/v3/environments.md). From that VM's probe output of 2026-12-05, as
# its agent printed it: an ordinary user with passwordless sudo; HOME is its
# passwd home, private (mode 710); each command is "bash -O extglob -c" (not a
# login shell) with ~/.local/bin first on PATH.
# Inferred by that agent from file times, not observed: a rebuild keeps only
# the home, restored with new file times, and nothing root wrote.
#
#   first:   root installs sch in /usr/local/bin; the user runs "sch apply".
#   rebuilt: a NEW container with the same home volume. Every file in the home
#            gets a new time. Nothing outside the home carried over.
. /in/common.sh
box() { setpriv --reuid 1000 --regid 1000 --init-groups env -i HOME=/home/dev USER=dev LOGNAME=dev \
  PATH=/home/dev/.local/bin:/usr/local/bin:/usr/bin:/bin /bin/bash -O extglob -c "$1"; }
system_level() { [ -e /etc/npmrc ] && [ -e /etc/pip.conf ] && [ -e /etc/uv/uv.toml ]; }

case ${1:-} in
first)
  chown 1000:1000 /home/dev && chmod 710 /home/dev
  say "== the shape"
  expect_eq "the user" "1000:/home/dev" "$(getent passwd dev | cut -d: -f3,6)"
  expect "sudo without a password" box 'sudo -n true'
  say "== CONTROL: before sch runs, nothing is hardened"
  expect_eq "a project's install script" RAN "$(postinstall box)"
  expect "no system level" sh -c '[ ! -e /etc/npmrc ]'

  say "== root installs sch; the user applies"
  install -o 0 -g 0 -m 0755 /in-bin/sch /usr/local/bin/sch
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  say "$out" | cut -c1-200
  expect_eq "sch apply exit status" 0 "$rc"
  say "== the outcome"
  expect_eq "npm ignore-scripts" true "$(box 'cd / && npm config get ignore-scripts' 2>/dev/null)"
  expect_eq "a project's install script" blocked "$(postinstall box)"
  expect "pip reports the wait" box 'pip config list 2>/dev/null | grep -q uploaded-prior-to'
  expect "the system level is written" system_level
  expect_eq "~/.npmrc: owner and mode" "1000:600" "$(stat -c %u:%a /home/dev/.npmrc)"
  say "== a second run changes nothing"
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  expect_eq "exit status" 0 "$rc"
  expect "it says so" has_line "already up to date" "$out"
  ;;
rebuilt)
  find /home/dev -exec touch {} +
  say "== after the rebuild, before anything is run"
  expect "nothing root wrote is left" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /usr/local/bin/sch ] && [ ! -e /var/lib/supply-chain-hardening ]'
  expect_eq "npm ignore-scripts, from the user files that survived" true "$(box 'cd / && npm config get ignore-scripts' 2>/dev/null)"
  expect_eq "a project's install script" blocked "$(postinstall box)"

  say "== the user keeps a copy of sch under the home"
  box 'mkdir -p ~/.local/bin && cp /in-bin/sch ~/.local/bin/sch && chmod 755 ~/.local/bin/sch'
  out=$(box 'cd ~ && sch verify --json' 2>/dev/null); rc=$?
  expect_eq "verify flags the missing system layer" 1 "$rc"
  expect "the missing system layer is a GAP" python3 -c '
import json,sys
rows=json.load(sys.stdin)["rows"]
assert [r["status"] for r in rows if r["protection"]=="system layer rebuild drift"]==["GAP"]
' <<<"$out"
  out=$(box 'cd ~ && sch preflight' 2>&1); rc=$?
  say "$out" | grep -v '^unchanged' | cut -c1-200
  expect_eq "sch preflight exit status" 0 "$rc"
  expect "every user file is reported, and none as changed by its new time" all_unchanged "$(your_files "$out")"
  expect "preflight lists the missing system level" has_line "^would create .*/etc/npmrc" "$out"
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  say "$out" | grep -v '^unchanged' | cut -c1-200
  expect_eq "sch apply from the home copy: exit status" 1 "$rc"
  expect "it says how to give root a copy it can trust" has_line "sudo install -o root -g 0 -m 0755 ./sch /usr/local/bin/sch" "$out"
  expect "the system level is still missing" sh -c '[ ! -e /etc/npmrc ]'

  say "== the user installs sch as root, then applies"
  out=$(box 'sudo -n install -o root -g 0 -m 0755 ~/.local/bin/sch /usr/local/bin/sch && cd ~ && /usr/local/bin/sch apply' 2>&1); rc=$?
  expect_eq "exit status" 0 "$rc"
  expect "the system level is written again" system_level
  expect_eq "a project's install script" blocked "$(postinstall box)"

  say "== from then on plain \"sch apply\" works: the copy under the home hands sudo the installed one"
  expect_eq "which sch runs" /home/dev/.local/bin/sch "$(box 'command -v sch')"
  rm -f /etc/npmrc
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  expect_eq "exit status" 0 "$rc"
  expect "the system level is written again" system_level
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  expect_eq "again: exit status" 0 "$rc"
  expect "again: nothing changes" has_line "already up to date" "$out"
  ;;
*) say "usage: grokbot.sh first|rebuilt"; exit 2 ;;
esac
finish
