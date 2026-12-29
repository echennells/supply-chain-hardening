#!/bin/bash
# tests/env/in/hatch.sh: the Hatch VM shape (reports/v3/environments.md).
# From that VM's probe output of 2026-12-05, as its agent printed it: every
# command runs as root inside a user namespace, with gid 0 and no other group;
# HOME=/home/hatch while root's passwd home is /root; the home reads
# 0:65534, mode 2770; a new file there comes out group 65534, mode 660, and
# "chgrp 65534" on it is refused; each command is "bash --norc --noprofile -c".
# Follows from what it printed (the id maps and the chgrp results): the home's
# group is outside the namespace's id map.
# Not in the probe: the umask (0007 here, inferred from that mode 660), and
# that only the home survives a rebuild (what is said of the platform; no
# rebuild was observed). sch is kept under the home for that reason.
#
# Stage 1 (the container's root) builds that shape and re-runs this script as
# root of a new user namespace that maps ids 0..65534 to this namespace's
# 1..65535. Group 65536 is then outside the map. It does so twice: once with
# the groups dropped on the way in, as on that VM ("inside"), and once keeping
# group 65536 ("kept"), which a namespace made without dropping groups gives
# every process. Afterwards it looks at each home's group itself: inside the
# namespace a group outside the map and the namespace's own 65534 read alike.
. /in/common.sh
NS_ROOT=1 OUTSIDE=65536 NS_NOGROUP=65535
AGENT_PATH=/home/hatch/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# The agent's runner: a fresh shell per command, no startup files, umask 0007.
agent() { env -i HOME="${AGENT_HOME:-/home/hatch}" PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c "umask 0007; $1"; }

# The home trust check now refuses access to the record before any step.
group_writable_refusal() {
  local home=/home/$1
  has_line "^refused[[:space:]]+record[[:space:]]+$home/[.]config/supply-chain-hardening/record[.]json: $home: writable by group " "$2"
}

case ${1:-} in
"")
  chown "$NS_ROOT:$NS_ROOT" / /home /root &&
  mkdir /home/hatch /home/shared /home/member /home/kept &&
  printf 'registry=https://registry.npmjs.org/\n' > /home/hatch/.npmrc &&
  chown "$NS_ROOT:$OUTSIDE" /home/hatch /home/hatch/.npmrc /home/member /home/kept &&
  chmod 2770 /home/hatch /home/member /home/kept && chmod 600 /home/hatch/.npmrc &&
  chown "$NS_ROOT:$NS_NOGROUP" /home/shared && chmod 2770 /home/shared || { say "the shape could not be built"; exit 2; }
  python3 /in/nsroot.py "$NS_ROOT" 65535 \
    env -i HOME=/home/hatch PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh inside
  FAILS=$((FAILS + $?))
  # A shorter map has no local group numbered like the overflow gid.
  python3 /in/nsroot.py "$NS_ROOT" 65534 \
    env -i HOME=/home/hatch PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh shortmap
  FAILS=$((FAILS + $?))
  setpriv --groups "$OUTSIDE" python3 /in/nsroot.py --keep-groups "$NS_ROOT" 65535 \
    env -i HOME=/home/kept PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh kept
  FAILS=$((FAILS + $?))
  say "== seen from outside the namespace: no question sch asked the kernel changed a home's group"
  for h in hatch member kept; do
    expect_eq "/home/$h: owner, group, mode" "$NS_ROOT:$OUTSIDE:2770" "$(stat -c %u:%g:%a "/home/$h")"
  done
  say "== seen from outside the namespace: a file sch rewrote did not get the namespace's own group 65534"
  expect_eq "~/.npmrc after the merge: owner, group, mode" "$NS_ROOT:$OUTSIDE:600" "$(stat -c %u:%g:%a /home/hatch/.npmrc)"
  expect "nothing under /home has the namespace's group 65534, but the home made with it" \
    sh -c '[ "$(find /home -gid '"$NS_NOGROUP"' | sort | tr "\n" " ")" = "/home/shared " ]'
  finish ;;
shortmap)
  say "== preview and verification with a smaller group map"
  before=$(stat -c %z /home/hatch)
  for cmd in "preflight --home-only" "apply --dry-run --home-only"; do
    out=$(agent "cd / && sch $cmd" 2>&1); rc=$?
    expect_eq "sch $cmd refuses the home" 1 "$rc"
    expect "explains the home refusal" group_writable_refusal hatch "$out"
  done
  out=$(agent 'cd / && sch verify --home-only' 2>&1); rc=$?
  expect_eq "verify refuses this home" 2 "$rc"
  expect_eq "read-only checks leave the home unchanged" "$before" "$(stat -c %z /home/hatch)"
  exit "$FAILS" ;;
kept)
  say "== CONTROL: a process that kept a group from outside the map"
  expect_eq "root inside the namespace" 0 "$(id -u)"
  expect_eq "its groups, as shown" "0 65534" "$(id -G)"
  expect_eq "the home: owner, group as shown, mode" "0:65534:2770" "$(stat -c %u:%g:%a /home/kept)"
  out=$(AGENT_HOME=/home/kept agent 'cd / && /home/hatch/.local/bin/sch apply --home-only' 2>&1); rc=$?
  say "$out" | cut -c1-200
  expect_eq "sch apply --home-only exit status" 1 "$rc"
  expect "the reason" group_writable_refusal kept "$out"
  expect "nothing was written there" sh -c '[ -z "$(ls -A /home/kept)" ]'
  exit "$FAILS" ;;
inside) ;;
*) say "usage: hatch.sh"; exit 2 ;;
esac

say "== the shape"
expect_eq "root inside the namespace" 0 "$(id -u)"
expect_eq "the id map" "0 1 65535" "$(tr -s ' \n' ' ' < /proc/self/gid_map | sed 's/^ //; s/ $//')"
expect_eq "the home: owner, group as shown, mode" "0:65534:2770" "$(stat -c %u:%g:%a /home/hatch)"
expect_eq "root's passwd home is not HOME" "/root" "$(getent passwd 0 | cut -d: -f6)"
expect "the kernel refuses to set the group the home's file shows" sh -c '! chgrp 65534 /home/hatch/.npmrc'
expect "the same call works where the group is inside the map" chgrp 65534 /home/shared

say "== CONTROL: before sch runs, nothing is hardened"
expect_eq "npm ignore-scripts" false "$(agent 'cd / && npm config get ignore-scripts' 2>/dev/null)"
expect_eq "a project's install script" RAN "$(postinstall agent)"

say "== the agent keeps sch under the home and applies"
root_before=$(ls -A /root 2>/dev/null | sort)
agent 'mkdir -p ~/.local/bin && cp /in-bin/sch ~/.local/bin/sch && chmod 755 ~/.local/bin/sch'
out=$(agent 'cd / && sch apply --home-only' 2>&1); rc=$?
say "$out" | cut -c1-200
expect_eq "sch apply --home-only exit status" 0 "$rc"
expect "the output says HOME is not the account's home" has_line "^note: HOME is /home/hatch and the account database gives /root" "$out"
expect "nothing was refused" no_line "^refused" "$out"

say "== file-only verification"
verify_out=$(agent 'cd / && sch verify --home-only --json' 2>/dev/null); rc=$?
expect_eq "unconfirmed runtime settings are gaps" 1 "$rc"
expect "root compares files and makes no tool claims" python3 -c '
import json,sys
r=json.load(sys.stdin)
rows={x["protection"]:x for x in r["rows"]}
assert rows["npm home file .npmrc"]["status"]=="OK"
assert rows["npm runtime settings"]["status"]=="GAP"
assert not r["result"]["tools_seen"]
assert r["explained_in"]=="docs/v3/not-confirmed.md"
' <<<"$verify_out"
verify_out=$(agent 'cd / && sch verify --home-only --quiet --fail-on=config' 2>&1); rc=$?
expect_eq "all recorded files match" 0 "$rc"
say "== the outcome"
expect_eq "npm ignore-scripts" true "$(agent 'cd / && npm config get ignore-scripts' 2>/dev/null)"
expect_eq "npm reads the file sch wrote" /home/hatch/.npmrc "$(agent 'cd / && npm config get userconfig' 2>/dev/null)"
expect_eq "a project's install script" blocked "$(postinstall agent)"
expect "pip reports the wait" sh -c 'env -i HOME=/home/hatch PATH="$1" pip config list 2>/dev/null | grep -q uploaded-prior-to' sh "$AGENT_PATH"
expect "the line that was in ~/.npmrc is kept" grep -q '^registry=https://registry.npmjs.org/$' /home/hatch/.npmrc
expect_eq "~/.npmrc: owner, group as shown, mode" "0:65534:600" "$(stat -c %u:%g:%a /home/hatch/.npmrc)"
expect_eq "the home itself is as it was" "0:65534:2770" "$(stat -c %u:%g:%a /home/hatch)"
expect_eq "the passwd home has what it had, and nothing new" "$root_before" "$(ls -A /root 2>/dev/null | sort)"
expect "no ~/.npmrc at the passwd home" sh -c '[ ! -e /root/.npmrc ]'
expect "nothing was written under /etc" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /etc/pip.conf ] && [ ! -e /etc/profile.d/supply-chain-hardening.sh ]'

expect "root is told which per-user files it does not write" has_line "^note: maven, gradle and nuget: sch runs no tool as root" "$out"

say "== a second run changes nothing"
out=$(agent 'cd / && sch apply --home-only' 2>&1); rc=$?
expect_eq "exit status" 0 "$rc"
expect "it says so" has_line "already up to date" "$out"

say "== CONTROL: the exception is for root's own files, not for the program root runs its system half from"
out=$(agent 'cd / && sch apply' 2>&1); rc=$?
say "$out" | cut -c1-200
expect_eq "sch apply without --home-only: exit status" 1 "$rc"
expect "the copy under the home is not trusted for root" has_line "the root half: refused: the running sch is not trusted for root: .*writable by group" "$out"
expect "nothing was written under /etc" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /etc/pip.conf ] && [ ! -e /etc/profile.d/supply-chain-hardening.sh ]'

say "== CONTROL: a home whose group is inside the map is refused"
out=$(AGENT_HOME=/home/shared agent 'cd / && sch apply --home-only' 2>&1); rc=$?
expect_eq "exit status" 1 "$rc"
expect "the reason" group_writable_refusal shared "$out"
expect "nothing was written there" sh -c '[ -z "$(ls -A /home/shared)" ]'

say "== CONTROL: a process that is in the namespace's own group 65534 is refused"
out=$(setpriv --groups 65534 env -i HOME=/home/member PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c 'umask 0007; id -G; cd / && sch apply --home-only' 2>&1); rc=$?
say "$out" | cut -c1-200
expect "its groups" has_line "^0 65534$" "$out"
expect_eq "exit status" 1 "$rc"
expect "the reason" group_writable_refusal member "$out"
expect "nothing was written there" sh -c '[ -z "$(ls -A /home/member)" ]'
exit "$FAILS"
