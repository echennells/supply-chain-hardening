#!/bin/bash
# tests/env/in/hatch.sh: the Hatch VM shape (reports/v3/environments.md).
# MEASURED on that VM, 2026-12-05: every command runs as root inside a user
# namespace; HOME=/home/hatch while root's passwd home is /root; the home is
# root's, mode 2770, and its group is outside the namespace's id map; a new
# file there comes out group 65534 and "chgrp 65534" on it is refused; each
# command is "bash --norc --noprofile -c" with umask 0007; only the home
# survives a rebuild, so sch is kept under it.
#
# Stage 1 (the container's root) builds that shape and re-runs this script as
# root of a new user namespace that maps ids 0..65534 to this namespace's
# 1..65535. Group 65536 is then outside the map.
. /in/common.sh
NS_ROOT=1 OUTSIDE=65536 NS_NOGROUP=65535
AGENT_PATH=/home/hatch/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

if [ "${1:-}" != inside ]; then
  set -e
  chown "$NS_ROOT:$NS_ROOT" / /home /root
  mkdir /home/hatch /home/shared
  printf 'registry=https://registry.npmjs.org/\n' > /home/hatch/.npmrc
  chown "$NS_ROOT:$OUTSIDE" /home/hatch /home/hatch/.npmrc; chmod 2770 /home/hatch; chmod 600 /home/hatch/.npmrc
  chown "$NS_ROOT:$NS_NOGROUP" /home/shared; chmod 2770 /home/shared
  exec python3 /in/nsroot.py "$NS_ROOT" 65535 \
    env -i HOME=/home/hatch PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh inside
fi

# The agent's runner: a fresh shell per command, no startup files, umask 0007.
agent() { env -i HOME="${AGENT_HOME:-/home/hatch}" PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c "umask 0007; $1"; }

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

say "== the outcome"
expect_eq "npm ignore-scripts" true "$(agent 'cd / && npm config get ignore-scripts' 2>/dev/null)"
expect_eq "npm reads the file sch wrote" /home/hatch/.npmrc "$(agent 'cd / && npm config get userconfig' 2>/dev/null)"
expect_eq "a project's install script" blocked "$(postinstall agent)"
expect "pip reports only-binary" sh -c 'env -i HOME=/home/hatch PATH="$1" pip config list 2>/dev/null | grep -q only-binary' sh "$AGENT_PATH"
expect "the line that was in ~/.npmrc is kept" grep -q '^registry=https://registry.npmjs.org/$' /home/hatch/.npmrc
expect_eq "~/.npmrc: owner, group as shown, mode" "0:65534:600" "$(stat -c %u:%g:%a /home/hatch/.npmrc)"
expect_eq "the home itself is as it was" "0:65534:2770" "$(stat -c %u:%g:%a /home/hatch)"
expect_eq "the passwd home has what it had, and nothing new" "$root_before" "$(ls -A /root 2>/dev/null | sort)"
expect "no ~/.npmrc at the passwd home" sh -c '[ ! -e /root/.npmrc ]'
expect "nothing was written under /etc" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /etc/pip.conf ] && [ ! -e /etc/profile.d/supply-chain-hardening.sh ]'

say "== a second run changes nothing"
out=$(agent 'cd / && sch apply --home-only' 2>&1); rc=$?
expect_eq "exit status" 0 "$rc"
expect "it says so" has_line "already up to date" "$out"

say "== CONTROL: a home whose group is inside the map is refused"
out=$(AGENT_HOME=/home/shared agent 'cd / && sch apply --home-only' 2>&1); rc=$?
expect_eq "exit status" 1 "$rc"
expect "the reason" has_line "home /home/shared: writable by group" "$out"
expect "nothing was written there" sh -c '[ -z "$(ls -A /home/shared)" ]'
finish
