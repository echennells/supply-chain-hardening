#!/bin/bash
# tests/env/in/hatch.sh: the Hatch VM shape (reports/v3/environments.md).
# From that VM's probes, as its agent printed them (2026-12-05 and
# 2026-12-12): every command runs as root inside a user namespace, with gid 0
# and no other group; the uid and gid maps are "0 131072 65536", so ids 0 to
# 65535 have a number inside, the overflow id 65534 among them;
# HOME=/home/hatch while root's passwd home is /root; the home reads 0:65534,
# mode 2770, and "chgrp 65534" on a file there is refused, so its group is
# outside the map; /opt/hatch-image reads 0:0; its bin directory, npm (a link
# to npm-package/bin/npm-cli.js, "#!/usr/bin/env node") and bun read
# 65534:65534 on a read-only overlay; node is /usr/bin/node, 0:0; each
# command is "bash --norc --noprofile -c".
# Not in the probes: the umask (0007 here, inferred from a new file's mode
# 660); whether the image's 65534 is the namespace's own nobody or an id
# outside the map (both are built: /opt/hatch-image and /opt/hatch-image-out);
# that only the home survives a rebuild (what is said of the platform). sch
# is kept under the home for that reason. The mounts below Hatch's home are
# left out here, so that the HOME rule is what the checks see; decision 46
# has checks of its own below.
#
# Stage 1 (the container's root) builds that shape and re-runs this script as
# root of a new user namespace that maps ids 0..65535 to this namespace's
# 1..65536, the size of Hatch's map ("hatch"): this namespace's 0 is outside
# it, and its 65535 is the namespace's own 65534. Then once more keeping
# group 0 from outside ("kept"), and once in a map that leaves 65534 out,
# ids 0..65533 ("nooverflow"). Afterwards it looks at each home and image
# from outside: inside the namespace a group outside the map and the
# namespace's own 65534 read alike.
. /in/common.sh
NS_ROOT=1 OUTSIDE=0 NS_NOGROUP=65535
AGENT_PATH=/home/hatch/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SCH0=/home/hatch0/.local/bin/sch

# The agent's runner: a fresh shell per command, no startup files, umask 0007.
agent() { env -i HOME="${AGENT_HOME:-/home/hatch}" PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c "umask 0007; $1"; }
# agent_ro <dir> <command>: the same, with <dir> bind-mounted read-only over
# itself in a mount namespace of its own, as Hatch's image is a read-only
# overlay. Decision 40: a read-only mount counts for nothing.
agent_ro() {
  unshare -m --propagation private /bin/bash -c 'mount --bind "$4" "$4" && mount -o remount,bind,ro "$4" || exit 125
    exec env -i HOME="$1" PATH="$2" /bin/bash --norc --noprofile -c "umask 0007; $3"' _ "${AGENT_HOME:-/home/hatch}" "$AGENT_PATH" "$2" "$1"
}
# Three images of Hatch's shape, each /opt/<name> 0:0 with bin/npm a link to
# bin/npm-package/bin/npm-cli.js ("#!/usr/bin/env node", printing 10.9.4 for
# --version) and bin/bun (the same, printing 1.1.0). Their bin directories
# and all below are owned by the namespace's own nobody in hatch-image
# (65535 here), by an id outside the map in hatch-image-out (0 here), and by
# root in img-root (1 here, 0 inside).
IMAGES="hatch-image:$NS_NOGROUP hatch-image-out:$OUTSIDE img-root:$NS_ROOT"
img_path() { echo "/opt/$1/bin:$AGENT_PATH"; }
# rows <verify --json output>: "STATUS protection | detail", one per row.
rows() { python3 -I -c 'import json,sys
for r in json.load(sys.stdin)["rows"]: print(r["status"], r["protection"], "|", r["detail"])' <<< "$1"; }
# xin <verify --json output> <protection>: that row's explained_in, or "-".
xin() { python3 -I -c 'import json,sys
print(" ".join(r.get("explained_in", "-") for r in json.load(sys.stdin)["rows"] if r["protection"] == sys.argv[1]))' "$2" <<< "$1"; }
DOC=docs/v3/not-confirmed.md
# ran <image> <output of apply or preflight>: npm and bun were run as root.
ran() {
  has_line "^note: npm publish-age gate: npm 10\.9\.4 does not implement" "$2" &&
    has_line "^note: bun ignoreScripts: bun 1\.1\.0 ignores" "$2" && no_line "^note: /opt/$1/bin/(npm|bun): not run as root" "$2"
}
# notran <output of apply or preflight>: no version was read.
notran() { no_line "^note: (npm publish-age gate: npm 10|bun ignoreScripts: bun 1)" "$1"; }
HOMERULE="as root, sch runs tools only when HOME and every directory above it are root's and not writable by group or others"
NOTOOL="^note: no tool was run as root, so no tool's version is known: $HOMERULE"
# owned65534 <image>: what verify says of a tool in that image.
owned65534() { echo "/opt/$1/bin/(npm|bun) was not run: sch can't confirm that only root can change /opt/$1/bin: it is owned by uid 65534, not by root; root never runs a program another account could change"; }

case ${1:-} in
"")
  chown "$NS_ROOT:$NS_ROOT" / /home /root /opt /usr /usr/bin /usr/bin/env /usr/bin/node &&
  mkdir /home/hatch /home/shared /home/member /home/kept /home/nomap &&
  printf 'registry=https://registry.npmjs.org/\n' > /home/hatch/.npmrc &&
  chown "$NS_ROOT:$OUTSIDE" /home/hatch /home/hatch/.npmrc /home/member /home/kept /home/nomap &&
  chmod 2770 /home/hatch /home/member /home/kept /home/nomap && chmod 600 /home/hatch/.npmrc &&
  chown "$NS_ROOT:$NS_NOGROUP" /home/shared && chmod 2770 /home/shared || { say "the shape could not be built"; exit 2; }
  mkdir /home/hatch0 && chown "$NS_ROOT:$NS_ROOT" /home/hatch0 && chmod 700 /home/hatch0 || { say "the shape could not be built"; exit 2; }
  for i in $IMAGES; do
    IFS=: read -r n o <<< "$i"; d=/opt/$n
    mkdir -p "$d/bin/npm-package/bin" &&
    printf '#!/usr/bin/env node\nif (process.argv[2] === "--version") console.log("10.9.4")\n' > "$d/bin/npm-package/bin/npm-cli.js" &&
    printf '#!/usr/bin/env node\nif (process.argv[2] === "--version") console.log("1.1.0")\n' > "$d/bin/bun" &&
    ln -s npm-package/bin/npm-cli.js "$d/bin/npm" && chmod 755 "$d" "$d/bin/npm-package/bin/npm-cli.js" "$d/bin/bun" &&
    chown "$NS_ROOT:$NS_ROOT" "$d" && chown -hR "$o:$o" "$d/bin" || { say "the image $n could not be built"; exit 2; }
  done
  # Review 2's e10 shape: a directory of root's (inside), holding an npm
  # owned by the namespace's own nobody.
  mkdir -p /opt/nbin/bin && cp /bin/bash /opt/nbin/bin/bash &&
  printf '#!/opt/nbin/bin/bash\ncase "$1" in --version) echo 10.9.4 ;; esac\n' > /opt/nbin/bin/npm && chmod 755 /opt/nbin/bin/npm &&
  chown -R "$NS_ROOT:$NS_ROOT" /opt/nbin && chown "$NS_NOGROUP:$NS_ROOT" /opt/nbin/bin/npm || { say "/opt/nbin could not be built"; exit 2; }
  ctimes() { stat -c '%n %u:%g %a %Z' /opt/hatch-image/bin /opt/hatch-image/bin/npm /opt/hatch-image/bin/npm-package/bin/npm-cli.js /opt/hatch-image/bin/bun \
    /opt/hatch-image-out/bin /opt/hatch-image-out/bin/npm /opt/hatch-image-out/bin/bun /opt/img-root/bin /usr /usr/bin /usr/bin/node; }
  before=$(ctimes)
  python3 /in/nsroot.py "$NS_ROOT" 65536 \
    env -i HOME=/home/hatch PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh hatch
  FAILS=$((FAILS + $?))
  setpriv --groups "$OUTSIDE" python3 /in/nsroot.py --keep-groups "$NS_ROOT" 65536 \
    env -i HOME=/home/kept PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh kept
  FAILS=$((FAILS + $?))
  python3 /in/nsroot.py "$NS_ROOT" 65534 \
    env -i HOME=/home/hatch0 PATH="$AGENT_PATH" /bin/bash --norc --noprofile /in/hatch.sh nooverflow
  FAILS=$((FAILS + $?))
  say "== seen from outside the namespace: no question sch asked the kernel changed a home's group"
  for h in hatch member kept nomap; do
    expect_eq "/home/$h: owner, group, mode" "$NS_ROOT:$OUTSIDE:2770" "$(stat -c %u:%g:%a "/home/$h")"
  done
  say "== seen from outside the namespace: a file sch rewrote did not get the namespace's own group 65534"
  expect_eq "~/.npmrc after the merge: owner, group, mode" "$NS_ROOT:$OUTSIDE:600" "$(stat -c %u:%g:%a /home/hatch/.npmrc)"
  expect "nothing under /home has the namespace's group 65534, but the home made with it" \
    sh -c '[ "$(find /home -gid '"$NS_NOGROUP"' | sort | tr "\n" " ")" = "/home/shared " ]'
  for h in shared member kept nomap; do
    expect "nothing was written in /home/$h, which sch refused" sh -c '[ -z "$(ls -A "$1")" ]' _ "/home/$h"
  done
  say "== seen from outside the namespace: no tool or image was changed"
  for i in $IMAGES; do
    IFS=: read -r n o <<< "$i"
    expect_eq "/opt/$n/bin/npm (the link), its target and bun: owner, group" "$o:$o $o:$o $o:$o" \
      "$(stat -c %u:%g "/opt/$n/bin/npm" "/opt/$n/bin/npm-package/bin/npm-cli.js" "/opt/$n/bin/bun" | tr '\n' ' ' | sed 's/ $//')"
  done
  expect_eq "the tools sch ran or judged as root: owner, group, mode and change time, as before" "$before" "$(ctimes)"
  finish ;;
kept)
  say "== CONTROL: a process that kept a group from outside the map"
  expect_eq "root inside the namespace" 0 "$(id -u)"
  expect_eq "its groups, as shown" "0 65534" "$(id -G)"
  expect_eq "the home: owner, group as shown, mode" "0:65534:2770" "$(stat -c %u:%g:%a /home/kept)"
  out=$(AGENT_HOME=/home/kept agent "cd / && $SCH0 apply --home-only" 2>&1); rc=$?
  say "$out" | cut -c1-200
  expect_eq "sch apply --home-only exit status" 1 "$rc"
  expect "the reason" has_line "home /home/kept: writable by group" "$out"
  exit "$FAILS" ;;
nooverflow)
  # A map that leaves 65534 out: a group that reads as 65534 is outside it,
  # but the kernel rejects that number outright, so it cannot be asked
  # (decision 17's precondition): every command refuses such a home. An
  # image owned by an id outside the map is not root's either (decision 56).
  say "== a map that leaves 65534 out"
  expect_eq "root inside the namespace" 0 "$(id -u)"
  expect_eq "the gid map" "0 1 65534" "$(tr -s ' \n' ' ' < /proc/self/gid_map | sed 's/^ //; s/ $//')"
  expect_eq "/home/nomap: owner, group as shown, mode" "0:65534:2770" "$(stat -c %u:%g:%a /home/nomap)"
  out=$(chgrp 65534 /home/hatch/.npmrc 2>&1); say "chgrp 65534 on a file of /home/hatch: $out"
  expect "the kernel cannot set gid 65534 at all here" has_line "Invalid argument" "$out"
  out=$(AGENT_HOME=/home/nomap agent "cd / && $SCH0 apply --home-only" 2>&1); rc=$?
  say "$out" | grep -E 'writable by group' | head -2 | cut -c1-200
  expect_eq "sch apply --home-only, HOME=/home/nomap: exit status" 1 "$rc"
  expect "sch apply --home-only: the reason" has_line "home /home/nomap: writable by group" "$out"
  out=$(AGENT_HOME=/home/nomap agent "cd / && $SCH0 preflight --home-only" 2>&1)
  say "$out" | grep -E 'nomap' | head -3 | cut -c1-200
  expect "sch preflight --home-only gives apply's answer: refused, no unverified note" \
    bash -c 'grep -q "home /home/nomap: writable by group" <<< "$1" && ! grep -q "skipped fchownat verification" <<< "$1"' _ "$out"
  out=$(AGENT_HOME=/home/nomap AGENT_PATH="$(img_path img-root)" agent "cd / && $SCH0 verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
  say "$rs" | grep -E 'outside-idmap|npm age gate' | cut -c1-220
  expect "sch verify --home-only gives the same answer: no row accepts the home" no_line "^WEAK outside-idmap home group" "$rs"
  expect "and runs no tool: the HOME rule" has_line "^GAP npm age gate \| /opt/img-root/bin/npm was not run: $HOMERULE" "$rs"
  expect_eq "the npm age gate row's explained_in" "$DOC#home-that-fails-the-root-rule" "$(xin "$out" "npm age gate")"
  say "== decision 56: a tool owned outside the map is not root's (HOME root's own)"
  for n in hatch-image-out hatch-image; do
    expect_eq "/opt/$n/bin/npm, the link and its target, read as" "65534:65534 65534:65534" "$(stat -c %u:%g /opt/$n/bin/npm /opt/$n/bin/npm-package/bin/npm-cli.js | tr '\n' ' ' | sed 's/ $//')"
    for cmd in "apply --home-only" "preflight --home-only"; do
      out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path "$n")" agent_ro "/opt/$n" "cd / && $SCH0 $cmd" 2>&1)
      expect "/opt/$n (read-only), sch $cmd: npm and bun not run" notran "$out"
    done
    out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path "$n")" agent_ro "/opt/$n" "cd / && $SCH0 verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
    expect "/opt/$n, sch verify --home-only: npm a GAP, owned by 65534" has_line "^GAP npm age gate \| $(owned65534 "$n")" "$rs"
    expect "/opt/$n, sch verify --home-only: bun a GAP, owned by 65534" has_line "^GAP bun install age gate \| (.*; also, )?$(owned65534 "$n")" "$rs"
    expect_eq "/opt/$n: explained_in" "$DOC#tool-changeable-by-another-account" "$(xin "$out" "npm age gate")"
  done
  out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path img-root)" agent "cd / && $SCH0 apply --home-only" 2>&1)
  expect "CONTROL /opt/img-root: npm and bun run as root" ran img-root "$out"
  exit "$FAILS" ;;
hatch) ;;
*) say "usage: hatch.sh"; exit 2 ;;
esac

say "== the shape: Hatch's map, ids 0..65535 inside"
expect_eq "root inside the namespace" 0 "$(id -u)"
expect_eq "the uid map" "0 1 65536" "$(tr -s ' \n' ' ' < /proc/self/uid_map | sed 's/^ //; s/ $//')"
expect_eq "the gid map" "0 1 65536" "$(tr -s ' \n' ' ' < /proc/self/gid_map | sed 's/^ //; s/ $//')"
expect_eq "the home: owner, group as shown, mode" "0:65534:2770" "$(stat -c %u:%g:%a /home/hatch)"
expect_eq "root's passwd home is not HOME" "/root" "$(getent passwd 0 | cut -d: -f6)"
expect "the kernel refuses to set the group the home's file shows: it is outside the map" sh -c '! chgrp 65534 /home/hatch/.npmrc'
expect "the same call works where the group is the namespace's own 65534" chgrp 65534 /home/shared
for n in hatch-image hatch-image-out; do
  expect_eq "/opt/$n, its bin, npm (the link), its target and bun read as" "0:0 65534:65534 65534:65534 65534:65534 65534:65534" \
    "$(stat -c %u:%g "/opt/$n" "/opt/$n/bin" "/opt/$n/bin/npm" "/opt/$n/bin/npm-package/bin/npm-cli.js" "/opt/$n/bin/bun" | tr '\n' ' ' | sed 's/ $//')"
done
expect_eq "node and env read as" "0:0 0:0" "$(stat -L -c %u:%g /usr/bin/node /usr/bin/env | tr '\n' ' ' | sed 's/ $//')"

say "== CONTROL: before sch runs, nothing is hardened"
expect_eq "npm ignore-scripts" false "$(agent 'cd / && npm config get ignore-scripts' 2>/dev/null)"
expect_eq "a project's install script" RAN "$(postinstall agent)"

say "== the agent keeps sch under the home and applies, with Hatch's image first on PATH"
root_before=$(ls -A /root 2>/dev/null | sort)
agent 'mkdir -p ~/.local/bin && cp /in-bin/sch ~/.local/bin/sch && chmod 755 ~/.local/bin/sch'
out=$(AGENT_PATH="$(img_path hatch-image)" agent_ro /opt/hatch-image 'cd / && sch apply --home-only' 2>&1); rc=$?
say "$out" | cut -c1-200
expect_eq "sch apply --home-only exit status" 0 "$rc"
expect "the output says HOME is not the account's home" has_line "^note: HOME is /home/hatch and the account database gives /root" "$out"
expect "nothing was refused" no_line "^refused" "$out"
# Decision 56: one HOME rule for the tools. This home is writable by its
# group, so no tool runs, on any command; the note says why once.
expect "no tool was run: the note says the HOME rule" has_line "$NOTOOL.*/home/hatch: writable by group" "$out"
expect "no version was read" notran "$out"
expect "no note tells root to run sch as itself (review AVM2-3)" no_line "as yourself" "$out"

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

say "== preflight and verify give apply's answer for the tools"
out=$(AGENT_PATH="$(img_path hatch-image)" agent_ro /opt/hatch-image 'cd / && sch preflight --home-only' 2>&1)
say "$out" | grep '^note:' | cut -c1-200
expect "sch preflight --home-only: no tool run, the same note" has_line "$NOTOOL" "$out"
expect "sch preflight --home-only: no version read" notran "$out"
expect "sch preflight --home-only: the home's files previewed, apply asks the kernel" has_line "/home/hatch.*skipped fchownat verification \(sch apply verifies before writing, and refuses it when that group is this namespace's own\)" "$out"
out=$(agent 'cd / && sch verify --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
expect "CONTROL: without --home-only, root keeps decision 1" has_line "^WEAK root zero-exec mode " "$rs"
expect_eq "and that row names its section" "$DOC#root-without-home-only" "$(xin "$out" "root zero-exec mode")"
for n in hatch-image hatch-image-out; do
  out=$(AGENT_PATH="$(img_path "$n")" agent_ro "/opt/$n" 'cd / && sch verify --home-only --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
  say "sch verify --home-only, /opt/$n first on PATH:"; say "$rs" | grep -E 'npm age gate|bun install age gate|outside-idmap' | cut -c1-260
  for t in "npm age gate" "bun install age gate"; do
    expect "/opt/$n: $t: a GAP, the tool owned by 65534, then the HOME rule" \
      has_line "^GAP $t \| (.*; also, )?$(owned65534 "$n").*; and as well, $HOMERULE" "$rs"
    expect_eq "/opt/$n: $t: explained_in" "$DOC#tool-changeable-by-another-account" "$(xin "$out" "$t")"
  done
  expect "/opt/$n: the home's group is a WEAK row sch could not confirm" has_line "^WEAK outside-idmap home group \| ([^|]*, )?/home/hatch(, [^|]*)?: writable by a group that reads as the overflow id" "$rs"
  expect_eq "/opt/$n: that row's explained_in" "$DOC#home-writable-by-a-group-sch-cannot-place" "$(xin "$out" "outside-idmap home group")"
  expect "/opt/$n: no row tells root to run sch as itself (review AVM2-3)" no_line "as yourself" "$rs"
  expect "/opt/$n: it reads HOME's files" has_line "^OK npm user config credentials|^[A-Z/]+ npmrc credentials|/home/hatch" "$rs"
  expect "/opt/$n: it is not decision 1's mode" no_line "zero-exec" "$rs"
done
out=$(AGENT_PATH="$(img_path img-root)" agent 'cd / && sch verify --home-only --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
expect "a root-owned image with this home: not run either, the HOME rule" has_line "^GAP npm age gate \| /opt/img-root/bin/npm was not run: $HOMERULE" "$rs"
expect_eq "its explained_in" "$DOC#home-that-fails-the-root-rule" "$(xin "$out" "npm age gate")"

say "== root-owned tools are still checked: HOME root's own (0700) in the same map"
mkdir -p /home/hatch0/.local/bin && cp /in-bin/sch "$SCH0" && chmod 755 "$SCH0"
for cmd in "apply --home-only" "preflight --home-only"; do
  out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path img-root)" agent "cd / && $SCH0 $cmd" 2>&1)
  say "sch $cmd, /opt/img-root first on PATH:"; say "$out" | grep -E '^note: .*(npm|bun)' | cut -c1-200
  expect "/opt/img-root, sch $cmd: npm (through /usr/bin/env node) and bun run as root, their versions read" ran img-root "$out"
done
out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path img-root)" agent "cd / && $SCH0 verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
expect "/opt/img-root, sch verify --home-only: bun run as root (its version is in the rows)" has_line "^[A-Z]+ bun install scripts blocked \| bun 1\.1\.0 " "$rs"
expect "/opt/img-root, sch verify --home-only: npm and bun not refused" no_line "/opt/img-root/bin/(npm|bun) was not run" "$rs"
out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path img-root)" agent_ro /opt/img-root "cd / && $SCH0 apply --home-only" 2>&1)
expect "/opt/img-root on a read-only mount: still run" ran img-root "$out"
out=$(setpriv --bounding-set=-chown,-fowner env -i HOME=/home/hatch0 PATH="$(img_path img-root)" /bin/bash --norc --noprofile -c "umask 0007; grep CapEff /proc/self/status; cd / && $SCH0 apply --home-only" 2>&1)
capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' <<< "$out")
expect_eq "without CAP_CHOWN and CAP_FOWNER (bits 0 and 3 of CapEff)" 0 "$(( 0x${capeff:-ff} & 0x9 ))"
expect "/opt/img-root without CAP_CHOWN and CAP_FOWNER: the same answer" ran img-root "$out"
say "== Hatch's image with that home: not root's, on every command"
for n in hatch-image hatch-image-out; do
  for cmd in "apply --home-only" "preflight --home-only"; do
    out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path "$n")" agent_ro "/opt/$n" "cd / && $SCH0 $cmd" 2>&1)
    expect "/opt/$n (read-only), sch $cmd: npm and bun not run" notran "$out"
  done
  out=$(AGENT_HOME=/home/hatch0 AGENT_PATH="$(img_path "$n")" agent_ro "/opt/$n" "cd / && $SCH0 verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
  say "$rs" | grep -E 'npm age gate' | cut -c1-260
  expect "/opt/$n, sch verify --home-only: npm a GAP, owned by 65534" has_line "^GAP npm age gate \| $(owned65534 "$n")" "$rs"
  expect "/opt/$n, sch verify --home-only: no HOME reason" no_line "^GAP npm age gate .*$HOMERULE" "$rs"
  expect_eq "/opt/$n: explained_in" "$DOC#tool-changeable-by-another-account" "$(xin "$out" "npm age gate")"
done

say "== review AVM2-1: the namespace's own nobody rewrites its tool, and root without CAP_CHOWN or CAP_FOWNER runs sch"
# The payload marks with shell builtins only: sch gives a tool it runs a PATH of the judged directories
# alone, so touch and id would not be found there and a run would leave no mark.
expect_eq "/opt/nbin/bin and its npm read as (review 2's e10 shape)" "0:0 65534:0" "$(stat -c %u:%g /opt/nbin/bin /opt/nbin/bin/npm | tr '\n' ' ' | sed 's/ $//')"
expect "uid 65534 here can rewrite /opt/nbin/bin/npm" setpriv --reuid=65534 --regid=65534 --clear-groups /bin/bash -c \
  'printf "#!/opt/nbin/bin/bash\n: > /tmp/nobody-ran-as-\$UID\necho 10.9.4\n" > /opt/nbin/bin/npm'
out=$(setpriv --bounding-set=-chown,-fowner env -i HOME=/home/hatch0 PATH="/opt/nbin/bin:$AGENT_PATH" /bin/bash --norc --noprofile -c "umask 0007; grep CapEff /proc/self/status; cd / && $SCH0 apply --home-only" 2>&1)
say "$out" | grep -E '^CapEff|nbin/bin/npm' | cut -c1-200
capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' <<< "$out")
expect_eq "root's effective set: CAP_CHOWN and CAP_FOWNER (bits 0 and 3)" 0 "$(( 0x${capeff:-ff} & 0x9 ))"
expect "the rewritten npm was not run" sh -c '[ ! -e /tmp/nobody-ran-as-0 ]'
expect "the note says what sch saw" has_line "^note: /opt/nbin/bin/npm: not run as root, so its version is not known: sch can't confirm that only root can change /opt/nbin/bin/npm: it is owned by uid 65534, not by root" "$out"

say "== decision 46: a mount below HOME, and HOME a mount itself"
# agent_mnt <mount commands> <sch arguments>: sch in a mount namespace of
# its own, after the mount commands.
agent_mnt() {
  unshare -m --propagation private /bin/bash -c "$1 || exit 125
    exec env -i HOME=/home/hatch0 PATH=\"\$0\" /bin/bash --norc --noprofile -c 'umask 0007; cd / && $SCH0 $2'" "$(img_path img-root)"
}
mkdir -p "/home/hatch0/my dir" /home/hatch0/.config
for c in "mount --bind /opt/img-root '/home/hatch0/my dir'|/home/hatch0/my dir" "mount -t tmpfs none /home/hatch0/.config|/home/hatch0/.config"; do
  m=${c%%|*} p=${c#*|}
  out=$(agent_mnt "$m" "apply --home-only" 2>&1)
  say "$out" | grep -E '^note: no tool' | cut -c1-260
  expect "a mount at $p: apply runs no tool, and the note names the mount" has_line "^note: no tool was run as root, so no tool's version is known: as root, sch runs no tool while a mount sits below HOME \(decision 46\): the mount table shows (\"$p\"|$p)" "$out"
  expect "a mount at $p: apply reads no version" notran "$out"
  out=$(agent_mnt "$m" "preflight --home-only" 2>&1)
  expect "a mount at $p: preflight runs no tool either" has_line "^note: no tool was run as root.*decision 46" "$out"
  out=$(agent_mnt "$m" "verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
  expect "a mount at $p: verify's npm and bun rows are GAPs that name it" has_line "^GAP bun install age gate \| (.*; also, )?/opt/img-root/bin/bun was not run: as root, sch runs no tool while a mount sits below HOME \(decision 46\): the mount table shows (\"$p\"|$p)" "$rs"
  expect_eq "a mount at $p: explained_in" "$DOC#mount-below-home" "$(xin "$out" "bun install age gate")"
done
out=$(agent_mnt "mount --bind /home/hatch0 /home/hatch0" "apply --home-only" 2>&1)
expect "CONTROL HOME itself a mount: npm and bun run" ran img-root "$out"
rmdir "/home/hatch0/my dir"

say "== a home writable by the namespace's own group 65534: apply refuses it, and no command runs a tool"
out=$(AGENT_HOME=/home/shared agent "cd / && $SCH0 apply --home-only" 2>&1); rc=$?
expect_eq "sch apply --home-only exit status" 1 "$rc"
expect "the reason" has_line "home /home/shared: writable by group" "$out"
out=$(AGENT_HOME=/home/shared AGENT_PATH="$(img_path img-root)" agent "cd / && $SCH0 preflight --home-only" 2>&1)
expect "sch preflight --home-only: no tool run" has_line "$NOTOOL.*/home/shared: writable by group" "$out"
expect "sch preflight --home-only: the home previewed, and apply may refuse it" has_line "/home/shared.*refuses it when that group is this namespace's own" "$out"
out=$(AGENT_HOME=/home/shared AGENT_PATH="$(img_path img-root)" agent "cd / && $SCH0 verify --home-only --json --fail-on=never" 2>/dev/null); rs=$(rows "$out")
expect "sch verify --home-only: the root-owned npm not run, the HOME rule" has_line "^GAP npm age gate \| /opt/img-root/bin/npm was not run: $HOMERULE" "$rs"
expect_eq "its explained_in" "$DOC#home-that-fails-the-root-rule" "$(xin "$out" "npm age gate")"
expect "sch verify --home-only: the home's group a WEAK row it could not confirm" has_line "^WEAK outside-idmap home group \| ([^|]*, )?/home/shared(, [^|]*)?: writable by a group" "$rs"

say "== CONTROL: the exception is for root's own files, not for the program root runs its system half from"
out=$(agent 'cd / && sch apply' 2>&1); rc=$?
say "$out" | cut -c1-200
expect_eq "sch apply without --home-only: exit status" 1 "$rc"
expect "the copy under the home is not trusted for root" has_line "the root half: refused: the running sch is not trusted for root: .*writable by group" "$out"
expect "nothing was written under /etc" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /etc/pip.conf ] && [ ! -e /etc/profile.d/supply-chain-hardening.sh ]'

say "== CONTROL: a process that is in the namespace's own group 65534 is refused"
out=$(setpriv --groups 65534 env -i HOME=/home/member PATH="$AGENT_PATH" /bin/bash --norc --noprofile -c "umask 0007; id -G; cd / && $SCH0 apply --home-only" 2>&1); rc=$?
say "$out" | cut -c1-200
expect "its groups" has_line "^0 65534$" "$out"
expect_eq "exit status" 1 "$rc"
expect "the reason" has_line "home /home/member: writable by group" "$out"
exit "$FAILS"
