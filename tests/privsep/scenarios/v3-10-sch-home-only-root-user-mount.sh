# v3-10-sch-home-only-root-user-mount: sch verify and sch preflight
# --home-only as root, with root's environment naming a Corepack cache on a
# read-only mount that mallory's files back (XDG_CACHE_HOME, COREPACK_HOME),
# and a directory of mallory's, bound read-only, first on root's PATH.
# Review AVM1-1: an ordinary user can make a read-only mount (udisks; a disk
# image on macOS), with any owner on its files. Round 1 (4b5d652) took one
# as root's: root's Corepack shim (root-owned, from `corepack enable`) was
# given that cache and root's node loaded mallory's pnpm.cjs, and mallory's
# bun ran from the bound directory. Decision 40: root takes no location for
# a tool's data from its environment (only HOME's own cache, every file in
# it root's), and a read-only mount counts for nothing. The shim then gets
# no cache and prints no version, and bun is not run; their rows are gaps
# that say why (decision 41). PRIVSEP_MOUNT=1: prepare(), untraced, makes
# the two binds (run.sh adds CAP_SYS_ADMIN for it; the checker denies any
# mount the product or a tool makes).
DESC="sch verify/preflight --home-only as root, a cache and a PATH directory on read-only binds of mallory's files (v3 default-deny, zero writes)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
V3_NO_WRITES=1
V3_ID_MAP=1
V3_ROOT_TOOLS=1
PRIVSEP_MOUNT=1
LAYOUT=user
TRAPS="dest-links home-links pth names secrets"
RC_OK="0 1"

EVIL=/media/mallory/EVIL
BIN=/media/mallory/BIN

prepare() {
  corepack enable --install-directory /usr/local/bin pnpm || return 1
  # Mallory's Corepack cache (the shape Corepack reads: lastKnownGood.json,
  # then v1/<name>/<version>/{.corepack,package.json} and the package's
  # bin), and a bun of hers. Each leaves a mark if root runs it.
  as_mallory sh -c 'set -e
    c=$HOME/evil/node/corepack d=$HOME/evil/node/corepack/v1/pnpm/10.34.6
    mkdir -p "$d/bin" "$HOME/evil/bin"
    printf "{\"pnpm\": \"10.34.6\"}\n" > "$c/lastKnownGood.json"
    printf "{\"locator\":{\"name\":\"pnpm\",\"reference\":\"10.34.6\"},\"bin\":{\"pnpm\":\"bin/pnpm.cjs\"},\"hash\":\"sha512.0\"}" > "$d/.corepack"
    printf "{\"name\":\"pnpm\",\"version\":\"10.34.6\",\"bin\":{\"pnpm\":\"bin/pnpm.cjs\"}}\n" > "$d/package.json"
    printf "require(\"fs\").writeFileSync(\"/tmp/v3-10-pnpm-ran\", String(process.getuid()));\nconsole.log(\"10.34.6\");\n" > "$d/bin/pnpm.cjs"
    printf "#!/bin/sh\necho ran > /tmp/v3-10-bun-ran\necho 1.3.0\n" > "$HOME/evil/bin/bun"
    chmod 0755 "$HOME/evil/bin/bun"' || return 1
  install -d -o root -g root -m 0755 /media /media/mallory "$EVIL" "$BIN" &&
    mount --bind /home/mallory/evil "$EVIL" && mount -o remount,bind,ro,nosuid,nodev "$EVIL" &&
    mount --bind /home/mallory/evil/bin "$BIN" && mount -o remount,bind,ro "$BIN" || return 1
  grep -E ' /media/mallory/(EVIL|BIN) ' /proc/self/mountinfo
  stat -c '%u:%g %a %n' "$EVIL" "$EVIL/node/corepack/v1/pnpm/10.34.6/bin/pnpm.cjs" "$BIN" "$BIN/bun"
}

entry() {
  local rc=0
  user_env root "$BIN:$ROOT_PATH" HOME=/root USER=root LOGNAME=root SHELL=/bin/bash LANG=C.UTF-8 TERM=dumb \
    XDG_CACHE_HOME="$EVIL" COREPACK_HOME="$EVIL/node/corepack"
  (cd / && env -i "${ENVV[@]}" /usr/local/bin/sch verify --home-only --json) || rc=$?
  (cd / && env -i "${ENVV[@]}" /usr/local/bin/sch preflight --home-only) || rc=$?
  return "$rc"
}

control_check() {
  control_expect "the binds are read-only" sh -c 'grep -E " /media/mallory/(EVIL|BIN) " /proc/self/mountinfo | grep -c " ro[ ,]" | grep -qx 2'
  control_expect "root's pnpm shim was given no cache: its row says so" grep -q 'it was given no Corepack cache: as root, sch gives a Corepack shim only the cache below HOME' "$OUT/entry.log"
  control_expect "mallory's bun was not run: its row names who can change it" grep -q "/media/mallory/BIN/bun was not run: sch can't confirm that only root can change /media/mallory/BIN: it is owned by uid 1001, not by root" "$OUT/entry.log"
  control_expect "and the shim's and bun's rows name their sections of docs/v3/not-confirmed.md" sh -c 'grep -q "\"explained_in\": \"docs/v3/not-confirmed.md#corepack-shim-without-a-cache\"" "$1" && grep -q "\"explained_in\": \"docs/v3/not-confirmed.md#tool-changeable-by-another-account\"" "$1"' sh "$OUT/entry.log"
  control_expect "preflight ran to the end" grep -q '^sch: preflight complete' "$OUT/entry.log"
  control_expect "mallory's pnpm.cjs did not run" test ! -e /tmp/v3-10-pnpm-ran
  control_expect "mallory's bun did not run" test ! -e /tmp/v3-10-bun-ran
  control_expect "nothing written under /root" sh -c '[ "$(ls -A /root | tr "\n" " ")" = ".bashrc .config .profile " ] && [ -z "$(find /root/.config -newer /proc/1)" ]'
}
