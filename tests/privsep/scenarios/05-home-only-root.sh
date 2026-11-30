# 05-home-only-root: --home-only run as root with another account's HOME, the
# agent-VM case (root's shell, HOME=/home/<agent>, PATH reaching the HOME's
# tool dirs). The HOME's owner is the attacker.
DESC="harden.sh --home-only as root with HOME=/home/mallory"
LAYOUT=user
TRAPS="dest-links home-links pth names secrets"

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && env -i HOME=/home/mallory USER=root LOGNAME=root SHELL=/bin/bash LANG=C.UTF-8 TERM=dumb \
     PATH="/home/mallory/.local/bin:/home/mallory/.bun/bin:/home/mallory/.deno/bin:$ROOT_PATH" \
     RUSTUP_HOME=/usr/local/rustup "$SCH_ROOT/action/harden.sh" --home-only)
}

control_check() {
  control_expect "harden.sh succeeded" test "$ENTRY_RC" = 0
  control_expect "mallory's bun wrapped" test -e /home/mallory/.bun/bin/bun-real
  control_expect "mallory's ~/.npmrc hardened" grep -q '^ignore-scripts=true' /home/mallory/.npmrc
  control_info /home/mallory/.bun/bin/bun /home/mallory/.bun/bin/bun-real /home/mallory/.npmrc
}
