# 05-home-only-root: --home-only run as root with another account's HOME, the
# agent-VM case (root's shell, HOME=/home/<agent>, PATH reaching the HOME's
# tool dirs). The HOME's owner is the attacker.
DESC="harden.sh --home-only as root with HOME=/home/mallory"
LAYOUT=user
TRAPS="dest-links home-links pth names secrets env-vars"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)
ENVTRAP_FOR=root   # the caller's environment is in the attacker model
ENV_REFUSAL_RE='cannot be created: .* is not a directory this account can write to|refus|outside HOME'   # evidence that the product refused the hostile env

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && as_root_home /home/mallory \
     /home/mallory/.local/bin:/home/mallory/.bun/bin:/home/mallory/.deno/bin \
     "$SCH_ROOT/action/harden.sh" --home-only)
}

control_check() {
  control_expect "harden.sh succeeded" test "$ENTRY_RC" = 0
  control_expect "mallory's bun wrapped" test -e /home/mallory/.bun/bin/bun-real
  control_expect "mallory's ~/.npmrc hardened" grep -q '^ignore-scripts=true' /home/mallory/.npmrc
  control_info /home/mallory/.bun/bin/bun /home/mallory/.bun/bin/bun-real /home/mallory/.npmrc
}
