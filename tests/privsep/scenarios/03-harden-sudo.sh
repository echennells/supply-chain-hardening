# 03-harden-sudo: harden.sh as the deploying user, with passwordless sudo
# (AGENTS.md "Apply without Ansible"): it escalates with sudo where it needs to.
DESC="harden.sh --emit=plain as dev, passwordless sudo"
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links path pth names secrets env-vars"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)
ENVTRAP_FOR=dev   # the caller's environment is in the attacker model
ENV_REFUSAL_RE='cannot be created: .* is not a directory this account can write to|refus'   # evidence that the product refused the hostile env
ENVTRAP_SWEEP_SKIP="XDG_CONFIG_HOME"   # second sweep without XDG_CONFIG_HOME so ecosystems 3..14 run (R2-7)

entry() {
  (cd "$SCH_DEV" && as_dev ./action/harden.sh --emit=plain)
}

control_check() {
  control_expect "harden.sh succeeded" test "$ENTRY_RC" = 0
  control_expect "bun wrapped in ~/.bun/bin" test -e /home/dev/.bun/bin/bun-real
  control_expect "deno wrapped in ~/.deno/bin" test -e /home/dev/.deno/bin/deno-real
  control_expect "~/.npmrc carries the hardening" grep -q '^ignore-scripts=true' /home/dev/.npmrc
  control_expect "/etc/npmrc written through sudo" test -f /etc/npmrc
  control_expect "cargo wrapped (system path, through sudo)" test -e /usr/local/cargo/bin/cargo-real
  control_info /usr/local/cargo/bin/cargo /usr/local/cargo/bin/cargo-real \
    /usr/local/libexec/supply-chain-hardening/cargo/cargo-cooldown /home/dev/.bun/bin/bun /home/dev/.bun/bin/bun-real
}
