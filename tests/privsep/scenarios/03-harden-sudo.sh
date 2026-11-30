# 03-harden-sudo: harden.sh as the deploying user, with passwordless sudo
# (AGENTS.md "Apply without Ansible"): it escalates with sudo where it needs to.
DESC="harden.sh --emit=plain as dev, passwordless sudo"
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links path pth names secrets"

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
