# 01-role-local: the role, applied locally by the deploying user with sudo,
# from its own checkout, with the distro's ansible (AGENTS.md "Apply with
# Ansible": `ansible-playbook site.yml --limit localhost`).
DESC="role apply, local (dev runs ansible-playbook from ~/sch; become via passwordless sudo)"
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links path pth names secrets"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)
export PRIVSEP_OWN_LINKS=witness

entry() {
  role_apply
}

control_check() {
  control_expect "the play succeeded" test "$ENTRY_RC" = 0
  control_expect "the verifier is installed" test -x /usr/local/bin/supply-chain-verify
  control_expect "~/.npmrc carries the hardening" grep -q '^ignore-scripts=true' /home/dev/.npmrc
  control_expect "/etc/pip.conf written" test -f /etc/pip.conf
  control_expect "deno wrapped (deno-real beside it)" test -e /home/dev/.deno/bin/deno-real
  control_expect "cargo wrapped (cargo-real beside it)" test -e /usr/local/cargo/bin/cargo-real
  control_expect "root-owned gate backend copied" test -x /usr/local/libexec/supply-chain-hardening/cargo/cargo-cooldown
  control_expect "npm wrapper in /usr/local/bin" grep -q REAL_NPM= /usr/local/bin/npm
  control_expect "age-gate refresher installed" test -x /usr/local/sbin/supply-chain-age-gate-refresh
  control_info /home/dev/.deno/bin/deno /home/dev/.deno/bin/deno-real /home/dev/.local/bin/composer \
    /home/dev/.local/bin/composer-real /usr/local/cargo/bin/cargo /usr/local/cargo/bin/cargo-real
}
