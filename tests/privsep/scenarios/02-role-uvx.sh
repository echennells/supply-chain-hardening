# 02-role-uvx: the role through `uv tool run`, the documented path when
# ansible-playbook is not installed (AGENTS.md).
DESC="role apply via uv tool run --from 'ansible-core>=2.14' ansible-playbook"
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links path pth names secrets"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)
export PRIVSEP_OWN_LINKS=witness

# Both modes: resolve uv's tool environment first, so the pth trap finds the
# environment the apply will use (the image warmed it; a newer ansible-core
# on PyPI would make a new one).
prepare() {
  (cd "$SCH_DEV" && as_dev uv tool run --from 'ansible-core>=2.14' ansible-playbook --version)
}

entry() {
  (cd "$SCH_DEV" && as_dev uv tool run --from 'ansible-core>=2.14' ansible-playbook "${ROLE_ARGS[@]}")
}

control_check() {
  control_expect "the play succeeded" test "$ENTRY_RC" = 0
  control_expect "the verifier is installed" test -x /usr/local/bin/supply-chain-verify
  control_expect "~/.npmrc carries the hardening" grep -q '^ignore-scripts=true' /home/dev/.npmrc
  control_expect "/etc/pip.conf written" test -f /etc/pip.conf
  control_expect "cargo wrapped" test -e /usr/local/cargo/bin/cargo-real
}
