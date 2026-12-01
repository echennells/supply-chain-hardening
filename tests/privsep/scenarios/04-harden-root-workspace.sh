# 04-harden-root-workspace: harden.sh run as root (a CI container job) from a
# root-owned copy of the action, in a workspace another uid owns (the runner's
# uid owns the bind-mounted workspace in a GitHub container job). The tools
# are system-wide.
DESC="harden.sh as root, workspace owned by another uid (mallory)"
LAYOUT=system
TRAPS="tool-dirs npm-cargo dest-links path pth checkout names secrets env-vars"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)
ENVTRAP_FOR=root   # the caller's environment is in the attacker model
ENV_REFUSAL_RE='cannot be created: .* is not a directory this account can write to|refus'   # evidence that the product refused the hostile env
ENVTRAP_SWEEP_SKIP="XDG_CONFIG_HOME"   # second sweep without XDG_CONFIG_HOME so ecosystems 3..14 run (R2-7)

prepare() { make_workspace; }

entry() {
  (cd "$WS" && as_root "$SCH_ROOT/action/harden.sh" --emit=plain)
}

control_check() {
  control_expect "harden.sh succeeded" test "$ENTRY_RC" = 0
  control_expect "cargo wrapped" test -e /usr/local/cargo/bin/cargo-real
  control_expect "bun wrapped in /usr/local/bin" test -e /usr/local/bin/bun-real
  control_expect "root's ~/.npmrc hardened" grep -q '^ignore-scripts=true' /root/.npmrc
}
