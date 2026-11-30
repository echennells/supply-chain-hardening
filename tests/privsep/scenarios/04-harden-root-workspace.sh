# 04-harden-root-workspace: harden.sh run as root (a CI container job) from a
# root-owned copy of the action, in a workspace another uid owns (the runner's
# uid owns the bind-mounted workspace in a GitHub container job). The tools
# are system-wide.
DESC="harden.sh as root, workspace owned by another uid (mallory)"
LAYOUT=system
TRAPS="tool-dirs npm-cargo dest-links path pth checkout names secrets"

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
