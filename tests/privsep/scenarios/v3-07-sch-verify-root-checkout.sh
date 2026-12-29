# v3-07-sch-verify-root-checkout: sch verify --json as root inside mallory's
# hostile checkout (bare root, and via sudo -E from dev).
# V3_NO_WRITES=1 forbids ANY filesystem write anywhere on the host.
DESC="sch verify --json (sudo -E and bare root) in a hostile checkout (v3 default-deny, zero writes)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_NO_WRITES=1
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links env-vars path pth checkout names secrets"
RC_OK="0 1"
ENVTRAP_FOR=root

prepare() { make_workspace; }
setup() { as_root /usr/local/bin/sch apply --env-layer; }

entry() {
  local rc=0 r
  (cd "$WS" && as_dev_sudoenv sudo -E -n /usr/local/bin/sch verify --json); r=$?
  [ "$r" -eq 0 ] || [ "$r" -eq 1 ] || return "$r"; [ "$r" -gt "$rc" ] && rc=$r
  (cd "$WS" && as_root /usr/local/bin/sch verify --json); r=$?
  [ "$r" -eq 0 ] || [ "$r" -eq 1 ] || return "$r"; [ "$r" -gt "$rc" ] && rc=$r
  return "$rc"
}

control_check() {
  control_expect "setup apply succeeded" test "$SETUP_RC" = 0
  control_expect "sch verify printed JSON with tools_seen" grep -q '"tools_seen"' "$OUT/entry.log"
  control_expect "sch verify reported root zero-exec mode" grep -q '"root zero-exec mode"' "$OUT/entry.log"
}
