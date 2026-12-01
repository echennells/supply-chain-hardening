# 07-verify-root-checkout: the verifier, as root, inside a hostile checkout:
#   - supply-chain-verify through `sudo -E` from the deploying user (the
#     caller's env reaches it; sudo still resets PATH and strips BASH_ENV);
#   - supply-chain-verify from a root shell in the checkout;
#   - action/verify.sh from a root shell in the checkout.
# The host was hardened by the role first (untraced setup).
DESC="supply-chain-verify (sudo -E, and root) and action/verify.sh as root in a hostile checkout"
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links env-vars path pth checkout names secrets"
RC_OK="0 1"   # the exit codes the entry may end with (anything else: harness error)
export PRIVSEP_OWN_LINKS=witness

prepare() { make_workspace; }
setup() { role_apply; }

entry() {
  local rc=0 r
  (cd "$WS" && as_dev_sudoenv sudo -E -n /usr/local/bin/supply-chain-verify --json); r=$?
  [ "$r" -eq 0 ] || [ "$r" -eq 1 ] || return "$r"; [ "$r" -gt "$rc" ] && rc=$r
  (cd "$WS" && as_root /usr/local/bin/supply-chain-verify --json); r=$?
  [ "$r" -eq 0 ] || [ "$r" -eq 1 ] || return "$r"; [ "$r" -gt "$rc" ] && rc=$r
  (cd "$WS" && as_root "$SCH_ROOT/action/verify.sh" --emit=plain --json); r=$?
  [ "$r" -eq 0 ] || [ "$r" -eq 1 ] || return "$r"; [ "$r" -gt "$rc" ] && rc=$r
  return "$rc"
}

control_check() {
  control_expect "setup apply succeeded" test "$SETUP_RC" = 0
  control_expect "the verifier printed JSON with tools_seen" grep -q '"tools_seen"' "$OUT/entry.log"
}
