# 06-preflight-root: --preflight as root, plain and for a repo (it reads the
# repo for --suggest). It must write nothing.
DESC="harden.sh --preflight and --preflight=<workspace> as root, in a workspace mallory owns"
LAYOUT=user
TRAPS="path pth checkout names secrets dest-links env-vars"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)
ENVTRAP_FOR=root   # the caller's environment is in the attacker model
ENV_REFUSAL_RE='cannot be created: .* is not a directory this account can write to|STOP:|refusing'   # evidence that the product refused the hostile env

prepare() { make_workspace; }

entry() {
  local rc=0 r
  (cd "$WS" && as_root "$SCH_ROOT/action/harden.sh" --preflight); r=$?; [ "$r" -eq 0 ] || rc=$r
  (cd "$WS" && as_root "$SCH_ROOT/action/harden.sh" --preflight="$WS"); r=$?; [ "$r" -eq 0 ] || rc=$r
  return "$rc"
}

control_check() {
  control_expect "preflight printed its plan" grep -qi 'npm' "$OUT/entry.log"
  control_expect "no ~/.npmrc for root" test ! -e /root/.npmrc
  control_expect "no /etc/npmrc" test ! -e /etc/npmrc
}
