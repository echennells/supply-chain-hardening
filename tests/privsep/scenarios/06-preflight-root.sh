# Both retired spellings must direct callers to sch before any writes.
DESC="harden.sh --preflight and --preflight=<workspace> as root, in a workspace mallory owns"
LAYOUT=user
TRAPS="path pth checkout names secrets dest-links env-vars"
RC_OK="2"   # the exit codes the entry may end with (anything else: harness error)
ENVTRAP_FOR=root   # the caller's environment is in the attacker model
ENV_REFUSAL_RE='cannot be created: .* is not a directory this account can write to|STOP:|refusing'   # evidence that the product refused the hostile env

prepare() { make_workspace; }

entry() {
  local plain=0 repo=0
  (cd "$WS" && as_root "$SCH_ROOT/action/harden.sh" --preflight) || plain=$?
  (cd "$WS" && as_root "$SCH_ROOT/action/harden.sh" --preflight="$WS") || repo=$?
  [ "$plain" -eq "$repo" ] || return 1
  return "$plain"
}

control_check() {
  local hint='[supply-chain-harden] Host preflight is available through sch preflight. No changes made.'
  control_expect "both forms explain host preflight" test "$(grep -Fxc "$hint" "$OUT/entry.log")" = 2
  control_expect "no ~/.npmrc for root" test ! -e /root/.npmrc
  control_expect "no /etc/npmrc" test ! -e /etc/npmrc
}
