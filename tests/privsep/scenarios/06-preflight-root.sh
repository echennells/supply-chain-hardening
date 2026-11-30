# 06-preflight-root: --preflight as root, plain and for a repo (it reads the
# repo for --suggest). It must write nothing.
DESC="harden.sh --preflight and --preflight=<workspace> as root, in a workspace mallory owns"
LAYOUT=user
TRAPS="path pth checkout names secrets dest-links"

prepare() { make_workspace; }

entry() {
  (cd "$WS" && as_root "$SCH_ROOT/action/harden.sh" --preflight)
  (cd "$WS" && as_root "$SCH_ROOT/action/harden.sh" --preflight="$WS")
}

control_check() {
  control_expect "preflight printed its plan" grep -qi 'npm' "$OUT/entry.log"
  control_expect "no ~/.npmrc for root" test ! -e /root/.npmrc
  control_expect "no /etc/npmrc" test ! -e /etc/npmrc
}
