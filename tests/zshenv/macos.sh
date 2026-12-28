#!/bin/bash
# tests/zshenv/macos.sh <sch>: the env layer in /etc/zshenv on a stock
# macos-15 runner (no /etc/zshenv), as the runner user, with sudo (go.yml's
# stock-Mac job). Leaves no /etc/zshenv behind.
#
# Decision 35 (ZSH1-1): the block fills in only what the environment lacks.
#   - every zsh option, on and off, and each single-letter flag: as stock,
#     but for tracing (optmatrix.py), with and without the session's values;
#   - a session's own values from ~/.zshrc reach a child zsh -c and a zsh
#     script, and go asks no proxy for a GOPRIVATE module there;
#   - env -i zsh and a launchd job running zsh get every value; a launchd job
#     running env (as a GUI app is started) gets none;
#   - a variable unset in the session is filled in again in a child zsh; an
#     empty one is kept.
# ZSH1-4: a 0600 /etc/zshenv is a gap verify does not tell to re-apply.
# ZSH1-6: remove says when a compiled /etc/zshenv.zwc is beside it.
# Decision 36 (ZSH1-2): a host /etc/zshenv that is a link (as nix-darwin
# makes): the default apply goes on without the env layer, saying why and
# naming --env-layer=false; --env-layer refuses; verify shows a gap.
# Decision 43 (ZSH2-2): a session's own value of a preference is a note on
# an OK row; of a protective variable, WEAK; no value is printed.
# ZSH2-1: preflight as an account that may not read /etc/zshenv (0600, an
# ACL denying it) says unchecked, exit 0, as the default apply refuses
# nothing there; ZFU1-1: an owner 0044 denies is judged from a stat (kept),
# and with --env-layer the preflight counts the unchecked step and exits 1,
# as the apply refuses (0044, ACL) or may.
# ZFU1-6: an apply into a 0600 /etc/zshenv does not note that every zsh
# reads it. ZFU1-7: verify blames an ACL, not the mode, for a 0644 file it
# may not read.
# ZSH2-3: a 300 KiB /etc/zshenv with sch's block is no gap in verify.
# ZSH2-4: after the host changes a file sch wrote, the re-apply's line and
# note and verify say the earlier block is still in force, as it is; ZFU1-2:
# not "for every zsh" where a host line above it keeps zsh from it.
# ZFU1-3: a write error (uchg) says the earlier block stays, and after
# --env-layer=false verify's propagation row is WEAK, not N/A.
set -euo pipefail
SCH=$1
HERE=$(cd "$(dirname "$0")" && pwd)
T=${RUNNER_TEMP:?}
fail() { echo "::error::$*"; exit 1; }
[ ! -e /private/etc/zshenv ] && [ ! -e /private/etc/zshenv.zwc ] || fail "not a stock Mac: /etc/zshenv or its .zwc is there"
ONLY="note: on macOS the env layer is a block in /etc/zshenv, which every zsh reads (login or not) and bash and sh never do: a bash or sh session not started from a zsh, and a GUI app or launchd job started without a shell, gets the config files only"
KEPT="note: on macOS the env layer was not written: root does not take this host's /etc/zshenv as it is (its line above says why), and the rest of the run went on without it; sch verify shows the env layer as a gap. To have it, change what that line says and apply again; to go without it, apply with --env-layer=false"
# vrow <json> <row>: the row's status and detail.
vrow() { python3 -I -c 'import json,sys; r=[r for r in json.load(open(sys.argv[1]))["rows"] if r["protection"]==sys.argv[2]]; assert len(r)==1, r; print(r[0]["status"], r[0]["detail"])' "$1" "$2"; }
zverify() { env -i PATH=/usr/bin:/bin HOME="$HOME" USER="$USER" SHELL=/bin/zsh "$@" /bin/zsh -c "$SCH verify --json" < /dev/null || true; }

echo "== the option matrix on the stock Mac"
python3 -I "$HERE/optmatrix.py" run > "$T/om-stock.json"
python3 -I "$HERE/optmatrix.py" run kept > "$T/om-stock-kept.json"

"$SCH" apply > "$T/z-apply.txt" 2>&1 || { cat "$T/z-apply.txt"; fail "the default apply failed"; }
[ "$(grep -cxF "$ONLY" "$T/z-apply.txt")" -eq 1 ] || { cat "$T/z-apply.txt"; fail "the zshenv note is not there once"; }

echo "== the option matrix with sch's block"
python3 -I "$HERE/optmatrix.py" run > "$T/om-sch.json"
python3 -I "$HERE/optmatrix.py" run kept > "$T/om-sch-kept.json"
python3 -I "$HERE/optmatrix.py" compare "$T/om-stock.json" "$T/om-sch.json" || fail "a zsh option or flag behaves otherwise with sch's block"
python3 -I "$HERE/optmatrix.py" compare "$T/om-stock-kept.json" "$T/om-sch-kept.json" kept || fail "a zsh option or flag does not keep the session's values"

# The block's variables and values, read from its fill lines. pip's cutoff is
# counted at each login, so its value here is only the mark @48h.
python3 -I - /private/etc/zshenv > "$T/z-want.txt" <<'PY'
import re, sys
want = {}
for l in open(sys.argv[1]).read().split("\n"):
    m = re.fullmatch(r"""\[ -n "\$\{([A-Za-z_][A-Za-z0-9_]*)\+x\}" \] \|\| export ([A-Za-z_][A-Za-z0-9_]*)='([^']*)'""", l)
    if m and m.group(1) == m.group(2):
        want[m.group(1)] = m.group(3)
    m = re.fullmatch(r"""\[ -n "\$\{([A-Z_]+)\+x\}" \] \|\| export ([A-Z_]+)="\$\(/usr/bin/env LC_ALL=C /bin/date -u -v-48H \+%Y-%m-%dT00:00:00Z 2>/dev/null \|\| echo [0-9TZ:-]+\)\"""", l)
    if m and m.group(1) == m.group(2):
        want[m.group(1)] = "@48h"
assert len(want) >= 20, want
assert [k for k in want if want[k] == "@48h"] == ["PIP_UPLOADED_PRIOR_TO"], want
for k in sorted(want):
    print("%s=%s" % (k, want[k]))
PY
echo "the block sets $(wc -l < "$T/z-want.txt") variables"
# check <label> <env output file> [NAME=value ...]: every variable of the
# block has its value, or the one given.
check() {
  python3 -I - "$T/z-want.txt" "$@" <<'PY'
import sys, time
want = dict(l.rstrip("\n").split("=", 1) for l in open(sys.argv[1]))
label, got_file = sys.argv[2], sys.argv[3]
for kv in sys.argv[4:]:
    k, v = kv.split("=", 1)
    want[k] = v
got = {}
for l in open(got_file):
    if "=" in l:
        k, v = l.rstrip("\n").split("=", 1)
        got[k] = v
# Midnight can pass between the shell and this line.
days = [time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(time.time() - 48 * 3600 - ago)) for ago in (0, 600)]
bad = [k for k in want if got.get(k) != want[k] and not (want[k] == "@48h" and got.get(k) in days)]
print("%s: %d of %d variables as expected%s" % (label, len(want) - len(bad), len(want), (", not: " + " ".join(sorted(bad))) if bad else ""))
sys.exit(1 if bad else 0)
PY
}

H=$T/zh
mkdir -p "$H/m"
cat > "$H/.zshrc" <<'Z'
export GOPRIVATE=git.example.invalid
export GOPROXY=https://goproxy.example.invalid
export NPM_CONFIG_IGNORE_SCRIPTS=false
export UV_LINK_MODE=hardlink
Z
printf '#!/bin/zsh\nenv\n' > "$H/child.zsh"
chmod +x "$H/child.zsh"
printf 'module probe\n' > "$H/m/go.mod"
GO=$(dirname "$(command -v go)")
clean() { env -i HOME="$H" USER="$USER" TERM=dumb PATH="$GO:/usr/bin:/bin" "$@"; }
own=(GOPRIVATE=git.example.invalid GOPROXY=https://goproxy.example.invalid NPM_CONFIG_IGNORE_SCRIPTS=false UV_LINK_MODE=hardlink)

echo "== a session's own values (~/.zshrc) in the shells it starts"
clean /bin/zsh -i -c env > "$T/z-i.env" < /dev/null
check "interactive zsh" "$T/z-i.env" "${own[@]}" || fail "the interactive zsh lost a value of its own"
clean /bin/zsh -i -c 'zsh -c env' > "$T/z-c.env" < /dev/null
check "zsh -c from it" "$T/z-c.env" "${own[@]}" || fail "a child zsh -c lost the session's values"
clean /bin/zsh -i -c "$H/child.zsh" > "$T/z-s.env" < /dev/null
check "a zsh script from it" "$T/z-s.env" "${own[@]}" || fail "a zsh script lost the session's values"
clean /bin/zsh -i -c 'bash -c env' > "$T/z-b.env" < /dev/null
check "bash -c from it" "$T/z-b.env" "${own[@]}" || fail "a bash -c from zsh lost the session's values"
clean /bin/bash -c "UV_LINK_MODE=symlink $H/child.zsh" > "$T/z-1.env" < /dev/null
check "one command's own value" "$T/z-1.env" UV_LINK_MODE=symlink || fail "a zsh script lost its command's own value"

echo "== where go looks for a GOPRIVATE module, in a zsh -c from the session (no GOPROXY of its own)"
sed -i '' '/GOPROXY/d' "$H/.zshrc"
clean /bin/zsh -i -c "cd $H/m && zsh -c 'go list -x -m git.example.invalid/team/secret-project@latest'" > "$T/z-go.txt" 2>&1 < /dev/null || true
head -5 "$T/z-go.txt"
grep -q 'git.example.invalid' "$T/z-go.txt" || fail "CONTROL: go did not look for the module"
! grep -q 'proxy.golang.org' "$T/z-go.txt" || fail "go asked proxy.golang.org for a GOPRIVATE module"

echo "== a zsh with none of them"
env -i PATH=/usr/bin:/bin HOME=/nonexistent /bin/zsh -c env > "$T/z-n.env" < /dev/null
check "env -i zsh -c" "$T/z-n.env" || fail "env -i zsh -c lacks a value"
# Decision 50: the block fills in pnpm's strict age gate too.
grep -qxF 'pnpm_config_minimum_release_age_strict=true' "$T/z-n.env" || fail "decision 50: env -i zsh -c lacks pnpm_config_minimum_release_age_strict=true"
clean env "${own[@]}" /bin/zsh -c 'unset GOPROXY UV_LINK_MODE; zsh -c env' > "$T/z-u.env" < /dev/null
check "unset, then a child zsh" "$T/z-u.env" GOPRIVATE=git.example.invalid NPM_CONFIG_IGNORE_SCRIPTS=false || fail "a variable unset in the session was not filled in again"
got=$(env -i PATH=/usr/bin:/bin NPM_CONFIG_IGNORE_SCRIPTS= /bin/zsh -c 'printf "[%s]" "${NPM_CONFIG_IGNORE_SCRIPTS-unset}"' < /dev/null)
[ "$got" = "[]" ] || fail "an empty NPM_CONFIG_IGNORE_SCRIPTS became $got"

echo "== launchd jobs (as a GUI app is started)"
for j in env zsh; do
  a='<string>/usr/bin/env</string>'
  [ "$j" = zsh ] && a='<string>/bin/zsh</string><string>-c</string><string>env</string>'
  P=$T/zz.sch.$j.plist
  : > "$T/zz.$j.out"
  cat > "$P" <<X
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>zz.sch.$j</string><key>ProgramArguments</key><array>$a</array><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>$T/zz.$j.out</string></dict></plist>
X
  launchctl bootstrap "gui/$(id -u)" "$P" 2>/dev/null || launchctl bootstrap "user/$(id -u)" "$P"
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$T/zz.$j.out" ] && break; sleep 1; done
  launchctl bootout "gui/$(id -u)/zz.sch.$j" 2>/dev/null || launchctl bootout "user/$(id -u)/zz.sch.$j" || true
done
n=$(grep -cE '^(NPM_CONFIG_|GOPROXY=|GOSUMDB=|pnpm_config_|PIP_|UV_)' "$T/zz.env.out" || true)
echo "launchd -> env: $(grep -c . "$T/zz.env.out") lines, $n of the env layer's"
[ -s "$T/zz.env.out" ] && [ "$n" -eq 0 ] || fail "a launchd job running env: $n variables of the env layer"
check "launchd -> zsh -c env" "$T/zz.zsh.out" || fail "a launchd job running zsh lacks a value"

echo "== verify, as an account /etc/zshenv's mode keeps out (ZSH1-4)"
sudo chmod 0600 /private/etc/zshenv
rc=0; env -i PATH=/usr/bin:/bin HOME="$HOME" USER="$USER" SHELL=/bin/zsh /bin/zsh -c "$SCH verify --json" > "$T/z-v600.json" < /dev/null || rc=$?
sudo chmod 0644 /private/etc/zshenv
python3 -I - "$T/z-v600.json" <<'PY'
import json, sys
rows = [r for r in json.load(open(sys.argv[1]))["rows"] if r["protection"] == "env layer propagation"]
print(rows)
assert len(rows) == 1 and rows[0]["status"] == "GAP", rows
d = rows[0]["detail"]
assert "this account cannot read /etc/zshenv (mode 0600)" in d and "re-run sch apply" not in d, d
PY

echo "== preflight, as an account that may not read /etc/zshenv (ZSH2-1, ZFU1-1)"
for c in 0600 acl 0044; do
  case $c in
    0600) sudo chmod 0600 /private/etc/zshenv;;
    acl) sudo chmod +a "$(id -un) deny read" /private/etc/zshenv;;
    0044) sudo chown "$(id -u)" /private/etc/zshenv; sudo chmod 0044 /private/etc/zshenv;;
  esac
  ! cat /private/etc/zshenv > /dev/null 2>&1 || fail "CONTROL: $c: this account reads /etc/zshenv"
  rc=0; "$SCH" preflight > "$T/z-pf-$c.txt" 2>&1 || rc=$?
  grep -F '/etc/zshenv' "$T/z-pf-$c.txt" || true
  grep -E '^sch: preflight complete' "$T/z-pf-$c.txt" || true
  if [ "$c" = 0044 ]; then
    [ "$rc" -eq 0 ] && grep -E '^kept +merge_env +/etc/zshenv: ' "$T/z-pf-$c.txt" | grep -qF 'may not read it but others may' && ! grep -qE '^(refused|unchecked) ' "$T/z-pf-$c.txt" ||
      { cat "$T/z-pf-$c.txt"; fail "preflight with a $c /etc/zshenv exited $rc, or did not say kept"; }
  else
    [ "$rc" -eq 0 ] && grep -E '^unchecked +merge_env +/etc/zshenv: ' "$T/z-pf-$c.txt" | grep -qF 'only root can check it' && ! grep -qE '^refused ' "$T/z-pf-$c.txt" &&
      grep -qE '^sch: preflight complete \(.*, 0 refused, 1 unchecked\)$' "$T/z-pf-$c.txt" ||
      { cat "$T/z-pf-$c.txt"; fail "preflight with a $c /etc/zshenv exited $rc, or did not say and count unchecked"; }
  fi
  # ZFU1-1: --env-layer asked for. The preview does not pass where the
  # apply refuses, or may.
  rc=0; "$SCH" preflight --env-layer > "$T/z-pfe-$c.txt" 2>&1 || rc=$?
  grep -F '/etc/zshenv' "$T/z-pfe-$c.txt" || true
  rce=0; "$SCH" apply --env-layer > "$T/z-ape-$c.txt" 2>&1 || rce=$?
  grep -F '/etc/zshenv' "$T/z-ape-$c.txt" || true
  case $c in
    0044) [ "$rc" -eq 1 ] && grep -qE '^refused +merge_env +/etc/zshenv: ' "$T/z-pfe-$c.txt" && [ "$rce" -eq 1 ] ||
            { cat "$T/z-pfe-$c.txt" "$T/z-ape-$c.txt"; fail "--env-layer, $c: preflight $rc, apply $rce"; };;
    acl) [ "$rc" -eq 1 ] && grep -qE '^unchecked +merge_env +/etc/zshenv: ' "$T/z-pfe-$c.txt" && grep -qF 'sch apply --dry-run asks root' "$T/z-pfe-$c.txt" &&
            grep -qE ', 1 unchecked\)$' "$T/z-pfe-$c.txt" && [ "$rce" -eq 1 ] ||
            { cat "$T/z-pfe-$c.txt" "$T/z-ape-$c.txt"; fail "--env-layer, $c: preflight $rc, apply $rce"; };;
    0600) [ "$rc" -eq 1 ] && grep -qF 'sch apply --dry-run asks root' "$T/z-pfe-$c.txt" && [ "$rce" -eq 0 ] ||
            { cat "$T/z-pfe-$c.txt" "$T/z-ape-$c.txt"; fail "--env-layer, $c: preflight $rc, apply $rce"; }
          # ZFU1-6: the apply wrote into a 0600 file: no note that every zsh reads it.
          ! grep -qxF "$ONLY" "$T/z-ape-$c.txt" && grep -qF "note: on macOS the env layer is a block in /etc/zshenv, and this file's mode, which sch keeps, lets only its owner and group read it" "$T/z-ape-$c.txt" ||
            { cat "$T/z-ape-$c.txt"; fail "the apply into a 0600 /etc/zshenv: the note"; };;
  esac
  if [ "$c" = acl ]; then
    # ZFU1-7: the mode lets every account read it; an ACL denies this one.
    zverify > "$T/z-vacl.json"
    r=$(vrow "$T/z-vacl.json" "env layer propagation"); echo "$r"
    case "$r" in "GAP "*"though its mode (0644) lets every account read it: an ACL or another access policy denies it"*) ;; *) fail "verify with an ACL denying the read: $r";; esac
  fi
  rc=0; "$SCH" apply > "$T/z-ap-$c.txt" 2>&1 || rc=$?
  grep -F '/etc/zshenv' "$T/z-ap-$c.txt" || true
  [ "$rc" -eq 0 ] || { cat "$T/z-ap-$c.txt"; fail "the default apply with a $c /etc/zshenv exited $rc"; }
  sudo chmod -N /private/etc/zshenv; sudo chown root:wheel /private/etc/zshenv; sudo chmod 0644 /private/etc/zshenv
done
"$SCH" apply > /dev/null 2>&1 || fail "the apply after the preflight cases failed"

echo "== verify: a session's own values, a preference and a protective one (decision 43, ZSH2-2)"
zverify UV_LINK_MODE=zz-own-value NPM_CONFIG_FUND=true > "$T/z-vpref.json"
r=$(vrow "$T/z-vpref.json" "env layer propagation"); echo "$r"
case "$r" in "OK all "*"note: of the env layer's preference variables, 2 with this session's own value (NPM_CONFIG_FUND, UV_LINK_MODE)"*"does not count against the host (decision 43)"*) ;; *) fail "a preference's own value: $r";; esac
zverify UV_LINK_MODE=zz-own-value GOSUMDB=zz-own-value > "$T/z-vprot.json"
r=$(vrow "$T/z-vprot.json" "env layer propagation"); echo "$r"
case "$r" in "WEAK "*"(GOSUMDB)"*"note: "*"(UV_LINK_MODE)"*) ;; *) fail "a protective variable's own value: $r";; esac
! grep -qF zz-own-value "$T/z-vpref.json" "$T/z-vprot.json" || fail "verify printed a value"

echo "== verify: a protective value at least as strict, and a weaker one (decision 45)"
zverify pnpm_config_minimum_release_age=5760017 > "$T/z-vstrict.json"
r=$(vrow "$T/z-vstrict.json" "env layer propagation"); echo "$r"
case "$r" in "OK all "*"note: 1 protective variable(s) set to a value at least as strict as the env layer's (pnpm_config_minimum_release_age)"*"(decision 45)"*) ;; *) fail "a longer age gate: $r";; esac
zverify pnpm_config_minimum_release_age=17 > "$T/z-vweaker.json"
r=$(vrow "$T/z-vweaker.json" "env layer propagation"); echo "$r"
case "$r" in "WEAK "*"(pnpm_config_minimum_release_age), weaker than it or not one sch can compare (decision 45)"*) ;; *) fail "a shorter age gate: $r";; esac
! grep -qF 5760017 "$T/z-vstrict.json" || fail "verify printed a value"

echo "== verify of a 300 KiB /etc/zshenv with sch's block (ZSH2-3)"
sudo /bin/sh -c 'i=0; while [ $i -lt 8000 ]; do echo "# a host comment, padding the file out"; i=$((i+1)); done >> /private/etc/zshenv'
[ "$(stat -f %z /private/etc/zshenv)" -gt 262144 ] || fail "CONTROL: /etc/zshenv is not over 256 KiB"
zverify > "$T/z-vbig.json"
r=$(vrow "$T/z-vbig.json" "env layer propagation"); echo "$r"
case "$r" in "OK all "*) ;; *) fail "a 300 KiB /etc/zshenv: $r";; esac
rc=0; "$SCH" apply > "$T/z-big.txt" 2>&1 || rc=$?
grep -E '^[a-z]+ +merge_env +/etc/zshenv' "$T/z-big.txt"
[ "$rc" -eq 0 ] && grep -qE '^(unchanged|replaced|updated) +merge_env +/etc/zshenv' "$T/z-big.txt" || fail "the apply over a 300 KiB /etc/zshenv exited $rc, or left it"
sudo /usr/bin/sed -i '' '/^# a host comment, padding the file out$/d' /private/etc/zshenv

echo "== the host changes the file sch wrote (ZSH2-4)"
printf '# a host line\r\n' | sudo tee -a /private/etc/zshenv > /dev/null
rc=0; "$SCH" apply > "$T/z-cr.txt" 2>&1 || rc=$?
grep -F '/etc/zshenv' "$T/z-cr.txt"
[ "$rc" -eq 0 ] && grep -E '^kept +merge_env +/etc/zshenv: ' "$T/z-cr.txt" | grep -qF "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file" &&
  grep -qF "note: on macOS this apply did not write the env layer" "$T/z-cr.txt" && ! grep -qxF "$KEPT" "$T/z-cr.txt" || fail "the re-apply after a host edit does not say the old block is in force"
got=$(env -i PATH=/usr/bin:/bin /bin/zsh -c 'printf %s "${NPM_CONFIG_IGNORE_SCRIPTS-unset}"' < /dev/null)
[ "$got" = true ] || fail "CONTROL: the old block is not in force ($got)"
zverify > "$T/z-vcr.json"
r=$(vrow "$T/z-vcr.json" "env layer propagation"); echo "$r"
case "$r" in "GAP "*"still in it, with that apply's values, and in force"*) ;; *) fail "verify after a host edit: $r";; esac
sudo /usr/bin/sed -i '' '$d' /private/etc/zshenv
"$SCH" apply > /dev/null 2>&1 || fail "the apply after the host line went failed"

echo "== a host line above the block keeps zsh from it (ZFU1-2)"
{ printf 'return 0 # host\r\n'; sudo cat /private/etc/zshenv; } > "$T/z-above"
sudo install -o root -g wheel -m 0644 "$T/z-above" /private/etc/zshenv
got=$(env -i PATH=/usr/bin:/bin /bin/zsh -c 'printf %s "${NPM_CONFIG_IGNORE_SCRIPTS-unset}"' < /dev/null)
[ "$got" = unset ] || fail "CONTROL: a zsh read the block below the return ($got)"
rc=0; "$SCH" apply > "$T/z-above.txt" 2>&1 || rc=$?
grep -F '/etc/zshenv' "$T/z-above.txt"
[ "$rc" -eq 0 ] && grep -E '^kept +merge_env +/etc/zshenv: ' "$T/z-above.txt" | grep -qF "below 1 line(s) of the host's that zsh runs first" &&
  ! grep -E '^kept +merge_env +/etc/zshenv: ' "$T/z-above.txt" | grep -qF "in force for every zsh" || fail "the re-apply with a return above the block"
zverify > "$T/z-vabove.json"
r=$(vrow "$T/z-vabove.json" "env layer propagation"); echo "$r"
case "$r" in *"in force for every zsh"*) fail "verify with a return above the block: $r";; "GAP "*"below 1 line(s) of the host's that zsh runs first"*) ;; *) fail "verify with a return above the block: $r";; esac
sudo /usr/bin/sed -i '' '1d' /private/etc/zshenv
"$SCH" apply > /dev/null 2>&1 || fail "the apply after the return went failed"

echo "== a write error after an apply, then --env-layer=false (ZFU1-3)"
sudo chflags uchg /private/etc/zshenv
rc=0; "$SCH" apply --release-age-hours 72 > "$T/z-uchg.txt" 2>&1 || rc=$?
grep -F '/etc/zshenv' "$T/z-uchg.txt"
[ "$rc" -eq 1 ] && grep -E '^refused +merge_env +/etc/zshenv: ' "$T/z-uchg.txt" | grep -qF "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that reads the file; this apply did not update it, and --env-layer=false does not take it out" ||
  { cat "$T/z-uchg.txt"; fail "the write error does not say the earlier block stays"; }
rc=0; "$SCH" apply --release-age-hours 72 --env-layer=false > "$T/z-uchg-off.txt" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || { cat "$T/z-uchg-off.txt"; fail "--env-layer=false after the write error exited $rc"; }
got=$(env -i PATH=/usr/bin:/bin /bin/zsh -c 'printf %s "${pnpm_config_minimum_release_age-unset}"' < /dev/null)
[ "$got" = 2880 ] || fail "CONTROL: the 48 h block is not what stays ($got)"
zverify > "$T/z-voff.json"
r=$(vrow "$T/z-voff.json" "env layer propagation"); echo "$r"
case "$r" in "WEAK this host's configuration does not ask for the env layer, but sch's block in /etc/zshenv from an earlier apply is still there"*) ;; *) fail "verify after --env-layer=false: $r";; esac
sudo chflags nouchg /private/etc/zshenv
"$SCH" apply > /dev/null 2>&1 || fail "the apply after the write error failed"

echo "== remove, with a compiled /etc/zshenv.zwc beside it (ZSH1-6)"
sudo /bin/zsh -f -c 'zcompile /private/etc/zshenv'
[ -e /private/etc/zshenv.zwc ] || fail "CONTROL: zcompile made no .zwc"
"$SCH" remove > "$T/z-remove.txt" 2>&1 || { cat "$T/z-remove.txt"; fail "remove failed"; }
cat "$T/z-remove.txt"
grep -F '/etc/zshenv.zwc is there' "$T/z-remove.txt" | grep -qF '/etc/zshenv' || fail "remove did not say /etc/zshenv.zwc is there"
[ ! -e /private/etc/zshenv ] || fail "remove left the /etc/zshenv sch made"
sudo rm /private/etc/zshenv.zwc

echo "== a host /etc/zshenv that is a link (decision 36)"
printf 'export ZZ_HOST_ZSHENV=1\n' > "$T/zz-static-zshenv"
sudo install -o root -g wheel -m 0644 "$T/zz-static-zshenv" /private/etc/zz-static-zshenv
sudo ln -s zz-static-zshenv /private/etc/zshenv
rc=0; "$SCH" apply --env-layer > "$T/z-explicit.txt" 2>&1 || rc=$?
cat "$T/z-explicit.txt"
[ "$rc" -eq 1 ] && grep -F '/etc/zshenv' "$T/z-explicit.txt" | grep -F 'refused' | grep -qF -- '--env-layer=false' || fail "apply --env-layer exited $rc without a refusal naming --env-layer=false"
rc=0; "$SCH" apply > "$T/z-default.txt" 2>&1 || rc=$?
cat "$T/z-default.txt"
[ "$rc" -eq 0 ] || fail "the default apply over a linked /etc/zshenv exited $rc"
grep -E '^kept +merge_env +/etc/zshenv: ' "$T/z-default.txt" | grep -F 'symbolic link' | grep -qF -- '--env-layer=false' || fail "no kept line for /etc/zshenv naming --env-layer=false"
[ "$(grep -cxF "$KEPT" "$T/z-default.txt")" -eq 1 ] && ! grep -qxF "$ONLY" "$T/z-default.txt" || fail "the notes do not say the env layer was left out"
[ -L /private/etc/zshenv ] && [ "$(readlink /private/etc/zshenv)" = zz-static-zshenv ] || fail "the host's link was changed"
grep -qE '^(created|updated|unchanged) +(write_file|merge_npmrc) +' "$T/z-default.txt" || fail "the rest was not applied"
rc=0; env -i PATH=/usr/bin:/bin HOME="$HOME" USER="$USER" SHELL=/bin/zsh /bin/zsh -c "$SCH verify --json" > "$T/z-vlink.json" < /dev/null || rc=$?
python3 -I - "$T/z-vlink.json" <<'PY'
import json, sys
rows = [r for r in json.load(open(sys.argv[1]))["rows"] if r["protection"] == "env layer propagation"]
print(rows)
assert len(rows) == 1 and rows[0]["status"] == "GAP", rows
d = rows[0]["detail"]
assert "/etc/zshenv is a symbolic link" in d and "--env-layer=false" in d and "re-run sch apply" not in d, d
PY
"$SCH" remove > "$T/z-remove2.txt" 2>&1 || { cat "$T/z-remove2.txt"; fail "remove failed"; }
[ -L /private/etc/zshenv ] || fail "remove took the host's link"
sudo rm /private/etc/zshenv /private/etc/zz-static-zshenv
echo "== macos.sh: done"
