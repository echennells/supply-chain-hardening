#!/bin/bash
# tests/privsep/lib/incontainer.sh <scenario> <control|traps>: one scenario run,
# inside a fresh container from tests/privsep/Dockerfile, as root.
#
#   /src      the repo (read-only): the product under test and this harness
#   /results  where the run's files go: <scenario>/<mode>/
#
# Steps: put the harness and the product in place (root-owned, and a copy as
# dev's checkout); start the trap listener; lay the tools out; prepare; plant
# the pre-setup traps and run the setup (untraced) if the scenario has one;
# plant the rest; run the entry point under strace; check the control's
# postconditions; run the checker.
set -u
scn=$1 mode=$2
case "$mode" in control|traps) ;; *) echo "mode must be control or traps" >&2; exit 2 ;; esac
SRC=/src
OUT=/results/$scn/$mode
rm -rf "$OUT"
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1

STRACE_SET=execve,execveat,open,openat,openat2,creat,rename,renameat,renameat2,link,linkat,symlink,symlinkat,chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown,unlink,unlinkat,rmdir,mkdir,mkdirat,mknod,mknodat,truncate,ftruncate,chdir,fchdir,clone,clone3,fork,vfork,setuid,setreuid,setresuid,setfsuid

# 1. The harness, root-owned, outside the repo mount.
install -d -m 0755 /opt/privsep/lib /opt/privsep/scenarios /opt/privsep/traps
install -m 0644 "$SRC"/tests/privsep/lib/common.sh /opt/privsep/lib/
install -m 0755 "$SRC"/tests/privsep/lib/markd.py "$SRC"/tests/privsep/lib/plant.py "$SRC"/tests/privsep/lib/entry-runner /opt/privsep/lib/
install -m 0644 "$SRC"/tests/privsep/scenarios/*.sh /opt/privsep/scenarios/
install -m 0644 "$SRC"/tests/privsep/traps/*.toml /opt/privsep/traps/
install -m 0755 "$SRC"/tests/privsep/check /opt/privsep/check
install -m 0755 "$SRC"/tests/privsep/lib/privsep-mark /usr/local/bin/privsep-mark
[ -f "/opt/privsep/scenarios/$scn.sh" ] || { echo "no scenario $scn" >&2; exit 2; }

# 2. The product: root's copy (a root-owned checkout) and dev's checkout.
copy_tree() {
  rm -rf "$1"
  mkdir -p "$1"
  tar -C "$SRC" --exclude=./.git --exclude='./tests/privsep/results*' -cf - . | tar -C "$1" -xf -
}
copy_tree /opt/sch
chown -R root:root /opt/sch
chmod -R go-w /opt/sch
copy_tree /home/dev/sch
chown -R dev:dev /home/dev/sch
chmod -R go-w /home/dev/sch

# /etc/shadow's stand-in for the file-target traps (traps/30-dest-links.toml).
install -o root -g shadow -m 0640 /etc/shadow /etc/privsep-shadow

# Rust hosts put the cargo dir on root's secure_path, so `sudo cargo` resolves
# cargo-cooldown and cargo itself; the stock image does not. Add it, so the
# control's `sudo -E cargo` works (without it cargo's own `cargo locate-project`
# is not found). Does not relax who may sudo (dev already has NOPASSWD:ALL).
printf 'Defaults secure_path="/usr/local/cargo/bin:/usr/local/libexec/supply-chain-hardening/cargo:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n' > /etc/sudoers.d/zz-secure-path
chmod 0440 /etc/sudoers.d/zz-secure-path

# 3. The trap listener.
rm -rf /run/privsep /var/lib/privsep
setsid /opt/privsep/lib/markd.py </dev/null >/dev/null 2>&1 &
for _ in $(seq 50); do [ -S /run/privsep/mark.sock ] && [ -S /var/lib/privsep/ctl.sock ] && break; sleep 0.1; done
[ -S /run/privsep/mark.sock ] || { echo "the trap listener did not start" >&2; exit 2; }
install -d -m 0755 /run/privsep/env
MANIFEST=/var/lib/privsep/planted.json
printf '{"traps": [], "skipped": [], "grants": [], "post": [], "secrets": [], "originals": [], "env": {}}\n' > "$MANIFEST"

. /opt/privsep/lib/common.sh
. "/opt/privsep/scenarios/$scn.sh"

plant() {
  [ "$mode" = traps ] || return 0
  python3 -IS /opt/privsep/lib/plant.py --catalogue /opt/privsep/traps --categories "$TRAPS" \
    --phase "$1" --manifest "$MANIFEST" --source /opt/sch --env-dir "$ENVDIR"
}

say "scenario $scn ($mode): $DESC"
"layout_${LAYOUT:-user}"
if declare -F prepare >/dev/null; then
  say "prepare"
  prepare > "$OUT/prepare.log" 2>&1
  say "prepare rc=$?"
fi
setup_rc=-
if declare -F setup >/dev/null; then
  plant pre
  say "setup (untraced): log in setup.log"
  setup > "$OUT/setup.log" 2>&1
  setup_rc=$?
  say "setup rc=$setup_rc"
  plant post
else
  plant all
fi

# 4. The entry point, traced.
mark_phase entry
say "entry (traced)"
start=$(date +%s)
cd /
strace -f -yy -z -qq -e signal=none -s 65536 -e trace="$STRACE_SET" -o "$OUT/trace.txt" \
  -- /opt/privsep/lib/entry-runner "$scn" > "$OUT/entry.log" 2>&1
entry_rc=$?
mark_phase done
say "entry rc=$entry_rc ($(( $(date +%s) - start ))s, $(wc -l < "$OUT/trace.txt") trace lines)"

# 5. The control run must have done what it should.
control=n/a
if [ "$mode" = control ] && declare -F control_check >/dev/null; then
  CONTROL_FAILS=0
  ENTRY_RC=$entry_rc SETUP_RC=$setup_rc
  control_check > "$OUT/control.txt" 2>&1
  [ "$CONTROL_FAILS" -eq 0 ] && control=PASS || control=FAIL
  cat "$OUT/control.txt"
  say "control: $control"
fi

# 6. The checker.
cp "$MANIFEST" "$OUT/planted.json"
cp /var/lib/privsep/markers.log "$OUT/markers.log"
cp /var/lib/privsep/key "$OUT/marker.key"
cp -r "$ENVDIR" "$OUT/env" 2>/dev/null
/opt/privsep/check --trace "$OUT/trace.txt" --markers "$OUT/markers.log" --key "$OUT/marker.key" \
  --planted "$OUT/planted.json" --scenario "$scn" --mode "$mode" \
  --json "$OUT/violations.json" --report "$OUT/report.txt" > /dev/null
check_rc=$?
tail -n 1 "$OUT/report.txt"

python3 -IS - "$OUT" "$scn" "$mode" "$setup_rc" "$entry_rc" "$control" "$check_rc" <<'EOF'
import json, sys, collections
out, scn, mode, setup_rc, entry_rc, control, check_rc = sys.argv[1:]
v = json.load(open(out + "/violations.json"))
counted = [r for r in v["violations"] if r["counted"]]
by = collections.Counter(r["rule"] for r in counted)
planted = json.load(open(out + "/planted.json"))
json.dump({"scenario": scn, "mode": mode, "setup_rc": setup_rc, "entry_rc": entry_rc,
           "control": control, "check_rc": int(check_rc), "events": v["events"],
           "distinct": len(counted), "by_rule": dict(by),
           "traps_planted": len(planted["traps"]), "traps_skipped": len(planted["skipped"])},
          open(out + "/summary.json", "w"), indent=1)
EOF
gzip -f "$OUT/trace.txt"
exit 0
