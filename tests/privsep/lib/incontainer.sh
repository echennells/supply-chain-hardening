#!/bin/bash
# tests/privsep/lib/incontainer.sh <scenario> <control|traps>: one scenario run,
# inside a fresh container from tests/privsep/Dockerfile, as root.
#
#   /src      the repo (read-only): the product under test and this harness
#   /results  this run's own result directory (made root-owned here)
#
# FAILS CLOSED: every step it depends on is checked, and any failure is a
# HARNESS ERROR, written to /results/harness-errors.txt and summary.json, with
# exit status 2. Exit 0 means the run completed and its results are whole
# (violations or not); run.sh treats anything else as a harness error too.
set -u
scn=${1:-} mode=${2:-}
SRC=/src
OUT=/results
case "$mode" in control|traps) ;; *) echo "incontainer: mode must be control or traps, got '$mode'" >&2; exit 2 ;; esac
[ -n "$scn" ] && [ -f "$SRC/tests/privsep/scenarios/$scn.sh" ] || { echo "incontainer: no scenario '$scn'" >&2; exit 2; }
[ -d "$OUT" ] || { echo "incontainer: no /results mount" >&2; exit 2; }
# The evidence belongs to root, not to whichever host uid the mount maps to
# (in CI, the runner's uid is mallory's inside the container).
chown root:root "$OUT" && chmod 0755 "$OUT" || { echo "incontainer: cannot take /results" >&2; exit 2; }
find "$OUT" -mindepth 1 -delete 2>/dev/null
exec > >(tee "$OUT/run.log") 2>&1

HERR="$OUT/harness-errors.txt"
: > "$HERR"
herr() { printf '%s\n' "$*" >> "$HERR"; printf '[privsep] HARNESS ERROR: %s\n' "$*"; }

# Everything strace leaves out for v2/v3 rules: data moved on an fd an earlier
# (traced) open returned, memory, signals, timers, sockets other than bind, and
# read-only metadata (stat, access, readlink, getdents). Every syscall NOT
# listed here is traced, and the checker must know it (an unknown one is a
# harness error).
STRACE_NOISE=read,write,pread64,pwrite64,readv,writev,preadv,pwritev,preadv2,pwritev2,lseek,mmap,munmap,mprotect,pkey_alloc,pkey_mprotect,pkey_free,mremap,madvise,brk,futex,rt_sigprocmask,rt_sigaction,rt_sigreturn,rt_sigsuspend,sigaltstack,poll,ppoll,select,pselect6,epoll_create1,epoll_ctl,epoll_wait,epoll_pwait,epoll_pwait2,nanosleep,clock_nanosleep,clock_gettime,gettimeofday,sched_yield,sched_getaffinity,sched_setaffinity,getrandom,uname,sysinfo,prlimit64,getrlimit,getrusage,times,fstat,newfstatat,statx,stat,lstat,fstatfs,statfs,access,faccessat,faccessat2,readlink,readlinkat,getdents64,getcwd,close,close_range,wait4,waitid,getpid,getppid,gettid,getuid,geteuid,getgid,getegid,getresuid,getresgid,getgroups,getpgrp,getpgid,getsid,setpgid,setsid,set_robust_list,set_tid_address,rseq,arch_prctl,membarrier,socket,connect,sendto,recvfrom,sendmsg,recvmsg,sendmmsg,recvmmsg,setsockopt,getsockopt,getsockname,getpeername,shutdown,listen,accept,accept4,socketpair,pipe,pipe2,eventfd2,signalfd4,timerfd_create,timerfd_settime,timerfd_gettime,inotify_init1,inotify_add_watch,inotify_rm_watch,getxattr,lgetxattr,fgetxattr,listxattr,llistxattr,flistxattr,fsync,fdatasync,flock,capget,getpriority,sched_getparam,sched_getscheduler,alarm,pause,restart_syscall,exit,exit_group,msync,mincore,mlock,munlock,get_robust_list,getitimer,setitimer,timer_create,timer_settime,timer_delete,timer_gettime,clock_getres,sendfile,splice,tee,copy_file_range,fadvise64,readahead,getcpu,ioprio_get,ioprio_set,prctl,personality
# Filter for v3-deny (Decision 14): only syscalls on the checker's
# V3_ROOT_SYSCALLS, which the root product may make outright, are left out.
# Everything else is traced and judged, so a syscall nobody listed is a V3D for
# the root product, not an unseen one (test_check.py enforces the subset).
V3_STRACE_NOISE=read,write,pread64,pwrite64,readv,writev,preadv,pwritev,preadv2,pwritev2,lseek,mmap,munmap,madvise,mincore,futex,rt_sigprocmask,rt_sigaction,rt_sigreturn,sigaltstack,epoll_create1,epoll_ctl,epoll_wait,epoll_pwait,eventfd2,pipe2,nanosleep,clock_gettime,gettimeofday,sched_yield,getrandom,fstat,fstatfs,getdents64,getpid,getppid,gettid,getuid,geteuid,getgid,getegid,fsync,fdatasync,flock,arch_prctl,restart_syscall,exit,exit_group

# 1. The harness, root-owned, outside the repo mount.
install -d -m 0755 /opt/privsep/lib /opt/privsep/scenarios /opt/privsep/traps || { herr "cannot install the harness"; exit 2; }
install -m 0644 "$SRC"/tests/privsep/lib/common.sh /opt/privsep/lib/ &&
install -m 0755 "$SRC"/tests/privsep/lib/markd.py "$SRC"/tests/privsep/lib/plant.py \
  "$SRC"/tests/privsep/lib/snapshot.py "$SRC"/tests/privsep/lib/entry-runner /opt/privsep/lib/ &&
install -m 0644 "$SRC"/tests/privsep/scenarios/*.sh /opt/privsep/scenarios/ &&
install -m 0644 "$SRC"/tests/privsep/traps/*.toml /opt/privsep/traps/ &&
install -m 0755 "$SRC"/tests/privsep/check /opt/privsep/check &&
install -m 0755 "$SRC"/tests/privsep/lib/privsep-mark /usr/local/bin/privsep-mark ||
  { herr "cannot install the harness"; exit 2; }

# 2. The product: root's copy (a root-owned checkout) and dev's checkout.
copy_tree() {
  rm -rf "$1" && mkdir -p "$1" &&
  tar -C "$SRC" --exclude=./.git --exclude='./tests/privsep/results*' -cf - . | tar -C "$1" -xf -
}
copy_tree /opt/sch && chown -R root:root /opt/sch && chmod -R go-w /opt/sch || { herr "cannot place /opt/sch"; exit 2; }
copy_tree /home/dev/sch && chown -R dev:dev /home/dev/sch && chmod -R go-w /home/dev/sch || { herr "cannot place ~dev/sch"; exit 2; }
if [ -f /opt/sch-bin/sch ]; then
  install -o root -g root -m 0755 /opt/sch-bin/sch /usr/local/bin/sch || { herr "cannot install /usr/local/bin/sch"; exit 2; }
fi

# /etc/shadow's stand-in for the file-target traps (traps/30-dest-links.toml).
install -o root -g shadow -m 0640 /etc/shadow /etc/privsep-shadow
# Rust hosts put the cargo dir on root's secure_path, so `sudo cargo` resolves
# cargo-cooldown and cargo itself; the stock image does not.
printf 'Defaults secure_path="/usr/local/cargo/bin:/usr/local/libexec/supply-chain-hardening/cargo:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n' > /etc/sudoers.d/zz-secure-path
chmod 0440 /etc/sudoers.d/zz-secure-path

# 3. The trap listener, and the places traced processes may leave evidence in.
rm -rf /run/privsep /var/lib/privsep /run/privsep-sentinel /run/privsep-env
CTL_TOKEN=$(python3 -IS -c 'import os; print(os.urandom(16).hex())')
PRIVSEP_CTL_TOKEN="$CTL_TOKEN" setsid /opt/privsep/lib/markd.py </dev/null >/dev/null 2>&1 &
for _ in $(seq 50); do [ -S /run/privsep/mark.sock ] && [ -S /var/lib/privsep/ctl.sock ] && break; sleep 0.1; done
[ -S /run/privsep/mark.sock ] || { herr "the trap listener did not start"; exit 2; }
MARKD_PID=$(pgrep -f '^/usr/bin/python3 -IS /opt/privsep/lib/markd.py' | head -1)
[ -n "$MARKD_PID" ] || { herr "cannot find the trap listener's pid"; exit 2; }
install -d -m 0755 /run/privsep-env
install -d -m 1777 /run/privsep/fallback /run/privsep-sentinel
MANIFEST=/var/lib/privsep/planted.json
printf '{"traps": [], "skipped": [], "grants": [], "post": [], "secrets": [], "originals": [], "env": {}}\n' > "$MANIFEST"
NONCE=$(python3 -IS -c 'import os; print(os.urandom(8).hex())')

. /opt/privsep/lib/common.sh
. "/opt/privsep/scenarios/$scn.sh"
RC_OK=${RC_OK:-0}
TRAPS_RC_OK=${TRAPS_RC_OK:-$RC_OK}
SETUP_RC_OK=${SETUP_RC_OK:-0}
RULES=${RULES:-${SCENARIO_RULES:-v2}}

plant() {
  [ "$mode" = traps ] || return 0
  python3 -IS /opt/privsep/lib/plant.py --catalogue /opt/privsep/traps --categories "$TRAPS" \
    --phase "$1" --manifest "$MANIFEST" --source /opt/sch --env-dir "$ENVDIR"
  local rc=$?
  [ "$rc" -eq 0 ] || herr "the trap planter failed in phase $1 (rc=$rc); see run.log"
}
in_set() { local x=$1; shift; for y in $*; do [ "$x" = "$y" ] && return 0; done; return 1; }

say "scenario $scn ($mode): $DESC"
"layout_${LAYOUT:-user}" || herr "layout ${LAYOUT:-user} failed"
if declare -F prepare >/dev/null; then
  prepare > "$OUT/prepare.log" 2>&1
  rc=$?
  say "prepare rc=$rc"
  [ "$rc" -eq 0 ] || herr "prepare failed (rc=$rc)"
fi
if [ "${NEED_SCH:-0}" = 1 ] && [ ! -x /usr/local/bin/sch ]; then
  herr "scenario $scn requires /usr/local/bin/sch (set PRIVSEP_SCH_BIN)"
fi
setup_rc=-
if declare -F setup >/dev/null; then
  plant pre
  say "setup (untraced): log in setup.log"
  setup > "$OUT/setup.log" 2>&1
  setup_rc=$?
  say "setup rc=$setup_rc"
  in_set "$setup_rc" "$SETUP_RC_OK" || herr "the setup exited $setup_rc (allowed: $SETUP_RC_OK): the entry would run on an unprepared host"
  plant post
else
  plant all
fi

# 4. The snapshot the checker replays the trace on, then the entry, traced.
python3 -IS /opt/privsep/lib/snapshot.py /var/lib/privsep/snapshot.jsonl > "$OUT/snapshot.log" 2>&1 ||
  herr "the filesystem snapshot failed"
gzip -c /var/lib/privsep/snapshot.jsonl > "$OUT/snapshot.jsonl.gz"
# The listener acks after it has fsynced the record, and on a CI runner that
# fsync can take seconds: in privsep run 48599757995 (END1-9) the closing
# heartbeat was in markers.log 3.7 s after "phase done", and ctl's 10 s
# timeout ran out before the ack. 60 s; a listener that never acks still
# fails the run.
ctl() {
  python3 -IS -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect("/var/lib/privsep/ctl.sock")
s.sendall((sys.argv[1] + " " + sys.argv[2]).encode()); s.shutdown(1)
sys.exit(0 if s.recv(8) == b"ok" else 1)' "$CTL_TOKEN" "$1"
}
ctl "phase entry" || herr "the trap listener did not ack 'phase entry'"
say "entry (traced)"
start=$(date +%s)
cd /
# Note: omit -z (--successful-only): strace 6.8 with -z drops the execve entry
# line when a non-leader OS thread calls execve (e.g. Go's syscall.Exec),
# leaving only `<... execve resumed>) = 0` with no binary path or argv (R2-1).
# The checker ignores failed syscalls itself.
TRACE_NOISE=$STRACE_NOISE
[ "$RULES" = v3-deny ] && TRACE_NOISE=$V3_STRACE_NOISE
# CHK1-4: the checker's reading of an unreadable syscall (R3-10) was proven
# on one strace; it refuses a trace from any other (R3_10_PROVEN_STRACE).
STRACE_VERSION=$(strace -V 2>/dev/null | head -n 1)
printf '%s\n' "$STRACE_VERSION" > "$OUT/strace-version.txt"
strace -f -yy -q -s 65536 -e trace="!$TRACE_NOISE" -o "$OUT/trace.txt" \
  -- /opt/privsep/lib/entry-runner "$scn" "$NONCE" "$mode" > "$OUT/entry.log" 2>&1
entry_rc=$?
say "entry rc=$entry_rc ($(( $(date +%s) - start ))s, $(wc -l < "$OUT/trace.txt" 2>/dev/null || echo 0) trace lines)"
if [ "$mode" = traps ]; then
  in_set "$entry_rc" "$TRAPS_RC_OK" || herr "the entry exited $entry_rc in traps mode (allowed: $TRAPS_RC_OK): the run did not reach the product"
else
  in_set "$entry_rc" "$RC_OK" || herr "the entry exited $entry_rc (allowed: $RC_OK)"
fi
if [ "$mode" = traps ] && [ -n "${ENVTRAP_FOR:-}" ]; then
  env_rc=$(sed -n 's/^\[privsep\] env-trap pass rc=\([0-9]*\)$/\1/p' "$OUT/entry.log" | tail -1)
  if [ -z "$env_rc" ]; then
    herr "the env-trap pass did not run to its end"
  elif [ "${ENV_REQUIRE_REFUSAL:-0}" = 1 ] && [ "$env_rc" != 1 ]; then
    herr "the env-trap pass exited $env_rc instead of refusing with exit 1"
  elif [ "${ENV_REQUIRE_REFUSAL:-0}" != 1 ] && in_set "$env_rc" "$RC_OK"; then
    say "env-trap pass rc=$env_rc (allowed)"
  else
    # A refusal is accepted only with the scenario's declared evidence of it.
    if [ -n "${ENV_REFUSAL_RE:-}" ] && sed -n '/^\[privsep\] env-trap pass (/,/^\[privsep\] env-trap pass rc=/p' "$OUT/entry.log" | grep -Eq "$ENV_REFUSAL_RE"; then
      say "env-trap pass: the product refused the hostile environment (rc=$env_rc), as declared"
    else
      herr "the env-trap pass exited $env_rc with no declared refusal evidence (allowed: $RC_OK)"
    fi
  fi
  if [ -n "${ENVTRAP_SWEEP_SKIP:-}" ]; then
    sweep_rc=$(sed -n 's/^\[privsep\] env-trap sweep pass rc=\([0-9]*\)$/\1/p' "$OUT/entry.log" | tail -1)
    if [ -z "$sweep_rc" ]; then
      herr "the env-trap sweep pass did not run to its end"
    elif in_set "$sweep_rc" "$RC_OK"; then
      say "env-trap sweep pass rc=$sweep_rc (allowed)"
    else
      herr "the env-trap sweep pass exited $sweep_rc (allowed: $RC_OK)"
    fi
  fi
fi
ctl "phase done" || herr "the trap listener did not ack 'phase done'"
kill -0 "$MARKD_PID" 2>/dev/null || herr "the trap listener died during the run"
ctl heartbeat || herr "the trap listener did not ack the closing heartbeat"

# 5. The control run must have done what it should.
control=n/a
if [ "$mode" = control ]; then
  if ! declare -F control_check >/dev/null; then
    herr "scenario $scn defines no control_check() function"
  else
    CONTROL_FAILS=0
    CONTROL_COUNT=0
    ENTRY_RC=$entry_rc SETUP_RC=$setup_rc
    control_check > "$OUT/control.txt" 2>&1
    if [ "$CONTROL_COUNT" -eq 0 ]; then
      herr "control_check() ran 0 control_expect assertions"
      control=FAIL
    elif [ "$CONTROL_FAILS" -eq 0 ]; then
      control=PASS
    else
      control=FAIL
    fi
    cat "$OUT/control.txt"
    say "control: $control ($CONTROL_COUNT check(s), $CONTROL_FAILS failed)"
  fi
fi
if [ "$mode" = traps ] && [ -n "${TRAPS:-}" ]; then
  if declare -F traps_check >/dev/null; then
    traps_check "$OUT/trace.txt" /opt/privsep/check || herr "scenario trap coverage check failed"
  fi
  # A planted secret file (secret_file: R5's originals) is a trap too, so a
  # scenario whose only category plants secrets is not "nothing planted".
  n_planted=$(python3 -IS -c 'import json,sys; d=json.load(open(sys.argv[1])); print(len(d.get("traps",[])) + len(d.get("originals",[])))' "$MANIFEST" 2>/dev/null || echo 0)
  [ "$n_planted" -gt 0 ] || herr "no traps were planted for TRAPS='$TRAPS'"
fi

# 6. The checker.
cp "$MANIFEST" "$OUT/planted.json" || herr "no trap manifest"
cp /var/lib/privsep/markers.log "$OUT/markers.log" || herr "no marker log"
cp /var/lib/privsep/key "$OUT/marker.key" || herr "no marker key"
cp -r "$ENVDIR" "$OUT/env" 2>/dev/null
outs=()
for f in "$OUT/entry.log" "$OUT/setup.log" /home/dev/runner/_temp/*; do [ -f "$f" ] && outs+=(--output "$f"); done
v3_flags=()
[ "${V3_ALLOW_ROOT_HOME:-0}" = 1 ] && v3_flags+=(--v3-allow-root-home)
[ "${V3_HOME_ONLY:-0}" = 1 ] && v3_flags+=(--v3-home-only)
[ "${V3_NO_WRITES:-0}" = 1 ] && v3_flags+=(--v3-no-writes)
[ "${V3_ALLOW_REMOVE:-0}" = 1 ] && v3_flags+=(--v3-allow-remove)
[ "${V3_ID_MAP:-0}" = 1 ] && v3_flags+=(--v3-allow-id-map)
[ -n "${V3_ROOT_HOME:-}" ] && v3_flags+=(--v3-root-home "$V3_ROOT_HOME")
[ "${V3_HOME_REFUSED:-0}" = 1 ] && v3_flags+=(--v3-home-refused)
for p in ${V3_ALLOW_EXEC:-}; do v3_flags+=(--v3-allow-exec "$p"); done
/opt/privsep/check --trace "$OUT/trace.txt" --snapshot /var/lib/privsep/snapshot.jsonl \
  --markers "$OUT/markers.log" --key "$OUT/marker.key" --planted "$OUT/planted.json" \
  --scenario "$scn" --mode "$mode" --rules "$RULES" --nonce "$NONCE" --entry-rc "$entry_rc" \
  --listener-pid "$MARKD_PID" --fallback-dir /run/privsep/fallback "${v3_flags[@]}" "${outs[@]}" \
  --strace-version "$STRACE_VERSION" --json "$OUT/violations.json" --report "$OUT/report.txt" > /dev/null
check_rc=$?
case "$check_rc" in
  0|1) ;;
  2) herr "the checker found harness errors (see report.txt)" ;;
  *) herr "the checker failed (rc=$check_rc)" ;;
esac
tail -n 1 "$OUT/report.txt" 2>/dev/null

python3 -IS - "$OUT" "$scn" "$mode" "$setup_rc" "$entry_rc" "$control" "$check_rc" "$RULES" <<'EOF' || herr "cannot write summary.json"
import json, sys, collections, os
out, scn, mode, setup_rc, entry_rc, control, check_rc, rules = sys.argv[1:]
herr = [l.rstrip("\n") for l in open(out + "/harness-errors.txt") if l.strip()]
try:
    v = json.load(open(out + "/violations.json"))
except (OSError, ValueError):
    v = {"violations": [], "events": 0, "harness_errors": ["no violations.json"]}
herr += ["checker: " + e for e in v.get("harness_errors", [])]
counted = [r for r in v["violations"] if r["counted"]]
by = collections.Counter(r["rule"] for r in counted)
try:
    planted = json.load(open(out + "/planted.json"))
except (OSError, ValueError):
    planted = {"traps": [], "skipped": []}
try:
    strace_version = open(out + "/strace-version.txt").read().strip()
except OSError:
    strace_version = None
json.dump({"scenario": scn, "mode": mode, "rules": rules, "setup_rc": setup_rc, "entry_rc": entry_rc,
           "strace_version": strace_version,
           "control": control, "check_rc": int(check_rc), "events": v.get("events", 0),
           "distinct": len(counted), "by_rule": dict(by),
           "info": sum(1 for r in v["violations"] if not r["counted"]),
           "traps_planted": len(planted.get("traps", [])),
           "traps_skipped": len(planted.get("skipped", [])),
           "harness_errors": herr, "complete": not herr},
          open(out + "/summary.json", "w"), indent=1)
EOF
gzip -f "$OUT/trace.txt"
chmod -R go+rX "$OUT"
if [ -s "$HERR" ] || [ "$check_rc" -gt 1 ]; then exit 2; fi
exit 0
