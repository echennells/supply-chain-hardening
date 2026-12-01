# 08-age-gate-refresh: the refresh service the role installs, run the way
# systemd runs it. The container has no systemd, so the unit's ExecStart lines
# are read from templates/age-gate-refresh.service.j2 and run here: a `+` line
# with full privileges (root), the others as User= (dev). Both get the unit's
# environment: systemd's PATH for system units, and User='s HOME/USER/LOGNAME
# (systemd.exec(5) sets those from User= for every line, `+` ones included).
DESC="age-gate refresh service (ExecStart lines of the unit, as systemd runs them)"
LAYOUT=user
TRAPS="npm-cargo dest-links pth secrets"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)
export PRIVSEP_OWN_LINKS=witness

setup() { role_apply; }

entry() {
  local line cmd r fail=0 ran=0
  while IFS= read -r line; do
    case "$line" in ExecStart=*) ;; *) continue ;; esac
    cmd=${line#ExecStart=}
    ran=$((ran + 1))
    if [ "${cmd#+}" != "$cmd" ]; then
      say "unit line as root: ${cmd#+}"
      env -i HOME=/home/dev USER=dev LOGNAME=dev SHELL=/bin/bash PATH="$SYSTEMD_PATH" LANG=C.UTF-8 ${cmd#+}
    else
      say "unit line as dev: $cmd"
      setpriv --reuid=dev --regid=dev --init-groups -- env -i HOME=/home/dev USER=dev LOGNAME=dev \
        SHELL=/bin/bash PATH="$SYSTEMD_PATH" LANG=C.UTF-8 $cmd
    fi
    r=$?
    say "rc=$r"
    [ "$r" -eq 0 ] || fail=$r
  done < "$SCH_ROOT/templates/age-gate-refresh.service.j2"
  [ "$ran" -gt 0 ] || return 99
  return "$fail"
}

control_check() {
  control_expect "setup apply succeeded" test "$SETUP_RC" = 0
  control_expect "the refresher is installed" test -x /usr/local/sbin/supply-chain-age-gate-refresh
  control_expect "every unit line exited 0" sh -c '! grep -q "^\[privsep\] rc=[1-9]" "$1"' sh "$OUT/entry.log"
  control_expect "the --sfw line ran" grep -q 'unit line as root: .*--sfw' "$OUT/entry.log"
}
