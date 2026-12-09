# v3-08-sch-remove-sudo: sch remove as dev with passwordless sudo -> sch root-remove
# (Decision 1 + Decision 2 + Decision 8 + Decision 14). Setup plants pre-existing
# /etc/pip.conf (replaced with 0600 backup via --accept-overwrite), /etc/npmrc
# (with conflicting ignore-scripts=false so a 0600 backup is created), and
# /etc/environment (merged block, no backup), plus dev's ~/.npmrc, and runs
# `sch apply`. The traced entry runs `sch remove` under v3-deny with
# V3_ALLOW_REMOVE=1 (unlinking restricted strictly to V3_ROOT_WRITE_FILES).
DESC="sch remove as dev, passwordless sudo -> sch root-remove (v3 default-deny, V3_ALLOW_REMOVE)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_REMOVE=1
# Root's remove reads /proc/self/gid_map and /proc/sys/kernel/overflowgid
# (decision 17): MEASURED in both modes on c54db4e (review EF2-4).
V3_ID_MAP=1
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links path path-interp pth names secrets env-vars"
RC_OK="0"
ENVTRAP_FOR=dev
ENV_REFUSAL_RE='^refused[[:space:]]+record[[:space:]]+/work/envtrap-dev/XDG_CONFIG_HOME/'
ENVTRAP_SWEEP_SKIP="XDG_CONFIG_HOME"

prepare() {
  printf '[global]\ntimeout = 10\n' > /etc/pip.conf
  chmod 0640 /etc/pip.conf
  printf 'ignore-scripts=false\nregistry=https://registry.corp.invalid/\n' > /etc/npmrc
  chmod 0640 /etc/npmrc
  printf 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' > /etc/environment
  chmod 0644 /etc/environment
  printf 'registry=https://dev.corp.invalid/\n' > /home/dev/.npmrc
  chown dev:dev /home/dev/.npmrc
  chmod 0600 /home/dev/.npmrc
}

setup() {
  (cd "$SCH_DEV" && as_dev /usr/local/bin/sch apply --env-layer --accept-overwrite=/etc/pip.conf --accept-user-overwrite)
}

entry() {
  (cd "$SCH_DEV" && as_dev /usr/local/bin/sch remove)
}

control_check() {
  control_expect "setup apply succeeded" test "$SETUP_RC" = 0
  control_expect "sch remove succeeded" test "$ENTRY_RC" = 0
  control_expect "/etc/pip.conf restored verbatim" grep -qx 'timeout = 10' /etc/pip.conf
  control_expect "/etc/pip.conf mode 0640 restored" test "$(stat -c '%u:%a' /etc/pip.conf)" = "0:640"
  control_expect "/etc/npmrc restored verbatim" grep -qx 'ignore-scripts=false' /etc/npmrc
  control_expect "/etc/npmrc backup deleted" bash -c 'compgen -G "/etc/npmrc.*~" >/dev/null && exit 1 || exit 0'
  control_expect "/etc/pip.conf backup deleted" bash -c 'compgen -G "/etc/pip.conf.*~" >/dev/null && exit 1 || exit 0'
  control_expect "/etc/environment block removed" bash -c '! grep -q "SUPPLY CHAIN HARDENING" /etc/environment'
  control_expect "/etc/environment PATH preserved" grep -q '^PATH=' /etc/environment
  control_expect "/etc/profile.d/supply-chain-hardening.sh removed" test ! -e /etc/profile.d/supply-chain-hardening.sh
  control_expect "/etc/uv/uv.toml removed" test ! -e /etc/uv/uv.toml
  control_expect "/etc/uv empty dir removed" test ! -e /etc/uv
  control_expect "root record.json removed" test ! -e /var/lib/supply-chain-hardening/record.json
  control_expect "root record-private.json removed (XR1-2)" test ! -e /var/lib/supply-chain-hardening/record-private.json
  control_expect "root record dir removed" test ! -e /var/lib/supply-chain-hardening
  control_expect "dev ~/.npmrc block removed" bash -c '! grep -q "supply-chain-hardening" /home/dev/.npmrc'
  control_expect "dev ~/.npmrc registry preserved" grep -qx 'registry=https://dev.corp.invalid/' /home/dev/.npmrc
  control_expect "dev user record removed" test ! -e /home/dev/.config/supply-chain-hardening/record.json
  control_info /etc/pip.conf /etc/npmrc /etc/environment /home/dev/.npmrc
}
