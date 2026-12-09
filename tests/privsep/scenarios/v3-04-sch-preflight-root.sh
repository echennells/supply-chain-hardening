# v3-04-sch-preflight-root: sch preflight --env-layer as root from /home/mallory
# (V3_NO_WRITES=1 forbids ANY filesystem write, mkdir, chmod, chown, rename, or
# unlink anywhere on the host).
DESC="sch preflight --env-layer as root from /home/mallory (v3 default-deny, zero writes)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
V3_NO_WRITES=1
# Root reads /proc/self/gid_map and /proc/sys/kernel/overflowgid (decision
# 17): MEASURED in both modes on c54db4e (review EF2-4).
V3_ID_MAP=1
LAYOUT=user
TRAPS="dest-links home-links path path-interp pth names secrets env-vars"
RC_OK="0"
ENVTRAP_FOR=root

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && as_root /usr/local/bin/sch preflight --env-layer)
}

control_check() {
  control_expect "sch preflight succeeded" test "$ENTRY_RC" = 0
  control_expect "preflight printed user section" grep -q '^== your files' /results/entry.log
  control_expect "preflight printed root section" grep -q "^== root's files" /results/entry.log
  control_expect "preflight wrote no /root/.yarnrc.yml" test ! -e /root/.yarnrc.yml
  control_expect "preflight wrote no env layer" test ! -e /etc/profile.d/supply-chain-hardening.sh
  control_expect "preflight wrote no /etc/npmrc" test ! -e /etc/npmrc
  control_expect "preflight created no record dir" test ! -e /var/lib/supply-chain-hardening
}
