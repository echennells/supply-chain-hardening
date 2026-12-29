# v3-02-sch-apply-root: sch apply --env-layer run directly as root from an
# untrusted working directory (/home/mallory) with hostile env traps in pass 2
# (root's own files go below its home, here HOME=/root, its passwd home too).
DESC="sch apply --env-layer as real root from /home/mallory (v3 default-deny)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
# Root reads /proc/self/gid_map and /proc/sys/kernel/overflowgid (decision
# 17): MEASURED in both modes on c54db4e (review EF2-4).
V3_ID_MAP=1
LAYOUT=user
TRAPS="dest-links home-links path path-interp pth names secrets merged-secrets env-vars"
RC_OK="0"
ENVTRAP_FOR=root
# The env trap sets every variable sch reads, GODEBUG and GOTRACEBACK among them, and a
# root sch refuses those two before anything else (PL2-3); otherwise, with SUDO_UID set, it
# says to run it as yourself. The sweep pass leaves all five out, so the rest reach it.
ENV_REFUSAL_RE='^sch apply: (run as yourself; sch asks sudo for the root part|refused: (GODEBUG|GOTRACEBACK) is set in its environment, .*; nothing was changed)$'
ENVTRAP_SWEEP_SKIP="SUDO_UID DOAS_USER PKEXEC_UID GODEBUG GOTRACEBACK"

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && as_root /usr/local/bin/sch apply --env-layer)
}

control_check() {
  control_expect "sch apply as root succeeded" test "$ENTRY_RC" = 0
  control_expect "root's ~/.npmrc created 0600" test "$(stat -c '%u:%a' /root/.npmrc)" = "0:600"
  control_expect "root's ~/.npmrc carries hardening" grep -q '^ignore-scripts=true$' /root/.npmrc
  control_expect "root's ~/.yarnrc.yml created" test -f /root/.yarnrc.yml
  control_expect "root's ~/.cargo/cooldown.toml created" test -f /root/.cargo/cooldown.toml
  control_expect "nothing written under /home/mallory" test ! -e /home/mallory/.npmrc
  control_expect "env layer created" test -f /etc/profile.d/supply-chain-hardening.sh
  control_expect "/etc/npmrc created" test -f /etc/npmrc
  control_expect "/etc/pip.conf created" test -f /etc/pip.conf
  control_expect "/etc/uv/uv.toml created" test -f /etc/uv/uv.toml
  control_expect "record.json created" test -f /var/lib/supply-chain-hardening/record.json
  control_info /root/.npmrc /root/.yarnrc.yml /etc/profile.d/supply-chain-hardening.sh /etc/npmrc /var/lib/supply-chain-hardening/record.json
}
