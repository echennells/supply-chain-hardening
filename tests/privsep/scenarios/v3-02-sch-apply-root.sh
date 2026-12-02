# v3-02-sch-apply-root: sch apply --env-layer run directly as root from an
# untrusted working directory (/home/mallory) with hostile env traps in pass 2
# (Decision 1: real root writes root's own files at /root, never $HOME).
DESC="sch apply --env-layer as real root from /home/mallory (v3 default-deny)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
LAYOUT=user
TRAPS="dest-links home-links path pth names secrets env-vars"
RC_OK="0"
ENVTRAP_FOR=root
ENV_REFUSAL_RE='^sch apply: run as yourself; sch asks sudo for the root part$'
ENVTRAP_SWEEP_SKIP="SUDO_UID DOAS_USER PKEXEC_UID"

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && as_root /usr/local/bin/sch apply --env-layer)
}

control_check() {
  control_expect "sch apply as root succeeded" test "$ENTRY_RC" = 0
  control_expect "root's demo.txt created under /root" test -f /root/.config/supply-chain-hardening/demo.txt
  control_expect "nothing written under /home/mallory" test ! -e /home/mallory/.config/supply-chain-hardening/demo.txt
  control_expect "env layer created" test -f /etc/profile.d/supply-chain-hardening.sh
  control_expect "record.json created" test -f /var/lib/supply-chain-hardening/record.json
  control_info /root/.config/supply-chain-hardening/demo.txt /etc/profile.d/supply-chain-hardening.sh /var/lib/supply-chain-hardening/record.json
}
