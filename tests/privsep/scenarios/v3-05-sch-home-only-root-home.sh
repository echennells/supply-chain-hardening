# v3-05-sch-home-only-root-home: sch apply --home-only run as root with
# HOME=/root, from an untrusted working directory and with mallory's
# directories first on PATH. Decision 16: root's own files go below $HOME,
# which root's trust rule accepts here; V3_HOME_ONLY=1 forbids any write
# outside /root/*. v3-03 is the same command with a home root cannot trust.
# Decision 38: --home-only as root reads tool versions, so root runs the
# tools that pass the root tool rule (V3_ROOT_TOOLS=1: each exec must pass
# R1's test with its interpreter, what runs is judged by R1-R5, and its
# writes by the product's allowlist); mallory's directories, first on PATH,
# fail the rule, so the probe does not look in them.
DESC="sch apply --home-only as root with HOME=/root, from /home/mallory (v3 default-deny)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
V3_HOME_ONLY=1
# Root reads /proc/self/gid_map and /proc/sys/kernel/overflowgid (decision
# 17): MEASURED on c54db4e in the traps run, not in the control (review EF2-4).
V3_ID_MAP=1
V3_ROOT_TOOLS=1
LAYOUT=user
TRAPS="dest-links home-links path path-interp pth names secrets env-vars"
RC_OK="0"
ENVTRAP_FOR=root
# The env trap sets every variable sch reads, GODEBUG and GOTRACEBACK among them, and a
# root sch refuses those two before anything else (PL2-3); otherwise, with SUDO_UID set, it
# says to run it as yourself. The sweep pass leaves all five out, so the rest reach it.
ENV_REFUSAL_RE='^sch apply: (run as yourself; sch asks sudo for the root part|refused: (GODEBUG|GOTRACEBACK) is set in its environment, .*; nothing was changed)$'
ENVTRAP_SWEEP_SKIP="SUDO_UID DOAS_USER PKEXEC_UID GODEBUG GOTRACEBACK"

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && as_root_home /root \
     /home/mallory/.local/bin:/home/mallory/.bun/bin:/home/mallory/.deno/bin \
     /usr/local/bin/sch apply --home-only)
}

control_check() {
  control_expect "sch apply --home-only succeeded" test "$ENTRY_RC" = 0
  control_expect "root's ~/.npmrc created 0600" test "$(stat -c '%u:%a' /root/.npmrc)" = "0:600"
  control_expect "root's ~/.npmrc carries hardening" grep -q '^ignore-scripts=true$' /root/.npmrc
  control_expect "root's ~/.yarnrc.yml created" test -f /root/.yarnrc.yml
  control_expect "nothing written under /home/mallory" test ! -e /home/mallory/.npmrc
  control_expect "env layer NOT created under --home-only" test ! -e /etc/profile.d/supply-chain-hardening.sh
  control_expect "/etc/npmrc NOT created under --home-only" test ! -e /etc/npmrc
  control_expect "record dir NOT created under --home-only" test ! -e /var/lib/supply-chain-hardening
  control_expect "decision 38: npm's version was read" grep -Eq '^note: npm publish-age gate: npm [0-9]+\.[0-9]+\.[0-9]+ does not' "$OUT/entry.log"
  control_expect "decision 38: no note that root runs no tool" sh -c '! grep -q "sch runs no tool as root" "$1"' sh "$OUT/entry.log"
  control_info /root/.npmrc /root/.yarnrc.yml
}
