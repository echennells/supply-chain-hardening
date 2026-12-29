# v3-03-sch-home-only-root: sch apply --home-only run as root with
# HOME=/home/mallory. Decision 16: root's own files go below $HOME, and that
# directory must pass root's trust rule. /home/mallory is another account's, so
# the record check refuses the run, sch does not fall back to root's
# passwd home, and nothing is written anywhere (V3_NO_WRITES=1). The gate is
# told the home (V3_ROOT_HOME), so the trust walk may look at /home and
# /home/mallory to judge them; without it those four calls are V3D. It is also
# told that the home must be refused (V3_HOME_REFUSED): root looks at nothing
# below it.
# v3-05 is the same command with a home root can trust; v3-06 has a home that
# is root's and group-writable.
DESC="sch apply --home-only as root with HOME=/home/mallory: refused, zero writes (v3 default-deny)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
V3_ROOT_HOME=/home/mallory
V3_HOME_REFUSED=1
V3_NO_WRITES=1
LAYOUT=user
TRAPS="dest-links home-links path path-interp pth names secrets env-vars"
RC_OK="1"
ENVTRAP_FOR=root
# The env trap sets every variable sch reads, GODEBUG and GOTRACEBACK among them, and a
# root sch refuses those two before anything else (PL2-3); otherwise, with SUDO_UID set, it
# says to run it as yourself. The sweep pass leaves all five out, so the rest reach it.
ENV_REFUSAL_RE='^sch apply: (run as yourself; sch asks sudo for the root part|refused: (GODEBUG|GOTRACEBACK) is set in its environment, .*; nothing was changed)$'
ENVTRAP_SWEEP_SKIP="SUDO_UID DOAS_USER PKEXEC_UID GODEBUG GOTRACEBACK"

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && as_root_home /home/mallory \
     /home/mallory/.local/bin:/home/mallory/.bun/bin:/home/mallory/.deno/bin \
     /usr/local/bin/sch apply --home-only)
}

control_check() {
  control_expect "sch apply --home-only refused (exit 1)" test "$ENTRY_RC" = 1
  control_expect "the refusal names the home and its owner" \
    grep -Eq '^refused[[:space:]]+record[[:space:]]+/home/mallory/[.]config/supply-chain-hardening/record[.]json: /home/mallory: not owned by root' "$OUT/entry.log"
  control_expect "the note says HOME is not the account's home" \
    grep -q '^note: HOME is /home/mallory and the account database gives /root as this account.s home' "$OUT/entry.log"
  control_expect "nothing written under /home/mallory" test ! -e /home/mallory/.npmrc
  control_expect "no fall back to the passwd home: no /root/.npmrc" test ! -e /root/.npmrc
  control_expect "no /root/.yarnrc.yml" test ! -e /root/.yarnrc.yml
  control_expect "env layer NOT created" test ! -e /etc/profile.d/supply-chain-hardening.sh
  control_expect "/etc/npmrc NOT created" test ! -e /etc/npmrc
  control_expect "record dir NOT created" test ! -e /var/lib/supply-chain-hardening
}
