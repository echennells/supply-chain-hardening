# v3-06-sch-home-only-root-group-writable: sch apply --home-only run as root
# with HOME=/root, where /root is root's and writable by its group (root:root
# 0770). Root's trust rule refuses a group-writable directory. Decision 17's
# one exception (a group outside the id map of the user namespace) is asked
# for and does not hold, because the group has a number: root reads its own
# gid map and, where the harness itself runs in a user namespace (rootless
# podman), the kernel's overflow gid, and makes no other new call. The record
# check refuses the run with no writes (V3_NO_WRITES=1). V3_HOME_REFUSED=1 keeps
# root from looking below the home, with one limit here: the names under /root
# that the gate lets root's system half read in every scenario
# (/root/.yarnrc.yml, /root/.config, /root/.cargo and the rest of that list)
# stay readable. v3-03, whose home is not /root, has no such names.
DESC="sch apply --home-only as root with a group-writable /root: refused, zero writes (v3 default-deny)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
V3_HOME_REFUSED=1
V3_NO_WRITES=1
# Decision 17's first two questions (above): MEASURED in both modes on
# c54db4e (review EF2-4).
V3_ID_MAP=1
LAYOUT=user
TRAPS="dest-links home-links path path-interp pth names secrets env-vars"
RC_OK="1"
ENVTRAP_FOR=root
# The env trap sets every variable sch reads, GODEBUG and GOTRACEBACK among them, and a
# root sch refuses those two before anything else (PL2-3); otherwise, with SUDO_UID set, it
# says to run it as yourself. The sweep pass leaves all five out, so the rest reach it.
ENV_REFUSAL_RE='^sch apply: (run as yourself; sch asks sudo for the root part|refused: (GODEBUG|GOTRACEBACK) is set in its environment, .*; nothing was changed)$'
ENVTRAP_SWEEP_SKIP="SUDO_UID DOAS_USER PKEXEC_UID GODEBUG GOTRACEBACK"

prepare() { give_mallory_tools && chmod 0770 /root; }

entry() {
  (cd /home/mallory && as_root_home /root \
     /home/mallory/.local/bin:/home/mallory/.bun/bin:/home/mallory/.deno/bin \
     /usr/local/bin/sch apply --home-only)
}

control_check() {
  control_expect "sch apply --home-only refused (exit 1)" test "$ENTRY_RC" = 1
  control_expect "the refusal names the home and the group write bit" \
    grep -Eq '^refused[[:space:]]+record[[:space:]]+/root/[.]config/supply-chain-hardening/record[.]json: /root: writable by group' "$OUT/entry.log"
  control_expect "/root is as it was: root:root 0770" test "$(stat -c '%u:%g:%a' /root)" = "0:0:770"
  control_expect "nothing written under /root: no .npmrc" test ! -e /root/.npmrc
  control_expect "no /root/.yarnrc.yml" test ! -e /root/.yarnrc.yml
  control_expect "env layer NOT created" test ! -e /etc/profile.d/supply-chain-hardening.sh
  control_expect "/etc/npmrc NOT created" test ! -e /etc/npmrc
  control_expect "record dir NOT created" test ! -e /var/lib/supply-chain-hardening
}
