# v3-09-sch-verify-home-only-root: sch verify --home-only --json as root with
# HOME=/root, from mallory's directory and with mallory's directories first on
# PATH. Decision 38: root's own --home-only checks HOME as an ordinary user
# would and runs the tools that pass the root tool rule (V3_ROOT_TOOLS=1: each
# exec must pass R1's test with its interpreter; what runs is judged by R1-R5).
# Verify writes nothing (V3_NO_WRITES=1), its tools included. Mallory's bun,
# deno and composer come first on PATH and are not run: their rows are gaps
# that name who can change them and what to do (decision 41). v3-07 is sch
# verify as root without --home-only; v3-10 puts mallory's files on
# read-only binds.
DESC="sch verify --home-only as root with HOME=/root, from /home/mallory (v3 default-deny, zero writes)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
V3_ALLOW_ROOT_HOME=1
V3_NO_WRITES=1
V3_ID_MAP=1
V3_ROOT_TOOLS=1
LAYOUT=user
TRAPS="dest-links home-links path path-interp pth names secrets env-vars"
RC_OK="0 1"
ENVTRAP_FOR=root
ENV_REFUSAL_RE='^sch verify: --home-only checks the caller.s own HOME; run it as yourself, not under sudo$'
ENVTRAP_SWEEP_SKIP="SUDO_UID DOAS_USER PKEXEC_UID"

prepare() { give_mallory_tools; }

entry() {
  (cd /home/mallory && as_root_home /root \
     /home/mallory/.local/bin:/home/mallory/.bun/bin:/home/mallory/.deno/bin \
     /usr/local/bin/sch verify --home-only --json)
}

control_check() {
  control_expect "sch verify --home-only printed JSON with tools_seen" grep -q '"tools_seen"' "$OUT/entry.log"
  control_expect "it is not decision 1's zero-exec mode" sh -c '! grep -q "root zero-exec mode" "$1"' sh "$OUT/entry.log"
  control_expect "npm was run: its version is in a row" grep -Eq 'npm [0-9]+\.[0-9]+\.[0-9]+ does NOT implement min-release-age' "$OUT/entry.log"
  control_expect "mallory's bun was not run: its row says why" grep -q "/home/mallory/.bun/bin/bun was not run: sch can't confirm that only root can change /home/mallory: it is owned by uid 1001, not by root" "$OUT/entry.log"
  control_expect "and that row names its section of docs/v3/not-confirmed.md" grep -q '"explained_in": "docs/v3/not-confirmed.md#tool-changeable-by-another-account"' "$OUT/entry.log"
  control_expect "nothing written under /root" sh -c '[ "$(ls -A /root | tr "\n" " ")" = ".bashrc .config .profile " ] && [ -z "$(find /root/.config -newer /proc/1)" ]'
}
