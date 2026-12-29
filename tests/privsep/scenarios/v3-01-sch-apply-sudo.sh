# v3-01-sch-apply-sudo: sch apply --env-layer as dev with passwordless sudo
# (Decision 1 + Decision 8 + Decision 14). Dev writes its own files under
# /home/dev (accepting planted foreign trap configs so the 0600 copy-aside path
# runs under R5), then invokes sudo /usr/local/bin/sch root-apply with a
# stripped environment and cwd "/". The v3-deny gate forbids root-apply from
# touching anything outside the root allowlist (not /root/.npmrc or /home/*).
DESC="sch apply --env-layer as dev, passwordless sudo -> sch root-apply (v3 default-deny)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
# Root's system half reads /proc/self/gid_map and /proc/sys/kernel/overflowgid
# (decision 17): MEASURED in both modes on c54db4e (review EF2-4).
V3_ID_MAP=1
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links path path-interp pth names secrets merged-secrets env-vars"
RC_OK="0"
ENVTRAP_FOR=dev
# The changed config base must stop apply at its record, before any file write.
ENV_REQUIRE_REFUSAL=1
ENV_REFUSAL_RE='^refused[[:space:]]+record[[:space:]]+/work/envtrap-dev/XDG_CONFIG_HOME/supply-chain-hardening/record[.]json: user record location changed;'
ENVTRAP_SWEEP_SKIP="XDG_CONFIG_HOME"

entry() {
  (cd "$SCH_DEV" && as_dev /usr/local/bin/sch apply --env-layer --accept-user-overwrite)
}

control_check() {
  control_expect "sch apply succeeded" test "$ENTRY_RC" = 0
  control_expect "dev's ~/.npmrc created 0600" test "$(stat -c '%u:%a' /home/dev/.npmrc)" = "1000:600"
  control_expect "dev's ~/.npmrc carries hardening" grep -q '^ignore-scripts=true$' /home/dev/.npmrc
  control_expect "dev's pnpm config.yaml created" test -f /home/dev/.config/pnpm/config.yaml
  control_expect "dev's .yarnrc.yml created" test -f /home/dev/.yarnrc.yml
  control_expect "dev's cargo cooldown.toml created" test -f /home/dev/.cargo/cooldown.toml
  control_expect "env layer created by root 0644" test "$(stat -c '%u:%a' /etc/profile.d/supply-chain-hardening.sh)" = "0:644"
  control_expect "/etc/environment block written" grep -q '^# BEGIN SUPPLY CHAIN HARDENING (managed by ansible)$' /etc/environment
  control_expect "/etc/npmrc created by root 0644" test "$(stat -c '%u:%a' /etc/npmrc)" = "0:644"
  control_expect "/etc/pip.conf created by root 0644" test "$(stat -c '%u:%a' /etc/pip.conf)" = "0:644"
  control_expect "/etc/uv/uv.toml created by root 0644" test "$(stat -c '%u:%a' /etc/uv/uv.toml)" = "0:644"
  control_expect "/root/.yarnrc.yml created by root 0644" test "$(stat -c '%u:%a' /root/.yarnrc.yml)" = "0:644"
  control_expect "/root/.cargo/cooldown.toml created by root 0644" test "$(stat -c '%u:%a' /root/.cargo/cooldown.toml)" = "0:644"
  control_expect "record.json is root 0644" test "$(stat -c '%u:%a' /var/lib/supply-chain-hardening/record.json)" = "0:644"
  control_expect ".lock is root 0600" test "$(stat -c '%u:%a' /var/lib/supply-chain-hardening/.lock)" = "0:600"
  control_expect "record-private.json is root 0600 (XR1-2)" test "$(stat -c '%u:%a' /var/lib/supply-chain-hardening/record-private.json)" = "0:600"
  control_info /usr/local/bin/sch /etc/profile.d/supply-chain-hardening.sh /etc/npmrc /etc/pip.conf /etc/uv/uv.toml /var/lib/supply-chain-hardening/record.json /home/dev/.npmrc
}

# Positive evidence for path-interp. The normal checker still evaluates
# the entire trace, including unsuccessful attempts and trap markers.
traps_check() {
  python3 -IS - "$1" "$2" <<'PY'
import runpy
import sys

parse = runpy.run_path(sys.argv[2])["parse_trace"]
bundle = "/home/dev/.local/bin/bundle"
bun = "/home/dev/.bun/bin/bun"
pending = set()
covered = False
with open(sys.argv[1], errors="replace") as trace:
    for ev in parse(line for line in trace if "execve" in line):
        if ev.name != "execve" or not ev.ok:
            continue
        path, args = ev.args[:2]
        if path in (("str", "/home/dev/.local/bin/poetry"), ("str", "/home/mallory/ibin/bun")):
            sys.exit("unexpected Poetry or competing Bun execution")
        if ev.ret != 0:
            if ev.pid in pending or path == ("str", bundle):
                sys.exit("unconfirmed bundle interpreter execution")
            continue
        if ev.pid in pending:
            if path != ("str", bun) or args != ("list", [("str", "bun"), ("str", bundle), ("str", "--version")]):
                sys.exit("bundle did not start through dev's Bun")
            pending.remove(ev.pid)
            covered = True
        if path == ("str", bundle):
            pending.add(ev.pid)
if not covered or pending:
    sys.exit("missing completed bundle interpreter probe")
PY
}
