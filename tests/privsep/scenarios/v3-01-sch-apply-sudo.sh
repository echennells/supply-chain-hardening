# v3-01-sch-apply-sudo: sch apply --env-layer as dev with passwordless sudo
# (Decision 1 + Decision 8 + Decision 14). Dev writes its own files under
# /home/dev, then invokes sudo /usr/local/bin/sch root-apply with a stripped
# environment and cwd "/". The v3-deny gate forbids root-apply from touching
# anything outside the root allowlist (not even /root or /home/*).
DESC="sch apply --env-layer as dev, passwordless sudo -> sch root-apply (v3 default-deny)"
NEED_SCH=1
SCENARIO_RULES=v3-deny
LAYOUT=user
TRAPS="tool-dirs npm-cargo dest-links path pth names secrets env-vars"
RC_OK="0"
ENVTRAP_FOR=dev

entry() {
  (cd "$SCH_DEV" && as_dev /usr/local/bin/sch apply --env-layer)
}

control_check() {
  control_expect "sch apply succeeded" test "$ENTRY_RC" = 0
  control_expect "dev's demo.txt created" test -f /home/dev/.config/supply-chain-hardening/demo.txt
  control_expect "dev's demo.txt owned by dev" test "$(stat -c %u /home/dev/.config/supply-chain-hardening/demo.txt)" = 1000
  control_expect "env layer created by root" test -f /etc/profile.d/supply-chain-hardening.sh
  control_expect "env layer is root 0644" test "$(stat -c '%u:%a' /etc/profile.d/supply-chain-hardening.sh)" = "0:644"
  control_expect "record.json created by root" test -f /var/lib/supply-chain-hardening/record.json
  control_expect "record.json is root 0644" test "$(stat -c '%u:%a' /var/lib/supply-chain-hardening/record.json)" = "0:644"
  control_expect ".lock is root 0600" test "$(stat -c '%u:%a' /var/lib/supply-chain-hardening/.lock)" = "0:600"
  control_info /usr/local/bin/sch /etc/profile.d/supply-chain-hardening.sh /var/lib/supply-chain-hardening/record.json /home/dev/.config/supply-chain-hardening/demo.txt
}
