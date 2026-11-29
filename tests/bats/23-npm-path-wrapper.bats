#!/usr/bin/env bats
# Tests for the npm PATH wrapper (npm_path_wrapper: true).
#
# Background: shell aliases for npq only fire in interactive shells, leaving
# scripts, agents, package.json scripts, sudo, and CI without reputation or
# threat-intel coverage. The PATH wrapper sits at /usr/local/bin/npm and
# routes registry-touching subcommands (install/ci/update/audit/…) through
# Socket Firewall (non-interactive) or npq + sfw (interactive). Read-only
# and local subcommands (config/version/ls/run/help/…) bypass both — sfw's
# "no fetch attempts" banner corrupts captured stdout for `npm config get`,
# and npq would error on non-install subcommands. The test container builds
# with this feature on.

load setup

@test "npm wrapper deployed at /usr/local/bin/npm" {
  assert_file_exists /usr/local/bin/npm
}

@test "npm wrapper is executable" {
  [ -x /usr/local/bin/npm ]
}

@test "npm wrapper has recursion safety guard" {
  # Same pattern as the pip→uv wrapper: refuse to run if the embedded real
  # npm path is empty, non-executable, or points back at ourselves. Without
  # this guard, a missing-real-npm scenario would loop until killed.
  assert_file_contains /usr/local/bin/npm "refusing to recurse"
}

@test "npm wrapper has TTY detection logic" {
  # Routes interactive callers to npq's prompt-driven review, non-interactive
  # callers (scripts, agents, CI) to sfw alone.
  assert_file_contains /usr/local/bin/npm "[ -t 0 ]"
}

@test "npm wrapper embeds a real npm path that resolves to an executable" {
  embedded=$(grep -E "^REAL_NPM=" /usr/local/bin/npm | head -1 | sed "s/REAL_NPM=//; s/'//g")
  [ -n "$embedded" ]
  [ -x "$embedded" ]
  [ "$embedded" != "/usr/local/bin/npm" ]
}

@test "which npm resolves to the wrapper, not the underlying binary" {
  # PATH order must put /usr/local/bin before /usr/bin for the wrapper to
  # intercept. If this fails, npm calls bypass the wrapper entirely.
  result=$(command -v npm)
  [ "$result" = "/usr/local/bin/npm" ]
}

@test "npm wrapper routes calls end-to-end (npm --version works)" {
  # Behavioral check: if the wrapper, sfw, and real npm are all wired up
  # correctly, a simple `npm --version` produces a version string. If any
  # link in the chain is broken, this fails.
  run /usr/local/bin/npm --version
  [ "$status" -eq 0 ]
  [ -n "$output" ]
}

@test "npm wrapper does not strip .npmrc protections" {
  # End-to-end: with the wrapper interposing, malicious lifecycle scripts
  # are still blocked by .npmrc ignore-scripts=true. If the wrapper were
  # accidentally bypassing the user's config, this would fail.
  rm -f /tmp/marker-wrapper-postinstall
  cd /tmp && rm -rf wrapper-attack-test && mkdir wrapper-attack-test && cd wrapper-attack-test
  npm init -y >/dev/null 2>&1
  npm install /opt/test-fixtures/npm-postinstall-pkg 2>/dev/null || true
  [ ! -f /tmp/marker-postinstall ]
  rm -rf /tmp/wrapper-attack-test
}

@test "npm wrapper falls back gracefully when sfw is hidden" {
  # If sfw is somehow unavailable at runtime, the wrapper must warn and
  # pass through to real npm rather than break npm entirely. Locate sfw,
  # rename it temporarily, run wrapper, restore.
  sfw_path=$(command -v sfw 2>/dev/null) || skip "sfw not present"
  [ -x "$sfw_path" ] || skip "sfw at $sfw_path not executable"
  [ -w "$(dirname "$sfw_path")" ] || skip "needs write access to $(dirname "$sfw_path") to move sfw aside (the container suite runs as root)"

  mv "$sfw_path" "${sfw_path}.bats-hidden"
  run timeout 10 /usr/local/bin/npm --version
  mv "${sfw_path}.bats-hidden" "$sfw_path"

  # Must NOT hang/loop (timeout = 124) and must NOT exit 127 from the
  # recursion guard. Should exit 0 (pass-through to real npm).
  [ "$status" -eq 0 ]
  [ -n "$output" ]
}

@test "npm config get produces clean output (read-only subcommand bypasses wrapper chatter)" {
  # Regression catcher for the exact bug that drove the subcommand allowlist:
  # before the allowlist, sfw's "no fetch attempts" banner prepended to every
  # `npm config get` call, breaking direct string comparisons in 03-npm.bats
  # and elsewhere. If someone narrows the bypass list to exclude `config`,
  # `npm config get ignore-scripts` will return something like
  # "[supply-chain-hardening] ... true" instead of just "true" and this fails.
  result=$(npm config get ignore-scripts 2>/dev/null)
  [ "$result" = "true" ]
}

@test "npm --version output is only a version number" {
  # The bypass path must not prepend warnings/banners to stdout. Anything
  # other than a bare semver-shaped string breaks scripts and CI that parse
  # `npm --version`. Catches a regression where someone moves `--version`
  # routing through sfw or adds wrapper output before the exec.
  result=$(npm --version 2>/dev/null)
  echo "$result" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+'
}

@test "npm wrapper allowlist contains registry-fetching subcommands" {
  # Regression catcher: if someone narrows the allowlist, install/ci/update
  # would silently bypass sfw and lose threat-intel coverage. These four
  # subcommands MUST stay routed.
  assert_file_contains /usr/local/bin/npm "install"
  assert_file_contains /usr/local/bin/npm "ci"
  assert_file_contains /usr/local/bin/npm "update"
  assert_file_contains /usr/local/bin/npm "audit"
}

@test "npm install subcommand actually attempts to route through sfw" {
  # Behavioral check that the allowlist works in the OTHER direction: install
  # MUST go through sfw, not bypass to real npm. We verify by hiding sfw and
  # running an install — the wrapper's fallback path emits a "sfw not found"
  # warning. If the warning is absent, the install bypassed sfw entirely
  # (allowlist regression in the wrong direction).
  sfw_path=$(command -v sfw 2>/dev/null) || skip "sfw not present"
  [ -w "$(dirname "$sfw_path")" ] || skip "needs write access to $(dirname "$sfw_path") to move sfw aside (the container suite runs as root)"

  mv "$sfw_path" "${sfw_path}.bats-hidden"
  cd /tmp && rm -rf wrapper-route-test && mkdir wrapper-route-test && cd wrapper-route-test
  npm init -y >/dev/null 2>&1
  output=$(npm install /opt/test-fixtures/npm-postinstall-pkg 2>&1 || true)
  mv "${sfw_path}.bats-hidden" "$sfw_path"
  rm -rf /tmp/wrapper-route-test

  echo "$output" | grep -q "sfw not found"
}

@test "direct /usr/bin/npm call still blocks scripts (config-layer coverage)" {
  # When a caller bypasses the /usr/local/bin/npm wrapper by invoking
  # the underlying npm binary directly (via its absolute path, or via
  # PATH ordering that puts /usr/bin first), they skip sfw and the
  # npq alias — but ~/.npmrc, /etc/npmrc, and NPM_CONFIG_* env vars
  # still apply. The config-layer ignore-scripts protection MUST hold
  # even when the wrapper isn't in the path.
  #
  # This is what an AI agent's subprocess.run(['/usr/bin/npm', ...])
  # call looks like, or what a Dockerfile RUN that uses the npm path
  # baked into a base image looks like.
  real_npm=$(grep -E "^REAL_NPM=" /usr/local/bin/npm | head -1 | sed "s/REAL_NPM=//; s/'//g")
  [ -n "$real_npm" ] || skip "could not resolve REAL_NPM from wrapper"
  [ -x "$real_npm" ] || skip "REAL_NPM at $real_npm is not executable"
  [ "$real_npm" != "/usr/local/bin/npm" ]  # would be a recursion bug

  rm -f /tmp/postinstall-marker
  cd /tmp && rm -rf direct-npm-test && mkdir direct-npm-test && cd direct-npm-test
  "$real_npm" init -y >/dev/null 2>&1
  "$real_npm" install /opt/test-fixtures/npm-postinstall-pkg 2>/dev/null || true

  # Wrapper layer is gone, but config layer still catches it.
  [ ! -f /tmp/postinstall-marker ]

  rm -rf /tmp/direct-npm-test
  rm -f /tmp/postinstall-marker
}

@test "LIMIT: PATH-prepended user shim CAN bypass the npm wrapper (documented)" {
  # A non-root user who prepends a directory to PATH containing their
  # own `npm` script can shadow /usr/local/bin/npm. This is a real
  # limitation, not a bug — the role can't prevent users from
  # modifying their own PATH. Documented in README; this test pins
  # the behavior so a future "fix" attempt doesn't break the OTHER
  # use case (legitimate per-user npm wrappers).
  #
  # Setup: create a fake npm in a temp dir; prepend it to PATH;
  # verify `which npm` resolves to it (i.e., the bypass succeeds).
  shim_dir=$(mktemp -d)
  cat > "$shim_dir/npm" <<'EOF'
#!/bin/sh
echo "SHIMMED_NPM_RAN"
exit 42
EOF
  chmod +x "$shim_dir/npm"

  # PATH-prepend the shim dir; `which npm` should find OUR fake first.
  resolved=$(PATH="$shim_dir:$PATH" command -v npm)
  rm -rf "$shim_dir"

  [ "$resolved" = "$shim_dir/npm" ]
}

@test "npm wrapper survives self-upgrade (npm install -g npm)" {
  # The role-deployed wrapper at /usr/local/bin/npm is a shell script
  # owned by root. `npm install -g npm` updates the npm package in
  # node's global prefix (usually /usr/lib/node_modules/npm via the
  # nodesource installer) and refreshes symlinks under that prefix's
  # bin directory — typically /usr/bin, NOT /usr/local/bin. The
  # wrapper's location at /usr/local/bin/npm is upstream of npm's
  # symlink scope, so it should survive. But the protection depends
  # on PATH order AND on /usr/local not being npm's prefix. This test
  # locks that invariant: if a future Node distribution changes the
  # global prefix to /usr/local (or someone reconfigures npm), the
  # wrapper would be silently clobbered on the next `npm i -g npm`.
  #
  # Captures the wrapper's content hash before and after a self-upgrade
  # attempt. Hash MUST match — otherwise the wrapper has been replaced
  # by the upgraded npm's own bin entry, and our hardening surface is
  # silently gone.
  before=$(md5sum /usr/local/bin/npm | awk '{print $1}')

  # Use a non-destructive form: ask npm to recompute the dependency
  # tree but don't actually upgrade itself globally. Two reasons:
  #   1. Actually upgrading npm in the test container risks contaminating
  #      every test that runs after this one.
  #   2. We can prove the invariant (npm's self-modify path doesn't
  #      touch /usr/local/bin) without actually moving npm. If `npm i
  #      -g npm --dry-run` reports that /usr/local/bin/npm is in its
  #      modification scope, that's the bug we want to catch.
  output=$(npm install -g npm --dry-run 2>&1 || true)

  after=$(md5sum /usr/local/bin/npm | awk '{print $1}')

  [ "$before" = "$after" ]

  # Belt-and-suspenders: if npm's dry-run output mentions /usr/local/bin/npm
  # as a target, that's a future risk even if the file wasn't actually
  # touched on this run.
  if echo "$output" | grep -q "/usr/local/bin/npm"; then
    echo "WARNING: npm's self-upgrade scope includes /usr/local/bin/npm — wrapper may not survive a real upgrade" >&2
    echo "$output" | grep "/usr/local/bin/npm" >&2
    return 1
  fi
}

@test "an npm in /usr/local over the distro's /usr/bin/npm: every apply judges it and keeps the wrapper on it" {
  # Where npm's prefix is /usr/local (RHEL's stock /etc/npmrc sets it; SLES),
  # `npm install -g npm@latest` leaves the npm people run as a symlink at
  # /usr/local/bin/npm, over the distro's older /usr/bin/npm. The role used to
  # judge /usr/bin/npm, and its second apply re-pointed the wrapper there
  # (MEASURED: RHEL 9.9, RHEL 10.3, SLES 16; npm 12.2.3 -> 10.9.9, age gate gone).
  # The stub stands in for that npm and passes every call to the real one, so
  # nothing else here changes.
  [ -x /usr/bin/npm ] || skip "needs an npm at /usr/bin/npm"
  local w=/usr/local/bin/npm save="$BATS_TEST_TMPDIR/npm-wrapper" fail="" i real
  local top=/usr/local/lib/node_modules/sch-npm-latest-stub cli=/usr/local/lib/node_modules/sch-npm-latest-stub/bin/npm-cli.js
  cp -p "$w" "$save"
  mkdir -p "$top/bin" && printf '#!/bin/sh\nexec /usr/bin/npm "$@"\n' > "$cli" && chmod 755 "$cli"
  ln -sfn ../lib/node_modules/sch-npm-latest-stub/bin/npm-cli.js "$w"
  cd "$ROLE_DIR"
  for i in 1 2 3; do
    run ansible-playbook site.yml --connection=local --limit localhost --tags npm -v
    [ "$status" -eq 0 ] || { fail="apply $i: rc=$status $(echo "$output" | grep -E '^fatal|ERROR!' | head -3)"; break; }
    real=$(sed -n "s/^REAL_NPM='\(.*\)'\$/\1/p" "$w")
    [ "$real" = "$cli" ] || { fail="apply $i: the wrapper runs '$real', not $cli"; break; }
    # Asked of the symlink before the first wrapper, of what the wrapper runs after; never of /usr/bin/npm.
    { echo "$output" | grep -qF "\"$cli\", \"--version\"" || echo "$output" | grep -qF "\"$w\", \"--version\""; } \
      && ! echo "$output" | grep -qF '"/usr/bin/npm", "--version"' \
      || { fail="apply $i: the npm version was asked of $(echo "$output" | grep -oE '"[^"]*npm[^"]*", "--version"' | head -1)"; break; }
    if [ "$i" -gt 1 ] && echo "$output" | awk '/^TASK \[/{t=$0} /^changed:/ && t ~ /Deploy npm PATH wrapper to \/usr\/local\/bin/{f=1} END{exit !f}'; then
      fail="apply $i: the wrapper changed again"; break
    fi
  done
  # Not through the link, if an apply failed before the wrapper replaced it.
  rm -f "$w"; cp -p "$save" "$w"; rm -rf "$top"
  [ -z "$fail" ] || { echo "$fail"; return 1; }
}

# ---- which npm root's wrapper runs, applied for real
#
# npmfix_save / npmfix_restore: the wrapper, /usr/local/lib/node_modules (moved aside, so
# a test starts from an empty one of root's), /usr/local/etc/npmrc and the copies of the
# global configs, put back exactly by teardown, whatever the test did.
npmfix_save() {
  NPMFIX="$BATS_TEST_TMPDIR/npmfix"
  mkdir -p "$NPMFIX"
  cp -p /usr/local/bin/npm "$NPMFIX/npm-wrapper"
  if [ -e /usr/local/lib/node_modules ] || [ -L /usr/local/lib/node_modules ]; then
    mv /usr/local/lib/node_modules "$NPMFIX/node_modules"
  fi
  mkdir -p /usr/local/lib/node_modules
  [ -d /usr/local/etc ] || touch "$NPMFIX/no-local-etc"
  if [ -e /usr/local/etc/npmrc ]; then cp -p /usr/local/etc/npmrc "$NPMFIX/local-etc-npmrc"; fi
  ls -d /usr/local/etc/npmrc.*~ /usr/etc/npmrc.*~ /etc/npmrc.*~ 2>/dev/null > "$NPMFIX/copies" || true
}
npmfix_restore() {
  local x
  rm -f /usr/local/bin/npm; cp -p "$NPMFIX/npm-wrapper" /usr/local/bin/npm
  if [ -e "$NPMFIX/usr-bin-npm" ] || [ -L "$NPMFIX/usr-bin-npm" ]; then rm -f /usr/bin/npm; mv "$NPMFIX/usr-bin-npm" /usr/bin/npm; fi
  rm -rf /usr/local/lib/node_modules /opt/sch-npm-test /home/sch-npm-test
  if [ -e "$NPMFIX/node_modules" ] || [ -L "$NPMFIX/node_modules" ]; then mv "$NPMFIX/node_modules" /usr/local/lib/node_modules; fi
  if [ -e "$NPMFIX/local-etc-npmrc" ]; then cp -p "$NPMFIX/local-etc-npmrc" /usr/local/etc/npmrc; else rm -f /usr/local/etc/npmrc; fi
  for x in $(ls -d /usr/local/etc/npmrc.*~ /usr/etc/npmrc.*~ /etc/npmrc.*~ 2>/dev/null); do
    grep -qxF -- "$x" "$NPMFIX/copies" || rm -f -- "$x"
  done
  if [ -e "$NPMFIX/no-local-etc" ]; then rmdir /usr/local/etc 2>/dev/null || true; fi
}
teardown() { [ -z "${NPMFIX:-}" ] || npmfix_restore; }

# npm_stub <file> <version> [globalconfig]: an npm of root's that says that version, names
# that global config (else the real npm's), and passes everything else to the real npm
npm_stub() {
  mkdir -p "$(dirname "$1")"
  if [ -n "${3:-}" ]; then
    printf '#!/bin/sh\ncase "$*" in --version) echo %s ;; "config get globalconfig") echo %s ;; *) exec /usr/bin/npm "$@" ;; esac\n' "$2" "$3" > "$1"
  else
    printf '#!/bin/sh\ncase "$*" in --version) echo %s ;; *) exec /usr/bin/npm "$@" ;; esac\n' "$2" > "$1"
  fi
  chmod 755 "$1"
}

# wrapper_on <REAL_NPM>: the image's wrapper, naming that npm
wrapper_on() {
  rm -f /usr/local/bin/npm
  sed "s|^REAL_NPM='.*'\$|REAL_NPM='$1'|" "$NPMFIX/npm-wrapper" > /usr/local/bin/npm
  chmod 755 /usr/local/bin/npm
}

apply_npm() { cd "$ROLE_DIR" && run ansible-playbook site.yml --connection=local --limit localhost --tags npm -v; }
real_npm() { sed -n "s/^REAL_NPM='\(.*\)'\$/\1/p" /usr/local/bin/npm; }
wrapper_changed() { echo "$output" | awk '/^TASK \[/{t=$0} /^changed:/ && t ~ /Deploy npm PATH wrapper to \/usr\/local\/bin/{f=1} END{exit !f}'; }

@test "a wrapper the earlier order left on the distro's npm is healed by one apply to a newer npm@latest in /usr/local, and stays so; not to an older one" {
  # Two applies of the order before 14331f1 left REAL_NPM='/usr/bin/npm' in the wrapper
  # at /usr/local/bin/npm, while the npm@latest whose link it had replaced sat in
  # /usr/local/lib/node_modules/npm (MEASURED: RHEL 9.9, RHEL 10.3, SLES 16,
  # 2026-11-28). That npm, when it is no older, is the one to run (ucf_wrapped_npm), and
  # its global config is the one it names: this stub says /usr/local/etc/npmrc, as an npm
  # with no builtin npmrc names {prefix}/etc/npmrc.
  [ -x /usr/bin/npm ] || skip "needs an npm at /usr/bin/npm"
  grep -q "^REAL_NPM='" /usr/local/bin/npm || skip "no npm wrapper in the image"
  npmfix_save
  local cli=/usr/local/lib/node_modules/npm/bin/npm-cli.js g=/usr/local/etc/npmrc i v maj
  v=$(cd / && /usr/bin/npm --version); maj=${v%%.*}
  npm_stub "$cli" "$((maj + 1)).0.0" "$g"
  wrapper_on /usr/bin/npm
  for i in 1 2; do
    apply_npm
    [ "$status" -eq 0 ] || { echo "apply $i: $(echo "$output" | grep -E '^fatal|ERROR!' | head -3)"; return 1; }
    [ "$(real_npm)" = "$cli" ] || { echo "apply $i: the wrapper runs '$(real_npm)', not $cli"; return 1; }
    echo "$output" | grep -qF "\"$cli\", \"--version\"" || { echo "apply $i: the npm version was not asked of $cli"; return 1; }
    if [ "$i" = 1 ]; then wrapper_changed || { echo "apply 1: the wrapper was not re-rendered"; return 1; }; fi
    if [ "$i" = 2 ] && wrapper_changed; then echo "apply 2: the wrapper changed again"; return 1; fi
    grep -q '^; >>> supply-chain-hardening: ' "$g" || { echo "apply $i: $g has no block"; return 1; }
    [ "$(bash "$ROLE_DIR/files/user-config.sh" path npm-global | head -1)" = "$g" ] || { echo "apply $i: the global config is not $g"; return 1; }
  done
  # an older npm in /usr/local (a leftover): the distro npm the wrapper names stays
  [ "$maj" -ge 1 ] || return 0
  npm_stub "$cli" "$((maj - 1)).0.0" "$g"
  wrapper_on /usr/bin/npm
  apply_npm
  [ "$status" -eq 0 ] || { echo "$output" | grep -E '^fatal|ERROR!' | head -3; return 1; }
  [ "$(real_npm)" != "$cli" ] && [ "$(real_npm)" -ef /usr/bin/npm ] || { echo "older: the wrapper runs '$(real_npm)'"; return 1; }
}

@test "a wrapper on any npm but the distro's keeps it, on every apply, whatever npm is in /usr/local" {
  # Found in review: with /usr/local/bin/npm an /opt npm 24 and a leftover npm 6.14.18 in
  # /usr/local/lib/node_modules/npm, the second apply moved the wrapper to npm 6. This
  # stub /opt npm passes everything to the real one; the one in /usr/local is newer.
  [ -x /usr/bin/npm ] || skip "needs an npm at /usr/bin/npm"
  grep -q "^REAL_NPM='" /usr/local/bin/npm || skip "no npm wrapper in the image"
  npmfix_save
  local opt=/opt/sch-npm-test/bin/npm cli=/usr/local/lib/node_modules/npm/bin/npm-cli.js i v maj
  v=$(cd / && /usr/bin/npm --version); maj=${v%%.*}
  npm_stub "$opt" "$v"
  npm_stub "$cli" "$((maj + 1)).0.0"
  wrapper_on "$opt"
  for i in 1 2; do
    apply_npm
    [ "$status" -eq 0 ] || { echo "apply $i: $(echo "$output" | grep -E '^fatal|ERROR!' | head -3)"; return 1; }
    [ "$(real_npm)" = "$opt" ] || { echo "apply $i: the wrapper runs '$(real_npm)', not $opt"; return 1; }
    echo "$output" | grep -qF "\"$opt\", \"--version\"" || { echo "apply $i: the npm version was not asked of $opt"; return 1; }
    if [ "$i" = 2 ] && wrapper_changed; then echo "apply 2: the wrapper changed"; return 1; fi
  done
}

@test "root's wrapper is put on no npm another account can change: a 0777 file, an account's node_modules, a package linked into a home; each is named" {
  # Root runs what the wrapper names: every account's npm, `sudo npm`, and this play's
  # `npm prefix -g`. Found in review: with /usr/local/lib/node_modules an account's own
  # (the common `chown -R $USER /usr/local/lib/node_modules`), or the npm package an `npm
  # link` into a home, the root-owned wrapper named a file that account could replace.
  # The first apply over an /usr/local/bin/npm that links to such an npm writes no wrapper
  # (another npm in its place would swap the npm people run) and says which and why.
  [ -x /usr/bin/npm ] || skip "needs an npm at /usr/bin/npm"
  grep -q "^REAL_NPM='" /usr/local/bin/npm || skip "no npm wrapper in the image"
  npmfix_save
  local cli=/usr/local/lib/node_modules/npm/bin/npm-cli.js nm=/usr/local/lib/node_modules x v why
  v=$(cd / && /usr/bin/npm --version)
  for x in control mode owner link; do
    rm -f /usr/local/bin/npm; rm -rf "$nm/npm" /home/sch-npm-test; chown 0:0 "$nm"; chmod 755 "$nm"
    case "$x" in
      control|mode|owner) npm_stub "$cli" "$v" ;;
      link) npm_stub /home/sch-npm-test/npm/bin/npm-cli.js "$v"; chown -R nobody /home/sch-npm-test; ln -s /home/sch-npm-test/npm "$nm/npm" ;;
    esac
    case "$x" in
      mode)  chmod 777 "$cli"; why="is a file other accounts can write to" ;;
      owner) chown -R nobody "$nm"; why="is in $nm, which is not root's" ;;
      link)  why="is in /home/sch-npm-test, which is not root's" ;;
    esac
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
    apply_npm
    [ "$status" -eq 0 ] || { echo "$x: $(echo "$output" | grep -E '^fatal|ERROR!' | head -3)"; return 1; }
    if [ "$x" = control ]; then
      # CONTROL: root's own, wrapped, as the file the link resolves to
      [ "$(real_npm)" = "$cli" ] || { echo "control: the wrapper runs '$(real_npm)'"; return 1; }
      ! echo "$output" | grep -q 'npm PATH wrapper — not deployed: ' || { echo "control: refused"; return 1; }
      continue
    fi
    [ -L /usr/local/bin/npm ] || { echo "$x: a wrapper was written"; return 1; }
    echo "$output" | grep -qF "npm PATH wrapper — not deployed: root runs the npm the wrapper names" || { echo "$x: no record"; return 1; }
    echo "$output" | grep -qF "no npm found is one root may run: /usr/local/bin/npm: $why" || { echo "$x: not named: $(echo "$output" | grep -F 'npm PATH wrapper —')"; return 1; }
  done
}

@test "a wrapper an earlier version left on an npm another account owns is rendered again to refuse it: root gets 126, and the play never runs it" {
  # Found in review: the npm the wrapper names was judged only when one was written, so a
  # wrapper left on an account's npm kept running it for root (EVIL RAN uid=0), and the
  # play's root checks looked at the wrapper, passed, and ran it too. With no npm root may
  # run anywhere (the distro's moved aside here), the wrapper is rendered again on the npm
  # it names, and the template refuses it at run time.
  [ -x /usr/bin/npm ] || skip "needs an npm at /usr/bin/npm"
  grep -q "^REAL_NPM='" /usr/local/bin/npm || skip "no npm wrapper in the image"
  npmfix_save
  local evil=/home/sch-npm-test/evil/npm mark="$BATS_TEST_TMPDIR/evil-ran"
  mkdir -p "$(dirname "$evil")"
  printf '#!/bin/sh\ntouch %s\necho 99.0.0\n' "$mark" > "$evil"
  chmod 755 "$evil"; chown -R nobody /home/sch-npm-test
  mv /usr/bin/npm "$NPMFIX/usr-bin-npm"
  # the wrapper as an earlier version wrote it: no run-time check, on the account's npm
  sed -e '/^# WHO MAY CHOOSE WHAT RUNS/,/^fi$/d' -e "s|^REAL_NPM='.*'\$|REAL_NPM='$evil'|" "$NPMFIX/npm-wrapper" > /usr/local/bin/npm
  chmod 755 /usr/local/bin/npm
  ! grep -q sch_npm_trusted /usr/local/bin/npm || { echo "the old wrapper still checks"; return 1; }
  apply_npm
  [ "$status" -eq 0 ] || { echo "$output" | grep -E '^fatal|ERROR!' | head -3; return 1; }
  [ ! -e "$mark" ] || { echo "the play ran the account's npm"; return 1; }
  grep -q sch_npm_trusted /usr/local/bin/npm || { echo "not rendered again"; return 1; }
  [ "$(real_npm)" = "$evil" ]
  echo "$output" | grep -qF "npm PATH wrapper — rendered again to refuse to run its npm" || { echo "no record"; return 1; }
  echo "$output" | grep -qF "Reinstall npm as root (or remove it), then re-apply."
  # root running it: refused, and the account's npm never runs
  run /usr/local/bin/npm --version
  [ "$status" -eq 126 ] && [ ! -e "$mark" ] || { echo "$status $output"; return 1; }
  [[ "$output" == *"refusing to run $evil as root"* ]]
}
