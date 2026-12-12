#!/bin/bash
# tests/env/in/grokbot.sh first|rebuilt: the shape of Grokbot's VM
# (reports/v3/environments.md). From that VM's probe output of 2026-12-05, as
# its agent printed it: an ordinary user with passwordless sudo; HOME is its
# passwd home, private (mode 710); each command is "bash -O extglob -c" (not a
# login shell) with ~/.local/bin first on PATH.
# Inferred by that agent from file times, not observed: a rebuild keeps only
# the home, restored with new file times, and nothing root wrote.
#
#   first:   root installs sch in /usr/local/bin; the user runs "sch apply".
#   rebuilt: a NEW container with the same home volume. Every file in the home
#            gets a new time. Nothing outside the home carried over.
. /in/common.sh
box() { setpriv --reuid 1000 --regid 1000 --init-groups env -i HOME=/home/dev USER=dev LOGNAME=dev \
  PATH=/home/dev/.local/bin:/usr/local/bin:/usr/bin:/bin ${BOX_ENV:-} /bin/bash -O extglob -c "$1"; }
# rows <verify --json output>: "STATUS protection | detail", one per row.
rows() { python3 -I -c 'import json,sys
for r in json.load(sys.stdin)["rows"]: print(r["status"], r["protection"], "|", r["detail"])' <<< "$1"; }
# corepack_pnpm <cache>: a pnpm in Corepack's cache, as `corepack install`
# leaves one (Corepack 0.36.0's own layout: v1/<name>/<version>/.corepack and
# lastKnownGood.json). The package is a stand-in, as no network is used: it
# says its version and answers `config get` from ~/.config/pnpm/rc.
corepack_pnpm() {
  local d=$1/v1/pnpm/10.34.6
  mkdir -p "$d/bin" &&
  printf '{"pnpm": "10.34.6"}\n' > "$1/lastKnownGood.json" &&
  printf '{"locator":{"name":"pnpm","reference":"10.34.6"},"bin":{"pnpm":"bin/pnpm.cjs"},"hash":"sha512.0"}' > "$d/.corepack" &&
  printf '{"name":"pnpm","version":"10.34.6","bin":{"pnpm":"bin/pnpm.cjs"}}\n' > "$d/package.json" &&
  cat > "$d/bin/pnpm.cjs" <<'JS'
const a = process.argv.slice(2), fs = require("fs"), os = require("os");
if (a[0] === "--version") { console.log("10.34.6"); process.exit(0); }
if (a[0] === "config" && a[1] === "get") {
  let rc = ""; try { rc = fs.readFileSync(os.homedir() + "/.config/pnpm/rc", "utf8"); } catch (e) {}
  const m = rc.split("\n").map(l => l.split("=")).find(kv => kv[0].trim() === a[2]);
  console.log(m ? m.slice(1).join("=").trim() : "undefined"); process.exit(0);
}
process.exit(1);
JS
  chown -R 1000:1000 "$1"
}
system_level() { [ -e /etc/npmrc ] && [ -e /etc/pip.conf ] && [ -e /etc/uv/uv.toml ]; }

case ${1:-} in
first)
  chown 1000:1000 /home/dev && chmod 710 /home/dev
  say "== the shape"
  expect_eq "the user" "1000:/home/dev" "$(getent passwd dev | cut -d: -f3,6)"
  expect "sudo without a password" box 'sudo -n true'
  say "== CONTROL: before sch runs, nothing is hardened"
  expect_eq "a project's install script" RAN "$(postinstall box)"
  expect "no system level" sh -c '[ ! -e /etc/npmrc ]'

  say "== the user's own files from before sch"
  # Grokbot (2026-12-11): a go/env holding only GOPROXY (decision 39), and
  # the cooldown.toml v2's action/harden.sh --home-only wrote (its header).
  install -d -o 1000 -g 1000 /home/dev/.config /home/dev/.config/go /home/dev/.cargo
  printf 'GOPROXY=https://goproxy.example.test,direct\n' > /home/dev/.config/go/env
  printf '# Managed by supply-chain-harden\n[cooldown]\nincompatible-publish-age = "deny"\nlockfile-baseline = "floor"\nfallback-accept = "auto"\n\n[registry]\nglobal-min-publish-age = "48 hours"\n' > /home/dev/.cargo/cooldown.toml
  chown 1000:1000 /home/dev/.config/go/env /home/dev/.cargo/cooldown.toml
  goenv_before=$(cat /home/dev/.config/go/env)

  say "== root installs sch; the user applies"
  install -o 0 -g 0 -m 0755 /in-bin/sch /usr/local/bin/sch
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  say "$out" | cut -c1-200
  expect_eq "sch apply exit status" 0 "$rc"
  say "== the outcome"
  expect_eq "npm ignore-scripts" true "$(box 'cd / && npm config get ignore-scripts' 2>/dev/null)"
  expect_eq "a project's install script" blocked "$(postinstall box)"
  expect "pip reports only-binary" box 'pip config list 2>/dev/null | grep -q only-binary'
  expect "the system level is written" system_level
  expect_eq "~/.npmrc: owner and mode" "1000:600" "$(stat -c %u:%a /home/dev/.npmrc)"
  expect "v2's cooldown.toml is recognised and replaced, not refused" has_line "^replaced +write_file +/home/dev/.cargo/cooldown.toml" "$out"
  expect "the go/env is merged, not refused" has_line "^(merged|replaced|changed|updated) +write_file +/home/dev/.config/go/env|^[a-z]+ +write_file +/home/dev/.config/go/env .*kept the keys it sets" "$out"
  expect "the person's GOPROXY is kept, first, as it was" sh -c '[ "$(head -1 /home/dev/.config/go/env)" = "$1" ]' sh "$goenv_before"
  expect "sch's keys are added" sh -c 'grep -q "^GOSUMDB=sum.golang.org$" /home/dev/.config/go/env && grep -q "^GOTOOLCHAIN=local$" /home/dev/.config/go/env && [ "$(grep -c "^GOPROXY=" /home/dev/.config/go/env)" = 1 ]'

  say "== Corepack's pnpm, its cache not in the default place (Grokbot, 2026-12-11)"
  corepack enable --install-directory /usr/local/bin pnpm
  expect_eq "pnpm is Corepack's shim" /usr/lib/node_modules/corepack/dist/pnpm.js "$(readlink -f /usr/local/bin/pnpm)"
  corepack_pnpm /home/dev/.local/share/corepack
  install -d -o 1000 -g 1000 /home/dev/empty-corepack
  expect_eq "the user's pnpm runs from that cache" 10.34.6 "$(BOX_ENV=COREPACK_HOME=/home/dev/.local/share/corepack box 'cd / && pnpm --version' 2>/dev/null)"
  out=$(BOX_ENV=COREPACK_HOME=/home/dev/.local/share/corepack box 'cd / && sch verify --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
  say "$rs" | grep pnpm | cut -c1-220
  expect "sch verify reads pnpm through the user's cache: its rows are checked" has_line "^OK pnpm lifecycle scripts blocked " "$rs"
  expect "no pnpm row says it could not be checked or gave no version" no_line "^[A-Z/]+ pnpm .*(could not be checked|returned no version)" "$rs"
  out=$(BOX_ENV=XDG_CACHE_HOME=/home/dev/.local/share/xc box 'mkdir -p ~/.local/share/xc/node && ln -sfn ~/.local/share/corepack ~/.local/share/xc/node/corepack && cd / && sch verify --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
  expect "the same through XDG_CACHE_HOME" has_line "^OK pnpm lifecycle scripts blocked " "$rs"
  touch /tmp/before-verify
  out=$(BOX_ENV=COREPACK_HOME=/home/dev/empty-corepack box 'cd / && sch verify --json --fail-on=never' 2>/dev/null); rs=$(rows "$out")
  say "$rs" | grep pnpm | cut -c1-260
  expect "CONTROL: an empty cache: the row is a GAP that says why and what to run (decision 41)" \
    has_line "^GAP pnpm lifecycle scripts blocked \| /usr/local/bin/pnpm is a Corepack shim and gave no version, so sch cannot confirm this: .*no pnpm it could run in its cache /home/dev/empty-corepack.*downloads nothing.*run \`pnpm --version\` once with the network on" "$rs"
  expect "CONTROL: and no row says it could not be checked (round 1's WEAK)" no_line "could not be checked" "$rs"
  expect "CONTROL: nothing was downloaded into it" sh -c '[ -z "$(ls -A /home/dev/empty-corepack)" ]'
  say "== a second run changes nothing"
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  expect_eq "exit status" 0 "$rc"
  expect "it says so" has_line "already up to date" "$out"
  ;;
rebuilt)
  find /home/dev -exec touch {} +
  say "== after the rebuild, before anything is run"
  expect "nothing root wrote is left" sh -c '[ ! -e /etc/npmrc ] && [ ! -e /usr/local/bin/sch ] && [ ! -e /var/lib/supply-chain-hardening ]'
  expect_eq "npm ignore-scripts, from the user files that survived" true "$(box 'cd / && npm config get ignore-scripts' 2>/dev/null)"
  expect_eq "a project's install script" blocked "$(postinstall box)"

  say "== the user keeps a copy of sch under the home"
  box 'mkdir -p ~/.local/bin && cp /in-bin/sch ~/.local/bin/sch && chmod 755 ~/.local/bin/sch'
  out=$(box 'cd ~ && sch preflight' 2>&1); rc=$?
  say "$out" | grep -v '^unchanged' | cut -c1-200
  expect_eq "sch preflight exit status" 0 "$rc"
  expect "every user file is reported, and none as changed by its new time" all_unchanged "$(your_files "$out")"
  expect "preflight lists the missing system level" has_line "^would create .*/etc/npmrc" "$out"
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  say "$out" | grep -v '^unchanged' | cut -c1-200
  expect_eq "sch apply from the home copy: exit status" 1 "$rc"
  expect "it says how to give root a copy it can trust" has_line "sudo install -o root -g 0 -m 0755 ./sch /usr/local/bin/sch" "$out"
  expect "the system level is still missing" sh -c '[ ! -e /etc/npmrc ]'

  say "== the user installs sch as root, then applies"
  out=$(box 'sudo -n install -o root -g 0 -m 0755 ~/.local/bin/sch /usr/local/bin/sch && cd ~ && /usr/local/bin/sch apply' 2>&1); rc=$?
  expect_eq "exit status" 0 "$rc"
  expect "the system level is written again" system_level
  expect_eq "a project's install script" blocked "$(postinstall box)"

  say "== from then on plain \"sch apply\" works: the copy under the home hands sudo the installed one"
  expect_eq "which sch runs" /home/dev/.local/bin/sch "$(box 'command -v sch')"
  rm -f /etc/npmrc
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  expect_eq "exit status" 0 "$rc"
  expect "the system level is written again" system_level
  out=$(box 'cd ~ && sch apply' 2>&1); rc=$?
  expect_eq "again: exit status" 0 "$rc"
  expect "again: nothing changes" has_line "already up to date" "$out"
  ;;
*) say "usage: grokbot.sh first|rebuilt"; exit 2 ;;
esac
finish
