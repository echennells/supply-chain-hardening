#!/usr/bin/env bash
# Read-only posture dump for one fresh Latchkey runner.
#
# Every path exits 0. A non-zero step is what starts self-heal, and self-heal
# can apt-get a missing command or rewrite the step. This script must not do
# that: an absent tool is a finding, not a failure.
#
# Values whose names look like credentials are not printed. Config dumps go
# through the same redactor. This does not install anything.

set -u

redact() {
  awk '
    BEGIN { IGNORECASE = 1 }
    /(token|secret|password|passwd|_auth|authorization|credential|oauth|api[-_]?key|ghp_|github_pat_|lk_live_|glpat-|:\/\/[^[:space:]/]*:[^[:space:]@]+@)/ {
      print "REDACTED_LINE"
      next
    }
    { print }
  '
}

section() {
  printf '\n===== %s =====\n' "$1"
}

show_cmd() {
  local cmd="$1"
  local path magic

  if ! path=$(command -v "$cmd" 2>/dev/null); then
    printf '%s: ABSENT\n' "$cmd"
    return 0
  fi
  printf '%s: %s\n' "$cmd" "$path"
  type -a "$cmd" 2>&1 || true
  if [ -L "$path" ]; then
    printf 'resolved: %s\n' "$(readlink -f "$path" 2>/dev/null || readlink "$path")"
  fi
  if [ -f "$path" ]; then
    magic=$(head -c 2 "$path" 2>/dev/null || true)
    if [ "$magic" = "#!" ]; then
      echo "--- script head ---"
      head -n 40 "$path" | redact || true
    fi
  fi
}

dump_file() {
  local f="$1"
  if [ ! -e "$f" ]; then
    printf 'ABSENT %s\n' "$f"
    return 0
  fi
  if [ -d "$f" ]; then
    printf 'DIR %s\n' "$f"
    ls -la "$f" 2>&1 | head -n 40 || true
    return 0
  fi
  printf 'PRESENT %s mode=%s owner=%s bytes=%s\n' \
    "$f" \
    "$(stat -c '%a' "$f" 2>/dev/null || echo '?')" \
    "$(stat -c '%U:%G' "$f" 2>/dev/null || echo '?')" \
    "$(stat -c '%s' "$f" 2>/dev/null || echo '?')"
  redact <"$f" || true
}

run_lines() {
  echo "+ $*"
  "$@" 2>&1 | redact || true
}

selected() {
  # selected <heading> <cmd> [args...]  then keep lines matching $SELECT_RE
  local heading="$1"
  shift
  echo "+ $heading"
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "$1: ABSENT"
    return 0
  fi
  "$@" 2>&1 | grep -Ei "$SELECT_RE" | redact || true
}

section identity
echo "utc=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u)"
echo "pwd=$(pwd)"
uname -a 2>&1 || true
dump_file /etc/os-release
echo "--- id ---"
id 2>&1 || true
echo "--- sudo ---"
if sudo -n true 2>/dev/null; then
  echo "passwordless_sudo=yes"
else
  echo "passwordless_sudo=no"
fi
echo "--- docker socket ---"
if [ -S /var/run/docker.sock ]; then
  echo "PRESENT /var/run/docker.sock"
else
  echo "ABSENT /var/run/docker.sock"
fi
show_cmd docker

section image-markers
for f in \
  /opt/hostedtoolcache \
  /opt/runner \
  /home/runner \
  /imagegeneration \
  /etc/environment
do
  if [ -e "$f" ]; then
    echo "PRESENT $f"
  else
    echo "ABSENT $f"
  fi
done
echo "ImageVersion=${ImageVersion-UNSET}"
echo "ImageOS=${ImageOS-UNSET}"
echo "RUNNER_OS=${RUNNER_OS-UNSET}"
echo "RUNNER_ENVIRONMENT=${RUNNER_ENVIRONMENT-UNSET}"
echo "CI=${CI-UNSET}"

section latchkey-markers
dump_file /run/latchkey-self-heal
dump_file /run/latchkey
echo "--- processes ---"
ps -ef 2>/dev/null | grep -Ei 'latchkey|self-heal|sidecar' | grep -v grep || echo "no matching process"
echo "--- profile mentions ---"
for f in /etc/profile /etc/bash.bashrc /etc/environment "${HOME:-/tmp}/.bashrc" "${HOME:-/tmp}/.profile"; do
  if [ -f "$f" ] && grep -n -i latchkey "$f" >/dev/null 2>&1; then
    echo "MENTION $f"
    grep -n -i latchkey "$f" | redact || true
  else
    echo "no latchkey mention in $f"
  fi
done
if [ -d /etc/profile.d ]; then
  echo "--- /etc/profile.d ---"
  ls -la /etc/profile.d
  for f in /etc/profile.d/*; do
    [ -f "$f" ] || continue
    if grep -n -i -E 'latchkey|ignore-scripts|min-release-age|exclude-newer|only-binary|cooldown' "$f" >/dev/null 2>&1; then
      echo "MENTION $f"
      grep -n -i -E 'latchkey|ignore-scripts|min-release-age|exclude-newer|only-binary|cooldown' "$f" | redact || true
    fi
  done
fi

section environment
env | LC_ALL=C sort | while IFS= read -r line; do
  name=${line%%=*}
  value=${line#*=}
  case "$name" in
    GOPRIVATE|GONOPROXY|GONOSUMDB)
      printf '%s\n' "$line"
      continue
      ;;
  esac
  case "$name" in
    *TOKEN*|*SECRET*|*PASSWORD*|*PASSWD*|*CREDENTIAL*|*API_KEY*|*AUTH*)
      printf '%s=<redacted>\n' "$name"
      continue
      ;;
  esac
  case "$value" in
    *ghp_*|*github_pat_*|*lk_live_*|*glpat-*|*AKIA*)
      printf '%s=<redacted>\n' "$name"
      continue
      ;;
  esac
  case "$name" in
    npm_*|NPM_*|pnpm_*|PNPM_*|YARN_*|BUN_*|PIP_*|UV_*|CARGO_*|RUSTUP_*|GO*|GOPROXY|GOSUMDB|GOFLAGS|COMPOSER_*|BUNDLE_*|POETRY_*|GEM_*|DENO_*|COREPACK_*|CI|LATCHKEY_*|Image*|ACTIONS_*|RUNNER_*|GITHUB_*|PATH|HOME|USER|LOGNAME|SHELL|LANG|LC_*|NODE_*|PYTHON*|PYENV_*|NVM_*|HTTP_PROXY|HTTPS_PROXY|NO_PROXY|http_proxy|https_proxy|no_proxy|ALL_PROXY|all_proxy)
      printf '%s\n' "$line"
      ;;
  esac
done

section path-wrappers
show_cmd bash
show_cmd npm
show_cmd pnpm
show_cmd yarn
show_cmd bun
show_cmd node
show_cmd corepack
show_cmd python3
show_cmd pip
show_cmd pip3
show_cmd uv
show_cmd cargo
show_cmd rustc
show_cmd rustup
show_cmd go
show_cmd composer
show_cmd bundle
show_cmd gem
show_cmd poetry
show_cmd deno
show_cmd supply-chain-verify
echo "--- PATH name scan ---"
shopt -s nullglob
IFS=':'
for d in ${PATH:-}; do
  [ -d "$d" ] || continue
  for f in "$d"/*supply* "$d"/*harden* "$d"/sfw "$d"/socket "$d"/*latchkey* "$d"/*npm-cli*; do
    [ -e "$f" ] || continue
    printf 'PATH_HIT %s\n' "$f"
  done
done
unset IFS
shopt -u nullglob

section config-files
for f in \
  /etc/npmrc \
  /usr/local/etc/npmrc \
  "${HOME:-}/.npmrc" \
  /etc/pip.conf \
  /etc/xdg/pip/pip.conf \
  "${HOME:-}/.config/pip/pip.conf" \
  "${HOME:-}/.pip/pip.conf" \
  /etc/uv/uv.toml \
  "${HOME:-}/.config/uv/uv.toml" \
  "${HOME:-}/uv.toml" \
  /etc/bunfig.toml \
  "${HOME:-}/.bunfig.toml" \
  ./bunfig.toml \
  "${HOME:-}/.yarnrc.yml" \
  /usr/local/share/.yarnrc.yml \
  "${HOME:-}/.cargo/config.toml" \
  "${HOME:-}/.cargo/config" \
  /usr/share/rust/.cargo/config.toml \
  "${HOME:-}/.bundle/config" \
  /etc/bundle/config \
  "${HOME:-}/.config/composer/config.json" \
  "${HOME:-}/.composer/config.json" \
  "${HOME:-}/.config/pypoetry/config.toml" \
  /etc/environment
do
  [ -n "$f" ] || continue
  dump_file "$f"
done

section npm
if command -v npm >/dev/null 2>&1; then
  run_lines npm --version
  run_lines node --version
  if command -v corepack >/dev/null 2>&1; then
    run_lines corepack --version
  else
    echo "corepack: ABSENT"
  fi
  echo "+ npm config list"
  npm config list 2>&1 | redact || true
  SELECT_RE='ignore-scripts|min-release-age|minimum-release-age|^before |engine-strict|save-exact|package-lock|^omit |script-shell|^audit |^fund |globalconfig|userconfig|location'
  selected "npm config ls -l (selected)" npm config ls -l
  for key in ignore-scripts min-release-age before engine-strict save-exact package-lock script-shell; do
    echo "+ npm config get $key"
    npm config get "$key" 2>&1 | redact || true
  done
else
  echo "npm: ABSENT"
fi

section pnpm
if command -v pnpm >/dev/null 2>&1; then
  run_lines pnpm --version
  echo "+ pnpm config list"
  pnpm config list 2>&1 | redact || true
  for key in ignore-scripts minimum-release-age minimumReleaseAge frozen-lockfile verify-deps-before-run package-manager-strict prefer-frozen-lockfile; do
    echo "+ pnpm config get $key"
    pnpm config get "$key" 2>&1 | redact || true
  done
else
  echo "pnpm: ABSENT"
fi

section yarn
if command -v yarn >/dev/null 2>&1; then
  run_lines yarn --version
  for key in enableScripts npmMinimalAgeGate enableImmutableInstalls checksumBehavior ignore-scripts; do
    echo "+ yarn config get $key"
    yarn config get "$key" 2>&1 | redact || true
  done
else
  echo "yarn: ABSENT"
fi

section bun
if command -v bun >/dev/null 2>&1; then
  run_lines bun --version
  echo "bun has no config-list command. The bunfig files are in config-files. Keys that would matter: install.ignoreScripts, install.minimumReleaseAge, install.exact, install.frozenLockfile."
else
  echo "bun: ABSENT"
fi

section pip
if command -v python3 >/dev/null 2>&1; then
  run_lines python3 --version
  echo "+ python3 identity"
  python3 - <<'PY' 2>&1 || true
import sys
print("executable", sys.executable)
print("prefix", sys.prefix)
print("version", sys.version.split()[0])
PY
  echo "+ externally managed marker"
  found=0
  for f in /usr/lib/python*/EXTERNALLY-MANAGED; do
    if [ -e "$f" ]; then
      echo "PRESENT $f"
      found=1
    fi
  done
  [ "$found" = 1 ] || echo "ABSENT EXTERNALLY-MANAGED"
else
  echo "python3: ABSENT"
fi
if command -v pip >/dev/null 2>&1; then
  run_lines pip --version
  echo "+ pip config debug"
  pip config debug 2>&1 | redact || true
  echo "+ pip config list -v"
  pip config list -v 2>&1 | redact || true
else
  echo "pip: ABSENT"
fi
if command -v python3 >/dev/null 2>&1; then
  echo "+ python3 -m pip --version"
  python3 -m pip --version 2>&1 | redact || true
  echo "+ python3 -m pip config list -v"
  python3 -m pip config list -v 2>&1 | redact || true
fi
if command -v pip3 >/dev/null 2>&1; then
  echo "+ pip3 path differs?"
  show_cmd pip3
fi

section uv
if command -v uv >/dev/null 2>&1; then
  run_lines uv --version
  echo "uv config is the files in config-files plus UV_EXCLUDE_NEWER, UV_NO_BUILD, UV_FROZEN, UV_SYSTEM_PYTHON. There is no uv config-list command on older uv."
else
  echo "uv: ABSENT"
fi

section cargo
if command -v cargo >/dev/null 2>&1; then
  run_lines cargo --version
  run_lines cargo -vV
else
  echo "cargo: ABSENT"
fi
if command -v rustup >/dev/null 2>&1; then
  run_lines rustup --version
  echo "+ rustup show (20s)"
  timeout 20 rustup show 2>&1 | redact || true
else
  echo "rustup: ABSENT"
fi

section go
if command -v go >/dev/null 2>&1; then
  run_lines go version
  echo "+ go env (selected)"
  go env GOPROXY GOSUMDB GONOSUMDB GOPRIVATE GONOPROXY GOFLAGS GO111MODULE GOSUMDB 2>&1 | redact || true
else
  echo "go: ABSENT"
fi

section composer
if command -v composer >/dev/null 2>&1; then
  run_lines composer --version
  echo "+ composer config --global home"
  composer config --global home 2>&1 | redact || true
  echo "+ composer selected global keys"
  composer config --global --list 2>&1 | grep -Ei 'secure-http|disable-tls|allow-plugins|cooldown|policy|discard-changes|use-github-api|lock|htaccess-protect|use-parent-dir|store-auths|notify-on-install|github-protocols' | redact || true
else
  echo "composer: ABSENT"
fi

section bundler
if command -v bundle >/dev/null 2>&1; then
  run_lines bundle --version
  echo "+ bundle config (selected)"
  bundle config 2>&1 | grep -Ei 'frozen|deployment|cooldown|disable_shared_gems|path|jobs|no_install|no_prune|retry|force_ruby_platform' | redact || true
else
  echo "bundle: ABSENT"
fi
if command -v gem >/dev/null 2>&1; then
  run_lines gem --version
  echo "+ gem sources"
  gem sources 2>&1 | redact || true
else
  echo "gem: ABSENT"
fi

section poetry
if command -v poetry >/dev/null 2>&1; then
  run_lines poetry --version
  echo "+ poetry config --list (selected)"
  poetry config --list 2>&1 | grep -Ei 'solver|virtualenvs|installer|experimental|cache|min-release' | grep -vi 'http-basic|password|token' | redact || true
else
  echo "poetry: ABSENT"
fi

section deno
if command -v deno >/dev/null 2>&1; then
  run_lines deno --version
  echo "Deno has no config file for --minimum-dependency-age. An age gate here would be a flag on the command, or DENO_* in the environment section."
else
  echo "deno: ABSENT"
fi

section verifier-or-policy
echo "supply-chain-verify on PATH:"
if command -v supply-chain-verify >/dev/null 2>&1; then
  command -v supply-chain-verify
else
  echo "ABSENT"
fi
echo "Done. This step exits 0 on purpose so self-heal does not run."
exit 0
