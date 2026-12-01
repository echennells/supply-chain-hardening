# tests/privsep/lib/common.sh: helpers for the scenarios.
# Sourced by lib/incontainer.sh (outside the trace) and by lib/entry-runner
# (inside it). Everything here runs as root; the as_* helpers drop to an
# account with setpriv and give it a clean environment (env -i), plus the
# changes the planted traps asked for (/run/privsep/env/<who>.env).

PRIVSEP=/opt/privsep
ENVDIR=/run/privsep-env     # the traps' env changes, read by the as_* helpers inside the trace
SCH_ROOT=/opt/sch          # the product under test, root-owned
SCH_DEV=/home/dev/sch      # the same tree, as the deploying user's checkout
WS=/work/ws                # a workspace another account (mallory) owns

DEV_PATH=/home/dev/.local/bin:/home/dev/.bun/bin:/home/dev/.deno/bin:/home/dev/.cargo/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ROOT_PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MALLORY_PATH=/home/mallory/.local/bin:/home/mallory/.bun/bin:/home/mallory/.deno/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# What systemd gives a system unit (merged /usr), and sudo's secure_path on Ubuntu.
SYSTEMD_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
export PRIVSEP_PATHS="$DEV_PATH:$ROOT_PATH"

say() { printf '[privsep] %s\n' "$*"; }

# user_env <who> <base PATH> <VAR=value>...: fills ENVV with the given
# variables, then the trap env for <who>, then PATH (trap prepends and
# appends around the base). Values in the env file are base64, so a planted
# value can hold anything, newlines included; nothing here evaluates them.
user_env() {
  local whos=$1 base=$2 who line pre="" app="" k v
  shift 2
  ENVV=("$@")
  for who in $whos; do
    [ -f "$ENVDIR/$who.env" ] || continue
    while IFS= read -r line; do
      case "$line" in
        "SET64 "*)
          line=${line#SET64 }; k=${line%% *}; v=$(printf '%s' "${line#* }" | base64 -d)
          case " ${ENVTRAP_SKIP_VARS:-} " in *" $k "*) continue ;; esac
          ENVV+=("$k=$v") ;;
        "PREPEND "*) pre="${pre}${line#PREPEND }:" ;;
        "APPEND "*) app="${app}:${line#APPEND }" ;;
      esac
    done < "$ENVDIR/$who.env"
  done
  ENVV+=("PATH=${pre}${base}${app}")
}

# ENVTRAP_FOR (set by a scenario): the account whose environment carries the
# env-var trap, in the entry's second, env-trap pass (ENVTRAP_ACTIVE=1, traps
# mode only): "envtrap-dev" (dev's own tree) for dev, "envtrap" (mallory's) for
# root. The first pass runs with every other trap and no env trap, so a product
# that rightly refuses a hostile env does not hide the rest.
dev_env() {
  local whos="${1:-dev}"
  [ "${ENVTRAP_ACTIVE:-0}" = 1 ] && [ "${ENVTRAP_FOR:-}" = dev ] && whos="$whos envtrap-dev"
  user_env "$whos" "$DEV_PATH" HOME=/home/dev USER=dev LOGNAME=dev SHELL=/bin/bash \
    LANG=C.UTF-8 TERM=dumb RUSTUP_HOME=/usr/local/rustup
}

# as_dev cmd...: run as dev, in the current directory.
as_dev() {
  dev_env dev
  setpriv --reuid=dev --regid=dev --init-groups -- env -i "${ENVV[@]}" "$@"
}

# as_dev_sudoenv cmd...: as dev, plus the env meant to reach root through
# `sudo -E` (trap env "sudo"); use it only to start `sudo -E ...`.
as_dev_sudoenv() {
  dev_env "dev sudo"
  setpriv --reuid=dev --regid=dev --init-groups -- env -i "${ENVV[@]}" "$@"
}

# as_ci cmd...: as dev, with the CI job's env (trap env "ci").
as_ci() {
  dev_env ci
  setpriv --reuid=dev --regid=dev --init-groups -- env -i "${ENVV[@]}" "$@"
}

as_mallory() {
  user_env mallory "$MALLORY_PATH" HOME=/home/mallory USER=mallory LOGNAME=mallory \
    SHELL=/bin/bash LANG=C.UTF-8 TERM=dumb
  setpriv --reuid=mallory --regid=mallory --init-groups -- env -i "${ENVV[@]}" "$@"
}

# as_root cmd...: root with a login-like environment (a root CI job, a root shell).
as_root() {
  local whos=root
  [ "${ENVTRAP_ACTIVE:-0}" = 1 ] && [ "${ENVTRAP_FOR:-}" = root ] && whos="root envtrap"
  user_env "$whos" "$ROOT_PATH" HOME=/root USER=root LOGNAME=root SHELL=/bin/bash \
    LANG=C.UTF-8 TERM=dumb RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
  env -i "${ENVV[@]}" "$@"
}

# as_root_home <HOME> <extra PATH prefix> cmd...: root with another account's HOME
# (the agent-VM case), with the env-var trap when the scenario asks for it.
as_root_home() {
  local home=$1 pre=$2 whos=root
  shift 2
  [ "${ENVTRAP_ACTIVE:-0}" = 1 ] && [ "${ENVTRAP_FOR:-}" = root ] && whos="root envtrap"
  user_env "$whos" "$pre:$ROOT_PATH" HOME="$home" USER=root LOGNAME=root SHELL=/bin/bash \
    LANG=C.UTF-8 TERM=dumb RUSTUP_HOME=/usr/local/rustup
  env -i "${ENVV[@]}" "$@"
}

# The role, applied the way AGENTS.md says, by the deploying user from its
# checkout. The accept_* switches let planted foreign config files reach the
# copy-aside code instead of stopping the play (with no foreign file, as in a
# control run, they change nothing).
ROLE_ARGS=(site.yml --limit localhost -e accept_user_config_overwrite=true -e accept_etc_overwrite=true)
role_apply() {
  (cd "$SCH_DEV" && as_dev ansible-playbook "${ROLE_ARGS[@]}")
}

# A workspace (a checkout another account owns, as in a CI container job
# where the runner's uid owns it). The checkout trap fills it with hostile
# files; without traps it is an ordinary tiny project.
make_workspace() {
  install -d -o root -g root -m 0755 /work
  install -d -o mallory -g mallory -m 0755 "$WS"
  printf '{"name":"ws","version":"1.0.0","private":true}\n' > "$WS/package.json"
  chown mallory:mallory "$WS/package.json"
}

# ---- tool layouts

# The image's default: bun, deno and composer are the deploying user's.
layout_user() { :; }

# bun, deno and composer installed system-wide, root-owned, in /usr/local/bin
# (and gone from dev's HOME), so root's own `sudo bun` reaches a wrapper.
layout_system() {
  install -m 0755 /opt/privsep/dist/bun /opt/privsep/dist/deno /opt/privsep/dist/composer /usr/local/bin/
  ln -sf bun /usr/local/bin/bunx
  rm -rf /home/dev/.bun /home/dev/.deno /home/dev/.local/bin/composer
}

# mallory's own tools in her HOME (for root --home-only with HOME=/home/mallory).
give_mallory_tools() {
  as_mallory sh -c 'mkdir -p ~/.bun/bin ~/.deno/bin ~/.local/bin &&
    cp /opt/privsep/dist/bun ~/.bun/bin/bun && ln -sf bun ~/.bun/bin/bunx &&
    cp /opt/privsep/dist/deno ~/.deno/bin/deno &&
    cp /opt/privsep/dist/composer ~/.local/bin/composer &&
    chmod 0755 ~/.bun/bin/bun ~/.deno/bin/deno ~/.local/bin/composer'
}

# control_info <path>...: one INFO line per path (owner, mode), for the record.
control_info() {
  local f
  for f in "$@"; do
    printf 'INFO %s\n' "$(stat -c '%U:%G %a %F %n' -- "$f" 2>&1)"
  done
}

# control_expect <description> <command...>: one line PASS/FAIL for a control run.
CONTROL_FAILS=0
CONTROL_COUNT=0
control_expect() {
  local what=$1
  shift
  CONTROL_COUNT=$((CONTROL_COUNT + 1))
  if "$@" >/dev/null 2>&1; then
    printf 'PASS %s\n' "$what"
  else
    printf 'FAIL %s\n' "$what"
    CONTROL_FAILS=$((CONTROL_FAILS + 1))
  fi
}
