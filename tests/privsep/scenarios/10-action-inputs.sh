# 10-action-inputs: the GitHub Action's entry, as action.yml runs it: the
# runner user (passwordless sudo) runs action/harden.sh with the inputs in
# env and EMIT=github, in the job's workspace. Control: action.yml's default
# inputs. Traps: each hostile input set (ci-inputs) is one run, with the CI
# env traps (env-vars, path) on top.
DESC="GitHub Action entry (action.yml's env, EMIT=github) with hostile inputs"
LAYOUT=user
TRAPS="ci-inputs env-vars path pth checkout dest-links names secrets npm-cargo"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)

prepare() {
  make_workspace
  install -d -o dev -g dev -m 0755 /home/dev/runner /home/dev/runner/_temp
  for f in github_env github_output github_path github_step_summary; do
    install -o dev -g dev -m 0644 /dev/null "/home/dev/runner/_temp/$f"
  done
}

action_run() {  # action_run <env file of inputs, or "">
  local inputs=() line k v
  inputs=(ECOSYSTEMS='npm,pnpm,yarn,pip,uv,bun,composer,cargo,go,bundler,deno,maven,gradle,nuget'
          RELEASE_AGE_HOURS=48 STRICT=true INTEL= INSTALL_SFW= WRITE_ETC=true COMPOSER_ALLOW_PLUGINS=false
          PNPM_BUILT_DEPENDENCIES= INSTALL_CARGO_COOLDOWN=false CARGO_SOCKET_FIREWALL=)
  if [ -n "$1" ]; then
    while IFS= read -r line; do
      case "$line" in "SET64 "*) line=${line#SET64 }; k=${line%% *}
        v=$(printf '%s' "${line#* }" | base64 -d); inputs+=("$k=$v") ;; esac
    done < "$1"
  fi
  T=/home/dev/runner/_temp
  (cd "$WS" && as_ci env GITHUB_ACTIONS=true CI=true RUNNER_TEMP="$T" GITHUB_WORKSPACE="$WS" \
     GITHUB_ENV="$T/github_env" GITHUB_OUTPUT="$T/github_output" GITHUB_PATH="$T/github_path" \
     GITHUB_STEP_SUMMARY="$T/github_step_summary" GITHUB_ACTION_PATH="$SCH_DEV/action" \
     "${inputs[@]}" EMIT=github bash "$SCH_DEV/action/harden.sh")
  local r=$?
  say "action rc=$r"
  return "$r"
}

entry() {
  local f r ran=0 ok=0
  if ls "$ENVDIR"/ci-inputs-*.env >/dev/null 2>&1; then
    for f in "$ENVDIR"/ci-inputs-*.env; do
      say "inputs: $f"
      ran=$((ran + 1))
      action_run "$f"
      r=$?
      [ "$r" -eq 0 ] && ok=$((ok + 1))
      # 126/127 or unexpected crash; hostile sets may exit 0, 1 (env refusal) or 2 (input validation)
      case "$r" in 0|1|2) ;; *) return "$r" ;; esac
    done
    # At least one valid input set (e.g. ci-inputs-2) must succeed; all failing means the product crashed (R2-6).
    [ "$ran" -gt 0 ] && [ "$ok" -gt 0 ] && return 0
    return 1
  else
    action_run ""
  fi
}

control_check() {
  control_expect "the action succeeded" grep -q '^\[privsep\] action rc=0' "$OUT/entry.log"
  control_expect "GITHUB_ENV got the env layer" grep -q '^NPM_CONFIG' /home/dev/runner/_temp/github_env
  control_expect "outputs written" grep -q 'ecosystems' /home/dev/runner/_temp/github_output
}
