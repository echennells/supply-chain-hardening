set -u; T=$HOME/t; mkdir -p $T; SCH=/opt/sch/sch; cd $HOME
$SCH apply --agent-host --uv-exclude-newer-env=false --python-safe-path=false > /tmp/o 2>&1; echo "apply rc $?"; grep -n -i 'refus\|^sch' /tmp/o | cut -c1-400
$SCH remove > /dev/null 2>&1
for v in 2.4.4 2.5.6 2.8.2; do npm install --silent --no-fund --no-audit --prefix $T/deno$v deno@$v >/dev/null 2>&1; (cd $T/deno$v/node_modules/deno && ls && node install.cjs; ls -la . | head -20); done
chmod -R go-w $T; NODE=$(dirname "$(command -v node)")
for v in 2.4.4 2.5.6 2.8.2; do export PATH=$T/deno$v/node_modules/.bin:$NODE:/usr/bin:/bin
  for i in 1 2 3; do s=$(date +%s); $SCH apply --home-only --wrappers >/tmp/a 2>&1; echo "Deno $v, apply $i: rc $? $(( $(date +%s) - s )) s $(cat ~/.sch/bin/.policy.json)"; done
  s=$(date +%s); env -i HOME=$HOME PATH=$PATH deno --version | head -1; echo "env -i: $(( $(date +%s) - s )) s"
  $SCH apply --home-only --wrappers >/tmp/a 2>&1; cat ~/.sch/bin/.policy.json; $SCH verify | grep -i deno | cut -c1-200; $SCH remove --home-only >/dev/null 2>&1
done
