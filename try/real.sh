# The Action's script with real pnpm and npm: what runs, and what verify says.
set -u; R=$PWD; T=$HOME/t; mkdir -p $T; bad=0
unset NPM_CONFIG_IGNORE_SCRIPTS; export RUNNER_TEMP=$(mktemp -d)
C=$HOME/.config/pnpm; [ "$(uname)" = Darwin ] && C=$HOME/Library/Preferences/pnpm
for v in 10.34.10 12.31.0; do npm install --silent --no-fund --no-audit --prefix $T/p$v pnpm@$v > /dev/null 2>&1; done
npm install --silent --no-fund --no-audit --prefix $T/n12 npm@12.2.3 > /dev/null 2>&1; npm install --silent --no-fund --no-audit --prefix $T/n10 npm@10.9.9 > /dev/null 2>&1
mk() { P=$(mktemp -d); mkdir -p $P/d/package $P/p; rm -f $T/ran; echo "{\"name\":\"dep-x\",\"version\":\"1.0.0\",\"x\":\"$P\",\"scripts\":{\"postinstall\":\"echo ran > $T/ran\"}}" > $P/d/package/package.json; tar -czf $P/p/dep.tgz -C $P/d package; cd $P/p
  echo "{\"name\":\"p\",\"version\":\"1.0.0\"$1,\"dependencies\":{\"dep-x\":\"file:./dep.tgz\"}}" > package.json; [ -z "$2" ] || printf "$2" > pnpm-workspace.yaml; }
ran() { [ -f $T/ran ] && echo RAN || echo no; }
is() { if [ "$2" = "$3" ]; then echo "OK      $1"; else echo "FAILED  $1: $2, want $3"; bad=1; fi; }
one() { # pnpm, name, package.json, yaml, runs, grade
  mk "$3" "$4"; export PATH=$T/p$1/node_modules/.bin:$OLD
  rm -rf $C; GITHUB_WORKSPACE=$PWD ECOSYSTEMS=pnpm WRITE_ETC=false EMIT=plain bash $R/action/harden.sh > $T/h 2>&1 || { echo "FAILED harden"; tail -5 $T/h; }
  CI=true pnpm install --no-frozen-lockfile > $T/i 2>&1; bash $R/action/verify.sh > $T/v 2>&1
  is "pnpm $1, $2: script" "$(ran)" "$5"; is "pnpm $1, $2: verify" "$(grep 'pnpm lifecycle' $T/v | cut -d' ' -f1)" "$6"; grep 'using pnpm' $T/i | tail -1 | sed 's/^/        /'; }
OLD=$PATH
one 10.34.10 plain '' '' no OK
one 10.34.10 'names 9.15.9' ',"packageManager":"pnpm@9.15.9"' '' no OK
one 10.34.10 'approved in the project' ',"pnpm":{"onlyBuiltDependencies":["dep-x"]}' '' RAN OK
one 10.34.10 'names 10.28.0, approved' ',"packageManager":"pnpm@10.28.0","pnpm":{"onlyBuiltDependencies":["dep-x"]}' '' RAN OK
one 10.34.10 'lets all run' '' 'dangerouslyAllowAllBuilds: true\n' RAN GAP
one 10.34.10 'never built' '' 'neverBuiltDependencies: [other]\n' RAN GAP
one 12.31.0 'names 9.15.9' ',"packageManager":"pnpm@9.15.9"' '' no OK
one 12.31.0 'names 10.34.10, approved' ',"packageManager":"pnpm@10.34.10","pnpm":{"onlyBuiltDependencies":["dep-x"]}' '' RAN OK
one 12.31.0 'devEngines ^9' ',"devEngines":{"packageManager":{"name":"pnpm","version":"^9.15.0"}}' '' no OK
one 12.31.0 'lets all run' '' 'dangerouslyAllowAllBuilds: true\n' RAN GAP
# Hardened before the checkout: verify has to see it.
mk ',"packageManager":"pnpm@9.15.9"' ''; export PATH=$T/p10.34.10/node_modules/.bin:$OLD; rm -rf $C; GITHUB_WORKSPACE=$RUNNER_TEMP ECOSYSTEMS=pnpm WRITE_ETC=false EMIT=plain bash $R/action/harden.sh > $T/h 2>&1
CI=true pnpm install --no-frozen-lockfile > $T/i 2>&1; bash $R/action/verify.sh > $T/v 2>&1; is "before the checkout: script" "$(ran)" RAN; is "before the checkout: verify" "$(grep 'pnpm lifecycle' $T/v | cut -d' ' -f1)" GAP; grep 'pnpm lifecycle' $T/v | cut -c1-260
echo "== npm that sudo starts"
export PATH=$T/n12/node_modules/.bin:$OLD; N=$(cd / && sudo sh -c 'command -v npm'); echo "in use $(npm --version); sudo's: $N $(sudo npm --version) reads $(cd / && sudo npm config get globalconfig)"
ls -la "$(cd / && sudo npm config get globalconfig)" /etc/npmrc 2>&1 | sed 's/^/        /'
mk '' ''; sudo env -u NPM_CONFIG_IGNORE_SCRIPTS npm install > $T/i 2>&1; is "before: sudo npm install runs the script" "$(ran)" RAN; cd /; sudo rm -rf $P
ECOSYSTEMS=npm WRITE_ETC=true EMIT=plain bash $R/action/harden.sh > $T/h 2>&1 || tail -5 $T/h; grep '\] npm:' $T/h | cut -c1-300
mk '' ''; sudo npm install > $T/i 2>&1; is "after: sudo npm install" "$(ran)" no; grep . "$(cd / && sudo npm config get globalconfig)" | head -5
mk '' ''; npm install > $T/i 2>&1; is "npm 12 itself" "$(ran)" no
[ $bad = 0 ] && echo "ALL OK"; exit $bad
