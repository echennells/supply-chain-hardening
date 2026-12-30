# 1. Approvals in a project: the same with and without the Action. 2. Which Deno takes the wait for which command.
set -u; R=$PWD; T=$HOME/t; mkdir -p $T; export RUNNER_TEMP=$(mktemp -d)
C=$HOME/.config/pnpm; [ "$(uname)" = Darwin ] && C=$HOME/Library/Preferences/pnpm
OLD=$PATH
for v in 10.34.10 12.31.0; do npm install --silent --no-fund --no-audit --prefix $T/p$v pnpm@$v > /dev/null 2>&1; done
mk() { P=$(mktemp -d); mkdir -p $P/d/package $P/p; rm -f $T/ran; echo "{\"name\":\"dep-x\",\"version\":\"1.0.0\",\"x\":\"$P\",\"scripts\":{\"postinstall\":\"echo ran > $T/ran\"}}" > $P/d/package/package.json; tar -czf $P/p/dep.tgz -C $P/d package; cd $P/p
  echo "{\"name\":\"p\",\"version\":\"1.0.0\"$1,\"dependencies\":{\"dep-x\":\"file:./dep.tgz\"}}" > package.json; [ -z "$2" ] || printf "$2" > pnpm-workspace.yaml; }
ran() { [ -f $T/ran ] && echo RAN || echo no; }
for v in 10.34.10 12.31.0; do for how in name spec yaml real; do
  case $how in name) j=',"pnpm":{"onlyBuiltDependencies":["dep-x"]}'; y='';; spec) j=',"pnpm":{"onlyBuiltDependencies":["dep-x@file:dep.tgz"]}'; y='';; yaml) j=''; y='onlyBuiltDependencies:\n  - dep-x@file:dep.tgz\nallowBuilds:\n  dep-x@file:dep.tgz: true\n';; real) j=''; y='';; esac
  for hard in no yes; do rm -rf $C; mk "$j" "$y"; export PATH=$T/p$v/node_modules/.bin:$OLD
    [ $hard = no ] || GITHUB_WORKSPACE=$PWD ECOSYSTEMS=pnpm WRITE_ETC=false EMIT=plain bash $R/action/harden.sh > $T/h 2>&1
    if [ $how = real ]; then echo '{"name":"p","version":"1.0.0","dependencies":{"esbuild":"0.25.0"},"pnpm":{"onlyBuiltDependencies":["esbuild"]}}' > package.json; printf 'allowBuilds:\n  esbuild: true\nonlyBuiltDependencies:\n  - esbuild\n' > pnpm-workspace.yaml; fi
    CI=true pnpm install --no-frozen-lockfile > $T/i 2>&1; rc=$?
    if [ $how = real ]; then echo "pnpm $v, $how, Action $hard: rc $rc $(grep -i 'esbuild.*postinstall\|ignored build' $T/i | head -2 | tr '\n' ' ')"; else echo "pnpm $v, $how, Action $hard: rc $rc script $(ran) $(grep -i 'ignored build' $T/i | head -1)"; fi
  done; done; done
export PATH=$OLD; cd $HOME
for v in 2.5.6 2.6.10 2.7.14 2.8.3 2.9.3 2.9.10; do npm install --silent --no-fund --no-audit --prefix $T/deno$v deno@$v >/dev/null 2>&1; done
for v in 2.5.6 2.6.10 2.7.14 2.8.3 2.9.3 2.9.10; do X=$T/deno$v/node_modules/.bin/deno; for c in "add npm:is-number" "update" "outdated" "outdated --update" "remove is-number" "ci" "audit"; do
  W=$(mktemp -d); cd $W; echo '{"imports":{"is-number":"npm:is-number@^7.0.0"}}' > deno.json; $X install > /dev/null 2>&1; set -- $c; s=$1; shift
  o=$($X $s --minimum-dependency-age=P2D "$@" 2>&1); rc=$?; echo "deno $v $c: rc $rc $(echo "$o" | grep -i 'error' | head -1 | cut -c1-120)"; done; done
