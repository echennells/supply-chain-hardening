# Which pnpm runs, and does a dependency's own install script run, for each way a project can say so.
set -u; T=$HOME/t; mkdir -p $T; unset NPM_CONFIG_IGNORE_SCRIPTS
C=$HOME/.config/pnpm; [ "$(uname)" = Darwin ] && C=$HOME/Library/Preferences/pnpm; mkdir -p $C
echo 'ignore-scripts=false' > $C/rc; echo 'ignoreScripts: false' > $C/config.yaml
for v in 10.26.0 10.34.10 11.29.1 12.31.0; do npm install --silent --no-fund --no-audit --prefix $T/p$v pnpm@$v > /dev/null 2>&1; done
mk() { P=$(mktemp -d); mkdir -p $P/d/package $P/p; rm -f $T/ran; echo "{\"name\":\"dep-x\",\"version\":\"1.0.0\",\"x\":\"$P\",\"scripts\":{\"postinstall\":\"echo ran > $T/ran\"}}" > $P/d/package/package.json; tar -czf $P/p/dep.tgz -C $P/d package; cd $P/p
  echo "{\"name\":\"p\",\"version\":\"1.0.0\"$1,\"dependencies\":{\"dep-x\":\"file:./dep.tgz\"}}" > package.json; [ -z "$2" ] || printf "$2" > pnpm-workspace.yaml; [ -z "$3" ] || printf "$3" > .npmrc; }
go() { local n=$1; shift; mk "$@"; o=$(CI=true timeout 90 pnpm install --no-frozen-lockfile 2>&1); rc=$?; r=no; [ -f $T/ran ] && r=RAN; printf '%-10s %-44s %-4s rc %-3s %s\n' "$V" "$n" "$r" $rc "$(echo "$o" | grep -i 'using pnpm\|ERR_\|ignored build' | head -2 | tr '\n' ' ' | cut -c1-170)"; }
for V in 10.26.0 10.34.10 11.29.1 12.31.0; do export PATH=$T/p$V/node_modules/.bin:$PATH; echo "== host $(cd / && pnpm --version)"
  go plain '' '' ''
  go 'packageManager 9.15.9' ',"packageManager":"pnpm@9.15.9"' '' ''
  go 'packageManager 10.20.0' ',"packageManager":"pnpm@10.20.0"' '' ''
  go 'packageManager pnpm@9 (no full version)' ',"packageManager":"pnpm@9"' '' ''
  go 'packageManager with a hash' ',"packageManager":"pnpm@9.15.9+sha512.68046141893c66fad01c079231128e9afb89ef87e2691d69e4d40eee228988295fd4682181bae55b58418c3a253bde65a505ec7c5f9403ece5cc3cd37dcf2531"' '' ''
  go 'devEngines 9.15.9' ',"devEngines":{"packageManager":{"name":"pnpm","version":"9.15.9"}}' '' ''
  go 'devEngines 9.15.9 download' ',"devEngines":{"packageManager":{"name":"pnpm","version":"9.15.9","onFail":"download"}}' '' ''
  go 'devEngines ^9 download' ',"devEngines":{"packageManager":{"name":"pnpm","version":"^9.15.0","onFail":"download"}}' '' ''
  go 'devEngines array' ',"devEngines":{"packageManager":[{"name":"pnpm","version":"9.15.9","onFail":"download"}]}' '' ''
  go 'package.json pnpm.dangerouslyAllowAllBuilds' ',"pnpm":{"dangerouslyAllowAllBuilds":true}' '' ''
  go 'package.json pnpm.neverBuiltDependencies' ',"pnpm":{"neverBuiltDependencies":["other"]}' '' ''
  go 'package.json pnpm.neverBuiltDependencies []' ',"pnpm":{"neverBuiltDependencies":[]}' '' ''
  go 'yaml dangerouslyAllowAllBuilds' '' 'dangerouslyAllowAllBuilds: true\n' ''
  go 'yaml dangerouslyAllowAllBuilds "true"' '' 'dangerouslyAllowAllBuilds: "true"\n' ''
  go 'yaml neverBuiltDependencies' '' 'neverBuiltDependencies:\n  - other\n' ''
  go 'yaml neverBuiltDependencies []' '' 'neverBuiltDependencies: []\n' ''
  go 'yaml allowBuilds star' '' 'allowBuilds:\n  "*": true\n' ''
  go 'yaml onlyBuiltDependencies star' '' 'onlyBuiltDependencies:\n  - "*"\n' ''
  go 'npmrc dangerously-allow-all-builds' '' '' 'dangerously-allow-all-builds=true\n'
  go 'npmrc never-built-dependencies' '' '' 'never-built-dependencies[]=other\n'
  # The parent names it, the folder below does not.
  mk ',"packageManager":"pnpm@9.15.9"' '' ''; mkdir sub; sed 's/,"packageManager":"pnpm@9.15.9"//; s#file:./dep#file:../dep#' package.json > sub/package.json; cd sub; o=$(CI=true timeout 90 pnpm install --no-frozen-lockfile 2>&1); r=no; [ -f $T/ran ] && r=RAN; echo "$V parent names 9.15.9, no workspace: $r $(echo "$o" | grep -i 'using pnpm' | head -1)"
  mk ',"packageManager":"pnpm@9.15.9"' 'packages: [sub]\n' ''; mkdir sub; sed 's/,"packageManager":"pnpm@9.15.9"//; s#file:./dep#file:../dep#' package.json > sub/package.json; cd sub; o=$(CI=true timeout 90 pnpm install --no-frozen-lockfile 2>&1); r=no; [ -f $T/ran ] && r=RAN; echo "$V parent names 9.15.9, workspace: $r $(echo "$o" | grep -i 'using pnpm' | head -1)"
done
