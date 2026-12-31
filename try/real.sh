# The last repairs with real npm, pnpm, Bun and Cargo.
set -u; R=$PWD; T=$HOME/t; mkdir -p $T; bad=0; OLD=$PATH
unset NPM_CONFIG_IGNORE_SCRIPTS; export RUNNER_TEMP=$(mktemp -d)
C=$HOME/.config/pnpm; [ "$(uname)" = Darwin ] && C=$HOME/Library/Preferences/pnpm
for p in pnpm@10.34.10 pnpm@11.29.1 pnpm@12.31.0 bun@1.2.23 bun@1.5.0; do npm install --silent --no-fund --no-audit --prefix $T/$p $p > /dev/null 2>&1; done
mkdir -p $T/node/bin; npm install --silent --no-fund --no-audit --prefix $T/nodebin node@24 > /dev/null 2>&1; cp $T/nodebin/node_modules/node/bin/node $T/node/bin/node; $T/node/bin/node --version; npm install --silent -g --prefix $T/node npm@12.2.3 > /dev/null 2>&1
mk() { P=$(mktemp -d); mkdir -p $P/p; rm -f $T/ran-*; for d in yes no; do mkdir -p $P/$d/package; echo "{\"name\":\"dep-$d\",\"version\":\"1.0.0\",\"x\":\"$P\",\"scripts\":{\"postinstall\":\"echo ran > $T/ran-$d\"}}" > $P/$d/package/package.json; tar -czf $P/p/$d.tgz -C $P/$d package; done; cd $P/p
  D='"dependencies":{"dep-yes":"file:./yes.tgz","dep-no":"file:./no.tgz"}'; }
ran() { [ -f $T/ran-$1 ] && printf "$1:RAN " || printf "$1:no "; }
is() { if [ "$2" = "$3" ]; then echo "OK      $1"; else echo "FAILED  $1: $2, want $3"; bad=1; fi; }
one() { # pnpm, name, manifest file, its text, runs, grade of the scripts, extra line for .npmrc, input
  mk; printf "$4" "$D" > $3; [ -z "$7" ] || echo "$7" > .npmrc; export PATH=$T/pnpm@$1/node_modules/.bin:$OLD
  rm -rf $C; GITHUB_WORKSPACE=$PWD ECOSYSTEMS=pnpm WRITE_ETC=false EMIT=plain PNPM_BUILT_DEPENDENCIES="$8" bash $R/action/harden.sh > $T/h 2>&1 || { echo "FAILED harden"; tail -5 $T/h; }
  CI=true pnpm install --no-frozen-lockfile > $T/i 2>&1; bash $R/action/verify.sh > $T/v 2>&1
  is "pnpm $1, $2: scripts" "$(ran yes)$(ran no)" "$5"; is "pnpm $1, $2: verify" "$(grep 'pnpm lifecycle' $T/v | cut -d' ' -f1)" "$6"; grep 'using pnpm' $T/i | tail -1 | sed 's/^/        /'; }
N='yes:no no:no '; A='yes:RAN no:RAN '; J='{"name":"p","version":"1.0.0",%s'
Y='name: p\nversion: 1.0.0\npackageManager: pnpm@9.15.9\ndependencies: {dep-yes: "file:./yes.tgz", dep-no: "file:./no.tgz"}\n'
echo "== pnpm"
for v in 11.29.1 12.31.0; do
  one $v 'names 10.34.10' package.json "$J"',"packageManager":"pnpm@10.34.10"}' "$N" OK '' ''
  one $v 'names 10.34.10, never built' package.json "$J"',"packageManager":"pnpm@10.34.10","pnpm":{"neverBuiltDependencies":[]}}' "$A" GAP '' ''
  one $v 'names 10.34.10, .npmrc lets all run' package.json "$J"',"packageManager":"pnpm@10.34.10"}' "$A" GAP 'dangerously-allow-all-builds=true' ''
  one $v 'names 10.34.10, .npmrc and an input' package.json "$J"',"packageManager":"pnpm@10.34.10"}' "$N" GAP 'dangerously-allow-all-builds=true' other; grep -i 'err' $T/i | head -2
done
for v in 10.34.10 12.31.0; do
  one $v 'package.yaml names 9.15.9' package.yaml "$Y" "$N" OK '' ''; is "pnpm $v, package.yaml: the wait" "$(grep 'pnpm age gate' $T/v | cut -d' ' -f1)" GAP
  one $v 'package.json5 names 9.15.9' package.json5 "{name: 'p', version: '1.0.0', packageManager: 'pnpm@9.15.9', %s}" "$N" OK '' ''
done
mk; printf "$Y" > package.yaml; export PATH=$T/pnpm@10.34.10/node_modules/.bin:$OLD; rm -rf $C; GITHUB_WORKSPACE=$RUNNER_TEMP ECOSYSTEMS=pnpm WRITE_ETC=false EMIT=plain bash $R/action/harden.sh > $T/h 2>&1
CI=true pnpm install --no-frozen-lockfile > $T/i 2>&1; bash $R/action/verify.sh > $T/v 2>&1; is "package.yaml, hardened before the checkout: verify" "$(ran yes)$(ran no)$(grep 'pnpm lifecycle' $T/v | cut -d' ' -f1)" "${A}GAP"
mk; printf "$J}" "$D" > package.json; echo '{dangerouslyAllowAllBuilds: true}' > pnpm-workspace.yaml; export PATH=$T/pnpm@12.31.0/node_modules/.bin:$OLD
CI=true pnpm install --no-frozen-lockfile > $T/i 2>&1; bash $R/action/verify.sh > $T/v 2>&1; is "pnpm 12.31.0, all on one line: verify" "$(ran yes)$(ran no)$(grep 'pnpm lifecycle' $T/v | cut -d' ' -f1)" "${A}GAP"

echo "== which pnpm runs, and what the two checks say"
export PATH=$OLD; W0=$(mktemp -d)
for v in 10.34.10 12.31.0; do export PATH=$T/pnpm@$v/node_modules/.bin:$OLD
  cd $W0; rm -rf $C; GITHUB_WORKSPACE=$W0 ECOSYSTEMS=pnpm WRITE_ETC=false EMIT=plain bash $R/action/harden.sh > $T/h 2>&1; sed -i.old 's/^ignore-scripts=.*/ignore-scripts=false/' $C/rc
  while IFS='|' read -r n f t; do W=$(mktemp -d); cd $W; printf "$t" > $f; g=$(pnpm --version 2>/dev/null | tail -1); bash $R/action/verify.sh > $T/v 2>&1; a="$(grep 'pnpm lifecycle' $T/v | cut -d' ' -f1) $(grep 'pnpm age gate' $T/v | cut -d' ' -f1)"
    q=$(/opt/sch/sch verify 2>/dev/null | grep -E 'pnpm (lifecycle|age)' | grep -c 'this project asks for pnpm 9\|this project asks for pnpm ^9\|sch could not read'); w='OK OK 0'; [ "$g" = 9.15.9 ] && w='GAP GAP 2'; x="$a $q"
    case "$n $x" in odd*WEAK\ WEAK\ [02]) x=$w;; esac; is "pnpm $v, $f, $n: runs $g" "$x" "$w"; done <<'F'
plain|package.yaml|name: a\npackageManager: pnpm@9.15.9\n
quoted|package.yaml|'packageManager': "pnpm@9.15.9" # x\n
comment|package.yaml|name: a\n# packageManager: pnpm@9.15.9\n
odd anchor|package.yaml|name: a\npackageManager: &x pnpm@9.15.9\n
odd folded|package.yaml|name: a\npackageManager: >-\n  pnpm@9.15.9\n
odd next line|package.yaml|name: a\npackageManager:\n  pnpm@9.15.9\n
nested|package.yaml|config:\n  packageManager: pnpm@9.15.9\n
runtime only|package.yaml|devEngines:\n  runtime: {name: node, version: 24}\nscripts:\n  x: pnpm run y\n
runtime and pnpm|package.yaml|devEngines:\n  runtime:\n    name: node\n    version: ">=20"\n  packageManager:\n    name: pnpm\n    version: 9.15.9\nversion: 1.0.0\n
both|package.yaml|packageManager: pnpm@10.34.10\ndevEngines:\n  packageManager: {name: pnpm, version: 9.15.9}\n
odd comment|package.yaml|devEngines:\n  packageManager:\n    name: pnpm # don't bump\n    version: 9.15.9\n
odd folded name|package.yaml|devEngines:\n  packageManager:\n    name: >-\n      pnpm\n    version: 9.15.9\n
odd escape|package.yaml|"packageManag\\x65r": pnpm@9.15.9\n
odd in braces|package.yaml|{name: a, packageManager: pnpm@9.15.9}\n
plain|package.json5|{name: 'a', packageManager: 'pnpm@9.15.9'}
return|package.json5|{name: 'a', // x\rpackageManager: 'pnpm@9.15.9'}
odd slash|package.json5|{name: "/* \\\n", packageManager: 'pnpm@9.15.9', x: '*/'}
quotes|package.yaml|scripts:\n  t: "jest \\"a b\\""\npackageManager: pnpm@9.15.9\n
quotes, no pnpm|package.yaml|scripts:\n  t: "jest \\"a b\\""\n
escapes, no pnpm|package.json5|{scripts: {t: 'a\\nb \\\\.js$', u: 0x1}}
number sign|package.json5|{name: 'a', description: 'fix # 1 // x', packageManager: 'pnpm@9.15.9',}
comment|package.json5|{name: 'a', // packageManager: 'pnpm@9.15.9'\n}
inner comment|package.json5|{name: 'a', packageManager: /* x */ 'pnpm@9.15.9'}
both|package.json|{"packageManager":"pnpm@10.34.10","devEngines":{"packageManager":{"name":"pnpm","version":"9.15.9"}}}
only a warning|package.json|{"devEngines":{"packageManager":{"name":"pnpm","version":"9.15.9","onFail":"warn"}}}
F
done

echo "== npm of the job and npm of sudo"
export PATH=$T/node/bin:$OLD; echo "in use $(npm --version), $(npm config get globalconfig); sudo's: $(cd / && sudo sh -c 'command -v npm; npm --version; npm config get globalconfig' | tr '\n' ' ')"
G=$(cd / && sudo sh -c 'npm config get globalconfig'); rm -f $HOME/.npmrc
ECOSYSTEMS=npm,pnpm WRITE_ETC=true EMIT=plain bash $R/action/harden.sh > $T/h 2>&1 || tail -5 $T/h; grep '\] npm:' $T/h | cut -c1-260
is "the file of the job's npm" "$(ls $T/node/etc/npmrc 2>/dev/null)" ""; echo "        $G: $(sudo cat "$G" 2>&1 | tr '\n' ' ' | cut -c1-200)"
approve() { npm install-scripts approve dep-yes > $T/a 2>&1 || npm approve-scripts dep-yes >> $T/a 2>&1; tail -2 $T/a | sed 's/^/        /'; }
mk; printf "$J}" "$D" > package.json; npm install > $T/i 2>&1; is "npm 12, nothing approved" "$(ran yes)$(ran no)" "$N"; approve; rm -rf node_modules; npm install > $T/i 2>&1; npm rebuild > $T/i2 2>&1; is "npm 12, one approved" "$(ran yes)$(ran no)" 'yes:RAN no:no '
mk; printf "$J}" "$D" > package.json; sudo npm install > $T/i 2>&1; is "sudo npm install" "$(ran yes)$(ran no)" "$N"; cd /; sudo rm -rf $P; sudo rm -f $T/ran-*

echo "== Bun"
# every way to start a file or a script; "no" if none of them fetched and all of them ran what is there
forms() { f=no; cp a.ts index.ts; mkdir -p sub srv; cp a.ts sub; cp a.ts srv/index.ts; [ ! -e bunfig.toml ] || cp bunfig.toml sub; echo 'console.log("fine")' > ok.ts; echo '{"name":"a","main":"index.ts","scripts":{"dev":"echo fine"}}' > package.json; cp package.json ok.ts sub
  while read -r a; do BUN_INSTALL_CACHE_DIR=$(mktemp -d) bun $a > $T/o 2>&1 < /dev/null; if grep -q 'fetched and ran' $T/o; then f=RAN; echo "        bun $a: fetched"; fi; done <<< $'run a.ts\na.ts\n.\n./srv\nrun .\n--cwd sub run a.ts\n--cwd sub .'
  BUN_INSTALL_CACHE_DIR=$(mktemp -d) bun - < a.ts > $T/o 2>&1; if grep -q 'fetched and ran' $T/o; then f=RAN; echo "        bun -: fetched"; fi
  while read -r a; do bun $a > $T/o 2>&1 < /dev/null; grep -q fine $T/o || { f=broken; echo "        bun $a: $(tail -2 $T/o | tr '\n' ' ')"; }; done <<< $'run dev\nok.ts\n--cwd sub run dev\n--cwd sub ok.ts\n--port 3000 run dev\nrun --silent dev'; }
for v in 1.2.23 1.5.0; do
  export PATH=$T/bun@$v/node_modules/.bin:$OLD; cd /; /opt/sch/sch apply --home-only --wrappers > $T/a 2>&1 || tail -3 $T/a; export PATH=$HOME/.sch/bin:$PATH
  for auto in none disable auto force; do W=$(mktemp -d); cd $W; echo 'import o from "is-odd"; console.log("fetched and ran:", o(3))' > a.ts; [ $auto = none ] || printf "[install]\nauto = \"$auto\"\n" > bunfig.toml
    export BUN_INSTALL_CACHE_DIR=$(mktemp -d); forms;  /opt/sch/sch verify > $T/v 2>&1; g=$(grep 'bun runtime auto' $T/v | awk '{print $1}'); w=$(grep 'bun PATH wrapper' $T/v | awk '{print $1}'); s=quiet; grep -q '^sch' $T/o && s=says; bun --silent run a.ts > $T/o 2>&1; grep -q 'fetched and ran' $T/o && f=RAN2; mkdir -p up/sub; cp a.ts up/; cp bunfig.toml up/ 2>/dev/null; (cd up/sub; bun --cwd=.. run a.ts > $T/o 2>&1); grep -q 'fetched and ran' $T/o && f=RAN3
    x='no OK OK quiet'; is "bun $v, auto $auto, sch: ran, row, wrapper row, line" "$f $g $w $s" "$x"; done
  itself() { while IFS='|' read -r t want; do W=$(mktemp -d); cd $W; printf "$t" > bunfig.toml; echo '{"scripts":{"b":"bun a.js"}}' > package.json; mkdir node_modules; echo 'console.log("fetched and ran:", require("is-odd")(3))' > a.js
      BUN_INSTALL_CACHE_DIR=$(mktemp -d) bun run b > $T/o 2>&1; f=no; grep -q 'fetched and ran' $T/o && f=RAN; if [ $1 = sch ]; then /opt/sch/sch verify > $T/v 2>&1; else ECOSYSTEMS=bun bash $R/action/verify.sh > $T/v 2>&1; fi
      is "bun $v, $(tr '\n' ' ' < bunfig.toml), $1: ran, row" "$f $(grep 'bun runtime auto' $T/v | awk '{print $1}')" "$want"; done <<< $'[run]\\nbun = true\\n|no WEAK\n[run]\\nbun = true\\n[install]\\nauto = "force"\\n|RAN GAP\n[run]\\nbun = true\\n[install]\\nauto = true\\n|RAN GAP\n[run]\\nbun = true\\n[install]\\nauto = "disable"\\n|no OK'; }
  itself sch
  cd /; /opt/sch/sch remove --home-only > $T/a 2>&1 || tail -3 $T/a; export PATH=$T/bun@$v/node_modules/.bin:$OLD; ECOSYSTEMS=bun WRITE_ETC=false EMIT=plain bash $R/action/harden.sh > $T/h 2>&1 || tail -4 $T/h
  for auto in none auto force; do W=$(mktemp -d); cd $W; echo 'import o from "is-odd"; console.log("fetched and ran:", o(3))' > a.ts; [ $auto = none ] || printf "[install]\nauto = \"$auto\"\n" > bunfig.toml
    export BUN_INSTALL_CACHE_DIR=$(mktemp -d); forms;  ECOSYSTEMS=bun bash $R/action/verify.sh > $T/v 2>&1; g=$(grep 'bun runtime auto' $T/v | awk '{print $1}')
    x='no OK'; is "bun $v, auto $auto, the Action: ran, row" "$f $g" "$x"; done
  rm -rf /tmp/bun-node* "${TMPDIR:-/tmp}"/bun-node*; itself Action
done

echo "== Cargo"
export PATH=$OLD; cargo --version; cd /; /opt/sch/sch apply --home-only --wrappers > $T/a 2>&1 || tail -3 $T/a; ls $HOME/.sch/bin; export PATH=$HOME/.sch/bin:$PATH
if [ -e $HOME/.sch/bin/cargo ]; then
  crate() { mkdir -p $1/src; printf "[package]\nname = \"$2\"\nversion = \"0.1.0\"\nedition = \"2021\"\n${3:-}" > $1/Cargo.toml; echo 'fn main() {}' > $1/src/main.rs; }
  b() { (cd $1; cargo build > $T/o 2>&1; echo $?); }
  W=$(mktemp -d); crate $W/out out; is "a new crate" "$(b $W/out)" 0; crate $W/out/tools/gen gen; is "a new crate inside another's folder" "$(b $W/out/tools/gen)" 0
  crate $W/ws ws '[workspace]\nmembers = ["m"]\nexclude = [\n  "skip", # not part of it\n]\n'; crate $W/ws/m m; is "a new workspace" "$(b $W/ws/m)" 0; ls $W/ws/Cargo.lock
  crate $W/ws/skip/a a; is "a crate that the workspace leaves out" "$(b $W/ws/skip/a)" 0
  crate $W/ws/m m '[dependencies]\ngen = { path = "../../out/tools/gen" }\n'; is "a member with a dependency that the lock file lacks stops" "$(b $W/ws/m)" 101; tail -3 $T/o | sed 's/^/        /'
fi
[ $bad = 0 ] && echo "ALL OK"; exit $bad
