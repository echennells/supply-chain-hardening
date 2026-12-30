#!/bin/bash
# The wrappers with real tools on a machine of GitHub. Every line OK or FAILED.
set -u
bad=0; T=$HOME/t; mkdir -p $T/bin; cd "$HOME"
ok() { local w=$1; shift; if "$@"; then echo "OK      $w"; else echo "FAILED  $w"; tail -8 /tmp/o | sed 's/^/        | /'; bad=1; fi; }
rc() { local want=$1; shift; ( "$@" ) > /tmp/o 2>&1; local got=$?; [ "$want" = "$got" ] || { echo "        rc $got, want $want" >> /tmp/o; return 1; }; }
says() { grep -qF -- "$1" /tmp/o; }
npmi() { npm install --silent --no-fund --no-audit "$@" > /tmp/npm.log 2>&1 || { echo "npm install $*: failed"; tail -5 /tmp/npm.log; }; }
echo "== tools"; uname -sm
npmi --prefix $T/bun bun@1.4.5 --allow-scripts=bun; npmi --prefix $T/oldbun bun@1.1.43; for v in 2.4.4 2.5.6 2.8.2 2.9.10; do npmi --prefix $T/deno$v deno@$v; done
curl -fsSL https://getcomposer.org/download/2.11.4/composer.phar -o $T/bin/composer; chmod 755 $T/bin/composer
for d in bun oldbun deno2.4.4 deno2.5.6 deno2.8.2 deno2.9.10; do [ -d $T/$d/node_modules ] && (cd $T/$d/node_modules/bun 2>/dev/null && node install.js >/dev/null 2>&1; cd $T/$d/node_modules/deno 2>/dev/null && node install.cjs >/dev/null 2>&1); done
chmod -R go-w $T; NODE=$(dirname "$(command -v node)"); PHP=$(dirname "$(command -v php || echo /usr/bin/php)")
mkdir $T/cargo
if [ "$(uname)" = Darwin ]; then R=$(dirname "$(rustup which cargo)"); ln -s $R/cargo $T/cargo/cargo; ln -s $R/rustc $T/cargo/rustc; brew install php > /tmp/brew 2>&1 || tail -3 /tmp/brew; PHP=/opt/homebrew/bin; mkdir $T/php; ln -s $PHP/php $T/php/php; PHP=$T/php
else ln -s "$(command -v cargo)" $T/cargo/cargo; ln -s "$(command -v rustup)" $T/cargo/rustc 2>/dev/null; sudo mv /usr/bin/composer /usr/local/bin/composer /tmp/ 2>/dev/null; fi
base() { echo "$T/cargo:$HOME/.cargo/bin:$T/bin:$T/${1:-bun}/node_modules/.bin:$T/deno${2:-2.9.10}/node_modules/.bin:$NODE:$PHP:/usr/bin:/bin:/usr/sbin:/sbin"; }
export PATH=$(base); cargo -V; composer --version --no-interaction 2>/dev/null | head -1; bun --version; deno --version | head -1; $T/oldbun/node_modules/.bin/bun --version
SCH=/opt/sch/sch; before=$(cd $HOME && find . -path ./t -prune -o -path ./.npm -prune -o -path ./.composer -prune -o -path ./.cache -prune -o -type f -print 2>/dev/null | grep -v 'runners/\|/work/\|/actions-runner/' | sort | shasum | cut -c1-12)

echo "== plain --wrappers leaves Composer out"
ok "apply --home-only --wrappers" rc 0 $SCH apply --home-only --wrappers
cat /tmp/o | grep -i wrapper | cut -c1-200; ok "it says why" says "no wrapper for Composer"
ok "and there is none" test ! -e ~/.sch/bin/composer
ok "sch exec starts all the same" rc 0 $SCH exec -- composer --version
ok "remove" rc 0 $SCH remove --home-only

echo "== an agent's machine"
ok "apply --agent-host" rc 0 $SCH apply --agent-host --uv-exclude-newer-env=false --python-safe-path=false --accept-overwrite=/etc/pip.conf
grep -v '^note\|created\|unchanged' /tmp/o | cut -c1-260 | head -20; ls ~/.sch/bin | tr '\n' ' '; echo; cat ~/.sch/bin/.policy.json
W=$HOME/.sch/bin; export PATH=$W:$(base)
mkdir ~/w; cd ~/w
ok "cargo new and build" rc 0 bash -c 'cargo new hello && cd hello && cargo build && cargo run'
ok "cargo test and check with the lock file" rc 0 bash -c 'cd hello && cargo test && cargo check'
echo 'itoa = "1.0.11"' >> hello/Cargo.toml
ok "a dependency written by hand stops" rc 101 bash -c 'cd hello && cargo build'
ok "with a word about the flag" says 'cargo update --workspace'
ok "that command ends it" rc 0 bash -c 'cd hello && cargo update --workspace && cargo build'
ok "cargo add, then build" rc 0 bash -c 'cd hello && cargo add ryu@1.0.18 && cargo build'
ok "a library without a lock file" rc 0 bash -c 'git clone -q --depth 1 https://github.com/dtolnay/itoa && cd itoa && cargo check'
printf 'all: a b\na b:\n\t+cd hello && cargo build --target-dir ../$@\n' > Makefile
ok "a job server of make" rc 0 make -j2
if command -v php >/dev/null; then
mkdir c && cd c; printf '{"name":"a/b","require":{"php":">=7"},"scripts":{"say":"echo said","check":"echo checked","post-autoload-dump":"echo HOOK"},"config":{"allow-plugins":true}}' > composer.json
ok "composer up" rc 0 composer up --no-interaction; ok "without the project's hook" bash -c '! grep -q ^HOOK /tmp/o'
ok "a script with an option" rc 0 composer say --filter Foo; ok "which gets it" says "said"
grep -F said /tmp/o | head -2
ok "a script named check is refused" rc 126 composer check; ok "with the way out" says "composer run-script NAME"
ok "and runs that way" rc 0 composer run-script check; ok "it did" says checked
ok "composer req" rc 0 composer req psr/log --no-interaction; ok "it is there" test -d vendor/psr/log
cd ..
else echo 'no PHP here'; fi
echo 'console.log("local")' > l.ts; echo 'import n from "is-number"; console.log(n(5));' > i.ts
ok "bun run of a local file" rc 0 bun run l.ts
ok "bun run that would fetch stops" rc 1 bun run i.ts
ok "bunx that would fetch stops" rc 1 bunx cowsay@1.5.0 hi
ok "deno run" rc 0 deno run l.ts; ok "deno check" rc 0 deno check l.ts; ok "deno info" rc 0 deno info l.ts
ok "deno x without install scripts" rc 0 deno x -A npm:cowsay@1.5.0 hi
ok "a pipe reaches the tool" rc 0 bash -c 'bun run /dev/stdin < l.ts; cat <(echo x) >/dev/null && deno run <(cat l.ts)'
$SCH verify > /tmp/v 2>/dev/null; grep 'PATH wrapper\|bun runtime\|bunx fetch' /tmp/v | cut -c1-170

echo "== old versions"
for v in 2.4.4 2.5.6 2.8.2; do
  export PATH=$(base bun $v); $SCH apply --agent-host --uv-exclude-newer-env=false --python-safe-path=false --accept-overwrite=/etc/pip.conf >/tmp/a 2>&1 || echo "apply rc $?"
  cat ~/.sch/bin/.policy.json; export PATH=$W:$PATH; ok "Deno $v: run" rc 0 deno run l.ts; ok "Deno $v: check, info, eval" rc 0 bash -c 'deno check l.ts && deno info l.ts && deno eval "1"'
  ok "Deno $v: x is refused" rc 126 deno x npm:cowsay@1.5.0 hi
  $SCH verify 2>/dev/null | grep 'deno PATH wrapper'; ok "Deno $v: WEAK" bash -c "$SCH verify 2>/dev/null | grep 'deno PATH wrapper' | grep -q WEAK"
done
export PATH=$W:$(base oldbun)
ok "bun 1.1.43: bunx fetches in spite of the flag" rc 0 bunx --no-install cowsay@1.5.0 hi
ok "bun 1.1.43: verify says GAP" bash -c "$SCH verify 2>/dev/null | grep 'bunx fetch-and-execute' | grep -q GAP"

echo "== a tool that goes away, and odd PATHs"
export PATH=$(base); $SCH apply --agent-host --uv-exclude-newer-env=false --python-safe-path=false --accept-overwrite=/etc/pip.conf >/tmp/a 2>&1 || echo "apply rc $?"
mv $T/bin/composer /tmp/composer.gone
ok "the agent starts" rc 0 $SCH exec -- bun --version
ok "apply works" rc 0 $SCH apply --agent-host --uv-exclude-newer-env=false --python-safe-path=false --accept-overwrite=/etc/pip.conf
ok "the wrapper says not installed" rc 127 $W/composer install
for q in "$PATH:" "$PATH:./node_modules/.bin" "$PATH:~/bin"; do ok "PATH ending in ${q##*:}" env PATH="$q" $SCH preflight --agent-host > /tmp/o 2>&1; done
mv /tmp/composer.gone $T/bin/composer
ok "remove" rc 0 $SCH remove
ls -la ~/.sch 2>/dev/null
after=$(cd $HOME && find . -path ./t -prune -o -path ./.npm -prune -o -path ./.composer -prune -o -path ./.cache -prune -o -path ./w -prune -o -type f -print 2>/dev/null | grep -v 'runners/\|/work/\|/actions-runner/' | sort | shasum | cut -c1-12)
echo "home before $before after $after (Cargo and Deno keep caches of their own)"
[ $bad = 0 ] && echo "ALL OK"; exit $bad
