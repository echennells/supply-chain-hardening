# pnpm 10 and Cargo on a Mac: what sch verify says, and why there is no wrapper.
T=$HOME/t; mkdir -p $T; OLD=$PATH; npm install --silent --no-fund --no-audit --prefix $T/p pnpm@10.34.10 > /dev/null 2>&1
echo "== pnpm"; export PATH=$T/p/node_modules/.bin:$OLD
for t in '' 'name: a\n# packageManager: pnpm@9.15.9\n'; do W=$(mktemp -d); cd $W; [ -z "$t" ] || printf "$t" > package.yaml; echo "-- $W: $t"; /opt/sch/sch verify 2>&1 | grep -E 'pnpm' | cut -c1-700; done
echo "-- after an apply"; cd /; /opt/sch/sch apply --home-only 2>&1 | grep -i pnpm | head; W=$(mktemp -d); cd $W; printf 'name: a\n# packageManager: pnpm@9.15.9\n' > package.yaml; /opt/sch/sch verify 2>&1 | grep -E 'pnpm' | cut -c1-700
echo "== cargo"; export PATH=$OLD; cd /; echo "$PATH" | tr ':' '\n'; type -a cargo; for c in $(type -ap cargo); do ls -lL $c; ls -l $c; ls -ld $(dirname $c) $(dirname $(dirname $c)); done; id; /opt/sch/sch preflight --home-only --wrappers 2>&1 | tail -5; /opt/sch/sch verify 2>&1 | grep -i cargo | cut -c1-500
