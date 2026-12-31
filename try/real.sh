# The shell tests of the Action with the tools a GitHub machine has.
set -u; go version; npm install --silent --no-fund --no-audit --prefix $HOME/b bats@1.13.0 > /dev/null 2>&1; export PATH=$HOME/b/node_modules/.bin:$PATH; bats --version
[ "$(uname)" = Linux ] || { echo "Linux only"; exit 0; }
for i in 1 2; do bats --timing tests/ci/17-host-differences.bats || bad=1; done; echo "bad=${bad:-0}"
