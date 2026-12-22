set -eu
# A user installation survives the verifier's sanitized child environment.
gem install --user-install --local "/opt/tools/bundler-$1/bundler.gem" --no-document
bindir=$(ruby -rrubygems -e 'print Gem.user_dir')
export PATH="$bindir/bin:$PATH"
ruby /suite/bundle.rb "$1"
