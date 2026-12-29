#!/bin/bash
# wsl.sh PART DRIVE: one part of wsl.ps1, inside a distribution. DRIVE is the
# folder of the test on the drive of Windows, such as /mnt/c/schwsl.
drive=$2 failed=0
if [ "$1" = variables ]; then
  env | grep -q '^NPM_CONFIG_MIN_RELEASE_AGE=' && echo has || echo 'has not'
  exit
fi
unset "${!NPM_CONFIG_@}" "${!npm_config_@}"
check() { # WHAT COMMAND...
  local what=$1; shift
  if "$@"; then echo "ok      $what"; else echo "FAILED  $what"; failed=1; fi
}
not() { ! "$@"; }
has() { grep -qF -- "$2" <<< "$1"; }
row() { sch verify --verbose | grep -F -A3 -- "$1"; } # the row and its detail
# Everything that sch could change, without the times of folders.
state() { list | sha256sum; }
list() {
  sudo ls /var/lib/supply-chain-hardening 2>&1
  sudo find /etc /usr/local /root "$HOME" /opt -xdev \( -path "$HOME/.npm" -o -path "$HOME/.cache" -o -path "$HOME/.sudo_as_admin_successful" -o -path /usr/local/lib/node_modules \) -prune -o -printf '%M %u:%g %l %p\n' -type f -exec sha256sum {} + | sort
}

case $1 in
setup)
  install -o root -g root -m 0755 "$drive/sch" /usr/local/bin/sch
  id ann > /dev/null 2>&1 || useradd -m -s /bin/bash ann
  echo 'ann ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ann
  . /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"
  check 'there is a sudo' command -v sudo
  ;;
node)
  sudo apt-get -qq update > /dev/null; sudo apt-get -qq install -y libatomic1 > /dev/null 2>&1 # Node 26 needs it
  sudo tar -xzf "$drive/node.tgz" -C /usr/local --strip-components=1 --no-same-owner
  check "npm $(npm --version) of Linux comes before that of Windows" test "$(command -v npm)" = /usr/local/bin/npm
  ;;
copy) # the only npm in PATH is that of Windows
  npm=$(command -v npm)
  check "a shell finds the npm of Windows, $npm" has "$npm" /mnt/c/
  before=$(state)
  said=$(sch preflight 2>&1)
  check 'preflight names it' has "$said" 'npm here is the one of Windows, '
  check 'its version decides nothing' not has "$said" 'npm install scripts:'
  check 'preflight changes nothing' test "$before" = "$(state)"
  sch apply > /dev/null; check 'apply ends well' test $? = 0
  check 'verify does not ask it for the settings of Linux' has "$(row 'npm age gate')" 'of Windows, '
  sch remove > /dev/null
  check 'everything is as it was' test "$before" = "$(state)"
  ;;
root) # the account is root, for which sch looks at no session
  before=$(state)
  check 'a shell of root finds the npm of Windows' has "$(command -v npm)" /mnt/c/
  for c in preflight apply verify; do
    said=$(sch $c 2>&1); check "$c as root ends well" test $? = 0
    check 'and says how to see which npm it is' has "$said" 'in WSL, npm or another tool can be the copy of Windows'
  done
  check 'which is in no row' not has "$(sch verify --json)" 'in WSL'
  sch remove > /dev/null
  check 'everything is as it was' test "$before" = "$(state)"
  ;;
bashrc) # an npm that only ~/.bashrc puts into PATH, as nvm does
  mkdir -p ~/own; printf '#!/bin/sh\necho 11.21.3\n' > ~/own/npm; chmod 755 ~/own/npm
  echo 'PATH=$HOME/own:$PATH' >> ~/.bashrc
  ;;
roundtrip)
  for how in '' --home-only; do
    before=$(state)
    sch preflight $how > /dev/null; check "preflight $how ends well" test $? = 0
    check 'and changes nothing' test "$before" = "$(state)"
    said=$(sch apply $how 2>&1); check "apply $how ends well" test $? = 0 || echo "$said"
    said=$(sch apply $how 2>&1); check 'a second apply writes nothing' not grep -qE '^(created|replaced)' <<< "$said"
    check 'npm waits' has "$(row 'npm age gate')" 'reports 2 day(s)'
    mkdir -p "$drive/project"; echo '{"name":"x","version":"1.0.0"}' > "$drive/project/package.json"
    check 'and in a project on the drive of Windows' has "$(cd "$drive/project" && row 'npm age gate')" 'reports 2 day(s)'
    sch remove $how > /dev/null; check "remove $how ends well" test $? = 0
    check 'everything is as it was' test "$before" = "$(state)"
  done
  ;;
metadata)
  mkdir -p "$drive/planted" "$drive/home"
  printf '#!/bin/sh\ntouch /tmp/planted\necho 10.9.9\n' > "$drive/planted/npm"
  printf '\n[automount]\noptions=metadata,umask=22,fmask=11\n' | sudo tee -a /etc/wsl.conf > /dev/null
  ;;
planted) # the drive is mounted with the option metadata
  sudo chmod 755 "$drive/planted/npm"
  looks=$(stat -c '%U %a' "$drive/planted")
  check "a folder there looks as if no other account could write in it, $looks" grep -qE '^(ann|root) 755$' <<< "$looks"
  PATH="$drive/planted:$PATH" sch preflight --home-only > /dev/null
  check 'preflight starts no program from there' not test -e /tmp/planted
  "$drive/planted/npm" > /dev/null
  check 'though it could' test -e /tmp/planted
  said=$(HOME=$drive/home sch apply --home-only 2>&1)
  check 'a home folder there is refused, with the reason' has "$said" 'on a drive of Windows'
  check 'and nothing is left in it' test -z "$(ls -A "$drive/home")"
  ;;
wsl2) # applied here, and then the distribution is changed to WSL 1
  mkdir -p ~/.cache; list | grep -v ' /etc/alternatives/' > ~/.cache/before
  ls -l /etc/alternatives > ~/.cache/links0
  sch apply > /dev/null; check 'apply ends well' test $? = 0
  ;;
wsl1)
  before=$(state)
  for c in preflight apply remove 'remove --home-only'; do
    said=$(sch $c 2>&1); check "$c ends with an error" not test $? = 0
    check 'which says that this is WSL 1' has "$said" 'This is so in WSL 1'
    check 'and nothing is changed' test "$before" = "$(state)"
  done
  ;;
back) # in WSL 2 again
  # MEASURED on some machines: the change from WSL 1 to WSL 2 loses links in
  # /etc/alternatives. Seen only while the files of sch apply were there, also
  # when tar had put them there and sch never ran. So this folder is compared
  # with its state after the change, and a loss is said.
  ls -l /etc/alternatives > ~/.cache/links
  diff ~/.cache/links0 ~/.cache/links > /dev/null || echo "note    the change to WSL 2 lost $(diff ~/.cache/links0 ~/.cache/links | grep -c '^<.*->') links in /etc/alternatives"
  sch remove > /dev/null; check 'remove ends well' test $? = 0
  check 'everything is as it was' diff ~/.cache/before <(list | grep -v ' /etc/alternatives/')
  check 'remove leaves /etc/alternatives alone' diff ~/.cache/links <(ls -l /etc/alternatives)
  ;;
esac
exit $failed
