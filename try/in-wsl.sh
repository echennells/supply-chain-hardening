#!/bin/bash
case $1 in
setup)
  useradd -m -s /bin/bash ann; echo 'ann ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ann
  grep -E 'mnt|drv' /proc/self/mountinfo ;;
quick)
  python3 - <<'P' > /tmp/blocks.sh
import re
t=open('/mnt/c/rel/README.md').read().split('## Windows')[0]
print("set -x")
for b in re.findall(r'```sh\n(.*?)```',t,re.S):
    if 'attestation' not in b:
        print(b.replace('https://github.com/echennells/supply-chain-hardening/releases/download/vX.Y.Z','file:///mnt/c/rel'))
P
  bash /tmp/blocks.sh 2>&1 | grep -vE '^(N/A|would|created|removed) ' | cut -c1-230 ;;
links)
  sch remove | tail -1
  mkdir -p /mnt/c/rel/w; printf 'registry=https://registry.npmjs.org/\n' > /mnt/c/rel/w/.npmrc; ln -s /mnt/c/rel/w/.npmrc ~/.npmrc
  mkdir -p /mnt/c/rel/w/cargo; ln -s /mnt/c/rel/w/cargo ~/.cargo
  for c in 'preflight --home-only' 'apply --home-only' 'apply --home-only --skip-refused' verify 'remove --home-only'; do echo "--- links to /mnt/c: $c"; sch $c 2>&1 | grep -E 'refused|^sch|drive|npm |cargo' | cut -c1-400; done
  rm ~/.npmrc ~/.cargo ;;
mounts)
  mkdir -p /mnt/share /mnt/meta /mnt/plan
  mount -t drvfs '\\localhost\C$\rel' /mnt/share; mount -t drvfs 'C:\rel' /mnt/meta -o metadata
  grep -E ' /mnt/(share|meta|c) ' /proc/self/mountinfo
  chown ann /mnt/share /mnt/meta 2>/dev/null
  for h in /mnt/share /mnt/meta /mnt/c/rel/w; do echo "--- HOME=$h"; su ann -c "HOME=$h sch apply --home-only" 2>&1 | grep -E 'refused|^sch' | cut -c1-300 | head -3; done ;;
esac
