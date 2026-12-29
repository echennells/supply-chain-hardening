set -e
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update >/dev/null; apt-get -qq install -y curl xz-utils python3 git sudo ca-certificates >/dev/null 2>&1
useradd -m -s /bin/bash ann; echo 'ann ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ann
curl -fsSL https://nodejs.org/dist/latest-v24.x/ -o /tmp/list; F=$(grep -o 'node-v24[0-9.]*-linux-x64.tar.xz' /tmp/list | head -1)
curl -fsSL "https://nodejs.org/dist/latest-v24.x/$F" | tar xJ --no-same-owner -C /usr/local --strip-components=1
npm install -g --silent npm@12.2.3; for v in 12.29.0 11.29.1; do npm install -g --silent --prefix /opt/pnpm-$v pnpm@$v; done
node --version; npm --version
install -m 755 "$1/try/sch-linux" /usr/local/bin/sch
mkdir -p /opt/t; cp "$1/try/facts.py" "$1/tests/windows/registry.py" /opt/t/
cd /home/ann; sudo -u ann -H sch apply 2>&1 | tail -4
sudo -u ann -H python3 -B /opt/t/facts.py /opt/t 12.29.0 11.29.1
