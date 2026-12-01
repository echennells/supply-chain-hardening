# tests/privsep/Dockerfile: the privilege-separation harness's image.
#
# Tools and accounts only. The product tree and the harness itself are mounted
# at run time (tests/privsep/run.sh), so one image serves v2's bash and role
# and v3's binary, and editing either does not rebuild this.
#
# Accounts:
#   dev      uid 1000, the deploying user, passwordless sudo
#   mallory  uid 1001, another local account, no sudo: the attacker
#
# Tool layout ("user" layout, what tests/privsep/lib/layout.sh starts from):
#   node 22 + npm   /usr/bin, /usr/lib/node_modules (NodeSource, root-owned)
#   python3         /usr/bin/python3 (Ubuntu's), ansible from apt
#   uv              /usr/local/bin/uv (root-owned)
#   rust            rustup at /usr/local/rustup + /usr/local/cargo (the
#                   official rust image's paths, but root-owned 0755; the
#                   tool-dirs trap makes them 0777 as that image does)
#   cargo-cooldown  dev's ~/.cargo/bin, built by dev at the role's pin
#   bun, deno       dev's ~/.bun/bin and ~/.deno/bin (their installers)
#   composer        dev's ~/.local/bin (found only through PATH)
#   /opt/privsep/dist  staged copies for the "system" layout
# Every input is pinned (engineering rule 3.5): the base by digest, and each
# tool by version, with a checksum where the project publishes one. An upstream
# change can then only fail the build, never move a trap's target silently.
# Not pinned: Ubuntu's apt packages (the archive moves; a package that changes
# layout fails a trap loudly, see plant.py's absent_ok), and ansible-core,
# which scenario 02 resolves at run time exactly as AGENTS.md documents
# (`ansible-core>=2.14`); the image warms that cache at the version below.
FROM docker.io/library/ubuntu:24.04@sha256:9a04f13b3f80ef056361e30868593b1cfd2279fe19e4081cb93a90bf56819d6a

ENV DEBIAN_FRONTEND=noninteractive \
    ANSIBLE_INJECT_FACT_VARS=False \
    LANG=C.UTF-8 \
    RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

ARG NODE_MAJOR=22
ARG NODE_DEB=22.23.5-1nodesource1
ARG UV_VERSION=0.13.10
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ARG RUST_TOOLCHAIN=1.100.1
ARG BUN_VERSION=1.4.5
ARG DENO_VERSION=2.9.8
ARG COMPOSER_VERSION=2.11.3
ARG COMPOSER_SHA256=04f8b003da4e3a2459056591fbfebd02b4dc3e5adeb158616b90cf55a65113ec
ARG ANSIBLE_CORE_WARM=2.21.6
# The role's pin (defaults/main.yml cargo_cooldown_version), built --locked.
ARG CARGO_COOLDOWN_VERSION=0.3.5

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv python3-setuptools \
      ansible \
      curl git ca-certificates sudo jq unzip xz-utils build-essential \
      php-cli php-mbstring php-zip \
      strace procps util-linux acl \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash - \
    && apt-get install -y "nodejs=${NODE_DEB}" \
    && rm -rf /var/lib/apt/lists/* \
    && node --version && npm --version

RUN userdel -r ubuntu 2>/dev/null || true; \
    useradd -m -s /bin/bash -u 1000 dev \
    && useradd -m -s /bin/bash -u 1001 mallory \
    && echo 'dev ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/dev \
    && chmod 0440 /etc/sudoers.d/dev \
    && mkdir -p /etc/cron.daily /etc/update-motd.d /opt/privsep/dist \
    && chmod 0755 /etc/cron.daily /etc/update-motd.d /opt/privsep /opt/privsep/dist

RUN curl -LsSf "https://astral.sh/uv/${UV_VERSION}/install.sh" \
      | env UV_INSTALL_DIR=/usr/local/bin INSTALLER_NO_MODIFY_PATH=1 sh \
    && uv --version | grep -qx "uv ${UV_VERSION} .*"

RUN curl --proto '=https' --tlsv1.2 -fsSL -o /tmp/rustup-init \
      "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
    && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
    && chmod 0755 /tmp/rustup-init \
    && env CARGO_HOME=/usr/local/cargo /tmp/rustup-init -y --no-modify-path --profile minimal \
         --default-toolchain "${RUST_TOOLCHAIN}" \
    && rm -f /tmp/rustup-init \
    && chmod -R go-w /usr/local/rustup /usr/local/cargo \
    && cargo --version && rustc --version | grep -q "^rustc ${RUST_TOOLCHAIN} "

RUN curl -fsSL -o /opt/privsep/dist/composer "https://getcomposer.org/download/${COMPOSER_VERSION}/composer.phar" \
    && echo "${COMPOSER_SHA256}  /opt/privsep/dist/composer" | sha256sum -c - \
    && chmod 0755 /opt/privsep/dist/composer

USER dev
WORKDIR /home/dev
RUN cargo install --locked "cargo-cooldown@${CARGO_COOLDOWN_VERSION}" \
    && rm -rf ~/.cargo/registry/src ~/.cargo/registry/cache \
    && ~/.cargo/bin/cargo-cooldown --version
RUN curl -fsSL https://bun.sh/install | bash -s "bun-v${BUN_VERSION}" \
    && test "$(~/.bun/bin/bun --version)" = "${BUN_VERSION}"
RUN curl -fsSL https://deno.land/install.sh | sh -s "v${DENO_VERSION}" \
    && ~/.deno/bin/deno --version | grep -q "^deno ${DENO_VERSION} "
RUN mkdir -p ~/.local/bin && install -m 0755 /opt/privsep/dist/composer ~/.local/bin/composer
# The documented no-Ansible path, warmed so a run does not depend on PyPI for it.
RUN uv tool run --from "ansible-core==${ANSIBLE_CORE_WARM}" ansible-playbook --version

USER root
WORKDIR /
RUN install -m 0755 /home/dev/.bun/bin/bun /opt/privsep/dist/bun \
    && install -m 0755 /home/dev/.deno/bin/deno /opt/privsep/dist/deno

CMD ["bash"]
