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
FROM docker.io/library/ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    ANSIBLE_INJECT_FACT_VARS=False \
    LANG=C.UTF-8 \
    RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

ARG NODE_VERSION=22
# The role's pin (defaults/main.yml cargo_cooldown_version).
ARG CARGO_COOLDOWN_VERSION=0.3.5

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv python3-setuptools \
      ansible \
      curl git ca-certificates sudo jq unzip xz-utils build-essential \
      php-cli php-mbstring php-zip \
      strace procps util-linux acl \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://deb.nodesource.com/setup_${NODE_VERSION}.x" | bash - \
    && apt-get install -y nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && node --version && npm --version

RUN userdel -r ubuntu 2>/dev/null || true; \
    useradd -m -s /bin/bash -u 1000 dev \
    && useradd -m -s /bin/bash -u 1001 mallory \
    && echo 'dev ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/dev \
    && chmod 0440 /etc/sudoers.d/dev \
    && mkdir -p /etc/cron.daily /etc/update-motd.d /opt/privsep/dist \
    && chmod 0755 /etc/cron.daily /etc/update-motd.d /opt/privsep /opt/privsep/dist

RUN curl -LsSf https://astral.sh/uv/install.sh \
      | env UV_INSTALL_DIR=/usr/local/bin INSTALLER_NO_MODIFY_PATH=1 sh \
    && uv --version

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | env CARGO_HOME=/usr/local/cargo sh -s -- -y --no-modify-path --profile minimal --default-toolchain stable \
    && chmod -R go-w /usr/local/rustup /usr/local/cargo \
    && cargo --version && rustc --version

RUN curl -sS https://getcomposer.org/installer \
      | php -- --install-dir=/opt/privsep/dist --filename=composer \
    && chmod 0755 /opt/privsep/dist/composer

USER dev
WORKDIR /home/dev
RUN cargo install --locked "cargo-cooldown@${CARGO_COOLDOWN_VERSION}" \
    && rm -rf ~/.cargo/registry/src ~/.cargo/registry/cache \
    && ~/.cargo/bin/cargo-cooldown --version
RUN curl -fsSL https://bun.sh/install | bash && ~/.bun/bin/bun --version
RUN curl -fsSL https://deno.land/install.sh | sh && ~/.deno/bin/deno --version
RUN mkdir -p ~/.local/bin && install -m 0755 /opt/privsep/dist/composer ~/.local/bin/composer
# The documented no-Ansible path, warmed so a run does not depend on PyPI for it.
RUN uv tool run --from 'ansible-core>=2.14' ansible-playbook --version

USER root
WORKDIR /
RUN install -m 0755 /home/dev/.bun/bin/bun /opt/privsep/dist/bun \
    && install -m 0755 /home/dev/.deno/bin/deno /opt/privsep/dist/deno

CMD ["bash"]
