# tests/endstate/Dockerfile: the end-state checks' Linux image. The privilege-
# separation image (tests/privsep/Dockerfile: dev, mallory, the package
# managers) plus zsh for the login matrix, and two more accounts for the
# readers check: member (in dev's group and in devs, the group a planted
# /etc/npmrc belongs to). nobody is Ubuntu's own.
ARG BASE=localhost/sch-v220-privsep:pinned
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends zsh \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1100 devs \
    && useradd -m -s /bin/bash -u 1002 -G dev,devs member \
    && zsh --version
