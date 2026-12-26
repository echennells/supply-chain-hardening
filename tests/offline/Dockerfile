# Linux amd64 test environment. The tools under test are mounted separately.
FROM docker.io/library/debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 php-cli php-mbstring php-xml strace \
    && rm -rf /var/lib/apt/lists/* \
    && python3 --version && php --version && strace -V \
    && useradd --uid 1001 --no-create-home --home-dir /home/lab lab
WORKDIR /home/lab
USER 1001
