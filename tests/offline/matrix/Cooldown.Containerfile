# Use the same pinned toolchain as the native Cargo comparison.
ARG RUST_IMAGE
FROM ${RUST_IMAGE} AS inputs
ENV CARGO_HOME=/tmp/cache HOME=/tmp CARGO_TARGET_DIR=/tmp/target
USER 1001
WORKDIR /tmp
COPY cooldown.txt .
RUN set -eu; while read -r version digest; do \
        curl --proto '=https' -fsS --retry 2 "https://static.crates.io/crates/cargo-cooldown/cargo-cooldown-$version.crate" -o package; \
        echo "$digest  package" | sha256sum -c -; \
        tar xzf package --no-same-owner; \
        cargo fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "cargo-cooldown-$version/Cargo.toml"; \
    done <cooldown.txt

FROM inputs AS builder
RUN --network=none set -eu; mkdir /tmp/binaries; while read -r version digest; do \
        cargo build -j 2 --frozen --profile dev --bin cargo-cooldown --config profile.dev.debug=0 \
            --target x86_64-unknown-linux-gnu --manifest-path "cargo-cooldown-$version/Cargo.toml"; \
        mkdir "/tmp/binaries/$version"; \
        cp /tmp/target/x86_64-unknown-linux-gnu/debug/cargo-cooldown "/tmp/binaries/$version/"; \
    done <cooldown.txt

FROM ${RUST_IMAGE}
COPY --from=builder /tmp/binaries /opt/cooldown
USER 1001
