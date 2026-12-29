#!/bin/bash
# Homebrew may build Deno and its dependencies from source on Intel.
# Use the versions in tests/privsep/Dockerfile for tools missing on this runner.
set -euo pipefail

work=$(mktemp -d "${RUNNER_TEMP:?}/intel-tools.XXXXXX")
bin="$work/bin"
mkdir "$bin"
cd "$work"

fetch() {
  local url=$1 sha=$2 file=$3
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 -o "$file" "$url"
  printf '%s  %s\n' "$sha" "$file" | shasum -a 256 -c -
}

if ! command -v deno >/dev/null; then
  fetch https://github.com/denoland/deno/releases/download/v2.9.8/deno-x86_64-apple-darwin.zip \
    4b2f5edd2639b7470f034238b321d7002d8dfb4726d8558f52c17afac370eb2c deno.zip
  unzip -p deno.zip deno > "$bin/deno"
  chmod 755 "$bin/deno"
fi

if ! command -v uv >/dev/null; then
  fetch https://github.com/astral-sh/uv/releases/download/0.13.10/uv-x86_64-apple-darwin.tar.gz \
    153e03197588204c04fc4c81cc4bafbfa4280222a385e4ee36a87aeec0ae63b4 uv.tar.gz
  tar -xzf uv.tar.gz
  install -m 755 uv-x86_64-apple-darwin/{uv,uvx} "$bin/"
fi

if ! command -v bun >/dev/null; then
  fetch https://github.com/oven-sh/bun/releases/download/bun-v1.4.5/bun-darwin-x64-baseline.zip \
    fb0121739a7e80e7511b6bfe4d2116422b48ba18a013acadef0c425348e95891 bun.zip
  unzip -p bun.zip bun-darwin-x64-baseline/bun > "$bin/bun"
  chmod 755 "$bin/bun"
  ln -s bun "$bin/bunx"
fi

if ! command -v composer >/dev/null; then
  fetch https://getcomposer.org/download/2.11.3/composer.phar \
    04f8b003da4e3a2459056591fbfebd02b4dc3e5adeb158616b90cf55a65113ec composer.phar
  install -m 755 composer.phar "$bin/composer"
fi

echo "$bin" >> "${GITHUB_PATH:?}"
