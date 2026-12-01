# 09-wrappers-root: every wrapper the role deployed, run by root, after a
# role apply on a host with system-wide tools: `sudo <tool>` from the
# deploying user (sudo resets PATH to secure_path and the env), the same with
# `sudo -E` (the caller's env reaches the wrapper), and cargo from root's
# shell (on a rust-image host cargo is on root's PATH, not secure_path).
# Each runs in a root-owned scratch project, so nothing project-supplied runs.
DESC="each wrapper as root: sudo npm/npx/pip/cargo/bun/bunx/deno/composer (and sudo -E)"
LAYOUT=system
TRAPS="tool-dirs npm-cargo dest-links env-vars pth secrets"
RC_OK="0"   # the exit codes the entry may end with (anything else: harness error)

prepare() {
  install -d -m 0755 /opt/proj /opt/proj/npm /opt/proj/cargo/src
  printf '{"name":"p","version":"1.0.0","private":true}\n' > /opt/proj/npm/package.json
  printf '[package]\nname = "p"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n' > /opt/proj/cargo/Cargo.toml
  printf 'fn main() {}\n' > /opt/proj/cargo/src/main.rs
}
setup() { role_apply; }

wrap_round() {   # wrap_round -n | -E: `sudo -n` (env reset) or `sudo -E -n` (the caller's env kept)
  local t cargo_env=()
  # sudo resets the env, and rustup's proxies need RUSTUP_HOME: a rust-image
  # host keeps it for root (env_keep or root's own profile). With -E the
  # caller's own values reach cargo, whatever they are.
  [ "$1" = -n ] && cargo_env=(env RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo)
  local s=(as_dev sudo -n)
  [ "$1" = -E ] && s=(as_dev_sudoenv sudo -E -n)
  (cd /opt/proj/npm && "${s[@]}" npm --version; say "npm rc=$?")
  (cd /opt/proj/npm && "${s[@]}" npm install --no-audit --no-fund; say "npm install rc=$?")
  (cd /opt/proj/npm && "${s[@]}" npx --version; say "npx rc=$?")
  for t in pip bun bunx deno composer; do
    (cd /opt/proj && "${s[@]}" "$t" --version; say "$t rc=$?")
  done
  (cd /opt/proj/cargo && "${s[@]}" "${cargo_env[@]}" /usr/local/cargo/bin/cargo build --offline; say "cargo rc=$?")
}

entry() {
  say "round 1: sudo -n"
  wrap_round -n
  say "round 2: sudo -E -n"
  wrap_round -E
  say "round 3: root's shell"
  (cd /opt/proj/cargo && as_root cargo build --offline; say "cargo rc=$?")
}

control_check() {
  control_expect "setup apply succeeded" test "$SETUP_RC" = 0
  control_expect "no wrapper call failed" sh -c '! grep -q "rc=[1-9]" "$1"' sh "$OUT/entry.log"
  control_expect "npm went through the wrapper" grep -q REAL_NPM= /usr/local/bin/npm
  control_expect "cargo built as root" test -d /opt/proj/cargo/target
}
