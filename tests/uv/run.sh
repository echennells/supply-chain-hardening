#!/bin/sh
# Run from the repository root with a preloaded Python image and local binaries.
set -eu
: "${IMAGE:?supply the local test image}" "${UV_BIN:?supply uv 0.13.15}" "${SCH_BIN:?supply the sch build}"
test "$(id -u)" != 0
test -x "$UV_BIN" && test -x "$SCH_BIN" || exit 1
test "$(sha256sum <"$UV_BIN" | cut -d" " -f1)" = 47c768c92ed361f861eb2dad29f78737499b32cb5c4580cbac094fcba02d68b4
printf "sch SHA256 "
sha256sum <"$SCH_BIN"
# Keep fixture ownership and permissions independent of checkout umask.
fixture=$(mktemp -d)
trap 'rm -f "$fixture/uv.toml"; rmdir "$fixture"' EXIT
install -m 0644 tests/uv/system/uv.toml "$fixture/uv.toml"
chmod 0755 "$fixture"
for location in /etc/uv /etc/xdg/uv; do
  timeout 120 podman run --rm --pull=never --network none --http-proxy=false \
    --user 1001 --cap-drop=all --security-opt=no-new-privileges --read-only \
    --memory 1g --pids-limit=120 --cpus=2 --tmpfs /tmp:rw,size=128m,mode=1777 \
    --mount=type=volume,destination=/home/lab,U=true --workdir /home/lab \
    --name "${TEST_PREFIX:-sch}-uv-precedence-$$" \
    -v "$UV_BIN:/opt/bin/uv:ro" -v "$SCH_BIN:/opt/sch:ro" \
    -v "$fixture:$location:ro" -v "$PWD/tests/uv:/tests/uv:ro" \
    -v "$PWD/tests/pip/offline.py:/tests/pip/offline.py:ro" \
    --entrypoint /usr/bin/env "$IMAGE" -i HOME=/home/lab PATH=/opt/bin:/usr/bin:/bin \
    /usr/bin/python3 -I -B /tests/uv/offline.py
done
