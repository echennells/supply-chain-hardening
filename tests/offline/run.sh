#!/bin/sh
# Run from the project root. Each invocation gets a private, disposable home.
set -eu
: "${IMAGE:?supply the local image}" "${TOOLS:?supply the staged tools directory}" "${SCH_BIN:?supply the sch build}"
test "$(id -u)" != 0
test -x "$SCH_BIN"
python3 -I -B tests/offline/prepare.py --check-pip "$TOOLS/pip.whl"
export UV_BIN="$TOOLS/uv"
sh tests/uv/run.sh

offline() {
    timeout 600 podman run --rm --pull=never --network none --http-proxy=false \
        --user 1001 --cap-drop=all --security-opt=no-new-privileges --read-only \
        --memory 1g --pids-limit=120 --cpus=2 --tmpfs /tmp:rw,size=192m,mode=1777 \
        --mount=type=volume,destination=/home/lab,U=true --workdir /home/lab \
        --name "${TEST_PREFIX:-sch}-offline-$$" \
        -v "$SCH_BIN:/opt/sch:ro" -v "$PWD/tests/composer/offline.py:/tracing.py:ro" \
        --entrypoint /usr/bin/env "$@"
}

for mode in native xdg; do
    offline -v "$TOOLS/pip.whl:/pip.whl:ro" -v "$PWD/tests/pip/offline.py:/check.py:ro" \
        "$IMAGE" -i HOME=/home/lab PATH=/usr/bin:/bin \
        /usr/bin/python3 -I -B /check.py debian13 "$mode" 26.3.1
done
offline -v "$PWD/internal/composer/composer.sha256:/manifest:ro" \
    -v "$TOOLS/composer:/archives:ro" "$IMAGE" -i HOME=/home/lab PATH=/usr/bin:/bin \
    /usr/bin/python3 -I -B /tracing.py /opt/sch /manifest /archives
