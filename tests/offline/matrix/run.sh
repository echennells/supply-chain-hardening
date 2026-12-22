#!/bin/bash
set -euo pipefail
: "${SCH_BIN:?path to the Linux binary}"
test "$(id -u)" != 0 && test -f "$SCH_BIN" && test -x "$SCH_BIN" || exit 2
SCH_BIN=$(realpath "$SCH_BIN")
cd "$(dirname "$0")"
family=$1
image=localhost/${TEST_PREFIX:-sch}-b22:$family
lab() {
    timeout --kill-after=15 300 podman run --rm --pull=never --network none --http-proxy=false \
        --user 1001:1001 --cap-drop=all --security-opt=no-new-privileges --read-only \
        --pids-limit=240 --cpus=2 --memory=1400m --tmpfs /tmp:rw,exec,size=384m,mode=1777 \
        --mount=type=volume,destination=/home/lab,U=true --workdir /home/lab \
        --name "${TEST_PREFIX:-sch}-matrix-$family-$$" -v "$SCH_BIN:/opt/sch:ro" \
        -v "$PWD/../../pip/offline.py:/pip-fixture.py:ro" -v "$PWD:/suite:ro" \
        --entrypoint /usr/bin/env "$image" -i HOME=/home/lab \
        LANG=C.UTF-8 PATH=/usr/local/bin:/usr/bin:/bin "$@"
}
cases=$(python3 -I -B matrix.py "$family")
while read -r tool version source; do
    echo "Testing $tool $version"
    case "$family" in
        js) lab python3 -B -E -s /suite/js.py "$tool" "$version" </dev/null ;;
        python) lab python3 -B -E -s /suite/python_tools.py "$tool" "$version" </dev/null ;;
        ruby) lab /bin/sh /suite/bundle.sh "$version" </dev/null ;;
        *) if [[ $family != cooldown ]]; then image=$source; fi
           lab /bin/sh /suite/system.sh "$tool" "$version" </dev/null
           echo "PASS $tool $version" ;;
    esac
done <<< "$cases"
