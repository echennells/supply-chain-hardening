#!/bin/bash
# Regenerate the v2 golden testdata of internal/{policy,render,npmrc,envfile,selfcheck}
# from v2 itself (tests/v2golden/generate.py says what is run). The exact command:
#
#   tests/v2golden/run.sh <scratch-dir>
#
# It needs podman and network access for pip, writes only under <scratch-dir>, and
# leaves the new testdata in <scratch-dir>/out/internal/...; copy that over the
# worktree's internal/ to update the goldens (git diff then shows every change).
#
# Pinned: python:3.12 (Debian; GNU bash, sed and coreutils run files/user-config.sh),
# ansible-core 2.21.7 renders the goldens and runs blockinfile, ansible-core 2.18.20
# renders the same cases again and runs blockinfile as the cross-check, jinja2 3.1.6.
# The 2.18 render must equal the 2.21 one byte for byte (cmp below), or this fails.
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mkdir -p "$1" && cd "$1" && pwd)
mkdir -p "$scratch/py" "$scratch/out" "$scratch/out218"
rm -rf "$scratch/out/internal" "$scratch/out218/internal" "$scratch/work" "$scratch/work218"
podman run --rm --name "sch-v220-s3c-gen-$$" \
  -v "$here:/src:ro,Z" -v "$scratch:/s:Z" -e LC_ALL=C.UTF-8 \
  docker.io/library/python:3.12 bash -euo pipefail -c '
    for v in 2.21.7 2.18.20; do
      d=/s/py/ansible-$v
      [ -x "$d/bin/ansible-playbook" ] || { python -m venv "$d" && "$d/bin/pip" install -q "ansible-core==$v" "jinja2==3.1.6" "PyYAML==6.0.3"; }
    done
    py21=/s/py/ansible-2.21.7/bin/python; py18=/s/py/ansible-2.18.20/bin/python
    $py21 /src/tests/v2golden/generate.py --src /src --out /s/out --work /s/work \
      --ansible-playbook /s/py/ansible-2.21.7/bin/ansible-playbook --python-latest $py21 --python-218 $py18
    $py18 /src/tests/v2golden/generate.py --src /src --out /s/out218 --work /s/work218 --only-render \
      --ansible-playbook /s/py/ansible-2.18.20/bin/ansible-playbook --python-latest $py21 --python-218 $py18
    /s/py/ansible-2.21.7/bin/pip freeze > /s/out/pip-freeze-2.21.txt
    bash --version | head -1 > /s/out/bash-version.txt
  '
# The 2.18 cross-check: every rendered file the same (the manifest differs only in
# its meta.ansible line).
diff -r "$scratch/out/internal/render/testdata/v2/blobs" "$scratch/out218/internal/render/testdata/v2/blobs"
python3 - "$scratch" <<'EOF'
import json, sys
s = sys.argv[1]
a = json.load(open(s + "/out/internal/render/testdata/v2/manifest.json"))
b = json.load(open(s + "/out218/internal/render/testdata/v2/manifest.json"))
fa = [(c["name"], c.get("files"), c.get("refused"), c.get("doubly_exempt")) for c in a["cases"]]
fb = [(c["name"], c.get("files"), c.get("refused"), c.get("doubly_exempt")) for c in b["cases"]]
if fa != fb:
    sys.exit("ansible-core 2.18 and 2.21 rendered or refused different cases")
va = [(c["name"], c.get("values")) for c in a["cases"]]
vb = [(c["name"], c.get("values")) for c in b["cases"]]
if va != vb:
    sys.exit("ansible-core 2.18 and 2.21 derived different values")
print("cross-check: %d cases, ansible-core 2.18 == 2.21" % len(fa))
EOF
