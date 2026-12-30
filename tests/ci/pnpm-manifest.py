# pnpm-manifest.py READER: what the reader in action/harden.sh and files/verify-probes.sh
# takes from a package.json, package.json5 and package.yaml: the version in packageManager
# and in devEngines, or "E" for a file that may name a pnpm and is not read exactly.
import os, sys, tempfile

exec(open(sys.argv[1], encoding="utf-8").read())
T = [
    ("package.yaml","name: a\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","name: a\n# packageManager: pnpm@9.15.9\npackageManager: \"pnpm@10.28.0\" # packageManager: pnpm@9.1.1\n",("10.28.0",None)),
    ("package.yaml","'packageManager':   'pnpm@9.15.9+sha512.abc'\r\n",("9.15.9",None)),
    ("package.yaml","packageManager: &x pnpm@9.15.9\n","E"),
    ("package.yaml","packageManager: >-\n  pnpm@9.15.9\n","E"),
    ("package.yaml","packageManager:\n  pnpm@9.15.9\n","E"),
    ("package.yaml","x: &x pnpm@9.15.9\npackageManager: *x\n","E"),
    ("package.yaml","description: |\n  packageManager: pnpm@9.15.9\npackageManager: pnpm@10.34.10\n","E"),
    ("package.yaml","description: |\n  some text: here\n   # no\npackageManager: pnpm@10.34.10\n",("10.34.10",None)),
    ("package.yaml","config:\n  packageManager: pnpm@8.0.0\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","config:\n  packageManager: pnpm@8.0.0\n",(None,None)),
    ("package.yaml","devEngines:\n  packageManager:\n    name: pnpm\n    version: ^9.15.0\nversion: 1.0.0\n",(None,"9.15.0")),
    ("package.yaml","devEngines:\n  runtime:\n    name: node\n    version: 8\n  packageManager:\n    version: 9.15.9\n    name: pnpm\nversion: 1.0.0\n",(None,"9.15.9")),
    ("package.yaml","devEngines:\n  runtime: {name: node, version: 22}\nscripts:\n  x: pnpm run y\nversion: 1.0.0\n",(None,None)),
    ("package.yaml","devEngines:\n  packageManager: {name: pnpm, version: 10.34.10}\npnpm: {neverBuiltDependencies: []}\nversion: 1.0.0\n",(None,"10.34.10")),
    ("package.yaml","devEngines: {packageManager: {name: pnpm, version: \">=9 <10\"}, runtime: {name: node}}\n",(None,"9.0.0")),
    ("package.yaml","devEngines: {\n  packageManager: {name: pnpm, version: 9.15.9}\n}\n","E"),
    ("package.yaml","devEngines:\n  packageManager:\n  - name: pnpm\n    version: 9.15.9\n","E"),
    ("package.yaml","devEngines:\n  packageManager:\n    - name: pnpm\n      version: 9.15.9\n","E"),
    ("package.yaml","files:\n- a\n- b: c\n  d: e\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","files:\n  - a\n  - b\nkeywords: [a, 'b', c d]\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","---\nname: a\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","  name: a\n  packageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","dependencies:\n  '@a/b': ^1.0.0\n  c: https://x.invalid/a#b\n  d: file:./x\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","{name: a, packageManager: pnpm@9.15.9}\n",("9.15.9",None)),
    ("package.yaml","{name: a, homepage: https://x.invalid, packageManager: pnpm@9.15.9}\n","E"),
    ("package.yaml","name: &x a\nother: *x\n",(None,None)),
    ("package.yaml","? packageManager\n: pnpm@9.15.9\n","E"),
    ("package.yaml","",(None,None)),
    ("package.json5","{name: 'a', packageManager: 'pnpm@9.15.9'}",("9.15.9",None)),
    ("package.json5","{name:'a', description: 'fix # 1', packageManager: 'pnpm@9.15.9',\n // x\n}",("9.15.9",None)),
    ("package.json5","{name:'a', // packageManager: 'pnpm@9.15.9'\n version: '1.0.0', x: .5,}",(None,None)),
    ("package.json5","{name:'a', // packageManager: 'pnpm@9.15.9'\n version: '1.0.0', x: [1, 2.5e3, true,],}",(None,None)),
    ("package.json5","{packageManager: /* x */ 'pnpm@9.15.9', devEngines: {runtime: {name: 'node', version: '8'}}, version: '1.0.0', homepage: 'https://x.invalid//a'}",("9.15.9",None)),
    ("package.json5","{homepage: \"https://x.invalid//a\", devEngines: {packageManager: [{name: 'npm', version: '10'}, {name: 'pnpm', version: '^9'}]}}",(None,"9.0.0")),
    ("package.json5","{a: 'it\\'s', packageManager: 'pnpm@9.15.9'}","E"),
    ("package.json5","{a: 'it\\'s'}",(None,None)),
    ("package.json5","nothing",(None,None)),
    ("package.json5","[1]",(None,None)),
    ("package.json","{\"packageManager\": \"pnpm@9.15.9+sha\", \"devEngines\": {\"packageManager\": {\"name\": \"pnpm\", \"version\": \"9\", \"onFail\": \"warn\"}}}",("9.15.9",None)),
    ("package.json","{\"packageManager\": \"yarn@4.9.4\", \"devEngines\": [1]}",(None,None)),
    ("package.json","[]",(None,None)),
    ("package.json","{\"packageManager\": {}}","E"),
]
bad = 0
d = tempfile.mkdtemp()
for name, text, want in T:
    p = os.path.join(d, name)
    with open(p, "w", newline="", encoding="utf-8") as f:
        f.write(text)
    try:
        got = pnpms(manifest(p))
    except ValueError:
        got = "E"
    if got != want:
        bad += 1
        print("BAD", name, repr(text), got, want)
print(len(T), "cases,", bad, "bad")
sys.exit(bad > 0)
