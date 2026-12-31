# pnpm-manifest.py READER: what the reader in action/harden.sh and files/verify-probes.sh
# takes from a package.json, package.json5 and package.yaml: the version in packageManager
# and in devEngines, or "E" for a file that may name a pnpm and is not read exactly.
import os, sys, tempfile, time

exec(open(sys.argv[1], encoding="utf-8").read())
T = [
    ("package.yaml","name: a\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","name: a\n# packageManager: pnpm@9.15.9\npackageManager: \"pnpm@10.28.0\" # packageManager: pnpm@9.1.1\n",("10.28.0",None)),
    ("package.yaml","'packageManager':   'pnpm@9.15.9+sha512.abc'\r\n",("9.15.9",None)),
    ("package.yaml","packageManager: &x pnpm@9.15.9\n","E"),
    ("package.yaml","packageManager: >-\n  pnpm@9.15.9\n","E"),
    ("package.yaml","packageManager:\n  pnpm@9.15.9\n","E"),
    ("package.yaml","x: &x pnpm@9.15.9\npackageManager: *x\n","E"),
    ("package.yaml","description: |\n  packageManager: pnpm@9.15.9\npackageManager: pnpm@10.34.10\n",("10.34.10",None)),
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
    ("package.json5","{a: 'it\\'s', packageManager: 'pnpm@9.15.9'}",("9.15.9",None)),
    ("package.json5","{a: 'it\\'s'}",(None,None)),
    ("package.json5","nothing",(None,None)),
    ("package.json5","[1]",(None,None)),
    ("package.json","{\"packageManager\": \"pnpm@9.15.9+sha\", \"devEngines\": {\"packageManager\": {\"name\": \"pnpm\", \"version\": \"9\", \"onFail\": \"warn\"}}}",("9.15.9",None)),
    ("package.json","{\"packageManager\": \"yarn@4.9.4\", \"devEngines\": [1]}",(None,None)),
    ("package.json","[]",(None,None)),
    ("package.json","{\"packageManager\": {}}",(None,None)),
    ("package.yaml","name: a\nscripts:\n  test:unit: jest --x a:b\n  'a b': c\n  y: echo it's # don't\npackageManager: pnpm@9.15.9 # don't\n",("9.15.9",None)),
    ("package.yaml","devEngines:\n  packageManager:\n    name: pnpm # don't bump\n    version: \"9.15.9\" # don't bump\n",(None,"9.15.9")),
    ("package.yaml","x: &x\n  packageManager: pnpm@9.15.9\n<<: *x\n","E"),
    ("package.yaml","<<: {packageManager: pnpm@9.15.9}\n","E"),
    ("package.yaml","x: \"a\npackageManager: pnpm@12.31.0\ny: b\"\npackageManager: pnpm@9.15.9\n","E"),
    ("package.yaml","files:\n- \"a\npackageManager: pnpm@12.31.0\nz: \"\npackageManager: pnpm@9.15.9\n","E"),
    ("package.yaml","files:\n- b: |\n    t\n  c: \"\npackageManager: pnpm@12.31.0\nx: \"\npackageManager: pnpm@9.15.9\n","E"),
    ("package.yaml","files:\n- b: |\n    \"\n  c: d\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","files:\n- |\n  \"\n- - a\n  - b: {c: d}\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","a: b\n  packageManager: x\n","E"),
    ("package.yaml","\"packageManag\\x65r\": pnpm@9.15.9\n","E"),
    ("package.yaml","devEngines:\n  packageManager:\n    name: >-\n      pnpm\n    version: 9.15.9\n","E"),
    ("package.yaml","devEngines:\n  packageManager:\n    name: pnpm\n    version: >-\n      9.15.9\n","E"),
    ("package.yaml","packageManager: \"pnpm@ 9.15.9\"\n",("9.15.9",None)),
    ("package.yaml","author:\n  name: a\n  email: b@c.d\nrepository:\n  type: git\n  url: git+https://x.invalid/a.git\n  directory: p\npublishConfig:\n  exports:\n    .:\n      import: ./a.mjs\n    ./b: ./b.js\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","a: 1\r\rb: 2\rpackageManager: pnpm@9.15.9\r",("9.15.9",None)),
    ("package.yaml","a: 1\n---\npackageManager: pnpm@9.15.9\n","E"),
    ("package.yaml","pnpm:\n  neverBuiltDependencies: []\n",(None,None)),
    ("package.yaml","a:\n   b: 1\n  packageManager: x\n","E"),
    ("package.yaml","name: a\ndescription: a long\n  text that goes on\n",(None,None)),
    ("package.yaml","keywords:\n- a\n\n# x\n- b\ndevEngines:\n  packageManager:\n    name: npm\n    version: 9\n",(None,None)),
    ("package.json5","{a: 1, // x\rpackageManager: 'pnpm@9.15.9'}",("9.15.9",None)),
    ("package.json5","{a: 1, // x\u2028packageManager: 'pnpm@9.15.9'}","E"),
    ("package.json5","{a: \"/* \\\n\", packageManager: 'pnpm@9.15.9', b: '*/'}","E"),
    ("package.json5","{packageManag\\u0065r: 'pnpm@9.15.9'}","E"),
    ("package.json5","{\"packageManag\\u0065r\": \"pnpm@9.15.9\"}",("9.15.9",None)),
    ("package.json5","{\"packageManag\\x65r\": \"pnpm@9.15.9\"}","E"),
    ("package.json5","{'say \"x\"': 'a \"b\"', packageManager: 'pnpm@9.15.9'}",("9.15.9",None)),
    ("package.json5","{a: +1, b: .5, c: 1., d: -2e3, packageManager: 'pnpm@9.15.9'}",("9.15.9",None)),
    ("package.json5","{a: 0xff, packageManager: 'pnpm@9.15.9'}","E"),
    ("package.json5","{a: [1,], packageManager: 'pnpm@9.15.9',}",("9.15.9",None)),
    ("package.json","{\"x\": " + "1"*6000 + ", \"packageManager\": \"pnpm@9.15.9\"}",("9.15.9",None)),
    ("package.json","{\"packageManager\": \"pnpm@9.15.9\", \"devEngines\": {\"packageManager\": {}}}",("9.15.9",None)),
    ("package.json","{\"packageManager\": \"pnpm@9.15.9\", ",(None,None)),
    ("package.json","{ {{#if ts}} \"test\": \"echo \\\"Error: no test specified\\\" && exit 1\"}",(None,None)),
    ("package.json","{\"devEngines\": {\"packageManager\": {\"name\": \"pnpm\", \"version\": 9}}}",(None,"9.0.0")),
    ("package.yaml","scripts:\n  t: \"jest \\\"a b\\\" \\\\d \\u0041\"\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","scripts:\n  t: 'it''s'\n  u: {a: \"b \\\"c\\\"\"}\npackageManager: pnpm@9.15.9\n",("9.15.9",None)),
    ("package.yaml","scripts:\n  t: \"jest \\\"a\n    b\\\" \\n\"\n",(None,None)),
    ("package.yaml","scripts:\n  t: \"a\n    b\"\n\"packageManag\\x65r\": pnpm@9.15.9\n","E"),
    ("package.json5","{t: 'a\\nb \\\\.js$ \"c\" \\\"d\\\" it\\'s', u: \"it\\'s \\\"x\\\"\", packageManager: 'pnpm@9.15.9'}",("9.15.9",None)),
    ("package.json5","{t: 'a\\\n b'}","E"),
    ("package.json5","{t: 0x1, u: '\\n\\\\\"'}",(None,None)),
    ("package.json5","{t: 0x1, 'p\\ackageManager': 'pnpm@9.15.9'}","E"),
    ("package.json5","{devEngines: {packageManager: {name: 'pnpm', version: 9}}}",(None,"9.0.0")),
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
# Texts made to take long. pnpm's own limits do not count here, the time does.
for text in ("/*a" * 150000, "a: b" + " " * 400000 + "c", "a: " + " " * 400000 + "\x22x", "a" + ":b" * 200000, "a: " + "[" * 200000, "a: " + " #" * 200000,
             "[" * 300000, "a: " + "\x22x\x22 " * 100000, "{" + "a " * 200000, "- " * 200000, "x:\n" + "- " * 400000 + "a", "\x22" * 400000):
    for name in ("package.yaml", "package.json5", "package.json"):
        p = os.path.join(d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        began = time.time()
        try:
            pnpms(manifest(p))
        except (ValueError, RecursionError):
            pass
        if time.time() - began > 5:
            bad += 1
            print("SLOW", name, repr(text[:20]), time.time() - began)
print(len(T), "cases,", bad, "bad")
sys.exit(bad > 0)
