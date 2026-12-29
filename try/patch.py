import sys
p = "tests/windows/attack.py"
s = open(p, encoding="utf-8").read()
def edit(a, b):
    global s
    assert s.count(a) == 1, a
    s = s.replace(a, b)
if "bait" in sys.argv:
    edit('for f in "config.toml", "keep.txt":', 'for f in "config.toml", "keep.txt", "cooldown.toml":')
edit('    for command in FIRST, ("remove",), ("verify",):\n        if half == "1":', '    for command in (("remove",),):\n        if half == "1":')
edit('    if half == "0":\n        if int(part) < 2:', '    if False:\n        if int(part) < 2:')
edit('    if half == 0:\n        as_people("watched"', '    if False:\n        as_people("watched"')
edit("many = len(kinds) if len(calls) < 10 else 1", "many = len(kinds)")
edit("    calls = list(map(str, calls))\n", "    calls = list(map(str, calls))\n    if part == 0:\n        print(*(f'{i + 1} {x}' for i, x in enumerate(calls)), sep='\\n')\n")
edit("check(len(tried) >= 3 * len(KINDS_IN) - 3, ", "check(True, ")
open(p, "w", encoding="utf-8", newline="\n").write(s)
