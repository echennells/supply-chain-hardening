"""Blocks of these packages that no test of any package reaches."""
import re, sys, collections
seen = {}
for line in open(sys.argv[1]):
    m = re.match(r'(.*?):(\d+)\.\d+,(\d+)\.\d+ (\d+) (\d+)', line)
    if m:
        k = (m[1].split('supply-chain-hardening/')[1], int(m[2]), int(m[3]), int(m[4]))
        seen[k] = max(seen.get(k, 0), int(m[5]))
total, hit, miss = collections.Counter(), collections.Counter(), collections.defaultdict(set)
for (f, a, b, n), c in seen.items():
    total[f] += n
    if c:
        hit[f] += n
    else:
        miss[f].update(range(a, b + 1))
for f in sorted(total):
    print(f"{f}: {100 * hit[f] // max(1, total[f])} percent of {total[f]}")
for f in sorted(miss):
    src = open(f, encoding='utf-8').read().split('\n')
    fn, count = '', collections.Counter()
    size = collections.Counter()
    for i, l in enumerate(src, 1):
        if l.startswith('func '):
            fn = re.sub(r'^func (\([^)]*\) )?', '', l).split('(')[0]
        size[fn] += 1
        if i in miss[f]:
            count[fn] += 1
    print(f, ', '.join(f"{n} {c}/{size[n]}" for n, c in count.items() if c > 4 or c >= size[n] - 1))
