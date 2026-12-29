"""Lines of the files for Windows that no test reaches."""
import re, sys, collections
miss, total = collections.defaultdict(set), collections.Counter()
hit = collections.Counter()
for line in open(sys.argv[1]):
    m = re.match(r'(.*?):(\d+)\.\d+,(\d+)\.\d+ (\d+) (\d+)', line)
    if not m:
        continue
    f = m[1].split('supply-chain-hardening/')[1]
    total[f] += int(m[4])
    if int(m[5]):
        hit[f] += int(m[4])
    else:
        miss[f].update(range(int(m[2]), int(m[3]) + 1))
for f in sorted(total):
    print(f"{f}: {100 * hit[f] // max(1, total[f])}% of {total[f]}")
    if 'windows' not in f:
        continue
    src = open(f, encoding='utf-8').read().split('\n')
    fn = ''
    for i, l in enumerate(src, 1):
        if l.startswith('func '):
            fn = l
            shown = False
        if i in miss[f]:
            if not shown and fn:
                print('   ', fn[:140]); shown = True
            print('      -', i, l.strip()[:140])
