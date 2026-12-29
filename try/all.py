import json, sys, collections
res, out, took = {}, collections.defaultdict(list), {}
for line in open(sys.argv[1], encoding='utf-8-sig', errors='replace'):
    try:
        e = json.loads(line)
    except ValueError:
        print('RAW', line.rstrip()[:300]); continue
    k = e.get('Package', '').split('/supply-chain-hardening/')[-1], e.get('Test', '')
    if e['Action'] in ('pass', 'fail', 'skip'):
        res[k] = e['Action']
        took[k] = e.get('Elapsed', 0)
    elif e['Action'] in ('output', 'build-output'):
        out[k].append(e['Output'])
for p in sorted({k[0] for k in res | out}):
    top = collections.Counter(a for (q, t), a in res.items() if q == p and t and '/' not in t)
    print(p, dict(top), 'package:', res.get((p, '')), took.get((p, '')))
print('slowest:', sorted(((s, t) for (p, t), s in took.items() if t and '/' not in t), reverse=True)[:12])
for (p, t), a in sorted(res.items()):
    if a == 'fail':
        text = ''.join(l for l in out[p, t] if not l.lstrip().startswith(('=== ', '--- ')))
        print('FAIL', p, t, '|', ' / '.join(text.split('\n'))[:900])
unfinished = [k for k in out if k not in res and k[1]]
print('unfinished:', unfinished[:10])
reasons = collections.Counter()
for (p, t), a in res.items():
    if a == 'skip':
        text = ''.join(l for l in out[p, t] if not l.startswith(('=== ', '--- '))).strip()
        reasons[p, text.split(': ', 1)[-1][:170]] += 1
for (p, r), n in sorted(reasons.items()):
    print('SKIP', n, p, '|', r)
