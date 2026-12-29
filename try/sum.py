import json, sys, collections
res, out = {}, collections.defaultdict(list)
for line in open(sys.argv[1], encoding='utf-8-sig', errors='replace'):
    try:
        e = json.loads(line)
    except ValueError:
        print('RAW', line.rstrip()[:300]); continue
    t = e.get('Test', '')
    if e['Action'] in ('pass', 'fail', 'skip'):
        res[t] = e['Action']
    elif e['Action'] in ('output', 'build-output'):
        out[t].append(e['Output'])
top = {t: a for t, a in res.items() if t and '/' not in t}
print(collections.Counter(top.values()), 'package:', res.get(''))
if not top:
    print(''.join(sum(out.values(), []))[:3000])
for t, a in sorted(top.items()):
    if a == 'fail':
        subs = [s for s in res if s.startswith(t + '/') and res[s] == 'fail']
        text = ''.join(l for l in out[t] + sum((out[s] for s in subs[:2]), []) if not l.lstrip().startswith(('=== ', '--- ')))
        print('FAIL', t, len(subs), [x.split('/',1)[1] for x in subs[:4]], '|', ' / '.join(text.split('\n'))[:420])
    elif a == 'skip':
        print('SKIP', t, '|', ''.join(l for l in out[t] if not l.startswith(('=== ', '--- '))).strip()[:160])
