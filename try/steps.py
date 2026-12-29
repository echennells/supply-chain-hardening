# steps.py GUIDE OUT ARCH: the commands of the quick start, one file for each step
import re, sys
t = open(sys.argv[1], encoding='utf-8').read()
t = t[t.index('## Quick start'):]; t = t[:t.index('\n## ', 5)]
parts = re.split(r'\n\*\*(\d)\. ', t)
for n, body in zip(parts[1::2], parts[2::2]):
    code = '\n'.join(re.findall(r'```powershell\n(.*?)```', body, re.S))
    code = code.replace('https://github.com/echennells/supply-chain-hardening/releases/download/vX.Y.Z', 'http://127.0.0.1:8000/v3.0.0-rc.1')
    if sys.argv[3] == 'arm64': code = code.replace('sch-windows-amd64', 'sch-windows-arm64')
    open(f'{sys.argv[2]}/step{n}.ps1', 'w', encoding='utf-8').write(code)
    print(f'step {n}:', code.strip().replace('\n', ' | '))
