# dirs.py GROUP: which folder variable each tool follows. Every variable names a
# fresh folder of its own, the tool installs a small package, and the folders
# that it makes are listed. Four sets: the usual Windows variables, those with
# LOCALAPPDATA unset, with HOME, and with the XDG variables.
import os, shutil, subprocess, sys, pathlib
J = r'C:\tools\js'
S = os.environ['SYSTEMROOT']
NODE = os.path.dirname(shutil.which('node'))
def js(d, bin): return rf'{J}\{d}\node_modules\.bin\{bin}.cmd'
G = {
 'js': {
  'npm 11': [[js('npm11', 'npm'), 'install', 'is-odd'], [js('npm11', 'npm'), 'config', 'get', 'cache'], [js('npm11', 'npm'), 'config', 'get', 'globalconfig']],
  'npm 12': [[js('npm12', 'npm'), 'install', 'is-odd'], [js('npm12', 'npm'), 'config', 'get', 'cache']],
  'pnpm 10': [[js('pnpm10', 'pnpm'), 'add', 'is-odd'], [js('pnpm10', 'pnpm'), 'root', '-g']],
  'pnpm 11': [[js('pnpm11', 'pnpm'), 'add', 'is-odd'], [js('pnpm11', 'pnpm'), 'root', '-g']],
  'pnpm 12': [[js('pnpm12', 'pnpm'), 'add', 'is-odd'], [js('pnpm12', 'pnpm'), 'root', '-g']],
  'yarn 4': [[js('yarn4', 'yarn'), 'add', 'is-odd'], [js('yarn4', 'yarn'), 'config', 'get', 'globalFolder']],
  'yarn 1 (Corepack)': [[NODE + r'\corepack.cmd', 'yarn@1.22.22', 'add', 'is-odd'], [NODE + r'\corepack.cmd', 'yarn@1.22.22', 'cache', 'dir']],
  'bun': [[js('bun', 'bun'), 'add', 'is-odd'], [js('bun', 'bun'), 'pm', 'cache']],
  'deno': [[js('deno', 'deno'), 'cache', 'npm:is-odd'], [js('deno', 'deno'), 'info']],
 },
 'py': {
  'pip': [[sys.executable, '-m', 'pip', 'install', '--target', 't', 'six'], [sys.executable, '-m', 'pip', 'cache', 'dir'], [sys.executable, '-m', 'site', '--user-site']],
  'uv': [[r'C:\tools\uv\Scripts\uv.exe', 'pip', 'install', '--target', 't', 'six'], *[[r'C:\tools\uv\Scripts\uv.exe', *a.split()] for a in ('cache dir', 'python dir', 'tool dir')]],
  'poetry': [[r'C:\tools\poetry\Scripts\poetry.exe', 'config', '--list'], [r'C:\tools\poetry\Scripts\poetry.exe', 'config', 'cache-dir', '--local'], [r'C:\tools\poetry\Scripts\poetry.exe', 'self', 'show', '--no-ansi']],
 },
 'more': {
  'go': [['go', 'mod', 'download', '-x', 'rsc.io/quote@v1.5.2'], ['go', 'env', 'GOENV', 'GOCACHE', 'GOMODCACHE', 'GOPATH']],
  'composer': [['composer', 'require', '--no-interaction', 'psr/log'], ['composer', 'config', '--global', 'cache-dir'], ['composer', 'config', '--global', 'home']],
  'bundler': [['bundle', 'config'], ['gem', 'env'], ['gem', 'install', '--user-install', '--no-document', 'rake', '-v', '13.2.1']],
  'cargo': [['cargo', 'search', 'libc', '--limit', '1']],
  'dotnet': [['dotnet', 'nuget', 'locals', 'all', '--list']],
 },
}[sys.argv[1]]
V = ('USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME')
SETS = {'usual': V[:3], 'no LOCALAPPDATA': V[:2], 'with HOME': V[:4], 'with XDG': V}
SKIP = {'PATH', 'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'COMSPEC', 'PATHEXT', 'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS'}
base = {k: v for k, v in os.environ.items() if k.upper() in SKIP}
def made(root, depth=4):
    out = []
    for p, ds, fs in os.walk(root):
        rel = pathlib.Path(p).relative_to(root)
        if len(rel.parts) >= depth: ds.clear()
        if (fs or not ds) and rel.parts and not any(str(rel).startswith(o + '\\') for o in out): out.append(str(rel))
    return out
n = 0
for tool, cmds in G.items():
    print(f'\n== {tool}')
    for name, vs in SETS.items():
        n += 1
        top = rf'C:\m\{n}'
        env = dict(base)
        for v in vs: env[v] = rf'{top}\{v}'; os.makedirs(env[v])
        tmp = env['TEMP'] = env['TMP'] = rf'{top}\TEMP'; os.makedirs(tmp)
        work = rf'{top}\work'; os.makedirs(work); open(work + r'\package.json', 'w').write('{"name":"x","version":"1.0.0"}'); open(work + r'\yarn.lock', 'w').close()
        if tool != 'yarn 4' and 'Corepack' not in tool: os.remove(work + r'\yarn.lock')
        print(f' -- {name}')
        for i, c in enumerate(cmds):
            exe = c[0] if '\\' in c[0] else shutil.which(c[0])
            r = subprocess.run([exe, *c[1:]], cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors='replace', timeout=300)
            if i or r.returncode:
                text = [l for l in (r.stdout + (r.stderr if r.returncode else '')).splitlines() if '\\' in l or r.returncode][:14]
                print(f'    {" ".join(c[1:])} (exit {r.returncode}): ' + ' | '.join(l.strip().replace(top, '')[:170] for l in text))
        for v in vs:
            m = made(env[v])
            if m: print(f'    made in {v}: ' + ', '.join(m[:9]))
