"""Static, inert examples for the project scanner. Run offline as a user.

Each row is one pattern with a matching negative. Positions test path
handling, not independent attacks. No fixture file is ever invoked.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

assert os.geteuid() != 0 and __debug__
sch = Path(sys.argv[1]).resolve()
flags = [str(sch), 'scan', '--extended', '--json']
rows = []


def add(filename, rule, example, control):
    rows.append((filename, rule, example, control))


def script(text):
    return json.dumps({'scripts': {'dev': text}})


# Inert tokens only. A string representing a pipeline has no URL or argument.
pipeline = 'curl PLACEHOLDER | sh'
calls = 'requests.get(\nsubprocess.'
meta = 'url = "https://example.invalid"\nsubprocess.'
add('package.json', 'npm-init', script('node init'), script('echo node init'))
add('init', 'padded-helper', 'x' + ' ' * 774 + 'x', 'x' + ' ' * 774)
add('postcss.config.mjs', 'padded-config', 'x'+' '*7000+'x', 'x'*2900)
add('postcss.config.mjs', 'long-line', 'x'*7050, 'x'*2900)
add('tailwind.config.ts', 'padded-config', 'x'+'\t'*266+'x', 'x'+'\t'*266)
add('.vscode/tasks.json', 'folder-open',
    '{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}', '{"tasks":[]}')
add('.vscode/tasks.json', 'hidden-startup',
    '{"tasks":[{"hide":true,"runOptions":{"runOn":"folderOpen"}}]}',
    '{"tasks":[{"hide":true}]}')
add('.vscode/tasks.json', 'tool-override',
    '{"options":{"shell":{"executable":"demo"}},"tasks":[{"command":"echo"}]}',
    '{"options":{"cwd":"demo"},"tasks":[{"command":"echo"}]}')
add('demo.code-workspace', 'download-pipeline',
    json.dumps({'tasks': {'tasks': [{'command': pipeline}]}}), json.dumps({'settings': {'demo': pipeline}}))
add('.vscode/helper.sh', 'editor-delegate', 'node .vscode/demo', 'echo demo')
add('icon.woff2', 'script-font', 'const label = 1', b'wOF2abcdef')
add('.gitignore', 'ignore-markers', 'config.bat\nbranch_structure.json', 'config.bat')
add('package.json', 'runtime-asset', script('node demo.ttf'), script('echo demo.ttf'))
for name in ['Makefile', 'Dockerfile', '.envrc']:
    add(name, 'download-pipeline', pipeline, 'curl PLACEHOLDER')
add('package.json', 'download-pipeline', script(pipeline), script('echo demo'))
add('package.json', 'download-pipeline', script(['curl PLACEHOLDER', ' | sh']), script(['curl PLACEHOLDER', 'sh']))
add('composer.json', 'download-pipeline',
    json.dumps({'scripts': {'test': [pipeline]}}), '{"scripts":{"test":["echo demo"]}}')
for name in ['setup.py', 'conftest.py', 'pnpmfile.cjs']:
    add(name, 'network-and-process', calls, meta)
add('Gemfile', 'network-and-process', 'net/http\nio.popen(', meta)
add('build.rs', 'network-and-process', 'reqwest::\nCommand::new(', meta)
add('generate.go', 'external-generator', '//go:generate https://example.invalid', '// test')
add('sitecustomize.py', 'python-startup', 'pass', '')
add('usercustomize.py', 'python-startup', 'pass', ' ')
add('.cargo/config.toml', 'tool-override', 'runner = "demo"', 'jobs = 2')
add('.npmrc', 'tool-override', 'script-shell=demo', '# script-shell=demo')
add('.npmrc', 'tls-disabled', 'strict-ssl=false', 'strict-ssl=true')
add('.yarnrc.yml', 'tls-disabled', 'enableStrictSsl: false', 'enableStrictSsl: true')
add('.npmrc', 'tool-override', 'node-options=--require=demo', 'node-version=24')
add('.npmrc', 'policy-override', 'ignore-scripts=null', 'ignore-scripts=true')
add('.yarnrc', 'tool-override', 'yarn-path "demo"', 'lastUpdateCheck 1')
add('.yarnrc.yml', 'tool-override', '"yarnPath": demo', '"nodeLinker": pnp')
add('.yarnrc.yml', 'policy-override', "npmPreapprovedPackages: ['*']", "npmPreapprovedPackages: ['@demo/*']")
add('pnpm-workspace.yaml', 'tool-override', 'scriptShell: demo', 'packages: [demo]')
add('pnpm-workspace.yaml', 'project-plugin', 'configDependencies:\n  demo: 1.0.0', 'configDependencies: {}')
add('.pnpmfile.mjs', 'project-plugin', 'export const hooks = {}', '')
add('bunfig.toml', 'tool-override', 'preload = ["demo"]', '[test]\ncoverage = true')
add('.cargo/config.toml', 'tool-override', '[build]\n"rustc" = "demo"', '[build]\ntarget = "demo"')
add('rust-toolchain.toml', 'tool-override', '[toolchain]\npath = "demo"', '[toolchain]\nchannel = "stable"')
add('mise.toml', 'tool-override', '[tools]\nnode = "path:demo"', '[tools]\nnode = "24"')
add('.tool-versions', 'tool-override', 'nodejs path:demo', 'nodejs 24.1.0')
add('.corepack.env', 'tool-override', 'COREPACK_INTEGRITY_KEYS=0', 'DEMO=0')
add('package.yaml', 'runtime-asset', 'scripts:\n  dev: node demo.ttf', 'scripts:\n  dev: echo demo.ttf')
add('package.json5', 'runtime-asset', "{scripts: {dev: 'node demo.ttf'}}", "{scripts: {dev: 'demo'}}")
add('package.json', 'runtime-asset', script('sh -c "node --title demo demo.ttf>log"'), script('node demo.js demo.ttf'))
add('.vscode/settings.json', 'tool-override',
    '{"terminal.integrated.profiles.linux":{"demo":{"path":"./demo"}}}',
    '{"terminal.integrated.profiles.linux":{"demo":{"path":"/bin/sh"}}}')
add('.gitmodules', 'source-transport', 'url = http://example.invalid', 'url = https://example.invalid')
add('.devcontainer/devcontainer.json', 'container-host-init',
    '{/* demo */"initializeCommand":["echo","review"],}', '{"initializeCommand":[]}')
add('.claude/settings.json', 'agent-hooks', '{"hooks":{"demo":[]}}', '{"hooks":{}}')
for file,key in [('.mcp.json','mcpServers'),('.cursor/mcp.json','mcpServers'),('.vscode/mcp.json','servers')]:
    add(file, 'workspace-server', json.dumps({key:{'demo':{'command':'echo'}}}),
        json.dumps({key:{'demo':{'url':'https://example.invalid'}}}))
add('bin/demo.exe', 'native-helper', b'MZ00', b'\0demo')
add('scripts/demo.so', 'native-helper', b'\x7fELF', b'\0demo')


def run(directory, args, want):
    p = subprocess.run(flags + args, cwd=directory, capture_output=True, timeout=30)
    assert b'PRIVATE_VALUE' not in p.stdout + p.stderr
    report = json.loads(p.stdout)
    assert report['complete'] and report['extended'], report
    assert sorted(f['rule'] for f in report['findings']) == sorted(want), (want, report)
    assert p.returncode == int(any(f['severity']=='high' for f in report['findings']))
    return report


passed = 0
with tempfile.TemporaryDirectory(dir=Path.home()) as scratch:
    root = Path(scratch)
    for sub in ['.', 'app', 'packages/demo', 'space and ünicode/folder']:
        for filename, rule, example, control in rows:
            with tempfile.TemporaryDirectory(dir=root) as folder:
                file = Path(folder)/sub/filename
                file.parent.mkdir(parents=True, exist_ok=True)
                for value, want in [(example,[rule]),(control,[])]:
                    file.write_bytes(value if isinstance(value,bytes) else value.encode())
                    run(folder, [], want)
                    passed += 1

    # Git branch and baseline comparisons use only our own temporary metadata.
    project = root/'history'
    project.mkdir()
    def git(*args):
        env = dict(HOME=str(root), PATH='/usr/bin:/bin', GIT_CONFIG_NOSYSTEM='1')
        return subprocess.check_output(['/usr/bin/git','-c','user.email=lab@example.invalid',
                 '-c','user.name=Lab','-c','core.hooksPath=/dev/null',*args],
                 cwd=project,env=env,text=True).strip()
    git('init','-q','-b','main')
    pkg = project/'package.json'
    pkg.write_text('{"scripts":{"prepare":"echo before"}}')
    (project/'.npmrc').write_text('registry=https://example.invalid/\n')
    git('add','.')
    git('commit','-qm','reviewed')
    base = git('rev-parse','HEAD')
    git('switch','-qc','legacy')
    pkg.write_text('{"scripts":{"prepare":"echo PRIVATE_VALUE","predev":"echo demo"}}')
    (project/'.npmrc').write_text('registry=https://example.invalid/PRIVATE_VALUE\n')
    (project/'go.mod').write_text('replace example.invalid/library => ../sample\n')
    (project/'requirements.txt').write_text('--index-url https://example.invalid/simple\n')
    (project/'pyproject.toml').write_text('url = "https://example.invalid"\n')
    (project/'.gitmodules').write_text('[submodule "demo"]\npath = sub\nurl = https://example.invalid/demo\n')
    git('add','.')
    git('commit','-qm','change')
    git('switch','-q','main')
    before = git('status','--porcelain')
    expected = ['source-change']*5 + ['hook-change']*2
    run(project,['--baseline',base],[])
    r = run(project,['--baseline',base,'--all-branches'],expected)
    assert all(x['ref']=='refs/heads/legacy' for x in r['findings'])
    assert before == git('status','--porcelain') == ''
    assert git('rev-parse','HEAD')==base
    # Negative controls for implicit fetch, invalid feeds and credential reflection.
    for args in [['--remote','file:///PRIVATE_VALUE'],['--remote','https://PRIVATE_VALUE@example.invalid/x'],
                 ['--remote','https://example.invalid/x?PRIVATE_VALUE'],['--remote',''],
                 ['--auth-stdin'],['--baseline','']]:
        p=subprocess.run(flags+args, cwd=project,capture_output=True,timeout=10)
        assert p.returncode==2 and b'PRIVATE_VALUE' not in p.stdout+p.stderr
print(json.dumps(dict(templates=len(rows),rules=sorted(set(r[1] for r in rows)),placements=passed//2,
                      controls=passed//2,baselines=2,refusals=6)))
