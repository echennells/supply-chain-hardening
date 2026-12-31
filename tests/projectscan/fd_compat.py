"""Linux-only compatibility experiment. Run on a fresh disposable x86-64 guest.

Compare the normal path with /proc/self/fd for the same generated command.
For a shebang the script descriptor must survive exec. This is an experiment
with trusted fixtures, never part of the sch launcher or project scanner.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile

assert __debug__ and os.geteuid() and sys.platform == 'linux' and platform.machine() == 'x86_64'
assert Path('/proc/self/fd').is_dir()

# Open in the child so Python's subprocess descriptor filtering takes place
# before the experiment. The caller always chooses the original argv[0].
EXEC = """
import os,sys
_, mode, entry, *args = sys.argv
target = os.path.realpath(entry)
if mode == 'descriptor':
    fd = os.open(target, os.O_RDONLY | os.O_CLOEXEC)
    os.set_inheritable(fd, os.pread(fd, 2, 0) == b'#!')
    target = '/proc/self/fd/' + str(fd)
os.execv(target, [entry, *args])
"""


def unpack(root, pins):
    for line in pins.read_text().splitlines():
        tool, version, digest, url = line.split()
        assert url.startswith('https://registry.npmjs.org/')
        archive = root / 'tool.tgz'
        subprocess.run(['curl', '-q', '-fsS', '--proto', '=https', '--max-time', '90', '--retry', '2',
                        '--max-filesize', '100000000', '-o', archive, url], check=True)
        assert hashlib.sha512(archive.read_bytes()).hexdigest() == digest
        target = root / (tool + version)
        with tarfile.open(archive) as tar:
            tar.extractall(target, filter='data')
        folder = target / 'package'
        meta = json.loads((folder / 'package.json').read_text())
        assert meta['version'] == version
        paths = meta.get('bin')
        name = 'bin/bun' if tool == 'bun' else (paths if isinstance(paths, str) else paths[tool])
        exe = (folder / name).resolve(strict=True)
        assert exe.is_relative_to(target)
        exe.chmod(0o700)
        yield tool, version, exe


def launch(mode, path, args, cwd, env):
    return subprocess.run([sys.executable, '-I', '-c', EXEC, mode, path, *args],
                          cwd=cwd, env=env, text=True, capture_output=True, timeout=60)


def compare(label, path, args, cwd, env):
    results = {}
    for mode in ('path', 'descriptor'):
        p = launch(mode, path, args, cwd, env)
        results[mode] = p.returncode == 0 and 'SCH_FD_DEMO' in p.stdout.splitlines()
        if not results[mode]:
            print(label, mode, 'exit', p.returncode, p.stderr[-300:])
    with path.open('rb') as f:
        kind = 'script' if f.read(2) == b'#!' else 'native'
    print('RESULT', json.dumps(dict(tool=label, kind=kind, **results)), flush=True)
    assert results['path'], 'ordinary control failed'
    return results['descriptor']


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    node = Path(shutil.which('node'))
    npm = Path(shutil.which('npm'))
    print('node', subprocess.check_output([node, '--version'], text=True).strip())
    env = dict(HOME=str(root), PATH=str(node.parent) + ':/usr/bin:/bin', LANG='C.UTF-8',
               CI='1', NPM_CONFIG_OFFLINE='true', NPM_CONFIG_UPDATE_NOTIFIER='false',
               YARN_ENABLE_NETWORK='0', YARN_ENABLE_TELEMETRY='0', YARN_IGNORE_PATH='1',
               BUN_INSTALL_CACHE_DIR=str(root / 'bun-cache'), DO_NOT_TRACK='1')
    native = [(sys.executable, ['-I', '-c', 'print("SCH_FD_DEMO")']), ('/bin/sh', ['-c', 'echo SCH_FD_DEMO'])]
    for exe, args in native:
        assert compare(Path(exe).name, Path(exe), args, root, env)
    (root / 'sibling').write_text('SCH_FD_DEMO\n')
    for name, content in [('shell-relative', '#!/bin/sh\ncat "$(dirname "$0")/sibling"\n'),
                          ('python-relative', '#!/usr/bin/python3\nfrom pathlib import Path\nprint(Path(__file__).with_name("sibling").read_text())\n')]:
        script = root / name
        script.write_text(content)
        script.chmod(0o700)
        compare(name, script, [], root, env)

    tools = [('npm', None, npm), *unpack(root, Path(__file__).with_name('fd-tools.txt'))]
    for i, (tool, expected, exe) in enumerate(tools):
        demo = root / str(i)
        demo.mkdir()
        version = launch('path', exe, ['--version'], demo, env)
        assert version.returncode == 0, (tool, version.stderr[:300])
        version = version.stdout.strip()
        assert not expected or version == expected, (version, expected)
        manifest = dict(name='sch-fd-demo', version='1.0.0', private=True,
                        scripts={'demo': 'echo SCH_FD_DEMO'})
        if tool == 'yarn' and version.startswith('4.'):
            manifest['packageManager'] = 'yarn@' + version
        (demo / 'package.json').write_text(json.dumps(manifest))
        if 'packageManager' in manifest:
            # Yarn 4 needs local project state even for a zero-dependency demo.
            # Allow first lockfile creation only for this offline setup.
            state = launch('path', exe, ['install', '--mode=skip-build'], demo,
                           dict(env, YARN_ENABLE_IMMUTABLE_INSTALLS='false'))
            assert state.returncode == 0, state.stdout[-300:]
        compare(tool + '@' + version, exe, ['run', 'demo'], demo, env)
