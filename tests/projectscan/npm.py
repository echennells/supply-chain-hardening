"""Offline, harmless before/after test. Run as an ordinary account on a Spot guest.
Pass the sch binary and the directory containing both npm and Node.
"""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

assert os.geteuid() != 0 and __debug__
sch = Path(sys.argv[1]).resolve()
tools = Path(sys.argv[2]).resolve()
assert (tools / 'node').is_file() and (tools / 'npm').is_file()
with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
    root = Path(tmp)
    home, project = root / 'account', root / 'project'
    home.mkdir(mode=0o700)
    project.mkdir()
    env = dict(HOME=str(home), USER=Path.home().name, LANG='C', NPM_CONFIG_OFFLINE='true',
               NPM_CONFIG_UPDATE_NOTIFIER='false', NPM_CONFIG_IGNORE_SCRIPTS='true',
               PATH=f'{tools}:/usr/bin:/bin', DENO_NO_UPDATE_CHECK='1')

    def run(*cmd, rc=0):
        p = subprocess.run(cmd, env=env, cwd=project, text=True, capture_output=True, timeout=60)
        assert p.returncode == rc, (cmd[1:3], p.returncode, p.stderr[:150])
        return p.stdout, p.stderr

    def scan(*args, rc=0):
        report = json.loads(run(sch, 'scan', '--json', *args, rc=rc)[0])
        assert report['complete'], report
        return report

    def package(command):
        (project / 'package.json').write_text(json.dumps({'name': 'offline-demo', 'version': '1.0.0',
                                                         'scripts': {'dev': command}}))

    node = run('node', '--version')[0].strip()
    npm = run('npm', '--version')[0].strip()
    package('echo DEMO_STARTED')
    assert 'DEMO_STARTED' in run('npm', 'run', 'dev')[0].splitlines()
    assert not scan()['findings']
    package('node init && echo DEMO_STARTED')
    (project / 'init').write_text('// This file is deliberately empty.\n')
    assert 'DEMO_STARTED' in run('npm','run','dev')[0].splitlines()
    assert [f['rule'] for f in scan(rc=1)['findings']] == ['npm-init']
    # A case variant must never replace a recognized scripts object.
    (project / 'package.json').write_text(json.dumps({
        'name':'offline-demo', 'version':'1.0.0',
        'scripts': {'dev':'node init && echo DEMO_STARTED'}, 'SCRIPTS':None}))
    assert 'DEMO_STARTED' in run('npm','run','dev')[0].splitlines()
    assert 'npm-init' in [f['rule'] for f in scan('--extended', '--strict', rc=1)['findings']]
    print(json.dumps(dict(node=node, npm=npm, clean_passed=True, control_started=True,
                          marked_found=True, mixed_case_found=True)))
