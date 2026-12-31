"""Native checks for a disposable macOS Actions runner. No package installs."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

assert sys.platform == 'darwin' and os.geteuid() and __debug__
sch = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
    root = Path(tmp)
    project = root / 'project'
    project.mkdir()
    manifest = project / 'Package.json'
    manifest.write_text('{"scripts":{"dev":"node init"},"SCRIPTS":null}')
    (project / 'Init').write_text('// inert')
    assert manifest.samefile(project / 'package.json'), 'requires a case-insensitive volume'
    p = subprocess.run([sch, 'scan', '--json'], cwd=project, text=True, capture_output=True)
    report = json.loads(p.stdout)
    assert p.returncode == 1 and report['complete'] and report['files_examined'] == 2, report
    assert [(f['path'], f['rule']) for f in report['findings']] == [('Package.json', 'npm-init')]
    print('Case-insensitive checkout and original spelling passed', flush=True)
    manifest.write_text('{}')
    brew = Path(shutil.which('brew'))
    # A shared writable installation can be intentionally refused. Check
    # which policy decision was reached separately from the private npm run.
    version = subprocess.check_output([brew, '--version'], text=True).splitlines()[0]
    p = subprocess.run([sch, 'exec', '--project', '--', brew, '--version'],
                       cwd=project, capture_output=True, text=True, timeout=60)
    if p.returncode == 126:
        assert 'sch exec: refused:' in p.stderr, p.stderr[:200]
        print(version, 'refused by tool policy', p.stderr.strip(), flush=True)
    else:
        assert p.returncode == 0 and version in p.stdout, (p.returncode, p.stderr[:200])
        print(version, 'launch allowed', flush=True)

    # Use the image's real Node and npm in a private installation. Never
    # chmod the runner's shared directories or change the trust policy.
    tools = root / 'tools'
    tools.mkdir(mode=0o700)
    node = Path(shutil.which('node')).resolve()
    npm = Path(shutil.which('npm')).resolve()
    assert npm.name == 'npm-cli.js', npm
    shutil.copyfile(node, tools / 'node')
    (tools / 'node').chmod(0o700)
    shutil.copytree(npm.parent.parent, root / 'npm', symlinks=True)
    entry = root / 'npm' / 'bin' / 'npm-cli.js'
    entry.chmod(0o700)
    (tools / 'npm').symlink_to(entry)
    subprocess.run([sys.executable, '-I', '-B', Path(__file__).with_name('npm.py'),
                    sch, tools], check=True, timeout=120)
