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
    # Where the volume opens another spelling as the real name, tools read that
    # file, and the scan must not pass over it.
    missed = []
    for real, alias in [('package.json', 'package.j\u017fon'), ('package.json', 'pac\u212aage.json'),
                        ('vite.config.js', 'vite.con\ufb01g.js'), ('postcss.config.js', 'postc\xdf.config.js'),
                        ('vitest.config.js', 'vite\ufb06.config.js'), ('package.json', 'package\u200b.json'),
                        ('package.json', 'package\u200d.json'), ('package.json', 'package\xad.json'),
                        ('package.json', '\uff50ackage.json')]:
        folder = root / 'alias'
        folder.mkdir()
        gap = 'void 0;' + ' ' * 200 + 'void 0;'
        (folder / alias).write_text(gap if real.endswith('.js') else '{"scripts":{"dev":"node a.woff2"}}')
        opens = (folder / real).exists()
        p = subprocess.run([sch, 'scan', '--json'], cwd=folder, text=True, capture_output=True)
        print(ascii(alias), 'opens as', real if opens else 'itself only', 'scan exit', p.returncode, flush=True)
        if opens and p.returncode == 0:
            missed.append(ascii(alias))
        shutil.rmtree(folder)
    assert not missed, missed
    # Copy the self-contained Node distribution from setup-node. Never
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
