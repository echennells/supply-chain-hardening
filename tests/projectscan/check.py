"""Offline acceptance checks. Use a disposable guest and an ordinary account.
All markers are inert. Only self-created test directories are scanned here.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import sys
import tempfile

sch = Path(sys.argv[1]).resolve()
assert os.geteuid() != 0 and __debug__
checks = []
observations = {}


def check(name, ok):
    if not ok:
        raise AssertionError(name)
    checks.append(name)


with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
    root = Path(tmp)
    home, project, tools = (root / n for n in ('account', 'project', 'tools'))
    for d in (home, project, tools):
        d.mkdir(mode=0o700)
    env = dict(HOME=str(home), USER=Path.home().name, LANG='C', PATH=str(tools)+':/usr/bin:/bin',
               GIT_CONFIG_NOSYSTEM='1', GIT_TERMINAL_PROMPT='0')
    marker = root / 'executed'

    def call(*args, expected=(0,)):
        p = subprocess.run(args, cwd=project, env=env, capture_output=True, text=True, timeout=60)
        if p.returncode not in expected:
            raise AssertionError((args[1:], p.returncode, p.stderr[:220], p.stdout[:540]))
        assert 'PRIVATE_VALUE' not in p.stdout + p.stderr
        return p

    def scan(code=0, *flags):
        return json.loads(call(sch, 'scan', '--json', *flags, expected=(code,)).stdout)

    def one(name, rule, severity, code):
        data = scan(code)
        check(name, [(f['rule'], f['severity']) for f in data['findings']] == [(rule, severity)])

    def script(name, command):
        f = tools / name
        f.write_text('#!/bin/sh\n' + command + '\n')
        f.chmod(0o700)

    manifest = project / 'package.json'
    init = project / 'init'
    css = project / 'postcss.config.mjs'
    vs = project / '.vscode'
    vs.mkdir()
    tasks = vs / 'tasks.json'

    def package(command):
        manifest.write_text(json.dumps(dict(scripts=dict(dev=command), description='node init PRIVATE_VALUE')))

    # No packages, build scripts, Node, IDE or external service are launched.
    package('echo node init')
    css.write_text('export default {};\n' + ('a' * 9000) + '\n' + 'void 0;' + ' ' * 7500)
    tasks.write_text('{"tasks":[{"label":"normal","command":"echo folderOpen"}]}')
    check('benign long lines, trailing padding and descriptions', not scan()['findings'])
    package('node init.js && echo demo')
    check('ordinary JavaScript filename', not scan()['findings'])
    package('node convert.js samples/icon.png')
    check('asset passed as application input', not scan()['findings'])
    package('node init && echo demo')
    one('uncorroborated invocation', 'npm-init', 'review', 0)
    check('strict review', scan(1, '--strict')['complete'])
    init.write_text('// inert test file only')
    one('extensionless sibling', 'npm-init', 'high', 1)
    manifest.write_text(r'{"scripts":{"dev":"node \u0069nit && echo demo"}}')
    one('JSON escape', 'npm-init', 'high', 1)
    package('node ./init && echo demo')
    one('relative invocation', 'npm-init', 'high', 1)
    package('echo demo')
    init.write_text('void 0;' + ' ' * 774 + 'void 0;')
    one('wide gap inside init', 'padded-helper', 'review', 0)
    init.unlink()
    font = project / 'sample.woff2'
    font.write_bytes(b'wOF2' + b'X' * 600000)
    check('large font prefix', not scan()['findings'])
    font.write_text('const inert = 1;')
    one('script text behind a font filename', 'script-font', 'review', 0)
    font.write_text('Placeholder font license')
    check('unrecognized font without script evidence', not scan()['findings'])
    font.unlink()
    helper = vs / 'helper.sh'
    helper.write_text('node .vscode/offline_example')
    one('editor helper delegation', 'editor-delegate', 'review', 0)
    helper.write_text('echo demo')
    check('ordinary editor helper', not scan()['findings'])
    helper.unlink()
    ignore = project / '.gitignore'
    ignore.write_text('config.bat\n')
    check('single generic ignore entry', not scan()['findings'])
    ignore.write_text('branch_structure.json\ntemp_auto_push.bat\n')
    one('related ignore entries', 'ignore-markers', 'review', 0)
    ignore.write_text('.env\n.env.production\n')
    css.write_text('export default {};\nvoid 0;' + ' ' * 7000 + 'void 0;')
    one('padded PostCSS config', 'padded-config', 'high', 1)
    check('line number', scan(1)['findings'][0]['line'] == 2)
    css.unlink()
    sub = project / 'web app'
    sub.mkdir()
    nested = sub / 'tailwind.config.ts'
    nested.write_text('void 0;'+'\t'*120+'void 0;')
    one('nested Tailwind tab padding', 'padded-config', 'high', 1)
    nested.unlink()
    tasks.write_text('''{ // jsonc
      "tasks": [{"label":"test", "command":"echo", "runOptions":{"runOn":"folderOpen",},},],
    }''')
    one('ordinary automatic task', 'folder-open', 'review', 0)
    tasks.write_text(json.dumps(dict(tasks=[dict(hide=True, dependsOn=['dummy'],
                                                 runOptions=dict(runOn='folderOpen'))])))
    one('silent delegated automatic task', 'hidden-startup', 'review', 0)
    tasks.write_text(json.dumps(dict(tasks=[dict(command='node',args=['absent.woff2'])])))
    one('runtime treats a font as code', 'runtime-asset', 'high', 1)
    tasks.write_text(json.dumps(dict(tasks=[dict(command='node',linux=dict(args=[{'value':'absent.ttf'}]))])))
    one('platform task override', 'runtime-asset', 'high', 1)
    tasks.write_bytes(b'{ // note\r"tasks":[{"command":"node absent.ttf"}] // note\n}')
    one('task after a comment that a carriage return ends', 'runtime-asset', 'high', 1)
    tasks.write_text(json.dumps(dict(linux=dict(tasks=[dict(command='node absent.ttf')]))))
    one('tasks for one platform', 'runtime-asset', 'high', 1)
    tasks.write_text(json.dumps(dict(command='node', tasks=[dict(label='absent.ttf')])))
    one('shared task command', 'runtime-asset', 'high', 1)
    tasks.write_text(json.dumps(dict(command='node', tasks=[dict(label='build', args=['absent.ttf'])])))
    one('shared task command with own arguments', 'runtime-asset', 'high', 1)
    tasks.write_text(json.dumps({'tasks.0': dict(command='node absent.ttf')}))
    one('dotted task key', 'unread', 'incomplete', 2)
    tasks.write_text(json.dumps(dict(tasks=[dict(command='echo', runOptions=dict(runOn='FOLDEROPEN'))])))
    one('automatic task in another case', 'folder-open', 'review', 0)
    tasks.unlink()
    automatic = dict(tasks=[dict(command='echo', runOptions=dict(runOn='folderOpen'))])
    settings = vs / 'settings.json'
    settings.write_text(json.dumps({'editor.tabSize': 2, 'tasks.statusbar.default.hide': True}))
    check('ordinary editor settings', not scan()['findings'])
    settings.write_text(json.dumps(dict(tasks=automatic)))
    check('task in the editor settings', {f['rule'] for f in scan(2)['findings']} == {'folder-open', 'unread'})
    settings.unlink()
    workspace = project / 'demo.code-workspace'
    workspace.write_text(json.dumps(dict(folders=[dict(path='.')], settings={'editor.tabSize': 2})))
    check('ordinary workspace file', not scan()['findings'])
    workspace.write_text(json.dumps(dict(folders=[dict(path='.')], tasks=automatic)))
    one('task in a workspace file', 'folder-open', 'review', 0)
    workspace.unlink()
    manifest.write_text('{"scripts":{"dev":["node absent.woff2"]}}')
    one('script written as a list', 'runtime-asset', 'high', 1)
    manifest.write_text('{"scripts":{"dev":["echo node init"],"other":{"dev":"node init"}}}')
    check('harmless list and object scripts', not scan()['findings'])
    css.write_text("const a = ['x /*'];" + ' ' * 200 + 'void 0;')
    one('gap after a comment marker inside a string', 'padded-config', 'high', 1)
    css.write_text('void 0;' + ' ' * 100 + ';' + ' ' * 100 + 'void 0;')
    one('gap split by a mark', 'padded-config', 'high', 1)
    css.write_text('void 0;/*' + ' ' * 200 + '*/void 0;')
    one('gap inside a comment', 'padded-config', 'high', 1)
    css.write_text('void 0;' + ' ' * 200 + '// see the guide')
    check('plain comment after a gap', not scan()['findings'])
    css.unlink()
    folder = project / 'NODE_MODULES'
    folder.mkdir()
    if not (project / 'node_modules').exists():
        (folder / 'package.json').write_text('{"scripts":{"dev":"node absent.woff2"}}')
        one('folder that only resembles node_modules', 'runtime-asset', 'high', 1)
        (folder / 'package.json').unlink()
    folder.rmdir()
    package('node absent.woff2')
    one('manifest runtime asset', 'runtime-asset', 'high', 1)
    package('echo demo')
    target = root / 'outside'
    target.write_text('PRIVATE_VALUE')
    css.symlink_to(target)
    one('symlink refused', 'unread', 'incomplete', 2)
    css.unlink()
    os.mkfifo(css)
    one('FIFO refused', 'unread', 'incomplete', 2)
    css.unlink()
    css.write_bytes(b'a' * (512*1024+1))
    one('size limit', 'unread', 'incomplete', 2)
    css.unlink()
    manifest.write_text('{invalid')
    check('broken manifest without scripts', not scan()['findings'])
    manifest.write_text('')
    check('empty manifest', not scan()['findings'])
    manifest.write_text('{"//":"a","//":"b","scripts":{"dev":"node absent.woff2",},}')
    one('manifest that only some tools accept', 'runtime-asset', 'high', 1)
    manifest.write_text('{"scripts":{"dev":"echo demo"}')
    one('parse failure', 'unread', 'incomplete', 2)
    package('echo demo')
    weird = project / 'odd\x1b[31m\n\u202e'
    weird.mkdir()
    (weird / 'vite.config.js').write_text('void 0;' + ' '*500 + 'void 0;')
    text = call(sch, 'scan', expected=(1,)).stdout
    check('terminal safety', '\x1b' not in text and '\u202e' not in text and text.count('\n') == 2)
    (weird / 'vite.config.js').unlink()
    weird.rmdir()
    check('missing metadata fails visibly', not scan(2, '--all-branches')['complete'])

    def git(*args):
        return call('/usr/bin/git','-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                    '-c','core.hooksPath=/dev/null', *args).stdout.strip()

    git('init','-q','-b','main')
    git('add','.')
    git('commit','-qm','ordinary main')
    baseline = git('rev-parse','HEAD')
    ignore.write_text('.env\n')
    check('no inferred history', not scan()['findings'])
    report = scan(0, '--baseline', baseline)
    check('missing ignore entry compared to commit',
          report['baseline'] == baseline and
          [f['rule'] for f in report['findings']]==['env-ignore-removed'])
    ignore.write_text('.env*\n')
    check('broader ignore covers known entries',not scan(0,'--baseline',baseline)['findings'])
    ignore.unlink()
    check('entire ignore file removed',scan(1,'--baseline',baseline,'--strict')['findings'][0]['rule']=='env-ignore-removed')
    check('unknown baseline incomplete',not scan(2,'--baseline','0'*40)['complete'])
    check('revision syntax refused',not scan(2,'--baseline','HEAD')['complete'])
    git('restore','.gitignore')
    package('node local-helper.js && echo demo')
    comparison = scan(0,'--baseline',baseline)
    check('new prepended command without filename match',
          [f['rule'] for f in comparison['findings']]==['new-script-prefix'])
    package('node local-helper.js && echo unrelated')
    check('unrelated replacement is outside the prefix rule',not scan(0,'--baseline',baseline)['findings'])
    package('echo demo')
    git('switch','-qc','stale')
    init.write_text('// inert placeholder')
    package('node init && echo demo')
    git('add','.')
    ignore.write_text('.env\n')
    git('add','.gitignore')
    git('commit','-qm','old work')
    git('update-ref','refs/remotes/origin/archived','HEAD')
    git('switch','-q','main')
    git('pack-refs','--all')
    git('gc','--quiet')
    # Catch PATH lookups and hooks without invoking project code.
    trap = 'touch "' + str(marker) + '"'
    script('git',trap)
    hook = project/'.git/hooks/post-checkout'
    hook.write_text('#!/bin/sh\n' + trap + '\n')
    hook.chmod(0o700)
    check('main alone', not scan()['findings'])
    before = git('rev-parse','HEAD')
    data = scan(1,'--all-branches')
    observations['branches'] = data
    check('packed local and remote tips',data['branch_tips_examined']==3 and
          [(f['ref'], f['rule']) for f in data['findings']]==[
              ('refs/heads/stale','npm-init'),('refs/remotes/origin/archived','npm-init')])
    delta = scan(1, '--all-branches', '--baseline', baseline)
    check('branch ignore comparison',sorted(f['ref'] for f in delta['findings']
          if f['rule']=='env-ignore-removed')==['refs/heads/stale','refs/remotes/origin/archived'])
    check('finding anchored to immutable tip', all(f['commit']==git('rev-parse','stale') for f in data['findings']))
    check('unchanged checkout',git('rev-parse','HEAD')==before and not git('status','--porcelain'))
    check('system Git only, no checkout hook',not marker.exists())
    package('node init && echo demo')
    init.write_text('// inert')
    before = json.loads(call(sch,'verify','--json', expected=(0,1)).stdout)
    after = json.loads(call(sch,'verify','--project','--json', expected=(1,)).stdout)
    check('separate host report', 'project_scan' not in before and before['rows']==after['rows']
          and before['result']==after['result'] and after['project_scan']==scan(1))
    check('report-only policy',call(sch,'verify','--project','--quiet','--fail-on=never').stdout=='')
    package('echo demo')
    init.unlink()
    css.symlink_to(target)
    check('linked asset is incomplete',not scan(2)['complete'])
    css.unlink()
    check('no launch command',call(sch,'exec','--project','--','/usr/bin/touch',str(marker),expected=(2,)).stdout==''
          and not marker.exists())
    cfg=project/'.npmrc'
    cfg.write_text('strict-ssl=false\n')
    check('ordinary scan scope',not scan()['findings'])
    check('extended only',scan(0,'--extended')['findings'][0]['rule']=='tls-disabled')
    host=json.loads(call(sch,'verify','--project','--extended','--json','--fail-on=never').stdout)
    check('extended verify',host['project_scan']==scan(0,'--extended'))
    check('extended strict',scan(1,'--extended','--strict')==scan(0,'--extended'))
    cfg.unlink()
    check('no hidden install',not (home/'.sch/bin').exists())
    part = project/'src'
    part.mkdir()
    above = json.loads(call(sch,'scan','--json','src',expected=(2,)).stdout)
    check('manifest above the folder',[(f['rule'],f['path']) for f in above['findings']]==[('unread','../package.json')])
    (part/'package.json').write_text('{}')
    above = json.loads(call(sch,'scan','--json','src').stdout)
    check('project above the folder',[(f['rule'],f['path']) for f in above['findings']]==[('parent-project','../package.json')])
    (part/'package.json').write_text('{"scripts":')
    check('damaged manifest',not scan(2)['complete'])
    known = scan(0,'--strict','--accept-unread','./src/package.json')
    check('accepted manifest',known['complete'] and [f['severity'] for f in known['findings']]==['accepted'])
    host = json.loads(call(sch,'verify','--project','--json','--fail-on=never','--accept-unread','src/package.json').stdout)
    check('accepted manifest in verify',host['project_scan']==scan(0,'--accept-unread','src/package.json'))
    check('another file accepted',not scan(2,'--accept-unread','package.json')['complete'])
    for value in ('.','','/','src/..'):
        call(sch,'scan','--accept-unread',value,expected=(2,))
    call(sch,'verify','--accept-unread','src/package.json',expected=(2,))
    (part/'package.json').unlink()
    part.rmdir()
    check('scan help', 'auth-stdin' in call(sch,'scan','--help').stdout)
    check('separate scope flags',call(sch,'verify','--extended',expected=(2,)).returncode==2)
    check('no inline credentials',not scan(2,'--remote','https://user:PRIVATE_VALUE@example.invalid/p')['complete'])
    call(sch,'scan','--auth-stdin',expected=(2,))
    call(sch,'scan','--remote','https://example.invalid/repo','.',expected=(2,))
    call(sch,'scan','--remote','https://example.invalid/repo','--baseline',baseline,expected=(2,))
    cfg=project/'.claude'
    cfg.symlink_to(target)
    check('linked agent settings',not scan(2,'--extended')['complete'])
    cfg.unlink()
    (project/'broken').mkdir()
    (project/'broken/package.json').write_text('{"scripts"')
    check('a broken test file',not scan(2)['complete'])
    left = scan(0,'--exclude','broken/')
    check('left out on request',left['complete'] and left['excluded']==['broken'])
    call(sch,'scan','--exclude','../other',expected=(2,))
    (project/'broken/package.json').unlink()
    (project/'broken').rmdir()
    planted = project/'pip.py'
    planted.write_text('raise SystemExit("planted")\n')
    check('a pip that comes with the project',[(f['rule'],f['severity'],f['path']) for f in scan(1)['findings']]==[('python-shadow','high','pip.py')])
    planted.unlink()
    (project/'package-lock.json').write_text('{"packages":{"node_modules/bcrypt":{"hasInstallScript":true}}}')
    told = scan(0,'--strict')
    check('a note changes nothing',told['complete'] and not told['findings'] and told['notes'][0]['packages']==['bcrypt'])
    check('a note is shown','bcrypt' in call(sch,'scan').stdout)
    (project/'package-lock.json').unlink()
    link = project/'ordinary-link'
    link.symlink_to(target)
    linked = scan()
    check('ordinary link accounted for', linked['skipped_links']==1 and len(linked['link_examples'])==1)
    link.unlink()
    bundle = project/'node_modules'/'vendored'
    bundle.mkdir(parents=True)
    (bundle/'package.json').write_text('{"scripts":{"dev":"node init"}}')
    (bundle/'init').write_text('// inert')
    (project/'demo.woff2').write_bytes(b'wOF2'+bytes(600000))
    # Charging these entries on each alias would exhaust the 200,000 entry budget.
    bulk = project/'bulk'
    bulk.mkdir()
    for i in range(5000):
        (bulk/str(i)).touch()
    git('add','-f','demo.woff2','node_modules','bulk')
    git('commit','-qm','tracked assets')
    tracked = scan(1,'--all-branches')
    check('committed dependency and large font',
          tracked['complete'] and any(f['path']=='node_modules/vendored/package.json'
          and f['ref']=='refs/heads/main' and f['severity']=='high' for f in tracked['findings']))
    for i in range(46):
        git('update-ref','refs/heads/same-'+str(i),'HEAD')
    aliases = scan(1,'--all-branches')
    check('one physical scan per distinct commit',aliases['branch_tips_examined']==49 and
          aliases['files_examined']==tracked['files_examined'] and
          sum(f['ref'].startswith('refs/heads/same-') for f in aliases['findings'])==46)
    for i in range(90):
        git('update-ref','refs/heads/more-'+str(i),'HEAD')
    many = scan(2,'--all-branches')
    check('branches beyond the limit are counted',not many['complete'] and many['branch_tips_left_out']==139-many['branch_tips_examined']==11)
    for i in range(90):
        git('update-ref','-d','refs/heads/more-'+str(i))
    for name in ('../x','.','..','/x',''):
        check('no exclusion of '+repr(name),call(sch,'scan','--exclude',name,expected=(2,)).returncode==2)
    git('update-index','--add','--cacheinfo','160000,'+baseline+',.cursor')
    git('commit','-qm','unavailable settings')
    check('workspace submodule incomplete', any(f['rule']=='unread' and f['path']=='.cursor'
          for f in scan(2,'--all-branches','--extended')['findings']))
    # A writer can leave stdin open before any bytes or after a partial
    # record. Wait for the private scratch directory to avoid racing startup.
    for partial in (b'', b'user:partial'):
        before=set(Path('/tmp').glob('sch-tips-*'))
        with subprocess.Popen([sch,'scan','--remote','https://git.example.invalid/fixture',
                               '--auth-stdin','--json'],cwd=project,env=env,
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
            try:
                p.stdin.write(partial)
                p.stdin.flush()
                for _ in range(300):
                    scratch=set(Path('/tmp').glob('sch-tips-*'))-before
                    if scratch or p.poll() is not None:
                        break
                    time.sleep(.01)
                assert scratch and p.poll() is None
                p.send_signal(signal.SIGINT)
                rc=p.wait(timeout=4)
                report=json.load(p.stdout)
                check('cancel credential pipe with %d bytes'%len(partial),
                      rc==2 and not report['complete'] and
                      all(not item.exists() for item in scratch))
            finally:
                if p.poll() is None:
                    p.kill()
    observations['git']=git('--version')

print(json.dumps(dict(passed=checks,observations=observations),indent=2))
