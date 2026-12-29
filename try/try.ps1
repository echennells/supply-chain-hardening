# More ways to write entries of PATH, with sch as it is and with an earlier rule in one function; then files with entries for others.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\lab | Out-Null
$f = "$PWD\internal\probe\platform_windows.go"
$text = [IO.File]::ReadAllText($f)
$rule = @'
func Unseen(path string, err error) bool {
	switch {
	case err == nil, errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.ENXIO):
		return false
	case errors.Is(err, unix.EACCES):
		name, err := windows.UTF16PtrFromString(unix.Native(path))
		if err != nil || within(strings.ToLower(path), strings.ToLower(programFolder())+"/windowsapps") {
			return false
		}
		_, err = windows.GetFileAttributes(name)
		return err == nil
	}
	return true
}

'@ -replace "`r", ''
$start = $text.IndexOf('func Unseen('); $end = $text.IndexOf('func besideProgram(')
[IO.File]::WriteAllText($f, $text.Substring(0, $start) + $rule + $text.Substring($end))
$env:CGO_ENABLED = '0'
New-Item -ItemType Directory -Force C:\lab\earlier, C:\lab\other | Out-Null
go build -o C:\lab\earlier\sch.exe ./cmd/sch; "built: $LASTEXITCODE"
[IO.File]::WriteAllText($f, $text)
# A build with other rules for entries of PATH.
$new = $text.Replace('d := fromSession(strings.Trim(strings.TrimSpace(entry), `"`))', 'd := fromSession(strings.ReplaceAll(strings.TrimSpace(entry), `"`, ""))').Replace('if d != "" && oneShell.MatchString(entry) {', 'if d != "" && (oneShell.MatchString(entry) || strings.TrimSpace(entry) != entry) {')
"changed: $($new -ne $text)"
[IO.File]::WriteAllText($f, $new)
$g = "$PWD\internal\verify\shellpath.go"; $was = [IO.File]::ReadAllText($g)
$from = @'
	if c.pathEntries[i].one {
		_, other, o := c.shellHitFrom(i+1, probe.ProgramName(p), nil)
'@ -replace "`r", ''
$to = @'
	for j := i; j >= 0 && c.pathEntries[j].one; {
		var other string
		var o trust.Peeked
		j, other, o = c.shellHitFrom(j+1, probe.ProgramName(p), nil)
'@ -replace "`r", ''
$now = ($was -replace "`r", '').Replace($from, $to)
"changed: $($now -ne ($was -replace "`r", ''))"
[IO.File]::WriteAllText($g, $now)
go build -o C:\lab\other\sch.exe ./cmd/sch; "built: $LASTEXITCODE"
go test ./internal/probe ./internal/verify -run 'Path|Shell|OneSlash|EnvBothWays|Python' 2>&1 | Select-Object -Last 8
[IO.File]::WriteAllText($f, $text); [IO.File]::WriteAllText($g, $was)
@'
import json, os, re, shutil, subprocess, sys
from pathlib import Path
SCH, EARLIER, OTHER = r"C:\sch\sch.exe", r"C:\lab\earlier\sch.exe", r"C:\lab\other\sch.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP = "pip native age gate"
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
def rows(exe=SCH, cwd=HOME, **more):
    p = run(exe, "verify", "--json", cwd=cwd, **more)
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]} if p.stdout.startswith("{") else {PIP: {"status": "?", "detail": p.stdout + p.stderr}}
newer, older = HOME / "newer", HOME / "older"
for d, v in ((newer, "26.3.1"), (older, "25.0.1")):
    run(sys.executable, "-m", "venv", str(d)); run(str(d / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==" + v)
system = str(Path(env["SYSTEMROOT"]) / "System32")
ps5 = system + r"\WindowsPowerShell\v1.0\powershell.exe"
p = run(SCH, "apply"); print("apply", p.returncode)
def ver(p):
    m = re.search(r"pip (\d+\.\d+(\.\d+)?)", p.stdout); return m.group(1) if m else "-"
def show(name, path, cwd=HOME, tool="python -m pip"):
    a = ver(run(env["COMSPEC"], "/d", "/c", tool + " --version", PATH=path, cwd=cwd))
    b = ver(run(ps5, "-NoProfile", "-Command", tool + " --version", PATH=path, cwd=cwd))
    r, e, o = (rows(x, PATH=path, cwd=cwd)[PIP] for x in (SCH, EARLIER, OTHER))
    bad = r["status"] == "OK" and "25.0.1" in (a, b)
    print(("!!BAD " if bad else "      ") + f"{name:40} cmd={a:7} powershell={b:7} verify={r['status']:5} earlier={e['status']:5} other={o['status']:5} | {e['detail'][:110]} | {o['detail'][:200]}", flush=True)
good, old = str(newer / "Scripts"), str(older / "Scripts")
show('"%OLDER%"\\Scripts first', f'"{older}"\\Scripts;{good};{system}')
show('"C:\\Users"\\...\\older first', f'"{old[:8]}"{old[8:]};{good};{system}')
show('C:\\...\\"older"\\Scripts first', f'{HOME}\\"older"\\Scripts;{good};{system}')
show('"%NEWER%"\\Scripts, then old', f'"{newer}"\\Scripts;{old};{system}')
show('quoted twice, then old', f'"{good}";"{good}";{old};{system}')
show('a space behind, then old', f'{good} ;{old};{system}')
show('all quoted, in the folder itself', f'"{good}";{old};{system}', cwd=good)
show('control: older plain first', f'{old};{good};{system}')
show('control: newer plain first', f'{good};{old};{system}')
show('control: newer quoted, plain, old', f'"{good}";{good};{old};{system}')
show('control: newer quoted alone', f'"{good}";{system}')
print("== files of sch and of Poetry that others can change")
poetry = Path(env["APPDATA"]) / "pypoetry/config.toml"
for f in (HOME / ".yarnrc.yml", HOME / ".cargo/config.toml", Path(env["APPDATA"]) / "uv/uv.toml", poetry, HOME / ".npmrc"):
    run("icacls", str(f), "/grant", "*S-1-5-32-545:M")
    p = run(SCH, "apply")
    print(f.name, p.returncode, [l[:260] for l in p.stdout.splitlines() if str(f) in l][:2], [l.strip() for l in run("icacls", str(f)).stdout.splitlines() if "BUILTIN\\Users" in l])
run(SCH, "remove")
poetry.parent.mkdir(parents=True, exist_ok=True); poetry.write_text("[solver]\nmin-release-age = 30\n"); run("icacls", str(poetry), "/grant", "*S-1-5-32-545:M")
p = run(SCH, "apply"); print("poetry", p.returncode, [l[:260] for l in p.stdout.splitlines() if "oetry" in l or "POETRY" in l])
print([(r["status"], r["detail"][:250]) for n, r in rows().items() if "poetry" in n])
run(SCH, "remove")
'@ | Set-Content -Encoding utf8 C:\lab\path3.py
$env:PYTHONUTF8 = '1'
python -B C:\lab\path3.py
exit 0
