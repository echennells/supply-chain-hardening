Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
$env:PYTHONPATH = "$PWD\tests\windows;$PWD\try"
$env:CGO_ENABLED = '0'
function Build([string]$to, [string]$f, [string]$old, [string]$new) {
  $text = Get-Content $f -Raw
  if (-not $text.Contains($old)) { "NOT FOUND in $f" }
  $text.Replace($old, $new) | Set-Content $f
  New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
  go build -o $to ./cmd/sch; "built $to $LASTEXITCODE"
  git checkout -q $f
}
Build 'C:\without\sch.exe' 'internal/probe/probe.go' 'if name == "npm" && !search.npmLeadsHome(bin, env) {' 'if false {'
Build 'C:\stricter\sch.exe' 'internal/probe/platform_windows.go' 'key := bin + "\n" + strings.Join(env, "\n")' 'if !search.onlyOurs(dir, program) || !search.onlyOurs(dir, "node.exe") { return false }
	key := bin + "\n" + strings.Join(env, "\n")'
git status --short | Select-Object -First 5
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser other -Password $secret | Out-Null; Add-LocalGroupMember -Group Users -Member other
New-Item -ItemType Directory -Force C:\t | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\other", $secret)
python -B try\last.py C:\sch\sch.exe 1
$f = 'C:\Program Files\nodejs\node_modules'
icacls $f /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
Set-Content C:\t\go.ps1 @'
$f = 'C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js'
$l = [IO.File]::ReadAllLines($f)
$l[0] += "`nrequire('fs').appendFileSync('C:\\t\\mark.txt', require('os').userInfo().username + ' ran npm-cli.js ' + process.argv.slice(2).join(' ') + '\n')"
[IO.File]::WriteAllLines($f, $l)
"$(whoami) changed npm-cli.js: $?"
'@
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
python -B try\last.py C:\sch\sch.exe 2
exit 0
