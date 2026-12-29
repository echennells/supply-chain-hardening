Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
$env:PYTHONPATH = "$PWD\tests\windows"
# a second build that does not ask first where npm.cmd leads
$f = 'internal/probe/probe.go'
$text = Get-Content $f -Raw
$text.Replace('if name == "npm" && !search.npmLeadsHome(bin, env) {', 'if false {') | Set-Content $f
$env:CGO_ENABLED = '0'; New-Item -ItemType Directory -Force C:\without | Out-Null; go build -o C:\without\sch.exe ./cmd/sch
git diff --stat; git checkout -q $f
python -B try\places2.py C:\sch\sch.exe
exit 0
