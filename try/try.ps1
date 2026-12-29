Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
git worktree add -q C:\earlier HEAD; Push-Location C:\earlier; go build -trimpath -ldflags "-X main.version=v3-test" -o C:\sch-earlier\sch.exe ./cmd/sch; Pop-Location
python -B try/seven.py C:\sch\sch.exe C:\sch-earlier\sch.exe
