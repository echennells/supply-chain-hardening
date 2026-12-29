git fetch -q --depth 1 origin f7f28243a296fde8f160ff7646336ecfe93133d5
git worktree add -q C:\earlier FETCH_HEAD
Push-Location C:\earlier
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch-earlier\sch.exe ./cmd/sch
Pop-Location
Get-ChildItem C:\sch, C:\sch-earlier | ForEach-Object Name
python -B try/three.py C:\sch\sch.exe C:\sch-earlier\sch.exe
