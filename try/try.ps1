# Builds the tree as it was some commits ago beside the current one, then compares sessions.
$ErrorActionPreference = 'Continue'
Copy-Item -Recurse . C:\before
Copy-Item try\old\main.go.txt C:\before\cmd\sch\main.go
foreach ($f in 'askpass','onwindows','shellpath') { Copy-Item "try\old\$f.go.txt" "C:\before\internal\verify\$f.go" }
Push-Location C:\before
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-test' -o C:\before\sch.exe ./cmd/sch
Pop-Location
Remove-Item env:CGO_ENABLED
"built: $(Test-Path C:\before\sch.exe)"
python -B try\sessions2.py C:\sch\sch.exe C:\before\sch.exe
