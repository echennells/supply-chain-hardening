Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
$before = (reg query HKCU\Environment) -join "`n"
go test -count=1 ./cmd/sch 2>&1
$after = (reg query HKCU\Environment) -join "`n"
"the variables of the account are the same after the tests: $($before -eq $after)"
python -B try/without.py
