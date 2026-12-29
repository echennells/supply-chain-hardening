Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
go vet ./...; go test -count=1 ./internal/sys ./internal/trust ./internal/safefs ./internal/composer ./internal/envfile ./internal/gemrc ./internal/goenv ./internal/npmrc ./internal/policy ./internal/probe ./internal/report ./internal/selfcheck ./internal/sources ./internal/verify 2>&1 | Select-Object -Last 60
python -B tests/windows/places.py C:\sch\sch.exe
