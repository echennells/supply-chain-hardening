Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
$ErrorActionPreference="Continue"
go test -timeout 10m ./internal/probe ./internal/sys 2>&1 | Select-String -Pattern "^ok|FAIL|_test.go"
"=== without the check"
(Get-Content internal/probe/probe.go -Raw).Replace("!search.npmLeadsHome(bin, env)", "false") | Set-Content internal/probe/probe.go
(Get-Content internal/probe/project.go -Raw).Replace("return onWindows && err == nil", "return false && err == nil") | Set-Content internal/probe/project.go
go test -timeout 10m -run "TestNpmOfSharedFolder|TestHomeByOtherNames" ./internal/probe 2>&1 | Select-String -Pattern "^ok|FAIL|_test.go"
