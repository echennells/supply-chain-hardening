Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
$before = (reg query HKCU\Environment) -join "`n"
go test -count=1 -run 'TestOwners|TestAccounts|TestKeepRights|TestRootOfDrives' -v ./internal/sys 2>&1 | Select-String -NotMatch '^=== '
go test -count=1 -run 'TestProgramBesideFilesOfOthers|TestProjectBehindLink' -v ./internal/probe 2>&1 | Select-String -NotMatch '^=== '
go test -count=1 -run 'TestTopOfDrive|TestPinBehindLink|TestHomeDrive' -v ./internal/verify 2>&1 | Select-String -NotMatch '^=== '
go test -count=1 ./cmd/sch 2>&1
go test -count=1 -run 'TestOwnFileReplaced|TestRoundTripOnWindows|TestForeignUser|TestHomeOnlySaves' -v ./cmd/sch 2>&1 | Select-String -NotMatch '^=== '
$after = (reg query HKCU\Environment) -join "`n"
"the variables of the account are the same after the tests: $($before -eq $after)"
if ($before -ne $after) { $before; '---'; $after }
