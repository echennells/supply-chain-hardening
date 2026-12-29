$env:CGO_ENABLED = '0'
$map = @{}
Get-ChildItem try\base -Filter *.txt | ForEach-Object { $map["$PWD\" + $_.Name.Replace('.txt', '').Replace('+', '\')] = $_.FullName }
@{ Replace = $map } | ConvertTo-Json | Set-Content C:\sch\overlay.json
go build -trimpath -overlay C:\sch\overlay.json -ldflags '-X main.version=v3-test' -o C:\sch\before.exe ./cmd/sch
"build of the earlier one: $LASTEXITCODE"
go test ./internal/sys ./internal/verify ./internal/probe ./internal/trust 2>&1 | Select-Object -Last 15
go test ./internal/sys -run 'TestGiven' -v 2>&1 | Select-Object -Last 8
'== the script for the Store'
pwsh -NoProfile -File tests\windows\store.ps1 C:\sch\sch.exe
pwsh -NoProfile -File try\store2.ps1
C:\sch\sch.exe remove | Select-Object -Last 1
python -B try\trial2.py C:\sch\before.exe C:\sch\sch.exe
"trial2.py: $LASTEXITCODE"
