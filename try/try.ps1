$env:PYTHONUTF8 = '1'
# A folder of the caller must not matter.
$job = Start-Job { Start-Sleep 25; New-Item -ItemType Directory "$env:LOCALAPPDATA\Something" }
./tests/windows/as-user.ps1 C:\sch\sch.exe
"RESULT as-user: exit $LASTEXITCODE"
"there: $(Test-Path "$env:LOCALAPPDATA\Something"), owner $((Get-Acl "$env:LOCALAPPDATA\Something").Owner)"
$global:LASTEXITCODE = 0
