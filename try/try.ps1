$env:PYTHONUTF8 = '1'
$job = Start-Job { Start-Sleep 25; New-Item -ItemType Directory "$env:LOCALAPPDATA\Something" }
./tests/windows/as-user.ps1 C:\sch\sch.exe
"RESULT as-user with another folder: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
