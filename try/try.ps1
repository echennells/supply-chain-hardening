$env:PYTHONUTF8 = '1'
# One of the ordinary account must.
$job = Start-Job { Start-Sleep 25; New-Item -ItemType Directory "$env:LOCALAPPDATA\Something"; icacls "$env:LOCALAPPDATA\Something" /setowner "J$([char]0xf6)rg Test" }
./tests/windows/as-user.ps1 C:\sch\sch.exe
"RESULT as-user with a folder of the account: exit $LASTEXITCODE"
"owner $((Get-Acl "$env:LOCALAPPDATA\Something").Owner)"
$global:LASTEXITCODE = 0
