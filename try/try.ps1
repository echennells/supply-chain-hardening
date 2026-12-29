$env:PYTHONUTF8 = '1'
# The folder must not matter, and anything else must.
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\PlaceholderTileLogoFolder" -ErrorAction SilentlyContinue
$job = Start-Job { Start-Sleep 25; New-Item -ItemType Directory "$env:LOCALAPPDATA\PlaceholderTileLogoFolder" }
./tests/windows/as-user.ps1 C:\sch\sch.exe
"RESULT as-user: exit $LASTEXITCODE"
"made during the test: $(Test-Path "$env:LOCALAPPDATA\PlaceholderTileLogoFolder")"
$global:LASTEXITCODE = 0
