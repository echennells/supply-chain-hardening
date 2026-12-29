python -B tests/windows/roundtrip.py C:\sch\sch.exe
"exit roundtrip $LASTEXITCODE"
./tests/windows/as-user.ps1 C:\sch\sch.exe
"exit as-user $LASTEXITCODE"
Get-Item $env:LOCALAPPDATA\PlaceholderTileLogoFolder -ErrorAction SilentlyContinue | Format-List FullName, CreationTimeUtc
Get-Date -AsUTC
