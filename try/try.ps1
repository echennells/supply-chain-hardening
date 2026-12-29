$env:PYTHONUTF8 = '1'
python -B tests/windows/gaps.py C:\sch\sch.exe "$HOME\tools" corepack-yarn=4.19.0 corepack-pnpm=11.29.1
"RESULT gaps corepack: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
