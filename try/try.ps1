$env:PYTHONUTF8 = '1'
python -B tests/windows/gaps.py C:\sch\sch.exe 'C:\tools\gaps' npm=11.10.0 pnpm=10.34.10 yarn=1.22.22 pip=26.0 uv=0.9.16
"RESULT gaps first: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
