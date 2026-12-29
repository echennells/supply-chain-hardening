$env:PYTHONUTF8 = '1'
python -B tests/windows/gaps.py C:\sch\sch.exe "$HOME\tools" npm=12.2.3 pnpm=12.29.0 yarn=4.19.0 bun=1.4.5 deno=2.9.9 pip=26.3.1 uv=0.13.15 poetry=2.5.3 bundler=4.1.2 composer=here
"RESULT gaps newest: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
