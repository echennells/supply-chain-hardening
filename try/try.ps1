$env:PYTHONUTF8 = '1'
python -B tests/windows/gaps.py C:\sch\sch.exe "$HOME\tools" npm=11.19.1 pnpm=11.29.1 yarn=4.10.3 bun=1.3.0 deno=2.8.2 pip=26.1 uv=0.9.17 poetry=2.4.0 bundler=4.0.13
"RESULT gaps older: exit $LASTEXITCODE"
$global:LASTEXITCODE = 0
