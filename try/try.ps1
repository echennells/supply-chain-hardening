$env:TOOLS = 'pnpm=12.29.0 pnpm=11.29.1 pnpm=11.0.2 pnpm=10.34.10'
python -B tests/windows/project.py C:\sch\sch.exe C:\lab\tools @($env:TOOLS -split ' ')
"exit $LASTEXITCODE"
