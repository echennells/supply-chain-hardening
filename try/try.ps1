$env:TOOLS = 'poetry=2.5.3 poetry=2.4.0 cargo=here composer=here'
python -B tests/windows/project.py C:\sch\sch.exe C:\lab\tools @($env:TOOLS -split ' ')
"exit $LASTEXITCODE"
