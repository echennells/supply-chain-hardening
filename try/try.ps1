$env:TOOLS = 'npm=12.2.3 npm=11.19.1 npm=11.10.0'
python -B tests/windows/project.py C:\sch\sch.exe C:\lab\tools @($env:TOOLS -split ' ')
"exit $LASTEXITCODE"
