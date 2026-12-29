$env:PYTHONUTF8 = '1'
cmd /c "assoc .js & ftype JSFile & assoc .vbs & ftype VBSFile & assoc .wsf & ftype WSFFile"
python -B "$PSScriptRoot\more_sessions.py" C:\sch\sch.exe
"exit $LASTEXITCODE"
python -B "$PSScriptRoot\manager_sessions.py" C:\sch\sch.exe
"exit $LASTEXITCODE"
