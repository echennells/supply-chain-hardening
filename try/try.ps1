$ErrorActionPreference = 'Continue'
go build -o C:\sch\probe.exe ./try/probe
python -m venv $HOME\uvenv; & $HOME\uvenv\Scripts\python -m pip install -q uv==0.13.15 2>&1 | Out-Null
$env:PATH += ";$HOME\uvenv\Scripts"
python -B try\e.py
exit 0
