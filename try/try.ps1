$ErrorActionPreference = 'Continue'
go build -o C:\sch\probe.exe ./try/probe
python -m venv $HOME\uvenv; & $HOME\uvenv\Scripts\python -m pip install -q uv==0.13.15 2>&1 | Out-Null
npm install -g bun@1.4.5 2>&1 | Select-Object -Last 2
$env:PATH += ";$HOME\uvenv\Scripts"
python -B try\a.py
