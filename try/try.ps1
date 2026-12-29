$m = "$env:TEMP\m.msi"; curl.exe -sSL -o $m https://www.python.org/ftp/python/pymanager/python-manager-26.5.msi
Start-Process msiexec -ArgumentList '/i', $m, '/qn' -Wait
$env:PATH = "C:\Program Files\PyManager;C:\Windows\System32"
Get-ChildItem env: | Where-Object Name -match '^(PIP|PY|PYTHON|VIRTUAL_ENV)' | Remove-Item
pymanager install 3.14 3.12 2>&1 | Select-Object -Last 8
$bin = "$env:LOCALAPPDATA\Python\bin"
Get-ChildItem $bin | ForEach-Object { "$($_.Name) $($_.Length)" }
Get-ChildItem $bin -Filter '*__*' | Where-Object Name -match '^(pip|python)' | ForEach-Object { "--- $($_.Name)"; [IO.File]::ReadAllText($_.FullName) }
Get-ChildItem "$env:LOCALAPPDATA\Python" | ForEach-Object Name
"--- a pip.exe of the runtime"; Get-ChildItem "$env:LOCALAPPDATA\Python\pythoncore-3.14-64\Scripts" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.Length)" }
$env:PATH = "$bin;$env:PATH"
"pip: $(cmd /d /c pip --version)"; "python -m pip: $(cmd /d /c python -m pip --version)"; "py -m pip: $(cmd /d /c py -m pip --version)"
Get-Command python, pip | ForEach-Object Source
