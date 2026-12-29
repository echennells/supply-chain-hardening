$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
"--- installing"
iex "& {$(irm get.scoop.sh)} -RunAsAdmin" 2>&1 | Select-Object -Last 2
$env:PATH = "$HOME\scoop\shims;$env:PATH"
scoop install uv fnm mise python nodejs-lts 2>&1 | Select-String 'was installed|rror' 
winget install --id Volta.Volta --accept-package-agreements --accept-source-agreements --disable-interactivity --silent 2>&1 | Select-Object -Last 1
winget install --id CoreyButler.NVMforWindows --accept-package-agreements --accept-source-agreements --disable-interactivity --silent 2>&1 | Select-Object -Last 1
winget install --id Oven-sh.Bun --accept-package-agreements --accept-source-agreements --disable-interactivity --silent 2>&1 | Select-Object -Last 1
winget install --id astral-sh.uv --accept-package-agreements --accept-source-agreements --disable-interactivity --silent 2>&1 | Select-Object -Last 1
winget install --id 9NQ7512CXL7T --source msstore --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1 | Select-Object -Last 1
python -m pip install -q pyenv-win --target "$HOME\.pyenv"
[Environment]::GetEnvironmentVariables('Machine').GetEnumerator() | Where-Object Name -match 'NVM|VOLTA|PYENV' | ForEach-Object { "machine $($_.Name)=$($_.Value)" }
[Environment]::GetEnvironmentVariables('User').GetEnumerator() | Where-Object Name -match 'NVM|VOLTA|PYENV|^PATH$' | ForEach-Object { "user $($_.Name)=$($_.Value)" }
python -B try/t5.py 2>&1
