$bash = 'C:\Program Files\Git\bin\bash.exe'
'== bash -lc'; & $bash -lc 'cmd //c set' | Select-String '^(SHELL|SSH_ASKPASS|HOME|EXEPATH|MSYS|ACLOCAL|CONFIG_SITE|DISPLAY|HOSTNAME|INFOPATH|MANPATH|ORIGINAL|PKG_|TERM|_|PLINK|TMP|TEMP|LANG|LC_)'
'== git-bash as started from its shortcut'; & 'C:\Program Files\Git\git-cmd.exe' --no-cd --command=usr/bin/bash.exe -l -c 'cmd //c set' | Select-String '^(SHELL|SSH_ASKPASS|HOME|EXEPATH|MSYS)'
icacls 'C:\Program Files\Git\usr\bin\bash.exe'
C:\sch\sch.exe apply | Out-Null
'== sch in Git Bash'; & $bash -lc 'env -u npm_config_prefix /c/sch/sch.exe verify --verbose' | Select-String 'OK |variab|unvouched|SHELL|ASKPASS' | ForEach-Object { "$_".Substring(0, [Math]::Min(330, "$_".Length)) }
'== py'
Get-Command py -All | ForEach-Object Source
py --version; py -0p
py -I -S -c 'import sys; print(sys.executable, sys.version_info[:2])'
$env:PY_PYTHON = '3.12'; py -I -S -c 'import sys; print(sys.executable)'; $env:PY_PYTHON = $null
python -m venv C:\v; $env:VIRTUAL_ENV = 'C:\v'; py -I -S -c 'import sys; print(sys.executable)'; $env:VIRTUAL_ENV = $null
(Get-Command python).Source
