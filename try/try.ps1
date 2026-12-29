$ProgressPreference = 'SilentlyContinue'
winget install --id CoreyButler.NVMforWindows --accept-package-agreements --accept-source-agreements --disable-interactivity --silent 2>&1 | Select-Object -Last 1
Invoke-WebRequest https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe -OutFile C:\py.exe
Start-Process -Wait C:\py.exe -ArgumentList '/quiet'
"machine NVM_HOME=$([Environment]::GetEnvironmentVariable('NVM_HOME','Machine')) NVM_SYMLINK=$([Environment]::GetEnvironmentVariable('NVM_SYMLINK','Machine'))"
"user PATH: $([Environment]::GetEnvironmentVariable('PATH','User'))"
Get-ChildItem "$env:LOCALAPPDATA\Programs\Python" -ErrorAction SilentlyContinue | ForEach-Object FullName
python -B try/t7.py 2>&1
