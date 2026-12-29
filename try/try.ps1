Get-PSDrive -PSProvider FileSystem | Format-Table Name, Root, Free
foreach ($d in 'C:\', 'D:\', 'C:\ProgramData') { if (Test-Path $d) { icacls $d } }
"cores: $env:NUMBER_OF_PROCESSORS"
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue | Format-List AllowDevelopmentWithoutDevLicense
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' | Format-List ProtectionMode
python -c "import sys, struct; print(sys.version, struct.calcsize('P'))"
foreach ($i in 1..3) { Measure-Command { C:\sch\sch.exe apply --dry-run | Out-Null } | ForEach-Object { "dry run, every tool: $($_.TotalSeconds)" } }
$old = $env:PATH; $env:PATH = 'C:\Windows\System32'
foreach ($i in 1..2) { Measure-Command { C:\sch\sch.exe apply --dry-run | Out-Null } | ForEach-Object { "dry run, no PATH: $($_.TotalSeconds)" } }
$env:PATH = $old
Rename-Item 'C:\Program Files\nodejs' nodejs-away
$env:PATH = 'C:\Windows\System32'
foreach ($i in 1..2) { Measure-Command { C:\sch\sch.exe apply --dry-run | Out-Null } | ForEach-Object { "dry run, no PATH and no Node: $($_.TotalSeconds)" } }
C:\sch\sch.exe apply --dry-run
Measure-Command { C:\sch\sch.exe apply | Out-Default } | ForEach-Object { "apply: $($_.TotalSeconds)" }
Measure-Command { C:\sch\sch.exe verify | Out-Null } | ForEach-Object { "verify: $($_.TotalSeconds)" }
Measure-Command { C:\sch\sch.exe remove | Out-Default } | ForEach-Object { "remove: $($_.TotalSeconds)" }
$env:PATH = $old
python -B try/dbg.py
