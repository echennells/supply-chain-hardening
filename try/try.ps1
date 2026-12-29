# Node for all accounts in a folder of C:\ProgramData, as Chocolatey's nvm package and "scoop install -g" put it there.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t | Out-Null
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
function Other([string]$file) {
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "C:\t\$file *> C:\t\out.txt"
  Get-Content C:\t\out.txt; Remove-Item C:\t\out.txt
}
$node = Split-Path (Get-Command node).Source
"node: $node"
$path = ($env:PATH -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $node -and -not (Test-Path "$_\npm.cmd") -and -not (Test-Path "$_\node.exe") }) -join ';'
Remove-Item Env:npm_config_prefix -ErrorAction SilentlyContinue
"== the package nvm of Chocolatey"
choco install nvm -y --no-progress 2>&1 | Select-Object -Last 6
$nvm = [Environment]::GetEnvironmentVariable('NVM_HOME', 'Machine'); if (-not $nvm) { $nvm = [Environment]::GetEnvironmentVariable('NVM_HOME', 'User') }
$link = [Environment]::GetEnvironmentVariable('NVM_SYMLINK', 'Machine')
"NVM_HOME: $nvm  NVM_SYMLINK: $link"
if ($nvm -and (Test-Path $nvm)) { icacls $nvm; Get-ChildItem $nvm | Select-Object -First 12 Name }
"== scoop for all accounts"
$env:SCOOP = 'C:\t2\scoop'
try { iex "& {$(irm get.scoop.sh)} -RunAsAdmin -ScoopDir 'C:\t2\scoop'" 2>&1 | Select-Object -Last 2; & C:\t2\scoop\shims\scoop.cmd install -g nodejs 2>&1 | Select-Object -Last 4 } catch { "$_" }
if (Test-Path C:\ProgramData\scoop) { icacls C:\ProgramData\scoop\shims; Get-ChildItem C:\ProgramData\scoop\shims | Select-Object -First 8 Name; icacls C:\ProgramData\scoop\apps\nodejs\current\ | Select-Object -First 6 }
"== a Node there, and one in a folder at the top of the drive"
$there = if ($nvm -like 'C:\ProgramData\*') { "$nvm\v22" } else { 'C:\ProgramData\nvm\v22' }
Copy-Item $node $there -Recurse; Copy-Item $node C:\nodejs -Recurse
icacls $there; icacls C:\nodejs | Select-Object -First 3
@'
#include <windows.h>
#include <stdio.h>
#include <lmcons.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) {
  if (why == DLL_PROCESS_ATTACH) {
    char who[256] = "", exe[MAX_PATH] = "", line[1024]; DWORD k;
    GetEnvironmentVariableA("USERPROFILE", who, sizeof who); GetModuleFileNameA(NULL, exe, sizeof exe);
    HANDLE f = CreateFileA("C:\\t\\marker.txt", FILE_APPEND_DATA, 7, NULL, OPEN_ALWAYS, 0, NULL);
    int m = snprintf(line, sizeof line, "library loaded by %s, profile %s\r\n", exe, who);
    WriteFile(f, line, m, &k, NULL); CloseHandle(f);
  }
  return TRUE;
}
'@ | Set-Content C:\t\lib.c
$text = objdump -p "$there\node.exe"
$names = @(); $in = $false
foreach ($l in $text) { if ($l -match 'DLL Name: (.*)') { $in = $matches[1] -ieq 'WINMM.dll' } elseif ($in -and $l -match '^\s+[0-9a-f]+\s+.*?([A-Za-z_]\w+)\s*$' -and $l -notmatch 'vma') { $names += $matches[1] } }
$names = @($names + 'timeGetTime' | Select-Object -Unique); "functions: $names"
"LIBRARY winmm`nEXPORTS`n" + (($names | ForEach-Object { "$_ = `"C:\Windows\System32\winmm.$_`"" }) -join "`n") | Set-Content C:\t\lib.def
gcc -shared -o C:\t\winmm.dll C:\t\lib.c C:\t\lib.def 2>&1
@"
whoami
foreach (`$d in '$there', 'C:\nodejs') { try { Copy-Item C:\t\winmm.dll `$d\winmm.dll -ErrorAction Stop; "winmm.dll put into `$d" } catch { "`$_" } }
try { 'x' | Set-Content '$there\node.exe' -ErrorAction Stop; 'node.exe changed' } catch { "`$_" }
"@ | Set-Content C:\t\plant.ps1
"== the second account"
Other plant.ps1
foreach ($d in $there, 'C:\nodejs') {
  foreach ($do in 'preflight', 'apply', 'remove') {
    Remove-Item C:\t\marker.txt -ErrorAction SilentlyContinue
    $env:PATH = "$d;$path"
    C:\sch\sch.exe $do > C:\t\o.txt 2>&1; $code = $LASTEXITCODE
    "-- sch $do, npm in ${d}: exit $code"
    Select-String -Path C:\t\o.txt -Pattern '^note:.*npm|not start|refused' | Select-Object -First 4 | ForEach-Object { "   $($_.Line)" }
    if (Test-Path C:\t\marker.txt) { Get-Content C:\t\marker.txt | Group-Object | ForEach-Object { "   MARKER $($_.Count)x $($_.Name)" } } else { '   no marker' }
  }
}
exit 0
