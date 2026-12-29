# Node for all accounts as "scoop install -g nodejs" puts it into C:\ProgramData, and a second account that adds a file there.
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
Remove-Item Env:npm_config_prefix -ErrorAction SilentlyContinue
$node = Split-Path (Get-Command node).Source
Copy-Item $node C:\nodejs -Recurse
iex "& {$(irm get.scoop.sh)} -RunAsAdmin -ScoopDir 'C:\t2\scoop'" 2>&1 | Select-Object -Last 1
& C:\t2\scoop\shims\scoop.cmd install -g nodejs 2>&1 | Select-Object -Last 1
$there = 'C:\ProgramData\scoop\apps\nodejs\current'
"$there -> $((Get-Item $there).Target)"
icacls "$there\"; icacls "$there\node.exe"
"in the PATH of the machine: $([Environment]::GetEnvironmentVariable('PATH','Machine') -split ';' | Select-String scoop)"
# the image's own Node goes away, so that this is the only one
Rename-Item 'C:\Program Files\nodejs' nodejs-before -ErrorAction Continue
$path = ($env:PATH -split ';' | Where-Object { $_ -and -not (Test-Path "$_\npm.cmd") -and -not (Test-Path "$_\node.exe") -and $_ -notlike '*scoop*' }) -join ';'
@'
#include <windows.h>
#include <stdio.h>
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
"LIBRARY winmm`nEXPORTS`n" + (('timeGetTime', 'timeBeginPeriod', 'timeEndPeriod', 'timeGetDevCaps' | ForEach-Object { "$_ = `"C:\Windows\System32\winmm.$_`"" }) -join "`n") | Set-Content C:\t\lib.def
gcc -shared -o C:\t\winmm.dll C:\t\lib.c C:\t\lib.def 2>&1
@"
whoami
foreach (`$d in '$there', 'C:\nodejs') { try { Copy-Item C:\t\winmm.dll `$d\winmm.dll -ErrorAction Stop; "winmm.dll put into `$d" } catch { "`$_" } }
try { 'x' | Set-Content '$there\node.exe' -ErrorAction Stop; 'node.exe changed' } catch { "`$_" }
"@ | Set-Content C:\t\plant.ps1
"== the second account"
Other plant.ps1
foreach ($d in $there, 'C:\nodejs') {
  if ($d -eq 'C:\nodejs') { & C:\t2\scoop\shims\scoop.cmd uninstall -g nodejs 2>&1 | Select-Object -Last 1 }
  foreach ($do in 'preflight', 'apply', 'verify', 'remove') {
    Remove-Item C:\t\marker.txt -ErrorAction SilentlyContinue
    $env:PATH = "$d;$path"
    C:\sch\sch.exe $do > C:\t\o.txt 2>&1; $code = $LASTEXITCODE
    "-- sch $do, npm in ${d}: exit $code"
    Select-String -Path C:\t\o.txt -Pattern 'npm publish|npm install scr|not start|refused|npm lifecycle|npm age' | Select-Object -First 5 | ForEach-Object { "   $($_.Line)" }
    if (Test-Path C:\t\marker.txt) { Get-Content C:\t\marker.txt | Group-Object | ForEach-Object { "   MARKER $($_.Count)x $($_.Name)" } } else { '   no marker' }
  }
}
exit 0
