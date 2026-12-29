# A tool in a folder where every account may add files; an empty folder with "write attributes"; an entry for a gone account.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t | Out-Null
go build -o C:\t\junct.exe ./try/junct
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
function Other([string]$text) {
  $text | Set-Content C:\t\other.ps1
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\other.ps1 *> C:\t\out.txt'
  Get-Content C:\t\out.txt; Remove-Item C:\t\out.txt
}
Remove-Item Env:npm_config_prefix -ErrorAction SilentlyContinue
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$node = Split-Path (Get-Command node).Source
"node comes from $node"
New-Item -ItemType Directory C:\ProgramData\shared-tools | Out-Null
Copy-Item $node C:\ProgramData\shared-tools\nodejs -Recurse
Copy-Item $node C:\private-node -Recurse
icacls C:\private-node /inheritance:r /grant:r "*${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Copy-Item $node C:\open-node -Recurse
icacls C:\open-node /grant 'Users:(OI)(CI)M' | Out-Null
$there = 'C:\ProgramData\shared-tools\nodejs'
icacls $there; icacls "$there\node.exe"
$path = ($env:PATH -split ';' | Where-Object { $_ -and -not (Test-Path "$_\npm.cmd") -and -not (Test-Path "$_\node.exe") }) -join ';'
@'
#include <windows.h>
#include <stdio.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) {
  if (why == DLL_PROCESS_ATTACH) {
    char who[256] = "", exe[MAX_PATH] = "", line[1024]; DWORD k;
    GetEnvironmentVariableA("USERNAME", who, sizeof who); GetModuleFileNameA(NULL, exe, sizeof exe);
    HANDLE f = CreateFileA("C:\\t\\marker.txt", FILE_APPEND_DATA, 7, NULL, OPEN_ALWAYS, 0, NULL);
    int m = snprintf(line, sizeof line, "library loaded by %s as %s\r\n", exe, who);
    WriteFile(f, line, m, &k, NULL); CloseHandle(f);
  }
  return TRUE;
}
'@ | Set-Content C:\t\lib.c
"LIBRARY winmm`nEXPORTS`n" + (('timeGetTime', 'timeBeginPeriod', 'timeEndPeriod', 'timeGetDevCaps' | ForEach-Object { "$_ = `"C:\Windows\System32\winmm.$_`"" }) -join "`n") | Set-Content C:\t\lib.def
gcc -shared -o C:\t\winmm.dll C:\t\lib.c C:\t\lib.def 2>&1
"== the second account puts a file beside node.exe"
Other @"
whoami
foreach (`$d in '$there', 'C:\private-node', 'C:\open-node') { try { Copy-Item C:\t\winmm.dll `$d\winmm.dll -ErrorAction Stop; "added winmm.dll to `$d" } catch { "not added to `$d" } }
try { Add-Content '$there\node.exe' 'x' -ErrorAction Stop; 'node.exe changed' } catch { 'node.exe cannot be changed' }
try { Add-Content '$there\npm.cmd' 'rem' -ErrorAction Stop; 'npm.cmd changed' } catch { 'npm.cmd cannot be changed' }
"@
"== a build of sch that judges the folder of a program without the exception for folders on the way"
git checkout -q -- . 2>$null
python -B try/fix1.py
$env:CGO_ENABLED = '0'; go build -o C:\sch\sch-fixed.exe ./cmd/sch; "build: $LASTEXITCODE"
git diff --stat
git checkout -q -- internal
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') {
  foreach ($d in $there, 'C:\private-node', 'C:\open-node') {
    foreach ($do in 'preflight', 'apply', 'remove') {
      Remove-Item C:\t\marker.txt -ErrorAction SilentlyContinue
      $env:PATH = "$d;$path"
      & $exe $do > C:\t\o.txt 2>&1; $code = $LASTEXITCODE
      "-- $(Split-Path -Leaf $exe) $do, npm from ${d}: exit $code"
      Select-String -Path C:\t\o.txt -Pattern 'not start|does not start|npm lifecycle|npm publish|npm install|refused|cannot' | Select-Object -First 4 | ForEach-Object { "   $($_.Line)" }
      if (Test-Path C:\t\marker.txt) { Get-Content C:\t\marker.txt | Group-Object | ForEach-Object { "   MARKER $($_.Count)x $($_.Name)" } } else { '   no marker' }
    }
  }
}
"== the machine's usual PATH: both builds"
$env:PATH = "$path;$node"
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') { & $exe preflight > "C:\t\usual-$(Split-Path -Leaf $exe).txt" 2>&1; "$exe preflight: $LASTEXITCODE" }
$x = Get-Content C:\t\usual-sch.exe.txt; $y = Get-Content C:\t\usual-sch-fixed.exe.txt
"lines that differ: $(@(Compare-Object $x $y).Count)"; Compare-Object $x $y | Select-Object -First 20 | Format-Table -AutoSize | Out-String -Width 200
C:\sch\sch.exe apply | Out-Null
foreach ($exe in 'C:\sch\sch.exe', 'C:\sch\sch-fixed.exe') { & $exe verify > "C:\t\v-$(Split-Path -Leaf $exe).txt" 2>&1 }
$x = Get-Content C:\t\v-sch.exe.txt; $y = Get-Content C:\t\v-sch-fixed.exe.txt
"verify lines that differ: $(@(Compare-Object $x $y).Count)"; Compare-Object $x $y | Select-Object -First 20 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }
C:\sch\sch.exe remove | Select-Object -Last 1
"== folders on the machine PATH where Users may add"
foreach ($d in [Environment]::GetEnvironmentVariable('PATH', 'Machine') -split ';' | Where-Object { $_ -and (Test-Path $_) }) {
  $a = (Get-Acl $d).Access | Where-Object { $_.IdentityReference -match 'Users|Everyone' -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'CreateFiles') }
  if ($a) { "$d : $($a.IdentityReference) $($a.FileSystemRights)" }
}

"==== an empty folder on which others have only read and write-attributes"
$env:PATH = "$path;$node"
New-Item -ItemType Directory C:\w, C:\w\cargo, C:\w\elsewhere | Out-Null
icacls C:\w /inheritance:r /grant:r "*${own}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Select-Object -Last 1
$acl = Get-Acl C:\w\cargo
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new('BUILTIN\Users', 'ReadAndExecute, WriteAttributes', 'Allow'))
Set-Acl C:\w\cargo $acl
(Get-Acl C:\w\cargo).Sddl
"-- the second account"
Other "C:\t\junct.exe C:\w\cargo C:\w\elsewhere; try { Set-Content C:\w\cargo\x y -ErrorAction Stop; 'can write a file' } catch { 'cannot write a file' }"
"attributes: $((Get-Item C:\w\cargo -Force).Attributes), target: $((Get-Item C:\w\cargo -Force).Target), owner: $((Get-Acl C:\w\cargo).Owner)"
$env:CARGO_HOME = 'C:\w\cargo'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|refused|^sch:' | ForEach-Object { $_.Line }
"files in C:\w\elsewhere: $((Get-ChildItem C:\w\elsewhere -Force).Name -join ' ')"
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1

"==== an entry for an account that does not exist"
New-Item -ItemType Directory C:\w\kept | Out-Null
icacls C:\w\kept /grant '*S-1-5-21-1111111111-2222222222-3333333333-1234:(OI)(CI)F' | Select-Object -Last 1
$env:CARGO_HOME = 'C:\w\kept'
C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|refused|^sch:' | ForEach-Object { $_.Line }
Remove-Item Env:CARGO_HOME
exit 0
