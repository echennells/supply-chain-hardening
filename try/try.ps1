# Links that lie in the top folder of a drive, and folders that another account can make there.
$ErrorActionPreference = 'Continue'
$sch = 'C:\sch\sch.exe'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member second
$cred = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
New-Item -ItemType Directory -Force C:\t | Out-Null
icacls C:\t /grant 'Users:(OI)(CI)M' | Out-Null
function AsSecond([string]$text) {
  Set-Content C:\t\second.ps1 $text
  Remove-Item C:\t\second.txt -ErrorAction SilentlyContinue
  Start-Process powershell -Credential $cred -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\second.ps1 *> C:\t\second.txt'
  Get-Content C:\t\second.txt | ForEach-Object { "   second> $_" }
}
Set-Content C:\t\reparse.cs @'
using System; using System.Runtime.InteropServices; using System.Text; using Microsoft.Win32.SafeHandles;
public static class RP {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr p, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool DeviceIoControl(SafeFileHandle h, uint c, byte[] i, int il, byte[] o, int ol, out int r, IntPtr v);
  public static string Set(string link, string target, uint access) {
    using (var h = CreateFileW(link, access, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
      if (h.IsInvalid) return "open failed " + Marshal.GetLastWin32Error();
      byte[] sub = Encoding.Unicode.GetBytes("\\??\\" + target), prn = Encoding.Unicode.GetBytes(target);
      int len = 8 + sub.Length + 2 + prn.Length + 2; byte[] b = new byte[8 + len];
      BitConverter.GetBytes(0xA0000003u).CopyTo(b,0); BitConverter.GetBytes((ushort)len).CopyTo(b,4);
      BitConverter.GetBytes((ushort)0).CopyTo(b,8); BitConverter.GetBytes((ushort)sub.Length).CopyTo(b,10);
      BitConverter.GetBytes((ushort)(sub.Length+2)).CopyTo(b,12); BitConverter.GetBytes((ushort)prn.Length).CopyTo(b,14);
      sub.CopyTo(b,16); prn.CopyTo(b,16+sub.Length+2); int r;
      return DeviceIoControl(h, 0x000900A4, b, b.Length, null, 0, out r, IntPtr.Zero) ? "set" : "set failed " + Marshal.GetLastWin32Error();
    } } }
'@
"account: $(whoami)"
icacls C:\
icacls C:\ProgramData

'==== 1. a junction in C:\ made by this account'
$private = "$HOME\private-cargo"; New-Item -ItemType Directory $private | Out-Null
cmd /c mklink /J C:\cargolink $private
icacls C:\cargolink /L
$env:CARGO_HOME = 'C:\cargolink'
& $sch apply 2>&1 | Select-String cargo
'files in the private folder:'; Get-ChildItem $private -Force | ForEach-Object Name
& $sch verify --json | Set-Content C:\t\v1.json; $rows = (Get-Content C:\t\v1.json -Raw | ConvertFrom-Json).rows
$rows | Where-Object protection -match cargo | ForEach-Object { "$($_.status) $($_.protection): $($_.detail)" }
'-- the second account changes where the junction leads, in place'
New-Item -ItemType Directory "$HOME\elsewhere" | Out-Null
AsSecond "Add-Type -Path C:\t\reparse.cs; [RP]::Set('C:\cargolink','$HOME\elsewhere',0x100); (Get-Item C:\cargolink -Force).Target; New-Item -ItemType Directory C:\second-cargo | Out-Null"
"target now: $((Get-Item C:\cargolink -Force).Target); owner $((Get-Acl C:\cargolink).Owner)"
& $sch apply 2>&1 | Select-String cargo
'files in the other folder:'; Get-ChildItem "$HOME\elsewhere" -Force | ForEach-Object Name
'-- the second account replaces the junction'
AsSecond "cmd /c rmdir C:\cargolink; cmd /c mklink /J C:\cargolink C:\second-cargo; Get-ChildItem C:\ -Filter cargolink | Format-List FullName,Target"
(& $sch verify --json | ConvertFrom-Json).rows | Where-Object protection -match cargo | ForEach-Object { "$($_.status) $($_.protection): $($_.detail)" }
& $sch remove 2>&1 | Select-Object -Last 3
cmd /c rmdir C:\cargolink
'-- the same with a plain folder in C:\'
New-Item -ItemType Directory C:\cargoplain | Out-Null
$env:CARGO_HOME = 'C:\cargoplain'
& $sch apply 2>&1 | Select-String 'cargo|refused'
Remove-Item Env:CARGO_HOME

'==== 2. programs behind a junction in C:\'
New-Item -ItemType Directory "$HOME\mytools", C:\toolsplain | Out-Null
foreach ($d in "$HOME\mytools", 'C:\toolsplain') { "@echo off`r`necho started %~f0 >> C:\t\started.txt`r`necho 1.2.3" | Set-Content "$d\bundle.cmd" }
cmd /c mklink /J C:\toolslink "$HOME\mytools"
$path = $env:PATH
foreach ($d in 'C:\toolsplain', 'C:\toolslink') {
  Remove-Item C:\t\started.txt -ErrorAction SilentlyContinue
  $env:PATH = "$d;$path"
  & $sch preflight 2>&1 | Out-Null
  "$d in front of PATH: preflight started: $(Get-Content C:\t\started.txt -ErrorAction SilentlyContinue)"
}
$env:PATH = $path

'==== 3. settings of Maven that the second account made in C:\'
AsSecond "New-Item -ItemType Directory C:\.mvn | Out-Null; Set-Content C:\.mvn\maven.config '-Dfrom.second.account=yes'; Set-Content C:\.mvn\jvm.config '-Dfrom.second.account=yes'; Get-ChildItem C:\.mvn | ForEach-Object FullName"
New-Item -ItemType Directory "$HOME\proj" | Out-Null
Set-Content "$HOME\proj\pom.xml" '<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version></project>'
Set-Location "$HOME\proj"
"mvn: $((Get-Command mvn).Source)"
mvn -q help:evaluate "-Dexpression=from.second.account" -DforceStdout 2>&1 | Select-Object -Last 3
mvn --version | Select-Object -First 3
& $sch apply 2>&1 | Select-Object -Last 2
& $sch verify 2>&1 | Select-String -Pattern 'maven|mvn'
& $sch verify --json | ConvertFrom-Json | ConvertTo-Json -Depth 6 | Select-String 'mvn'
& $sch remove 2>&1 | Select-Object -Last 1
exit 0
