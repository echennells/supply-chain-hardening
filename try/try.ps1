$ErrorActionPreference = 'Continue'
"image: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version) $env:PROCESSOR_ARCHITECTURE"
"interactive: $([Environment]::UserInteractive) session $((Get-Process -Id $PID).SessionId) explorer: $(@(Get-Process explorer -ErrorAction SilentlyContinue).Count)"
$dl = "$env:USERPROFILE\Downloads"; New-Item -ItemType Directory -Force $dl | Out-Null
Set-Location $dl
"--- settings of SmartScreen, Smart App Control and Defender"
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer') {
  $p = Get-ItemProperty $k -ErrorAction SilentlyContinue; "$k SmartScreenEnabled=$($p.SmartScreenEnabled) EnableSmartScreen=$($p.EnableSmartScreen) ShellSmartScreenLevel=$($p.ShellSmartScreenLevel)"
}
"VerifiedAndReputablePolicyState=$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy').VerifiedAndReputablePolicyState)"
citool.exe -lp -json | ConvertFrom-Json | ForEach-Object Policies | ForEach-Object { "policy: $($_.FriendlyName) enforced=$($_.IsEnforced) $($_.PolicyID)" }
Get-MpComputerStatus | Format-List AMServiceEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion, SmartAppControlState, AMRunningMode | Out-String | ForEach-Object Trim
"--- which way of downloading leaves the mark of the web"
$u = 'https://github.com/cli/cli/releases/download/v2.83.2/gh_2.83.2_checksums.txt'
Invoke-WebRequest $u -OutFile a-pwsh.txt
powershell.exe -NoProfile -Command "Invoke-WebRequest -UseBasicParsing '$u' -OutFile a-ps5.txt"
curl.exe -sLo a-curl.txt $u
Start-BitsTransfer $u a-bits.txt
Get-ChildItem a-*.txt | ForEach-Object { "$($_.Name) $($_.Length) bytes, streams: $((Get-Item $_ -Stream *).Stream -join ' ')" }
Remove-Item a-*.txt
"--- sch.exe with the mark"
$f = "$dl\sch-windows.exe"; Copy-Item C:\sch\sch.exe $f
Get-AuthenticodeSignature $f | ForEach-Object { "signature: $($_.Status)" }
Set-Content -Path $f -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=https://github.com/`r`nHostUrl=https://github.com/"
Get-Content $f -Stream Zone.Identifier
function Smart { @(Get-Process smartscreen -ErrorAction SilentlyContinue).Count }
"smartscreen processes before: $(Smart)"
"== pwsh"; .\sch-windows.exe version; "exit $LASTEXITCODE, smartscreen: $(Smart)"
"== powershell 5"; powershell.exe -NoProfile -Command ".\sch-windows.exe version; 'exit ' + `$LASTEXITCODE"; "smartscreen: $(Smart)"
"== cmd"; cmd.exe /d /c ".\sch-windows.exe version"; "exit $LASTEXITCODE, smartscreen: $(Smart)"
"== Git Bash"; & 'C:\Program Files\Git\bin\bash.exe' -c './sch-windows.exe version'; "exit $LASTEXITCODE, smartscreen: $(Smart)"
"mark still there: $((Get-Item $f -Stream *).Stream -join ' ')"
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type @'
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class W {
  delegate bool P(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(P p, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr w, P p, IntPtr l);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  public static List<string> All() { var r = new List<string>();
    EnumWindows((h, l) => { if (IsWindowVisible(h)) { var t = new StringBuilder(300); GetWindowText(h, t, 300); var c = new StringBuilder(100); GetClassName(h, c, 100); uint p; GetWindowThreadProcessId(h, out p);
      if (t.Length > 0) { r.Add(p + " [" + c + "] " + t); EnumChildWindows(h, (x, y) => { var s = new StringBuilder(300); GetWindowText(x, s, 300); if (s.Length > 0) r.Add("    " + s); return true; }, IntPtr.Zero); } } return true; }, IntPtr.Zero); return r; }
}
'@
function Shot($name) {
  try {
    $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $i = New-Object Drawing.Bitmap $b.Width, $b.Height
    $g = [Drawing.Graphics]::FromImage($i); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
    $s = New-Object Drawing.Bitmap $i, ([int]($b.Width * 0.8)), ([int]($b.Height * 0.8))
    $m = New-Object IO.MemoryStream; $s.Save($m, [Drawing.Imaging.ImageFormat]::Jpeg)
    "SHOT $name $([Convert]::ToBase64String($m.ToArray()))"
  } catch { "no picture: $_" }
}
function Shell($what, [scriptblock]$start) {
  "== $what"
  $before = @([W]::All())
  $job = Start-ThreadJob $start
  $done = Wait-Job $job -Timeout 25
  "returned: $([bool]$done), smartscreen: $(Smart), sch processes: $(@(Get-Process sch-windows -ErrorAction SilentlyContinue).Count)"
  Receive-Job $job 2>&1 | ForEach-Object { "$_" }
  [W]::All() | Where-Object { $before -notcontains $_ }
}
$run = { $p = Start-Process "$env:USERPROFILE\Downloads\sch-windows.exe" -ArgumentList 'version' -PassThru; $p.WaitForExit(); "exit code $($p.ExitCode)" }
Shell 'Start-Process with the mark' $run
Shot 'startprocess'
$sh = { (New-Object -ComObject Shell.Application).ShellExecute("$env:USERPROFILE\Downloads\sch-windows.exe", 'preflight', '', 'open', 1); 'asked the shell' }
Shell 'as a double click, with the mark' $sh
Shot 'doubleclick'
Get-Process smartscreen, sch-windows -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
"--- without the mark"
Unblock-File $f; "streams: $((Get-Item $f -Stream *).Stream -join ' ')"
Shell 'Start-Process without the mark' $run
"--- SmartScreen switched on by the setting of the machine (RequireAdmin / Block / Warn)"
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' EnableSmartScreen 1 -Type DWord
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' ShellSmartScreenLevel 'Warn'
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' SmartScreenEnabled 'Warn'
Set-Content -Path $f -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://github.com/"
"== pwsh"; .\sch-windows.exe version; "exit $LASTEXITCODE, smartscreen: $(Smart)"
"== cmd"; cmd.exe /d /c ".\sch-windows.exe version"; "exit $LASTEXITCODE, smartscreen: $(Smart)"
Shell 'Start-Process with the mark' $run
Shot 'startprocess2'
Shell 'as a double click, with the mark' $sh
Shot 'doubleclick2'
"--- a scan by Defender"
$mp = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
& $mp -SignatureUpdate 2>&1 | Select-Object -Last 2
& $mp -Scan -ScanType 3 -File $f -DisableRemediation 2>&1; "scan exit $LASTEXITCODE"
Get-MpThreatDetection | Select-Object -First 3 | Format-List | Out-String
exit 0
