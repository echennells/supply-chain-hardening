$ErrorActionPreference = 'Continue'
git -c core.autocrlf=false apply -R -p1 try/earlier.patch
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-X main.version=v3-earlier' -o C:\sch\earlier.exe ./cmd/sch
"build: $LASTEXITCODE"
git -c core.autocrlf=false apply -p1 try/earlier.patch
function Secret { ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force }
$creds = @{}
foreach ($n in 'ann', 'bob') {
  $s = Secret; New-LocalUser $n -Password $s | Out-Null; Add-LocalGroupMember -Group Users -Member $n
  $creds[$n] = [pscredential]::new("$env:COMPUTERNAME\$n", $s)
}
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item C:\sch\sch.exe, C:\sch\earlier.exe C:\t
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$count = 0
function As($who, $text) {
  $script:count++
  $f = "C:\t\run$($script:count)"
  "`$env:PSModulePath = `$null`n$text" | Set-Content "$f.ps1"
  Start-Process powershell -Credential $creds[$who] -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "$f.ps1 *> $f.txt"
  Get-Content "$f.txt" | ForEach-Object { "    [$who] $_" }
}
function List($p) { icacls $p | Where-Object { $_ -and $_ -notmatch 'Successfully' } | ForEach-Object { "      $_" } }
$sch = @'
$env:USERPROFILE = 'V:\Users\ann'; $env:APPDATA = 'V:\Users\ann\AppData\Roaming'; $env:LOCALAPPDATA = 'V:\Users\ann\AppData\Local'
$env:HOMEDRIVE = 'V:'; $env:HOMEPATH = '\Users\ann'; $env:PATH = 'C:\Windows\System32;C:\Windows'
C:\t\sch.exe apply 2>&1 | Select-Object -Last 12
"apply: $LASTEXITCODE"
'@
foreach ($kind in 'as Windows 11 formats a drive', 'as Windows Server formats a drive') {
  "======== $kind"
  @"
create vdisk file=C:\t\disk$($kind.Length).vhdx maximum=128 type=expandable
select vdisk file=C:\t\disk$($kind.Length).vhdx
attach vdisk
create partition primary
format fs=ntfs quick label=second
assign letter=V
"@ | Set-Content C:\disk.txt
  diskpart /s C:\disk.txt | Select-Object -Last 2
  if ($kind -match '11') {
    icacls V:\ /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-11:(OI)(CI)(IO)M' '*S-1-5-11:(M)' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    icacls V:\ /remove:g '*S-1-1-0' '*S-1-3-0' | Out-Null
    icacls V:\ /grant '*S-1-5-11:(M)' '*S-1-5-11:(OI)(CI)(IO)M' | Out-Null
  }
  List V:\
  New-Item -ItemType Directory V:\Users | Out-Null
  As ann 'New-Item -ItemType Directory V:\Users\ann, V:\Users\ann\docs, V:\Users\ann\AppData\Roaming, V:\Users\ann\AppData\Local | Out-Null; "mine" | Set-Content V:\Users\ann\mine.txt; "deep" | Set-Content V:\Users\ann\docs\deep.txt; "x" | Set-Content V:\Users\ann\own-entry.txt; icacls V:\Users\ann\own-entry.txt /grant "*S-1-5-32-545:M" | Out-Null; Test-Path V:\Users\ann\docs\deep.txt'
  As bob 'New-Item -ItemType Directory V:\Users\bob | Out-Null; "bobs" | Set-Content V:\Users\bob\bobs.txt; "from bob" | Set-Content V:\Users\ann\docs\from-bob.txt; "from bob" | Set-Content V:\Users\ann\from-bob.txt; Test-Path V:\Users\ann\docs\from-bob.txt'
  '--- the lists before'; List V:\Users; List V:\Users\ann; List V:\Users\ann\docs\deep.txt
  '--- sch before the commands'; As ann $sch
  '--- the four commands'
  icacls V:\Users\ann /inheritance:r /grant 'ann:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
  icacls V:\Users /inheritance:d
  icacls V:\Users /remove:g '*S-1-5-11' '*S-1-5-32-545'
  icacls V:\Users /grant '*S-1-5-32-545:(OI)(CI)RX'
  foreach ($p in 'V:\Users', 'V:\Users\ann', 'V:\Users\ann\docs', 'V:\Users\ann\docs\deep.txt', 'V:\Users\ann\docs\from-bob.txt', 'V:\Users\ann\own-entry.txt', 'V:\Users\bob', 'V:\Users\bob\bobs.txt') { List $p }
  $rights = @'
foreach ($p in 'V:\Users\ann\mine.txt', 'V:\Users\ann\docs\deep.txt', 'V:\Users\ann\docs\from-bob.txt', 'V:\Users\ann\from-bob.txt', 'V:\Users\ann\own-entry.txt', 'V:\Users\bob\bobs.txt') {
  $r = try { [IO.File]::ReadAllText($p) | Out-Null; 'reads' } catch { 'no read' }
  $w = try { $f = [IO.File]::Open($p, 'Open', 'Write', 'ReadWrite, Delete'); $f.Close(); 'writes' } catch { 'no write' }
  $o = icacls $p /grant "$($env:USERNAME):F" 2>&1 | Out-String; $c = if ($o -match 'Successfully processed 1') { 'changes its list' } else { 'no change of its list' }
  "$p : $r, $w, $c"
}
foreach ($d in 'V:\Users', 'V:\Users\ann', 'V:\Users\ann\docs', 'V:\Users\bob') { $n = try { New-Item -ItemType File "$d\new-$env:USERNAME.txt" -ErrorAction Stop | Out-Null; 'adds a file' } catch { 'adds nothing' }; "$d : $n" }
'@
  '--- what ann can do'; As ann $rights
  '--- what bob can do'; As bob $rights
  '--- sch after the commands'; As ann $sch
  As ann ($sch.Replace('apply', 'remove'))
  '--- the command in the message, for the top of a drive'
  if ($kind -match '11') {
    foreach ($exe in 'earlier', 'sch') {
      $env:CARGO_HOME = 'V:\'
      $text = & "C:\sch\$exe.exe" preflight 2>&1 | Out-String
      $env:CARGO_HOME = $null
      $cmd = [regex]::Match($text, '(?m)icacls .*?(?=\)|$)').Value.Trim()
      "$exe says: $cmd"
      if ($cmd) {
        Set-Content C:\t\hint.cmd "@$cmd"; '  Command Prompt:'; cmd /d /c C:\t\hint.cmd 2>&1 | Select-Object -First 3
        Set-Content C:\t\hint.ps1 $cmd; '  Windows PowerShell:'; powershell -NoProfile -ExecutionPolicy Bypass -File C:\t\hint.ps1 2>&1 | Select-Object -First 3
        '  PowerShell 7:'; pwsh -NoProfile -File C:\t\hint.ps1 2>&1 | Select-Object -First 3
      }
    }
  }
  "select vdisk file=C:\t\disk$($kind.Length).vhdx`ndetach vdisk" | Set-Content C:\disk.txt
  diskpart /s C:\disk.txt | Select-Object -Last 1
}

'======== places that are away'
$env:PATH = 'C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0'
New-Item -ItemType Directory -Force $HOME\target\cargo, $HOME\other | Out-Null
cmd /d /c mklink /J "$HOME\one" "$HOME\target"
cmd /d /c mklink /J "$HOME\two" "$HOME\one"
function Away($title, $cargo, $gone, $back) {
  "== $title"
  $env:CARGO_HOME = $cargo
  C:\sch\sch.exe apply | Select-Object -Last 1
  & $gone
  foreach ($exe in 'earlier', 'sch') { "-- $exe remove --dry-run"; & "C:\sch\$exe.exe" remove --dry-run 2>&1 | Select-String 'cargo|absent|not there|complete' | ForEach-Object { "   $_" } }
  '-- apply'; C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|not there|complete|refused' | Select-Object -First 6 | ForEach-Object { "   $_" }
  '-- remove'; C:\sch\sch.exe remove 2>&1 | Select-String 'cargo|absent|not there|complete' | ForEach-Object { "   $_" }; "   exit $LASTEXITCODE"
  $env:CARGO_HOME = $null
  '-- remove without the variable'; C:\sch\sch.exe remove 2>&1 | Select-String 'cargo|absent|not there|complete|record' | ForEach-Object { "   $_" }; "   exit $LASTEXITCODE"
  & $back
  '-- and when it is back'; C:\sch\sch.exe remove 2>&1 | Select-Object -Last 3; "   exit $LASTEXITCODE"
  "   record left: $(Test-Path $HOME\.config\supply-chain-hardening\record.json); cargo files left: $((Get-ChildItem $HOME\target\cargo -ErrorAction Ignore).Name)"
}
Away 'a junction to a folder that is renamed' "$HOME\one\cargo" { Rename-Item $HOME\target away } { Rename-Item $HOME\away target }
Away 'a junction to a junction' "$HOME\two\cargo" { Rename-Item $HOME\target away } { Rename-Item $HOME\away target }
Away 'the junction itself is gone' "$HOME\one\cargo" { cmd /d /c rmdir "$HOME\one" } { cmd /d /c mklink /J "$HOME\one" "$HOME\target" }
Away 'a folder that the person deleted, on a drive that is there' "$HOME\other\cargo" { Remove-Item -Recurse $HOME\other } { }
cmd /d /c subst Q: $HOME\target
Away 'a letter of subst that is gone' 'Q:\cargo' { cmd /d /c subst Q: /D } { cmd /d /c subst Q: $HOME\target }
Away 'the folder that a letter of subst stands for is gone' 'Q:\cargo' { Rename-Item $HOME\target away } { Rename-Item $HOME\away target }
New-Item -ItemType Directory -Force C:\empty | Out-Null
cmd /d /c mklink /J "$HOME\three" "$HOME\target\cargo"
Away 'a junction that is itself the folder' "$HOME\three" { Rename-Item $HOME\target away } { Rename-Item $HOME\away target }
'== the way out, where the folder does not come back'
$env:CARGO_HOME = "$HOME\one\cargo"; C:\sch\sch.exe apply | Select-Object -Last 1
Remove-Item -Recurse -Force $HOME\target
$out = C:\sch\sch.exe remove 2>&1 | Out-String; $out
foreach ($m in [regex]::Matches($out, 'sch (remove --forget=\S+)')) { "run: $($m.Value)"; Invoke-Expression "C:\sch\sch.exe $($m.Groups[1].Value)" | Select-Object -Last 3 }
C:\sch\sch.exe remove; "exit $LASTEXITCODE"; "record left: $(Test-Path $HOME\.config\supply-chain-hardening\record.json)"
'======== EFS and dates'
