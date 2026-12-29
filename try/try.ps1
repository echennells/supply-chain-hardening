$ErrorActionPreference = 'Continue'
$env:CGO_ENABLED = '0'
Copy-Item -Recurse . C:\basetree
Copy-Item -Recurse -Force try\base\* C:\basetree\
Push-Location C:\basetree; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\schbase\sch.exe ./cmd/sch; Pop-Location
Get-ChildItem C:\sch, C:\schbase | Format-Table Name, Length
python -B try/t3.py
Write-Output '== an ordinary account and the two commands'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser ann -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member ann
New-Item -ItemType Directory -Force C:\t | Out-Null
Copy-Item C:\sch\sch.exe C:\t; icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\ann", $secret)
function As-Ann($name, $text) {
@"
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"; `$env:PSModulePath = ''
Set-Location C:\t
$text
"@ | Set-Content C:\t\go.ps1
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
  "--- $name"; Get-Content C:\t\out.txt
}
$write = @'
$env:CARGO_HOME = "V:\Users\ann\cargo-home"
try { "x" | Set-Content -ErrorAction Stop "$env:CARGO_HOME\cache.txt"; "ann can write a file there" } catch { "ann cannot write there: $_" }
$o = .\sch.exe apply 2>&1 | Out-String; "apply exit $LASTEXITCODE"
($o -split "`n") | Where-Object { $_ -match 'V:|refus|denied|cannot' } | Select-Object -First 4
"written: $(Test-Path $env:CARGO_HOME\config.toml)"
.\sch.exe remove 2>&1 | Select-Object -Last 1
'@
cmd /c mkdir V:\Users; Get-PSDrive V | Out-Null
As-Ann 'makes her folder in V:\Users, as Windows left it' ('New-Item -ItemType Directory V:\Users\ann\cargo-home | Out-Null; icacls V:\Users\ann' + "`n" + $write)
icacls V:\Users /inheritance:d
icacls V:\Users /remove:g '*S-1-5-11'
icacls V:\Users
icacls V:\Users\ann
As-Ann 'after the two commands of the guide' $write
Write-Output '== folders below one that the account may only pass through'
cmd /c mkdir C:\dept\proj C:\dept\tools C:\plain\proj C:\plain\tools
foreach ($d in 'C:\dept', 'C:\plain') {
  "@echo of the project" | Set-Content $d\proj\npm.cmd
  "@echo of the tools" | Set-Content $d\tools\npm.cmd
  "min-release-age=0" | Set-Content $d\proj\.npmrc
}
icacls C:\dept /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
icacls C:\dept\proj /grant 'ann:(OI)(CI)M' /T | Out-Null
icacls C:\dept\tools /grant 'ann:(OI)(CI)RX' /T | Out-Null
icacls C:\dept; icacls C:\dept\proj
$node = Split-Path (Get-Command npm.cmd).Source
$look = @'
$env:PATH = 'NODE;C:\Windows\System32;C:\Windows'; $env:USERNAME = 'ann'; Remove-Item env:PSModulePath; $env:PATHEXT = '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC'
Get-ChildItem env: | Where-Object Name -NotMatch '^(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)$' | Remove-Item
.\sch.exe apply | Select-Object -Last 1
$first = $env:PATH
foreach ($d in 'C:\plain', 'C:\dept') {
  Set-Location $d\proj
  "$d\proj: cmd runs: $(cmd /d /c npm --version)"
  $r = C:\t\sch.exe verify --json | ConvertFrom-Json
  $r.rows | Where-Object { $_.protection -in 'npm lifecycle scripts blocked', 'npm age gate' } | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" }
  "   files named: $($r.project_files.path)"
  (C:\t\sch.exe verify) | Select-String 'project|folder you are in' | Select-Object -First 6 | ForEach-Object { "   text: $_" }
  Set-Location C:\t
  $env:PATH = "$d\tools;$first"
  "$d\tools first on PATH: cmd runs: $(cmd /d /c npm --version)"
  $r = C:\t\sch.exe verify --json | ConvertFrom-Json
  $r.rows | Where-Object { $_.protection -in 'npm lifecycle scripts blocked', 'env unvouched variables' -or $_.protection -like 'npm on*' } | ForEach-Object { "   $($_.status) $($_.protection): $($_.detail)" }
  $env:PATH = $first
}
'@.Replace('NODE', $node)
As-Ann 'verify there' $look
