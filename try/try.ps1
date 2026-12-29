# An ordinary account in folders that an administrator made for it.
$ErrorActionPreference = 'Continue'
Copy-Item -Recurse . C:\before
Copy-Item try\old\main.go.txt C:\before\cmd\sch\main.go
foreach ($f in 'askpass','onwindows','shellpath') { Copy-Item "try\old\$f.go.txt" "C:\before\internal\verify\$f.go" }
New-Item -ItemType Directory -Force C:\t, C:\markgo | Out-Null
@'
package main

import ("fmt"; "os")

func main() {
	f, _ := os.OpenFile(`C:\t\started.txt`, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666)
	p, _ := os.Executable()
	fmt.Fprintln(f, p)
	f.Close()
	fmt.Println(p)
}
'@ | Set-Content C:\markgo\main.go
$env:CGO_ENABLED = '0'
Push-Location C:\before; go build -trimpath -o C:\t\before\sch.exe ./cmd/sch; Pop-Location
go build -o C:\t\mark.exe C:\markgo\main.go
Remove-Item env:CGO_ENABLED
New-Item -ItemType Directory C:\t\now | Out-Null; Copy-Item C:\sch\sch.exe C:\t\now\sch.exe; Copy-Item C:\sch\sch.exe C:\t\sch.exe
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
$name = 'ann'
New-LocalUser $name -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member $name
# Folders of an administrator, in which the account may write.
foreach ($d in 'C:\work', 'C:\Program Files\work', 'C:\Program Files\open') {
  New-Item -ItemType Directory $d | Out-Null
  icacls $d /inheritance:d | Out-Null
  icacls $d /remove 'Authenticated Users' 'Users' | Out-Null
  icacls $d /grant $(if ($d -like '*open') { 'Users:(OI)(CI)M' } else { "${name}:(OI)(CI)M" }) | Out-Null
  icacls $d /setowner Administrators | Out-Null
}
# An archive that the administrator unpacked there.
New-Item -ItemType Directory C:\work\.venv\Scripts | Out-Null
Copy-Item C:\t\mark.exe C:\work\.venv\Scripts\python.exe
"home = C:\Python" | Set-Content C:\work\.venv\pyvenv.cfg
icacls C:\work\.venv /setowner Administrators /T | Out-Null
icacls C:\work; icacls 'C:\Program Files\work'; icacls C:\work\.venv
@"
`$env:PATH = 'C:\Program Files\nodejs;C:\Windows\System32;C:\Windows;$(Split-Path (Get-Command python).Source);$(Split-Path (Get-Command gradle).Source)'
Set-Location C:\t
"account: `$(whoami)"
`$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
`$own = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`$sid").ProfileImagePath
Get-ChildItem env: | Where-Object Name -notmatch '^(ALLUSERSPROFILE|CommonProgram.*|COMPUTERNAME|ComSpec|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|windir)$' | ForEach-Object { Remove-Item "env:`$(`$_.Name)" -ErrorAction SilentlyContinue }
`$env:USERPROFILE = `$own; `$env:APPDATA = "`$own\AppData\Roaming"; `$env:LOCALAPPDATA = "`$own\AppData\Local"
`$env:HOMEDRIVE = Split-Path -Qualifier `$own; `$env:HOMEPATH = Split-Path -NoQualifier `$own
`$env:TEMP = `$env:TMP = "`$own\AppData\Local\Temp"
C:\t\sch.exe apply | Select-Object -Last 3
"apply: `$LASTEXITCODE"
function Look([string]`$label, [string]`$dir, [string[]]`$watch) {
  Push-Location `$dir
  foreach (`$b in 'before', 'now') {
    Remove-Item C:\t\started.txt -ErrorAction SilentlyContinue
    `$out = & C:\t\`$b\sch.exe verify --json | Out-String
    `$rows = (`$out | ConvertFrom-Json).rows
    foreach (`$w in `$watch) { `$r = `$rows | Where-Object protection -eq `$w; "`$label [`$b] `$(`$w): `$(`$r.status) | `$(`$r.detail)" }
    "`$label [`$b] started: `$((Get-Content C:\t\started.txt -ErrorAction SilentlyContinue | Select-Object -Unique) -join ', ')"
  }
  Pop-Location
}
`$npm = 'npm age gate'; `$pip = 'pip native age gate'; `$gradle = 'gradle HTTPS-only repos'
Look 'at home' `$own `$npm, `$pip, `$gradle
foreach (`$d in 'C:\work', 'C:\Program Files\work', 'C:\Program Files\open', 'C:\Windows\Temp', 'C:\Windows\Tasks') {
  "@echo `$d\npm.cmd>>C:\t\started.txt``r``n@call ""C:\Program Files\nodejs\npm.cmd"" %*``r``n" | Set-Content "`$d\npm.cmd"
  Copy-Item C:\t\mark.exe "`$d\java.exe"
  if (-not (Test-Path "`$d\npm.cmd")) { "no file in `$d"; continue }
  Push-Location `$d; "cmd says: `$(cmd /d /c 'npm --version')"; Pop-Location
  Look `$d `$d `$npm, `$gradle
  Remove-Item "`$d\npm.cmd", "`$d\java.exe"
  "@echo `$d\deno.cmd>>C:\t\started.txt``r``n@echo deno 2.9.9``r``n" | Set-Content "`$d\deno.cmd"
  Look "`$d, deno only there" `$d 'deno publish-age gate'
  Remove-Item "`$d\deno.cmd"
}
`$env:VIRTUAL_ENV = '.venv'
Look 'VIRTUAL_ENV=.venv in C:\work' 'C:\work' `$pip
`$env:VIRTUAL_ENV = 'C:\work\.venv'
Look 'VIRTUAL_ENV=C:\work\.venv in C:\work' 'C:\work' `$pip
`$env:PATH = "C:\work\.venv\Scripts;`$env:PATH"
Look 'the same, with its Scripts first on PATH' 'C:\work' `$pip
Remove-Item env:VIRTUAL_ENV
`$env:PATH = `$env:PATH -replace '^[^;]*;', ''
foreach (`$h in 'Z:\ann', 'C:\new', 'C:\work', 'C:\work\new', 'C:\Program Files\x', 'C:\ProgramData\x', 'C:\Users\Public', 'D:\', 'C:\Users\Administrator') {
  `$env:HOME = `$h
  foreach (`$b in 'before', 'now') { `$o = & C:\t\`$b\sch.exe apply 2>&1 | Out-String; "HOME=`$h [`$b] apply `$LASTEXITCODE `$(if (`$o -match 'HOME names it') { 'noted' }) `$(if (`$LASTEXITCODE) { `$o.Trim().Split("``n")[-1] })" }
}
Remove-Item env:HOME
C:\t\sch.exe remove | Select-Object -Last 2
"@ | Set-Content C:\t\go.ps1
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('C:\t\go.ps1', [ref]$null, [ref]$e); $e | ForEach-Object { "parse: $_" }
$c = [pscredential]::new("$env:COMPUTERNAME\$name", $secret)
Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
Get-Content C:\t\out.txt
python -B try\more.py
