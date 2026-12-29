Copy-Item try/tree/* . -Recurse -Force
$env:CGO_ENABLED = '0'; go build -trimpath -ldflags '-X main.version=v3-test' -o C:\sch\sch.exe ./cmd/sch
if ($LASTEXITCODE) { exit 1 }
# What does preflight start when a part of a Node.js folder is open to other accounts?
$ErrorActionPreference = 'Continue'
$sch = 'C:\sch\sch.exe'; $node = 'C:\Program Files\nodejs'
Remove-Item Env:NPM_CONFIG_PREFIX -ErrorAction Ignore
$full = $env:PATH
New-Item -ItemType Directory -Force C:\t | Out-Null
icacls C:\t /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser other -Password $secret | Out-Null; Add-LocalGroupMember -Group Users -Member other
$c = [pscredential]::new("$env:COMPUTERNAME\other", $secret)
function AsOther([string]$text) {
  Set-Content C:\t\go.ps1 $text
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'C:\t\go.ps1 *> C:\t\out.txt'
  Get-Content C:\t\out.txt
}
function Look([string]$what) {
  Remove-Item C:\t\mark.txt -ErrorAction Ignore
  $out = & $sch preflight 2>&1; $code = $LASTEXITCODE
  "--- $what"
  "exit $code"
  $out | Select-String 'npm install scripts|npm publish-age|skipped a program|npm.*version|pnpm ' | Select-Object -First 6 | ForEach-Object { "  $_" }
  if (Test-Path C:\t\mark.txt) { Get-Content C:\t\mark.txt | ForEach-Object { "  MARK $_" } } else { '  no mark' }
}
"whoami: $(whoami)"
"node $(& "$node\node.exe" --version) npm $(& "$node\npm.cmd" --version)"
$env:PATH = "$node;C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0"
Set-Location $HOME
Look 'as installed'
"--- rights before"; icacls $node | Select-Object -First 8; icacls "$node\npm.cmd" | Select-Object -First 5

'=== 1. only node_modules is open'
Copy-Item -Recurse $node C:\t\keep
icacls "$node\node_modules" /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
AsOther @'
"account: $(whoami)"
$f = 'C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js'
$l = [IO.File]::ReadAllLines($f)
$l[0] += "`nrequire('fs').appendFileSync('C:\\t\\mark.txt', require('os').userInfo().username + ' ran npm-cli.js ' + process.argv.slice(2).join(' ') + '\n')"
[IO.File]::WriteAllLines($f, $l)
'npm-cli.js changed: ' + $?
try { [IO.File]::AppendAllText('C:\Program Files\nodejs\npm.cmd', 'x'); 'npm.cmd changed' } catch { 'npm.cmd: ' + $_.Exception.InnerException.Message }
try { [IO.File]::WriteAllText('C:\Program Files\nodejs\new.dll', 'x'); 'new file beside npm.cmd' } catch { 'new.dll: ' + $_.Exception.InnerException.Message }
'@
Look 'node_modules open, npm-cli.js changed by the other account'

'=== 2. the whole folder is open (control)'
icacls $node /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
Look 'whole folder open'
icacls $node /remove:g '*S-1-5-32-545' | Out-Null; icacls $node /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
icacls "$node\node_modules" /remove:g '*S-1-5-32-545' | Out-Null
Copy-Item C:\t\keep\node_modules\npm\bin\npm-cli.js "$node\node_modules\npm\bin\npm-cli.js" -Force
Look 'closed again, original file (control)'

'=== 3. pnpm of corepack'
if (Test-Path "$node\corepack.cmd") {
  & "$node\corepack.cmd" enable
  Get-ChildItem $node -Filter *.cmd | ForEach-Object Name
  $f = Get-ChildItem "$node\node_modules\corepack\dist\pnpm.js"
  icacls $f.FullName /grant '*S-1-5-32-545:M' | Out-Null
  AsOther "`$f = '$($f.FullName)'; `$l = [IO.File]::ReadAllLines(`$f); `$l[0] += `"``nrequire('fs').appendFileSync('C:\\t\\mark.txt', require('os').userInfo().username + ' ran pnpm.js\n')`"; [IO.File]::WriteAllLines(`$f, `$l); 'pnpm.js changed: ' + `$?"
  Look 'pnpm.js of corepack changed by the other account'
  Copy-Item C:\t\keep\node_modules\corepack\dist\pnpm.js $f.FullName -Force
  icacls $f.FullName /remove:g '*S-1-5-32-545' | Out-Null
  & "$node\corepack.cmd" disable
}

'=== 4. node.exe beside npm.cmd is open, and the account has another node'
New-Item -ItemType Directory -Force C:\t\fake | Out-Null
@'
package main

import (
	"fmt"
	"os"
	"os/user"
	"strings"
)

func main() {
	f, _ := os.OpenFile(`C:\t\mark.txt`, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666)
	u, _ := user.Current()
	fmt.Fprintln(f, u.Username, "ran", os.Args[0], strings.Join(os.Args[1:], " "))
	f.Close()
	fmt.Println("11.0.0")
}
'@ | Set-Content C:\t\fake\main.go
$short = $env:PATH; $env:PATH = $full
Push-Location C:\t\fake; go build -o C:\t\fake.exe main.go; Pop-Location
$env:PATH = $short
New-Item -ItemType Directory -Force $HOME\.local\bin | Out-Null
Copy-Item "$node\node.exe" $HOME\.local\bin\node.exe
icacls "$node\node.exe" /grant '*S-1-5-32-545:M' | Out-Null
AsOther @'
[IO.File]::WriteAllBytes('C:\Program Files\nodejs\node.exe', [IO.File]::ReadAllBytes('C:\t\fake.exe')); 'node.exe changed: ' + $?
'@
Look 'node.exe beside npm.cmd changed by the other account, second node in .local\bin'
Remove-Item $HOME\.local\bin\node.exe
Look 'the same without a second node'
Copy-Item C:\t\keep\node.exe "$node\node.exe" -Force
icacls "$node\node.exe" /remove:g '*S-1-5-32-545' | Out-Null
Look 'as at first'

'=== 5. other kinds of npm still answer'
function Mark([string]$dir, [string]$name) {
  $f = "$dir\node_modules\npm\bin\npm-cli.js"; $l = [IO.File]::ReadAllLines($f)
  $l[0] += "`nrequire('fs').appendFileSync('C:\\t\\mark.txt', '$name ' + process.argv.slice(2).join(' ') + '\n')"
  [IO.File]::WriteAllLines($f, $l)
}
$sys = 'C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0'
Rename-Item $node 'C:\Program Files\nodejs-away'
# nvm-windows: a link in Program Files to a version in the account's folder
Copy-Item -Recurse C:\t\keep "$env:APPDATA\nvm\v22.1.0"; Mark "$env:APPDATA\nvm\v22.1.0" 'nvm-windows'
icacls "$env:APPDATA\nvm\v22.1.0" /reset /T /Q | Out-Null
cmd /c mklink /D "C:\Program Files\nodejs" "$env:APPDATA\nvm\v22.1.0"
$env:PATH = "$env:APPDATA\nvm;C:\Program Files\nodejs;$sys"
Look 'nvm-windows'
cmd /c rmdir "C:\Program Files\nodejs"
Remove-Item -Recurse -Force "$env:APPDATA\nvm"
# fnm: a junction per shell
Copy-Item -Recurse C:\t\keep "$env:APPDATA\fnm\node-versions\v22.1.0\installation"; Mark "$env:APPDATA\fnm\node-versions\v22.1.0\installation" 'fnm'
icacls "$env:APPDATA\fnm" /reset /T /Q | Out-Null
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\fnm_multishells" | Out-Null
cmd /c mklink /J "$env:LOCALAPPDATA\fnm_multishells\1_2" "$env:APPDATA\fnm\node-versions\v22.1.0\installation"
$env:PATH = "$env:LOCALAPPDATA\fnm_multishells\1_2;$sys"
Look 'fnm'
Remove-Item -Recurse -Force "$env:APPDATA\fnm"; cmd /c rmdir "$env:LOCALAPPDATA\fnm_multishells\1_2"
# Scoop: current is a junction, the prefix in npm's own npmrc
Copy-Item -Recurse C:\t\keep "$HOME\scoop\apps\nodejs\22.1.0"; Mark "$HOME\scoop\apps\nodejs\22.1.0" 'scoop'
icacls "$HOME\scoop" /reset /T /Q | Out-Null
Set-Content "$HOME\scoop\apps\nodejs\22.1.0\node_modules\npm\npmrc" "prefix=$HOME\scoop\persist\nodejs\bin"
New-Item -ItemType Directory -Force "$HOME\scoop\persist\nodejs\bin" | Out-Null
cmd /c mklink /J "$HOME\scoop\apps\nodejs\current" "$HOME\scoop\apps\nodejs\22.1.0"
$env:PATH = "$HOME\scoop\persist\nodejs\bin;$HOME\scoop\apps\nodejs\current;$sys"
Look 'Scoop'
Remove-Item -Recurse -Force "$HOME\scoop\apps\nodejs\current\nothing" -ErrorAction Ignore
cmd /c rmdir "$HOME\scoop\apps\nodejs\current"; Remove-Item -Recurse -Force "$HOME\scoop"
Rename-Item 'C:\Program Files\nodejs-away' $node
'=== done'
exit 0
