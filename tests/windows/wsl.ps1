# wsl.ps1 SCH SCH_LINUX: the sch of Linux in distributions of WSL, and the one
# of Windows in their folders. For a machine that is thrown away: it installs
# Ubuntu and Debian, and it stops every distribution.
param([string]$Sch, [string]$Linux)
$env:WSL_UTF8 = '1'
$PSNativeCommandUseErrorActionPreference = $false
$failed = 0
function Check([bool]$ok, [string]$what) { if ($ok) { "ok      $what" } else { "FAILED  $what"; $script:failed = 1 } }
$dir = 'C:\schwsl'; $drive = '/mnt/c/schwsl'
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $Linux "$dir\sch"
(Get-Content -Raw "$PSScriptRoot\wsl.sh") -replace "`r", '' | Set-Content -NoNewline "$dir\wsl.sh"
$node = 'https://nodejs.org/dist/v26.15.1/node-v26.15.1-linux-x64.tar.gz'
& "$env:SystemRoot\System32\curl.exe" -sSfL --retry 3 -o "$dir\node.tgz" $node
if ((Get-FileHash "$dir\node.tgz").Hash -ne '1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd') { 'Node is not the expected file'; exit 1 }

function Part([string]$distro, [string]$part, [string]$user = 'ann') {
  "--- $distro, $part"
  wsl.exe -d $distro -u $user --cd '~' -e bash "$drive/wsl.sh" $part $drive
  if ($LASTEXITCODE) { $script:failed = 1 }
}
foreach ($distro in 'Ubuntu-24.04', 'Debian') {
  "=== $distro"
  wsl.exe --install --no-launch -d $distro | Select-Object -Last 1
  Part $distro setup root
  Part $distro copy
  Part $distro root root
  Part $distro node
  Part $distro roundtrip
}

$distro = 'Ubuntu-24.04'
"--- $distro, which sessions have the variables"
wsl.exe -d $distro -u ann --cd '~' -e sch apply | Select-Object -Last 1
$script = "$drive/wsl.sh"
$sessions = [ordered]@{
  'wsl COMMAND'                    = 'has not', @('bash', $script, 'variables')
  'wsl -e COMMAND'                 = 'has not', @('-e', 'bash', $script, 'variables')
  'wsl --shell-type login COMMAND' = 'has', @('--shell-type', 'login', '--', 'bash', $script, 'variables')
  'wsl -e bash -lc'                = 'has', @('-e', 'bash', '-lc', "bash $script variables")
  'wsl bash -lic'                  = 'has', @('bash', '-lic', "bash $script variables")
}
foreach ($how in $sessions.Keys) {
  $want, $words = $sessions[$how]
  $got = wsl.exe -d $distro -u ann @words | Select-Object -Last 1
  Check ($got -eq $want) "$how $want the variables ($got)"
}

Part $distro bashrc
$got = wsl.exe -d $distro -u ann --shell-type login which npm | Select-Object -Last 1
Check ($got -ne '/home/ann/own/npm') "wsl --shell-type login COMMAND does not find an npm that ~/.bashrc adds ($got)"
$got = wsl.exe -d $distro -u ann bash -lic 'command -v npm' | Select-Object -Last 1
Check ($got -eq '/home/ann/own/npm') "wsl bash -lic finds it ($got)"

"--- the sch of Windows in a folder of $distro"
Push-Location "\\wsl.localhost\$distro\home\ann"
$said = & $Sch verify | Out-String
Pop-Location
Check ($said.Contains("This folder is in the WSL distribution $distro.")) 'it says that its rows are about Windows'
wsl.exe -d $distro -u ann --cd '~' -e sch remove | Select-Object -Last 1

"--- the mount option metadata"
Part $distro metadata
wsl.exe --terminate $distro
Part $distro planted

'--- WSL 1'
Part Debian wsl2
wsl.exe --set-version Debian 1 | Select-Object -Last 1
Part Debian wsl1
wsl.exe --set-version Debian 2 | Select-Object -Last 1
Part Debian back
exit $failed
