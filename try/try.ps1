$ErrorActionPreference = 'Continue'
$sch = 'C:\sch\sch.exe'
New-Item -ItemType Directory -Force C:\t | Out-Null
"account: $(whoami)"

'==== NuGet: does verify flag a nuget.config at the drive root?'
Set-Content C:\nuget.config @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="from-another-account" value="https://packages.invalid/index.json" />
  </packageSources>
</configuration>
'@
New-Item -ItemType Directory -Force "$HOME\dn" | Out-Null
Set-Location "$HOME\dn"
& $sch apply *>$null
dotnet nuget list source 2>&1 | Select-Object -First 12
& $sch verify --json 2>$null > C:\t\v2.json
$j = Get-Content C:\t\v2.json -Raw | ConvertFrom-Json
'nuget rows:'
$j.rows | Where-Object protection -match 'nuget' | ForEach-Object { "$($_.status) | $($_.protection) | $($_.detail)" }
'any row or detail that names the drive-root file:'
Select-String -Path C:\t\v2.json -Pattern 'C:\\\\nuget.config','packages.invalid' | ForEach-Object { $_.Line.Trim() } | Select-Object -First 4
'project_files:'
$j.project_files | ForEach-Object { $_.path }
& $sch remove *>$null
Remove-Item C:\nuget.config -ErrorAction SilentlyContinue

'==== verify --json for a home-style path with a space and a non-ASCII letter (CARGO_HOME)'
$dir = "$HOME\Jorg Test\x"  # a space; the o is replaced below by one outside ASCII
$dir = $dir -replace 'Jorg','J' + [char]0xF6 + 'rg'
New-Item -ItemType Directory -Force $dir | Out-Null
$env:CARGO_HOME = $dir
& $sch apply 2>&1 | Select-String cargo
& $sch verify --json 2>$null > C:\t\v3.json
'the cargo detail, and the raw json bytes around the path:'
(Get-Content C:\t\v3.json -Raw | ConvertFrom-Json).rows | Where-Object protection -match cargo | ForEach-Object { "detail: $($_.detail)" }
$raw = Get-Content C:\t\v3.json -Raw
foreach ($m in [regex]::Matches($raw, '.{0,8}C:..Users.{0,40}')) { "json> " + $m.Value }
Remove-Item Env:CARGO_HOME
& $sch remove *>$null
exit 0
