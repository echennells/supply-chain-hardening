$ErrorActionPreference = 'Continue'
$sch = 'C:\sch\sch.exe'
"account: $(whoami)"

'==== NuGet config at the drive root, which NuGet reads for every project on the drive'
# Any account may add a file directly in C:\ (Authenticated Users have AddFile there).
Set-Content C:\nuget.config @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="from-another-account" value="https://packages.invalid/index.json" />
  </packageSources>
</configuration>
'@
icacls C:\nuget.config
New-Item -ItemType Directory -Force "$HOME\dn" | Out-Null
Set-Location "$HOME\dn"
'dotnet new sources before apply:'
dotnet nuget list source 2>&1 | Select-Object -First 20
'-- sch apply (writes the user NuGet.Config with <clear/> + only nuget.org), then list sources'
& $sch apply 2>&1 | Select-String -Pattern 'nuget|NuGet|refused' 
'dotnet sources after apply, from a project on C:\ :'
dotnet nuget list source 2>&1 | Select-Object -First 30
'-- does verify name the drive-root nuget.config?'
& $sch verify --json | Set-Content C:\t\v2.json
$rows = (Get-Content C:\t\v2.json -Raw | ConvertFrom-Json).rows
$rows | Where-Object protection -match 'nuget' | ForEach-Object { "$($_.status) $($_.protection): $($_.detail)" }
'project_files seen:'
(Get-Content C:\t\v2.json -Raw | ConvertFrom-Json).project_files | ForEach-Object { "$($_.path) [$($_.tools -join ',')]" }
'grep for the drive-root file anywhere in the json:'
Select-String -Path C:\t\v2.json -Pattern 'nuget.config','packages.invalid' -SimpleMatch | ForEach-Object { $_.Line.Trim() } | Select-Object -First 5
& $sch remove 2>&1 | Select-Object -Last 1
Remove-Item C:\nuget.config

'==== a redirected config dir whose path has a space and a letter outside ASCII, for the JSON'
$dir = "$HOME\a b\naïve"
New-Item -ItemType Directory -Force $dir | Out-Null
$env:CARGO_HOME = $dir
& $sch apply 2>&1 | Select-String cargo
& $sch verify --json | Set-Content C:\t\v3.json
$j = Get-Content C:\t\v3.json -Raw | ConvertFrom-Json
$j.rows | Where-Object protection -match cargo | ForEach-Object { "detail: $($_.detail)" }
'raw json lines mentioning the dir:'
Select-String -Path C:\t\v3.json -Pattern 'a b','naïve','a%20','a\\\\ b' | ForEach-Object { $_.Line.Trim() } | Select-Object -First 6
'the file that was actually written:'
Get-ChildItem $dir | ForEach-Object FullName
Remove-Item Env:CARGO_HOME
& $sch remove 2>&1 | Select-Object -Last 1
exit 0
