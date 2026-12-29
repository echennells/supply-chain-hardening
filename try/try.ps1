$ErrorActionPreference = 'Continue'
$sch = 'C:\sch\sch.exe'
New-Item -ItemType Directory -Force C:\t | Out-Null
$nonascii = 'J' + [char]0x00F6 + 'rg Test'   # Jörg Test: a space and a non-ASCII letter

'==== NuGet drive-root: full gap accounting and project_sources'
Set-Content C:\nuget.config "<configuration><packageSources><add key=`"from-another-account`" value=`"https://packages.invalid/index.json`" /></packageSources></configuration>"
New-Item -ItemType Directory -Force "$HOME\dn" | Out-Null
Set-Location "$HOME\dn"
& $sch apply *>$null
& $sch verify --fail-on=config 2>&1 | Select-Object -Last 1
"verify --fail-on=config exit: $LASTEXITCODE  (1 means a config GAP)"
& $sch verify --json 2>$null > C:\t\v.json
$j = Get-Content C:\t\v.json -Raw | ConvertFrom-Json
"gaps=$($j.result.gaps) weaks=$($j.result.weaks)"
'project_sources entries:'
$j.project_sources | ConvertTo-Json -Depth 6
& $sch remove *>$null
Remove-Item C:\nuget.config -ErrorAction SilentlyContinue

'==== JSON path bytes for a redirected dir with a space + non-ASCII letter'
$dir = "$HOME\$nonascii\x"
New-Item -ItemType Directory -Force $dir | Out-Null
$env:CARGO_HOME = $dir
'-- apply stdout (user-facing text report):'
& $sch apply 2>&1 | Select-String cargo
& $sch verify --json 2>$null > C:\t\c.json
'-- raw JSON bytes that mention the home path:'
$raw = Get-Content C:\t\c.json -Raw
foreach ($m in [regex]::Matches($raw, 'C:..Users[^"]{0,45}')) { "json> " + $m.Value }
Remove-Item Env:CARGO_HOME
& $sch remove *>$null
exit 0
