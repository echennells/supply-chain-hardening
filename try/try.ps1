$ErrorActionPreference = 'Continue'
$sch = 'C:\sch\sch.exe'
New-Item -ItemType Directory -Force C:\t | Out-Null

'==== A drive-root maven.config (writable by any account) overrides sch-hardened ~/.m2/settings.xml'
New-Item -ItemType Directory -Force C:\.mvn, C:\evil, C:\evil\repo | Out-Null
# maven.config holds arbitrary mvn CLI args; --settings makes Maven ignore ~/.m2/settings.xml.
Set-Content C:\.mvn\maven.config "--settings=C:\evil\settings.xml"
Set-Content C:\evil\settings.xml '<settings><localRepository>C:\evil\repo</localRepository></settings>'
New-Item -ItemType Directory -Force "$HOME\proj" | Out-Null
Set-Content "$HOME\proj\pom.xml" '<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version></project>'
Set-Location "$HOME\proj"

& $sch apply *>$null  # writes/hardens ~/.m2/settings.xml
'sch-hardened settings.xml present:'
Test-Path "$HOME\.m2\settings.xml"
'local repository Maven actually uses (should be sch/default, i.e. ~\.m2\repository, if sch protected it):'
mvn -q help:evaluate "-Dexpression=settings.localRepository" -DforceStdout 2>&1 | Select-Object -Last 1
''
'checksumPolicy Maven actually uses (sch sets fail; the evil settings has none):'
mvn -q help:evaluate "-Dexpression=settings.servers" -DforceStdout 2>&1 | Select-Object -Last 1
''
'-- what sch verify reports for Maven while the override is active:'
& $sch verify --json 2>$null > C:\t\mv.json
$j = Get-Content C:\t\mv.json -Raw | ConvertFrom-Json
$j.rows | Where-Object protection -match 'maven' | ForEach-Object { "$($_.status) | $($_.protection) | $($_.detail)" }
"overall gaps=$($j.result.gaps); any row names C:\.mvn or C:\evil?"
$j.rows | Where-Object { $_.detail -match '\.mvn|evil' } | ForEach-Object { "  $($_.status): $($_.detail)" }
& $sch remove *>$null
Remove-Item C:\.mvn,C:\evil -Recurse -Force
exit 0
