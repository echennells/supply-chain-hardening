$ErrorActionPreference = 'Continue'
$sch = 'C:\sch\sch.exe'
New-Item -ItemType Directory -Force C:\t | Out-Null

'==== Maven .mvn at the drive root (any account may create C:\.mvn): is verify silent?'
New-Item -ItemType Directory -Force C:\.mvn | Out-Null
icacls C:\.mvn | Select-Object -First 3
# jvm.config / maven.config let another account add arbitrary JVM args and CLI options to every Maven build on the drive.
Set-Content C:\.mvn\maven.config "-Dinjected.by.another.account=yes"
Set-Content C:\.mvn\jvm.config "-Dinjected.jvm=yes"
New-Item -ItemType Directory -Force "$HOME\proj" | Out-Null
Set-Content "$HOME\proj\pom.xml" '<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version></project>'
Set-Location "$HOME\proj"
'maven honours the drive-root maven.config?'
mvn -q help:evaluate "-Dexpression=injected.by.another.account" -DforceStdout 2>&1 | Select-Object -Last 1
& $sch apply *>$null
& $sch verify 2>&1 | Select-Object -Last 1
"verify plain exit: $LASTEXITCODE"
& $sch verify --fail-on=config *>$null
"verify --fail-on=config exit: $LASTEXITCODE"
& $sch verify --json 2>$null > C:\t\m.json
$j = Get-Content C:\t\m.json -Raw | ConvertFrom-Json
"gaps=$($j.result.gaps)"
'any GAP row that names C:\.mvn ?'
$j.rows | Where-Object { $_.detail -match '\.mvn' } | ForEach-Object { "$($_.status): $($_.detail)" }
'is C:\.mvn only in project_files (informational)?'
$j.project_files | Where-Object path -match '\.mvn' | ForEach-Object { "project_file: $($_.path)" }
$j.project_sources | Where-Object path -match '\.mvn' | ForEach-Object { "project_source: $($_.path)" }
& $sch remove *>$null
Remove-Item C:\.mvn -Recurse -Force

'==== Gradle: a gradle.properties at the drive root?'
Set-Content C:\gradle.properties "org.gradle.jvmargs=-Dinjected=yes"
Set-Location "$HOME\proj"
& $sch verify --json 2>$null > C:\t\g.json
(Get-Content C:\t\g.json -Raw | ConvertFrom-Json).project_files | Where-Object path -match 'gradle' | ForEach-Object { "gradle project_file: $($_.path)" }
Remove-Item C:\gradle.properties

'==== a user config file with the read-only attribute: can sch still replace it and leave it whole?'
$f = "$HOME\.npmrc"
Set-Content $f "//registry.example/:_authToken=KEEPME`nregistry=https://registry.example/"
attrib +R $f
"before: attrs $((Get-Item $f -Force).Attributes)"
& $sch apply 2>&1 | Select-String '\.npmrc'
"after:  attrs $((Get-Item $f -Force).Attributes)"
"token still present: $([bool](Select-String -Path $f -Pattern 'KEEPME' -Quiet)); file readable: $([bool](Get-Content $f -Raw))"
attrib -R $f
& $sch remove *>$null
exit 0
