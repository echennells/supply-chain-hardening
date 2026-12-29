Get-ChildItem "${env:ProgramFiles(x86)}\NuGet\Config" -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName; Get-Content $_.FullName; (Get-Acl $_.FullName).AccessToString }
foreach ($d in "${env:ProgramFiles(x86)}\Microsoft SDKs\NuGetPackages", "${env:ProgramFiles(x86)}\NuGet") { "== $d"; (Get-Acl $d).Owner; (Get-Acl $d).AccessToString; "packages: " + (Get-ChildItem $d -Recurse -Filter *.nupkg -ErrorAction SilentlyContinue | Measure-Object).Count }
Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft SDKs\NuGetPackages" | Select-Object -First 40 -ExpandProperty Name
'== before'; dotnet nuget list source
C:\sch\sch.exe apply | Out-Null
'== after apply'; dotnet nuget list source
Get-Content "$env:APPDATA\NuGet\NuGet.Config"
