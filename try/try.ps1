$ErrorActionPreference = 'Continue'
$off = "${env:ProgramFiles(x86)}\Microsoft SDKs\NuGetPackages"
C:\sch\sch.exe apply | Out-Null
$cfg = "$env:APPDATA\NuGet\NuGet.Config"
$sch = Get-Content $cfg -Raw
$sch
$with = $sch -replace '(<add key="nuget.org" value="[^>]*/>)', "`$1`n    <add key=`"Microsoft Visual Studio Offline Packages`" value=`"$off\`" />"
$pk = Get-ChildItem $off -Recurse -Filter *.nupkg
"packages $($pk.Count)"
# one version of each package: does it pass the rule of sch, from this folder only?
$only = $sch -replace '<add key="nuget.org" value="[^>]*/>', "<add key=`"off`" value=`"$off\`" />"
Set-Content $cfg $only
$todo = $pk | Group-Object { $_.Directory.Parent.Name } | ForEach-Object { $_.Group[0] } | Select-Object -First 400
$res = @{}
$out = $todo | ForEach-Object -ThrottleLimit 4 -Parallel {
  $r = dotnet nuget verify $_.FullName --all 2>&1 | Out-String
  $who = ([regex]::Matches($r, 'Signature type: (\w+)') | ForEach-Object { $_.Groups[1].Value }) -join '+'
  "$LASTEXITCODE $who"
}
'== signatures: exit code and kind'; $out | Group-Object | ForEach-Object { "$($_.Count) x $($_.Name)" }
function Try-Restore($label, $conf, $id, $ver) {
  Set-Content $cfg $conf
  $d = "C:\w\$([guid]::NewGuid())"; New-Item -ItemType Directory $d | Out-Null
  "<Project Sdk=`"Microsoft.NET.Sdk`"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include=`"$id`" Version=`"$ver`" /></ItemGroup></Project>" | Set-Content "$d\a.csproj"
  $env:NUGET_PACKAGES = "$d\p"
  $r = dotnet restore "$d\a.csproj" 2>&1 | Out-String
  "$label $id $ver : exit $LASTEXITCODE " + (($r -split "`n" | Where-Object { $_ -match 'error|warn' } | Select-Object -First 2) -join ' | ').Trim()
}
foreach ($id in 'newtonsoft.json', 'mstest.testframework', 'coverlet.collector', 'microsoft.net.test.sdk', 'microsoft.qualitytools.testing.fakes', 'microsoft.win32.systemevents') {
  $v = (Get-ChildItem "$off\$id" -Directory | Select-Object -First 1).Name
  Try-Restore 'sch now   ' $sch $id $v
  Try-Restore 'with      ' $with $id $v
  Try-Restore 'only off  ' $only $id $v
}
