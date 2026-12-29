$off = "${env:ProgramFiles(x86)}\Microsoft SDKs\NuGetPackages"
C:\sch\sch.exe apply | Out-Null
$cfg = "$env:APPDATA\NuGet\NuGet.Config"
$sch = (Get-Content $cfg -Raw) -replace '</configuration>', "<fallbackPackageFolders><clear /></fallbackPackageFolders></configuration>"
$with = $sch -replace '(<add key="nuget.org" value="[^>]*/>)', "`$1`n<add key=`"off`" value=`"$off\`" />"
$only = $sch -replace '<add key="nuget.org" value="[^>]*/>', "<add key=`"off`" value=`"$off\`" />"
$todo = Get-ChildItem $off -Recurse -Filter *.nupkg | Group-Object { $_.Directory.Parent.Name } | ForEach-Object { $_.Group[0] }
Set-Content $cfg $sch
$bad = $todo | ForEach-Object -ThrottleLimit 4 -Parallel { $r = dotnet nuget verify $_.FullName --all 2>&1 | Out-String; if ($LASTEXITCODE) { [pscustomobject]@{ f = $_; why = (($r -split "`n" | Where-Object { $_ -match 'NU\d{4}' } | Select-Object -First 1) -replace '^.*?(NU\d{4}: ).*?(?=[A-Z][a-z]+ .*)', '$1') } } }
'== why'; $bad | Group-Object { ($_.why -replace "'[^']*'", 'X').Trim() } | ForEach-Object { "$($_.Count) x $($_.Name)" }
'== those packages'; ($bad | Select-Object -First 60 | ForEach-Object { $_.f.Directory.Parent.Name + ' ' + $_.f.Directory.Name }) -join '; '
$conf = @{ 'sch now' = $sch; 'with' = $with; 'only off' = $only }
$pick = @($bad | Where-Object { $_.f.Directory.Parent.Name -match 'fakes|mstest|codecov|NETStandard|System.Collections$|CSharp$|testplatform|Xaml|WindowsApp' } | Select-Object -First 8) + @($bad | Select-Object -Last 6)
New-Item -ItemType Directory C:\w | Out-Null
foreach ($label in 'sch now', 'with', 'only off') {
  Set-Content $cfg $conf[$label]
  $pick | ForEach-Object -ThrottleLimit 4 -Parallel {
    $id = $_.f.Directory.Parent.Name; $ver = $_.f.Directory.Name; $d = "C:\w\$([guid]::NewGuid())"; New-Item -ItemType Directory $d | Out-Null
    "<Project Sdk=`"Microsoft.NET.Sdk`"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageDownload Include=`"$id`" Version=`"[$ver]`" /></ItemGroup></Project>" | Set-Content "$d\a.csproj"
    $r = dotnet restore "$d\a.csproj" --packages "$d\p" 2>&1 | Out-String
    $x = $LASTEXITCODE
    $src = Get-ChildItem "$d\p" -Recurse -Filter .nupkg.metadata -ErrorAction SilentlyContinue | Select-Object -First 1 | ForEach-Object { (Get-Content $_.FullName | ConvertFrom-Json).source }
    "$using:label | $id $ver : exit $x from $src " + ([string](($r -split "`n" | Where-Object { $_ -match 'error' } | Select-Object -First 1)) -replace '^.*error ', '')
  }
}
