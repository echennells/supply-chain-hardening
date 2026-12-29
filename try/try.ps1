$off = "${env:ProgramFiles(x86)}\Microsoft SDKs\NuGetPackages"
$pk = Get-ChildItem $off -Recurse -Filter *.nupkg
$r = $pk | ForEach-Object -ThrottleLimit 16 -Parallel {
  $id = $_.Directory.Parent.Name.ToLower(); $v = $_.Directory.Name.ToLower()
  $c = try { (Invoke-WebRequest -Method Head "https://api.nuget.org/v3-flatcontainer/$id/$v/$id.$v.nupkg").StatusCode } catch { [int]$_.Exception.Response.StatusCode }
  [pscustomobject]@{ c = $c; n = "$id $v" }
}
$r | Group-Object c | ForEach-Object { "$($_.Count) x $($_.Name)" }
$r | Where-Object c -ne 200 | ForEach-Object n
