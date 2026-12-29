$ErrorActionPreference = 'Continue'
$h = $env:USERPROFILE
New-Item -ItemType Directory -Force C:\zz, zzprobe | Out-Null
Copy-Item try\probe_test.go zzprobe\
go test -c -o C:\zz\probe.exe ./zzprobe/
function asksch($file) {
  $env:ZZFILE = $file
  & C:\zz\probe.exe '-test.run' Generic '-test.v' | Select-String 'CASE|windows:|sch:' | ForEach-Object Line
  $env:ZZFILE = ''
}
$b = "$h\zzm"
New-Item -ItemType Directory $b, $b\at, $b\phys, $b\phys\deep | Out-Null
"== .. in a link that lies in a folder reached through a folder LINK"
Set-Content $b\at\x.txt 'beside the link'; Set-Content $b\phys\x.txt 'above the real folder'
cmd /c mklink /D $b\at\s $b\phys\deep | Out-Null
cmd /c mklink $b\phys\deep\L '..\x.txt' | Out-Null
asksch "$b\at\s\L"
"== .. in a link after another folder link in the same target"
cmd /c mklink /D $b\at\s2 $b\phys\deep | Out-Null
cmd /c mklink $b\at\M 's2\..\x.txt' | Out-Null
asksch "$b\at\M"

"== CARGO_HOME is a junction; its config.toml is a relative link to ..\shared.toml"
New-Item -ItemType Directory $b\seen, $b\real, $b\real\cargo | Out-Null
cmd /c mklink /J $b\seen\cargo $b\real\cargo | Out-Null
Set-Content $b\seen\shared.toml "[alias]`nzzseen = 'version'"
Set-Content $b\real\shared.toml "[registry]`nglobal-min-publish-age = `"48 hours`""
cmd /c mklink $b\real\cargo\config.toml '..\shared.toml' | Out-Null
$env:CARGO_HOME = "$b\seen\cargo"
"--- type CARGO_HOME\config.toml:"; cmd /c type "$b\seen\cargo\config.toml"
"--- cargo zzseen (only the shared.toml beside the junction has this alias):"
cargo zzseen 2>&1
(C:\sch\sch.exe verify --json | ConvertFrom-Json).rows | Where-Object protection -like 'cargo publish*' | ForEach-Object { "    $($_.status): $($_.detail)" }
"--- the same with no wait in either file"
Set-Content $b\real\shared.toml "# nothing"
(C:\sch\sch.exe verify --json | ConvertFrom-Json).rows | Where-Object protection -like 'cargo publish*' | ForEach-Object { "    $($_.status): $($_.detail)" }
exit 0
