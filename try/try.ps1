$ErrorActionPreference = 'Continue'
$h = $env:USERPROFILE
New-Item -ItemType Directory -Force C:\zz, zzprobe | Out-Null
Copy-Item try\probe_test.go zzprobe\
go test -c -o C:\zz\probe.exe ./zzprobe/
function asksch($dir, $file) {
  $env:ZZDIR = $dir; $env:ZZFILE = $file
  & C:\zz\probe.exe '-test.run' Generic '-test.v' | Select-String 'CASE|windows:|sch:' | ForEach-Object Line
  $env:ZZDIR = ''; $env:ZZFILE = ''
}
$b = "$h\zzn"
New-Item -ItemType Directory $b, $b\at, $b\phys, $b\phys\deep, "$b\a long folder name" | Out-Null
"== .. in a link that lies in a folder reached through a junction"
Set-Content $b\at\x.txt 'beside the junction'; Set-Content $b\phys\x.txt 'above the real folder'
cmd /c mklink /J $b\at\j $b\phys\deep | Out-Null
cmd /c mklink $b\phys\deep\L '..\x.txt' | Out-Null
asksch '' "$b\at\j\L"
"== short names, any case"
Set-Content "$b\a long folder name\f" 'long'
$short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder("$b\a long folder name").ShortPath
"short: $short"
asksch $short "$short\f"
asksch 'c:\PROGRA~1' ''
"== names Windows takes for devices"
Set-Content -LiteralPath "\\?\$b\NUL" 'a file named NUL'; Set-Content -LiteralPath "\\?\$b\CON.txt" 'a file named CON.txt'
asksch '' "$b\NUL"; asksch '' "$b\CON.txt"
"== links to a share, to a drive root, and a path over 260 characters"
cmd /c mklink /D $b\share "\\localhost\c$\Users" | Out-Null
asksch "$b\share" ''
cmd /c mklink /J $b\root C:\ | Out-Null
asksch "$b\root\Users\runneradmin\zzn" ''
$long = "$b\" + ((1..6 | ForEach-Object { 'n' * 60 }) -join '\')
New-Item -ItemType Directory -Force $long | Out-Null
Set-Content "$long\f" 'deep'
"length $($long.Length)"
$env:ZZFILE = "$long\f"; & C:\zz\probe.exe '-test.run' Generic '-test.v' | Select-String 'windows:|sch:' | ForEach-Object { $_.Line -replace 'n{60}', '<60n>' }; $env:ZZFILE = ''
"== a stream and a trailing dot or blank in a session value"
foreach ($v in "$h\zzc.", "$h\zzc ", "$h\zzc:s", "$h\zzc::`$INDEX_ALLOCATION") {
  New-Item -ItemType Directory -Force $h\zzc | Out-Null
  $env:CARGO_HOME = $v
  "--- CARGO_HOME=[$v]"
  C:\sch\sch.exe apply 2>&1 | Select-String 'cargo|zzc|refus' | Select-Object -First 3
  "    in zzc: $((Get-ChildItem $h\zzc -Force).Name -join ' ')"
  (C:\sch\sch.exe verify --json | ConvertFrom-Json).rows | Where-Object protection -like 'cargo publish*' | ForEach-Object { "    $($_.status): $($_.detail)" }
  Remove-Item $h\zzc\* -ErrorAction SilentlyContinue
}
exit 0
