# Files of a cloud drive that come when they are read; folders that Cygwin makes.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\t\theirs | Out-Null
go build -o C:\t\judge.exe ./try/judge
$j = 'C:\t\judge.exe'
Remove-Item Env:npm_config_prefix -ErrorAction SilentlyContinue
$root = "$env:USERPROFILE\Cloud"
"proj\.npmrc`tmin-release-age=0\nignore-scripts=false\n`ncargo\config.toml`t# mine, on the cloud drive\n[net]\nretry = 5\n" | Set-Content C:\t\names.txt
$p = Start-Process python -ArgumentList '-B', "$PWD\try\cloud.py", $root -RedirectStandardInput C:\t\names.txt -RedirectStandardOutput C:\t\cloud.txt -RedirectStandardError C:\t\cloud-err.txt -PassThru -WindowStyle Hidden
foreach ($i in 1..20) { if (Test-Path C:\t\cloud-ready) { break }; Start-Sleep 1 }
C:\sch\sch.exe apply 2>&1 | Select-Object -Last 1
"-- verify in a project whose .npmrc is not on the disk yet"
Push-Location "$root\proj"
C:\sch\sch.exe verify 2>&1 | Select-String 'npm|project|could not' | Select-Object -First 9
Pop-Location
Get-Content C:\t\cloud.txt, C:\t\cloud-err.txt
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 1
"-- apply where cargo's file is not on the disk yet"
$env:CARGO_HOME = "$root\cargo"
C:\sch\sch.exe apply --accept-user-overwrite 2>&1 | Select-String 'cargo|sch:'
"exit $LASTEXITCODE"
Get-ChildItem "$root\cargo" -Force | ForEach-Object { "== $($_.Name) $($_.Length) $([int]$_.Attributes)"; if ($_.Name -notlike 'cool*') { Get-Content $_.FullName | Select-Object -First 4 } }
C:\sch\sch.exe remove 2>&1 | Select-Object -Last 2
"after remove:"; Get-ChildItem "$root\cargo" -Force | ForEach-Object { "== $($_.Name) $($_.Length) $([int]$_.Attributes)"; Get-Content $_.FullName }
Get-Content C:\t\cloud.txt, C:\t\cloud-err.txt
Remove-Item Env:CARGO_HOME
"== Cygwin"
choco install cygwin -y --no-progress 2>&1 | Select-Object -Last 3
$cyg = Get-ChildItem C:\tools\cygwin\bin\bash.exe, C:\cygwin64\bin\bash.exe -ErrorAction SilentlyContinue | Select-Object -First 1
"bash: $cyg"
if ($cyg) {
  $top = Split-Path (Split-Path $cyg)
  & $cyg -lc 'mount; mkdir /cygdrive/c/Users/$USERNAME/cyg; cd /cygdrive/c/Users/$USERNAME/cyg; for u in 022 027 077 002 007; do (umask $u; mkdir d$u; echo x > f$u); done; ls -la'
  icacls "$top\home\$env:USERNAME"
  foreach ($u in '022', '027', '077', '002', '007') { icacls "$env:USERPROFILE\cyg\d$u"; & $j said "$env:USERPROFILE\cyg\d$u" "$env:USERPROFILE\cyg\f$u" }
}
'x' | Set-Content C:\t\cloud-end
exit 0
