# Who can change an entry: what sch says and what a second ordinary account can really do.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory C:\t, C:\t\theirs | Out-Null
go build -o C:\t\judge.exe ./try/judge
if (-not (Test-Path C:\t\judge.exe)) { 'no build'; exit 1 }
$j = 'C:\t\judge.exe'
$name = 'second'
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser $name -Password $secret | Out-Null
Add-LocalGroupMember -Group Users -Member $name
icacls C:\t /grant 'Users:(OI)(CI)M' /T | Out-Null
$c = [pscredential]::new("$env:COMPUTERNAME\$name", $secret)
function Other([string]$command) {
  Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "$command *> C:\t\out.txt"
  Get-Content C:\t\out.txt; Remove-Item C:\t\out.txt
}
$own = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
"this account: $own"
"== ordinary places"
& $j said C:\ C:\Users $env:USERPROFILE $env:APPDATA $env:LOCALAPPDATA C:\ProgramData C:\Windows 'C:\Program Files' C:\ProgramData\chocolatey\bin C:\ProgramData\ComposerSetup\bin C:\tools D:\
Get-ChildItem C:\ProgramData -Directory | ForEach-Object { $_.FullName } | ForEach-Object { & $j said $_ } | Select-String '^C:'
"== PATH entries"
$env:PATH -split ';' | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique | ForEach-Object { & $j said $_.TrimEnd('\') } | Select-String 'uid'

"== special lists"
$base = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$own)"
New-Item -ItemType Directory C:\r | Out-Null
& $j set C:\r "$base(A;;0x1200a9;;;BU)"
$cases = [ordered]@{
  'wa' = '(A;;0x100;;;BU)'; 'wea' = '(A;;0x10;;;BU)'; 'wa-read' = '(A;;0x1201a9;;;BU)'; 'rx' = '(A;;0x1200a9;;;BU)'
  'addfile' = '(A;;0x1200ab;;;BU)'; 'addfolder' = '(A;;0x1200ad;;;BU)'
  'creator-owner' = '(A;;FA;;;CO)'; 'creator-group' = '(A;;FA;;;CG)'; 'owner-rights' = '(A;;FA;;;OW)'
  'all-packages' = '(A;;FA;;;AC)'; 'capability' = '(A;;FA;;;S-1-15-3-1)'; 'logon' = '(A;;FA;;;S-1-5-5-0-4242)'
  'orphan' = '(A;OICI;FA;;;S-1-5-21-1111111111-2222222222-3333333333-1001)'; 'other-500' = '(A;OICI;FA;;;S-1-5-21-1111111111-2222222222-3333333333-500)'
  'callback' = '(XA;;FA;;;BU;(Member_of {SID(BU)}))'; 'object' = '(OA;;FA;;;BU)'; 'interactive' = '(A;;FA;;;IU)'; 'users-group-none' = "(A;;FA;;;$($own -replace '-\d+$','-513'))"
  'sync-only' = '(A;;0x100000;;;BU)'; 'generic-write' = '(A;;GW;;;BU)'; 'max' = '(A;;0x2000000;;;BU)'
}
$all = @()
foreach ($k in $cases.Keys) {
  New-Item -ItemType Directory "C:\r\d-$k" | Out-Null; 'x' | Set-Content "C:\r\f-$k"
  & $j set "C:\r\d-$k" "$base$($cases[$k])"; & $j set "C:\r\f-$k" "$base$($cases[$k])"
  $all += "C:\r\d-$k", "C:\r\f-$k"
}
New-Item -ItemType Directory C:\r\d-null | Out-Null; 'x' | Set-Content C:\r\f-null
& $j set C:\r\d-null 'D:NO_ACCESS_CONTROL'; & $j set C:\r\f-null 'D:NO_ACCESS_CONTROL'
New-Item -ItemType Directory C:\r\d-empty | Out-Null; & $j set C:\r\d-empty 'D:P'
$all += 'C:\r\d-null', 'C:\r\f-null', 'C:\r\d-empty'
& $j said @all
"== what the second account can do with them"
Other "C:\t\judge.exe tries $($all -join ' ')"
"== after that"
& $j said C:\r\d-wa C:\r\d-wea C:\r\d-wa-read

"== CREATOR GROUP in a folder: a new file"
New-Item -ItemType Directory C:\r\cg | Out-Null
& $j set C:\r\cg "$base(A;;0x1200a9;;;BU)(A;OICIIO;FA;;;CG)"
& $j said C:\r\cg
$other = Start-Process powershell -Credential $c -LoadUserProfile -WorkingDirectory C:\t -PassThru -ArgumentList '-NoProfile', '-Command', 'C:\t\judge.exe hold C:\r\cg *> C:\t\hold.txt'
Start-Sleep 3
& $j new C:\r\cg 600
Start-Sleep 2
Get-Content C:\t\hold.txt
"== the same with sch itself, as CARGO_HOME"
$env:CARGO_HOME = 'C:\r\cg2'
New-Item -ItemType Directory C:\r\cg2 | Out-Null
& $j set C:\r\cg2 "$base(A;;0x1200a9;;;BU)(A;OICIIO;FA;;;CG)"
C:\sch\sch.exe apply 2>&1 | Select-String -NotMatch 'zzz' | Select-Object -Last 25
"exit $LASTEXITCODE"
Get-ChildItem C:\r\cg2 -Force -Recurse | ForEach-Object { & $j said $_.FullName }
C:\sch\sch.exe remove | Select-Object -Last 2
exit 0
