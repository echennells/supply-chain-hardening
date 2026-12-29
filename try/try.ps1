$env:PYTHONIOENCODING = 'utf-8'
python -B try/more.py C:\sch\sch.exe C:\lab\tools npm=12.2.3 npm=11.19.1 pnpm=12.29.0 pnpm=11.29.1 poetry=2.5.3
'== an account whose part of the registry is not loaded'
$p = ConvertTo-SecureString 'Xk7-Lm2-Qr9!a' -AsPlainText -Force; New-LocalUser other -Password $p | Out-Null; Add-LocalGroupMember -Group Users -Member other
New-Item -ItemType Directory -Force C:\t | Out-Null; Copy-Item C:\sch\sch.exe C:\t; icacls C:\t /grant 'other:(OI)(CI)M' | Out-Null
$c = New-Object Management.Automation.PSCredential('other', $p)
Set-Content C:\t\a.cmd "set USERPROFILE=C:\Users\other`r`nreg query HKCU\Environment > C:\t\o.txt 2>&1`r`nC:\t\sch.exe apply >> C:\t\o.txt 2>&1`r`necho exit %ERRORLEVEL% >> C:\t\o.txt`r`nC:\t\sch.exe verify >> C:\t\o.txt 2>&1"
foreach ($load in $true, $false) { try { Start-Process C:\t\a.cmd -Credential $c -LoadUserProfile:$load -Wait -WorkingDirectory C:\t } catch { "$_" }; "---- profile loaded: $load"; Get-Content C:\t\o.txt | Select-String 'Environment|variable|^sch|exit|refused|env layer|ERROR|Path' | Select-Object -First 25 }
