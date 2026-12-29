whoami /user
foreach ($d in 'C:\', 'C:\ProgramData', 'C:\Users') { icacls $d }
mkdir C:\probe-parent | Out-Null
icacls C:\probe-parent
icacls C:\probe-parent /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-3-0:(OI)(CI)(IO)F' '*S-1-5-32-545:(OI)(CI)RX' '*S-1-5-32-545:(CI)(WD,AD)'
icacls C:\probe-parent
(Get-Acl C:\probe-parent).Sddl
python -B tests/windows/attack.py C:\sch\sch.exe storm
"exit $LASTEXITCODE"
icacls C:\sch-parent
(Get-Acl C:\sch-parent).Sddl
