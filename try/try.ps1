# What disks and shares this machine can make, and what sch does on them.
"== $([Environment]::OSVersion.Version) $(whoami)"
Get-Command New-VHD, Mount-VHD, New-SmbShare, Format-Volume, diskpart, subst -ErrorAction SilentlyContinue | Format-Table Name, Source -AutoSize | Out-String -Width 150
python -B try/explore.py C:\sch\sch.exe
$global:LASTEXITCODE = 0
