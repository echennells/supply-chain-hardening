$d='C:\closed'; mkdir $d | Out-Null
icacls $d /inheritance:d | Out-Null
icacls $d /grant '*S-1-5-32-545:(CI)(AD)' '*S-1-5-32-545:(CI)(IO)(WD)' '*S-1-5-11:M' '*S-1-5-11:(OI)(CI)(IO)M'
mkdir "$d\open\below" | Out-Null
"--- before"; icacls "$d\open"; icacls "$d\open\below"
icacls "$d\open" /inheritance:d
"--- own entries"; icacls "$d\open"
foreach ($how in 1,2,3) {
  mkdir "$d\o$how\below" | Out-Null; icacls "$d\o$how" /inheritance:d | Out-Null
  if ($how -eq 1) { icacls "$d\o$how" /grant:r '*S-1-5-32-545:(OI)(CI)RX' /remove:g '*S-1-5-11' }
  if ($how -eq 2) { icacls "$d\o$how" /remove:g '*S-1-5-11' /grant:r '*S-1-5-32-545:(OI)(CI)RX' }
  if ($how -eq 3) { icacls "$d\o$how" /remove:g '*S-1-5-11' '*S-1-5-32-545'; icacls "$d\o$how" /grant '*S-1-5-32-545:(OI)(CI)RX' }
  "--- way $how"; icacls "$d\o$how"; icacls "$d\o$how\below"
}
