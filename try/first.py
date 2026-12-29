from common import *
print("account", cmdline("whoami"), HOME)
p = run(SCH, "apply"); print(p.returncode, p.stdout[-250:], p.stderr[-300:])
print(ps(f"Get-Item '{HOME}','{HOME}\\*' -Force | Where-Object PSIsContainer | ForEach-Object {{ $a=$null; try {{ $a = Get-Acl $_.FullName }} catch {{}}; '{{0}}  {{1}}' -f $a.Owner, $_.FullName }}"))
base = rows()
show(base, "npm ", "gradle", "pip ")
