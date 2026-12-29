"""three small changes, tried on the machine only"""
from pathlib import Path


def change(file, old, new):
    p = Path(file)
    s = p.read_bytes().decode()
    nl = "\r\n" if "\r\n" in s else "\n"
    s = s.replace("\r\n", "\n")
    assert s.count(old) == 1, (file, s.count(old))
    p.write_bytes(s.replace(old, new).replace("\n", nl).encode())


change("internal/trust/links_windows.go", "\tif link.Mode&unix.JunctionBit != 0 {\n", "\tif link.Mode&unix.JunctionBit != 0 && cur.fd != unix.Root {\n")
change("internal/verify/onwindows.go", "\t\tif f, ok := c.shellFile(p+e, 0); ok && f.Info.IsRegular() {\n", "\t\tif f, ok := c.shellFile(p+e, 0); ok && f.Info.IsRegular() || !ok && c.leadsAway(p+e) {\n")
change("internal/verify/onwindows.go", "\tif ok = ok && f.Info.IsRegular(); !ok {\n", "\tif ok = ok && f.Info.IsRegular() || !ok && c.leadsAway(java); !ok {\n")
change("internal/probe/platform_windows.go", "\t\t\t\tif d = fromSession(strings.Trim(strings.TrimSpace(d), `\"`)); d != \"\" && !strings.Contains(d, \":\") {\n",
       "\t\t\t\tif d = fromSession(strings.Trim(strings.TrimSpace(d), `\"`)); k == \"PATH\" {\n\t\t\t\t\td = strings.ReplaceAll(d, \":\", \"?\")\n\t\t\t\t}\n\t\t\t\tif d != \"\" && !strings.Contains(d, \":\") {\n")
