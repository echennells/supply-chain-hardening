from common import *
npm = shutil.which("npm")
mark = HOME / "ran.txt"
base = rows()
FORWARD = f'@echo x> "{mark}"\r\n@"{npm}" %*\r\n'
VBS = f'CreateObject("Scripting.FileSystemObject").CreateTextFile("{mark}").Close\r\n'
def planted(folder, name, text, tool, row, line=None):
    folder.mkdir(exist_ok=True)
    f = folder / name
    f.write_text(text)
    try:
        print(f"-- {f}")
        print("   Command Prompt:", cmdline(line or tool + " --version", cwd=folder)[:200])
        time.sleep(1)
        print("   started:", mark.exists()); mark.unlink(missing_ok=True)
        found = rows(folder)
        show(found, *row, long=260)
        print("   verify started it:", mark.exists()); mark.unlink(missing_ok=True)
    finally:
        f.unlink()
for folder in ("Downloads", "Desktop", "Documents", "", "unpacked", "ordinary"):
    planted(HOME / folder, "npm.cmd", FORWARD, "npm", ("npm ",))
    planted(HOME / folder, "npm.vbs", VBS, "npm", ("npm ",))
