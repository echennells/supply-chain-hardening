from common import *
import urllib.request, zipfile
head("VS Code")
z = HOME / "code.zip"
req = urllib.request.Request("https://update.code.visualstudio.com/latest/win32-x64-archive/stable", headers={"User-Agent": "Mozilla/5.0"})
with urllib.request.urlopen(req) as r, open(z, "wb") as f: shutil.copyfileobj(r, f)
to = HOME / "vscode"
zipfile.ZipFile(z).extractall(to)
main = [p for p in to.rglob("extensions/git/dist/main.js")]
print(main)
for d in (p.parent for p in main): print(sorted(x.name for x in d.iterdir()))
t = main[0].read_text(encoding="utf-8", errors="replace")
for m in re.finditer(r"icacls|askpass-main\.js|\"askpass\"", t):
    print("...", t[max(0, m.start() - 700):m.end() + 700].replace("\n", " "), "\n")
