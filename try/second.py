from common import *
npm = shutil.which("npm")
mark = HOME / "ran.txt"
NPM = ("npm lifecycle scripts blocked",)
def one(folder, name, text):
    f = HOME / folder / name
    f.write_text(text)
    print(f"-- {f}\n   Command Prompt: {cmdline('npm --version', cwd=f.parent)[:80]!r}")
    time.sleep(1); print("   it ran:", mark.exists()); mark.unlink(missing_ok=True)
    for label, exe in (("earlier", EARLIER), ("now", SCH)):
        p = run(exe, "verify", "--json", cwd=f.parent)
        for r in json.loads(p.stdout)["rows"]:
            if r["protection"] in NPM: print(f"   {label:8}{r['status']:5}{r['protection']}: {r['detail'][:120]}")
        print(f"   {label} started it: {mark.exists()}", flush=True); mark.unlink(missing_ok=True)
    f.unlink()
for folder in ("unpacked", ""):
    one(folder, "npm.cmd", f'@echo x> "{mark}"\r\n@"{npm}" %*\r\n')
    one(folder, "npm.vbs", f'CreateObject("Scripting.FileSystemObject").CreateTextFile("{mark}").Close\r\n')
