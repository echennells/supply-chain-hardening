# PATH spellings and folder names: what each shell starts, and what verify takes. Also npm's global file from the environment.
$ErrorActionPreference = 'Continue'
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText("$PWD\internal\probe\zz_windows_test.go", @'
package probe

import (
	"path/filepath"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestZZGlobals(t *testing.T) {
	home := t.TempDir()
	own := unix.FromNative(home)
	search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/"}
	put(t, filepath.Join(home, ".npmrc"), "fund=false\r\n")
	for _, raw := range []map[string]string{
		{"npm_config_prefix": home + `\g`}, {"NPM_CONFIG_PREFIX": home + `\g`}, {"PREFIX": home + `\g`},
		{"npm_config_globalconfig": home + `\g\npmrc`}, {"NPM_CONFIG_GLOBALCONFIG": home + `\g\npmrc`},
		{"npm_config_prefix": `${AppData}\g`, "APPDATA": home},
	} {
		env := ourEnv(raw)
		t.Logf("home %s; session %v; as sch has it %v; global files %q", own, raw, env, search.namedGlobals(own, env))
	}
}
'@, $utf8)
[IO.File]::WriteAllText("$PWD\internal\verify\zz_windows_test.go", @'
package verify

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

func TestZZPaths(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("ZZ_IN"))
	if err != nil {
		t.Skip()
	}
	var in map[string]string
	if err := json.Unmarshal(data, &in); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for name, path := range in {
		t.Setenv("PATH", path)
		c, _ := windowsRun(t, probe.UserEnv())
		c.env["NODEFAULTCURRENTDIRECTORYINEXEPATH"] = "1"
		c.projects = probe.NewProjectPaths(c.opts.Resolver, c.opts.Home, "/C/none")
		c.rootHost = "/"
		c.readSessionPath()
		virt, _, where := c.sessionCopy("npm")
		away := ""
		if c.cwdPath {
			away = "PATH not vouched"
		}
		out[name] = []string{unix.Native(virt), where, away}
	}
	data, _ = json.Marshal(out)
	os.WriteFile(os.Getenv("ZZ_OUT"), data, 0o600)
}
'@, $utf8)
[IO.File]::WriteAllText("$PWD\zz.py", @'
import json, os, subprocess, sys, tempfile
from pathlib import Path
B = "\\"
top = Path(tempfile.mkdtemp()).resolve()
SYS = os.environ["SystemRoot"] + r"\System32"
PS5 = SYS + r"\WindowsPowerShell\v1.0\powershell.exe"
PS7 = r"C:\Program Files\PowerShell\7\pwsh.exe"
long = lambda p: B*2 + "?" + B + str(p)
def make(folder, label):
    os.makedirs(long(folder), exist_ok=True)
    with open(long(folder) + r"\npm.cmd", "w") as f: f.write("@echo " + label + "\r\n")
    return str(folder)
make(top / "b", "b"); make(top / "a", "a")
b, a = str(top / "b"), str(top / "a")
paths = {}
def case(name, entry, more=None): paths[name] = entry + ";" + (more or b) + ";" + SYS
names = {"brackets": "a[1]", "bracket front": "[a]", "open bracket": "a[1", "and": "a&b", "caret": "a^b", "percent": "a%TEMP%b", "one percent": "a%b", "bang": "a!b", "parens": "a(1)", "comma": "a,b", "equals": "a=b", "plus": "a+b",
  "apostrophe": "a'b", "backtick": "a`b", "dollar": "a$b", "dollar home": "a$HOME", "hash": "a#b", "at": "a@b", "tilde": "a~1", "braces": "a{b}", "umlaut": "\u00e4\u00f6", "polish": "\u0141uk", "japanese": "\u65e5\u672c", "emoji": "\U0001f600",
  "nfd": "e\u0301x", "zero width inside": "a\u200bb", "space first": " a", "dot first": ".a", "two dots inside": "a..b", "minus": "-a", "nbsp inside": "a\u00a0b", "nbsp last": "a\u00a0", "ideographic space last": "a\u3000", "control": "a\u0001b" if False else "a_b"}
for k, n in names.items():
    try: case("name " + k, make(top / n, "x"))
    except OSError as e: print("cannot make", k, e)
for k, n in {"middle space last": "m ", "middle dot last": "n."}.items():
    try: case("name " + k, make(str(top) + B + n + B + "bin", "x"))
    except OSError as e: print("cannot make", k, e)
for n in (230, 240, 246, 247, 250, 255, 258, 262, 300):
    d = str(top)
    while len(d) < n - 1: d += B + "x" * min(100, n - len(d) - 1)
    case(f"name long {len(d)}", make(d, "x"))
make(top / "s;t", "s"); make(top / "s", "p")
case("semicolon in quotes", f'"{top}\\s;t"'); case("semicolon, a part in quotes", f'{top}\\"s;t"'); case("semicolon quoted sign", f'{top}\\s";"t'); case("semicolon plain", f'{top}\\s;t')
case("quote pair over two", f'"{a};{b}"', a); case("quote pair over two then", f'"{top}\\none;{a}"')
for k, e in {"dot": a + r"\.", "dotdot": a + r"\..\a", "dots": a + "..", "dots3": a + "...", "space dot": a + " .", "dot space": a + ". ", "slash": a + "/", "slashes": a.replace(B, "/"), "small": a.lower(), "drive small": a[0].lower() + a[1:],
  "double back": a.replace(B, B*2), "open quote": '"' + a, "close quote": a + '"', "stray before": 'C:\\x";' + a, "stray front before": '"C:\\x;' + a, "stray alone before": '";' + a, "stray before, pair": 'C:\\x";"' + a + '"', "empty pair before": '"";' + a,
  "empty pair glued": '""' + a, "two pairs glued": '"""' + a + '"', "pair with space before": '" ";' + a, "empties": ";;" + a, "dev ?": long(a), "dev .": B*2 + "." + B + a, "dev ? slashes": "//?/" + a.replace(B, "/"), "dev quoted": '"' + long(a) + '"',
  "unc dev": r"\\?\UNC\localhost\C$" + a[2:], "unc": r"\\localhost\C$" + a[2:], "unc quoted": r'"\\localhost\C$' + a[2:] + '"', "unc space": r" \\localhost\C$" + a[2:], "rooted": a[2:], "rooted slashes": a[2:].replace(B, "/"), "rooted space": " " + a[2:], "nt": r"\??" + B + a,
  "star": a[:-1] + "*", "question": a[:-1] + "?", "stream": a + "::$INDEX_ALLOCATION", "stream i30": a + ":$I30:$INDEX_ALLOCATION", "space front": " " + a, "space behind": a + " ", "space quote": ' "' + a + '"', "quote space": '"' + a + ' "', "quote behind space": '"' + a + '" ', "quote slash": '"' + a + B + '"',
  "2003 front": "\u2003" + a, "3000 front": "\u3000" + a, "3000 behind": a + "\u3000", "85 front": "\u0085" + a, "85 behind": a + "\u0085", "180e front": "\u180e" + a, "180e behind": a + "\u180e", "feff behind": a + "\ufeff", "200b behind": a + "\u200b", "1f front": "\u001f" + a, "1f behind": a + "\u001f", "01 behind": a + "\u0001", "cr behind": a + "\r",
  "202f behind": a + "\u202f", "2028 behind": a + "\u2028", "00ad front": "\u00ad" + a, "single quotes": "'" + a + "'", "drive no slash": a[:2] + a[3:], "provider": "Microsoft.PowerShell.Core\\FileSystem::" + a, "file": "file:///" + a.replace(B, "/"), "twice": f'"{a}";"{a}"', "comma": a + "," + b}.items(): case("way " + k, e)
# Two ways one after the other: the first shell passes over one, the second over the other.
c_ = make(top / "c", "c")
paths["two ways"] = f'"{a}"; {c_};{b};{SYS}'; paths["two ways same"] = f'"{a}"; {a};{b};{SYS}'; paths["two ways, plain same behind"] = f'"{a}"; {a};{a};{b};{SYS}'
# A folder that may be passed through and not listed, and links.
shut = make(top / "shut", "x"); subprocess.run(["icacls", shut, "/deny", os.environ["USERNAME"] + ":(RD)"], capture_output=True); case("not listed", shut)
subprocess.run(["cmd", "/c", "mklink", "/J", str(top / "jn"), a], capture_output=True); case("junction", str(top / "jn")); case("junction same behind", f'"{a}"', str(top / "jn") + ";" + b)
(top / "in.json").write_text(json.dumps(paths))
env = {k: v for k, v in os.environ.items()}
p = subprocess.run(["go", "test", "-count=1", "-run", "TestZZPaths", "./internal/verify"], env={**env, "ZZ_IN": str(top / "in.json"), "ZZ_OUT": str(top / "out.json")}, capture_output=True, text=True); print(p.stdout[-500:], p.stderr[-2000:])
said = json.loads((top / "out.json").read_text(encoding="utf-8"))
base = {k: v for k, v in env.items() if k.upper() != "PATH"}
def ask(cmd, path):
    try: r = subprocess.run(cmd, env={**base, "PATH": path, "NoDefaultCurrentDirectoryInExePath": "1"}, cwd=str(top.parent), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    except Exception as e: return "error " + type(e).__name__
    return (r.stdout.split() or ["-"])[0]
label = {}
for name, path in paths.items():
    got = {"cmd": ask([SYS + r"\cmd.exe", "/d", "/c", "npm"], path), "ps5": ask([PS5, "-NoProfile", "-Command", "npm"], path), "ps7": ask([PS7, "-NoProfile", "-Command", "npm"], path)}
    virt, where, away = said[name]
    mine = "-"
    if virt:
        try: mine = open(long(virt)).read().split()[1]
        except OSError as e: mine = "?" + str(e)
    shells = set(got.values()) - {"-"}
    grade = "gap" if where else away or "asks " + mine
    bad = ""
    if not where and not away and shells - {mine}: bad = "  <<<<< another copy"
    if where and len(shells) < 2: bad = "  (gap, though the shells take one: " + " ".join(shells) + ")"
    print(ascii(f"{name:32} {got}  verify: {grade}")[1:-1], bad, flush=True)
'@, $utf8)
"== global files"
go test -count=1 -v -run TestZZGlobals ./internal/probe
"== PATH"
python zz.py
exit 0
