# Which global settings file npm 10.9.9 names, beside the ones that sch looks at when it does not ask npm.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force C:\n109 | Out-Null
npm install --prefix C:\n109 --no-audit --no-fund --loglevel=error npm@10.9.9 | Out-Null
@'
package probe

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestZGlobals(t *testing.T) {
	home := t.TempDir()
	own := unix.FromNative(home)
	other := t.TempDir()
	search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/"}
	for _, tc := range []struct {
		text string
		env  string
	}{
		{"prefix=C:\\g\n", ""}, {"prefix=\"C:\\\\g\"\n", ""}, {"prefix='C:\\g'\n", ""}, {"prefix=\"C:\\g\"\n", ""}, {"prefix = C:/g ; text\n", ""}, {"prefix = C:/g # text\n", ""},
		{"; prefix=C:\\no\n# prefix=C:\\no\nprefix=C:\\g\\\n", ""}, {"prefix=C:\\a\nprefix=C:\\b\n", ""}, {"[part]\nprefix=C:\\g\n", ""}, {"fund=false\n[part]\nprefix=C:\\g\n", ""},
		{"prefix=${APPDATA}\\npm\n", ""}, {"prefix=${AppData}\\npm\n", ""}, {"prefix=${GONE}\\npm\n", ""}, {"prefix=${GONE?}C:\\g\n", ""}, {"prefix=\\${APPDATA}\\npm\n", ""}, {"prefix=${ONE}\\npm\n", "ONE=C:/one"},
		{"prefix=~\\g\n", ""}, {"prefix=~/g\n", ""}, {"prefix=~\n", ""}, {"prefix=~/g\n", "HOME=OTHER"}, {"prefix=g\n", ""}, {"prefix=.\\g\n", ""}, {"prefix=C:g\n", ""}, {"prefix=\\g\n", ""}, {"prefix=/g\n", ""}, {"prefix=\n", ""}, {"prefix\n", ""},
		{"prefix=C:\\g\\..\\h\n", ""}, {"prefix[]=C:\\g\n", ""}, {"Prefix=C:\\g\n", ""}, {"prefix=\\\\?\\C:\\g\n", ""},
		{"globalconfig=C:\\g\\rc\n", ""}, {"prefix=C:\\p\nglobalconfig=C:\\g\\rc\n", ""}, {"globalconfig=C:\\g\\rc\n", "npm_config_prefix=C:\\p"}, {"globalconfig=C:\\g\\rc\n", "npm_config_globalconfig=C:\\e\\rc"},
		{"prefix=C:\\g\n", "npm_config_prefix=C:\\p"}, {"prefix=C:\\g\n", "NPM_CONFIG_PREFIX=C:\\p"}, {"prefix=C:\\g\n", "NPM_CONFIG_PREFIX=p"}, {"prefix=C:\\g\n", "NPM_CONFIG_PREFIX=${GONE}"}, {"prefix=C:\\g\n", "PREFIX=C:\\p"}, {"fund=false\n", "PREFIX=C:\\p"}, {"fund=false\n", "PREFIX=C:\\p;npm_config_prefix=C:\\q"},
		{"fund=false\n", "npm_config_prefix=~\\p"}, {"prefix=C:\\g\n", "npm_config_globalconfig=C:\\e\\rc"}, {"prefix=C:\\g\n", "npm_config_global_config=C:\\e\\rc"}, {"fund=false\n", "npm_config_globalconfig=NUL"}, {"fund=false\n", ""},
		{"\ufeffprefix=C:\\g\n", ""}, {"prefix=C:\\g\r\nfund=false\r\n", ""}, {"prefix=C:\\a;b\n", ""}, {"prefix=C:\\a\\;b\n", ""},
	} {
		put(t, filepath.Join(home, ".npmrc"), tc.text)
		put(t, filepath.Join(other, ".npmrc"), "")
		env := map[string]string{"HOME": home, "USERPROFILE": home, "APPDATA": home + `\data`}
		for _, kv := range strings.Split(tc.env, ";") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				env[k] = strings.ReplaceAll(v, "OTHER", other)
			}
		}
		if env["HOME"] == other {
			delete(env, "USERPROFILE")
			env["USERPROFILE"] = home
		}
		got := search.namedGlobals(own, ourEnv(env))
		for i := range got {
			got[i] = unix.Native(got[i])
		}
		node, _ := exec.LookPath("node")
		cmd := exec.Command(node, `C:\n109\node_modules\npm\bin\npm-cli.js`, "config", "get", "globalconfig")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "PATH=" + os.Getenv("PATH")}
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		out, err := cmd.Output()
		says := strings.TrimSpace(string(out))
		short := func(s string) string {
			return strings.NewReplacer(home, "HOME", other, "OTHER", cmd.Dir, "CWD", filepath.Dir(node), "NODE").Replace(s)
		}
		same := "same  "
		if g := strings.Join(got, " "); !strings.EqualFold(g, says) {
			same = "DIFF  "
			if len(got) > 1 {
				same = "both  "
			}
		}
		t.Logf("%s%-48q %-40s npm: %-40s sch: %s %v", same, tc.text, short(tc.env), short(says), short(strings.Join(got, " | ")), err)
	}
}
'@ | Set-Content -Encoding utf8 internal\probe\zz_globals_test.go
go test ./internal/probe -run TestZGlobals -v 2>&1 | Select-String 'same|DIFF|both|FAIL|ok|zz_' | ForEach-Object { $_.Line }
"== the tests with a repair taken away"
function Without($name, $file, $from, $to, $pkg, $run) {
  $text = [IO.File]::ReadAllText("$PWD\$file"); $new = $text.Replace($from, $to)
  if ($new -eq $text) { "NOCHANGE $name"; return }
  [IO.File]::WriteAllText("$PWD\$file", $new)
  $out = go test $pkg -run $run 2>&1 | Out-String
  $code = $LASTEXITCODE
  [IO.File]::WriteAllText("$PWD\$file", $text)
  if ($out -match 'build failed') { "BUILD    $name $out" } elseif ($code) { "caught   $name" } else { "SURVIVES $name" }
}
$w = 'internal\probe\platform_windows.go'; $p = './internal/probe'
Without 'native in the variable' 'internal\probe\scripts.go' 'return unix.Native(env[npmVariable.FindStringSubmatch(v)[1]])' 'return env[npmVariable.FindStringSubmatch(v)[1]]' $p 'NamedGlobals'
Without 'remarks' $w 'if remark.MatchString(line) {' 'if false {' $p 'Starter'
Without 'name after folder' $w '([\\/]?%~n0)?([^' '()([^' $p 'Starter'
Without 'dpn0' $w '|%~dpn0([^' '|%~dpnX0([^' $p 'Starter'
Without 'unseen far' $w 'case errors.Is(err, unix.ENOTSUP), !strings.HasPrefix(path, "/"):' 'case !strings.HasPrefix(path, "/"):' $p 'Unseen'
Without 'unseen relative' $w 'case errors.Is(err, unix.ENOTSUP), !strings.HasPrefix(path, "/"):' 'case errors.Is(err, unix.ENOTSUP):' $p 'Unseen'
Without 'unseen apps' $w 'case errors.Is(err, unix.EACCES) && within(' 'case false && within(' $p 'Unseen'
Without 'mark' $w 'if d != "" && oneShell.MatchString(entry) {' 'if false {' $p 'Env'
Without 'mark off' 'internal\probe\probe.go' 'e = strings.TrimSuffix(e, OneShell)' '' $p 'Env'
Without 'subst drive' 'internal\sys\sys_windows.go' 'if len(target) == 2 {' 'if false {' './internal/sys' 'Letters'
Without 'one shell' 'internal\verify\shellpath.go' 'if c.pathEntries[i].one {' 'if false {' './internal/verify' 'OneShell'
Without 'same file' 'internal\verify\shellpath.go' 'if other != "" && (o.Info.Dev != f.Info.Dev || o.Info.Ino != f.Info.Ino) {
			return "from " + trust' 'if other != "" {
			return "from " + trust' './internal/verify' 'OneShell'
Without 'pips' 'internal\verify\ecosystems.go' '(c.pathEntries[i].project || c.pathEntries[i].one)' 'c.pathEntries[i].project' './internal/verify' 'OneShell|Pip|Launcher|Windows'
Without 'icacls dot' 'internal\trust\trust_windows.go' 'if strings.HasSuffix(p, `\`) {' 'if false {' './internal/trust' '.'
exit 0
