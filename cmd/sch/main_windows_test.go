package main

import (
	"errors"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/winvars"
)

// The tests decide themselves what the session has.
func TestMain(m *testing.M) {
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch up := strings.ToUpper(name); {
		case up == "COMPOSER_HOME", up == "HOME", up == "GOENV", strings.HasPrefix(up, "CARGO_"), strings.HasPrefix(up, "XDG_"), strings.HasPrefix(up, "NPM_CONFIG_"), strings.HasPrefix(up, "PIP_"):
			os.Unsetenv(name)
		}
	}
	// No test changes the variables of the account that runs it. For those,
	// tests/windows/roundtrip.py has a machine that is thrown away.
	variableStore = func() winvars.Store { return nil }
	os.Exit(m.Run())
}

const ann = "/C/Users/ann"

// windowsHost is a machine with the account ann, the drives C and D, and most
// tools, for a session with these variables.
func windowsHost(t *testing.T, env map[string]string) *testfs.Tree {
	t.Helper()
	tr := testfs.New(t)
	tr.Dirs("/C/Users", "/D")
	tr.Dir(ann, testfs.UID, testfs.UserGID, 0o700)
	tr.Dir("/D/ann", testfs.UID, testfs.UserGID, 0o700)
	savedR, savedL, savedP := newResolver, lookupUserHome, runProbe
	t.Cleanup(func() { newResolver, lookupUserHome, runProbe = savedR, savedL, savedP })
	newResolver = func() (*trust.Resolver, error) { return trust.Open(tr.Root) }
	lookupUserHome = func(string) (string, error) { return ann, nil }
	t.Setenv("USERPROFILE", unix.Native(ann))
	runProbe = func(_ *trust.Resolver, _ trust.Policy, home string) probe.Result {
		clean := func(name string) string { return probe.CleanAbsEnv(env[name]) }
		npm, pnpm := policy.Version{12, 2, 3}, policy.Version{11, 29, 1}
		return probe.Result{
			Probed: true, NpmVersion: &npm, NpmVersions: []policy.Version{npm}, PnpmVersion: &pnpm, PipCandidate: true, HasUV: true, HasPoetry: true, HasMaven: true, HasGradle: true, HasDotnet: true,
			CargoHome: clean("CARGO_HOME"), ComposerHome: clean("COMPOSER_HOME"), GradleUserHome: clean("GRADLE_USER_HOME"), XDGConfigHome: clean("XDG_CONFIG_HOME"),
			Places: probe.PlacesOf(home, env),
		}
	}
	return tr
}

func TestRoundTripOnWindows(t *testing.T) {
	tr := windowsHost(t, nil)
	tr.File(ann+"/.npmrc", "//registry.example.test/:_authToken=x\r\nfund=false\r\n", testfs.UID, testfs.UserGID, 0o600)
	tr.Dir(ann+"/AppData", testfs.UID, testfs.UserGID, 0o700)
	tr.Dir(ann+"/AppData/Roaming", testfs.UID, testfs.UserGID, 0o700)
	before := tr.Snapshot()
	code, out, errs := runSch("", "sch", "preflight")
	if code != 0 || !strings.Contains(out, `C:\Users\ann\.npmrc`) || strings.Contains(out, "/C/") {
		t.Fatalf("preflight: %d\n%s%s", code, out, errs)
	}
	tr.SameSnapshot(before)
	code, out, errs = runSch("", "sch", "apply")
	if code != 0 || !strings.Contains(out, noRootHalf) || strings.Contains(out, "/C/") || strings.Contains(out+errs, "sudo") {
		t.Fatalf("apply: %d\n%s%s", code, out, errs)
	}
	for _, f := range []string{".npmrc", "AppData/Local/pnpm/config/config.yaml", "AppData/Roaming/pip/pip.ini", "AppData/Roaming/uv/uv.toml", "AppData/Roaming/pypoetry/config.toml", "AppData/Roaming/NuGet/NuGet.Config", ".cargo/config.toml", ".m2/settings.xml", ".gradle/init.d/supply-chain-security.gradle"} {
		if text, there := tr.Read(ann + "/" + f); !there || text == "" {
			t.Errorf("no %s:\n%s", f, out)
		}
	}
	if text, _ := tr.Read(ann + "/.npmrc"); !strings.Contains(text, "_authToken=x") || !strings.Contains(text, "fund=false") || !strings.Contains(text, "min-release-age=2") {
		t.Errorf(".npmrc is now\n%s", text)
	}
	applied := tr.Snapshot()
	if code, out, errs = runSch("", "sch", "apply"); code != 0 || strings.Contains(out, "created") || strings.Contains(out, "replaced") {
		t.Errorf("a second apply: %d\n%s%s", code, out, errs)
	}
	for k, v := range tr.Snapshot() {
		if applied[k] != v && !strings.Contains(k, "record") {
			t.Errorf("a second apply changed %s", k)
		}
	}
	if code, out, errs = runSch("", "sch", "remove"); code != 0 || strings.Contains(out, "/C/") {
		t.Errorf("remove: %d\n%s%s", code, out, errs)
	}
	if after := tr.Snapshot(); !maps.Equal(contents(before), contents(after)) {
		t.Errorf("before %q\nafter  %q", contents(before), contents(after))
	}
}

// A file of the person's own is replaced only if they ask for it, after a copy.
// What is in it is shown nowhere, and remove puts it back. A second apply leaves
// the record as it is.
func TestOwnFileReplaced(t *testing.T) {
	const token, yarnrc = "SYNTHETIC-YARN-TOKEN", ann + "/.yarnrc.yml"
	const own = "nodeLinker: node-modules\r\nnpmAuthToken: " + token + "\r\n"
	tr := windowsHost(t, nil)
	tr.File(yarnrc, own, testfs.UID, testfs.UserGID, 0o644)
	before := tr.Snapshot()
	sch := func(want int, args ...string) string {
		t.Helper()
		code, out, errs := runSch("", append([]string{"sch"}, args...)...)
		if code != want || strings.Contains(out+errs, token) {
			t.Fatalf("%q: %d, want %d\n%s%s", args, code, want, out, errs)
		}
		return out
	}
	copies := func() (names []string) {
		for _, name := range tr.Entries(ann) {
			if strings.HasPrefix(name, ".yarnrc.yml.") {
				names = append(names, name)
			}
		}
		return names
	}
	if out := sch(1, "apply", "--release-age-hours=96"); !strings.Contains(out, "refused") || !strings.Contains(out, "--accept-user-overwrite") {
		t.Errorf("not refused:\n%s", out)
	}
	if now := tr.Snapshot(); now[yarnrc] != before[yarnrc] || copies() != nil {
		t.Errorf("a refused file changed, or has the copies %q:\n%s\n%s", copies(), before[yarnrc], now[yarnrc])
	}
	sch(0, "apply", "--release-age-hours=96", "--accept-user-overwrite")
	if text, _ := tr.Read(yarnrc); strings.Contains(text, token) || !strings.Contains(text, "npmMinimalAgeGate: 5760") {
		t.Errorf(".yarnrc.yml is now\n%s", text)
	}
	if names := copies(); len(names) != 1 {
		t.Errorf("the copies are %q", names)
	} else if text, _ := tr.Read(ann + "/" + names[0]); text != own {
		t.Errorf("the copy is %q", text)
	} else if st, ok := tr.Stat(ann + "/" + names[0]); !ok || st.Mode&0o077 != 0 {
		t.Errorf("others can read the copy: %+v", st)
	}
	record, _ := tr.Read(ann + "/.config/supply-chain-hardening/record.json")
	if rec, err := root.ParseRecord([]byte(record)); err != nil || rec.Intent == nil || rec.Intent.ReleaseAgeHours != 96 || len(rec.Files) == 0 || strings.Contains(record, token) {
		t.Errorf("the record: %v\n%s", err, record)
	}
	applied := tr.Snapshot()
	if out := sch(0, "apply", "--release-age-hours=96"); !strings.Contains(out, "already up to date") {
		t.Errorf("a second apply:\n%s", out)
	}
	tr.SameSnapshot(applied)
	sch(0, "remove")
	if after := tr.Snapshot(); !maps.Equal(contents(before), contents(after)) {
		t.Errorf("before %q\nafter  %q", contents(before), contents(after))
	}
}

// contents leaves out which file it is: one that sch changes is a new one, with the
// access list of the old one.
func contents(tree map[string]string) map[string]string {
	number := regexp.MustCompile(` ino \S+`)
	out := map[string]string{}
	for k, v := range tree {
		out[k] = number.ReplaceAllString(v, "")
	}
	return out
}

// A folder on another drive gets its files, one on a share a note with its name
// and never its value.
func TestFoldersElsewhere(t *testing.T) {
	const share = `\\server\secret-name`
	tr := windowsHost(t, map[string]string{"HOME": "/D/ann", "CARGO_HOME": "/D/ann/cargo", "APPDATA": share, "GRADLE_USER_HOME": share, "XDG_CONFIG_HOME": share})
	before := tr.Snapshot()
	code, out, errs := runSch("", "sch", "apply")
	if code != 0 {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	for _, f := range []string{ann + "/.npmrc", "/D/ann/.npmrc", "/D/ann/cargo/config.toml"} {
		if !tr.Exists(f) {
			t.Errorf("no %s:\n%s", f, out)
		}
	}
	for _, want := range []string{"APPDATA or LOCALAPPDATA is no folder on a drive", "no settings for Gradle where", "GRADLE_USER_HOME is no folder on a drive", "XDG_CONFIG_HOME is no folder on a drive"} {
		if !strings.Contains(out, want) {
			t.Errorf("not said: %q\n%s", want, out)
		}
	}
	if strings.Contains(out+errs, "secret-name") || strings.Contains(out, ": HOME is no folder") {
		t.Errorf("the value of a variable is in the text:\n%s", out)
	}
	if code, out, errs = runSch("", "sch", "remove"); code != 0 {
		t.Errorf("remove: %d\n%s%s", code, out, errs)
	}
	tr.SameSnapshot(before)
}

// The drive of a network share is away without the network. What sch wrote there
// is still there, so remove keeps it in the record and finishes later.
func TestDriveThatIsAway(t *testing.T) {
	tr := windowsHost(t, map[string]string{"HOME": "/D/ann", "CARGO_HOME": "/D/ann/cargo"})
	tr.File("/D/ann/.npmrc", "fund=false\n", testfs.UID, testfs.UserGID, 0o600)
	before := tr.Snapshot()
	if code, out, errs := runSch("", "sch", "apply"); code != 0 {
		t.Fatalf("apply: %d\n%s%s", code, out, errs)
	}
	move := func(from, to string) {
		t.Helper()
		if err := os.Rename(tr.Path(from), tr.Path(to)); err != nil {
			t.Fatal(err)
		}
	}
	move("/D", "/away")
	// CONTROL: a folder that is gone from a drive that is there.
	if err := os.RemoveAll(tr.Path(ann + "/.gradle")); err != nil {
		t.Fatal(err)
	}
	for i, args := range [][]string{{"remove", "--dry-run"}, {"remove"}, {"remove"}} {
		code, out, errs := runSch("", append([]string{"sch"}, args...)...)
		if gone := strings.Contains(out, `.gradle\init.d\supply-chain-security.gradle: already absent`); gone != (i < 2) {
			t.Errorf("%v: a file that is gone is named: %v\n%s", args, gone, out)
		}
		if code != 1 || strings.Contains(out, `D:\ann\.gemrc: already absent`) || strings.Count(out, `D:\ is not there now`) < 5 || strings.Contains(out, "what you want by hand") {
			t.Errorf("%v without the drive: %d\n%s%s", args, code, out, errs)
		}
	}
	if code, out, errs := runSch("", "sch", "apply"); code != 1 || !strings.Contains(out, `D:\: D:\ is not there now`) || strings.Contains(out, "handle") {
		t.Errorf("apply without the drive: %d\n%s%s", code, out, errs)
	}
	if tr.Exists(ann+"/.cargo/config.toml") || !tr.Exists("/away/ann/cargo/config.toml") {
		t.Error("the wrong files are gone")
	}
	t.Setenv("USERPROFILE", `Q:\ann`)
	if code, out, errs := runSch("", "sch", "remove"); code != 1 || !strings.Contains(errs, `Q:\: does not exist`) || strings.Contains(out, "nothing recorded") {
		t.Errorf("remove for a home folder on a drive that is away: %d\n%s%s", code, out, errs)
	}
	t.Setenv("USERPROFILE", unix.Native(ann))
	move("/away", "/D")
	if code, out, errs := runSch("", "sch", "remove"); code != 0 {
		t.Errorf("remove: %d\n%s%s", code, out, errs)
	}
	if after := tr.Snapshot(); !maps.Equal(contents(before), contents(after)) {
		t.Errorf("before %q\nafter  %q", contents(before), contents(after))
	}
}

// A drive can have a folder instead of a letter, and a link can lead to it.
func TestLinkToDriveThatIsAway(t *testing.T) {
	tr := windowsHost(t, map[string]string{"CARGO_HOME": ann + "/dev/ann/cargo"})
	tr.Dir("/C/disk", testfs.UID, testfs.UserGID, 0o700)
	tr.Dir("/C/disk/ann", testfs.UID, testfs.UserGID, 0o700)
	tr.Link(ann+"/dev", "/C/disk", testfs.UID, testfs.UserGID)
	before := tr.Snapshot()
	if code, out, errs := runSch("", "sch", "apply"); code != 0 {
		t.Fatalf("apply: %d\n%s%s", code, out, errs)
	}
	if err := os.Rename(tr.Path("/C/disk"), tr.Path("/C/away")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if code, out, errs := runSch("", "sch", "remove"); code != 1 || strings.Contains(out, `cargo\config.toml: already absent`) || !strings.Contains(out, `what C:\Users\ann\dev leads to is not there now`) {
			t.Errorf("remove without the drive: %d\n%s%s", code, out, errs)
		}
	}
	if err := os.Rename(tr.Path("/C/away"), tr.Path("/C/disk")); err != nil {
		t.Fatal(err)
	}
	// CONTROL: the drive is there, and the folder on it is gone.
	if err := os.Rename(tr.Path("/C/disk/ann"), tr.Path("/C/disk/away")); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := runSch("", "sch", "remove", "--dry-run"); code != 0 || !strings.Contains(out, `cargo\config.toml: already absent`) {
		t.Errorf("remove without the folder: %d\n%s%s", code, out, errs)
	}
	if err := os.Rename(tr.Path("/C/disk/away"), tr.Path("/C/disk/ann")); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := runSch("", "sch", "remove"); code != 0 {
		t.Errorf("remove: %d\n%s%s", code, out, errs)
	}
	if after := tr.Snapshot(); !maps.Equal(contents(before), contents(after)) {
		t.Errorf("before %q\nafter  %q", contents(before), contents(after))
	}
}

// HOME names a folder where sch cannot write: the rest is written.
func TestHOMEThatCannotHold(t *testing.T) {
	tr := windowsHost(t, map[string]string{"HOME": "/Q/ann"})
	code, out, errs := runSch("", "sch", "apply")
	if code != 0 || !strings.Contains(out, `Q:\ann, where they look because HOME names it: sch cannot write there`) || !tr.Exists(ann+"/.npmrc") {
		t.Errorf("%d\n%s%s", code, out, errs)
	}
}

func TestCanHold(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/C/system")
	tr.Dir("/C/own", testfs.UID, testfs.UserGID, 0o700)
	tr.Dir("/C/others", testfs.UID, testfs.UserGID, 0o777)
	tr.Dir("/C/foreign", 4242, 4242, 0o755)
	tr.File("/C/file", "", testfs.UID, testfs.UserGID, 0o600)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for dir, want := range map[string]bool{"/C/own": true, "/C/own/new/below": true, "/C/others": false, "/C/others/new": false, "/C/foreign/new": false, "/C/file": false, "/C/file/new": false, "/Q/new": false, "/Q": false} {
		if got := canHold(r, trust.User(unix.Self), dir); got != want {
			t.Errorf("%s: %v, want %v", dir, got, want)
		}
	}
}

func TestHomeOnWindows(t *testing.T) {
	windowsHost(t, nil)
	for value, want := range map[string]string{
		`C:\Users\ann`: ann, `c:\users\ANN\`: ann, `C:/Users/ann`: ann, "": ann, `D:\ann`: "/D/ann",
		`\\server\homes\ann`: "", `\\?\C:\Users\ann`: "", `C:Users`: "", `\Users\ann`: "", `C:\`: "/C",
	} {
		t.Setenv("USERPROFILE", value)
		hs, err := callerHome(unix.Self)
		if hs.dir != want || (err == nil) != (want != "") {
			t.Errorf("USERPROFILE=%s: %+v %v, want %q", value, hs, err, want)
			continue
		}
		if other := want == "/D/ann" || want == "/C"; other != (hs.note != "") || hs.dir != "" && hs.jvm != ann {
			t.Errorf("USERPROFILE=%s: the note is %q, and Maven's home %q", value, hs.note, hs.jvm)
		}
		if share := strings.HasPrefix(value, `\\server`); share != (err != nil && strings.Contains(err.Error(), "network share")) {
			t.Errorf("USERPROFILE=%s: %v", value, err)
		}
	}
	os.Unsetenv("USERPROFILE")
	lookupUserHome = func(string) (string, error) { return `\\server\homes\ann`, nil }
	if _, err := callerHome(unix.Self); err == nil || !strings.Contains(err.Error(), "network share") {
		t.Errorf("a profile on a share: %v", err)
	}
	lookupUserHome = func(string) (string, error) { return "", errors.New("no") }
	if _, err := callerHome(unix.Self); !errors.Is(err, errAccountUnread) {
		t.Errorf("a profile that cannot be read: %v", err)
	}
	// Another profile than the session's does not have to be there.
	t.Setenv("USERPROFILE", unix.Native(ann))
	if hs, err := callerHome(unix.Self); err != nil || hs.dir != ann || hs.note == "" {
		t.Errorf("only USERPROFILE: %+v %v", hs, err)
	}
}

// What is only for a whole machine is refused, and never half done.
func TestNothingForAllAccounts(t *testing.T) {
	tr := windowsHost(t, nil)
	before := tr.Snapshot()
	for _, args := range [][]string{
		{"root-apply"}, {"root-remove"}, {"apply", "--podman"}, {"preflight", "--podman"}, {"apply", "--agent-host"}, {"apply", "--python-safe-path"}, {"apply", "--uv-exclude-newer-env"}, {"apply", "--wrappers"},
	} {
		code, out, errs := runSch("{}", append([]string{"sch"}, args...)...)
		if code != 2 || errs == "" || out != "" || strings.Contains(errs, "sudo") {
			t.Errorf("%q: %d\n%s%s", args, code, out, errs)
		}
	}
	tr.SameSnapshot(before)
}
