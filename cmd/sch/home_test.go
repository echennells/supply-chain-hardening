//go:build linux || darwin || windows

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 16: the caller's files go under $HOME, where the tools read them;
// with no $HOME, under the account's home from the account database.
func TestCallerHome(t *testing.T) {
	uid := os.Getuid()
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		t.Skipf("no account database entry for this uid: %v", err)
	}
	pw := u.HomeDir
	other := "/srv/agent-home"
	if pw == other {
		other = "/srv/agent-home-2"
	}
	t.Setenv("HOME", other) // restored when the test ends
	// The account database lookup itself never reads $HOME.
	if got, err := passwdHome(uid); err != nil || got != pw {
		t.Fatalf("CONTROL: passwdHome %q %v; want %q", got, err, pw)
	}
	for _, c := range []struct {
		name, env string
		unset     bool
		home      string
		note      bool
	}{
		{name: "no HOME", unset: true, home: pw},
		{name: "an empty HOME", env: "", home: pw},
		{name: "HOME is the account's home", env: pw, home: pw},
		{name: "HOME is another directory", env: other, home: other, note: true},
	} {
		os.Setenv("HOME", c.env)
		if c.unset {
			os.Unsetenv("HOME")
		}
		hs, err := callerHome(uid)
		if err != nil || hs.dir != c.home {
			t.Errorf("%s: home %q %v; want %q", c.name, hs.dir, err, c.home)
		}
		if hs.jvm != pw {
			t.Errorf("%s: the JVM tools' home is %q; want the passwd home %q", c.name, hs.jvm, pw)
		}
		if c.note != (hs.note != "") {
			t.Errorf("%s: note %q; want one: %v", c.name, hs.note, c.note)
		}
		if c.note && !(strings.Contains(hs.note, c.env) && strings.Contains(hs.note, pw)) {
			t.Errorf("%s: the note names neither or only one of the two homes: %q", c.name, hs.note)
		}
	}
	// A HOME that is not a clean absolute path is refused, and names itself:
	// there is no fall back to the account's home.
	for _, bad := range []string{"relative/home", ".", "/", "/home/agent/", "/home/../root", "/home//agent"} {
		os.Setenv("HOME", bad)
		hs, err := callerHome(uid)
		if err == nil || hs != (homes{}) || !strings.Contains(err.Error(), "HOME") {
			t.Errorf("HOME=%q: %+v %v; want an error naming HOME", bad, hs, err)
		}
	}
	// A uid with no account: HOME is all there is, and the note says so.
	const nobody = 4242
	if _, err := user.LookupId(strconv.Itoa(nobody)); err == nil {
		t.Skipf("uid %d has an account here", nobody)
	}
	os.Setenv("HOME", other)
	if hs, err := callerHome(nobody); err != nil || hs.dir != other || hs.jvm != other || !strings.Contains(hs.note, "account database") {
		t.Errorf("no account, HOME set: %+v %v", hs, err)
	}
	os.Unsetenv("HOME")
	if hs, err := callerHome(nobody); err == nil || hs.dir != "" {
		t.Errorf("no account, no HOME: %+v %v; want an error", hs, err)
	}
}

// An account whose home in the account database cannot be a home directory
// ("/", or a path that is not clean) is not an account without an entry: the
// note says what is wrong, and the JVM tools, which read there, get no home
// sch could write below (review 1 of v3/env-fixes, EF1-7).
func TestHomesForAnAccountHomeThatCannotBeOne(t *testing.T) {
	testfs.NotOnWindows(t, "TestHomeOnWindows is the test there: no home is asked for by a number")
	// The account database itself: CheckPath's reason reaches the error.
	for _, bad := range []string{"/", "", "relative", "/home/u/"} {
		pwErr := fmt.Errorf("uid 1000: its home in the account database, %q, cannot be a home directory", bad)
		hs, err := homesFor(1000, "/work", "", pwErr)
		if err != nil || hs.dir != "/work" || hs.jvm != "" {
			t.Errorf("passwd home %q, HOME=/work: %+v %v; want the files under /work and no JVM home", bad, hs, err)
		}
		if strings.Contains(hs.note, "no entry") || !strings.Contains(hs.note, "cannot be a home directory") || !strings.Contains(hs.note, "/work") {
			t.Errorf("passwd home %q: the note is %q", bad, hs.note)
		}
		if hs, err := homesFor(1000, "", "", pwErr); err == nil || hs.dir != "" {
			t.Errorf("passwd home %q, no HOME: %+v %v; want an error", bad, hs, err)
		}
	}
	// CONTROL: a uid with no entry says so, and its JVM home is HOME.
	hs, err := homesFor(4242, "/work", "", fmt.Errorf("uid 4242: %w: unknown", errNoAccount))
	if err != nil || hs.dir != "/work" || hs.jvm != "/work" || !strings.Contains(hs.note, "no entry in the account database") {
		t.Errorf("CONTROL, no account: %+v %v", hs, err)
	}
	// CONTROL: a usable account home.
	hs, err = homesFor(1000, "/work", "/home/u", nil)
	if err != nil || hs.dir != "/work" || hs.jvm != "/home/u" {
		t.Errorf("CONTROL, a usable account home: %+v %v", hs, err)
	}
	// passwdHome tells the two apart for the real lookup.
	const nobody = 4242
	if _, err := user.LookupId(strconv.Itoa(nobody)); err == nil {
		t.Skipf("uid %d has an account here", nobody)
	}
	if _, err := passwdHome(nobody); !errors.Is(err, errNoAccount) {
		t.Errorf("passwdHome for a uid with no account: %v", err)
	}
}

// passwdHome's rule, for each answer the account database can give. Review 2
// of v3/env-fixes (EF2-7): the test above hands homesFor errors it builds, so
// the rule could call an unusable home "no entry" again and nothing failed;
// and a lookup that failed (an unreadable /etc/passwd) was reported as "no
// entry" too.
func TestAccountHomeTellsItsAnswersApart(t *testing.T) {
	for _, bad := range []string{"/", "", "relative", "/home/u/"} {
		_, pwErr := accountHome(1000, bad, nil)
		if pwErr == nil || errors.Is(pwErr, errNoAccount) || errors.Is(pwErr, errAccountUnread) || !strings.Contains(pwErr.Error(), "cannot be a home directory") {
			t.Errorf("account home %q: %v; want an error that says it cannot be a home directory", bad, pwErr)
		}
		hs, err := homesFor(1000, "/work", "", pwErr)
		if err != nil || hs.dir != "/work" || hs.jvm != "" || strings.Contains(hs.note, "no entry") || strings.Contains(hs.note, "could not be read") {
			t.Errorf("account home %q, HOME=/work: %+v %v; want the files under /work, no JVM home, and the reason", bad, hs, err)
		}
	}

	_, pwErr := accountHome(1000, "", user.UnknownUserIdError(1000))
	if !errors.Is(pwErr, errNoAccount) || errors.Is(pwErr, errAccountUnread) {
		t.Errorf("no entry: %v", pwErr)
	}
	hs, err := homesFor(1000, "/work", "", pwErr)
	if err != nil || hs.dir != "/work" || hs.jvm != "/work" || !strings.Contains(hs.note, "no entry in the account database") {
		t.Errorf("no entry, HOME=/work: %+v %v", hs, err)
	}

	_, pwErr = accountHome(1000, "", &fs.PathError{Op: "open", Path: "/etc/passwd", Err: syscall.EACCES})
	if !errors.Is(pwErr, errAccountUnread) || errors.Is(pwErr, errNoAccount) {
		t.Errorf("a lookup that failed: %v; want the account database could not be read", pwErr)
	}
	hs, err = homesFor(1000, "/work", "", pwErr)
	if err != nil || hs.dir != "/work" || hs.jvm != "/work" {
		t.Errorf("a lookup that failed, HOME=/work: %+v %v; want the files under /work", hs, err)
	}
	if strings.Contains(hs.note, "no entry") || !strings.Contains(hs.note, "could not be read") || !strings.Contains(hs.note, "permission denied") {
		t.Errorf("a lookup that failed: the note is %q", hs.note)
	}
	if hs, err := homesFor(1000, "", "", pwErr); err == nil || hs.dir != "" {
		t.Errorf("a lookup that failed, no HOME: %+v %v; want an error", hs, err)
	}

	// CONTROL: a usable home comes back as it is.
	if got, err := accountHome(1000, "/home/u", nil); err != nil || got != "/home/u" {
		t.Errorf("CONTROL, a usable account home: %q %v", got, err)
	}
	// EF3-1: verify passwdHome itself routes the lookup's error and HomeDir
	// through accountHome (both unreadable /etc/passwd and unusable "/").
	savedLookup := lookupUserHome
	defer func() { lookupUserHome = savedLookup }()

	lookupUserHome = func(string) (string, error) {
		return "", user.UnknownUserIdError(1000)
	}
	if _, err := passwdHome(1000); !errors.Is(err, errNoAccount) || errors.Is(err, errAccountUnread) {
		t.Errorf("passwdHome(unknown): %v; want errNoAccount", err)
	}

	lookupUserHome = func(string) (string, error) {
		return "", &fs.PathError{Op: "open", Path: "/etc/passwd", Err: syscall.EACCES}
	}
	if _, err := passwdHome(1000); !errors.Is(err, errAccountUnread) || errors.Is(err, errNoAccount) {
		t.Errorf("passwdHome(EACCES): %v; want errAccountUnread", err)
	}

	lookupUserHome = func(string) (string, error) {
		return "/", nil
	}
	if got, err := passwdHome(1000); err == nil || got != "" {
		t.Errorf("passwdHome('/'): got %q err %v; want refusal", got, err)
	}

	lookupUserHome = func(string) (string, error) {
		return "/home/u", nil
	}
	if got, err := passwdHome(1000); err != nil || got != "/home/u" {
		t.Errorf("CONTROL passwdHome('/home/u'): got %q err %v", got, err)
	}

	lookupUserHome = nil
	if u, err := user.LookupId(strconv.Itoa(os.Getuid())); err == nil {
		want, wantErr := accountHome(os.Getuid(), u.HomeDir, nil)
		if got, err := passwdHome(os.Getuid()); got != want || (err == nil) != (wantErr == nil) {
			t.Errorf("passwdHome real lookup: %q %v; want %q %v", got, err, want, wantErr)
		}
	}
}

// Decision 16 through the command: root as the caller, with HOME somewhere
// other than its passwd home (an agent VM measured on 2026-12-05 runs every
// command that way). Its own files go under HOME, the output says so, and
// nothing is written at the passwd home.
func TestApplyWritesUnderHOME(t *testing.T) {
	testfs.RequireRoot(t)
	if u, err := user.LookupId("0"); err != nil || u.HomeDir != "/root" {
		t.Skipf("uid 0's passwd home is not /root here: %v", err)
	}
	tr := fakeHost(t) // /root is root's passwd home there too
	tr.Dir("/srv", 0, 0, 0o755)
	tr.Dir("/srv/agent", 0, 0, 0o755)
	homeOf = callerHome // the real rule; fakeHost puts the hook back
	clearPrivEnv(t)

	// CONTROL: with no HOME, the passwd home.
	t.Setenv("HOME", "")
	os.Unsetenv("HOME")
	code, out, errs := runSch("", "sch", "apply", "--dry-run")
	if code != 0 || !strings.Contains(out, "/root/.npmrc") || strings.Contains(out, "/srv/agent") {
		t.Fatalf("CONTROL, no HOME: %d\n%s%s", code, out, errs)
	}

	os.Setenv("HOME", "/srv/agent")
	code, out, errs = runSch("", "sch", "apply")
	if code != 0 {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if c, _ := tr.Read("/srv/agent/.npmrc"); !strings.Contains(c, "ignore-scripts=true\n") {
		t.Errorf("no ~/.npmrc under HOME:\n%s", out)
	}
	if tr.Exists("/var/roothome/.npmrc") {
		t.Errorf("a file was written at the passwd home:\n%s", out)
	}
	if !strings.Contains(out, "note: HOME is /srv/agent") || !strings.Contains(out, "/root") {
		t.Errorf("the output does not say that HOME is not the account's home:\n%s", out)
	}
}

// Decision 16: a home that fails the caller's trust policy is refused with
// the reason, and sch does not fall back to the passwd home.
func TestHomeThatFailsTheTrustRuleIsRefused(t *testing.T) {
	testfs.RequireRoot(t)
	if u, err := user.LookupId("0"); err != nil || u.HomeDir != "/root" {
		t.Skipf("uid 0's passwd home is not /root here: %v", err)
	}
	tr := fakeHost(t)
	homeOf = callerHome
	clearPrivEnv(t)
	t.Setenv("HOME", "/home/u") // another account's directory: not root's to trust
	before := tr.Snapshot()
	code, out, errs := runSch("", "sch", "apply")
	if code == 0 || !strings.Contains(out, "refused") || !strings.Contains(out, "/home/u") || !strings.Contains(out, "uid 1000") {
		t.Fatalf("%d\n%s%s", code, out, errs)
	}
	if tr.Exists("/var/roothome/.npmrc") || tr.Exists("/home/u/.npmrc") {
		t.Fatalf("a file was written:\n%s", out)
	}
	tr.SameSnapshot(before)
}

// Decision 16 puts each file where its tool reads it. Maven and Gradle take
// their home from the account database (the JVM's user.home), not from $HOME
// (as v2: docs/limitations.md), so their two files stay below the passwd home
// when $HOME is another directory. Under --home-only, which writes below $HOME
// only, they are left out and a note says so.
func TestJVMToolsReadThePasswdHome(t *testing.T) {
	tr := fakeHost(t)
	tr.Dir("/srv", 0, 0, 0o755)
	tr.Dir("/srv/agent", testfs.UID, testfs.UserGID, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	pr := probe.Result{Probed: true, HasMaven: true, HasGradle: true}
	build := func(home, jvm string, args ...string) (map[string]bool, string) {
		t.Helper()
		f, ok := parseFlags("apply", args, io.Discard, false)
		if !ok {
			t.Fatal("flags")
		}
		p, notes, err := buildUserPlan(r, trust.User(testfs.UID), testfs.UID, testfs.UserGID, home, jvm, f, pr)
		if err != nil {
			t.Fatal(err)
		}
		dests := map[string]bool{}
		for _, s := range p.Steps {
			dests[s.Dest] = true
		}
		return dests, strings.Join(notes, "\n")
	}
	const maven, gradle = "/.m2/settings.xml", "/.gradle/init.d/supply-chain-security.gradle"

	// CONTROL: one home.
	d, notes := build("/home/u", "/home/u", "--home-only")
	if !d["/home/u"+maven] || !d["/home/u"+gradle] || strings.Contains(notes, "maven") {
		t.Fatalf("CONTROL, one home: %v %q", d, notes)
	}
	// $HOME is another directory: the two JVM files stay at the passwd home,
	// everything else goes under $HOME.
	d, notes = build("/srv/agent", "/home/u")
	if !d["/home/u"+maven] || !d["/home/u"+gradle] || d["/srv/agent"+maven] || d["/srv/agent"+gradle] || !d["/srv/agent/.npmrc"] || d["/home/u/.npmrc"] {
		t.Errorf("HOME is another directory: %v", d)
	}
	if strings.Contains(notes, "maven") || strings.Contains(notes, "gradle") {
		t.Errorf("a note where both were written: %q", notes)
	}
	// --home-only: nothing outside $HOME, and the output says what is missing.
	d, notes = build("/srv/agent", "/home/u", "--home-only")
	for dest := range d {
		if !strings.HasPrefix(dest, "/srv/agent/") {
			t.Errorf("--home-only plans a write outside HOME: %s", dest)
		}
	}
	if d["/srv/agent"+maven] || d["/srv/agent"+gradle] {
		t.Errorf("--home-only wrote a JVM file where the JVM does not read it: %v", d)
	}
	for _, tool := range []string{"maven", "gradle"} {
		if !strings.Contains(notes, tool+" reads its settings below the account's home /home/u") {
			t.Errorf("--home-only: no note for %s: %q", tool, notes)
		}
	}
	// The account's home cannot be one (EF1-7): no JVM file anywhere, with or
	// without --home-only, and a note for each tool.
	for _, args := range [][]string{nil, {"--home-only"}} {
		d, notes = build("/srv/agent", "", args...)
		for dest := range d {
			if strings.HasSuffix(dest, maven) || strings.HasSuffix(dest, gradle) {
				t.Errorf("%v: a JVM file was planned with no usable account home: %s", args, dest)
			}
		}
		if !d["/srv/agent/.npmrc"] {
			t.Errorf("%v: the rest is not planned under HOME: %v", args, d)
		}
		for _, tool := range []string{"maven", "gradle"} {
			if !strings.Contains(notes, tool+" reads its settings below the account's home, and the account database gives none") {
				t.Errorf("%v: no note for %s: %q", args, tool, notes)
			}
		}
	}
}
