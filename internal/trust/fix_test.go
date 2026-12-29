//go:build linux || darwin || windows

package trust_test

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// I2: a directory the caller may search but not list (0711) is walked
// through, as the kernel's own lookup does (Linux: O_PATH). Run as uid 1000:
// root reads every directory anyway.
func TestTraverseOnlyDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("macOS has no O_PATH: a directory on the way must be readable")
	}
	tr := testfs.New(t)
	tr.Dir("/a", 0, 0, 0o711)
	tr.Dir("/a/u", u, u, 0o755)
	tr.File("/a/u/f", "x", u, u, 0o644)
	out, err := testfs.RunAs(t, u, u, "TestHelperOpenAsUser", tr.Root, "/a/u", "/a/u/f")
	if err != nil || !strings.Contains(out, "OPENED /a/u") || !strings.Contains(out, "OPENED /a/u/f") {
		t.Fatalf("as uid 1000 under a 0711 directory: %v\n%s", err, out)
	}
	// CONTROL: a directory it may not even search is still refused.
	tr.Dir("/b", 0, 0, 0o700)
	tr.Dir("/b/u", u, u, 0o755)
	out, _ = testfs.RunAs(t, u, u, "TestHelperOpenAsUser", tr.Root, "/b/u")
	if !strings.Contains(out, "REFUSED /b/u") || !strings.Contains(out, "permission denied") {
		t.Fatalf("0700 directory: %s", out)
	}
}

// TestHelperOpenAsUser runs as RunAs's child: it opens each path under the
// user policy and prints the verdict.
func TestHelperOpenAsUser(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range args[1:] {
		h, err := r.OpenDir(p, trust.User(os.Getuid()))
		if err != nil {
			h, err = r.OpenFile(p, trust.User(os.Getuid()))
		}
		if err != nil {
			println("REFUSED", p, err.Error())
			continue
		}
		println("OPENED", p)
		h.Close()
	}
}

// Decision 4: a user's private group may have its write bit set.
func TestPrivateGroup(t *testing.T) {
	testfs.RequireRoot(t)
	setup := func(t *testing.T, passwd, group string) (*testfs.Tree, *trust.Resolver) {
		tr := testfs.New(t)
		tr.Dirs("/etc", "/home")
		tr.File("/etc/passwd", passwd, 0, 0, 0o644)
		tr.File("/etc/group", group, 0, 0, 0o644)
		tr.Dir("/home/u", u, u, 0o775)
		tr.File("/home/u/f", "", u, u, 0o664)
		tr.Dir("/home/shared", 0, 4242, 0o775) // another group's write bit
		return tr, resolver(t, tr)
	}
	passwd := "root:x:0:0::/root:/bin/sh\nu:x:1000:1000::/home/u:/bin/sh\n"
	cases := []struct {
		name, passwd, group string
		upg                 bool
	}{
		{"private group", passwd, "root:x:0:\nu:x:1000:\n", true},
		{"lists only the user", passwd, "u:x:1000:u\n", true},
		{"another member", passwd, "u:x:1000:u,mallory\n", false},
		{"a second group line with the gid", passwd, "u:x:1000:\nalias:x:1000:mallory\n", false},
		{"another account's primary group", passwd + "m:x:1001:1000::/home/m:/bin/sh\n", "u:x:1000:\n", false},
		{"no group entry", passwd, "root:x:0:\n", false},
		{"no passwd entry", "root:x:0:0::/root:/bin/sh\n", "u:x:1000:\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, r := setup(t, c.passwd, c.group)
			p, err := trust.PrivateGroup(r, u, u)
			if c.upg != (err == nil) || (p.PrivateGroup() == u) != c.upg {
				t.Fatalf("PrivateGroup: %v %v", p, err)
			}
			h, err := r.OpenFile("/home/u/f", p)
			if c.upg {
				accepted(t, h, err, "/home/u/f")
			} else {
				refused(t, h, err, "/home/u", "writable by group", u, 0o775)
			}
			// Another group's write bit is never accepted.
			h, err = r.OpenDir("/home/shared", p)
			refused(t, h, err, "/home/shared", "writable by group", 0, 0o775)
			// Root's policy is unchanged.
			h, err = r.OpenFile("/home/u/f", trust.Root())
			refused(t, h, err, "/home/u", "not owned by root", u, 0o775)
		})
	}
}

// I-d: a passwd or group file read short (a line over 1 MiB) gives no
// private group: an account after that line would go unseen.
func TestPrivateGroupNeedsWholeFiles(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/home")
	long := "x:x:2000:2000:" + strings.Repeat("g", 2<<20) + ":/x:/bin/sh\n"
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n"+long+"m:x:1001:1000::/home/m:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	r := resolver(t, tr)
	if p, err := trust.PrivateGroup(r, u, u); err == nil || p.PrivateGroup() != -1 {
		t.Fatalf("a short read gave %v %v", p, err)
	}
	// CONTROL: the same files without the long line (and without m) qualify.
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	if p, err := trust.PrivateGroup(r, u, u); err != nil || p.PrivateGroup() != u {
		t.Fatalf("CONTROL: %v %v", p, err)
	}
}

// pad16MiB is short, well-formed lines (each under the 1 MiB line limit)
// filling exactly 16 MiB, so that a read cut at 16 MiB still parses cleanly
// and only the size check can refuse.
func pad16MiB(t *testing.T, head, line, pre, suf string) string {
	var b strings.Builder
	b.WriteString(head)
	for b.Len()+len(line)+len(pre)+len(suf)+2000 <= 16<<20 {
		b.WriteString(line)
	}
	b.WriteString(pre + strings.Repeat("g", 16<<20-b.Len()-len(pre)-len(suf)) + suf)
	if b.Len() != 16<<20 {
		t.Fatalf("setup: %d bytes", b.Len())
	}
	return b.String()
}

// I3-a (review 4's TestPoC4PasswdOver16MiB, extended to /etc/group): an
// account or member past 16 MiB must not go unseen. "m" (primary group 1000)
// or a member "m" of group 1000 sits after 16 MiB of valid lines; read cut at
// 16 MiB, uid 1000 would wrongly get group 1000 as its private group.
func TestPrivateGroupRefusesFilesOver16MiB(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/home")
	r := resolver(t, tr)
	passwd := pad16MiB(t, "u:x:1000:1000::/home/u:/bin/sh\n", "p:x:3000:3000:"+strings.Repeat("g", 1000)+":/x:/bin/sh\n", "q:x:3001:3001:", ":/x:/bin/sh\n")
	group := pad16MiB(t, "u:x:1000:\n", "p"+strings.Repeat("g", 1000)+":x:3000:\n", "q", ":x:3001:\n")
	for _, c := range []struct{ name, passwd, group, want string }{
		{"passwd", passwd + "m:x:1001:1000::/home/m:/bin/sh\n", "u:x:1000:\n", "/etc/passwd exceeds 16777216 bytes"},
		{"group", "u:x:1000:1000::/home/u:/bin/sh\n", group + "u2:x:1000:m\n", "/etc/group exceeds 16777216 bytes"},
	} {
		tr.File("/etc/passwd", c.passwd, 0, 0, 0o644)
		tr.File("/etc/group", c.group, 0, 0, 0o644)
		if p, err := trust.PrivateGroup(r, u, u); err == nil || p.PrivateGroup() != -1 || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s past 16 MiB: %v %v; want %q", c.name, p, err, c.want)
		}
	}
	// CONTROL: the same files at exactly 16 MiB, without the account or
	// member after them, qualify; with them but unpadded, they are seen.
	tr.File("/etc/passwd", passwd, 0, 0, 0o644)
	tr.File("/etc/group", group, 0, 0, 0o644)
	if p, err := trust.PrivateGroup(r, u, u); err != nil || p.PrivateGroup() != u {
		t.Fatalf("CONTROL 16 MiB: %v %v", p, err)
	}
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\nm:x:1001:1000::/home/m:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\n", 0, 0, 0o644)
	if _, err := trust.PrivateGroup(r, u, u); err == nil || !strings.Contains(err.Error(), "also the primary group") {
		t.Fatalf("CONTROL m: %v", err)
	}
	tr.File("/etc/passwd", "u:x:1000:1000::/home/u:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "u:x:1000:\nu2:x:1000:m\n", 0, 0, 0o644)
	if _, err := trust.PrivateGroup(r, u, u); err == nil || !strings.Contains(err.Error(), "lists another member") {
		t.Fatalf("CONTROL member: %v", err)
	}
}

// ResolveExec judges an execute-only binary (such as 04511/04111 /usr/bin/sudo
// on macOS and RHEL) as a non-root user without requiring read permission,
// while still enforcing owner, mode, execute bit and nosuid.
func TestResolveExecExecuteOnly(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin")
	tr.File("/usr/bin/sudo", "SUDO", 0, 0, 0o111)
	tr.File("/usr/bin/user-sudo", "SUDO", u, u, 0o111)
	tr.File("/usr/bin/noexec", "DATA", 0, 0, 0o000)
	out, err := testfs.RunAs(t, u, u, "TestHelperResolveExecAsUser", tr.Root,
		"/usr/bin/sudo", "/usr/bin/user-sudo", "/usr/bin/noexec", "/usr/bin")
	if err != nil {
		t.Fatalf("RunAs: %v\n%s", err, out)
	}
	if !strings.Contains(out, "OPENEXEC-ERR /usr/bin/sudo ") || !strings.Contains(out, "permission denied") {
		t.Fatalf("CONTROL: OpenExec should need read permission on 0111 binary:\n%s", out)
	}
	if !strings.Contains(out, "RESOLVED /usr/bin/sudo "+tr.Path("/usr/bin/sudo")) {
		t.Fatalf("ResolveExec failed on 0111 root binary:\n%s", out)
	}
	if !strings.Contains(out, "REFUSED /usr/bin/user-sudo ") || !strings.Contains(out, "not owned by root") {
		t.Fatalf("ResolveExec accepted user-owned 0111 binary:\n%s", out)
	}
	if !strings.Contains(out, "REFUSED /usr/bin/noexec ") || !strings.Contains(out, "not executable") {
		t.Fatalf("ResolveExec accepted 0000 file:\n%s", out)
	}
	if !strings.Contains(out, "REFUSED /usr/bin ") || !strings.Contains(out, "is a directory") {
		t.Fatalf("ResolveExec accepted directory:\n%s", out)
	}
}

// TestHelperResolveExecAsUser runs as RunAs's child for TestResolveExecExecuteOnly.
func TestHelperResolveExecAsUser(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if h, err := r.OpenExec(args[1], trust.Root()); err != nil {
		println("OPENEXEC-ERR", args[1], err.Error())
	} else {
		h.Close()
		println("OPENEXEC-OK", args[1])
	}
	for _, p := range args[1:] {
		got, err := r.ResolveExec(p, trust.Root())
		if err != nil {
			println("REFUSED", p, err.Error())
			continue
		}
		println("RESOLVED", p, got)
	}
}

// Measure ResolveExec against the host's real /usr/bin/sudo (04511 on macOS,
// 04111 on RHEL, 4755 on Debian/Ubuntu), including when running as non-root.
func TestResolveExecSystemSudo(t *testing.T) {
	if _, err := os.Stat("/usr/bin/sudo"); err != nil {
		t.Skip("no /usr/bin/sudo here")
	}
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := r.ResolveExec("/usr/bin/sudo", trust.Root())
	if err != nil {
		t.Fatalf("ResolveExec(/usr/bin/sudo) as uid %d: %v", os.Geteuid(), err)
	}
	if got != "/usr/bin/sudo" && got != "/private/usr/bin/sudo" {
		t.Logf("resolved /usr/bin/sudo -> %s", got)
	}
}

func resolveLine(out, path string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "REFUSED "+path+" ") || strings.HasPrefix(l, "RESOLVED "+path+" ") {
			return l
		}
	}
	return ""
}
