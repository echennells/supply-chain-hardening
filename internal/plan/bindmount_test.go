//go:build linux

package plan

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// F2 (decision 5): root as the invoker never writes in place. A file
// bind-mounted over root's own ~/.npmrc (a rename onto a mount point fails
// with EBUSY) is refused with the reason, and the mounted file is untouched.
// Adopted from the second review's PoC, which showed root writing through the
// mount on 3dfe6d2. It needs a mount: real root can bind-mount; root in a
// rootless container re-runs this test under unshare -Urm.
func TestRootInvokerNeverWritesInPlace(t *testing.T) {
	testfs.RequireRoot(t)
	if os.Getenv("SCH_IN_MOUNTNS") != "1" && !canBindMount() {
		unshare, err := exec.LookPath("/usr/bin/unshare")
		if err != nil {
			t.Skip("no mount privilege and no unshare(1) here")
		}
		self, err := os.Executable() // not /proc/self/exe: env would read that as itself
		if err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(unshare, "-Urm", "env", "SCH_IN_MOUNTNS=1", "SCH_REQUIRE_ROOT_TESTS=1", self,
			"-test.run=^TestRootInvokerNeverWritesInPlace$", "-test.count=1", "-test.v").CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestRootInvokerNeverWritesInPlace") {
			t.Fatalf("under unshare -Urm: %v\n%s", err, out)
		}
		return
	}
	tr := testfs.New(t)
	tr.Dirs("/var/roothome", "/srv")
	tr.File("/srv/mounted-source", "OLD\n", 0, 0, 0o644)
	tr.File("/var/roothome/.npmrc", "OLD\n", 0, 0, 0o600)
	if err := unix.Mount(tr.Path("/srv/mounted-source"), tr.Path("/var/roothome/.npmrc"), "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount: %v", err)
	}
	defer unix.Unmount(tr.Path("/var/roothome/.npmrc"), unix.MNT_DETACH)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := sha256.Sum256([]byte("OLD\n"))
	content := "NEW\n"
	ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0, Home: "/var/roothome"}
	rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{{Op: WriteFile, Dest: "/var/roothome/.npmrc", Content: &content,
		Owner: &Owner{UID: 0, GID: 0}, Mode: "0600", Replace: hex.EncodeToString(old[:]), Reason: "root's own npmrc"}}})
	wantOutcomes(t, rs, "refused:cannot be renamed over (a mount point")
	src, _ := tr.Read("/srv/mounted-source")
	st, _ := tr.Stat("/srv/mounted-source")
	if src != "OLD\n" || st.Mode&0o777 != 0o644 {
		t.Fatalf("root wrote through the bind mount: %q mode %o", src, st.Mode&0o777)
	}
	for _, n := range tr.Entries("/var/roothome") {
		if strings.HasPrefix(n, ".npmrc.") {
			t.Fatalf("a copy %s was made for an in-place write", n)
		}
	}
}

// canBindMount reports whether this process may bind-mount (real root).
func canBindMount() bool {
	d, err := os.MkdirTemp("", "sch-mnt-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(d)
	a, b := d+"/a", d+"/b"
	os.WriteFile(a, nil, 0o600)
	os.WriteFile(b, nil, 0o600)
	if unix.Mount(a, b, "", unix.MS_BIND, "") != nil {
		return false
	}
	unix.Unmount(b, unix.MNT_DETACH)
	return true
}
