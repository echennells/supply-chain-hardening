//go:build linux

package plan

import (
	"encoding/binary"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 17, and the group a rewrite keeps, on the shape of an agent VM
// where root runs in a user namespace and its home belongs to a group outside
// the namespace's id map. MEASURED on such a VM (2026-12-05): the home is
// root:<outside> 2770, a new file in it comes out 0:65534, and chgrp 65534 on
// that file is refused with EPERM although root owns it.
//
// The parent builds the tree and re-runs this test as root of a new user
// namespace (testfs.RunInUserNamespace) whose id map covers 0 to 65534, as
// that VM's does, and leaves the home's group out. 65534, the number such a
// group reads as, is inside the map and is a real group there.
func TestRootHomeWithGroupOutsideTheIDMap(t *testing.T) {
	testfs.RequireRoot(t)
	settings := "; Managed by ansible-supply-chain-security\nignore-scripts=true\n"
	conf := "enableScripts: false\n"
	own := &Owner{UID: 0, GID: 0}
	applySteps := func(root, home string, steps ...Step) []report.Result {
		t.Helper()
		r, err := trust.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0, Home: home}
		return ex.Apply(&Plan{Schema: Schema, Steps: steps})
	}
	apply := func(root, home string) []report.Result {
		t.Helper()
		return applySteps(root, home,
			Step{Op: WriteFile, Dest: home + "/.yarnrc.yml", Content: &conf, Owner: own, Mode: "0644", Reason: "a new file in the home"},
			Step{Op: WriteFile, Dest: home + "/.config/tool.conf", Content: &conf, Owner: own, Mode: "0644", Reason: "below a directory a tool made there"},
			Step{Op: EnsureDir, Dest: home + "/.newdir", Owner: own, Mode: "0755", Reason: "a new directory in the home"},
			Step{Op: WriteFile, Dest: home + "/.newdir/tool.conf", Content: &conf, Owner: own, Mode: "0644", Reason: "below the new directory"},
			Step{Op: MergeNpmrc, Dest: home + "/.npmrc", Content: &settings, Owner: own, Mode: "0600", Reason: "an existing file, whose group stays"},
		)
	}
	allRefused := func(rs []report.Result, where string) {
		t.Helper()
		for _, r := range rs {
			if r.Outcome != report.Refused || !strings.Contains(r.Detail, "writable by group") {
				t.Fatalf("CONTROL %s: %s %s %q; want refused, writable by group", where, r.Dest, r.Outcome, r.Detail)
			}
		}
	}

	root := os.Getenv("SCH_USERNS_TREE")
	if root == "" {
		// CONTROL: in this namespace the home's group has a number, so a
		// process may hold it.
		ctl := testfs.New(t)
		ctl.Dir("/home", 0, 0, 0o755)
		ctl.Dir("/home/agent", 0, testfs.NSOutside, 0o2770)
		ctl.Dir("/home/agent/.config", 0, testfs.NSOutside, 0o2770)
		ctl.File("/home/agent/.npmrc", "registry=https://registry.npmjs.org/\n", 0, testfs.NSOutside, 0o600)
		allRefused(apply(ctl.Root, "/home/agent"), "with the group inside the id map")

		// The child's tree: its uid 0 and gid 0 are testfs.NSRoot here.
		const r0 = testfs.NSRoot
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, r0, r0); err != nil {
			t.Fatal(err)
		}
		tr.Dir("/home", r0, r0, 0o755)
		tr.Dir("/home/agent", r0, testfs.NSOutside, 0o2770)
		tr.Dir("/home/agent/.config", r0, testfs.NSOutside, 0o2770)
		tr.File("/home/agent/.npmrc", "registry=https://registry.npmjs.org/\n", r0, testfs.NSOutside, 0o600)
		tr.Dir("/home/shared", r0, r0, 0o770)
		tr.Dir("/home/shared/.config", r0, r0, 0o755)
		tr.Dir("/home/nogroup", r0, testfs.NSNobody, 0o2770)
		tr.Dir("/home/nogroup/.config", r0, testfs.NSNobody, 0o755)
		// A home like the one under test, with an ACL entry for an account
		// inside the map (uid 1000 in the child).
		tr.Dir("/home/acl", r0, testfs.NSOutside, 0o2770)
		tr.Dir("/home/acl/.config", r0, r0, 0o755)
		acl := "1"
		if err := unix.Setxattr(tr.Root+"/home/acl", "system.posix_acl_access", accessACL(r0+1000), 0); err != nil {
			if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
				t.Fatalf("an ACL cannot be set on the test tree: %v", err)
			}
			t.Logf("no ACL control: %v", err)
			acl = ""
		}
		if err := syscall.Chmod(tr.Root+"/home/acl", syscall.S_ISGID|0o770); err != nil {
			t.Fatal(err)
		}
		out, err := testfs.RunInUserNamespace(t, "TestRootHomeWithGroupOutsideTheIDMap", "SCH_USERNS_TREE="+tr.Root, "SCH_USERNS_ACL="+acl)
		if err != nil || !strings.Contains(out, "--- PASS: TestRootHomeWithGroupOutsideTheIDMap") {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		return
	}

	// The child: ids 0 to 65534 are mapped, and the home's group is not.
	stat := func(p string) syscall.Stat_t {
		t.Helper()
		var st syscall.Stat_t
		if err := syscall.Stat(root+p, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := stat("/home/agent"); st.Uid != 0 || st.Gid != 65534 {
		t.Fatalf("not the shape under test: /home/agent is %d:%d here", st.Uid, st.Gid)
	}
	const shown = 65534 // how a group outside the map reads (the overflow id)
	// CONTROL: group-writable directories whose group this namespace maps. The
	// second reads exactly like the home under test: only the kernel tells them
	// apart.
	allRefused(apply(root, "/home/shared"), "in the namespace, with group 0")
	if st := stat("/home/nogroup"); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o2770 {
		t.Fatalf("CONTROL: /home/nogroup is %d:%d %04o here", st.Uid, st.Gid, st.Mode&0o7777)
	}
	allRefused(apply(root, "/home/nogroup"), "in the namespace, with the namespace's own group 65534")
	// CONTROL: the home under test, plus an ACL: its group bits are the ACL's
	// mask, and uid 1000 may write it.
	if os.Getenv("SCH_USERNS_ACL") == "1" {
		if st := stat("/home/acl"); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o2770 {
			t.Fatalf("CONTROL: /home/acl is %d:%d %04o here", st.Uid, st.Gid, st.Mode&0o7777)
		}
		allRefused(apply(root, "/home/acl"), "in the namespace, with an ACL on a home whose group is outside the map")
	}

	rs := apply(root, "/home/agent")
	for _, r := range rs {
		if r.Outcome == report.Refused {
			t.Errorf("%s: refused: %s", r.Dest, r.Detail)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	for _, p := range []string{"/home/agent/.yarnrc.yml", "/home/agent/.config/tool.conf"} {
		if st := stat(p); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o644 {
			t.Errorf("%s is %d:%d %04o; want 0:%d 0644 (the group handed on by the setgid directory)", p, st.Uid, st.Gid, st.Mode&0o7777, shown)
		}
	}
	if st := stat("/home/agent/.npmrc"); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o600 {
		t.Errorf(".npmrc is %d:%d %04o; want 0:%d 0600", st.Uid, st.Gid, st.Mode&0o7777, shown)
	}
	b, err := os.ReadFile(root + "/home/agent/.npmrc")
	if err != nil || !strings.Contains(string(b), "ignore-scripts=true\n") || !strings.Contains(string(b), "registry=https://registry.npmjs.org/\n") {
		t.Errorf(".npmrc after the merge: %v\n%s", err, b)
	}
	// A directory this run makes is root's alone: the group it was handed has
	// no write bit there, and what goes below it gets root's group.
	if st := stat("/home/agent/.newdir"); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o755 {
		t.Errorf(".newdir is %d:%d %04o; want 0:%d 0755", st.Uid, st.Gid, st.Mode&0o7777, shown)
	}
	if st := stat("/home/agent/.newdir/tool.conf"); st.Uid != 0 || st.Gid != 0 || st.Mode&0o7777 != 0o644 {
		t.Errorf(".newdir/tool.conf is %d:%d %04o; want 0:0 0644", st.Uid, st.Gid, st.Mode&0o7777)
	}
	if st := stat("/home/agent"); st.Gid != shown || st.Mode&0o7777 != 0o2770 {
		t.Errorf("the home itself changed: group %d mode %04o", st.Gid, st.Mode&0o7777)
	}
	// A second run changes nothing.
	for _, r := range apply(root, "/home/agent") {
		if r.Outcome != string(safefs.Unchanged) {
			t.Errorf("second run: %s %s %q; want unchanged", r.Dest, r.Outcome, r.Detail)
		}
	}

	// CONTROL: the kernel's refusal stands when the file does not already have
	// the group asked for. Group 5 has a number here, and root may not give it
	// to a file whose own group is outside the map.
	rs = applySteps(root, "/home/agent", Step{Op: WriteFile, Dest: "/home/agent/.other", Content: &conf,
		Owner: &Owner{UID: 0, GID: 5}, Mode: "0644", Reason: "a group the file does not have"})
	if len(rs) != 1 || rs[0].Outcome != report.Refused || !strings.Contains(rs[0].Detail, "its owner cannot be set to -1:5") {
		t.Errorf("CONTROL: a group the kernel will not set: %+v; want refused, its owner cannot be set", rs)
	}
	if _, err := os.Lstat(root + "/home/agent/.other"); err == nil {
		t.Error("CONTROL: the refused file was left in the home")
	}
}

// accessACL is a POSIX access ACL as the kernel stores it: the owner, the
// account uid, the owning group and the mask may all read, write and search;
// others may do nothing.
func accessACL(uid uint32) []byte {
	const undefined = 0xffffffff
	b := binary.LittleEndian.AppendUint32(nil, 2) // version
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, 7, undefined}, // ACL_USER_OBJ
		{0x02, 7, uid},       // ACL_USER
		{0x04, 7, undefined}, // ACL_GROUP_OBJ
		{0x10, 7, undefined}, // ACL_MASK
		{0x20, 0, undefined}, // ACL_OTHER
	} {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}
