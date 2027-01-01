//go:build linux

package plan

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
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
	applyAs := func(pol trust.Policy, root, home string, steps ...Step) []report.Result {
		t.Helper()
		r, err := trust.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		ex := &Executor{Resolver: r, Policy: pol, UID: 0, GID: 0, Home: home}
		return ex.Apply(&Plan{Schema: Schema, Steps: steps})
	}
	// Root as the caller, writing its own files below its home.
	applySteps := func(root, home string, steps ...Step) []report.Result {
		t.Helper()
		return applyAs(trust.RootCaller(), root, home, steps...)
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
		// And one with a default ACL only, which every entry made in it
		// inherits.
		tr.Dir("/home/dacl", r0, testfs.NSOutside, 0o2770)
		tr.Dir("/home/dacl/.config", r0, r0, 0o755)
		acl := "1"
		for dir, name := range map[string]string{"/home/acl": "system.posix_acl_access", "/home/dacl": "system.posix_acl_default"} {
			if err := unix.Setxattr(tr.Root+dir, name, accessACL(r0+1000), 0); err != nil {
				if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
					t.Fatalf("an ACL cannot be set on the test tree: %v", err)
				}
				t.Logf("no ACL control: %v", err)
				acl = ""
			}
			if err := syscall.Chmod(tr.Root+dir, syscall.S_ISGID|0o770); err != nil {
				t.Fatal(err)
			}
		}
		// A program below the home.
		tr.Dir("/home/agent/bin", r0, r0, 0o755)
		tr.File("/home/agent/bin/tool", "#!/bin/sh\n", r0, r0, 0o755)
		out, err := testfs.RunInUserNamespace(t, "TestRootHomeWithGroupOutsideTheIDMap", "SCH_USERNS_TREE="+tr.Root, "SCH_USERNS_ACL="+acl)
		if err != nil || !strings.Contains(out, "--- PASS: TestRootHomeWithGroupOutsideTheIDMap") {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		// The child cannot see this: no question it asked the kernel changed
		// the home's group, which only this namespace has a number for.
		var st syscall.Stat_t
		if err := syscall.Stat(tr.Root+"/home/agent", &st); err != nil || st.Uid != r0 || st.Gid != testfs.NSOutside || st.Mode&0o7777 != 0o2770 {
			t.Errorf("after the run the home is %d:%d %04o (%v); want %d:%d 2770", st.Uid, st.Gid, st.Mode&0o7777, err, r0, testfs.NSOutside)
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
		if st := stat("/home/dacl"); st.Uid != 0 || st.Gid != shown || st.Mode&0o7777 != 0o2770 {
			t.Fatalf("CONTROL: /home/dacl is %d:%d %04o here", st.Uid, st.Gid, st.Mode&0o7777)
		}
		allRefused(apply(root, "/home/dacl"), "in the namespace, with a default ACL on a home whose group is outside the map")
	}
	// CONTROL: the exception is for root's own files as the caller. Root's
	// plain policy, which judges its system half and every program it trusts,
	// refuses the same home, and so does a program looked up below it under
	// either policy.
	one := Step{Op: WriteFile, Dest: "/home/agent/.plain", Content: &conf, Owner: own, Mode: "0644", Reason: "root's plain policy"}
	allRefused(applyAs(trust.Root(), root, "/home/agent", one), "in the namespace, under root's plain policy")
	if _, err := os.Lstat(root + "/home/agent/.plain"); err == nil {
		t.Fatal("CONTROL: root's plain policy wrote in the home")
	}
	res, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	for name, pol := range map[string]trust.Policy{"root's plain policy": trust.Root(), "root as the caller": trust.RootCaller()} {
		if h, err := res.OpenExec("/home/agent/bin/tool", pol); err == nil {
			h.Close()
			t.Errorf("CONTROL: %s trusts a program below the home (OpenExec)", name)
		} else if !strings.Contains(err.Error(), "writable by group") {
			t.Errorf("CONTROL: %s, OpenExec: %v; want writable by group", name, err)
		}
		if p, err := res.ResolveExec("/home/agent/bin/tool", pol); err == nil {
			t.Errorf("CONTROL: %s trusts a program below the home (ResolveExec): %s", name, p)
		}
	}
	// The same file is root's to read as its own, and still not to run.
	h, err := res.OpenFile("/home/agent/bin/tool", trust.RootCaller())
	if err != nil {
		t.Fatalf("root as the caller cannot read its own file below the home: %v", err)
	}
	if err := h.CheckExec(); err == nil {
		t.Error("CONTROL: a handle looked up with the exception passes as a program")
	}
	h.Close()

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

// Review 1 of v3/env-fixes, EF1-1 and EF1-2. The exception holds only for a
// process that itself has no group reading as the overflow id.
//
//   - A process keeps the groups it held when it entered the namespace, and the
//     kernel grants it their access: where the namespace was made without
//     dropping groups, the home's "outside" group is one every process has.
//   - A process that is in the namespace's own group 65534 would be granted
//     the chown that asks the kernel about the home, and the home's group would
//     change to that group, for good: root there has no number for the old one.
//
// The parent builds the accepted shape each time (the CONTROL shows it is
// accepted when the process has neither), runs the child with the groups under
// test, and then looks at the home's group itself: the child cannot tell the
// two groups apart.
func TestOutsideGroupIsRefusedToAProcessThatHoldsOne(t *testing.T) {
	testfs.RequireRoot(t)
	conf := "enableScripts: false\n"
	if root := os.Getenv("SCH_USERNS_TREE"); root != "" {
		// The child, as root of the namespace.
		r, err := trust.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		ex := &Executor{Resolver: r, Policy: trust.RootCaller(), UID: 0, GID: 0, Home: "/home/agent"}
		rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{{Op: WriteFile, Dest: "/home/agent/.yarnrc.yml", Content: &conf,
			Owner: &Owner{UID: 0, GID: 0}, Mode: "0644", Reason: "a new file in the home"}}})
		groups, err := syscall.Getgroups()
		if err != nil || len(rs) != 1 {
			t.Fatal(err, rs)
		}
		fmt.Printf("OUTCOME=%s gid=%d groups=%v detail=%q\n", rs[0].Outcome, os.Getgid(), groups, rs[0].Detail)
		return
	}
	const r0 = testfs.NSRoot
	for _, c := range []struct {
		name    string
		cred    testfs.NSCred
		creds   string // what the child must report of itself
		refused bool
	}{
		{"CONTROL: gid 0 and no other group", testfs.NSCred{}, "gid=0 groups=[]", false},
		{"it kept a group from outside the map", testfs.NSCred{Kept: []int{testfs.NSOutside}}, "gid=0 groups=[65534]", true},
		{"it is in the namespace's own group 65534", testfs.NSCred{Groups: []uint32{65534}}, "gid=0 groups=[65534]", true},
		{"its gid is the namespace's own 65534", testfs.NSCred{GID: 65534}, "gid=65534 groups=[]", true},
	} {
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, r0, r0); err != nil {
			t.Fatal(err)
		}
		tr.Dir("/home", r0, r0, 0o755)
		tr.Dir("/home/agent", r0, testfs.NSOutside, 0o2770)
		out, err := testfs.RunInUserNamespaceAs(t, "TestOutsideGroupIsRefusedToAProcessThatHoldsOne", c.cred, "SCH_USERNS_TREE="+tr.Root)
		if err != nil || !strings.Contains(out, "OUTCOME=") {
			t.Fatalf("%s: as root of a user namespace: %v\n%s", c.name, err, out)
		}
		line := out[strings.Index(out, "OUTCOME="):]
		line = line[:strings.IndexByte(line, '\n')]
		if !strings.Contains(line, c.creds) {
			t.Fatalf("%s: not the process under test: %s", c.name, line)
		}
		_, statErr := os.Lstat(tr.Root + "/home/agent/.yarnrc.yml")
		if c.refused {
			if !strings.HasPrefix(line, "OUTCOME="+report.Refused+" ") || !strings.Contains(line, "writable by group") {
				t.Errorf("%s: %s; want refused, writable by group", c.name, line)
			}
			if statErr == nil {
				t.Errorf("%s: a file was written in the home", c.name)
			}
		} else if !strings.HasPrefix(line, "OUTCOME="+string(safefs.Created)+" ") || statErr != nil {
			t.Errorf("%s: %s (%v); want created", c.name, line, statErr)
		}
		var st syscall.Stat_t
		if err := syscall.Stat(tr.Root+"/home/agent", &st); err != nil || st.Uid != r0 || st.Gid != testfs.NSOutside || st.Mode&0o7777 != 0o2770 {
			t.Errorf("%s: after the run the home is %d:%d %04o (%v); want %d:%d 2770: asking the kernel changed it",
				c.name, st.Uid, st.Gid, st.Mode&0o7777, err, r0, testfs.NSOutside)
		}
	}
}

// The caller's half keeps the group of an npmrc it merges, by its number.
// For a group outside the id map of the caller's user namespace that number
// is the overflow id, and handing it back to the kernel sets the namespace's
// own group of that number (review 2 of v3/env-fixes, EF2-3: a home
// root:<outside> 0770 that is not setgid, .npmrc root:<outside> 0640, and
// after the merge the file was the namespace's 65534's). The merged file gets
// the group a new file gets instead: this process's, or, in a setgid
// directory, the one the kernel hands it.
func TestCallerMergeHandsBackNoGroupFromOutsideTheIDMap(t *testing.T) {
	testfs.RequireRoot(t)
	const name = "TestCallerMergeHandsBackNoGroupFromOutsideTheIDMap"
	settings := "; Managed by ansible-supply-chain-security\nignore-scripts=true\n"
	homes := []string{"/home/plain", "/home/setgid", "/home/inside"}
	root := os.Getenv("SCH_USERNS_TREE")
	if root == "" {
		const r0 = testfs.NSRoot
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, r0, r0); err != nil {
			t.Fatal(err)
		}
		tr.Dir("/home", r0, r0, 0o755)
		line := "registry=https://registry.npmjs.org/\n"
		tr.Dir("/home/plain", r0, testfs.NSOutside, 0o770)
		tr.File("/home/plain/.npmrc", line, r0, testfs.NSOutside, 0o640)
		tr.Dir("/home/setgid", r0, testfs.NSOutside, 0o2770)
		tr.File("/home/setgid/.npmrc", line, r0, testfs.NSOutside, 0o660)
		// CONTROL: a group that has a number in the namespace stays.
		tr.Dir("/home/inside", r0, r0, 0o700)
		tr.File("/home/inside/.npmrc", line, r0, r0+42, 0o640)
		out, err := testfs.RunInUserNamespace(t, name, "SCH_USERNS_TREE="+tr.Root)
		if err != nil || !strings.Contains(out, "--- PASS: "+name) {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		for _, c := range []struct {
			home string
			gid  int
			why  string
		}{
			{"/home/plain", r0, "this process's group, as for a new file"},
			{"/home/setgid", testfs.NSOutside, "the group the setgid directory hands on"},
			{"/home/inside", r0 + 42, "CONTROL: a group that has a number stays"},
		} {
			var st syscall.Stat_t
			if err := syscall.Stat(tr.Root+c.home+"/.npmrc", &st); err != nil || int(st.Uid) != r0 || int(st.Gid) != c.gid || st.Mode&0o7777 != 0o600 {
				t.Errorf("%s/.npmrc is %d:%d %04o (%v); want %d:%d 0600 (%s)", c.home, st.Uid, st.Gid, st.Mode&0o7777, err, r0, c.gid, c.why)
			}
			if int(st.Gid) == testfs.NSNobody {
				t.Errorf("%s/.npmrc was given the namespace's own group 65534", c.home)
			}
			if b, _ := tr.Read(c.home + "/.npmrc"); !strings.Contains(b, "ignore-scripts=true\n") || !strings.Contains(b, line) {
				t.Errorf("%s/.npmrc after the merge:\n%s", c.home, b)
			}
		}
		return
	}

	// The child, root of the namespace.
	if canKeepGroup(65534) {
		t.Error("the overflow id counts as a group this process may give")
	}
	if !canKeepGroup(42) {
		t.Error("CONTROL: root may not give group 42, which has a number here")
	}
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for run := 1; run <= 2; run++ {
		for _, home := range homes {
			ex := &Executor{Resolver: r, Policy: trust.RootCaller(), UID: 0, GID: 0, Home: home}
			rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{{Op: MergeNpmrc, Dest: home + "/.npmrc", Content: &settings,
				Owner: &Owner{UID: 0, GID: 0}, Mode: "0600", Reason: "an existing file"}}})
			switch {
			case len(rs) != 1 || rs[0].Outcome == report.Refused:
				t.Errorf("run %d %s: %+v", run, home, rs)
			case run == 2 && rs[0].Outcome != string(safefs.Unchanged):
				t.Errorf("run 2 %s: %s %q; want unchanged", home, rs[0].Outcome, rs[0].Detail)
			}
		}
	}
}

// The caller's half again, for a caller who is not root (review 1 of
// v3/kept-group-userns, KG1-1). Root may give a file any group; this caller
// only a group it is in, and one who is in the namespace's own group 65534
// is allowed to hand that number back. Two callers of uid 1000 in the
// namespace: one has that group as a supplementary group, the other as its
// gid. Each merges, with a step mode of 0644, an npmrc 0640 of a group
// outside the id map, one of the namespace's own 65534, and one of a group
// it is in that has a number (the CONTROL). The parent asks the kernel per
// account who can read each file, before and after.
func TestUnprivilegedCallerMergeHandsBackNoGroupFromOutsideTheIDMap(t *testing.T) {
	testfs.RequireRoot(t)
	const name = "TestUnprivilegedCallerMergeHandsBackNoGroupFromOutsideTheIDMap"
	const tok = "KEPT_GROUP_USER_TOKEN"
	callers := []struct {
		home    string
		gid     int
		groups  []uint32
		ownStep bool // step Owner carries caller's own gid (cmd/sch's shape; KG1-9)
	}{
		{"/home/sup", 1000, []uint32{2000, 65534}, false},
		{"/home/own", 65534, []uint32{1000, 2000}, false},
		{"/home/ownstep", 65534, []uint32{1000, 2000}, true},
	}
	files := []string{"out.npmrc", "nog.npmrc", "in.npmrc"}
	root := os.Getenv("SCH_USERNS_TREE")
	if root == "" {
		const r0 = testfs.NSRoot
		gid := map[string]int{"out.npmrc": testfs.NSOutside, "nog.npmrc": testfs.NSNobody, "in.npmrc": r0 + 2000}
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, r0, r0); err != nil {
			t.Fatal(err)
		}
		tr.Dir("/home", r0, r0, 0o755)
		tr.Dir("/lists", r0, r0, 0o755)
		var paths []string
		for _, c := range callers {
			tr.Dir(c.home, r0+u, r0+testfs.UserGID, 0o755)
			list := ""
			for _, f := range files {
				tr.File(c.home+"/"+f, fmt.Sprintf("//corp.example/:_authToken=%s%d\n", tok, len(paths)), r0+u, gid[f], 0o640)
				paths = append(paths, tr.Path(c.home+"/"+f))
				list += c.home + "/" + f + ":0644\n"
			}
			tr.File("/lists/"+strings.TrimPrefix(c.home, "/home/"), list, r0, r0, 0o644)
		}
		// One answer per file, in the order sup/{out,nog,in}, own/{out,nog,in},
		// ownstep/{out,nog,in}.
		accts := []testfs.Account{
			{Name: "in the namespace's group 65534", UID: r0 + 2001, GID: r0 + 2001, Groups: []uint32{testfs.NSNobody}},
			{Name: "in the namespace's group 2000", UID: r0 + 2002, GID: r0 + 2002, Groups: []uint32{r0 + 2000}},
			{Name: "in the namespace's group 1000", UID: r0 + 2003, GID: r0 + 2003, Groups: []uint32{r0 + 1000}},
			{Name: "in no group", UID: r0 + 2004, GID: r0 + 2004, Groups: []uint32{}},
			{Name: "in the outside group", UID: r0 + 2005, GID: r0 + 2005, Groups: []uint32{testfs.NSOutside}},
		}
		wantBefore := map[string]string{
			"in the namespace's group 65534": "010010010",
			"in the namespace's group 2000":  "001001001",
			"in the namespace's group 1000":  "000000000",
			"in no group":                    "000000000",
			"in the outside group":           "100100100",
		}
		// After: the group that has a number still reads its files (the
		// CONTROL), and nobody else reads any.
		wantAfter := map[string]string{
			"in the namespace's group 65534": "000000000",
			"in the namespace's group 2000":  "001001001",
			"in the namespace's group 1000":  "000000000",
			"in no group":                    "000000000",
			"in the outside group":           "000000000",
		}
		before := testfs.Readers(t, "TestReadersChild", accts, paths)
		for who, want := range wantBefore {
			if before[who] != want {
				t.Fatalf("CONTROL: before the merge an account %s reads %s; want %s", who, before[who], want)
			}
		}
		out, err := testfs.RunInUserNamespace(t, name, "SCH_USERNS_TREE="+tr.Root)
		if err != nil || !strings.Contains(out, "--- PASS: "+name) {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		after := testfs.Readers(t, "TestReadersChild", accts, paths)
		for who, want := range wantAfter {
			if after[who] != want {
				t.Errorf("after the merge an account %s reads %s; want %s (before: %s)", who, after[who], want, before[who])
			}
		}
		for i, p := range paths {
			var st syscall.Stat_t
			if err := syscall.Stat(p, &st); err != nil {
				t.Fatal(err)
			}
			rel := strings.TrimPrefix(p, tr.Root)
			isOwnStep := strings.HasPrefix(rel, "/home/ownstep/")
			wantGID, wantMode := r0+testfs.UserGID, uint32(0o600)
			if isOwnStep {
				wantGID = testfs.NSNobody // caller's own primary gid; bits narrowed to 0600
			}
			if strings.HasSuffix(p, "/in.npmrc") {
				wantGID, wantMode = r0+2000, 0o640 // CONTROL: its group and its bits stay
			}
			if int(st.Uid) != r0+u || int(st.Gid) != wantGID || st.Mode&0o7777 != wantMode {
				t.Errorf("%s is %d:%d %04o; want %d:%d %04o", rel, st.Uid, st.Gid, st.Mode&0o7777, r0+u, wantGID, wantMode)
			}
			if !isOwnStep && int(st.Gid) == testfs.NSNobody {
				t.Errorf("%s has the namespace's own group 65534", rel)
			}
			if b, _ := tr.Read(rel); !strings.Contains(b, fmt.Sprintf("%s%d\n", tok, i)) || !strings.Contains(b, "ignore-scripts=true\n") {
				t.Errorf("%s after the merge:\n%s", rel, b)
			}
		}
		return
	}

	// Root of the namespace starts each caller as uid 1000.
	for run := 1; run <= 2; run++ {
		for _, c := range callers {
			childArgs := []string{root, root + "/lists/" + strings.TrimPrefix(c.home, "/home/")}
			if c.ownStep {
				childArgs = append(childArgs, "own")
			}
			out, _ := testfs.RunAsGroups(t, u, c.gid, c.groups, "TestHelperMergeList", childArgs...)
			i := strings.Index(out, "RESULTS ")
			if i < 0 {
				t.Fatalf("run %d %s: the merge child: %s", run, c.home, out)
			}
			line, _, _ := strings.Cut(out[i+len("RESULTS "):], "\n")
			var rs []report.Result
			if err := json.Unmarshal([]byte(line), &rs); err != nil || len(rs) != len(files) {
				t.Fatalf("run %d %s: %v, %d results for %d files", run, c.home, err, len(rs), len(files))
			}
			for k, r := range rs {
				switch {
				case r.Outcome == report.Refused:
					t.Errorf("run %d %s/%s: refused: %s", run, c.home, files[k], r.Detail)
				case run == 2 && r.Outcome != string(safefs.Unchanged):
					t.Errorf("run 2 %s/%s: %s %q; want unchanged", c.home, files[k], r.Outcome, r.Detail)
				}
				if strings.Contains(r.Detail, tok) {
					t.Errorf("%s/%s: the secret is in the detail", c.home, files[k])
				}
			}
		}
	}
}

// Composer's config.json of root as the caller, in a home whose group is
// outside the id map, with the modes a tool leaves there. Such a file must not
// stop the whole apply: it is narrowed like every other one.
func TestRootComposerWithGroupOutsideTheIDMap(t *testing.T) {
	testfs.RequireRoot(t)
	const old = "{\"config\":{\"lock\":true}}\n"
	// want 0: refused. The outside group keeps only what others had too.
	files := map[string]struct {
		mode, want uint32
		gid        int
	}{"open": {0o644, 0o644, testfs.NSOutside}, "private": {0o600, 0o600, testfs.NSOutside},
		"group": {0o640, 0o600, testfs.NSOutside}, "others": {0o604, 0o600, testfs.NSOutside}, "readonly": {0o440, 0o400, testfs.NSOutside},
		"program": {0o755, 0, testfs.NSOutside},
		// Root may open this one through its group. It would end as 0000.
		"grouponly": {0o040, 0, testfs.NSNobody}}
	root := os.Getenv("SCH_USERNS_TREE")
	if root == "" {
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, testfs.NSRoot, testfs.NSRoot); err != nil {
			t.Fatal(err)
		}
		tr.Dir("/home", testfs.NSRoot, testfs.NSRoot, 0o755)
		for name, f := range files {
			tr.Dir("/home/"+name, testfs.NSRoot, testfs.NSOutside, 0o2770)
			tr.File("/home/"+name+"/config.json", old, testfs.NSRoot, f.gid, f.mode)
		}
		out, err := testfs.RunInUserNamespace(t, "TestRootComposerWithGroupOutsideTheIDMap", "SCH_USERNS_TREE="+tr.Root)
		if err != nil || !strings.Contains(out, "--- PASS: TestRootComposerWithGroupOutsideTheIDMap") {
			t.Fatalf("as root of a user namespace: %v\n%s", err, out)
		}
		return
	}
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	want := "{\"config\":{\"secure-http\":true}}\n"
	for name, f := range files {
		p := "/home/" + name + "/config.json"
		ex := &Executor{Resolver: r, Policy: trust.RootCaller(), UID: 0, GID: 0, Home: "/home/" + name, AcceptForeign: true}
		got := ex.Apply(&Plan{Schema: Schema, Steps: []Step{{Op: WriteFile, Dest: p, Content: &want, Owner: &Owner{UID: 0, GID: 0}, Mode: "0644", SelfCheck: "composer", Reason: "Composer"}}})[0]
		var st syscall.Stat_t
		if err := syscall.Stat(root+p, &st); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(root + p)
		if f.want == 0 {
			if got.Outcome != report.Refused || !strings.Contains(got.Detail, "original mode or group") || string(data) != old {
				t.Errorf("%s %04o: %s %q", name, f.mode, got.Outcome, got.Detail)
			}
			continue
		}
		if got.Outcome == report.Refused || string(data) != want {
			t.Errorf("%s %04o: %s %q", name, f.mode, got.Outcome, got.Detail)
		}
		if st.Uid != 0 || st.Mode&0o777 != f.want {
			t.Errorf("%s: now uid %d mode %04o, want 0 and %04o", name, st.Uid, st.Mode&0o777, f.want)
		}
	}
}
