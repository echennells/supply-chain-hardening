//go:build linux

package trust

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// hatchMaps is a namespace whose maps leave the overflow id out: ids 0 to
// 65533 inside, as a map "0 1 65534" gives (the shape decision 44 can
// confirm). podmanMaps is rootless podman's default, which maps 65534.
const (
	hatchMap  = "         0          1      65534\n"
	podmanMap = "         0       1000          1\n         1     100000      65536\n"
)

// decision44InPlace sets every hook so that every part of decision 44's test
// holds for an owner and a group that read as 65534.
func decision44InPlace(t *testing.T) {
	t.Helper()
	uidMapText = func() (string, error) { return hatchMap, nil }
	gidMapText = func() (string, error) { return hatchMap, nil }
	overflowUID = func() (uint32, error) { return 65534, nil }
	overflowGID = func() (uint32, error) { return 65534, nil }
	ownIDs = func() ([]int, []int, error) { return []int{0, 0, 0}, []int{0, 0, 0}, nil }
	dirHasACL = func(int) (bool, error) { return false, nil }
	fileHasACL = func(int) (bool, error) { return false, nil }
	dirRemoteFS = func(int) (bool, error) { return false, nil }
	onIdmappedMount = func(int) (bool, error) { return false, nil }
}

func saveDecision44Hooks(t *testing.T) {
	t.Helper()
	saveIDMapHooks(t)
	u, g, ou, own, acl, idm := uidMapText, gidMapText, overflowUID, ownIDs, fileHasACL, onIdmappedMount
	t.Cleanup(func() {
		uidMapText, gidMapText, overflowUID, ownIDs, fileHasACL, onIdmappedMount = u, g, ou, own, acl, idm
	})
}

// Decision 44: an owner that reads as the overflow id counts as root's, and a
// group that does may write, only for a tool (RootTool), and only when every
// part of the test holds. With all of them the tool is accepted (the
// CONTROL); each case takes one part away, and every case must refuse,
// saying what sch could not establish (Unconfirmed), and naming nobody as
// able to change it (ChangedBy "", review AVM2-3). No hook writes: there is
// no fchownat to count (reviews AVM2-1, AVM2-2).
func TestDecision44NeedsEveryPart(t *testing.T) {
	saveDecision44Hooks(t)
	tool := Info{Mode: unix.S_IFREG | 0o755, UID: 65534, GID: 0}
	gw := Info{Mode: unix.S_IFDIR | 0o775, UID: 0, GID: 65534}
	both := Info{Mode: unix.S_IFDIR | 0o775, UID: 65534, GID: 65534}
	decision44InPlace(t)
	for _, in := range []Info{tool, gw, both, {Mode: unix.S_IFREG | 0o755, UID: 65534, GID: 65534}} {
		if err := rootToolJudge(-1, "/opt/img/bin/npm", in); err != nil {
			t.Fatalf("CONTROL: with every part in place %+v must pass: %v", in, err)
		}
	}
	if ok, why := outsideIDMap(-1, Info{Mode: unix.S_IFLNK | 0o777, UID: 65534, GID: 65534}, true, "uid", 65534); !ok {
		t.Fatalf("CONTROL: a link owned outside the map, group outside too, must pass: %s", why)
	}
	if err := RootTool().Judge("/opt/img/bin/npm", tool); err == nil {
		t.Fatal("CONTROL: Judge alone accepts an owner that is not root")
	}
	boom := errors.New("cannot be read")
	cases := []struct {
		name string
		info Info
		take func()
		why  string // "" : a plain refusal, nothing to add
	}{
		{"an owner with a number of its own", Info{Mode: unix.S_IFREG | 0o755, UID: 1000, GID: 0}, func() {}, ""},
		{"a group with a number of its own, writable", Info{Mode: unix.S_IFDIR | 0o775, UID: 0, GID: 100}, func() {}, ""},
		{"writable by others", Info{Mode: unix.S_IFREG | 0o757, UID: 65534, GID: 0}, func() {}, ""},
		{"owner outside but writable by others", Info{Mode: unix.S_IFDIR | 0o777, UID: 65534, GID: 65534}, func() {}, ""},
		{"owner outside, group mapped and writable", Info{Mode: unix.S_IFREG | 0o775, UID: 65534, GID: 0}, func() {}, ""},
		{"the initial namespace (65534 is an account)", tool, func() { uidMapText = func() (string, error) { return "0 0 4294967295\n", nil } }, ""},
		{"the uid map gives 65534 a number (podman's default)", tool, func() { uidMapText = func() (string, error) { return podmanMap, nil } }, "also gives 65534 a number of its own"},
		{"the gid map gives 65534 a number", gw, func() { gidMapText = func() (string, error) { return podmanMap, nil } }, "namespace's own gid 65534"},
		{"the overflow uid set inside the map", Info{Mode: unix.S_IFREG | 0o755, UID: 1000, GID: 0}, func() { overflowUID = func() (uint32, error) { return 1000, nil } }, "also gives 1000 a number of its own"},
		{"the overflow gid set inside the map", Info{Mode: unix.S_IFDIR | 0o775, UID: 0, GID: 100}, func() { overflowGID = func() (uint32, error) { return 100, nil } }, "also gives 100 a number of its own"},
		{"the uid map cannot be read", tool, func() { uidMapText = func() (string, error) { return "", boom } }, "cannot read this process's uid map"},
		{"the uid map is odd", tool, func() { uidMapText = func() (string, error) { return "0 1\n", nil } }, "cannot read this process's uid map"},
		{"the gid map cannot be read", gw, func() { gidMapText = func() (string, error) { return "", boom } }, "cannot read this process's gid map"},
		{"the overflow uid cannot be read", tool, func() { overflowUID = func() (uint32, error) { return 0, boom } }, "cannot read the kernel's overflow uid"},
		{"the overflow gid cannot be read", gw, func() { overflowGID = func() (uint32, error) { return 0, boom } }, "cannot read the kernel's overflow gid"},
		{"the overflow uid cannot be read, an owner other than 65534", Info{Mode: unix.S_IFREG | 0o755, UID: 1000, GID: 0}, func() { overflowUID = func() (uint32, error) { return 0, boom } }, ""},
		{"this process's own uid reads as the overflow id", tool, func() { ownIDs = func() ([]int, []int, error) { return []int{0, 65534, 0}, []int{0}, nil } }, "own uids reads as that id"},
		{"one of this process's groups reads as the overflow id", gw, func() { ownIDs = func() ([]int, []int, error) { return []int{0}, []int{0, 65534}, nil } }, "own gids reads as that id"},
		{"this process's own uid is not in the map it read", tool, func() { ownIDs = func() ([]int, []int, error) { return []int{70000}, []int{0}, nil } }, "not this process's own"},
		{"this process's ids cannot be read", tool, func() { ownIDs = func() ([]int, []int, error) { return nil, nil, boom } }, "cannot read its own ids"},
		{"setuid", Info{Mode: unix.S_IFREG | unix.S_ISUID | 0o755, UID: 65534, GID: 0}, func() {}, "setuid or setgid"},
		{"setgid", Info{Mode: unix.S_IFREG | unix.S_ISGID | 0o755, UID: 65534, GID: 0}, func() {}, "setuid or setgid"},
		{"the file has an ACL", tool, func() { fileHasACL = func(int) (bool, error) { return true, nil } }, "POSIX ACL"},
		{"the file's ACL cannot be read", tool, func() { fileHasACL = func(int) (bool, error) { return false, boom } }, "POSIX ACL"},
		{"the directory has an ACL", gw, func() { dirHasACL = func(int) (bool, error) { return true, nil } }, "POSIX ACL"},
		{"a network or userspace filesystem", tool, func() { dirRemoteFS = func(int) (bool, error) { return true, nil } }, "network or userspace"},
		{"the filesystem cannot be read", tool, func() { dirRemoteFS = func(int) (bool, error) { return false, boom } }, "network or userspace"},
		{"an idmapped mount", tool, func() { onIdmappedMount = func(int) (bool, error) { return true, nil } }, "idmapped mount"},
		{"the mount cannot be placed", gw, func() { onIdmappedMount = func(int) (bool, error) { return false, boom } }, "cannot tell whether it is on an idmapped mount"},
	}
	for _, c := range cases {
		decision44InPlace(t)
		c.take()
		err := rootToolJudge(-1, "/x", c.info)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		te := err.(*Error)
		if !strings.Contains(te.Unconfirmed, c.why) || (c.why == "") != (te.Unconfirmed == "") {
			t.Errorf("%s: Unconfirmed = %q; want it to say %q", c.name, te.Unconfirmed, c.why)
		}
		if c.why != "" && te.ChangedBy() != "" {
			t.Errorf("%s: names someone who can change it (%q) where sch could not establish who can", c.name, te.ChangedBy())
		}
		if c.why == "" && te.ChangedBy() == "" {
			t.Errorf("%s: a plain refusal names nobody: %v", c.name, err)
		}
	}
	// A link: only its owner counts; an ACL or a mode is not asked.
	decision44InPlace(t)
	fileHasACL = func(int) (bool, error) { return true, nil }
	if ok, why := outsideIDMap(-1, Info{Mode: unix.S_IFLNK | 0o777, UID: 65534, GID: 0}, true, "uid", 65534); !ok {
		t.Errorf("CONTROL: a link owned outside the map was refused: %s", why)
	}
	decision44InPlace(t)
	uidMapText = func() (string, error) { return podmanMap, nil }
	if ok, _ := outsideIDMap(-1, Info{Mode: unix.S_IFLNK | 0o777, UID: 65534, GID: 0}, true, "uid", 65534); ok {
		t.Errorf("a link owned by 65534 where the map gives 65534 a number was accepted")
	}
}

// The other policies never take decision 44's exceptions: statJudge calls
// rootToolJudge for RootTool only.
func TestDecision44IsRootToolOnly(t *testing.T) {
	saveDecision44Hooks(t)
	decision44InPlace(t)
	tool := Info{Mode: unix.S_IFREG | 0o755, UID: 65534, GID: 0}
	for name, p := range map[string]Policy{"Root": Root(), "RootCaller": RootCaller(), "RootCallerReadOnly": RootCallerReadOnly(), "User(1000)": User(1000)} {
		if p.ownerOutside {
			t.Errorf("%s takes decision 44", name)
		}
		if p.Judge("/x", tool) == nil {
			t.Errorf("%s accepts a 65534 owner", name)
		}
	}
	if !RootTool().ownerOutside || RootTool().ReadOnly() {
		t.Errorf("RootTool must take decision 44, the same in every command")
	}
}

// parseIDMap reads only what the kernel writes; anything else is no map.
func TestParseIDMap(t *testing.T) {
	good := map[string][]idRange{
		hatchMap:                             {{0, 1, 65534}},
		podmanMap:                            {{0, 1000, 1}, {1, 100000, 65536}},
		"0 0 4294967295\n":                   {{0, 0, 4294967295}},
		"         0     131072      65536\n": {{0, 131072, 65536}},
	}
	for text, want := range good {
		m, err := parseIDMap(text)
		if err != nil || len(m) != len(want) {
			t.Errorf("%q: %v %v", text, m, err)
			continue
		}
		for i := range m {
			if m[i] != want[i] {
				t.Errorf("%q: line %d %v; want %v", text, i, m[i], want[i])
			}
		}
	}
	for _, bad := range []string{"", "\n", "0 1 65534", "0 1\n", "0 1 65534 7\n", "0 x 1\n", "-1 0 1\n", "+0 1 1\n",
		"0 1 0\n", "4294967295 0 2\n", "0 4294967295 2\n", "0 1 4294967296\n", "0 1 1\n\n", strings.Repeat("0 1 1\n", 341)} {
		if m, err := parseIDMap(bad); err == nil {
			t.Errorf("%q read as %v", bad, m)
		}
	}
	m, _ := parseIDMap(podmanMap)
	for id, want := range map[uint64]bool{0: true, 1: true, 65534: true, 65536: true, 65537: false, 70000: false} {
		if idMapHas(m, id) != want {
			t.Errorf("podman map has %d: want %v", id, want)
		}
	}
	m, _ = parseIDMap(hatchMap)
	if idMapHas(m, 65534) || !idMapHas(m, 65533) || idMapIdentity(m) {
		t.Errorf("hatch map: 65534 must be left out, 65533 in")
	}
	m, _ = parseIDMap("0 0 4294967295\n")
	if !idMapIdentity(m) || !idMapHas(m, 65534) {
		t.Errorf("the identity map")
	}
}

// AVM2-6: a "writable by group" refusal whose group bits are an ACL's mask
// names the ACL's entries, not the group's members.
func TestChangedByNamesTheACL(t *testing.T) {
	e := refuse("/x", "writable by group", Info{Mode: unix.S_IFREG | 0o775, UID: 0, GID: 100})
	if got := e.ChangedBy(); got != "every member of its group, gid 100" {
		t.Errorf("no ACL: %q", got)
	}
	e.ACL = true
	if got := e.ChangedBy(); !strings.Contains(got, "its ACL names") || strings.Contains(got, "every member") {
		t.Errorf("ACL: %q", got)
	}
	e = withWhy(refuse("/x", "not owned by root", Info{Mode: unix.S_IFREG | 0o755, UID: 65534}), "cannot tell")
	if e.ChangedBy() != "" || e.Unconfirmed != "cannot tell" || !strings.Contains(e.Error(), "cannot tell") {
		t.Errorf("an unconfirmed owner: %q %q %q", e.ChangedBy(), e.Unconfirmed, e.Error())
	}
}
