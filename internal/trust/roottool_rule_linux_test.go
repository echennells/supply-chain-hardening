//go:build linux

package trust

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Decision 56: RootTool is Root() and one refusal more, the same in every
// command. An owner or a group that reads as the overflow id is not root's
// (decision 44's exception is gone); the other policies are not RootTool.
func TestRootToolTakesNoException(t *testing.T) {
	for _, in := range []Info{
		{Mode: unix.S_IFREG | 0o755, UID: 65534, GID: 0},
		{Mode: unix.S_IFDIR | 0o775, UID: 0, GID: 65534},
		{Mode: unix.S_IFDIR | 0o755, UID: 65534, GID: 65534},
		{Mode: unix.S_IFLNK | 0o777, UID: 65534, GID: 65534},
	} {
		if err := RootTool().Judge("/opt/img/bin/npm", in); err == nil {
			t.Errorf("RootTool accepts %+v", in)
		}
	}
	if err := RootTool().Judge("/usr/bin/node", Info{Mode: unix.S_IFREG | 0o755, UID: 0, GID: 0}); err != nil {
		t.Errorf("CONTROL: RootTool refuses root's own tool: %v", err)
	}
	if !RootTool().IsRootTool() || RootTool().ReadOnly() || RootTool().outsideGroup {
		t.Errorf("RootTool: the same in every command, and no decision 17")
	}
	for name, p := range map[string]Policy{"Root": Root(), "RootCaller": RootCaller(), "RootCallerReadOnly": RootCallerReadOnly(), "User(1000)": User(1000)} {
		if p.IsRootTool() {
			t.Errorf("%s is RootTool", name)
		}
	}
}

// The idmapped-mount refusal stays for every component of a tool, root's
// own included; a mount sch cannot place refuses too.
func TestToolMount(t *testing.T) {
	save := onIdmappedMount
	t.Cleanup(func() { onIdmappedMount = save })
	root := Info{Mode: unix.S_IFREG | 0o755, UID: 0, GID: 0}
	onIdmappedMount = func(int) (bool, error) { return false, nil }
	if err := toolMount(-1, "/usr/bin/node", root); err != nil {
		t.Fatalf("CONTROL: %v", err)
	}
	onIdmappedMount = func(int) (bool, error) { return true, nil }
	err := toolMount(-1, "/usr/bin/node", root)
	var te *Error
	if !errors.As(err, &te) || !strings.HasPrefix(te.Reason, "on an idmapped mount") {
		t.Errorf("an idmapped mount: %v", err)
	}
	onIdmappedMount = func(int) (bool, error) { return false, errors.New("no mount id") }
	if err := toolMount(-1, "/usr/bin/node", root); err == nil || !strings.Contains(err.Error(), "cannot tell whether it is on an idmapped mount") {
		t.Errorf("a mount sch cannot place: %v", err)
	}
}

// parseIDMap reads only what the kernel writes; anything else is no map.
// idMapHas answers decision 17's precondition: does the gid map give the
// overflow id a number of its own?
func TestParseIDMap(t *testing.T) {
	const (
		noOverflow = "         0          1      65534\n"
		podman     = "         0       1000          1\n         1     100000      65536\n"
		hatch      = "         0     131072      65536\n"
	)
	good := map[string][]idRange{
		noOverflow:         {{0, 1, 65534}},
		podman:             {{0, 1000, 1}, {1, 100000, 65536}},
		"0 0 4294967295\n": {{0, 0, 4294967295}},
		hatch:              {{0, 131072, 65536}},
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
	for text, want := range map[string]map[uint64]bool{
		podman:     {0: true, 1: true, 65534: true, 65536: true, 65537: false, 70000: false},
		hatch:      {65534: true, 65535: true, 65536: false},
		noOverflow: {65533: true, 65534: false},
	} {
		m, _ := parseIDMap(text)
		for id, w := range want {
			if idMapHas(m, id) != w {
				t.Errorf("%q has %d: want %v", text, id, w)
			}
		}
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
}
