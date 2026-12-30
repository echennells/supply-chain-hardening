//go:build linux || darwin

package trust

import (
	"fmt"
	"strconv"
)

// What trust_windows.go says differently.

const addOnlyOnWay = false

// ownWay: the kernel goes on from the folder where a link lies.
const ownWay = false

type route struct {
	base   frame
	atRoot bool
}

func (*route) arrived([]frame, int) {}

func (*route) follow(_ *Resolver, stack []frame, _, _ string, _ Info, rest []string) ([]frame, []string, error) {
	return stack, rest, nil
}

func inProgramsFolder(string) bool { return false }

func tooLong(name string) bool { return len(name) > 255 }

const systemName = "root"

func accountName(uid int) string { return "uid " + strconv.Itoa(uid) }

func ownerNote(_, kind string, owner int64, mode uint32) string {
	return fmt.Sprintf("%s, owner uid %d, mode %04o", kind, owner, mode&0o7777)
}

func displayed(s string) string { return s }

func quoteDisplayed(s string) (string, bool) { return "", false }

func trueName(fd int, name string) string { return name }

func executable(path string, info Info) bool { return info.Mode&0o111 != 0 }
