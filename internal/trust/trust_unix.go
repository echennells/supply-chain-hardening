//go:build linux || darwin

package trust

import (
	"fmt"
	"strconv"
)

// What trust_windows.go says differently.

const addOnlyOnWay = false

const linksHaveRights = false

const systemName = "root"

func accountName(uid int) string { return "uid " + strconv.Itoa(uid) }

func ownerNote(kind string, owner int64, mode uint32) string {
	return fmt.Sprintf("%s, owner uid %d, mode %04o", kind, owner, mode&0o7777)
}

func displayed(s string) string { return s }

func quoteDisplayed(s string) (string, bool) { return "", false }

func trueName(fd int, name string) string { return name }

func executable(path string, info Info) bool { return info.Mode&0o111 != 0 }
