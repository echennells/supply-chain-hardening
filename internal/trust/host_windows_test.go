package trust_test

import "strings"

// The tests name accounts by their number and rights by a mode. Windows has names
// for the first, and access lists that sch gives a mode (sys.permissions).

func said(reason string) string {
	return strings.NewReplacer("by root", "by the system", "neither root", "neither the system", "uid 1000", "you", "uid 65534", "another account", "writable by group", "writable by others").Replace(reason)
}

const addOnlyOnWay = true

const ending = ".exe"

func shown(mode uint32, dir bool, owner int64) uint32 {
	out, reads := uint32(0o600), uint32(0o044)
	if dir {
		out, reads = 0o700, 0o055
	}
	if mode&0o044 != 0 {
		out |= reads
	}
	switch {
	case owner != 0 && owner != u: // another account can change its own
		out |= 0o022 | reads
	case mode&0o022 == 0:
	case dir && mode&0o1000 != 0:
		out |= 0o1002
	default:
		out |= 0o022
	}
	return out
}

func namesOwner(msg string, owner int64, mode uint32) bool {
	who := " of another account"
	switch owner {
	case 0:
		who = " of the system"
	case u:
		who = " of you"
	}
	return strings.Contains(msg, who) && strings.Contains(msg, "which other accounts can change") == (mode&0o022 != 0)
}
