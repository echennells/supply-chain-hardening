//go:build linux || darwin

package trust

import "encoding/binary"

// The ACL rights that let someone change a file or a directory's entries
// (sys/kauth.h): write/add_file, delete, append/add_subdirectory,
// delete_child, write attributes, write extended attributes, write security,
// take ownership, and the generic all and write rights.
const (
	aceKindMask    = 0xf
	acePermit      = 1
	aclFilesecMag  = 0x012cc16d
	aclNoACL       = 0xffffffff
	aceWriteRights = 1<<2 | 1<<4 | 1<<5 | 1<<6 | 1<<8 | 1<<10 | 1<<12 | 1<<13 | 1<<21 | 1<<23
)

// aclEntries parses a kauth_filesec's header (big-endian on disk; either
// order is accepted): how many entries it has. ok is false when it cannot be
// parsed.
func aclEntries(b []byte) (n int, ok bool) {
	const head = 4 + 16 + 16 + 4 + 4
	if len(b) < head {
		return 0, false
	}
	var order binary.ByteOrder = binary.BigEndian
	if order.Uint32(b) != aclFilesecMag {
		order = binary.LittleEndian
		if order.Uint32(b) != aclFilesecMag {
			return 0, false
		}
	}
	count := order.Uint32(b[36:])
	if count == aclNoACL {
		return 0, true
	}
	if count > 1024 || len(b) < head+int(count)*(16+4+4) {
		return 0, false
	}
	return int(count), true
}

// aclPermitsWrite parses a kauth_filesec (big-endian on disk; either order is
// accepted) and reports whether any entry permits a write right. ok is false
// when it cannot be parsed.
func aclPermitsWrite(b []byte) (permits, ok bool) {
	const head = 4 + 16 + 16 + 4 + 4 // magic, owner guid, group guid, entry count, flags
	if len(b) < head {
		return false, false
	}
	var order binary.ByteOrder = binary.BigEndian
	if order.Uint32(b) != aclFilesecMag {
		order = binary.LittleEndian
		if order.Uint32(b) != aclFilesecMag {
			return false, false
		}
	}
	count := order.Uint32(b[36:])
	if count == aclNoACL {
		return false, true
	}
	const ace = 16 + 4 + 4 // applicable guid, flags, rights
	if count > 1024 || len(b) < head+int(count)*ace {
		return false, false
	}
	for i := 0; i < int(count); i++ {
		e := b[head+i*ace:]
		flags, rights := order.Uint32(e[16:]), order.Uint32(e[20:])
		if flags&aceKindMask == acePermit && rights&aceWriteRights != 0 {
			return true, true
		}
	}
	return false, true
}
