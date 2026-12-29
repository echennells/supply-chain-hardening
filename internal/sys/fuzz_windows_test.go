package sys

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const aVolume = "Volume{0c5b2a40-1f3e-4d5a-9b61-7e2f00112233}"

// A path that sch takes for a full one is the one that Windows' own rules give, has
// no step upwards left in it, and comes back the same.
func FuzzPaths(f *testing.F) {
	for _, p := range []string{`C:\Users\ann`, `c:/x/../../y/.`, `C:\`, `C:`, `C:x`, `\\server\share\x`, `\\?\C:\x`, `\??\C:\x`, `/C/x`, `C:\a\\b/`, `C:\a:b`, `C:\x \. .\y.`, `\\?\` + aVolume, `\\?\` + aVolume + `\a\b`, `\\?\` + aVolume + `\a\..\b/c\\`, "D:\\\xff\\\xed\xa0\x80"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		own := FromNative(p)
		if own != p && strings.HasPrefix(p, `\\?\`) {
			if strings.TrimSuffix(Native(own), `\`) != strings.TrimSuffix(p, `\`) || path.Clean(own) != own || !volume.MatchString(strings.SplitN(own, "/", 3)[1]) {
				t.Errorf("FromNative(%q) = %q, which is %q to Windows", p, own, Native(own))
			}
			return
		}
		full := len(p) > 2 && Drive(p[:1]) && p[1] == ':' && os.IsPathSeparator(p[2])
		if !full {
			if own != p {
				t.Fatalf("FromNative(%q) = %q, which is no full path", p, own)
			}
			return
		}
		want := filepath.Clean(p)
		if want = strings.ToUpper(want[:1]) + want[1:]; Native(own) != want {
			t.Errorf("FromNative(%q) = %q, which is %q to Windows and not %q", p, own, Native(own), want)
		}
		if !strings.HasPrefix(own, "/") || path.Clean(own) != own || strings.Contains(own+"/", "/../") || !Drive(strings.SplitN(own, "/", 3)[1]) {
			t.Errorf("FromNative(%q) = %q is no clean full path", p, own)
		}
		if again := FromNative(Native(own)); again != own {
			t.Errorf("%q comes back as %q", own, again)
		}
	})
}

// What sch prints for a script stays JSON, and says what the text for people says.
func FuzzText(f *testing.F) {
	for _, s := range []string{"in /C/Users/ann/x: no", `"/D/a"`, "/C", "/c/x", "=/C/a,/D/b", `/C/a\/b\`, "a/C/b", "/C/\x00\n/D/x", "/C/ü/\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !utf8.ValidString(s) {
			s = strings.ToValidUTF8(s, "?")
		}
		doc, err := json.Marshal(map[string]string{s: s})
		if err != nil {
			t.Skip()
		}
		var got map[string]string
		if err := json.Unmarshal([]byte(JSONText(string(doc))), &got); err != nil || len(got) != 1 {
			t.Fatalf("%q: %s: %v", s, JSONText(string(doc)), err)
		}
		if string(doc) == `{"`+s+`":"`+s+`"}` && got[Text(s)] != Text(s) {
			t.Errorf("JSON says %q, the text %q", got, Text(s))
		}
		plain := strings.NewReplacer(`\`, "", "/", "", ":", "")
		if plain.Replace(Text(s)) != plain.Replace(s) {
			t.Errorf("Text(%q) = %q changes more than slashes", s, Text(s))
		}
	})
}

// A name that sch takes makes the entry of that name in its folder, and nothing else
// anywhere. One that it refuses makes nothing.
func FuzzNames(f *testing.F) {
	for _, n := range []string{"a", ".npmrc", "..", "a:b", "a.", "a ", " a", `a\b`, "a/b", "NUL", "con.txt", "COM1", "a\x1f", "PROGRA~1", "\xed\xa0\x80", "ü", "a\x00b", "*", strings.Repeat("n", 256)} {
		f.Add(n)
	}
	f.Fuzz(func(t *testing.T, name string) {
		dir := t.TempDir()
		fd, err := Open(FromNative(dir), O_DIRECTORY|O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer Close(fd)
		file, err := Openat(fd, name, O_CREAT|O_EXCL|O_WRONLY, 0o600)
		if err == nil {
			Close(file)
		}
		entries, readErr := os.ReadDir(dir)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if checkName(name) != nil && (err == nil || len(entries) != 0) || err == nil != (len(entries) == 1) {
			t.Fatalf("%q: Openat says %v, checkName %v, and the folder has %v", name, err, checkName(name), entries)
		}
		if err != nil {
			return
		}
		if got := entries[0].Name(); got != name && utf8.ValidString(name) {
			t.Errorf("%q made %q", name, got)
		}
		whole := Native(FromNative(dir) + "/" + name)
		if filepath.Dir(whole) != dir || filepath.Base(whole) != name {
			t.Errorf("%q leads out of its folder: %q", name, whole)
		}
		if err := Renameat(fd, name, fd, "else"); err != nil {
			t.Fatalf("%q cannot be renamed: %v", name, err)
		}
		if err := RenameNoReplace(fd, "else", fd, name); err != nil {
			t.Fatalf("%q cannot be the new name: %v", name, err)
		}
		if err := Unlinkat(fd, name, 0); err != nil {
			t.Errorf("%q cannot be removed again: %v", name, err)
		}
	})
}

// reparse is what a file system holds for a link to target.
func reparse(target []uint16, tag uint32, flags byte) []byte {
	names := make([]byte, 0, 2*len(target))
	for _, u := range target {
		names = binary.LittleEndian.AppendUint16(names, u)
	}
	head := []byte{0, 0, byte(len(names)), byte(len(names) >> 8), byte(len(names)), byte(len(names) >> 8), 0, 0}
	if tag == windows.IO_REPARSE_TAG_SYMLINK {
		head = append(head, flags, 0, 0, 0)
	}
	out := binary.LittleEndian.AppendUint32(nil, tag)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(head)+len(names)))
	return append(append(append(out, 0, 0), head...), names...)
}

// sch reads the same target from a link that Windows was given, each half of a pair
// included, and any bytes at all without harm.
func FuzzReparse(f *testing.F) {
	f.Add([]byte(`\??\C:\x`), true)
	f.Add([]byte("a\\\xed\xa0\x80"), false)
	f.Add(reparse([]uint16{'a', 0xd800}, windows.IO_REPARSE_TAG_SYMLINK, 1), true)
	f.Add(reparse([]uint16{'\\', 0}, windows.IO_REPARSE_TAG_MOUNT_POINT, 0), false)
	f.Fuzz(func(t *testing.T, data []byte, symlink bool) {
		if target, _, ok := reparseTarget(data); ok && (target == "" || strings.Contains(target, "\x00")) {
			t.Errorf("%x leads to %q", data, target)
		}
		target, err := windows.UTF16FromString(string(data))
		if err != nil || len(target) < 2 || len(target) > 8000 {
			return
		}
		tag := uint32(windows.IO_REPARSE_TAG_MOUNT_POINT)
		if symlink {
			tag = windows.IO_REPARSE_TAG_SYMLINK
		}
		target = target[:len(target)-1]
		got, relative, ok := reparseTarget(reparse(target, tag, 1))
		if want := windows.UTF16ToString(target); !ok || got != want || relative != symlink {
			t.Errorf("a link to %q leads to %q (relative %v, %v)", want, got, relative, ok)
		}
	})
}

// The accounts of the lists below, and whether sch has to trust them.
var aceSIDs = []struct {
	sid      string
	stranger bool
}{
	{"S-1-1-0", true}, {"S-1-5-32-545", true}, {"S-1-5-11", true}, {"S-1-5-21-1-2-3-1001", true}, {"S-1-5-21-1-2-3-5000", true}, {"S-1-5-4", true},
	{"S-1-5-18", false}, {"S-1-5-32-544", false}, {"S-1-5-21-1-2-3-500", false}, {"S-1-5-21-1-2-3-512", false}, {"S-1-3-0", false}, {"S-1-3-4", false}, {"S-1-15-2-1", false}, {"", false},
}

func aceSID(t *testing.T, i byte) (*windows.SID, bool) {
	who := aceSIDs[int(i)%len(aceSIDs)]
	if who.sid == "" {
		own, err := account()
		if err != nil {
			t.Fatal(err)
		}
		return own, false
	}
	sid, err := windows.StringToSid(who.sid)
	if err != nil {
		t.Fatal(err)
	}
	return sid, who.stranger
}

// listOf makes an access list, seven bytes for an entry: kind, flags, rights, account.
func listOf(t *testing.T, data []byte) []byte {
	out := []byte{4, 0, 0, 0, 0, 0, 0, 0} // ACL_REVISION_DS, for each kind of entry
	n := uint16(0)
	for ; len(data) >= 7 && n < 20; data, n = data[7:], n+1 {
		sid, _ := aceSID(t, data[6])
		body := unsafe.Slice((*byte)(unsafe.Pointer(sid)), sid.Len())
		kind := data[0] % 20
		var object []byte
		if kind >= 5 && kind <= 8 || kind == 11 || kind == 12 || kind == 15 || kind == 16 {
			object = make([]byte, 4) // names no kind of object
		}
		out = append(out, kind, data[1])
		out = binary.LittleEndian.AppendUint16(out, uint16(8+len(object)+len(body)))
		out = append(append(append(out, data[2:6]...), object...), body...)
	}
	binary.LittleEndian.PutUint16(out[2:], uint16(len(out)))
	binary.LittleEndian.PutUint16(out[4:], n)
	return out
}

var (
	authz        = windows.NewLazySystemDLL("authz.dll")
	authzManager = authz.NewProc("AuthzInitializeResourceManager")
	authzContext = authz.NewProc("AuthzInitializeContextFromSid")
	authzCheck   = authz.NewProc("AuthzAccessCheck")
	authzFree    = authz.NewProc("AuthzFreeContext")
	validList    = windows.NewLazySystemDLL("advapi32.dll").NewProc("IsValidAcl")
)

// granted is what Windows itself lets who do by the list.
func granted(t *testing.T, sd *windows.SECURITY_DESCRIPTOR, who *windows.SID) uint32 {
	t.Helper()
	var manager, context windows.Handle
	const noAudit, skipGroups = 1, 2
	if ok, _, err := authzManager.Call(noAudit, 0, 0, 0, 0, uintptr(unsafe.Pointer(&manager))); ok == 0 {
		t.Fatal(err)
	}
	defer authz.NewProc("AuthzFreeResourceManager").Call(uintptr(manager))
	if ok, _, err := authzContext.Call(skipGroups, uintptr(unsafe.Pointer(who)), uintptr(manager), 0, 0, 0, uintptr(unsafe.Pointer(&context))); ok == 0 {
		t.Fatal(err)
	}
	defer authzFree.Call(uintptr(context))
	request := struct {
		access   uint32
		self     *windows.SID
		types    uintptr
		length   uint32
		optional uintptr
	}{access: windows.MAXIMUM_ALLOWED}
	var mask, audit, status uint32
	reply := struct {
		length              uint32
		mask, audit, status *uint32
	}{1, &mask, &audit, &status}
	if ok, _, err := authzCheck.Call(0, uintptr(context), uintptr(unsafe.Pointer(&request)), 0, uintptr(unsafe.Pointer(sd)), 0, 0, uintptr(unsafe.Pointer(&reply)), 0); ok == 0 {
		t.Fatal(err)
	}
	return mask
}

// Whatever Windows lets another account do by a list, sch's mode bits show.
func FuzzAccessList(f *testing.F) {
	f.Add([]byte{0, 0, 0xff, 1, 0x1f, 0, 6, 0, 0, 0xa9, 0, 0x12, 0, 1}, true)
	f.Add([]byte{0, 3, 2, 0, 0, 0, 3}, true)
	f.Add([]byte{1, 0, 2, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0}, false)
	f.Add([]byte{9, 0, 0x40, 0, 0, 0, 1, 5, 0, 0, 0, 4, 0, 2}, true)
	f.Add([]byte{0, 8, 0xff, 0xff, 0xff, 0xff, 0}, false)
	f.Add([]byte{17, 0, 1, 0, 0, 0, 4}, false)
	f.Fuzz(func(t *testing.T, data []byte, dir bool) {
		list := listOf(t, data)
		acl := (*windows.ACL)(unsafe.Pointer(&list[0]))
		if ok, _, _ := validList.Call(uintptr(unsafe.Pointer(acl))); ok == 0 {
			t.Skip()
		}
		mask, err := others(acl, here)
		if err != nil {
			t.Fatal(err)
		}
		perm := permissions(mask, dir)
		sd, err := windows.NewSecurityDescriptor()
		if err != nil {
			t.Fatal(err)
		}
		system, _ := windows.StringToSid("S-1-5-18")
		if err := sd.SetOwner(system, false); err != nil {
			t.Fatal(err)
		}
		if err := sd.SetGroup(system, false); err != nil {
			t.Fatal(err)
		}
		if err := sd.SetDACL(acl, true, false); err != nil {
			t.Fatal(err)
		}
		for i, who := range aceSIDs {
			if !who.stranger {
				continue
			}
			sid, _ := aceSID(t, byte(i))
			// The numbers of Windows: 1 read, 2 write, 4 append, 0x40 delete an entry of
			// it, 0x10000 delete, 0x40000 change the list, 0x80000 take over, then all, write, read.
			has := granted(t, sd, sid)
			change, add := uint32(0x10000|0x40000|0x80000|1<<28), uint32(2|4|1<<30)
			if dir {
				change |= 0x40
			} else {
				change |= add
			}
			switch {
			case has&change != 0 && perm&0o022 != 0o022,
				dir && has&add != 0 && perm&0o002 == 0,
				has&(1|1<<28|1<<31) != 0 && perm&0o044 != 0o044:
				t.Errorf("%s may do %#x, and the mode is %o (list %x)", who.sid, has, perm, list)
			}
		}
	})
}

// guarded copies data to the end of a page after which nothing can be read.
var guarded = func() func(data []byte) unsafe.Pointer {
	const page = 1 << 16
	var at uintptr
	return func(data []byte) unsafe.Pointer {
		if at == 0 {
			var err error
			if at, err = windows.VirtualAlloc(0, 2*page, windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE); err != nil {
				panic(err)
			}
			var old uint32
			if err := windows.VirtualProtect(at+page, page, windows.PAGE_NOACCESS, &old); err != nil {
				panic(err)
			}
		}
		to := at + page - uintptr(len(data))
		p := *(*unsafe.Pointer)(unsafe.Pointer(&to))
		copy(unsafe.Slice((*byte)(p), len(data)), data)
		return p
	}
}()

// The walk stays inside any list that Windows takes for one.
func FuzzRawAccessList(f *testing.F) {
	everyone := []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	f.Add(append([]byte{2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0, 255, 1, 31, 0}, everyone...))
	f.Add([]byte{2, 0, 8, 0, 0, 0, 0, 0})
	f.Add([]byte{2, 0, 12, 0, 1, 0, 0, 0, 0xf9, 0, 4, 0})
	f.Add([]byte{2, 0, 16, 0, 1, 0, 0, 0, 9, 0, 8, 0, 255, 1, 31, 0})
	f.Add([]byte{2, 0, 24, 0, 1, 0, 0, 0, 9, 0, 16, 0, 255, 1, 31, 0, 1, 200, 0, 0, 0, 0, 0, 5})
	f.Add(append([]byte{4, 0, 28, 0, 1, 0, 0, 0, 9, 0, 20, 0, 255, 1, 31, 0}, everyone...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 8 || len(data) > 1<<15 {
			t.Skip()
		}
		data = append([]byte(nil), data[:len(data)&^3]...)
		binary.LittleEndian.PutUint16(data[2:], uint16(len(data)))
		p := guarded(data)
		if ok, _, _ := validList.Call(uintptr(p)); ok == 0 {
			t.Skip()
		}
		if mask, err := others((*windows.ACL)(p), here); err == nil {
			permissions(mask, true)
		}
	})
}
