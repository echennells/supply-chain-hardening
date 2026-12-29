//go:build windows

// judge shows what sch's rule says about an entry, and what an account can really do with it.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/windows"
)

func sddl(p string) string {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err.Error()
	}
	return sd.String()
}

func set(p, text string) error {
	sd, err := windows.SecurityDescriptorFromString(text)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// said is the verdict of the rule for a path.
func said(r *trust.Resolver, p string) string {
	own := unix.FromNative(p)
	var st unix.Stat_t
	mode := "?"
	if k, err := r.Peek(own, 0); err == nil {
		mode = fmt.Sprintf("uid %d mode %o", k.Info.UID, k.Info.Mode)
	} else {
		mode = "peek: " + err.Error()
	}
	_ = st
	pol := trust.User(unix.Self)
	h, err := r.OpenDir(own, pol)
	if err != nil {
		var err2 error
		h, err2 = r.OpenFile(own, pol)
		if err2 != nil {
			return mode + " | REFUSED " + err2.Error()
		}
	}
	h.Close()
	return mode + " | TRUSTED"
}

func open(p string, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(name, access, 7, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

func junction(p, target string, access uint32) error {
	h, err := open(p, access)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sub := utf16.Encode([]rune(`\??\` + target))
	shown := utf16.Encode([]rune(target))
	b := make([]byte, 16, 1024)
	binary.LittleEndian.PutUint32(b, windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(b[8:], 0)
	binary.LittleEndian.PutUint16(b[10:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(b[12:], uint16(2*len(sub)+2))
	binary.LittleEndian.PutUint16(b[14:], uint16(2*len(shown)))
	for _, u := range append(append(append(sub, 0), shown...), 0) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	binary.LittleEndian.PutUint16(b[4:], uint16(len(b)-8))
	var n uint32
	return windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &b[0], uint32(len(b)), nil, 0, &n, nil)
}

// tries says what this account can do with p.
func tries(p string) string {
	var can []string
	for _, a := range []struct {
		name string
		mask uint32
	}{{"read", 1}, {"write/add-file", 2}, {"append/add-folder", 4}, {"write-ea", 0x10}, {"delete-child", 0x40}, {"write-attributes", 0x100}, {"delete", 0x10000}, {"write-dac", 0x40000}, {"write-owner", 0x80000}} {
		if h, err := open(p, a.mask); err == nil {
			windows.CloseHandle(h)
			can = append(can, a.name)
		}
	}
	if st, err := os.Lstat(p); err == nil && st.IsDir() {
		for _, a := range []uint32{0x100, 0x10, 2} {
			if err := junction(p, `C:\t\theirs`, a); err == nil {
				can = append(can, fmt.Sprintf("MADE-IT-A-JUNCTION(access %#x)", a))
				break
			} else {
				can = append(can, fmt.Sprintf("[junction %#x: %v]", a, err))
			}
		}
	}
	return strings.Join(can, ", ")
}

func main() {
	args := os.Args[2:]
	r, err := trust.System()
	if err != nil {
		panic(err)
	}
	switch os.Args[1] {
	case "said":
		for _, p := range args {
			fmt.Printf("%-44s %s\n%-46s%s\n", p, said(r, p), "", sddl(p))
		}
	case "tries":
		for _, p := range args {
			fmt.Printf("%-44s can: %s\n", p, tries(p))
		}
	case "set":
		fmt.Println("set", args[0], args[1], set(args[0], args[1]))
	case "new": // DIR MODE: a file made as safefs makes one, with a pause where another account may come
		mode, _ := strconv.ParseUint(args[1], 8, 32)
		fd, err := unix.Open(unix.FromNative(args[0]), unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if err != nil {
			fmt.Println("open folder:", err)
			return
		}
		f, err := unix.Openat(fd, "new.txt", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
		if err != nil {
			fmt.Println("new file:", err)
			return
		}
		p := filepath.Join(args[0], "new.txt")
		var st unix.Stat_t
		fmt.Printf("at its start:  %v mode %o %s\n", unix.Fstat(f, &st), st.Mode, sddl(p))
		os.WriteFile(`C:\t\there`, nil, 0o600)
		for i := 0; i < 100; i++ {
			if _, err := os.Stat(`C:\t\holding`); err == nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		file := os.NewFile(uintptr(f), "new.txt")
		file.Write([]byte("wait=7 days\n"))
		file.Sync()
		fmt.Println("Fchmod:", unix.Fchmod(int(file.Fd()), uint32(mode)))
		fmt.Printf("at its end:    %v mode %o %s\n", unix.Fstat(int(file.Fd()), &st), st.Mode, sddl(p))
		file.Close()
		os.WriteFile(`C:\t\done`, nil, 0o600)
		time.Sleep(3 * time.Second)
		b, err := os.ReadFile(p)
		fmt.Printf("text now: %q %v\n", b, err)
		fmt.Println("new folder:", unix.Mkdirat(fd, "sub", 0o700), said(r, filepath.Join(args[0], "sub")), sddl(filepath.Join(args[0], "sub")))
	case "race": // DIR TEXT: the other account holds each new file it can open for writing, and writes when told to
		type held struct {
			name string
			h    windows.Handle
		}
		var all []held
		seen := map[string]bool{}
		tries, refused := 0, 0
		for {
			if _, err := os.Stat(`C:\t\done`); err == nil {
				break
			}
			d, err := os.Open(args[0])
			if err != nil {
				fmt.Println("list:", err)
				break
			}
			names, _ := d.Readdirnames(-1)
			d.Close()
			for _, n := range names {
				if !strings.HasPrefix(n, ".sch-tmp-") || seen[n] {
					continue
				}
				tries++
				for { // until it opens, or is gone under this name
					h, err := open(filepath.Join(args[0], n), windows.FILE_WRITE_DATA|windows.FILE_READ_DATA)
					if err == nil {
						all, seen[n] = append(all, held{n, h}), true
						break
					}
					if err != windows.ERROR_ACCESS_DENIED {
						break
					}
					refused++
				}
			}
		}
		fmt.Printf("saw a new file %d times, refused %d times, holds %d\n", tries, refused, len(all))
		for _, e := range all {
			buf := make([]byte, 64)
			var n, m uint32
			windows.ReadFile(e.h, buf, &n, nil)
			windows.SetFilePointer(e.h, 0, nil, 0)
			err := windows.WriteFile(e.h, []byte(args[1]), &m, nil)
			fmt.Printf("%s: began with %q; wrote %d bytes: %v\n", e.name, buf[:min(n, 24)], m, err)
		}
		os.WriteFile(`C:\t\written`, nil, 0o600)
	case "hold": // the other account: opens the new file early and writes late
		wait := func(p string) {
			for i := 0; i < 200; i++ {
				if _, err := os.Stat(p); err == nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		wait(`C:\t\there`)
		h, err := open(filepath.Join(args[0], "new.txt"), windows.FILE_WRITE_DATA|windows.FILE_READ_DATA)
		fmt.Println("early open for writing:", err)
		os.WriteFile(`C:\t\holding`, nil, 0o600)
		wait(`C:\t\done`)
		if err == nil {
			var n uint32
			e := windows.WriteFile(h, []byte("wait=0 days\n"), &n, nil)
			fmt.Println("late write:", n, e)
		}
	}
}
