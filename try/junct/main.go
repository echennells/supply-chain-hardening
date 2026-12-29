//go:build windows

// junct turns an empty folder into a junction with the right "write attributes" alone.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func main() {
	p, target := os.Args[1], os.Args[2]
	name, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(name, windows.FILE_WRITE_ATTRIBUTES, 7, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		fmt.Println("open with write-attributes:", err)
		return
	}
	defer windows.CloseHandle(h)
	sub := utf16.Encode([]rune(`\??\` + target))
	shown := utf16.Encode([]rune(target))
	b := make([]byte, 16, 1024)
	binary.LittleEndian.PutUint32(b, windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(b[10:], uint16(2*len(sub)))
	binary.LittleEndian.PutUint16(b[12:], uint16(2*len(sub)+2))
	binary.LittleEndian.PutUint16(b[14:], uint16(2*len(shown)))
	for _, u := range append(append(append(sub, 0), shown...), 0) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	binary.LittleEndian.PutUint16(b[4:], uint16(len(b)-8))
	var n uint32
	err = windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &b[0], uint32(len(b)), nil, 0, &n, nil)
	fmt.Println("set junction:", err)
}
