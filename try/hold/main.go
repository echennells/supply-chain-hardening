//go:build windows

// hold is what another account does: it opens each temporary file it can while sch writes, and writes later.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

func there(p string) bool { _, err := os.Stat(p); return err == nil }

func main() {
	dir, text := os.Args[1], strings.ReplaceAll(os.Args[2], "|", "\n")+"\n"
	type held struct {
		name, atOpen string
		h            windows.Handle
	}
	var all []held
	seen := map[string]bool{}
	saw, refused := 0, 0
	os.WriteFile(`C:\t\ready`, nil, 0o600)
	for !there(`C:\t\done`) {
		d, err := os.Open(dir)
		if err != nil {
			fmt.Println("list:", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		names, _ := d.Readdirnames(-1)
		d.Close()
		for _, n := range names {
			if !strings.HasPrefix(n, ".sch-tmp-") || seen[n] {
				continue
			}
			saw++
			p, _ := windows.UTF16PtrFromString(filepath.Join(dir, n))
			for {
				h, err := windows.CreateFile(p, windows.FILE_WRITE_DATA|windows.FILE_READ_DATA|windows.READ_CONTROL, 7, nil, windows.OPEN_EXISTING, 0, 0)
				if err == nil {
					said := "?"
					if sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil {
						said = sd.String()
					}
					all, seen[n] = append(all, held{n, said, h}), true
					break
				}
				if err != windows.ERROR_ACCESS_DENIED {
					break
				}
				refused++
			}
		}
	}
	wrote := 0
	for _, e := range all {
		buf := make([]byte, 40)
		var n, m uint32
		windows.SetFilePointer(e.h, 0, nil, 0)
		windows.ReadFile(e.h, buf, &n, nil)
		windows.SetFilePointer(e.h, 0, nil, 0)
		err := windows.WriteFile(e.h, []byte(text), &m, nil)
		if err == nil {
			windows.SetEndOfFile(e.h)
			wrote++
		}
		fmt.Printf("held %s: list at open %s, began with %q, wrote after apply ended: %v\n", e.name, e.atOpen, buf[:min(n, 30)], err)
	}
	fmt.Printf("saw a new file %d times, refused %d times, holds %d, wrote %d\n", saw, refused, len(all), wrote)
}
