// probe PATH...: what Windows and what sch read under each path.
package main

import (
	"fmt"
	"os"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func text(b []byte, err error) string {
	if err != nil {
		return "ERROR " + err.Error()
	}
	return fmt.Sprintf("%q", b)
}

func main() {
	r, err := trust.System()
	if err != nil {
		panic(err)
	}
	for _, p := range os.Args[1:] {
		fmt.Printf("CASE %+q\n", p)
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			fmt.Println("     windows: a folder")
			h, err := r.OpenDir(unix.FromNative(p), trust.User(unix.Self))
			if err != nil {
				fmt.Println("     walk:    REFUSED", err)
			} else {
				fmt.Printf("     walk:    ACCEPTED %+q mode %o uid %d\n", unix.Native(h.HostPath()), h.Info().Mode, h.Info().UID)
				h.Close()
			}
			continue
		}
		fmt.Println("     windows:", text(os.ReadFile(p)))
		h, err := r.OpenFile(unix.FromNative(p), trust.User(unix.Self))
		if err != nil {
			fmt.Println("     walk:    REFUSED", err)
		} else {
			b, err := os.ReadFile(unix.Native(h.HostPath()))
			fmt.Printf("     walk:    %s at %+q\n", text(b, err), unix.Native(h.HostPath()))
			h.Close()
		}
		f, err := r.Peek(unix.FromNative(p), 200)
		fmt.Println("     look:   ", text(f.Head, err))
	}
}
