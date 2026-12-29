package main

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"time"
)

// Writes one line that says who started it, and nothing else.
func main() {
	u, _ := user.Current()
	me, _ := os.Executable()
	f, err := os.OpenFile(`C:\marks\`+fmt.Sprint(time.Now().UnixNano())+".txt", os.O_CREATE|os.O_WRONLY, 0o666)
	if err == nil {
		fmt.Fprintln(f, u.Username, filepath.Clean(me), os.Args[1:])
		f.Close()
	}
	fmt.Println("11.15.0")
}
