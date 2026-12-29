package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func main() {
	base := `C:\w\names2`
	os.RemoveAll(base)
	bad := map[string]int{}
	for i, folder := range []string{"plain", "a b", "a;b", "a&b", "a,b", "a=b", "a^b", "a(b", "a)b", "a@b", "a!b", "a'b", "a%b", "Program Files (x86)", "R&D x", "x @y", "a;b c", "a^b c"} {
		root := filepath.Join(base, fmt.Sprintf("n%d", i))
		dir := filepath.Join(root, folder)
		os.MkdirAll(dir, 0o700)
		os.WriteFile(filepath.Join(dir, "t.cmd"), []byte("@echo right %*\r\n"), 0o600)
		for _, n := range []string{"a.cmd", "Program.cmd", "R.cmd", "x.cmd", "a;b.cmd"} {
			os.WriteFile(filepath.Join(root, n), []byte("@echo NEIGHBOUR "+n+"\r\n"), 0o600)
		}
		tool := filepath.Join(dir, "t.cmd")
		for what, line := range map[string]string{"go": "", "quoted": `"` + tool + `" --version`, "wrapped": `""` + tool + `" --version"`, "wrapped arg": `""` + tool + `" --version "--x=C:\R&D (x)""`} {
			c := exec.Command(tool, "--version")
			c.Dir = `C:\Windows\System32`
			c.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
			out, _ := c.CombinedOutput()
			got := strings.TrimSpace(string(out))
			ok := got == "right --version" || what == "wrapped arg" && got == `right --version "--x=C:\R&D (x)"`
			if !ok {
				bad[what]++
				fmt.Printf("%-20q %-12s %.90q\n", folder, what, got)
			}
		}
	}
	fmt.Println(bad)
}
