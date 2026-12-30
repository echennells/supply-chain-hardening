package main

import (
	"fmt"
	"io"
)

func cmdProjectExec(_ []string, _ io.Writer, stderr io.Writer) int {
	fmt.Fprintln(stderr, "sch exec --project: use Linux, WSL or macOS. On Windows use sch scan before launching a command.")
	return 2
}
