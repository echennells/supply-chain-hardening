package main

import (
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Pin native binaries to their trusted descriptor. A script interpreter must
// reopen its script after exec closes our descriptors. Use the resolved host
// path for scripts without leaking an extra descriptor to the child.
func launchPath(h *trust.Handle, head string) string {
	if strings.HasPrefix(head, "#!") {
		return h.HostPath()
	}
	return "/proc/self/fd/" + strconv.Itoa(h.Fd())
}
