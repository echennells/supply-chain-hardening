//go:build linux || darwin

package trust_test

import (
	"fmt"
	"strings"
)

// said and shown are the words and the mode that a refusal has on this system.
func said(reason string) string { return reason }

func shown(mode uint32, dir bool, owner int64) uint32 { return mode }

// addOnlyOnWay: a folder in which others may only add entries can lie on the way.
const addOnlyOnWay = false

const ending = "" // of a program

func namesOwner(msg string, owner int64, mode uint32) bool {
	return strings.Contains(msg, fmt.Sprintf("owner uid %d", owner)) && strings.Contains(msg, fmt.Sprintf("mode %04o", mode))
}
