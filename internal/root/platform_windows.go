package root

import (
	"errors"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// sch has no root side on Windows yet. These places are those of Linux, which
// name nothing on Windows (a path there starts with a drive, sys_windows.go),
// so what looks for root's files or its record finds none.

var platformAliases = map[string]string{}

const RecordDir = "/var/lib/supply-chain-hardening"

const RootHome = "/root"

const zshenvLayerDefault = false

const PipConfigDir = "/etc"

const useCallerComposerVersion = false

var errNoRoot = errors.New("sch has no root side on Windows")

func checkIndependentCopy(h *trust.Handle, name string) error { return errNoRoot }

func runningExe() (trust.Info, error) { return trust.Info{}, errNoRoot }
