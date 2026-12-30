//go:build linux || darwin || windows

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	filepath "path"
	"slices"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/verify"
)

// Only nondefault record locations need a breadcrumb. Its contents never
// select a path to read or write. A different session must restore the
// original XDG setting before modifying either installation.
const locationFile = ".sch-config-location"

func locationData(xdg string) []byte {
	return []byte(fmt.Sprintf("sch/v1 %x\n", sha256.Sum256([]byte(filepath.Clean(xdg)))))
}

// sweepLeftovers deletes the temporary files that a killed run left in these
// folders: one can hold a whole .npmrc. Only for a run that has set its marker.
// The files for all accounts have it from root.Apply.
func sweepLeftovers(r *trust.Resolver, pol trust.Policy, dirs []string) {
	slices.Sort(dirs)
	for _, d := range slices.Compact(dirs) {
		if h, err := r.OpenDir(d, pol); err == nil {
			safefs.SweepTemps(h)
			h.Close()
		}
	}
}

func checkHistoryLocation(r *trust.Resolver, pol trust.Policy, home, requested string, uid int, homeOnly bool, marked *trust.Handle) error {
	h, err := r.OpenDir(home, pol)
	if err != nil {
		return err
	}
	defer h.Close()
	// Preview and removal reject any outstanding apply. During a
	// write, only the home we just marked can carry our own marker.
	if marked == nil {
		if err := safefs.CheckPending(h); err != nil {
			return err
		}
	} else if !marked.Info().SameFile(h.Info()) {
		return errors.New("home changed after preview")
	}
	if uid == 0 {
		return nil
	}
	ordinary := filepath.Join(home, ".config")
	if requested == "" {
		requested = ordinary
	}
	m, err := safefs.Inspect(h, locationFile)
	if err != nil {
		return err
	}
	mismatch := errors.New("user record location changed; restore the XDG_CONFIG_HOME used during apply and check the installation records before retrying")
	if m.Kind != safefs.Missing {
		if m.Kind != safefs.Regular || int(m.Info.UID) != uid || m.SHA256 != sha256.Sum256(locationData(requested)) {
			return mismatch
		}
		// A location file without its matching record is not a fresh install.
		d, err := r.OpenDir(filepath.Join(requested, verify.UserRecordSubdir), pol)
		if err != nil {
			return mismatch
		}
		defer d.Close()
		entry, err := safefs.Stat(d, root.RecordName)
		if err != nil || entry.Kind != safefs.Regular {
			return mismatch
		}
		return nil
	}
	if requested == ordinary || sameUserDirectory(r, pol, ordinary, requested) {
		return nil
	}
	// A full installation outside HOME can coexist with a home-only record
	// at the default location. Inside HOME there is only one active location.
	if !underHome(home, requested) && homeOnly {
		return nil
	}
	old, err := scopeRecord(r, pol, uid, ordinary, requested)
	if err != nil {
		return err
	}
	if len(old.Files) > 0 && (underHome(home, requested) || old.Intent == nil || !old.Intent.HomeOnly) {
		return mismatch
	}
	return nil
}

func updateLocation(r *trust.Resolver, pol trust.Policy, uid int, home, xdg string, remove bool) error {
	if uid == 0 || xdg == filepath.Join(home, ".config") {
		return nil
	}
	d, err := r.OpenDir(home, pol)
	if err != nil {
		return err
	}
	defer d.Close()
	data := locationData(xdg)
	if remove {
		sum := sha256.Sum256(data)
		_, err = safefs.RemoveFile(d, locationFile, safefs.Options{UID: uid, Prev: &sum})
	} else {
		_, err = safefs.CreateOrReplace(d, locationFile, data, safefs.Options{UID: uid, GID: -1, Mode: 0600})
	}
	if err != nil {
		return err
	}
	return unix.Fsync(d.Fd())
}
