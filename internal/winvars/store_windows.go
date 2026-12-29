package winvars

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"github.com/echennells/supply-chain-hardening/internal/sys"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const machinePath = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

// maxData is more than a variable can hold (32767 characters).
const maxData = 1 << 17

type store struct{}

// Open is the registry of this machine.
func Open() Store { return store{} }

// account opens the variables of the account that runs sch. They are named by
// its identifier: HKEY_CURRENT_USER is the system's own part of the registry
// in a process whose profile Windows did not load.
func account(access uint32) (registry.Key, error) {
	sid, err := sys.SID()
	if err != nil {
		return 0, err
	}
	k, err := registry.OpenKey(registry.USERS, sid+`\Environment`, access)
	if err != nil {
		return 0, fmt.Errorf(`HKEY_CURRENT_USER\Environment cannot be opened: %w`, err)
	}
	return k, nil
}

func (store) Account() ([]Value, error) {
	k, err := account(registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return values(k)
}

func (store) Machine() ([]Value, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machinePath, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf(`the variables for all accounts cannot be opened: %w`, err)
	}
	defer k.Close()
	return values(k)
}

func values(k registry.Key) ([]Value, error) {
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	var all []Value
	for _, name := range names {
		n, kind, err := k.GetValue(name, nil)
		if err == nil && n > maxData {
			continue // no variable of a session
		}
		data := make([]byte, n)
		if err == nil && n > 0 {
			n, kind, err = k.GetValue(name, data)
		}
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("a variable cannot be read: %w", err)
		}
		all = append(all, Value{name, kind, data[:n]})
	}
	return all, nil
}

func (store) Writable() error {
	k, err := account(registry.QUERY_VALUE | registry.SET_VALUE)
	if err != nil {
		return err
	}
	return k.Close()
}

var (
	regFlushKey        = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegFlushKey")
	regSetValueEx      = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegSetValueExW")
	sendMessageTimeout = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")
)

// Set writes the bytes and the type as they are. Windows keeps the case of a
// name that is there.
func (store) Set(v Value) error {
	name, err := windows.UTF16PtrFromString(v.Name)
	if err != nil {
		return err
	}
	k, err := account(registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	var data *byte
	if len(v.Data) > 0 {
		data = &v.Data[0]
	}
	if r, _, _ := regSetValueEx.Call(uintptr(k), uintptr(unsafe.Pointer(name)), 0, uintptr(v.Type), uintptr(unsafe.Pointer(data)), uintptr(len(v.Data))); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func (store) Delete(name string) error {
	k, err := account(registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (store) Flush() error {
	k, err := account(registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if r, _, _ := regFlushKey.Call(uintptr(k)); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// Tell sends WM_SETTINGCHANGE to all windows. Windows waits for each one that
// does not answer (MEASURED: 5 s for four such windows with a limit of 1 s; none
// for windows that it knows as hung), so there is a limit for all of them too.
func (store) Tell() {
	const (
		broadcast, settingChange, abortIfHung = 0xffff, 0x001a, 0x0002
		each, all                             = 1000, 5 * time.Second
	)
	what, err := windows.UTF16PtrFromString("Environment")
	if err != nil || sendMessageTimeout.Find() != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer close(done)
		var result uintptr
		sendMessageTimeout.Call(broadcast, settingChange, 0, uintptr(unsafe.Pointer(what)), abortIfHung, each, uintptr(unsafe.Pointer(&result)))
		runtime.KeepAlive(what)
	}()
	select {
	case <-done:
	case <-time.After(all):
	}
}
