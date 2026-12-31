package sys

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Two calls that golang.org/x/sys/windows has as well. When it copies a short
// answer, it reads past its end (in v0.51.0 too; go.dev/issue/83659). Where that
// was the end of a page, sch died in the middle of its work (MEASURED on ARM: 3
// of 27,000 runs).
var (
	advapi             = windows.NewLazySystemDLL("advapi32.dll")
	getSecurityInfo    = advapi.NewProc("GetSecurityInfo")
	descriptorFromText = advapi.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

// securityOf is the owner or the list of an open file, or both.
func securityOf(h windows.Handle, what windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	var sd *windows.SECURITY_DESCRIPTOR
	if r, _, _ := getSecurityInfo.Call(uintptr(h), windows.SE_FILE_OBJECT, uintptr(what), 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))); r != 0 {
		return nil, syscall.Errno(r)
	}
	if sd == nil {
		return nil, windows.ERROR_NOT_SUPPORTED // the drive keeps none
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	return copied(sd), nil
}

func fromText(text string) (*windows.SECURITY_DESCRIPTOR, error) {
	p, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return nil, err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if ok, _, err := descriptorFromText.Call(uintptr(unsafe.Pointer(p)), 1, uintptr(unsafe.Pointer(&sd)), 0); ok == 0 {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(sd)))
	return copied(sd), nil
}

// copied reads no more than there is. The copy has room for the whole struct.
func copied(sd *windows.SECURITY_DESCRIPTOR) *windows.SECURITY_DESCRIPTOR {
	const word = int(unsafe.Sizeof(uintptr(0)))
	n := int(sd.Length())
	room := make([]uintptr, (max(n, int(unsafe.Sizeof(*sd)))+word-1)/word) // aligned as the struct
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&room[0])), n), unsafe.Slice((*byte)(unsafe.Pointer(sd)), n))
	return (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&room[0]))
}
