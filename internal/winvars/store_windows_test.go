package winvars

import (
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The bytes, the type and the case of a name come back as they were written.
func TestRegistry(t *testing.T) {
	const name = "Sch_Test_Variable"
	s := Open()
	find := func() *Value {
		t.Helper()
		all, err := s.Account()
		if err != nil {
			t.Fatal(err)
		}
		return Find(all, name)
	}
	if err := s.Writable(); err != nil {
		t.Fatal(err)
	}
	if find() != nil {
		t.Skip("the account has a variable " + name)
	}
	defer s.Delete(name)
	for _, v := range []Value{Of(name, "1"), {name, Expand, Of("", "%PATH%").Data}, {name, Text, []byte("a\x00b")}, {name, Text, []byte{}}, {name, registry.DWORD, []byte{7, 0, 0, 0}}, {name, registry.BINARY, []byte{0, 1, 2}}} {
		if err := s.Set(v); err != nil {
			t.Fatal(err)
		}
		if got := find(); got == nil || !got.Same(v) {
			t.Errorf("%v came back as %v", v, got)
		}
	}
	if err := s.Set(Of("SCH_TEST_VARIABLE", "2")); err != nil {
		t.Fatal(err)
	}
	if got := find(); got == nil || got.Name != name {
		t.Errorf("a name that is there keeps its case: %v", got)
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if text, _, err := k.GetStringValue(name); err != nil || text != "2" {
		t.Errorf("it is in the account's own part of the registry: %q %v", text, err)
	}
	for range 2 { // one that is gone is no error
		if err := s.Delete("sch_test_variable"); err != nil || find() != nil {
			t.Errorf("deleted: %v, %v", err, find())
		}
	}
	if err := s.Flush(); err != nil {
		t.Error(err)
	}
	if all, err := s.Machine(); err != nil || Find(all, "PATH") == nil {
		t.Errorf("the variables for all accounts: %v", err)
	}
}

// Windows that do not answer do not hold sch up.
func TestTellHasALimit(t *testing.T) {
	user := windows.NewLazySystemDLL("user32.dll")
	create, destroy := user.NewProc("CreateWindowExW"), user.NewProc("DestroyWindow")
	class, _ := windows.UTF16PtrFromString("STATIC")
	made, done := make(chan int), make(chan bool)
	go func() {
		// The windows belong to this thread, which reads no messages.
		runtime.LockOSThread()
		n := 0
		var all []uintptr
		for range 12 {
			if h, _, _ := create.Call(0, uintptr(unsafe.Pointer(class)), 0, 0x10cf0000, 0, 0, 50, 50, 0, 0, 0, 0); h != 0 {
				n++
				all = append(all, h)
			}
		}
		made <- n
		<-done
		for _, h := range all {
			destroy.Call(h)
		}
		done <- true
	}()
	n := <-made
	start := time.Now()
	Open().Tell()
	if took := time.Since(start); n == 0 || took > 7*time.Second {
		t.Errorf("%d windows that do not answer: %v", n, took)
	} else {
		t.Logf("%d windows that do not answer: %v", n, took)
	}
	done <- true
	<-done
}
