# The same questions to two builds of sch: an npm prefix from the environment, a quote without its pair, a folder with ; in its name.
$patch = 'LS0tIGEvaW50ZXJuYWwvcHJvYmUvcGxhdGZvcm1fdW5peC5nbworKysgYi9pbnRlcm5hbC9wcm9iZS9wbGF0Zm9ybV91bml4LmdvCkBAIC02OCw4ICs2OCw2IEBACiAvLyBvdXJFbnYgaXMgdGhlIGVudmlyb25tZW50IGFzIHRoZSByZXN0IG9mIHNjaCByZWFkcyBpdC4KIGZ1bmMgb3VyRW52KGVudiBtYXBbc3RyaW5nXXN0cmluZykgbWFwW3N0cmluZ11zdHJpbmcgeyByZXR1cm4gZW52IH0KIAotZnVuYyBmcm9tU2Vzc2lvbih2IHN0cmluZykgc3RyaW5nIHsgcmV0dXJuIHYgfQotCiAvLyBjb21wb3NlckFyY2hpdmUgaXMgdGhlIGFyY2hpdmUgdGhhdCB0aGUgcHJvZ3JhbSBhdCBwYXRoIHN0YXJ0cy4KIGZ1bmMgY29tcG9zZXJBcmNoaXZlKHIgKnRydXN0LlJlc29sdmVyLCBwYXRoIHN0cmluZykgc3RyaW5nIHsgcmV0dXJuIHBhdGggfQogCi0tLSBhL2ludGVybmFsL3Byb2JlL3BsYXRmb3JtX3dpbmRvd3MuZ28KKysrIGIvaW50ZXJuYWwvcHJvYmUvcGxhdGZvcm1fd2luZG93cy5nbwpAQCAtMjk3LDU2ICsyOTcsMTMgQEAKIAkiWERHX0NPTkZJR19ESVJTIjogdHJ1ZSwgIlhER19EQVRBX0RJUlMiOiB0cnVlLAogfQogCi0vLyBPbmVTaGVsbCBlbmRzIGFuIGVudHJ5IG9mIFBBVEggdGhhdCBhIHNoZWxsIGNhbiBwYXNzIG92ZXIsIHdoaWNoIGlzIGV2ZXJ5IG9uZSB0aGF0Ci0vLyBpcyBub3Qgd3JpdHRlbiBwbGFpbmx5LiBObyBvdGhlciBlbnRyeSBlbmRzIHNvLiBNRUFTVVJFRCBvbiBXaW5kb3dzIDEwIGFuZCBTZXJ2ZXIKLS8vIDIwMjU6IFBvd2VyU2hlbGwgcGFzc2VzIG92ZXIgb25lIHdpdGggcXVvdGVzLCB0aGUgQ29tbWFuZCBQcm9tcHQgb3ZlciBvbmUgd2l0aCBhCi0vLyBzcGFjZSBpbiBmcm9udCBhbmQsIG9uIFdpbmRvd3MgMTAsIG92ZXIgb25lIHRoYXQgc3RhcnRzIHdpdGggXFw/XCwgYW5kIGJvdGggb3ZlcgotLy8gb25lIHdpdGggYSBzcGFjZSBhdCBpdHMgZW5kLCB3aGVyZSBvdGhlciBwcm9ncmFtcyBsb29rLgorLy8gT25lU2hlbGwgZW5kcyBhbiBlbnRyeSBvZiBQQVRIIHRoYXQgbm90IGV2ZXJ5IHNoZWxsIHRha2VzLCBhbmQgbm8gb3RoZXIgZW50cnkKKy8vIGVuZHMgc28uIE1FQVNVUkVEIG9uIFdpbmRvd3MgMTAgYW5kIFNlcnZlciAyMDI1OiBQb3dlclNoZWxsIHBhc3NlcyBvdmVyIG9uZSBpbgorLy8gcXVvdGVzLCB0aGUgQ29tbWFuZCBQcm9tcHQgb3ZlciBvbmUgd2l0aCBhIHNwYWNlIGluIGZyb250IGFuZCwgb24gV2luZG93cyAxMCwgb3ZlcgorLy8gb25lIHRoYXQgc3RhcnRzIHdpdGggXFw/XC4KIGNvbnN0IE9uZVNoZWxsID0gIi8uIgogCi12YXIgZGV2aWNlUGF0aCA9IHJlZ2V4cC5NdXN0Q29tcGlsZShgXltcXC9dezJ9Wz8uXVtcXC9dYCkKLQotLy8gcGF0aEZvbGRlcnMgYXJlIHRoZSBlbnRyaWVzIG9mIGEgUEFUSCBhcyBzY2ggd3JpdGVzIHRoZW0uIFRvIHRoZSBDb21tYW5kIFByb21wdCBhIDsKLS8vIGJldHdlZW4gcXVvdGVzIGlzIHBhcnQgb2YgYSBuYW1lLCBhbmQgYSBxdW90ZSB3aXRob3V0IGl0cyBwYWlyIHRha2VzIGFsbCB0aGF0Ci0vLyBmb2xsb3dzIChNRUFTVVJFRCkuIFRvIHRoZSBvdGhlcnMgZWFjaCA7IGVuZHMgYW4gZW50cnkuIEJvdGggcmVhZGluZ3MgY291bnQuCi1mdW5jIHBhdGhGb2xkZXJzKHYgc3RyaW5nKSAoZGlycyBbXXN0cmluZykgewotCWFkZCA6PSBmdW5jKGVudHJ5IHN0cmluZywgb2RkIGJvb2wpIHsKLQkJcGxhaW4gOj0gc3RyaW5ncy5UcmltU3BhY2Uoc3RyaW5ncy5SZXBsYWNlQWxsKGVudHJ5LCBgImAsICIiKSkKLQkJZCA6PSBmcm9tU2Vzc2lvbihwbGFpbikKLQkJaWYgc3RyaW5ncy5Db250YWlucyhkLCAiOiIpIHsgLy8gQzp0b29scyBpcyBhIGZvbGRlciB0b28sIGFuZCBvbmUgdGhhdCBzY2ggY2Fubm90IG5hbWUKLQkJCWlmIHN0cmluZ3MuQ29udGFpbnMoZW50cnksICI7IikgewotCQkJCXJldHVybiAvLyBubyBmb2xkZXIncyBuYW1lIGhhcyBib3RoCi0JCQl9Ci0JCQlkID0gc3RyaW5ncy5UcmltUHJlZml4KHN0cmluZ3MuUmVwbGFjZUFsbChkLCAiOiIsICI/IiksICIvIikKLQkJfQotCQlpZiBkID09ICIiIHsKLQkJCXJldHVybgotCQl9Ci0JCWlmIG9kZCB8fCBwbGFpbiAhPSBlbnRyeSB8fCBkZXZpY2VQYXRoLk1hdGNoU3RyaW5nKGVudHJ5KSB7Ci0JCQlkICs9IE9uZVNoZWxsCi0JCX0KLQkJZGlycyA9IGFwcGVuZChkaXJzLCBkKQotCX0KLQlzdGFydCwgcXVvdGVkIDo9IDAsIGZhbHNlCi0JZm9yIGkgOj0gMDsgaSA8PSBsZW4odik7IGkrKyB7Ci0JCWlmIGkgPCBsZW4odikgJiYgdltpXSA9PSAnIicgewotCQkJcXVvdGVkID0gIXF1b3RlZAotCQl9Ci0JCWlmIGkgPCBsZW4odikgJiYgKHZbaV0gIT0gJzsnIHx8IHF1b3RlZCkgewotCQkJY29udGludWUKLQkJfQotCQl3aG9sZSA6PSB2W3N0YXJ0OmldCi0JCXN0YXJ0ID0gaSArIDEKLQkJZW50cmllcyA6PSBzdHJpbmdzLlNwbGl0KHdob2xlLCAiOyIpCi0JCWlmIGxlbihlbnRyaWVzKSA+IDEgewotCQkJYWRkKHdob2xlLCB0cnVlKQotCQl9Ci0JCWZvciBfLCBlIDo9IHJhbmdlIGVudHJpZXMgewotCQkJYWRkKGUsIGxlbihlbnRyaWVzKSA+IDEpCi0JCX0KLQl9Ci0JcmV0dXJuIGRpcnMKLX0KK3ZhciBvbmVTaGVsbCA9IHJlZ2V4cC5NdXN0Q29tcGlsZShgInxeXHMrXFN8XltcXC9dezJ9Wz8uXVtcXC9dYCkKIAogLy8gb3VyRW52IHdyaXRlcyB0aGUgbmFtZXMgb2YgdmFyaWFibGVzIGluIGNhcGl0YWxzLCBzaW5jZSBjYXNlIG1lYW5zIG5vdGhpbmcKIC8vIHRvIFdpbmRvd3MsIGV4Y2VwdCBucG0ncyBhbmQgcG5wbSdzLCB3aGljaCB0aG9zZSBsb29rIGZvciBpbiBhbnkgY2FzZS4gSXQKQEAgLTM3MSwxNCArMzI4LDE3IEBACiAJCX0KIAkJaWYgbGlzdHNba10gewogCQkJdmFyIGRpcnMgW11zdHJpbmcKLQkJCWlmIGsgPT0gIlBBVEgiIHsKLQkJCQlkaXJzID0gcGF0aEZvbGRlcnModikKLQkJCX0gZWxzZSB7Ci0JCQkJZm9yIF8sIGVudHJ5IDo9IHJhbmdlIHN0cmluZ3MuU3BsaXQodiwgIjsiKSB7Ci0JCQkJCWlmIGQgOj0gZnJvbVNlc3Npb24oc3RyaW5ncy5UcmltKHN0cmluZ3MuVHJpbVNwYWNlKGVudHJ5KSwgYCJgKSk7IGQgIT0gIiIgJiYgIXN0cmluZ3MuQ29udGFpbnMoZCwgIjoiKSB7Ci0JCQkJCQlkaXJzID0gYXBwZW5kKGRpcnMsIGQpCisJCQlmb3IgXywgZW50cnkgOj0gcmFuZ2Ugc3RyaW5ncy5TcGxpdCh2LCAiOyIpIHsKKwkJCQlkIDo9IGZyb21TZXNzaW9uKHN0cmluZ3MuVHJpbShzdHJpbmdzLlRyaW1TcGFjZShlbnRyeSksIGAiYCkpCisJCQkJaWYgayA9PSAiUEFUSCIgeyAvLyBDOnRvb2xzIGlzIGEgZm9sZGVyIHRvbywgYW5kIG9uZSB0aGF0IHNjaCBjYW5ub3QgbmFtZQorCQkJCQlkID0gc3RyaW5ncy5SZXBsYWNlQWxsKGQsICI6IiwgIj8iKQorCQkJCQlpZiBkICE9ICIiICYmIG9uZVNoZWxsLk1hdGNoU3RyaW5nKGVudHJ5KSB7CisJCQkJCQlkICs9IE9uZVNoZWxsCiAJCQkJCX0KIAkJCQl9CisJCQkJaWYgZCAhPSAiIiAmJiAhc3RyaW5ncy5Db250YWlucyhkLCAiOiIpIHsKKwkJCQkJZGlycyA9IGFwcGVuZChkaXJzLCBkKQorCQkJCX0KIAkJCX0KIAkJCXYgPSBzdHJpbmdzLkpvaW4oZGlycywgIjoiKQogCQl9IGVsc2UgaWYgayAhPSAiSE9NRVBBVEgiIHsgLy8gdGhhdCBvbmUgYmVsb25ncyB0byBIT01FRFJJVkUKLS0tIGEvaW50ZXJuYWwvcHJvYmUvc2NyaXB0cy5nbworKysgYi9pbnRlcm5hbC9wcm9iZS9zY3JpcHRzLmdvCkBAIC0yMzksMTggKzIzOSwxMiBAQAogZnVuYyAoc2VhcmNoICp0b29sU2VhcmNoKSBuYW1lZEdsb2JhbHMoaG9tZSBzdHJpbmcsIGVudiBtYXBbc3RyaW5nXXN0cmluZykgW11zdHJpbmcgewogCW5hbWVkIDo9IG1hcFtzdHJpbmddW11zdHJpbmd7fQogCWFkZCA6PSBmdW5jKGtleSwgdmFsdWUgc3RyaW5nKSB7Ci0JCXZhbHVlID0gbnBtVmFyaWFibGUuUmVwbGFjZUFsbFN0cmluZ0Z1bmModmFsdWUsIGZ1bmModiBzdHJpbmcpIHN0cmluZyB7Ci0JCQluYW1lIDo9IG5wbVZhcmlhYmxlLkZpbmRTdHJpbmdTdWJtYXRjaCh2KVsxXQotCQkJaWYgXywgb2sgOj0gZW52W25hbWVdOyBvbldpbmRvd3MgJiYgIW9rIHsKLQkJCQluYW1lID0gc3RyaW5ncy5Ub1VwcGVyKG5hbWUpCi0JCQl9Ci0JCQlyZXR1cm4gdW5peC5OYXRpdmUoZW52W25hbWVdKQotCQl9KQorCQl2YWx1ZSA9IG5wbVZhcmlhYmxlLlJlcGxhY2VBbGxTdHJpbmdGdW5jKHZhbHVlLCBmdW5jKHYgc3RyaW5nKSBzdHJpbmcgeyByZXR1cm4gdW5peC5OYXRpdmUoZW52W25wbVZhcmlhYmxlLkZpbmRTdHJpbmdTdWJtYXRjaCh2KVsxXV0pIH0pCiAJCWlmIHN0cmluZ3MuSGFzUHJlZml4KHZhbHVlLCAifi8iKSB8fCBvbldpbmRvd3MgJiYgc3RyaW5ncy5IYXNQcmVmaXgodmFsdWUsIGB+XGApIHsKIAkJCXZhbHVlID0gdW5peC5OYXRpdmUoaG9tZSkgKyB2YWx1ZVsxOl0KIAkJfQogCQlpZiB2YWx1ZSAhPSAiIiB7Ci0JCQluYW1lZFtrZXldID0gYXBwZW5kKG5hbWVkW2tleV0sIGNsZWFuQWJzRW52KGZyb21TZXNzaW9uKHZhbHVlKSkpCisJCQluYW1lZFtrZXldID0gYXBwZW5kKG5hbWVkW2tleV0sIGNsZWFuQWJzRW52KHVuaXguRnJvbU5hdGl2ZSh2YWx1ZSkpKQogCQl9CiAJfQogCWZvciBfLCBrIDo9IHJhbmdlIHNsaWNlcy5Tb3J0ZWQobWFwcy5LZXlzKGVudikpIHsKLS0tIGEvaW50ZXJuYWwvdmVyaWZ5L3NoZWxscGF0aC5nbworKysgYi9pbnRlcm5hbC92ZXJpZnkvc2hlbGxwYXRoLmdvCkBAIC0xNDgsMjEgKzE0OCwyMSBAQAogZnVuYyAoYyAqcnVuQ3R4KSBjb3B5R2FwKGkgaW50LCBwIHN0cmluZywgZiB0cnVzdC5QZWVrZWQpICh3aHksIHZpcnQsIGJpbiBzdHJpbmcpIHsKIAlpZiBlIDo9IGMucGF0aEVudHJpZXNbaV07IGUuaGVyZSAmJiBlLnByb2plY3QgewogCQlyZXR1cm4gZnJvbUhlcmUsICIiLCAiIgotCX0gZWxzZSBpZiBlLnByb2plY3QgfHwgYy5wcm9qZWN0RGlyKGZpbGVwYXRoLkRpcihmLlBhdGgpKSB7CisJfSBlbHNlIGlmIGUuaGVyZSB7CisJCS8vIE9ubHkgdGhlIENvbW1hbmQgUHJvbXB0IGxvb2tzIGhlcmUgZmlyc3QuCisJCV8sIG90aGVyLCBvIDo9IGMuc2hlbGxIaXRGcm9tKGkrMSwgcHJvYmUuUHJvZ3JhbU5hbWUocCksIG5pbCkKKwkJaWYgb3RoZXIgIT0gIiIgJiYgKG8uSW5mby5EZXYgIT0gZi5JbmZvLkRldiB8fCBvLkluZm8uSW5vICE9IGYuSW5mby5Jbm8pIHsKKwkJCXJldHVybiAiZnJvbSB0aGUgZm9sZGVyIHlvdSBhcmUgaW4gYXQgdGhlIENvbW1hbmQgUHJvbXB0LCBidXQgIiArIHRydXN0LlF1b3RlKG90aGVyKSArICIgaW4gUG93ZXJTaGVsbCIsICIiLCAiIgorCQl9CisJfQorCWlmIGMucGF0aEVudHJpZXNbaV0ucHJvamVjdCB8fCBjLnByb2plY3REaXIoZmlsZXBhdGguRGlyKGYuUGF0aCkpIHsKIAkJcmV0dXJuIGZyb21Qcm9qZWN0LCAiIiwgIiIKIAl9Ci0JLy8gT25seSB0aGUgQ29tbWFuZCBQcm9tcHQgbG9va3MgZmlyc3QgaW4gdGhlIGZvbGRlciB5b3UgYXJlIGluLCBhbmQgYSBzaGVsbCB0aGF0Ci0JLy8gcGFzc2VzIG92ZXIgb25lIGVudHJ5IGNhbiBwYXNzIG92ZXIgdGhlIG5leHQgdG9vLgotCWZvciBqIDo9IGk7IGogPj0gMCAmJiAoYy5wYXRoRW50cmllc1tqXS5oZXJlIHx8IGMucGF0aEVudHJpZXNbal0ub25lKTsgewotCQl2YXIgb3RoZXIgc3RyaW5nCi0JCXZhciBvIHRydXN0LlBlZWtlZAotCQlpZiBqLCBvdGhlciwgbyA9IGMuc2hlbGxIaXRGcm9tKGorMSwgcHJvYmUuUHJvZ3JhbU5hbWUocCksIG5pbCk7IG90aGVyID09ICIiIHx8IG8uSW5mby5EZXYgPT0gZi5JbmZvLkRldiAmJiBvLkluZm8uSW5vID09IGYuSW5mby5Jbm8gewotCQkJY29udGludWUKLQkJfQotCQlpZiBjLnBhdGhFbnRyaWVzW2ldLmhlcmUgewotCQkJcmV0dXJuICJmcm9tIHRoZSBmb2xkZXIgeW91IGFyZSBpbiBhdCB0aGUgQ29tbWFuZCBQcm9tcHQsIGJ1dCAiICsgdHJ1c3QuUXVvdGUob3RoZXIpICsgIiBpbiBQb3dlclNoZWxsIiwgIiIsICIiCisJaWYgYy5wYXRoRW50cmllc1tpXS5vbmUgeworCQlfLCBvdGhlciwgbyA6PSBjLnNoZWxsSGl0RnJvbShpKzEsIHByb2JlLlByb2dyYW1OYW1lKHApLCBuaWwpCisJCWlmIG90aGVyICE9ICIiICYmIChvLkluZm8uRGV2ICE9IGYuSW5mby5EZXYgfHwgby5JbmZvLklubyAhPSBmLkluZm8uSW5vKSB7CisJCQlyZXR1cm4gImZyb20gIiArIHRydXN0LlF1b3RlKHApICsgIiwgb3IgZnJvbSAiICsgdHJ1c3QuUXVvdGUob3RoZXIpICsgIiBpbiBhIHNoZWxsIHRoYXQgcGFzc2VzIG92ZXIgdGhlIGZpcnN0IGZvbGRlci4gUEFUSCBoYXMgdGhhdCBmb2xkZXIgaW4gcXVvdGVzLCBhZnRlciBhIHNwYWNlIG9yIHdpdGggXFxcXD9cXCBpbiBmcm9udCIsICIiLCAiIgogCQl9Ci0JCXJldHVybiAiZnJvbSAiICsgdHJ1c3QuUXVvdGUocCkgKyAiLCBvciBmcm9tICIgKyB0cnVzdC5RdW90ZShvdGhlcikgKyAiIGluIGEgc2hlbGwgdGhhdCBwYXNzZXMgb3ZlciB0aGUgZmlyc3QgZm9sZGVyLiBQQVRIIGRvZXMgbm90IGhhdmUgdGhhdCBmb2xkZXIgaW4gdGhlIHBsYWluIGZvcm06IGl0IGlzIGluIHF1b3RlcywgaGFzIGEgc3BhY2UgYmVmb3JlIG9yIGFmdGVyIGl0LCBvciBcXFxcP1xcIGluIGZyb250IiwgIiIsICIiCiAJfQogCWlmIGgsIG9rIDo9IGMuc2hlbGxGaWxlKHAsIHByb2JlLkhlYWRPZlNjcmlwdCk7IG9rICYmIHByb2JlLkNvcHlPZldpbmRvd3MoYy5vcHRzLlJlc29sdmVyLCBoKSB7CiAJCXJldHVybiBmcm9tV2luZG93cyArIHRydXN0LlF1b3RlKHApLCAiIiwgIiIK'
$ErrorActionPreference = 'Continue'
$utf8 = [Text.UTF8Encoding]::new($false)
New-Item -ItemType Directory -Force C:\t, C:\marks, C:\only | Out-Null
icacls C:\marks /grant '*S-1-1-0:(OI)(CI)M' | Out-Null
[IO.File]::WriteAllBytes('C:\t\back.patch', [Convert]::FromBase64String($patch))
git apply --ignore-whitespace C:\t\back.patch; "the earlier files: $LASTEXITCODE"; git diff --stat | Select-Object -Last 1
go build -o C:\sch\sch-earlier.exe ./cmd/sch; "build $LASTEXITCODE"
git checkout -q -- internal
[IO.File]::WriteAllText('C:\t\mark.go', @'
package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	exe, _ := os.Executable()
	os.WriteFile(fmt.Sprintf(`C:\marks\%d.txt`, os.Getpid()), []byte("started "+exe+" "+strings.Join(os.Args[1:], " ")), 0o666)
}
'@, $utf8)
go build -o C:\t\mark.exe C:\t\mark.go
icacls C:\t /grant 'Users:(OI)(CI)RX' /T | Out-Null
$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser second -Password $secret | Out-Null; Add-LocalGroupMember -Group Users -Member second
$c = [pscredential]::new("$env:COMPUTERNAME\second", $secret)
Start-Process cmd.exe -Credential $c -WorkingDirectory C:\ -Wait -ArgumentList '/d /c "mkdir C:\dev & copy C:\t\mark.exe C:\dev\node.exe"'
New-Item -ItemType Directory 'C:\dev;v2' | Out-Null
foreach ($d in 'C:\dev;v2', 'C:\only') { icacls $d /inheritance:r /grant "$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null }
"owner of C:\dev: $((Get-Acl C:\dev).Owner)"
[IO.File]::WriteAllText("$PWD\zz.py", @'
import glob, json, os, re, shutil, subprocess, sys, time
from pathlib import Path
NOW, EARLIER = r"C:\sch\sch.exe", r"C:\sch\sch-earlier.exe"
HOME = Path(os.environ["USERPROFILE"])
KEEP = r"(?i)(ALLUSERSPROFILE|APPDATA|CommonProgram.*|COMPUTERNAME|ComSpec|HOMEDRIVE|HOMEPATH|LOCALAPPDATA|LOGONSERVER|NUMBER_OF_PROCESSORS|OS|PATH|PATHEXT|PROCESSOR_.*|ProgramData|ProgramFiles.*|ProgramW6432|PSModulePath|PUBLIC|SystemDrive|SystemRoot|TEMP|TMP|USERDOMAIN.*|USERNAME|USERPROFILE|windir)"
env = {k.upper(): v for k, v in os.environ.items() if re.fullmatch(KEEP, k)}
PIP, NPM = "pip native age gate", "npm lifecycle scripts blocked"
SYS = env["SYSTEMROOT"] + r"\System32"; PS = SYS + r"\WindowsPowerShell\v1.0\powershell.exe"
def run(*cmd, cwd=HOME, **more):
    return subprocess.run(cmd, cwd=cwd, env={**env, **more}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
def rows(sch=NOW, **more):
    t = time.time(); p = run(sch, "verify", "--json", **more)
    if not p.stdout.startswith("{"): print("NO ROWS", p.stdout[-500:], p.stderr[-500:]); return {}, 0
    return {r["protection"]: r for r in json.loads(p.stdout)["rows"]}, time.time() - t
def marks():
    out = sorted({open(f).read() for f in glob.glob(r"C:\marks\*")})
    for f in glob.glob(r"C:\marks\*"): os.remove(f)
    return out
newer, older = HOME / "newer", HOME / "older"
npm = shutil.which("npm"); nodedir = os.path.dirname(shutil.which("node"))
for cmd in ([sys.executable, "-m", "venv", str(newer)], [str(newer / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==26.3.1"], [sys.executable, "-m", "venv", str(older)], [str(older / "Scripts/python.exe"), "-m", "pip", "install", "-q", "pip==25.0.1"],
  [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", str(HOME / "programs"), "pnpm@11.29.1"], [npm, "install", "-g", "--no-audit", "--no-fund", "--loglevel=error", "--prefix", r"C:\tools\node", "npm@12"]):
    if (p := run(*cmd)).returncode: print("SETUP", cmd, p.stdout, p.stderr)
full = env["PATH"]
shutil.copy(nodedir + r"\node.exe", r"C:\only"); os.rename(nodedir, nodedir + "-off")

print("== a folder with a semicolon in its name, node only on PATH"); marks()
base = rf"{HOME}\programs;C:\only;{SYS}"
q = '"C:\\dev;v2";' + base
for name, cmd in {"cmd": [env["COMSPEC"], "/d", "/c", "pnpm --version"], "powershell": [PS, "-NoProfile", "-Command", "pnpm --version"], "python": [sys.executable, "-c", "import shutil; print(shutil.which('node'))"]}.items():
    p = run(*cmd, PATH=q); print(name, p.stdout.split(), "marks", marks())
for sch in (NOW, EARLIER):
    for name, path in {"plain, the folder of the second account": "C:\\dev;" + base, "in quotes": q}.items():
        for what in ("preflight", "apply", "verify", "remove"):
            p = run(sch, what, PATH=path); print(sch, "|", name, "|", what, "exit", p.returncode, "marks", marks())

print("== a prefix from the environment, and what a project then runs")
g = HOME / "g"; (g / "etc").mkdir(parents=True); (g / "etc/npmrc").write_text("ignore-scripts=true\n")
proj = HOME / "proj"; proj.mkdir(); (proj / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0", "scripts": {"install": "echo x> C:\\marks\\install-script-of-the-project.txt"}}))
path = rf"C:\tools\node;C:\only;{SYS}"
for var, val in (("NPM_CONFIG_PREFIX", str(g)), ("NPM_CONFIG_GLOBALCONFIG", str(g / "etc/npmrc"))):
    more = {"PATH": path, var: val}
    def asked():
        a = run(env["COMSPEC"], "/d", "/c", "npm config get ignore-scripts", **more).stdout.split()
        p = run(env["COMSPEC"], "/d", "/c", "npm install --no-audit --no-fund", cwd=proj, **more); return a, "npm install exit", p.returncode, [os.path.basename(f) for f in glob.glob(r"C:\marks\*")], marks() and None
    for sch in (EARLIER, NOW):
        print(var, sch, "| before apply:", asked())
        p = run(sch, "apply", **more); print("   apply exit", p.returncode, "| notes on scripts:", [l[:170] for l in p.stdout.splitlines() if "install scripts" in l], "| after:", asked())
        run(sch, "remove", **more)
os.rename(nodedir + "-off", nodedir)

print("== a quote without its pair in front of PATH")
good, old = str(newer / "Scripts"), str(older / "Scripts")
print("apply", run(NOW, "apply", PATH=good + ";" + full).returncode)
long = good + ";" + full
stray = 'C:\\Program Files\\Some Tool";' + long
for name, cmd in {"cmd": [env["COMSPEC"], "/d", "/c", "go version & python --version"], "powershell": [PS, "-NoProfile", "-Command", "(Get-Command go).Source; (Get-Command python).Source"], "where": [SYS + r"\where.exe", "go"], "python": [sys.executable, "-c", "import shutil; print(shutil.which('go'), shutil.which('python'))"]}.items():
    print(name, run(*cmd, PATH=stray).stdout.splitlines())
for sch in (EARLIER, NOW):
    ref, t1 = rows(sch, PATH=long); r, t2 = rows(sch, PATH=stray); r3, t3 = rows(sch, PATH=";".join(f"C:\\none\\{i}" for i in range(300)) + ";" + long); r4, t4 = rows(sch, PATH=";".join([f'"{good}"'] * 300) + ";" + long)
    print(sch, f"seconds: usual {t1:.1f}, stray quote {t2:.1f}, 300 more {t3:.1f}, 300 times the same in quotes {t4:.1f}")
    for n, x in r.items():
        if x["status"] != ref[n]["status"]: print("    ", n, ref[n]["status"], "->", x["status"], x["detail"][:330])
    x = rows(sch, PATH='C:\\none";' + f"{good};{old};{nodedir};{SYS}")[0][PIP]; print("     two Pythons behind it:", x["status"], x["detail"][:200])

print("== a program of a project behind a folder in quotes")
clone = HOME / "clone"; (clone / ".git").mkdir(parents=True); (clone / "bin").mkdir(); shutil.copy(r"C:\t\mark.exe", clone / "bin/git.exe")
vcs = r"C:\Program Files\Git\cmd"
for name, path in {"plain": f"{vcs};{clone}\\bin;{good};{nodedir};{SYS}", "project first": f"{clone}\\bin;{vcs};{good};{nodedir};{SYS}", "in quotes": f'"{vcs}";{clone}\\bin;{good};{nodedir};{SYS}'}.items():
    p = run(PS, "-NoProfile", "-Command", "Split-Path (Get-Command git).Source", PATH=path).stdout.strip()
    r, _ = rows(PATH=path); print(name, "- powershell takes the one in", p, {n: x["status"] for n, x in r.items() if n in (PIP, NPM)}, r[NPM]["detail"][:160]); marks()

print("== a settings file that others can change")
run(NOW, "remove", PATH=good + ";" + full)
rc = HOME / ".npmrc"; rc.write_text("fund=false\n//registry.npmjs.org/:_authToken=0123\n")
subprocess.run(["icacls", str(rc), "/grant", "*S-1-5-32-545:M"], capture_output=True)
for how in ("preflight", "apply"):
    p = run(NOW, how, PATH=good + ";" + full); print(how, "exit", p.returncode, [l for l in (p.stdout + p.stderr).splitlines() if ".npmrc" in l or "refused  " in l][:6])
print(subprocess.run(["icacls", str(rc)], capture_output=True, text=True).stdout, [l for l in rc.read_text().splitlines() if "fund" in l or "Token" in l])
p = run(NOW, "remove", PATH=good + ";" + full); print("remove", p.returncode); print(subprocess.run(["icacls", str(rc)], capture_output=True, text=True).stdout, rc.read_text())
'@, $utf8)
python zz.py
exit 0
