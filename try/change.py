file = "internal/probe/platform_windows.go"
text = open(file, encoding="utf-8", newline="").read()
old = ' || within(strings.ToLower(path), strings.ToLower(programFolder())+"/windowsapps")'
assert text.count(old) == 1
open(file, "w", encoding="utf-8", newline="").write(text.replace(old, ""))
file = "internal/verify/python_startup.go"
text = open(file, encoding="utf-8", newline="").read()
old = ' and hasattr(sys.stdout, "reconfigure")'
assert text.count(old) == 1
open(file, "w", encoding="utf-8", newline="").write(text.replace(old, ""))
