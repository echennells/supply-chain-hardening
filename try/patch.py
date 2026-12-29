import sys
def sub(f, a, b):
    s = open(f, encoding="utf-8").read(); assert s.count(a) == 1, (f, s.count(a)); open(f, "w", encoding="utf-8", newline="\n").write(s.replace(a, b))
sub("internal/sys/sys_windows.go", "name, access|windows.WRITE_DAC, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)", "name, access|windows.WRITE_DAC|windows.DELETE, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE, sd)")
sub("internal/sys/sys_windows.go", "\tif !own {\n\t\treturn nil\n\t}\n", "\t_ = own\n")
