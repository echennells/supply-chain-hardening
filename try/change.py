for file, old, new in (
    ("internal/sys/sys_windows.go", '\tfor _, name := range []string{target, `\\\\?\\` + target}', '\tif len(target) == 2 { // subst X: C:\\ leaves C:\n\t\ttarget += `\\`\n\t}\n\tfor _, name := range []string{target, `\\\\?\\` + target}'),
    ("internal/probe/scripts.go", '\t\tswitch value = cleanAbsEnv(unix.FromNative(value)); {', '\t\tif onWindows {\n\t\t\tvalue = strings.ReplaceAll(value, `\\`, "/")\n\t\t}\n\t\tswitch value = cleanAbsEnv(unix.FromNative(value)); {'),
):
    text = open(file, encoding="utf-8", newline="").read()
    assert text.count(old) == 1, file
    open(file, "w", encoding="utf-8", newline="").write(text.replace(old, new))
