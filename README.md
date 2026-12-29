# Measurements on Windows

Which settings files and variables do the package managers read on Windows?
`trace.py` runs each real tool in an empty project while Process Monitor
records the files it looks for. The results are the basis for Windows support
in `sch`. Nothing here is part of the program.

`same.py` runs the offline tests of `sch` for Linux on Windows, through
`shim.py`, and compares the results with the Linux table. `jvm.py` covers
Maven, Gradle, NuGet and `gem install`. `as-user.ps1` runs `effect.py` as an
ordinary account. `sch` does not run on Windows yet, so `helper/main.go`
writes the files that it would write.
