package main

import "os"

// Windows has no job control, and sch no root side there.
var inherited []os.Signal

func ttouToDefault() error { return nil }
