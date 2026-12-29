Copy-Item try/sys_windows_test.go internal/sys/sys_windows_test.go -Force
go test -count=1 -v -run 'TestGiven|TestModes|TestNewEntries|TestKeepRights|TestOwners' ./internal/sys
