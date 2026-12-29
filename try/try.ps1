$env:GOFLAGS = '-mod=readonly'
"== with the repairs"
go vet ./internal/sys ./internal/trust ./internal/safefs ./internal/probe
go test ./internal/sys ./internal/safefs ./internal/probe ./internal/verify 2>&1
"== links without theirs"
Copy-Item internal/trust/trust.go new.txt; Copy-Item try/old/trust.go.txt internal/trust/trust.go
go test ./internal/safefs 2>&1
Copy-Item new.txt internal/trust/trust.go
"== rights without theirs"
Copy-Item try/old/sys_windows.go.txt internal/sys/sys_windows.go
go test ./internal/sys 2>&1
"exit"
