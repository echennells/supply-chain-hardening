go vet ./...
"exit vet $LASTEXITCODE"
go test ./internal/sys ./internal/trust ./internal/safefs ./internal/composer ./internal/envfile ./internal/gemrc ./internal/goenv ./internal/npmrc ./internal/policy ./internal/probe ./internal/report ./internal/selfcheck ./internal/sources ./internal/verify 2>&1
"exit go $LASTEXITCODE"
