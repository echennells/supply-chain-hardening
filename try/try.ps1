python -B try/changed.py quiet; cd C:\changed; go test ./internal/winvars ./internal/probe | Select-String "^(---|ok|FAIL|\s+\S+_test)"
