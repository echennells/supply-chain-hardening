$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force zzprobe | Out-Null
Copy-Item try\probe_test.go zzprobe\
go test ./zzprobe/ -run 'BelowAJunction|OtherTags' -v -count=1 2>&1
exit 0
