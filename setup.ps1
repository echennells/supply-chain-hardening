# setup.ps1 GROUP: the tools that the image does not have, at fixed versions
param([string]$Group)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force C:\tools, C:\m | Out-Null
Invoke-WebRequest https://download.sysinternals.com/files/ProcessMonitor.zip -OutFile C:\tools\procmon.zip
Expand-Archive C:\tools\procmon.zip C:\tools\procmon
$sig = Get-AuthenticodeSignature C:\tools\procmon\Procmon64.exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'Process Monitor is not signed by Microsoft' }
if ($Group -eq 'js') {
  $tools = @{ npm11 = 'npm@11.19.1'; npm12 = 'npm@12.2.3'; pnpm10 = 'pnpm@10.34.10'; pnpm11 = 'pnpm@11.29.1'; pnpm12 = 'pnpm@12.29.0'
              yarn4 = '@yarnpkg/cli-dist@4.19.0'; bun = 'bun@1.4.5'; deno = 'deno@2.9.9' }
  $jobs = foreach ($t in $tools.GetEnumerator()) {
    Start-Job -ArgumentList $t.Key, $t.Value { param($dir, $pkg)
      New-Item -ItemType Directory -Force "C:\tools\js\$dir" | Out-Null; Set-Location "C:\tools\js\$dir"; '{}' | Set-Content package.json
      npm install --no-audit --no-fund --loglevel=error $pkg 2>&1; "$pkg exit $LASTEXITCODE" } }
  $jobs | Wait-Job | Receive-Job
}
if ($Group -eq 'py') {
  python -m venv C:\tools\uv; C:\tools\uv\Scripts\python -m pip install -q uv==0.13.15
  python -m venv C:\tools\poetry; C:\tools\poetry\Scripts\python -m pip install -q poetry==2.5.3
}
if ($Group -eq 'more') { gem install bundler -v 4.1.2 --no-document; bundle --version }
