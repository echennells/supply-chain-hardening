set -eu
# Exercise the signature requirement with an unsigned, self-built package.
config=$HOME/.nuget/NuGet/NuGet.Config
test -s "$config"
mkdir feed
dotnet new classlib -n LabFixture --no-restore >/dev/null
dotnet pack LabFixture -o "$HOME/feed" --source "$HOME/feed" -p:NuGetAudit=false >pack.log 2>&1 || { tail -12 pack.log; exit 1; }
dotnet new classlib -n Consumer --no-restore >/dev/null
sed -i '/<\/Project>/i\  <ItemGroup><PackageReference Include="LabFixture" Version="1.0.0" /></ItemGroup>' Consumer/Consumer.csproj
sed 's/key="signatureValidationMode" value="require"/key="signatureValidationMode" value="accept"/' "$config" > relaxed.config
restore() {
    dotnet restore Consumer --no-cache --force --source "$HOME/feed" --packages "$HOME/$1" \
        -p:NuGetAudit=false --configfile "$2" >"$1.log" 2>&1
}
restore relaxed relaxed.config || { tail -12 relaxed.log; exit 1; }
test -f relaxed/labfixture/1.0.0/labfixture.1.0.0.nupkg
if restore required "$config"; then echo 'unexpected unsigned restore'; exit 1; fi
grep -q 'NU3004' required.log || { tail -12 required.log; exit 1; }
echo "SDK $2, $(dotnet nuget --version | tail -1), unsigned package refused"

# Use conventional config discovery in a separate project with a fresh package
# directory. Test a regular login without a signature environment override.
unset DOTNET_NUGET_SIGNATURE_VERIFICATION
ordinary() {
    dotnet restore Consumer --no-cache --force --source "$HOME/feed" --packages "$HOME/$1" \
        -p:NuGetAudit=false >"$1.log" 2>&1
}
if ordinary discovered; then echo 'unsigned restore with default discovery'; exit 1; fi
grep -q 'NU3004' discovered.log || { tail -12 discovered.log; exit 1; }
test ! -f discovered/labfixture/1.0.0/labfixture.1.0.0.nupkg
cp relaxed.config Consumer/NuGet.Config
ordinary project || { tail -12 project.log; exit 1; }
cmp feed/LabFixture.1.0.0.nupkg project/labfixture/1.0.0/labfixture.1.0.0.nupkg
echo "SDK $2 rejected by home settings and accepted with a local project override"
