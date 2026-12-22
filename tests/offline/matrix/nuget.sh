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
