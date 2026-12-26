# Pinned vendor images. The entry point clears all inherited environment variables.
set -eu
test "$(id -u)" = 1001
test "$PWD" = /home/lab
test "$(ls /sys/class/net)" = lo
export PATH=/usr/local/go/bin:/usr/local/cargo/bin:/usr/share/maven/bin:/opt/gradle/bin:/opt/java/openjdk/bin:$PATH
export MAVEN_OPTS="-Duser.home=$HOME" GRADLE_USER_HOME="$HOME/.gradle"
export RUSTUP_HOME=/usr/local/rustup CARGO_HOME="$HOME/.cargo"
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
export DOTNET_NUGET_SIGNATURE_VERIFICATION=true NUGET_CERT_REVOCATION_MODE=offline
case $1 in
    go|cargo|cooldown) exec python3 -B -E -s /suite/native.py "$1" "$2" ;;
    maven) mvn -version | grep -F "Apache Maven $2 " ;;
    nuget) test "$(dotnet --version)" = "$2" ;;
    gradle) gradle --version | grep -Fx "Gradle $2" ;;
esac
/opt/sch apply --home-only >/dev/null
. "/suite/$1.sh"
