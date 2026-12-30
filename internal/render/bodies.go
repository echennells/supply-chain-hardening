// Code assembled from v2's task bodies (tasks/*.yml `content:` and SCH_UCF_BODY):
// the text is theirs, byte for byte, unless a comment here says otherwise.
// TestRenderMatchesV2 compares the output with what ansible-core rendered from
// the tasks.

package render

// mavenBody is the ~/.m2/settings.xml body of tasks/maven.yml, but for its
// mirror. DECISION FOR ERIC: v2's role has <mirrorOf>*</mirrorOf>, which sends
// every repository to Central. A project with a repository of its company or
// JitPack then stops building, also with everything in the local cache. This
// refuses http repositories and leaves the others alone, as action/harden.sh
// does with another address in the mirror.
const mavenBody = `<!-- Managed by ansible-supply-chain-security -->
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
          xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.2.0
          https://maven.apache.org/xsd/settings-1.2.0.xsd">
  <!-- Refuse every http repository. An https repository that a project
       names stays in use, and Maven asks Central before it. Maven before
       3.8.1 does not know external:http:* and blocked: it warns about
       the tag 'blocked' and uses an http repository (MEASURED, 3.6.3).
       Nothing is fetched from the address below, which Maven's own
       settings have for this as well: with Central's address Maven says
       "not found in Central" (MEASURED, 3.10.0) and not which repository
       it refused. -->
  <mirrors>
    <mirror>
      <id>central-https-only</id>
      <url>http://0.0.0.0/</url>
      <mirrorOf>external:http:*</mirrorOf>
      <blocked>true</blocked>
    </mirror>
  </mirrors>
  <!-- Refuse an artifact whose content does not match its published
       checksum (Maven's default is 'warn', which installs it anyway).
       Maven keeps TWO repository lists: <repositories> for dependencies
       and <pluginRepositories> for plugins. The super POM declares
       'central' in both, so redefining it only under <repositories>
       left plugin jars - code that runs inside the build - on 'warn'.
       MEASURED (maven 3.9.11, a plugin jar served with a wrong .sha1):
       two checksum WARNINGs and BUILD SUCCESS; a dependency jar with a
       wrong .sha1 failed the build. This is for Central only: another
       repository keeps the policy that the project gives it.
       Both entries also restore the super POM's
       <snapshots><enabled>false</enabled>: a redefinition without it
       turned snapshot lookups on Central back on (MEASURED: a
       1.0-SNAPSHOT dependency resolved from Central with this file and
       was not looked up there with no settings at all). The plugin
       entry keeps the super POM's releases updatePolicy=never. -->
  <profiles>
    <profile>
      <id>strict-checksums</id>
      <repositories>
        <repository>
          <id>central</id>
          <url>https://repo.maven.apache.org/maven2</url>
          <releases>
            <checksumPolicy>fail</checksumPolicy>
          </releases>
          <snapshots>
            <enabled>false</enabled>
          </snapshots>
        </repository>
      </repositories>
      <pluginRepositories>
        <pluginRepository>
          <id>central</id>
          <url>https://repo.maven.apache.org/maven2</url>
          <releases>
            <updatePolicy>never</updatePolicy>
            <checksumPolicy>fail</checksumPolicy>
          </releases>
          <snapshots>
            <enabled>false</enabled>
          </snapshots>
        </pluginRepository>
      </pluginRepositories>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>strict-checksums</activeProfile>
  </activeProfiles>
</settings>
`

// nugetBody is the NuGet.Config body of tasks/nuget.yml.
const nugetBody = `<?xml version="1.0" encoding="utf-8"?>
<!-- Managed by ansible-supply-chain-security -->
<configuration>
  <!-- Clear inherited sources, only allow official nuget.org -->
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
  </packageSources>
  <config>
    <!-- Require signed packages -->
    <add key="signatureValidationMode" value="require" />
  </config>
  <!-- signatureValidationMode=require with NO trustedSigners refuses
       EVERY package, so the operator's only recovery is to delete the
       key. The action side has always carried this block; the role did
       not, which was a parity gap rather than a deliberate choice. It
       matters more now: the role exports
       DOTNET_NUGET_SIGNATURE_VERIFICATION=true (see
       templates/supply-chain-env.sh.j2), which turns enforcement on for
       the 6.x tier where the config key alone was inert (MEASURED:
       6.0.428). Fingerprint is nuget.org's repository signing
       certificate, identical to the one in action/harden.sh. -->
  <!-- nuget.org ROTATES this certificate. All three fingerprints must be listed or
       packages signed under a rotation we do not trust fail with NU3034 and the
       install is refused — signatureValidationMode=require makes that fatal.
       SOURCE OF TRUTH: nuget.org's repository-signatures index,
         https://api.nuget.org/v3-index/repository-signatures/5.0.0/index.json
       These three SHA-256 fingerprints match the three it lists, exactly (checked
       2026-11-19); the validity windows below are its notBefore / notAfter.
       THE CURRENT CERTIFICATE EXPIRES 2027-05-18. nuget.org has to rotate before
       then: add the new fingerprint as soon as that index lists it, or every
       package repository-signed after the rotation is refused.
       2024 rotation notice:
         https://devblogs.microsoft.com/dotnet/the-nuget-org-repository-signing-certificate-will-be-updated-as-soon-as-april-8th-2024/ -->
  <trustedSigners>
    <repository name="nuget.org" serviceIndex="https://api.nuget.org/v3/index.json">
      <!-- current: valid 2024-02-23 to 2027-05-18 -->
      <certificate fingerprint="1F4B311D9ACC115C8DC8018B5A49E00FCE6DA8E2855F9F014CA6F34570BC482D" hashAlgorithm="SHA256" allowUntrustedRoot="false" />
      <!-- previous: valid 2021-02-16 to 2024-05-15 -->
      <certificate fingerprint="5A2901D6ADA3D18260B9C6DFE2133C95D74B9EEF6AE0E5DC334C8454D1477DF4" hashAlgorithm="SHA256" allowUntrustedRoot="false" />
      <!-- original (not an intermediate): valid 2018-04-10 to 2021-04-14; kept for packages whose repository signature was made with it -->
      <certificate fingerprint="0E5F38F57DC1BCC806D8494F4F90FBCEDD988B46760709CBEEC6F4219AA6157D" hashAlgorithm="SHA256" allowUntrustedRoot="false" />
    </repository>
  </trustedSigners>
</configuration>
`

// gradleInit is the init script tasks/gradle.yml copies to init.d/supply-chain-security.gradle.
const gradleInit = `// Managed by ansible-supply-chain-security
// Reject any HTTP (non-HTTPS) repository in EVERY scope gradle fetches
// from, not just project repositories (ECH-171). buildscript{} and the
// settings pluginManagement{} fetch and EXECUTE plugin / build-classpath
// code at CONFIGURATION time — exactly the install-time-admission threat
// this project scopes itself to — so leaving them on plaintext http was a
// silent hole. MEASURED (gradle 8.14.3): before this, an http repo in
// buildscript{}, pluginManagement{} or an ivy{} block was accepted while
// only a project maven{} http repo was refused. Ivy repos are now covered
// alongside Maven (the old check matched MavenArtifactRepository only).
// A Maven repository on https can name other addresses for the files
// themselves: artifactUrls (MEASURED, gradle 8.14 and 9.1).
def rejectHttp = { repo ->
    def urls = []
    if (repo instanceof MavenArtifactRepository || repo instanceof IvyArtifactRepository) {
        urls << repo.url
    }
    if (repo instanceof MavenArtifactRepository) {
        urls.addAll(repo.artifactUrls)
    }
    urls.each { url ->
        if ('http'.equalsIgnoreCase(url?.scheme)) {
            throw new GradleException("Insecure HTTP repository blocked: ${url}")
        }
    }
}

// Settings-level repositories: pluginManagement (plugin resolution) and
// the centralized dependencyResolutionManagement (gradle 6.8+).
// beforeSettings is gradle 6+. Guarded by respondsTo() rather than a
// version tier: an init script is CODE, and calling a method this gradle
// lacks is a hard error that fails EVERY build (design-principles Axis 3).
// An older gradle keeps the project + buildscript coverage below.
// Refuse dynamic / changing version selectors (1.+, latest.release,
// -SNAPSHOT): parity with action/harden.sh, which has emitted these two
// since it was written while this file emitted only the HTTP refusal.
//
// Applied to EVERY configuration gradle resolves code from, not only to
// project configurations (CMP 4.6). A plugin is resolved into a SCRIPT
// classpath: plugins{} and buildscript{} in a build script resolve into
// that project's buildscript.configurations, and the same blocks in
// settings.gradle into the settings script's. allprojects{configurations}
// reaches none of them. MEASURED (gradle 8.14.3 and 9.1.0, file:// repo):
// with only project configurations covered, ` + "`" + `id '...' version '1.+'` + "`" + ` in
// plugins{}, a 1.+ buildscript classpath entry, and both forms in
// settings.gradle all resolved and the plugin's code RAN, while a 1.+
// project dependency was refused.
//
// When this fires gradle reports "Resolution strategy disallows usage
// of dynamic versions" (or "... of changing versions"); that refusal
// comes from this file.
//
// Guarded by respondsTo() rather than by a version tier. An init
// script is CODE, not a key/value file: a method this gradle does not
// implement is a hard evaluation error that fails EVERY build on the
// host, not a silently-ignored key (design-principles Axis 3). Asking
// the object what it implements needs no version number at all and
// cannot brick a distro gradle old enough to lack the methods.
def refuseDynamic = { conf ->
    def rs = conf.resolutionStrategy
    if (rs.metaClass.respondsTo(rs, 'failOnDynamicVersions')) {
        rs.failOnDynamicVersions()
    }
    if (rs.metaClass.respondsTo(rs, 'failOnChangingVersions')) {
        rs.failOnChangingVersions()
    }
}

if (gradle.metaClass.respondsTo(gradle, 'beforeSettings')) {
    gradle.beforeSettings { settings ->
        settings.pluginManagement.repositories.all(rejectHttp)
        if (settings.metaClass.respondsTo(settings, 'getDependencyResolutionManagement')) {
            settings.dependencyResolutionManagement.repositories.all(rejectHttp)
        }
        // settings plugins{} / buildscript{}: the settings script classpath
        if (settings.metaClass.respondsTo(settings, 'getBuildscript')) {
            settings.buildscript.configurations.all(refuseDynamic)
        }
    }
}

allprojects {
    // project repositories AND the buildscript (plugin) classpath
    repositories.all(rejectHttp)
    buildscript.repositories.all(rejectHttp)

    // project dependencies, and the plugin classpath plugins{} and
    // buildscript{} resolve into
    configurations.all(refuseDynamic)
    buildscript.configurations.all(refuseDynamic)
}
`

// npqAliases is /etc/profile.d/npq-aliases.sh, tasks/npq.yml.
const npqAliases = `#!/bin/sh
# Managed by ansible-supply-chain-security
# Route npm/yarn/pnpm through npq pre-install checks
export NPQ_DISABLE_AUTO_CONTINUE=true
# Only in an interactive shell on a terminal, the npm wrapper's own test for
# npq: there has to be somebody to answer it. Aliases are not for interactive
# shells alone. MEASURED (Ubuntu 24.04): dash expands them in a script, so
# ` + "`" + `sh -lc 'pnpm add x'` + "`" + ` was "Installation blocked: findings require an
# interactive terminal", and so was a bash that sourced this file under
# ` + "`" + `shopt -s expand_aliases` + "`" + `, which is how some agents run their commands.
case $- in
  *i*)
    if [ -t 0 ] && [ -t 1 ]; then
      # npm is ALSO routed through npq by the PATH wrapper at /usr/local/bin/npm
      # (its interactive branch). Aliasing npm to npq-hero on top of that double-
      # prompts every install: alias -> npq -> npm(wrapper) -> npq. So only alias
      # npm when the wrapper is NOT present to handle it; the check is at runtime
      # so it self-corrects if the wrapper is later added or removed. yarn and
      # pnpm have no PATH wrapper, so they always need the alias.
      if ! sed -n 2p /usr/local/bin/npm 2>/dev/null | grep -q 'supply-chain-hardening wrapper'; then
        alias npm='npq-hero'
      fi
      alias yarn='NPQ_PKG_MGR=yarn npq-hero'
      alias pnpm='NPQ_PKG_MGR=pnpm npq-hero'
    fi ;;
esac
`
