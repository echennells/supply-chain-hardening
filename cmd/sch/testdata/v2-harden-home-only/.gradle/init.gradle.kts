// Managed by supply-chain-harden action
// Enforce HTTPS-only repositories in EVERY scope gradle fetches from, and block
// dynamic versions. Not just project repositories: buildscript{} and the
// settings pluginManagement{} / dependencyResolutionManagement{} fetch and
// EXECUTE plugin / build-classpath code at configuration time — the
// install-time-admission threat this scopes itself to — and Ivy repos count
// alongside Maven. (ECH-171: the old script covered only project
// MavenArtifactRepository, so http in buildscript/pluginManagement/ivy passed.)
val rejectHttp: (org.gradle.api.artifacts.repositories.ArtifactRepository) -> Unit = { repo ->
  val url = when (repo) {
    is org.gradle.api.artifacts.repositories.MavenArtifactRepository -> repo.url.toString()
    is org.gradle.api.artifacts.repositories.IvyArtifactRepository -> repo.url.toString()
    else -> null
  }
  if (url != null && url.startsWith("http://")) {
    throw GradleException("supply-chain-harden: refusing HTTP repo: $url (use HTTPS)")
  }
}
// Refuse dynamic / changing version selectors (1.+, latest.release, -SNAPSHOT)
// in EVERY configuration gradle resolves code from (CMP 4.6). Plugins resolve
// into a SCRIPT classpath - a project's buildscript.configurations for its
// plugins{} / buildscript{}, the settings script's for the same blocks in
// settings.gradle - which allprojects{configurations} does not reach. MEASURED
// (gradle 8.14.3 and 9.1.0): with project configurations only, a 1.+ plugin in
// any of those four places resolved and its code RAN.
// When this fires gradle reports "Resolution strategy disallows usage of
// dynamic versions" (or "... of changing versions"); that refusal comes from
// this file.
val refuseDynamic: (org.gradle.api.artifacts.Configuration) -> Unit = { conf ->
  conf.resolutionStrategy.failOnDynamicVersions()
  conf.resolutionStrategy.failOnChangingVersions()
}
beforeSettings {
  pluginManagement.repositories.all { rejectHttp(this) }
  dependencyResolutionManagement.repositories.all { rejectHttp(this) }
  buildscript.configurations.all { refuseDynamic(this) }
}
allprojects {
  repositories.all { rejectHttp(this) }
  buildscript.repositories.all { rejectHttp(this) }
  configurations.all { refuseDynamic(this) }
  buildscript.configurations.all { refuseDynamic(this) }
}
