# Getting a cooldown-capable npm, per distro

npm's install **cooldown** — `min-release-age`, the defense against installing a
*freshly-published, not-yet-flagged* compromised package version — requires
**npm ≥ 11.10.0** (shipped 2026‑02‑11). Most distros' default package predates
it, so this role writes the `min-release-age` config but `supply-chain-verify`
honestly reports the npm age gate as a **GAP** until the host's npm is new
enough.

**This role does not upgrade your toolchain** — installing/upgrading Node is
invasive and distro-specific, and the role's job is to harden what's present and
report honestly. This page is how to close the gap yourself.

Every result below was **verified behaviourally** in throwaway containers on
**2026‑08‑26**: each path was installed, then a 2021 package
(`lodash@4.17.21`) was installed under a ~million-year window and the refusal
observed (npm's `notarget … with a date before …` error). Package versions
drift; re-check if you're reading this much later.

## What to run, per distro

| Distro | Recommended path | npm you get | Cooldown |
|---|---|---|---|
| **Ubuntu** | `sudo snap install node --classic` — Canonical's recommendation, **not** apt | 11.17 | ✅ |
| **Debian** | `sudo apt install extrepo && sudo extrepo enable node_24.x && sudo apt update && sudo apt install nodejs` (or the NodeSource `setup_24.x` script) | 11.17 | ✅ |
| **Fedora** | `sudo dnf install nodejs24` | 11.16 | ✅ |
| **Arch** | `sudo pacman -S nodejs npm` | 12.0 | ✅ |
| **Alpine** | `apk add nodejs npm` | 11.12 | ✅ |
| **openSUSE** | `sudo zypper install nodejs24` | 11.16 | ✅ |
| **RHEL / Rocky / CentOS** | `sudo dnf module enable nodejs:22 && sudo dnf install nodejs npm && sudo npm install -g npm@latest` | 10.9 → 12.0 | ✅ |
| **Any (vendor-neutral)** | `fnm install 24` (or `nvm install 24`) | 11.17 | ✅ |

## Traps we hit, so you don't

- **Ubuntu apt is a dead end.** `apt install nodejs npm` gives npm **9.2.0**, and
  `npm install -g npm@latest` then **fails** — `npm ERR! notsup` — because 9.2.0
  is too old to install npm 12. It cannot self-upgrade. Use the **snap**, not an
  apt-then-upgrade. This was the *only* mainstream distro whose obvious path did
  not yield a working cooldown.
- **`npm install -g npm@latest` only works if the starting npm isn't ancient.**
  It succeeded from RHEL's 10.9; it failed from Ubuntu's 9.2. On RHEL/openSUSE
  the upgrade is a required second step and it works; on Ubuntu it doesn't.
- **On RHEL the new npm lands in `/usr/local` because of `/etc/npmrc`.** RHEL's
  `nodejs-npm` package ships `/etc/npmrc` with `prefix=/usr/local` (and
  `python=/usr/bin/python3`, `update-notifier=false`), and its builtin npmrc makes
  that file npm's global config (MEASURED on RHEL 10.3's `nodejs-npm` 10.9.9, and
  on RHEL 9.9). So
  `sudo npm install -g npm@latest` puts npm 12 in `/usr/local/bin`, ahead of the
  distro's `/usr/bin/npm` on `PATH`, and that is the npm the role judges and wraps.
  That npm has no builtin npmrc, so its global config is `{prefix}/etc/npmrc`, not
  `/etc/npmrc` (MEASURED in review, npm 11.19.1 with no builtin npmrc: globalconfig
  `/usr/etc/npmrc`, prefix `/usr`), while the distro's `/usr/bin/npm` still reads
  `/etc/npmrc`. The role merges its settings into both. In `/etc/npmrc` it keeps
  `prefix` and `python`; only `update-notifier`, which its block sets, is taken out,
  after a 0600 copy next to the file. Delete that file or its `prefix` line and the
  distro npm's global installs go under `/usr`, into the RPM's files. The npm wrapper
  names the npm it runs by the file it resolves to (`/usr/lib/node_modules_22/...`), so
  after a switch to another Node stream it stops with exit 127 until the next apply.
- **corepack is broken on Ubuntu 26** for running a modern pnpm
  (`ERR_VM_DYNAMIC_IMPORT_CALLBACK_MISSING` — its patched loader chokes on
  pnpm's ESM entry). Install pnpm via `sudo npm install -g pnpm@latest` or
  `get.pnpm.io`, not `corepack enable`.

## Why the results fall out this way

Distros that package **npm separately from Node** (Fedora, Arch, Alpine,
openSUSE) ship a *current* npm regardless of what Node bundles → cooldown out of
the box. Paths that install **current Node** (Ubuntu snap, Debian NodeSource,
fnm) bundle npm ≥ 11.10. Only a **frozen distro npm** (Ubuntu/Debian apt) loses —
and Ubuntu's apt npm is old enough that it can't even upgrade itself.

## After you upgrade npm

**Re-apply the role** (`ansible-playbook site.yml --limit localhost`): it writes
`min-release-age` if the old npm made it leave the key out (next section), and
the npm PATH wrapper re-discovers and re-wraps the new npm. Then confirm with
`supply-chain-verify` — the *npm age gate* row should leave `GAP`. Coming from
npm 11.1 or older, the key was already there and the new npm honours it before
the re-apply too.

## npm 11.2.0 to 11.9.0

npm prints `npm warn Unknown user config "<key>". This will stop working in the
next major version of npm.` (and the same for `env` and `global`) on every
command, for a key it does not know. MEASURED on 23 releases, each key in
`~/.npmrc`, in the global npmrc and in the environment:

| npm | `min-release-age` | `allow-git` | Written? |
|---|---|---|---|
| 8.19.4 to 11.1.0 | unknown, silent | unknown, silent | both |
| 11.2.0 to 11.8.0 | unknown, **warns** | unknown, **warns** | neither |
| 11.9.0 | unknown, **warns** | enforced | `allow-git` only |
| 11.10.0 to 12.2.3 | enforced | enforced | both |

So the role and `action/harden.sh` leave a key out, of the npmrc files and of the
environment, where the npm in use would warn about it. The gate is missing either way on
those versions, and both verifiers go on reporting the `GAP`. Below 11.2.0 the
keys stay: nothing is printed, and a newer npm honours them at once.

**Several npms on one host.** The one in use decides (the first on `PATH`; for the
role, the first of its fixed locations, as elsewhere), unless another one found
knows the key: then it is written, because a warning from the old one is noise and
a missing gate in the new one is a hole. Looked at: the npms on `PATH`, and nvm, fnm,
Volta, asdf, nodenv, mise and n under the applying user's home. An npm anywhere
else does not count, so re-apply after installing one. With no npm, or one that
does not say its version, both keys are written ahead of it.

Units reminder: npm's `min-release-age` is in **days** (integer); the role
derives it from `release_age_hours`. See the units note in the README.

## Or sidestep npm entirely: pnpm

**pnpm** has had the equivalent cooldown (`minimumReleaseAge`) since **10.16
(Sep 2025)** — five months ahead of npm — installs as a self-contained binary on
any distro, and this role already writes its config. `tests/acceptance/
pnpm-signoff.sh` proves it enforces (blocked ✅ on a current pnpm). If your
workflow can route installs through pnpm, it is the most portable path to a
working cooldown, and it does not depend on your distro's Node packaging at all.
