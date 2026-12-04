#!/usr/bin/env python3
"""Golden testdata for v3's pure config packages, produced by v2 itself.

Every golden file here comes out of v2's own code, run for real:

  * the role's Jinja templates and task bodies, rendered by ansible-core
    (ansible.builtin.template, ansible.builtin.copy and the template lookup,
    exactly as tasks/*.yml call them), with defaults/main.yml loaded as a
    vars file and each case's overrides as include parameters;
  * files/user-config.sh, which the role runs on every per-user file
    (`replace <kind>` signs and writes, `npmrc` merges), and whose
    user_cfg_class / ucf_sign / ucf_sum the selfcheck package ports;
  * ansible.builtin.blockinfile (tasks/shell_env.yml), run as a module on
    /etc/environment inputs.

Nothing below re-implements a v2 rule: the cases only choose inputs. The
bodies the role passes in task `environment:` and `content:` keys are read
out of tasks/*.yml, and every template/copy/user-config.sh task in tasks/ is
listed and classified, so a file the role writes cannot be missed silently.

Run it with tests/v2golden/run.sh (the exact command and pinned versions are
there). Outputs go under <out>/internal/<pkg>/testdata/v2/.
"""

import argparse
import base64
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

# ---------------------------------------------------------------------------
# What the role writes, and what this round covers.

# Templates rendered by the template module or lookup that ARE config files.
CONFIG_TEMPLATES = {
    "npmrc.j2", "etc-npmrc.j2", "pnpm-config.yaml.j2", "pnpm-rc.j2", "yarnrc.yml.j2",
    "pip.conf.j2", "uv.toml.j2", "bunfig.toml.j2", "cargo-config.toml.j2",
    "cargo-cooldown.toml.j2", "composer-config.json.j2", "containers-policy.json.j2",
    "containers-registries.conf.j2", "supply-chain-env.sh.j2",
}
# Templates that are scripts or units: steps 4 and 5, not this round.
EXCLUDED_TEMPLATES = {
    "age-gate-refresh.service.j2", "age-gate-refresh.sh.j2", "age-gate-refresh.timer.j2",
    "bun-wrapper.sh.j2", "bunx-wrapper.sh.j2", "cargo-wrapper.sh.j2", "composer-wrapper.sh.j2",
    "deno-wrapper.sh.j2", "npm-wrapper.sh.j2", "pip-wrapper.sh.j2", "verify-report.sh.j2",
    "verify.sh.j2",
}
# copy tasks with an inline `content:` (by dest), and what is done with each.
COPY_CONTENT = {
    "/init.d/supply-chain-security.gradle": "gradle",
    "/.config/pypoetry/config.toml": "poetry",
    "/etc/profile.d/deno-cooldown.sh": "deno-cooldown",
    "/etc/profile.d/npq-aliases.sh": "npq-aliases",
}
# Inline copy content NOT rendered here, with the reason (checked by name).
COPY_CONTENT_EXCLUDED = {
    "/etc/tmpfiles.d/podman-docker-compat.conf":
        "root's /run/docker.sock link to one user's podman socket; design.md "
        "replaces it with a per-user DOCKER_HOST",
}
# Template-module destinations rendered here (dest as written in tasks/ -> key).
TEMPLATE_DESTS = {
    "/etc/npmrc": "etc-npmrc",
    "/etc/pip.conf": "etc-pip.conf",
    "/etc/uv/uv.toml": "etc-uv.toml",
    "/etc/profile.d/supply-chain-hardening.sh": "profile-supply-chain-hardening.sh",
    "/etc/containers/policy.json": "containers-policy.json",
    "/etc/containers/registries.conf": "containers-registries.conf",
    "{{ cargo_home }}/cooldown.toml": "cargo-cooldown.toml",
    "{{ cargo_root_home.stdout | trim }}/.cargo/cooldown.toml": "cargo-cooldown.toml",
}
# The role's assert and fail tasks (tasks/*.yml), by (file, name). Those that
# read only role variables, the clock and the probed versions run in every case,
# verbatim and in the role's order (main.yml: preflight, npm, pnpm, ..., bun),
# with the set_fact one of them reads: a case one refuses records the refusal and
# no file, as v2 writes none of the rendered ones (the role stops; it has written
# npm's files by the time pnpm's asserts run). The others look at the host.
ASSERTS_RUN = [
    ("preflight.yml", "Validate release_age_hours is at least 1"),
    ("preflight.yml", "Assert the pip age-gate cutoff is an absolute Z-suffixed RFC 3339 instant"),
    ("preflight.yml", "Validate the uv cutoff shape (a malformed value breaks every uv on the host)"),
    ("pnpm.yml", "Validate pnpm package-name lists (defense against npmrc injection)"),
    ("pnpm.yml", "Validate pnpm_allowlist_conflict_action"),
    ("pnpm.yml", "Detect packages exempt from BOTH script-blocking and the age gate"),  # the set_fact
    ("pnpm.yml", "Fail when a package is exempt from both script-blocking and the age gate"),
    ("bun.yml", "Validate bun_minimum_release_age_seconds is a bare non-negative integer"),
]
ASSERTS_HOST = {
    ("preflight.yml", "Refuse a macOS target before anything is written"): "the target's OS",
    ("preflight.yml", "Refuse to run when privilege escalation would mis-target per-user config"):
        "the invoking user and HOME",
    ("preflight.yml", "Refuse sudo-rs password prompts on an ansible-core that cannot answer them"): "the host's sudo",
    ("preflight.yml", "Fail when GNU date is unavailable on the controller"): "the controller's date",
    ("preflight.yml", "Fail when /etc config files exist without the role's marker"): "files on the host (3C-2)",
    ("preflight.yml", "Fail when npm's global config exists and this project did not write it"):
        "files on the host (3C-2)",
    ("preflight.yml", "Fail when a per-user config file cannot be written as it has to be"): "files on the host (3C-2)",
    ("preflight.yml", "Fail when per-user config files exist that this project did not write"):
        "files on the host (3C-2)",
    ("verify.yml", "Fail when protections are not in effect"): "the verification after an apply",
}

# files/user-config.sh kinds the role passes a body to.
UCF_KINDS = ["npmrc", "npm-global", "pnpm-rc", "pnpm-yaml", "yarn", "pip", "uv", "bun",
             "bundler", "cargo", "maven", "nuget", "composer", "composer-home"]

# Fixed default clock for the cases: 2026-12-03T12:34:56Z.
EPOCH0 = 1796301296


def b64(b):
    return base64.b64encode(b).decode()


def text_or_b64(b):
    """A JSON-safe form of bytes: {"s": text} when it is UTF-8, else {"b64": ...}."""
    try:
        s = b.decode("utf-8")
        return {"s": s}
    except UnicodeDecodeError:
        return {"b64": b64(b)}


# ---------------------------------------------------------------------------
# Discovery: every file-writing task in tasks/*.yml.

def walk_tasks(items):
    for t in items or []:
        if not isinstance(t, dict):
            continue
        yield t
        for k in ("block", "rescue", "always"):
            if isinstance(t.get(k), list):
                yield from walk_tasks(t[k])


def is_probe_failed_when(t):
    """True when a task's failed_when only suppresses failure (False) or checks
    its own registered probe's .rc (S3C1R2-7)."""
    fw = t.get("failed_when")
    reg = t.get("register")
    conds = fw if isinstance(fw, list) else [fw]
    for c in conds:
        if c is False:
            continue
        if not (isinstance(c, str) and isinstance(reg, str) and reg):
            return False
        if not re.search(rf"\b{re.escape(reg)}\.rc\b", c):
            return False
        idents = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", c))
        if not idents <= {reg, "rc", "default", "not", "in"}:
            return False
    return True


def discover(src):
    ucf = {}        # kind -> set of body expressions
    templates = []  # (file, src, dest)
    copies = {}     # key -> content
    asserts = {}    # (file, name) -> task, for ASSERTS_RUN
    for fn in sorted(os.listdir(os.path.join(src, "tasks"))):
        if not fn.endswith(".yml"):
            continue
        with open(os.path.join(src, "tasks", fn)) as f:
            doc = yaml.safe_load(f)
        for t in walk_tasks(doc):
            key = (fn, t.get("name"))
            if key in ASSERTS_RUN:
                asserts[key] = t
            elif any(m in ("assert", "fail") or m.endswith(".assert") or m.endswith(".fail") for m in t) \
                    and key not in ASSERTS_HOST:
                sys.exit(f"tasks/{fn}: assert/fail task {t.get('name')!r} is not classified")
            if "failed_when" in t and key not in ASSERTS_HOST and not is_probe_failed_when(t):
                sys.exit(f"tasks/{fn}: failed_when on {t.get('name')!r} is not a probe rc check: {t['failed_when']!r}")
            env = t.get("environment") or {}
            if isinstance(env, dict) and "SCH_UCF_BODY" in env:
                cmd = t.get("ansible.builtin.script") or (t.get("ansible.builtin.command") or {}).get("cmd", "")
                m = re.search(r"(?:user-config\.sh|bash -s --) (replace (\S+)|npmrc)\s*$", cmd)
                if not m:
                    sys.exit(f"tasks/{fn}: SCH_UCF_BODY on an unrecognised command {cmd!r}")
                kind = m.group(2) or "npmrc"
                ucf.setdefault(kind, set()).add(env["SCH_UCF_BODY"])
            tm = t.get("ansible.builtin.template")
            if tm:
                s = tm["src"]
                if s.startswith("age-gate-refresh.{{"):
                    for item in ("service", "timer"):
                        s2 = f"age-gate-refresh.{item}.j2"
                        templates.append((fn, s2, tm["dest"]))
                    continue
                templates.append((fn, s, tm["dest"]))
            cp = t.get("ansible.builtin.copy")
            if cp and "content" in cp:
                dest = cp["dest"]
                key = None
                for suffix, k in COPY_CONTENT.items():
                    if dest.endswith(suffix):
                        key = k
                for suffix in COPY_CONTENT_EXCLUDED:
                    if dest.endswith(suffix):
                        key = "-"
                if key is None:
                    sys.exit(f"tasks/{fn}: copy content to {dest!r} is not classified")
                if key != "-":
                    copies[key] = cp["content"]
    # every template the role uses is classified
    for fn, s, dest in templates:
        if s not in CONFIG_TEMPLATES and s not in EXCLUDED_TEMPLATES:
            sys.exit(f"tasks/{fn}: template {s!r} is not classified")
        if s in CONFIG_TEMPLATES and dest not in TEMPLATE_DESTS:
            sys.exit(f"tasks/{fn}: template {s!r} to {dest!r} has no output key")
    on_disk = {f for f in os.listdir(os.path.join(src, "templates")) if f.endswith(".j2")}
    if on_disk != CONFIG_TEMPLATES | EXCLUDED_TEMPLATES:
        sys.exit(f"templates/ differs from the classified set: {sorted(on_disk ^ (CONFIG_TEMPLATES | EXCLUDED_TEMPLATES))}")
    if set(ucf) != set(UCF_KINDS):
        sys.exit(f"user-config.sh kinds found {sorted(ucf)} != expected {sorted(UCF_KINDS)}")
    bodies = {}
    for kind, exprs in ucf.items():
        if len(exprs) != 1:
            sys.exit(f"kind {kind}: {len(exprs)} different bodies")
        bodies[kind] = next(iter(exprs))
    if set(copies) != set(COPY_CONTENT.values()):
        sys.exit(f"copy contents found {sorted(copies)}")
    tdests = {}
    for fn, s, dest in templates:
        if s in CONFIG_TEMPLATES and s not in ("npmrc.j2",) and dest in TEMPLATE_DESTS:
            tdests.setdefault(TEMPLATE_DESTS[dest], set()).add(s)
    for k, v in tdests.items():
        if len(v) != 1:
            sys.exit(f"output {k} from several templates {v}")
    # the /etc/environment pairs and block
    with open(os.path.join(src, "tasks", "shell_env.yml")) as f:
        doc = yaml.safe_load(f)
    pairs = block = marker = None
    for t in walk_tasks(doc):
        sf = t.get("ansible.builtin.set_fact") or {}
        if "sch_environment_pairs" in sf:
            pairs = sf["sch_environment_pairs"]
        bi = t.get("ansible.builtin.blockinfile")
        if bi:
            block, marker = bi["block"], bi["marker"]
            if bi.get("path") != "/etc/environment" or set(bi) - {"path", "marker", "create", "mode", "block"}:
                sys.exit(f"blockinfile task changed: {bi}")
    if not (pairs and block and marker):
        sys.exit("shell_env.yml: pairs/block/marker not found")
    templ = {k: next(iter(v)) for k, v in tdests.items()}
    missing = [k for k in ASSERTS_RUN if k not in asserts]
    if missing:
        sys.exit(f"assert tasks not found: {missing}")
    return {"ucf_bodies": bodies, "templates": templ, "copies": copies,
            "asserts": [asserts[k] for k in ASSERTS_RUN],
            "env_pairs": pairs, "env_block": block, "env_marker": marker,
            "template_tasks": sorted({(fn, s, d) for fn, s, d in templates})}


# ---------------------------------------------------------------------------
# The case matrix. Each case is a set of role-variable overrides plus facts
# (the clock and the probed tool versions). Defaults are defaults/main.yml.

def cases():
    out = []

    def add(name, v=None, epoch=EPOCH0, npm=None, yarn="", bun="", composer=""):
        d = dict(v or {})
        out.append({"name": name, "vars": d, "epoch": epoch,
                    "npm_probe": npm if npm is not None else [],
                    "yarn": yarn, "bun": bun, "composer": composer})

    add("default")
    for h in (1, 2, 23, 24, 25, 47, 48, 49, 71, 72, 167, 168, 721, 8759, 8760):
        add(f"h{h}", {"release_age_hours": h})
    # the clock: midnight crossings, leap day, year end
    add("clock-0030-h1", {"release_age_hours": 1}, epoch=1796257800)     # 2026-12-03T00:30:00Z
    add("clock-2359-h24", {"release_age_hours": 24}, epoch=1796342399)   # 2026-12-03T23:59:59Z
    add("clock-0000-h24", {"release_age_hours": 24}, epoch=1796256000)   # 2026-12-03T00:00:00Z
    add("clock-leap-h48", {"release_age_hours": 48}, epoch=1835352000)   # 2028-02-29T12:00:00Z
    add("clock-newyear-h1", {"release_age_hours": 1}, epoch=1798765140)  # 2027-01-01T00:59:00Z
    add("clock-leapyear-h8760", {"release_age_hours": 8760}, epoch=1835438400)  # 2028-03-01T12:00:00Z
    # npm: which keys the npm found allows
    for nm, probe in (("npm-11.1.9", ["11.1.9"]), ("npm-11.2.0", ["11.2.0"]),
                      ("npm-11.8.9", ["11.8.9"]), ("npm-11.9.0", ["11.9.0"]),
                      ("npm-11.9.9", ["11.9.9"]), ("npm-11.10.0", ["11.10.0"]),
                      ("npm-12.2.3", ["12.2.3"]), ("npm-11.5-and-11.10", ["11.5.0", "11.10.0"]),
                      ("npm-11.5-and-11.9", ["11.5.0", "11.9.3"]), ("npm-10.9-and-11.5", ["10.9.2", "11.5.0"]),
                      ("npm-dash", ["-"]), ("npm-odd", ["11.5.0-pre", "11.5.0"]),
                      ("npm-11.5-and-odd", ["11.5.0", "v11.10.0"])):
        add(nm, npm=probe)
    add("npm-11.2.0-h1", {"release_age_hours": 1}, npm=["11.2.0"])
    for y in ("1.22.22", "3.8.7", "3.99.99", "4.0.0", "4.10.3"):
        add(f"yarn-{y}", yarn=y)
    for bv in ("1.1.38", "1.1.99", "1.2.0", "1.2.23", "1.3.0", "1.4.4"):
        add(f"bun-{bv}", bun=bv)
    for c in ("2.2.6", "2.6.6", "2.7.0", "2.8.12", "2.9.0", "2.11.1"):
        add(f"composer-{c}", composer=c)
    # every switch, one at a time
    flips = {
        "npm_ignore_scripts": False, "npm_audit": False, "npm_save_exact": False,
        "npm_fund": True, "npm_update_notifier": True,
        "pnpm_minimum_release_age_strict": False, "pnpm_verify_store_integrity": False,
        "bun_exact": False, "bun_ignore_scripts": False, "bun_frozen_lockfile": False,
        "bun_save_text_lockfile": False,
        "yarn_enable_scripts": True, "yarn_enable_immutable_installs": False,
        "yarn_enable_immutable_cache": True, "yarn_enable_hardened_mode": False,
        "pip_only_binary": False, "pip_disable_version_check": False, "pip_age_gate": False,
        "python_dont_write_bytecode": False, "python_safe_path": True,
        "uv_no_build": False, "uv_exclude_newer_env": True,
        "composer_allow_plugins": True,
        "agent_host": True,
    }
    for k, val in flips.items():
        add(f"{k}-{str(val).lower()}", {k: val})
    add("pnpm_prefer_frozen_lockfile-true", {"pnpm_prefer_frozen_lockfile": True})
    add("pnpm_prefer_frozen_lockfile-false", {"pnpm_prefer_frozen_lockfile": False})
    add("pnpm-exclude", {"pnpm_minimum_release_age_exclude": ["lodash", "@types/node"]})
    add("pnpm-built", {"pnpm_built_dependencies": ["esbuild", "@swc/core"]})
    add("pnpm-exclude-built", {"pnpm_minimum_release_age_exclude": ["left-pad"],
                               "pnpm_built_dependencies": ["esbuild"]})
    # the role's asserts (ASSERTS_RUN): cases v2 refuses, and their controls
    add("pnpm-exclude-glob", {"pnpm_minimum_release_age_exclude": ["lodash", "@acme/*"]})
    add("pnpm-built-semicolon", {"pnpm_built_dependencies": ["esbuild;x"]})
    add("pnpm-built-injection", {"pnpm_built_dependencies": ["a\nignore-scripts=false"]})
    add("pnpm-built-space", {"pnpm_built_dependencies": ["a b"]})
    add("pnpm-built-empty", {"pnpm_built_dependencies": [""]})
    add("pnpm-built-at-only", {"pnpm_built_dependencies": ["@"]})
    add("pnpm-exclude-final-newline", {"pnpm_minimum_release_age_exclude": ["left-pad\n"]})
    add("pnpm-conflict", {"pnpm_built_dependencies": ["esbuild", "sharp"],
                          "pnpm_minimum_release_age_exclude": ["sharp", "esbuild", "left-pad"]})
    add("pnpm-conflict-fail", {"pnpm_built_dependencies": ["esbuild"], "pnpm_minimum_release_age_exclude": ["esbuild"],
                               "pnpm_allowlist_conflict_action": "fail"})
    add("pnpm-conflict-warn", {"pnpm_built_dependencies": ["esbuild", "sharp", "esbuild"],
                               "pnpm_minimum_release_age_exclude": ["sharp", "esbuild", "left-pad"],
                               "pnpm_allowlist_conflict_action": "warn"})
    add("pnpm-disjoint-warn", {"pnpm_built_dependencies": ["esbuild"], "pnpm_minimum_release_age_exclude": ["left-pad"],
                               "pnpm_allowlist_conflict_action": "warn"})
    add("pnpm-action-typo", {"pnpm_allowlist_conflict_action": "Fail"})
    add("h0", {"release_age_hours": 0})
    add("h8761", {"release_age_hours": 8761})
    add("uv-pin-bad", {"uv_exclude_newer": "yesterday"})
    add("pip-pin-offset", {"pip_uploaded_prior_to": "2026-09-01T00:00:00+00:00"})
    # S3C1R2-4: trailing-newline cutoffs v2's Python `$` lets through (v2 writes
    # invalid TOML for uv, valid pip.conf for pip; v3 refuses all three).
    add("uvZ-nl", {"uv_exclude_newer": "2026-10-19T00:00:00Z\n"})
    add("pip-nl", {"pip_uploaded_prior_to": "2026-09-01T00:00:00Z\n"})
    add("uvdate-nl-nopip", {"uv_exclude_newer": "2026-10-19\n", "pip_age_gate": False})
    add("bun-auto", {"bun_auto": "fallback"})
    add("bun-scanner", {"bun_security_scanner": "@socketsecurity/bun-security-scanner"})
    add("bun-scanner-old", {"bun_security_scanner": "@socketsecurity/bun-security-scanner"}, bun="1.1.38")
    add("yarn-checksum", {"yarn_checksum_behavior": "ignore"})
    add("yarn-whitelist", {"yarn_unsafe_http_whitelist": ["localhost", "*.corp.example"]})
    add("yarn-hardened-off-old", {"yarn_enable_hardened_mode": False}, yarn="3.8.7")
    add("uv-strategy", {"uv_index_strategy": "unsafe-best-match"})
    add("uv-insecure", {"uv_allow_insecure_host": ["pypi.corp.example", "localhost:8080"]})
    add("uv-pin-instant", {"uv_exclude_newer": "2026-10-19T00:00:00Z"})
    add("uv-pin-instant-env", {"uv_exclude_newer": "2026-10-19T00:00:00Z", "uv_exclude_newer_env": True})
    add("uv-pin-fraction-env", {"uv_exclude_newer": "2026-10-19T00:00:00.5Z", "uv_exclude_newer_env": True})
    add("uv-pin-offset-env", {"uv_exclude_newer": "2026-10-19T00:00:00+02:00", "uv_exclude_newer_env": True,
                              "pip_uploaded_prior_to": "rolling"})
    add("uv-pin-date-env", {"uv_exclude_newer": "2026-10-19", "uv_exclude_newer_env": True,
                            "pip_uploaded_prior_to": "rolling"})
    add("uv-pin-span", {"uv_exclude_newer": "2 days", "pip_uploaded_prior_to": "rolling"})
    add("uv-pin-iso-span", {"uv_exclude_newer": "P2D", "pip_uploaded_prior_to": "rolling"})
    add("pip-pin", {"pip_uploaded_prior_to": "2026-09-01T00:00:00Z"})
    add("pip-pin-uv-env", {"pip_uploaded_prior_to": "2026-09-01T00:00:00Z", "uv_exclude_newer_env": True})
    add("go-values", {"go_sumdb": "sum.golang.org", "go_proxy": "https://goproxy.corp.example|direct",
                      "go_private": "*.corp.example,github.com/acme", "go_noproxy": "github.com/acme",
                      "go_insecure": "git.corp.example", "go_nosumdb": "example.com",
                      "goflags_mod": "readonly"})
    add("go-sumdb-off", {"go_sumdb": "off"})
    add("composer-switches-2.9", {"composer_audit_abandoned": "report", "composer_audit_block_insecure": False,
                                  "composer_audit_block_abandoned": False, "composer_allow_plugins": True},
        composer="2.9.0")
    add("composer-abandoned-2.7", {"composer_audit_abandoned": "ignore"}, composer="2.7.0")
    add("cargo-action", {"cargo_cooldown_violation_action": "fallback"})
    add("cargo-allow", {"cargo_cooldown_allow_exact": [{"crate": "serde", "version": "1.0.219"},
                                                       {"crate": "tokio", "version": "1.48.0"}]})
    add("cargo-root", {"cargo_install_root": "/opt/cargo"})
    add("podman-one", {"podman_allowed_registries": ["docker.io"]})
    add("podman-paths", {"podman_allowed_registries": ["ghcr.io/acme", "ghcr.io/other", "quay.io", "docker.io/library"]})
    add("podman-empty", {"podman_allowed_registries": []})
    # corners: several dimensions at once
    add("corner-h1-old", {"release_age_hours": 1}, npm=["11.2.0"], yarn="3.8.7", bun="1.1.38", composer="2.2.6")
    add("corner-h23-new", {"release_age_hours": 23}, npm=["11.10.0"], yarn="4.10.3", bun="1.3.0", composer="2.11.1")
    add("corner-h8760-agent", {"release_age_hours": 8760, "agent_host": True}, npm=["11.9.0"],
        yarn="4.0.0", bun="1.2.0", composer="2.7.0")
    add("corner-all-off", {k: (not v) if isinstance(v, bool) else v for k, v in flips.items()
                           if k not in ("agent_host",)})
    return out


# ---------------------------------------------------------------------------
# The playbook that renders one case per include.

def ydump(x):
    return yaml.safe_dump(x, sort_keys=False, allow_unicode=True, width=1 << 20)


def write_playbook(work, src, disc, cs, outdir, jobs):
    os.makedirs(work, exist_ok=True)
    link = os.path.join(work, "templates")
    if not os.path.lexists(link):
        os.symlink(os.path.join(src, "templates"), link)
    r = {kind: expr for kind, expr in disc["ucf_bodies"].items()}
    r["env_block"] = disc["env_block"]
    for k in ("sch_uv_cutoff", "sch_pip_cutoff", "sch_uv_env_cutoff", "npm_minimum_release_age_days",
              "pnpm_minimum_release_age_minutes", "bun_minimum_release_age_seconds",
              "composer_cooldown_seconds", "bundler_cooldown_days", "poetry_min_release_age_days",
              "yarn_minimal_age_gate", "deno_minimum_dependency_age", "sch_npm_writes_min_release_age",
              "sch_npm_writes_allow_git", "sch_pnpm_exclude_json"):
        r["v_" + k] = "{{ %s | string }}" % k
    body = list(disc["asserts"]) + [
        {"name": "doubly exempt", "ansible.builtin.copy":
         {"content": "{{ pnpm_doubly_exempt | to_json }}", "dest": outdir + "/{{ case_name }}/doubly.json"}},
        {"name": "env pairs (tasks/shell_env.yml, verbatim)",
         "ansible.builtin.set_fact": {"sch_environment_pairs": disc["env_pairs"]}},
        {"name": "bodies (tasks/*.yml SCH_UCF_BODY, verbatim)", "ansible.builtin.set_fact": {"r": r}},
    ]
    for key, tsrc in sorted(disc["templates"].items()):
        body.append({"name": f"template {tsrc}", "ansible.builtin.template":
                     {"src": tsrc, "dest": outdir + "/{{ case_name }}/" + key}})
    for key, content in sorted(disc["copies"].items()):
        body.append({"name": f"copy {key}", "ansible.builtin.copy":
                     {"content": content, "dest": outdir + "/{{ case_name }}/" + key}})
    body.append({"name": "lookups", "ansible.builtin.copy":
                 {"content": "{{ r | to_json }}", "dest": outdir + "/{{ case_name }}/lookups.json"}})
    tasks = [
        {"name": "case dir", "ansible.builtin.file": {"path": outdir + "/{{ case_name }}", "state": "directory"}},
        {"name": "the case, behind the role's asserts", "block": body, "rescue": [
            {"name": "refused", "ansible.builtin.copy":
             {"content": "{{ ansible_failed_task.name }}", "dest": outdir + "/{{ case_name }}/refused"}}]},
    ]
    with open(os.path.join(work, "case.yml"), "w") as f:
        f.write(ydump(tasks))
    plays = []
    for c in cs:
        v = dict(c["vars"])
        v["case_name"] = c["name"]
        v["ansible_facts"] = {"date_time": {"epoch": str(c["epoch"])}}
        v["sch_npm_versions_probe"] = {"stdout_lines": c["npm_probe"]}
        v["yarn_detected_version"] = c["yarn"]
        v["bun_detected_version"] = c["bun"]
        v["composer_detected_version"] = c["composer"]
        plays.append({"name": c["name"], "ansible.builtin.include_tasks": os.path.join(work, "case.yml"), "vars": v})
    # split over parallel playbooks (each case is independent)
    for j in range(jobs):
        pb = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
               "vars_files": [os.path.join(src, "defaults", "main.yml")], "tasks": plays[j::jobs]}]
        with open(os.path.join(work, f"cases-{j}.yml"), "w") as f:
            f.write(ydump(pb))
    # derived values for every window, and the cutoff over a clock matrix
    derived = ["npm_minimum_release_age_days", "pnpm_minimum_release_age_minutes",
               "bun_minimum_release_age_seconds", "composer_cooldown_seconds", "bundler_cooldown_days",
               "poetry_min_release_age_days", "yarn_minimal_age_gate", "deno_minimum_dependency_age"]
    msg = "{{ [" + ", ".join("%s | string" % d for d in derived) + "] }}"
    cut = []
    for e in clock_epochs():
        for h in (1, 2, 23, 24, 25, 47, 48, 49, 72, 8759, 8760):
            cut.append({"e": str(e), "h": h})
    pb2 = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
            "vars_files": [os.path.join(src, "defaults", "main.yml")],
            "tasks": [
                {"ansible.builtin.debug": {"msg": msg}, "vars": {"release_age_hours": "{{ item }}"},
                 "loop": "{{ range(1, 8761) | list }}", "register": "d"},
                {"ansible.builtin.copy": {"content": "{{ d.results | map(attribute='msg') | list | to_json }}",
                                          "dest": outdir + "/derived.json"}},
                {"ansible.builtin.debug": {"msg": "{{ [sch_uv_cutoff, sch_pip_cutoff] }}"},
                 "vars": {"release_age_hours": "{{ item.h }}",
                          "ansible_facts": {"date_time": {"epoch": "{{ item.e }}"}}},
                 "loop": cut, "register": "c"},
                {"ansible.builtin.copy": {"content": "{{ c.results | map(attribute='msg') | list | to_json }}",
                                          "dest": outdir + "/cutoffs.json"}},
            ]}]
    with open(os.path.join(work, "derived.yml"), "w") as f:
        f.write(ydump(pb2))
    return derived, cut


def clock_epochs():
    # midnight, a second either side, midday, around leap days and year ends
    return [1796256000, 1796255999, 1796256001, 1796301296, 1796342399,   # 2026-12-03 edges
            1835352000, 1835395199, 1835395200,                            # 2028-02-29 12:00, 23:59:59, 03-01 00:00
            1798761600, 1798761599, 1798765140,                            # 2027-01-01 00:00, -1s, 00:59
            1767225600, 1772323200, 951782400, 4102444799]                 # 2026-01-01, 2026-03-01, 2000-02-29, 2099-12-31T23:59:59


def run_playbooks(ansible_playbook, work, names):
    """Runs the playbooks in parallel; fails if any fails."""
    procs = []
    for name in names:
        procs.append((name, start_playbook(ansible_playbook, work, name)))
    for name, p in procs:
        out, err = p.communicate()
        if p.returncode != 0:
            sys.stderr.write(out[-6000:] + err[-4000:])
            sys.exit(f"ansible-playbook {name} failed")


def run_playbook(ansible_playbook, work, name):
    run_playbooks(ansible_playbook, work, [name])


def start_playbook(ansible_playbook, work, name):
    env = dict(os.environ)
    env.update({"ANSIBLE_LOCALHOST_WARNING": "false", "ANSIBLE_INVENTORY_UNPARSED_WARNING": "false",
                "ANSIBLE_DISPLAY_OK_HOSTS": "false", "ANSIBLE_DISPLAY_SKIPPED_HOSTS": "false",
                "ANSIBLE_NOCOLOR": "1", "ANSIBLE_RETRY_FILES_ENABLED": "false",
                "ANSIBLE_DEPRECATION_WARNINGS": "false", "LC_ALL": "C.UTF-8"})
    return subprocess.Popen([ansible_playbook, os.path.join(work, name)], cwd=work, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


# ---------------------------------------------------------------------------
# files/user-config.sh, run as the role runs it.

def ucf(src, args, env_extra, cwd):
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
           "HOME": cwd, "LANG": "C.UTF-8"}
    env.update(env_extra)
    p = subprocess.run(["/bin/bash", os.path.join(src, "files", "user-config.sh")] + args,
                       env={k: v for k, v in env.items()}, cwd=cwd, capture_output=True)
    return p.returncode, p.stdout, p.stderr


def ucf_replace(src, kind, body, tmp):
    path = os.path.join(tmp, "f-" + kind)
    if os.path.lexists(path):
        os.unlink(path)
    rc, out, err = ucf(src, ["replace", kind],
                       {"SCH_UCF_PATH": path, "SCH_UCF_BODY": body, "SCH_UCF_DRY": "0",
                        "SCH_UCF_FOREIGN": "refuse"}, tmp)
    if rc != 0:
        sys.exit(f"user-config.sh replace {kind} rc={rc}: {out!r} {err!r}")
    with open(path, "rb") as f:
        return f.read()


def ucf_npmrc(src, existing, body, tmp):
    """Merge as the role does. Returns (rc, notes, content-or-None)."""
    path = os.path.join(tmp, "npmrc")
    for p in os.listdir(tmp):
        os.unlink(os.path.join(tmp, p))
    if existing is not None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, existing)
        os.close(fd)
    env = {"SCH_UCF_PATH": path, "SCH_UCF_DRY": "0", "SCH_UCF_FOREIGN": "refuse"}
    envb = {k: v for k, v in env.items()}
    full = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": tmp, "LANG": "C.UTF-8"}
    full.update(envb)
    fullb = {k.encode(): v.encode() for k, v in full.items()}
    fullb[b"SCH_UCF_BODY"] = body
    p = subprocess.run([b"/bin/bash", os.path.join(src, "files", "user-config.sh").encode(), b"npmrc"],
                       env=fullb, cwd=tmp, capture_output=True)
    lines = p.stdout.replace(path.encode(), b"<path>").split(b"\n")
    notes = []
    for l in lines:
        if not l or l.startswith(b"path "):
            continue
        if l.startswith(b"copy "):
            notes.append("copy")
            continue
        notes.append(l.decode("utf-8", "replace"))
    content = None
    if os.path.exists(path):
        with open(path, "rb") as f:
            content = f.read()
    return p.returncode, notes, content


# ---------------------------------------------------------------------------
# Blobs: each distinct output once, named by kind and hash.

class Blobs:
    def __init__(self, root):
        self.root = root
        os.makedirs(root, exist_ok=True)

    def put(self, kind, data):
        h = hashlib.sha256(data).hexdigest()[:16]
        name = f"{kind}-{h}"
        p = os.path.join(self.root, name)
        if not os.path.exists(p):
            with open(p, "wb") as f:
                f.write(data)
        return name


def render_cases(args, disc, cs, work, raw):
    blobs = Blobs(os.path.join(args.out, "internal/render/testdata/v2/blobs"))
    tmp = tempfile.mkdtemp(prefix="ucf-", dir=work)
    manifest = []
    names = {n for _, n in ASSERTS_RUN}
    for c in cs:
        d = os.path.join(raw, c["name"])
        if os.path.exists(os.path.join(d, "refused")):
            with open(os.path.join(d, "refused")) as f:
                task = f.read()
            if task not in names:
                sys.exit(f"{c['name']}: failed at {task!r}, which is not one of the role's asserts")
            manifest.append({"name": c["name"], "vars": c["vars"], "epoch": c["epoch"],
                             "npm_probe": c["npm_probe"], "yarn": c["yarn"], "bun": c["bun"],
                             "composer": c["composer"], "refused": task})
            continue
        # pnpm_doubly_exempt is list(set(a) & set(b)) (ansible's intersect):
        # its order follows Python's string hashing and changes from run to
        # run, so the golden holds the set, sorted.
        with open(os.path.join(d, "doubly.json")) as f:
            doubly = sorted(json.load(f))
        with open(os.path.join(d, "lookups.json")) as f:
            r = json.load(f)
        files = {}
        for key in sorted(disc["templates"]):
            with open(os.path.join(d, key), "rb") as f:
                files[key] = blobs.put(key, f.read())
        for key in sorted(disc["copies"]):
            with open(os.path.join(d, key), "rb") as f:
                files[key] = blobs.put(key, f.read())
        # the npmrc settings body (the merge input), and the per-user files as
        # files/user-config.sh writes them
        files["npmrc-settings"] = blobs.put("npmrc-settings", r["npmrc"].encode())
        for kind in UCF_KINDS:
            if kind in ("npmrc", "composer-home"):
                continue  # npmrc is merged (below); composer-home has composer's body
            files["user-" + kind] = blobs.put("user-" + kind, ucf_replace(args.src, kind, r[kind], tmp))
        rc, notes, merged = ucf_npmrc(args.src, None, r["npmrc"].encode(), tmp)
        if rc != 0 or merged is None:
            sys.exit(f"{c['name']}: npmrc merge rc={rc} {notes}")
        files["user-npmrc-new"] = blobs.put("user-npmrc-new", merged)
        files["env-block"] = blobs.put("env-block", r["env_block"].encode())
        values = {k[2:]: v for k, v in r.items() if k.startswith("v_")}
        manifest.append({"name": c["name"], "vars": c["vars"], "epoch": c["epoch"],
                         "npm_probe": c["npm_probe"], "yarn": c["yarn"], "bun": c["bun"],
                         "composer": c["composer"], "values": values, "files": files,
                         "doubly_exempt": doubly})
    return manifest


# ---------------------------------------------------------------------------
# npmrc merge corpus: hand-picked inputs, then seeded random ones.

OUR_KEYS = ["ignore-scripts", "audit", "save-exact", "fund", "update-notifier", "min-release-age", "allow-git"]
OTHER_KEYS = ["registry", "//registry.npmjs.org/:_authToken", "@acme:registry", "prefix", "cache",
              "before", "loglevel", "globalconfig", "email", "always-auth", "minimum-release-age",
              "ignore-scripts-x", "audit-level"]
USPACE = [" ", " ", "﻿", "　", " ", " ", " ", " ", "\u0085", "​"]


def npmrc_hand(merged_default):
    T = "registry=https://r.example/\n//r.example/:_authToken=SECRET-TOKEN-1\n"
    c = [
        ("absent", None), ("empty", b""), ("newline", b"\n"), ("tokens", T.encode()),
        ("ours-false", b"ignore-scripts=false\n" + T.encode()),
        ("ours-last-wins", T.encode() + b"ignore-scripts=false\nignore-scripts=false\n"),
        ("same-setting", b"ignore-scripts=true\nfund=false\n" + T.encode()),
        ("bare-key", b"ignore-scripts\nsave-exact\n"),
        ("stricter", b"min-release-age=7\n" + T.encode()),
        ("looser", b"min-release-age=1\n"),
        ("equal-age", b"min-release-age=2\n"),
        ("age-zero-lead", b"min-release-age=07\n"),
        ("age-nondigit", b"min-release-age=7d\n"),
        ("age-huge", b"min-release-age=999999999\n"),
        ("age-8", b"min-release-age=12345678\n"),
        ("age-empty", b"min-release-age=\n"),
        ("allow-git-all", b"allow-git=all\n"),
        ("allow-git-none", b"allow-git=none\n"),
        ("array", b"ignore-scripts[]=true\nregistry[]=x\n"),
        ("quoted-dq", b"\"ignore-scripts\"=false\n"),
        ("quoted-sq", b"'audit'=true\n"),
        ("quoted-sq-dq", b"'\"fund\"'=true\n"),
        ("quoted-escape", b"\"ignore\\u002dscripts\"=false\n"),
        ("quoted-inner-quote", b"\"a\"b\"=1\n"),
        ("comment-after", b"ignore-scripts=false ; why\nregistry=https://x/ # c\n"),
        ("escaped-comment", b"ignore-scripts=fal\\;se\n"),
        ("hash-in-key", b"audit#x=false\n"),
        ("section", b"[foo]\nignore-scripts=false\n"),
        ("section-space", b"[foo] \nignore-scripts=false\n"),
        ("section-ours", b"[ignore-scripts]\nx=1\n"),
        ("section-ours-dotted", b"[audit.sub]\nx=1\n"),
        ("section-bad", b"[a]b]\nignore-scripts=false\n"),
        ("section-then-maybe", b"[a]\n[b] \nfund=true\n"),
        ("var-key-all", b"${KEY}=x\n"),
        ("var-key-prefix", b"ignore-${X}=true\n"),
        ("var-key-nomatch", b"foo-${X}=true\n"),
        ("var-key-upper", b"IGNORE-${X}=true\n"),
        ("before", b"before=2020-01-01\n"),
        ("eq-first", b"=foo\n"),
        ("crlf", b"registry=https://r/\r\nignore-scripts=false\r\n//r/:_authToken=T\r\n"),
        ("cr-only", b"registry=https://r/\rignore-scripts=false\r//r/:_authToken=T\r"),
        ("cr-mixed", b"a=1\r\rignore-scripts=false\rb=2\n"),
        ("no-final-newline", b"registry=https://r/\nfund=true"),
        ("bom", b"\xef\xbb\xbfregistry=https://r/\nignore-scripts=false\n"),
        ("bom-only", b"\xef\xbb\xbf"),
        ("nul", b"registry=x\n\x00\n"),
        ("uspace-key", " ignore-scripts　=false\n".encode()),
        ("uspace-value", "audit= true \n".encode()),
        ("tabs", b"\tignore-scripts\t=\tfalse\t\n"),
        ("comments-only", b"; a comment\n# another\n"),
        ("high-bytes", b"x=\xff\xfe\nignore-scripts=false\n"),
        ("long", (T * 20 + "fund=true\n").encode()),
        ("role-old", b"; Managed by ansible-supply-chain-security\nignore-scripts=true\naudit=true\nsave-exact=true\nfund=false\nupdate-notifier=false\nmin-release-age=2\nallow-git=none\n"),
        ("role-old-extra", b"; Managed by ansible-supply-chain-security\n; npm config\nignore-scripts=true\nmin-release-age=3\nregistry=https://r/\n"),
        ("role-old-comments", b"; Managed by ansible-supply-chain-security\n; audit: install-time vulnerability REPORT only. It prints counts and blocks\nignore-scripts=true\n; a comment of the user's\n"),
        ("action-old", b"; Managed by supply-chain-harden action\nignore-scripts=true\naudit=true\nsave-exact=true\nfund=false\nupdate-notifier=false\nmin-release-age=2\n"),
        ("action-old-false", b"; Managed by supply-chain-harden action\nignore-scripts=false\naudit=false\n"),
        ("old-min-age-not-ours", b"; Managed by ansible-supply-chain-security\nmin-release-age=5\nallow-git=none\nallow-git=all\n"),
        ("merged", merged_default),
        ("merged-plus-user", merged_default + b"ignore-scripts=false\n"),
        ("user-before-merged", b"fund=true\n" + merged_default),
        ("merged-tampered", merged_default.replace(b"ignore-scripts=true", b"ignore-scripts=false", 1)),
        ("merged-no-end", merged_default.replace(b"; <<< supply-chain-hardening\n", b"", 1)),
        ("merged-twice", merged_default + merged_default),
        ("merged-then-begin", merged_default + merged_default.split(b"\n", 1)[0] + b"\nx=1\n"),
        ("merged-crlf", merged_default.replace(b"\n", b"\r\n")),
        ("merged-bom", b"\xef\xbb\xbf" + merged_default),
        ("merged-npm-rewrite", b"ignore-scripts=true\naudit=true\nsave-exact=true\nfund=false\nupdate-notifier=false\nmin-release-age=2\nallow-git=none\n//r/:_authToken=T\n"),
        ("marker-lookalike", b"; >>> supply-chain-hardening: hello\nfund=true\n; <<< supply-chain-hardening\nx=1\n"),
        ("end-only", b"; <<< supply-chain-hardening\nfund=true\n"),
    ]
    return c


def npmrc_random(rng, n, merged_default):
    def key():
        r = rng.random()
        if r < 0.45:
            k = rng.choice(OUR_KEYS)
        elif r < 0.85:
            k = rng.choice(OTHER_KEYS)
        else:
            k = rng.choice(["${HOME}", "ignore-${A}", "x${B}y", "a b", "", "[]", "fund[]", "audit;x"])
        q = rng.random()
        if q < 0.08:
            k = '"' + k + '"'
        elif q < 0.12:
            k = "'" + k + "'"
        elif q < 0.15:
            k = k + "[]"
        return k

    def val():
        return rng.choice(["true", "false", "none", "all", "2", "7", "1", "0", "07", "x y", "\"q\"",
                           "'s'", "\"e\\\"s\"", "v ; c", "v # c", "", "999999999", "https://r.example/",
                           "${TOKEN}", "\xff"])

    def sp():
        return rng.choice(["", "", "", " ", "\t", rng.choice(USPACE)])

    def line():
        r = rng.random()
        if r < 0.62:
            return sp() + key() + sp() + "=" + sp() + val() + sp()
        if r < 0.70:
            return rng.choice(["; comment", "# comment", "; Managed by ansible-supply-chain-security",
                               "; Managed by supply-chain-harden action",
                               "; audit: install-time vulnerability REPORT only. It prints counts and blocks",
                               "; These lines are rewritten on every run. Your own settings go below them.",
                               "  ; indented"])
        if r < 0.78:
            return rng.choice(["[sec]", "[sec] ", "[ignore-scripts]", "[\"audit\"]", "[a]b]", "[]", "[ x ]"])
        if r < 0.84:
            return rng.choice(["; >>> supply-chain-hardening: Managed by ansible-supply-chain-security; self-check sha256:00",
                               "; <<< supply-chain-hardening"])
        if r < 0.92:
            return sp() + key()
        return rng.choice(["", " ", "=x", "before=2020-01-01"])

    out = []
    for i in range(n):
        lines = [line() for _ in range(rng.randint(0, 9))]
        eols = [rng.choice(["\n"] * 8 + ["\r\n", "\r"]) for _ in lines]
        s = "".join(l + e for l, e in zip(lines, eols))
        if lines and rng.random() < 0.15:
            s = s[:-len(eols[-1])]
        b = s.encode("utf-8", "surrogateescape") if "\xff" not in s else s.replace("\xff", "\udcff").encode("utf-8", "surrogateescape")
        if rng.random() < 0.05:
            b = b"\xef\xbb\xbf" + b
        r = rng.random()
        if r < 0.10:
            b = merged_default + b
        elif r < 0.15:
            b = b + merged_default
        elif r < 0.18:
            b = merged_default.replace(b"fund=false", b"fund=true") + b
        out.append((f"random-{i:04d}", b))
    return out


def npmrc_corpus(args, manifest, raw, work):
    tmp = tempfile.mkdtemp(prefix="npmrc-", dir=work)
    bodies = {}
    for name in ("default", "h1", "h8760", "npm-11.2.0", "npm-11.9.0"):
        with open(os.path.join(raw, name, "lookups.json")) as f:
            bodies[name] = json.load(f)["npmrc"].encode()
    rc, notes, merged_default = ucf_npmrc(args.src, b"", bodies["default"], tmp)
    assert rc == 0
    # each body's block (its merge into an empty file); a case's output is
    # stored as what follows that block, when it starts with it
    blocks = {}
    for bname, body in bodies.items():
        rc, notes, blocks[bname] = ucf_npmrc(args.src, b"", body, tmp)
        assert rc == 0

    def stored(bname, content):
        blk = blocks[bname]
        for bom in (b"", b"\xef\xbb\xbf"):
            if content.startswith(bom + blk):
                return {"bom": bool(bom), "keep": text_or_b64(content[len(bom + blk):])}
        return {"whole": text_or_b64(content)}

    rng = random.Random(20261203)
    corpus = npmrc_hand(merged_default) + npmrc_random(rng, args.random_npmrc, merged_default)
    out = []
    for name, data in corpus:
        for bname in (("default", "h1", "npm-11.2.0", "npm-11.9.0") if not name.startswith("random-") else
                      (rng.choice(["default", "h8760", "npm-11.2.0", "npm-11.9.0"]),)):
            rc, notes, content = ucf_npmrc(args.src, data, bodies[bname], tmp)
            case = {"name": name, "body": bname, "in": None if data is None else text_or_b64(data),
                    "rc": rc, "notes": notes,
                    "out": None if content is None or rc != 0 else stored(bname, content)}
            if rc == 0 and content is not None:
                rc2, notes2, content2 = ucf_npmrc(args.src, content, bodies[bname], tmp)
                case["again"] = {"rc": rc2, "notes": notes2, "same": content2 == content}
            out.append(case)
    return {"bodies": {k: text_or_b64(v) for k, v in bodies.items()},
            "blocks": {k: text_or_b64(v) for k, v in blocks.items()}, "cases": out}


# ---------------------------------------------------------------------------
# selfcheck: user_cfg_class, ucf_sign and ucf_sum (cksum), from v2's own block.

def ucf_block_call(src, fn_args, stdin=b""):
    script = ('src=$1; shift; '
              'eval "$(sed -n \'/^# >>> user_config$/,/^# <<< user_config$/p\' "$src")"; "$@"')
    p = subprocess.run(["/bin/bash", "-c", script, "_", os.path.join(src, "files", "user-config.sh")] + fn_args,
                       input=stdin, capture_output=True,
                       env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                            "LANG": "C.UTF-8", "HOME": "/nonexistent"})
    return p.returncode, p.stdout


SELF_KINDS = ["pnpm-yaml", "pnpm-rc", "yarn", "pip", "uv", "bun", "bundler", "cargo", "maven", "nuget",
              "composer", "composer-home", "npm-global"]


def selfcheck_corpus(args, manifest, work):
    blobdir = os.path.join(args.out, "internal/render/testdata/v2/blobs")
    tmp = tempfile.mkdtemp(prefix="cls-", dir=work)
    per_kind = {k: set() for k in SELF_KINDS}
    manifest = [c for c in manifest if "refused" not in c]
    for c in manifest:
        for key, blob in c["files"].items():
            if key.startswith("user-") and key[5:] in per_kind:
                per_kind[key[5:]].add(blob)
    per_kind["composer-home"] = set(per_kind["composer"])
    bodies = {}  # unsigned bodies, as the role passes them
    raw = os.path.join(work, "raw")
    for c in manifest:
        with open(os.path.join(raw, c["name"], "lookups.json")) as f:
            r = json.load(f)
        for k in SELF_KINDS:
            bk = "composer" if k == "composer-home" else k
            bodies.setdefault(k, set()).add(r[bk])
    rng = random.Random(4242)
    inputs = []  # (kind, label, bytes)

    def mut(kind, label, data, ref=None):
        # ref: (blob name, line index or None): the input is that render blob,
        # mutated as `label` says (Go's test rebuilds it and checks its sha256)
        inputs.append((kind, label, data, ref))

    nuget_stock = (b"\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n"
                   b"    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" protocolVersion=\"3\" />\n"
                   b"  </packageSources>\n</configuration>")
    for kind in SELF_KINDS:
        blobs_k = sorted(per_kind[kind])
        # every written file as it is; the mutations of four of them (the first,
        # the last and two between, by name), which is where the shapes differ
        picked = sorted({blobs_k[int(j * (len(blobs_k) - 1) / 3)] for j in range(4)})
        for blob in blobs_k:
            with open(os.path.join(blobdir, blob), "rb") as f:
                data = f.read()
            mut(kind, "written", data, (blob, None))
            if blob not in picked:
                continue
            mut(kind, "appended", data + b"//r/:_authToken=T\n", (blob, None))
            mut(kind, "no-final-newline", data[:-1], (blob, None))
            mut(kind, "crlf", data.replace(b"\n", b"\r\n"), (blob, None))
            lines = data.split(b"\n")
            if len(lines) > 3:
                i = rng.randrange(1, len(lines) - 1)
                mut(kind, "line-dropped", b"\n".join(lines[:i] + lines[i + 1:]), (blob, i))
                mut(kind, "line-doubled", b"\n".join(lines[:i] + [lines[i]] + lines[i:]), (blob, i))
            m = re.search(rb"self-check sha256:([0-9a-f]{64})", data)
            if m:
                h = m.group(1)
                mut(kind, "sum-flipped", data.replace(h, (b"0" if h[:1] != b"0" else b"1") + h[1:]), (blob, None))
                mut(kind, "sum-md5", data.replace(b"sha256:" + h, b"md5:0123abcd"), (blob, None))
                mut(kind, "unsigned", data.replace(b"; self-check sha256:" + h, b""), (blob, None))
            for ts in re.findall(rb"(?m)^(?:exclude-newer = \"|uploaded-prior-to = )(\d{4}-\d\d-\d\dT[0-9:.]*Z)", data):
                mut(kind, "cutoff-advanced", data.replace(ts, b"2031-01-02T00:00:00Z"), (blob, None))
                mut(kind, "cutoff-garbled", data.replace(ts, b"2031-01-02"), (blob, None))
        for body in sorted(bodies[kind]):
            b = body.encode()
            if kind.startswith("composer"):
                b = b[1:]  # the role's leading x
            mut(kind, "unsigned-body", b.rstrip(b"\n") + b"\n")
        mut(kind, "empty", b"")
        mut(kind, "blank", b"  \n\t\n")
        mut(kind, "foreign", b"registry=https://r/\n")
        mut(kind, "marker-only-1", b"# Managed by ansible-supply-chain-security\n")
        mut(kind, "marker-only-semi", b"; Managed by supply-chain-harden action\n")
        mut(kind, "marker-line3", b"a\nb\n# Managed by ansible-supply-chain-security\n")
        mut(kind, "nuget-stock", nuget_stock)
        mut(kind, "nuget-stock-crlf-comment", nuget_stock.replace(b"\n", b"\r\n").replace(b"<configuration>", b"<configuration><!-- x -->"))
        mut(kind, "nuget-stock-nobom", nuget_stock[3:] + b"\n")
        mut(kind, "nuget-stock-extra", nuget_stock.replace(b"</packageSources>", b"<add key=\"x\" value=\"y\" /></packageSources>"))
        mut(kind, "composer-empty-obj", b"{}\n")
        mut(kind, "composer-empty-config", b"{\n    \"config\": {}\n}\n")
        mut(kind, "composer-spaced", b" { \"config\" : { } } ")
        mut(kind, "composer-other", b"{\"config\": {\"github-oauth\": {\"github.com\": \"T\"}}}\n")
        mut(kind, "bundler-old-1", b"---\nBUNDLE_FROZEN: \"true\"\nBUNDLE_DEPLOYMENT: \"true\"\nBUNDLE_DISABLE_EXEC_LOAD: \"true\"\n")
        mut(kind, "bundler-old-2", b"---\nBUNDLE_FROZEN: \"true\"\nBUNDLE_COOLDOWN: \"14\"\nBUNDLE_DISABLE_CHECKSUM_VALIDATION: \"false\"\n")
        mut(kind, "bundler-old-2-nonl", b"---\nBUNDLE_FROZEN: \"true\"\nBUNDLE_COOLDOWN: \"14\"\nBUNDLE_DISABLE_CHECKSUM_VALIDATION: \"false\"")
        mut(kind, "old-marker-settings", b"# Managed by ansible-supply-chain-security\nminimumReleaseAge: 2880\nignoreScripts: true\n")
        mut(kind, "old-semi-settings", b"; Managed by ansible-supply-chain-security\nminimum-release-age=2880\nignore-scripts=true\n")
        mut(kind, "old-pip", b"; Managed by ansible-supply-chain-security\n[global]\ndisable-pip-version-check = true\n\n[install]\nonly-binary = :all:\n")
        mut(kind, "old-cargo", b"# Managed by ansible-supply-chain-security\n[net]\ngit-fetch-with-cli = true\nretry = 3\n")
        mut(kind, "marker-nul-tokens", b"# Managed by ansible-supply-chain-security\n\x00//r/:_authToken=T\nregistry=x\n")
        mut(kind, "semi-marker-nul-tokens", b"; Managed by ansible-supply-chain-security\nx=1\x00\n//r/:_authToken=T\n")
        mut(kind, "nul-in-marker", b"# Managed by ansible-supply-chain-security\x00\nminimumReleaseAge: 2880\n")
        mut(kind, "composer-nul", b"{\n  \"config\": {\x00\n  \"github-oauth\": \"T\"\n}\n")
    out = []
    for kind, label, data, ref in inputs:
        path = os.path.join(tmp, "f")
        with open(path, "wb") as f:
            f.write(data)
        rc, cls = ucf_block_call(args.src, ["user_cfg_class", kind, path])
        if rc != 0:
            sys.exit(f"user_cfg_class {kind} {label}: rc {rc}")
        e = {"kind": kind, "label": label, "class": cls.decode().strip(),
             "sha256": hashlib.sha256(data).hexdigest()}
        if ref:
            e["blob"] = ref[0]
            if ref[1] is not None:
                e["line"] = ref[1]
        else:
            e["in"] = text_or_b64(data)
        out.append(e)
    # ucf_sign on every unsigned body, and on a few shapes of marker
    sign = []
    signin = set()
    for kind in SELF_KINDS:
        for body in bodies[kind]:
            if not kind.startswith("composer"):
                signin.add(body.encode())
    signin |= {b"---\n# Managed by ansible-supply-chain-security\nA: 1\n",
               b"<?xml?>\n<!-- Managed by x -->\n<a/>\n",
               b"; Managed by y\nexclude-newer = \"2026-01-01T00:00:00Z\"\nuploaded-prior-to = 2026-01-01T00:00:00.25Z\n",
               b"no marker\nhere\n", b"a\nb\n# Managed by z\n", b"# Managed by w", b"# Managed by w\n\n\n",
               b"# Managed by v\n  indented\\back\\slash\n\ttab\n"}
    for b in sorted(signin):
        rc, o = ucf_block_call(args.src, ["ucf_sign"], b)
        sign.append({"in": text_or_b64(b), "rc": rc, "out": text_or_b64(o) if rc == 0 else None})
    # POSIX cksum (ucf_sum cksum) vectors
    ck = []
    for n in list(range(0, 10)) + [31, 32, 33, 255, 256, 257, 1000, 4096, 65537]:
        data = bytes(rng.randrange(256) for _ in range(n))
        rc, o = ucf_block_call(args.src, ["ucf_sum", "cksum"], data)
        ck.append({"in": b64(data), "sum": o.decode().strip()})
    # the patterns and the line checksums themselves, as v2 prints them
    settings = {}
    for kind in SELF_KINDS:
        rc, o = ucf_block_call(args.src, ["ucf_settings", kind])
        settings[kind] = o.decode()
    rc, lines = ucf_block_call(args.src, ["eval", 'printf "%s" "$UCF_LINES"'])
    return {"classify": out, "sign": sign, "cksum": ck, "settings": settings,
            "ucf_lines": lines.decode().split()}


# ---------------------------------------------------------------------------
# /etc/environment: ansible.builtin.blockinfile, run as the module.

def env_corpus(args, manifest, disc, work):
    blobdir = os.path.join(args.out, "internal/render/testdata/v2/blobs")
    # three blocks: the default's, and the shortest and longest of the others
    # (blockinfile does not look into the block; more would only repeat)
    byname = {c["name"]: c["files"]["env-block"] for c in manifest if "refused" not in c}
    sizes = sorted({(os.path.getsize(os.path.join(blobdir, b)), b) for b in byname.values()})
    blocks = sorted({byname["default"], sizes[0][1], sizes[-1][1]})
    marker = disc["env_marker"]
    mb = marker.replace("{mark}", "BEGIN")
    me = marker.replace("{mark}", "END")
    with open(os.path.join(blobdir, blocks[0]), "rb") as f:
        blk0 = f.read()
    ubuntu = b'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"\n'
    prev = (mb + "\n").encode() + blk0 + b"\n" + (me + "\n").encode()
    inputs = [
        ("absent", None), ("empty", b""), ("ubuntu", ubuntu), ("ubuntu-nonl", ubuntu[:-1]),
        ("ours", prev), ("ubuntu-ours", ubuntu + prev), ("ours-middle", ubuntu + prev + b"LANG=C.UTF-8\n"),
        ("ours-stale", ubuntu + (mb + "\nOLD=1\n" + me + "\n").encode() + b"X=1\n"),
        ("ours-empty-block", (mb + "\n" + me + "\n").encode()),
        ("ours-nonl", ubuntu + prev[:-1]),
        ("begin-only", ubuntu + (mb + "\nX=1\n").encode()),
        ("end-only", ubuntu + (me + "\nX=1\n").encode()),
        ("end-before-begin", ubuntu + (me + "\nX=1\n" + mb + "\nY=2\n").encode()),
        ("two-blocks", ubuntu + prev + b"Z=1\n" + prev),
        ("marker-trailing-space", ubuntu + (mb + " \nX=1\n" + me + "\n").encode()),
        ("marker-crlf", (mb + "\r\nX=1\r\n" + me + "\r\n").encode()),
        ("crlf-host", b'PATH="/usr/bin"\r\nLANG=C\r\n'),
        ("cr-host", b'PATH="/usr/bin"\rLANG=C\r'),
        ("tab", b"A=\tb\n"),
        ("utf8", "LANG=ru_RU.UTF-8\nGREETING=привет\n".encode()),
        ("invalid-utf8", b"X=\xff\xfe\n"),
        ("vt", b"A=1\x0bB=2\n"), ("ff", b"A=1\x0cB=2\n"), ("fs", b"A=1\x1cB=2\n"),
        ("nel", "A=1\u0085B=2\n".encode()), ("lsep", "A=1 B=2\n".encode()),
        ("nul", b"A=1\x00\n"), ("esc", b"A=\x1b[31m\n"), ("del", b"A=\x7f\n"),
        ("old-marker-other", ubuntu + b"# BEGIN SUPPLY CHAIN HARDENING\nX=1\n# END SUPPLY CHAIN HARDENING\n"),
        ("blank-lines", b"\n\nA=1\n\n"),
        ("comment", b"# a comment\nA=1\n"),
    ]
    pys = {"2.21": args.python_latest, "2.18": args.python_218}
    out = []
    tmp = tempfile.mkdtemp(prefix="env-", dir=work)
    for bname in blocks:
        with open(os.path.join(blobdir, bname), "rb") as f:
            block = f.read().decode()
        for name, data in inputs:
            res = {}
            for ver, py in pys.items():
                path = os.path.join(tmp, "environment")
                if os.path.lexists(path):
                    os.unlink(path)
                if data is not None:
                    with open(path, "wb") as f:
                        f.write(data)
                margs = {"ANSIBLE_MODULE_ARGS": {"path": path, "marker": marker, "create": True,
                                                 "mode": "0644", "block": block}}
                argf = os.path.join(tmp, "args.json")
                with open(argf, "w") as f:
                    json.dump(margs, f)
                p = subprocess.run([py, "-m", "ansible.modules.blockinfile", argf], capture_output=True, cwd=tmp)
                ok = False
                try:
                    j = json.loads(p.stdout.decode(errors="replace").strip().splitlines()[-1])
                    ok = not j.get("failed")
                except Exception:
                    j = {}
                content = None
                if ok and os.path.exists(path):
                    with open(path, "rb") as f:
                        content = f.read()
                res[ver] = {"ok": ok, "out": None if content is None else text_or_b64(content),
                            "msg": "" if ok else (j.get("msg") or p.stderr.decode(errors="replace")[-300:])}
            out.append({"block": bname, "name": name, "in": None if data is None else text_or_b64(data),
                        "ansible": res})
    return {"marker": marker, "cases": out}


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="v2 checkout (read-only)")
    ap.add_argument("--out", required=True, help="output root (mirrors the repo)")
    ap.add_argument("--work", required=True)
    ap.add_argument("--ansible-playbook", required=True)
    ap.add_argument("--python-latest", required=True, help="python of the venv with the golden ansible-core")
    ap.add_argument("--python-218", required=True, help="python of the venv with ansible-core 2.18")
    ap.add_argument("--random-npmrc", type=int, default=300)
    ap.add_argument("--jobs", type=int, default=8, help="parallel ansible-playbook runs for the cases")
    ap.add_argument("--only-render", action="store_true", help="stop after the rendered cases (cross-check mode)")
    args = ap.parse_args()

    disc = discover(args.src)
    cs = cases()
    raw = os.path.join(args.work, "raw")
    os.makedirs(raw, exist_ok=True)
    derived_names, cut = write_playbook(args.work, args.src, disc, cs, raw, args.jobs)
    run_playbooks(args.ansible_playbook, args.work, [f"cases-{j}.yml" for j in range(args.jobs)] +
                  ([] if args.only_render else ["derived.yml"]))
    manifest = render_cases(args, disc, cs, args.work, raw)
    ver = subprocess.run([args.ansible_playbook, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    meta = {"generator": "tests/v2golden/generate.py", "ansible": ver,
            "bash": subprocess.run(["/bin/bash", "--version"], capture_output=True, text=True).stdout.splitlines()[0],
            "template_tasks": disc["template_tasks"], "copy_excluded": COPY_CONTENT_EXCLUDED,
            "excluded_templates": sorted(EXCLUDED_TEMPLATES)}
    d = os.path.join(args.out, "internal/render/testdata/v2")
    with open(os.path.join(d, "manifest.json"), "w") as f:
        json.dump({"meta": meta, "cases": manifest}, f, indent=1, sort_keys=True, ensure_ascii=False)
        f.write("\n")
    if args.only_render:
        return
    with open(os.path.join(raw, "derived.json")) as f:
        derived = json.load(f)
    with open(os.path.join(raw, "cutoffs.json")) as f:
        cutoffs = json.load(f)
    pd = os.path.join(args.out, "internal/policy/testdata/v2")
    os.makedirs(pd, exist_ok=True)
    with open(os.path.join(pd, "derived.json"), "w") as f:
        json.dump({"meta": meta, "names": derived_names,
                   "hours": {str(i + 1): row for i, row in enumerate(derived)}}, f, indent=0, sort_keys=True)
        f.write("\n")
    with open(os.path.join(pd, "cutoffs.json"), "w") as f:
        json.dump({"meta": meta, "cases": [{"epoch": int(c["e"]), "hours": c["h"], "uv": r[0], "pip": r[1]}
                                           for c, r in zip(cut, cutoffs)]}, f, indent=1, sort_keys=True)
        f.write("\n")
    nd = os.path.join(args.out, "internal/npmrc/testdata/v2")
    os.makedirs(nd, exist_ok=True)
    with open(os.path.join(nd, "merge.json"), "w") as f:
        json.dump({"meta": meta, **npmrc_corpus(args, manifest, raw, args.work)}, f, indent=1,
                  sort_keys=True, ensure_ascii=False)
        f.write("\n")
    sd = os.path.join(args.out, "internal/selfcheck/testdata/v2")
    os.makedirs(sd, exist_ok=True)
    with open(os.path.join(sd, "selfcheck.json"), "w") as f:
        json.dump({"meta": meta, **selfcheck_corpus(args, manifest, args.work)}, f, indent=1,
                  sort_keys=True, ensure_ascii=False)
        f.write("\n")
    ed = os.path.join(args.out, "internal/envfile/testdata/v2")
    os.makedirs(ed, exist_ok=True)
    with open(os.path.join(ed, "blockinfile.json"), "w") as f:
        json.dump({"meta": meta, **env_corpus(args, manifest, disc, args.work)}, f, indent=1,
                  sort_keys=True, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
