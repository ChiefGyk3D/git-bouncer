# Changelog

## 1.0.1

A security release. Please upgrade: `npm install -g git-bouncer@1.0.1`. The sandbox image is rebuilt automatically, because its tag includes a hash of the scanner.

### Security

- **[GHSA-mqx2-c936-684c](https://github.com/ylove/git-bouncer/security/advisories/GHSA-mqx2-c936-684c) (high): the auto-run checks stopped looking without saying so.** They stopped at 50,000 files or five folders deep, kept only the first 10 workspace files, 20 dev containers, 200 instruction files and 50 husky hooks, and skipped large hooks and unreadable files. A repo padded with files could hide a folder-open VS Code task, a dev container's host command or AI-agent hooks and still be let in. Now:
  - The repo root and the folders editors and agents read are always listed in full, and every matching file is checked.
  - Anything that still can't be checked is a coverage gap (`AUTORUN-SCAN-INCOMPLETE`, `SCAN-UNREADABLE`), so the result is INCOMPLETE, never a pass.
  - A config or hook that runs commands but is too large to check is a FAIL.
- **[GHSA-mvgm-mpx9-xcpm](https://github.com/ylove/git-bouncer/security/advisories/GHSA-mvgm-mpx9-xcpm) (medium): fail-open paths in the handoff and the dependency checks.**
  - `bouncer clone` no longer runs `git clone` against the remote before verifying anything. It fetches only the scanned commit, by its ID.
  - If the project `.npmrc` can't be moved out of the way, npm doesn't run in the sandbox.
  - Lockfiles and projects are found at any depth.
  - Install scripts are read from every package npm installed, and the registry is asked about the ones the Linux sandbox skipped, so a lockfile can't hide them.
  - Host git and npm start from an allowlisted environment.
  - A requested Snyk run that can't finish makes the result incomplete.
  - Incomplete `npm audit signatures` answers count as unchecked.
- **Found while fixing those (pre-existing):**
  - `.npmrc` was read differently from how npm reads it, so `node-options` or a registry plus a token could go unflagged. It is now parsed with npm's rules, including `userconfig=`/`globalconfig=`, which load another config file from the repo.
  - `.yarnrc` and `.yarnrc.yml` settings (yarnPath, registries, TLS, plugins) are read the way yarn reads them.
  - Spoofed "bundled" lockfile entries, old v1 lockfiles, registry URLs with dot segments, and URL dependencies in workspaces, `file:` dependencies or `overrides` could steer npm.
  - Host npm could start a `node` the repo ships, through a relative PATH entry.
  - The download-and-run check missed shapes such as a long URL before `&& chmod +x`, a carriage return before `| sh`, `sh -c "$(curl ...)"`, and exec-form PowerShell. It now catches everything 1.0.0 caught (checked against 1.0.0's own pattern) and more, in linear time.
  - Dev containers mounting `/` or `/Users`, configs stored in Git LFS, and padded `.pth` or `AGENTS.md` files are flagged.
  - Some checks could be made to take hours.
  - A folder with ~140,000 subfolders, and files named like `x.constructor`, crashed the scan.
  - A flood of findings could hide a coverage gap.

Thanks to **ChiefGyk3D** for both reports, with precise reproductions.

### Changed behavior

- **One-commit clone.** `bouncer clone` gives you a copy of exactly the scanned commit. The default branch is checked out tracking `origin`; anything asked for with `--ref` is a detached HEAD. `git pull` or `git fetch --unshallow` would bring in commits git-bouncer hasn't checked.
- **More INCOMPLETE results.** Results are INCOMPLETE more often when something genuinely wasn't checked. New coverage-gap findings: `AUTORUN-SCAN-INCOMPLETE`, `SCAN-UNREADABLE`, `DEP-SCRIPTS-UNCHECKED`. `SNYK-UNAVAILABLE` is now medium when you asked for Snyk.
- **Fewer automatic installs.** Dependencies are installed automatically only from a lockfile where every package comes from the npm registry, and never from an old (npm 6, v1) lockfile.

## 1.0.0

The first release. git-bouncer is a door check for repositories you didn't write:

- **ID check** (on your machine, before anything downloads): look-alike owners and repos (`micr0s0ft`), impersonated famous projects, accounts that changed hands, brand-new accounts and repos, and repos named in public malware reporting. If GitHub can't be asked, the result is INCOMPLETE, never a pass.
- **Pat-down** in a throwaway, locked-down Docker or Podman container (non-root, no capabilities, read-only root, noexec work area, no mounts, no credentials, no host environment):
  - hardened one-commit clone (https only, no hooks, no symlinks, object verification, no submodules)
  - auto-run on open: VS Code `folderOpen` tasks, dev container `initializeCommand` and credential mounts, AI-agent hooks and MCP servers
  - install-time execution: every script npm would run (`hasInstallScript`, `binding.gyp`, workspaces, the `dependencies` hook), plus `.npmrc`/`.yarnrc`/`.pnpmfile.cjs` tricks that work even with `--ignore-scripts`
  - poisoned dependencies: known-malicious packages (OSV), lockfile checksum mismatches (`npm ci --ignore-scripts`), invalid registry signatures, non-registry sources, typosquats
  - hidden code: off-screen payloads, decode-then-execute, fake fonts, blockchain C2, invisible Unicode, Trojan Source
- **Verdict and handoff:** let in / warning / turned away / incomplete. A clean repo is cloned to your machine at the exact scanned commit, with isolated git (no hooks, filters, LFS or your global config) and symlinks written as plain files, and `git status` must confirm the files on disk match the commit. npm projects the sandbox installed are installed lockfile-exact with `npm ci --ignore-scripts`: **git-bouncer never runs install scripts for you.**
- **No Docker?** Podman, an install offer (Podman recommended), or GCP Cloud Build / AWS CodeBuild in your own account (`--runtime gcp|aws`, `--dry-run`; not live-tested by the maintainer). A GitHub Codespaces runtime is planned.
- **Opt-in shell integration:** `git clone <url> --bouncer`.
- Optional **Snyk** on copies of the manifests, with your token kept on the host.

Built in public: every change went through a pull request with an adversarial review, and every finding from those reviews is a regression test.

Known limitations are in [THREAT_MODEL.md](THREAT_MODEL.md#known-limitations-read-these).
