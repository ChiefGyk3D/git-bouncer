# Changelog

## Unreleased

- **A Rust repo is never called safe** (first step of #36; other build systems stay open). Deliberately blunt: any repo with a `Cargo.toml`, `Cargo.lock`, `build.rs`, `rust-toolchain(.toml)`, `.cargo/config(.toml)` or any `.rs` file gets `CARGO-BUILD-UNVERIFIED`, by file name only: at best `? BUILD IT IN A SANDBOX`, exit code 2. The messages say not to open the folder in an IDE on this machine (rust-analyzer runs build scripts and proc macros). Dependencies' build scripts are not analysed.

## 1.1.0

.NET support, and a Codespaces sandbox for machines without Docker or Podman. Upgrade with `npm install -g git-bouncer@1.1.0`; the sandbox image is rebuilt automatically.

### .NET projects and NuGet packages

From July to November 2026, a campaign aimed at .NET developers (fake freelance gigs and take-home tests) hid malware in 13 NuGet packages. The payload was in the packages' own MSBuild `.targets` files, which run on `dotnet build` and as soon as Visual Studio, Rider or C# Dev Kit opens the project. git-bouncer now checks .NET repositories, and every NuGet package they would restore, for that kind of hook, without running MSBuild.

- **A .NET build is never called safe.** MSBuild is a programming language, so a static check can find known attack shapes but can't prove a build harmless. Every .NET repo gets `DOTNET-BUILD-UNVERIFIED`. The best result is `? BUILD IT IN A SANDBOX  No red flags found, but git-bouncer never calls a .NET build safe.`: exit code 2, `"verdict": "incomplete"` in `--json`. Build and open the project only in a throwaway VM, container or Codespace.
- **The repo's own build logic.** Project files of every kind (`*.csproj`, `*.vcxproj`, any `*.*proj`, `.projitems`, `.csproj.user`), solutions, `Directory.Build.*`, `.rsp` files and every file a project imports are read as XML, decoded the way MSBuild decodes them. Flagged:
  - commands, and pre/post-build events (including C++ projects, the shape of the 2021 fake research projects);
  - inline and custom tasks, and analyzers;
  - downloads, and compiler or tool replacement;
  - writes into places later builds or tools run: `Directory.Build.*` where projects pick it up, MSBuild's ImportAfter folders, the NuGet package cache, the .NET SDK, `~/.ssh`, `~/.gitconfig`.
- **.NET 10 file-based apps.** A lone `app.cs` with `#!` or `#:package`/`#:sdk`/`#:property`/`#:project` directives is checked like a project. These are what `dotnet run app.cs` builds, and VS Code's C# extension restores them when the file is opened. The same goes for `.csx`/`.fsx` scripts with `#r "nuget: …"`.
- **Where packages come from.** `nuget.config` files and the `RestoreSources`, `RestoreConfigFile` and `RestorePackagesPath` properties. Feeds other than nuget.org, `http://` feeds, and `%TOKEN%` credentials sent to another feed are flagged.
- **The packages themselves.** Every referenced NuGet package and its dependencies are downloaded from nuget.org inside the sandbox, following NuGet's own version rules (floating versions, ranges, central package management, MSBuild SDKs, global.json). Each package is opened in memory, and its build files are followed through every import, including imports into other packages.
  - **What FAILs:** a package that downloads and runs code, or that runs a program it ships.
  - **The exception:** a well-established package (a verified owner on nuget.org, or over a million downloads) running its own program is a warning instead. Its analyzers are only noted.
- **Known malware and vulnerabilities.** Pinned references go through OSV, so known-malicious package names are a FAIL, including the 2026 campaign's packages and repos. `packages.lock.json` hashes are checked against the packages nuget.org serves.
- **Nothing is skipped silently.** A version from a property function, a package from another feed, a package nuget.org doesn't have, or XML git-bouncer can't read is a coverage gap. The new gap IDs are `DEP-NUGET-UNRESOLVED`, `DEP-NUGET-MISSING` and `DEP-NUGET-INCOMPLETE`.
- **After cloning,** git-bouncer never restores or builds a .NET project for you. It says to build and open it only in a throwaway environment.

If you know MSBuild or NuGet well, [CONTRIBUTING.md](CONTRIBUTING.md) has a section on improving .NET coverage. Pull requests are welcome.

### GitHub Codespaces sandbox

With no Docker or Podman, git-bouncer can run its pat-down in a throwaway GitHub Codespace on your account (it asks first, default no; or `--runtime codespace`). See [docs/codespaces.md](docs/codespaces.md).

- **Never from the suspect repo.** The Codespace is created from git-bouncer's own repository and pinned config, and only if that config matches the hash your installed version carries.
- **No credentials.** The scanner starts with an empty environment, and SSH agent and X11 forwarding are off whatever your `~/.ssh/config` says.
- **Always cleaned up.** The Codespace is deleted afterwards, even when you interrupt the run.
- **Maintainer guard.** People who can push to `ylove/git-bouncer` are refused this runtime unless they opt in, because their Codespace token could change git-bouncer itself.
- **Weaker than Docker or Podman:** the scanner runs directly in the throwaway VM, not in the hardened container (THREAT_MODEL T9). Use a local engine when you have one.

### Changed behavior

- **.NET repos no longer exit 0.** A .NET repo that 1.0.1 let in now ends as BUILD IT IN A SANDBOX (exit 2), or as a FAIL when git-bouncer recognizes an attack. Scripts that treat exit 2 as an error will see this for every .NET repo.
- **A sandbox that can't start** (for example, a Codespace that never comes up) is reported as "The sandbox could not run: …" with exit code 2, and `"verdict": "incomplete", "stage": "sandbox"` in `--json`.

### Fixed

- **A byte-order mark could hide Unicode findings** (since 1.0.0). A UTF-16 or UTF-32 byte-order mark in front of a UTF-8 `CLAUDE.md`, `AGENTS.md` or shell script made git-bouncer read the file in the wrong encoding and miss Unicode smuggling and bidi characters. Shells and most tools ignore that mark and read the UTF-8 text. Both readings are now checked, and the worse result counts.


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
