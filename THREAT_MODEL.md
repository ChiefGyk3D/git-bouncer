# git-bouncer threat model

git-bouncer is a door check for code you didn't write. You run `bouncer clone <url>` instead of `git clone <url>` the first time you touch an unfamiliar repository: a take-home test from a recruiter, a starter kit from a tutorial, a repo someone sent you. It inspects the repository in a throwaway sandbox before any of it reaches your machine.

This document says what it protects, what it assumes, what it does about each threat, and what it **cannot** do. If you find a gap, please report it privately (see [SECURITY.md](SECURITY.md)).

## What we're protecting

| Asset | Why an attacker wants it |
|---|---|
| Credentials on your machine: `~/.ssh`, git credential helpers, `gh` tokens, `~/.npmrc`, cloud CLIs (`~/.aws`, `gcloud`), browser cookies and saved passwords, crypto wallets | Push malware into *your* repos (PolinRider did exactly this), take over cloud accounts, steal money |
| Your other repositories and their CI/CD | Supply-chain spread: one compromised developer infects every project they can push to |
| Your machine itself | Persistence, remote access, a foothold into your employer's network |

## Who we're defending against

- **A malicious repository author.** They control every file in the repo, the repo's metadata (name, description, stars can be bought), its dependencies' names and versions, and any package registry entries they publish. They know this tool exists and can read its source.
- **A compromised legitimate repository.** A real project whose maintainer was phished, so the history and reputation look fine but recent commits don't.
- **Look-alike identities.** `micr0s0ft/vscode`, `expresss`, `cross-env` vs `crossenv`.

Out of scope: an attacker who already controls your machine, your DNS or your network path to GitHub/npm (TLS is trusted), the container runtime, GitHub/npm/OSV themselves, or the npm package you installed git-bouncer from (see "Trusting git-bouncer itself" below).

## Trust boundaries

```
  your machine (trusted)                       throwaway sandbox (untrusted)
 ┌────────────────────────────────┐           ┌─────────────────────────────────────┐
 │ bouncer CLI                    │  argv     │ scanner (git-bouncer's own code)    │
 │  · validates the URL           │ ────────► │  · hardened git fetch of ONE commit │
 │  · ID check (GitHub API)       │           │  · static checks, no repo code runs │
 │  · reads the report            │ ◄──────── │  · npm ci --ignore-scripts, OSV,    │
 │  · asks you before anything    │  JSON     │    npm audit signatures             │
 │    touches your disk           │ (size-    │  · no credentials, no host mounts   │
 │  · clones at the scanned SHA   │  capped,  │  · non-root, no capabilities,       │
 │  · Snyk (optional) on copied   │  schema-  │    read-only root, noexec tmpfs     │
 │    manifests only              │  checked) └─────────────────────────────────────┘
 └────────────────────────────────┘
```

Rule of the boundary: **secrets never cross into the sandbox, and nothing from the sandbox is trusted on the way out.** The report is treated as attacker-influenced data.

## Threats and mitigations

### T1. The repo runs code during install
npm/yarn/pnpm lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) run automatically. So do Python `setup.py` builds, `.pth` files, MSBuild targets on `dotnet build`, and husky hooks once installed.
- In the sandbox, dependencies are installed with `--ignore-scripts`, so **no repo or dependency code is executed**.
- The install scripts the scan can see are listed: the repo's own (including workspaces, the `dependencies` hook and `binding.gyp` builds) and every dependency npm installed, read from that package's own `package.json` (packages npm skips on Linux are looked up on the npm registry). Download-and-execute patterns are FAIL. Unknown install scripts are WARN. A short, documented allowlist of well-known native packages (esbuild, sharp, …) is informational.
- **.NET:** MSBuild runs targets from the project, its `Directory.Build.*` files, `*.csproj.user`, every file those import, and every NuGet package it uses (`build/`, `buildTransitive/`, `buildMultiTargeting/`, `buildCrossTargeting/`, and what those import), on `dotnet restore` and `dotnet build`. The sandbox never runs MSBuild or `dotnet`. It reads every MSBuild file with an XML reader that follows the rules MSBuild's own reader applies (comments, CDATA, processing instructions, quoted `>`, character references, the byte-order mark or else UTF-8, never the declared encoding; a DOCTYPE ignored), and NuGet's files with NuGet's rules, so a file can't show the scanner one thing and MSBuild another; a file that isn't valid XML is a coverage gap. Projects are found by name (`*.*proj`) and through every solution (`.sln`, `.slnx`, `.slnf`) and `ProjectReference`, whatever they are called; imports are followed to any depth, including files named only by a property's value and the `ImportBefore`/`ImportAfter` folders of a replaced `MSBuildExtensionsPath`. It downloads every package it can resolve **from nuget.org only** (every redirect checked before it is followed), reading each one as data in memory (no extraction to disk; the zip reader refuses encrypted, ZIP64, overlapping and size-lying archives, and entry names are read the way NuGet reads them). A package's build files are followed into the files they import from other packages, and see the repo's property definitions, as in a real build. Build steps include `<Exec>`, pre/post-build events, custom and inline tasks (a task DLL a package ships or the repo commits counts as a program), tool replacements (`CscToolPath`) and replacements of MSBuild's own targets, `<Analyzer>` items, `<MSBuild>` calls and writes into the places later builds, the IDE or the shell read. Steps that download, decode or launch programs, or persist a build file, are FAIL. A little-known package running a program it ships is FAIL; a well-established but unverified one (1,000,000+ downloads, which can be inflated) is WARN for every build step, plain commands included (the count only softens analyzers and harmless install scripts); other steps are WARN, or noted when the owner holds a verified ID prefix on nuget.org and git-bouncer could work out what the step runs. NuGet settings given as MSBuild properties (`RestoreSources`, `RestoreConfigFile`, `RestorePackagesPath`, also through `Directory.Build.rsp`) are checked like `nuget.config`. git-bouncer never restores or builds .NET projects on your machine.
- **A .NET repo is never PASS.** All of the above reads MSBuild without running it, which is an approximation (see Limitations), so every repo with a .NET build input (found by a plain name check over the whole file list, separate from the analysis, plus a look at the top of `.cs`, `.csx` and `.fsx` files: a .NET 10 file-based app with `#:` or `#!` directives, which `dotnet run app.cs` and the C# extension for VS Code build with no project file, or a script that pulls NuGet packages with `#r "nuget: ..."`) gets `DOTNET-BUILD-UNVERIFIED`, a coverage gap. A file-based app's directives (`#:package`, `#:sdk`, `#:property`, `#:project`) are read as the virtual project the SDK builds from them, so its packages are inspected like any other. The best a .NET repo gets is "build it in a sandbox": no known red flags, but build and open it only in a throwaway VM, container or Codespace with no credentials. Everything the checks recognise is still reported, so known attack shapes are still a FAIL.
- **That list can be incomplete** (old v1 lockfiles, `file:` and git dependencies, projects in subfolders), so "no scripts found" is never treated as "no scripts". **git-bouncer never runs install scripts on your machine:** the handoff always installs with `npm ci --ignore-scripts`. Running them is a separate step you take yourself (`npm rebuild`) after reading the list.

### T2. The repo runs code when you merely open it
- `.vscode/tasks.json` with `"runOn": "folderOpen"` → FAIL. Workspace settings that select executables (`typescript.tsdk`, interpreter paths, terminal profiles) → WARN.
- Dev containers: `initializeCommand` runs **on your host** → FAIL. Mounting `~/.ssh`, cloud credentials or the Docker socket → FAIL. In-container lifecycle commands → listed.
- AI coding agents: committed `.claude/settings.json` hooks, MCP server configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) that launch local commands → WARN (FAIL with download-and-execute), plus download-and-run instructions in `AGENTS.md`/`CLAUDE.md`.
- .NET IDEs: Visual Studio, Rider and VS Code's C# Dev Kit run design-time builds when a project is opened, so MSBuild targets in the repo and in its NuGet packages, analyzers, `tools/init.ps1` scripts and custom MSBuild SDKs can run on open. They are checked as in T1. `global.json` `sdk.paths` pointing into the repo (every `dotnet` command would run repo-supplied SDK code) → FAIL.
- Build/dev config files (`next.config.js`, `vite.config.ts`, `tailwind.config.js`, `eslint` configs, …) that spawn processes, open network connections or read home-directory secrets → WARN, or FAIL when combined.
- **No limit hides an auto-run file.** The repo root and the folders editors and agents read (`.vscode`, `.devcontainer`, `.claude`, `.cursor`, `.gemini`, `.roo`, `.husky`, `.github`) are listed in full before anything else, and every matching file is checked, not the first N. Instruction files are found at any depth. Anything that still can't be checked (an unreadable file or folder, a file over 16 MiB, more than 400,000 files and folders) is reported as a coverage gap, so the result is INCOMPLETE, never a pass. (Fixed in 1.0.1: GHSA-mqx2-c936-684c.)

### T3. Hidden code
- Code pushed hundreds of columns right (PolinRider's trick) → FAIL.
- Decode-then-execute (`eval(atob(…))`, `exec(base64.b64decode(…))`) → FAIL.
- Trojan Source bidi controls, Unicode tag characters and variation-selector smuggling → FAIL in code; invisible characters → WARN/FAIL by density.
- Files that lie about their type (a `.woff2` "font" that is JavaScript) → FAIL; executables disguised under other extensions → FAIL; committed executables → WARN.
- Blockchain dead-drop C2 (reading Ethereum/Tron transaction data and executing it) → FAIL.
- Indicators of compromise from public reporting (wallets, C2 IPs, package and repo names) → FAIL. This is a **dated snapshot**; see limitations.

### T4. Poisoned or tampered dependencies
- Known-malicious packages (OSV `MAL-` advisories via osv-scanner, which covers npm, PyPI, NuGet, Go, crates and more) → FAIL.
- **Checksum mismatch:** `npm ci` verifies every tarball against the lockfile's sha512 `integrity`; a mismatch (`EINTEGRITY`) → FAIL. Invalid registry signatures (`npm audit signatures`) → FAIL.
- Lockfile tampering: `resolved` URLs that point anywhere but the registry (http, git, random tarball hosts) → FAIL/WARN. Missing or weak (sha1) integrity → WARN.
- Project `.npmrc` that redirects the registry, or sets `git`, `script-shell`, `node-options` and similar (which can make npm run arbitrary programs even with `--ignore-scripts`) → FAIL. In the sandbox the project `.npmrc` is moved out of the repo before npm runs; if it can't be moved, npm isn't run there at all and the result is incomplete.
- Install scripts are read from the `package.json` of every package folder under `node_modules`, found by listing the folders, not from lockfile entries: the lockfile is a file in the repo, so an entry that leaves out `hasInstallScript`, an old v1 lockfile, a name a key check would reject, or a package bundled inside another can't hide a script. Packages npm didn't install on Linux are looked up on the npm registry; if it can't answer, the result is incomplete.
- NuGet: every resolved package (direct, transitive, MSBuild SDKs, local tools) goes to OSV as a lockfile written outside the repo, including references nuget.org no longer serves (deleted malware keeps its advisory) → FAIL on `MAL-`. A `packages.lock.json` content hash that doesn't match nuget.org → FAIL. `nuget.config` feeds other than nuget.org (http → FAIL), credentials from your environment sent to another feed → FAIL, package folders inside the repo → WARN/FAIL.
- Typosquatted dependency names (`expresss`, `crossenv`) → WARN.
- Ordinary known vulnerabilities (CVEs) → LOW: shown with counts, but they don't block. git-bouncer answers "will this repo attack *me*?", not "is this app secure?". A tutorial repo with an old lodash isn't an attack on you.

### T5. The repo attacks git during clone
Malicious repos have exploited git itself (CVE-2024-32002, CVE-2025-48384).
- The scan's clone happens **inside the sandbox**. Your machine downloads nothing until the verdict is in and you've said yes, and then **only the one commit that was scanned, by its ID**, into an empty repository: no `git clone`, no history, nothing the sandbox didn't see. Your machine's git still parses what the server sends for that commit (with object verification on, below), and a server can send your machine different bytes than it sent the sandbox; the commit and tree IDs are then checked (T7), so different *files* can't get through.
- Only `https` is allowed (`protocol.allow=never` + `protocol.https.allow=always`, `GIT_ALLOW_PROTOCOL=https`): no `ext::`, `file://`, `ssh` command tricks.
- No hooks (`core.hooksPath=/dev/null`, empty template dir), no symlink creation (`core.symlinks=false`), object verification on (`transfer.fsckObjects=true`), submodules never fetched, NTFS/HFS path protections on, empty credential helper, no terminal prompts.
- Symlinks are resolved the way the operating system would (one path component at a time, and under case variants): any that escape the repo, or that sit at a sensitive path (`node_modules`, `.vscode`, `package.json`, …), are FAIL. `.git` look-alike paths, paths that collide once case and Unicode are folded the way macOS and Windows fold them (FAIL), and suspicious submodule URLs/paths are reported.
- Projects in subfolders (`frontend/package.json`) get their install scripts listed too; their dependencies aren't installed in the sandbox, which is reported as an incomplete check.

### T6. Look-alike and low-reputation sources (the ID check)
Runs on your machine **before** anything is downloaded, using the GitHub API (through `gh` if you're signed in, so the token stays host-side; otherwise anonymously):
- Owner or repo name within a small edit distance of a well-known org or project, including digit/letter swaps (`micr0s0ft`, `vercell`) → FAIL.
- A famous project name under an unrelated owner that isn't a GitHub fork of the original → WARN.
- Brand-new owner account or repo, archived repo, a stranger's fork of a famous project, accounts whose name changed hands → reported with context. New accounts are common for real take-home tests too, so this is WARN, not FAIL. (Commit signatures and release/ref comparison are not checked yet.)
- Repos named in public IOC reporting → FAIL.
- Non-GitHub hosts get a reduced ID check, and the report says so.

### T7. Time-of-check vs. time-of-use
An attacker could swap the repo between the scan and your install.
- The sandbox scans **one exact commit**. Your machine fetches **that commit by its ID** (a one-commit, shallow repository) and verifies the commit and tree IDs. A push after the scan can't change what you get: you get the scanned commit (on a local branch tracking the default branch, or as a detached HEAD for anything asked for with `--ref`), and git-bouncer tells you that `git pull` or `git fetch --unshallow` would bring in commits it hasn't checked. (Only for servers that refuse to hand out a commit by its ID does it ask for the branch by name instead, and then it stops if the branch moved.)
- Host git and npm run with an **allowlisted environment** (PATH, home, locale, temp folders, proxies and certificate settings), so helpers from your shell that answer password prompts for any server (`GIT_ASKPASS`, `SSH_ASKPASS`, which editors and dev containers set), connect commands (`GIT_PROXY_COMMAND`), TLS overrides (`GIT_SSL_NO_VERIFY`) and your ssh agent aren't available to them.
- IDs describe what git *stores*; what lands on *your* disk can still differ (filters, hooks, LFS, symlinks, and filesystems that fold case or Unicode). So the host checkout runs with your system and global git config switched off, no hooks, no filters, no LFS, and **symlinks written as plain text files** (as in the sandbox). After checkout, `git status` must show no difference between the files on disk and the commit; if two paths collided on your filesystem, nothing is kept.
- Dependencies are installed automatically only for npm projects that the sandbox installed, with no symlinks and no package-manager config in the repo, and only from a lockfile in which **every package comes from the npm registry over https with a sha512 hash** (`npm ci --ignore-scripts`). A git dependency, another server, a missing hash, a "version" that is really a URL, a bundled entry npm would download from elsewhere, or an old (v1, npm 6) lockfile means you get the command to run yourself instead, so npm on your machine never runs git against a repository the lockfile names. npm is started as `node npm-cli.js` with the node running git-bouncer (never a shim or `#!/usr/bin/env node`), and git and npm get a PATH with no relative entries and nothing inside the new folder, so a program the repo ships (a file named `node` or `git`) can't be picked up. If the repo had no lockfile, the one generated and verified in the sandbox is copied in.

### T8. The report lies, or attacks your terminal
- File names and contents are attacker-controlled. Every string shown to you is stripped of ANSI escape sequences and control characters, so a file name can't rewrite your terminal to hide a FAIL.
- The sandbox report is size-capped, schema-validated, and framed by a random per-run marker, so text that comes from the repo can't fake where the report starts or ends.
- If the sandbox itself were compromised it could under-report. That's why the ID check runs independently on the host, and why no repo code runs in the sandbox in the first place.

### T9. Secrets leaking into the sandbox
- No host directories are mounted. No environment variables are passed except a fixed minimal set. No Docker socket. The `gh`/`git` credentials on your machine are never used for the sandbox clone (public repos only).
- **Snyk** (optional): your `SNYK_TOKEN` must not enter the sandbox, so Snyk runs on your machine against **copies of the manifest and lockfiles only**, never the repo's code.
- **Codespaces fallback** (offered only when there's no local engine, default no; or `--runtime codespace`): the Codespace is created from *git-bouncer's own* repo with a pinned devcontainer (a digest-pinned image and one digest-pinned feature, the SSH server `gh codespace ssh` needs) with no lifecycle commands or mounts, never from the suspect repo (whose `devcontainer.json` could run code at creation). That file is fetched from GitHub at the branch's current commit before every create and must match the SHA-256 the installed version carries, and the branch must still be at that commit once the Codespace exists. So a change to the repo (a bad merge, a compromised branch) is refused rather than used by versions already installed; getting a changed sandbox past the check would take push access to the protected `main` branch and a force-push back to the exact checked commit within the minute a create takes, which the branch's ruleset forbids. A Codespace that fails this check is deleted, even with `--keep`. It is deleted afterwards (each run's Codespace has a unique name, so an interrupt during creation still finds it), and stopped leftovers are swept on the next run (it also has a ten-minute idle timeout and a one-hour retention period).
  - **What is different:** the scanner runs directly in the throwaway VM, not inside the hardened container (no read-only root, capability drop or noexec work area). Nothing from the scanned repo is executed there either, so this matters only if the scanner itself were exploited (for example by a git or npm parsing bug).
  - **What the VM holds:** a Codespace token (`GITHUB_TOKEN`, which Codespaces also wires into the VM's git credential helper and `gh`) scoped to `ylove/git-bouncer`, the repo it was created from, with the user's own access to it. People who can push there are refused this runtime (unless they set `BOUNCER_CODESPACE_ALLOW_MAINTAINER=1`), so for everyone else it is read-only. Codespaces also applies the user's account settings: their dotfiles repository (its install script runs in the VM at creation), any Codespaces secrets they granted to `ylove/git-bouncer`, and GPG commit signing if enabled. None of the local credentials on your machine are copied in, and every ssh session turns off agent, X11 and port forwarding, whatever the local `~/.ssh/config` says, so a forwarded SSH agent is never reachable from the VM.
  - **How it is kept from the scanner:** the scanner starts with `env -i` (PATH, HOME and a locale only), its git runs with no system or global config and an empty credential helper, and every program it starts gets the same fixed minimal environment as in the container. An exploited scanner process could still read the token from the VM itself, which is why the local runtimes come first and why maintainers of git-bouncer are refused this fallback.

### T10. Resource abuse in the sandbox
A repo can try to fill the disk or fork-bomb: pids, memory and CPU are capped, the work area is a size-limited tmpfs, and every step has a timeout. The scanner's own limits (file counts, sizes, total bytes) can't be used to hide anything either: whenever one is reached, the report says so with a coverage-gap finding, and the verdict is INCOMPLETE.

## Trusting git-bouncer itself

A security tool you install from npm is itself a supply-chain risk, so:
- **Zero runtime dependencies.** The only code is ours plus Node's standard library.
- Published from GitHub Actions with **npm trusted publishing** (OIDC, no long-lived token) and **provenance**, so `npm audit signatures` can prove the package came from this repo's release workflow.
- The sandbox image is **built locally** from the Dockerfile shipped in the package. The base image is pinned by digest. osv-scanner is pinned by version and SHA256, taken from its release's published checksums.
- Every GitHub Action is pinned by commit SHA; CI runs CodeQL, OpenSSF Scorecard and zizmor; `main` is protected by a ruleset; Dependabot keeps pins current.

## Known limitations (read these)

- **The Codespaces fallback has a weaker sandbox than Docker or Podman.** The scanner runs in a throwaway VM rather than the hardened container (T9). Prefer a local engine when you have one.

- **Static analysis can be evaded.** A determined attacker can write malware none of these checks match, or hide it in a dependency's code that only runs at runtime. A clean result means "no known red flags", **not** "safe".
- **Other build systems aren't specially analysed.** Some run a project's code as soon as it is built, or even opened in an IDE: Rust's `build.rs` and procedural macros (run by `cargo build` and by rust-analyzer when the folder is opened), Gradle, Maven and sbt builds (run when an IDE imports the project), CMake, Bazel and Makefiles. git-bouncer's content checks still read those files, but it doesn't model what those build systems run, so such a repo can PASS. Build and open any untrusted project, of any language, only in a sandbox.
- **Brand-new malware isn't in OSV yet.** Detection lags publication, sometimes by hours, sometimes by days. The IOC snapshot is dated and goes stale.
- **Runtime behavior isn't observed.** git-bouncer doesn't run the project. Anything that only happens when you `npm run dev` is only caught if it's visible statically (T2/T3).
- **npm gets the deepest dependency checks.** yarn, pnpm, bun, Python, NuGet and others get lockfile parsing and OSV matching, but not install-time checksum verification inside the sandbox.
- **MSBuild evaluation is an approximation.** git-bouncer reads build files as MSBuild would but doesn't run MSBuild, so it can't evaluate conditions or every property function. Properties are expanded from every definition at once (conditions ignored), so it checks a superset of what MSBuild would pick; it evaluates the pure path and string functions builds use (`Path.Combine`, `String.Concat`, `GetPathOfFileAbove`, `Split`, ...), `@(Items)` and `%(Metadata)` from the repo's own definitions. Anything it can't work out (another property function, an item transform over the repo's own items, a path with more combinations than it follows) is a coverage gap for that import, command, task or write, while the values it could work out are still checked. A property nothing in the repo or its packages defines is taken as set by the SDK, the IDE or your environment; an attacker can't set those values but can sometimes predict them. When another package sets it, that's a coverage gap. Not covered: the SDK's own item types (`Compile`, `Content`, `None`, ...), which packages add to as a matter of course, are not traced from one package into another package's command line. It follows dependencies for every target framework a package supports (a superset of one project's restore, so CVE counts can include packages your framework wouldn't use). Packages from feeds other than nuget.org aren't inspected (also reported), and a NuGet package's compiled code (DLLs, analyzers, custom tasks) can't be read, only its build files and scripts: a well-established package's shipped program is a warning, not a verdict on what that program does. Because build logic can always be written so that only real evaluation reveals what it runs, no static reading can rule out a hostile .NET build: that is why a .NET repo is never PASS (`DOTNET-BUILD-UNVERIFIED`), and why a .NET result means "no known red flags", never "safe to build here".
- **Private repositories aren't supported in v1**, because that would mean putting credentials in the sandbox.
- **Network egress from the sandbox is allowed** (git, the npm registry and OSV need it). No repo code runs there, but a container on your network is still a container on your network. The sandbox doesn't run npm when the repo's own manifest or lockfile points at servers other than the npm registry (or GitHub, for git dependencies), but that only covers what the repo itself declares: in a project without a lockfile, a registry package's own dependencies can come from anywhere its author chose, and npm downloads them during the sandbox install. They're reported afterwards from the lockfile npm generated, and never installed on your machine. An egress allowlist is tracked in #21.
- **Hosts are an allowlist, but DNS isn't checked.** Only github.com, gitlab.com, bitbucket.org, codeberg.org and hosts you name with `--allow-host` are accepted, and internal or wildcard-DNS names are always refused. git-bouncer doesn't verify what an allowed name *resolves* to, so an attacker who controls your DNS is out of scope.
- **The cloud runtimes (GCP Cloud Build, AWS CodeBuild) are not live-tested by the maintainer**, because they cost money. They're documented as a starting point for your own configuration.
- **You're the last check.** A WARN asks you to look. If you don't understand why something was flagged, don't install it on your daily machine.
