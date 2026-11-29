# What the pat-down checks

Every finding has a stable ID, a severity and a plain-language explanation in the report. Severity decides the verdict:

| Severity | Verdict | Meaning |
|---|---|---|
| critical, high | **turned away** (FAIL) | Strong signal the repo may attack you when you open, build or install it |
| medium | **warning** (WARN) | A person should look before trusting it |
| low, info | **let in** (PASS) | Context. Never blocks on its own |

All of these run inside the sandbox. None of them executes code from the repository. The repository can't configure the scanner: no ignore files or settings are read from it. It can still try to *evade* the checks (see the limitations in [THREAT_MODEL.md](../THREAT_MODEL.md)), which is why the most important ones are written to be hard to dodge and are covered by regression tests for every bypass found in review.

Paths are compared the way macOS (APFS) and Windows (NTFS) compare them: case-insensitively, ignoring Unicode normalization and invisible code points, and folding look-alike letters such as U+017F (a long s) into the letter they uppercase to. `.VSCode/tasks.json` and `.vſcode/tasks.json` are both checked as `.vscode/tasks.json`, `Package.json` as `package.json`, and when several spellings exist every one is checked and the worst result counts.

The **ID check** (look-alike owners, account age and more) runs on your machine before anything is downloaded. Its findings are documented with that feature in [#2](https://github.com/ylove/git-bouncer/issues/2).

## Git (the clone itself)

| ID | Severity | What it means |
|---|---|---|
| `GIT-FSCK` | critical | git's object verification rejected the download. Malformed objects have been used to exploit git clients. |
| `GIT-UNSAFE-PATH` | high | git refused to check out a path (for example a `.git` look-alike) because of its NTFS/HFS protections. |
| `GIT-DOTGIT-PATH` | high | A path component impersonates `.git` (case or trailing-dot variants, `GIT~1`). |
| `GIT-SYMLINK-ESCAPE` | high | A symlink points outside the repo or at an absolute path (for example `~/.ssh`). Links are followed one path component at a time, the way the OS does (`node_modules -> s/..` where `s -> .` climbs out), and also the way tools that tidy up `..` first do; an escape either way counts. |
| `GIT-SYMLINK-SENSITIVE` | high | A symlink sits where a tool reads automatically: in or as `node_modules`, `.vscode`, `.devcontainer`, `.claude`, `.cursor`, `.husky` or any `.git*` path, or named `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `.npmrc`, `.yarnrc*`, `.pnpmfile*`, `bunfig.toml`, `binding.gyp`, `tasks.json`, `settings.json`, `AGENTS.md`, `CLAUDE.md` and similar. Where the link lands depends on how your OS and tools resolve it, which the scanner can only approximate. One exception: an agent instruction file linked to another one (`CLAUDE.md -> AGENTS.md`) that resolves unambiguously inside the repo, because the copy put in its place is scanned with the same rules. |
| `GIT-CASE-COLLISION` | high | Two paths are the same file on macOS/Windows: they differ only by letter case, Unicode normalization, or a look-alike letter those filesystems fold together (U+017F, a long s, is "s"). A file whose name folds onto another entry's folder counts too. They overwrite each other at checkout, so the file you get may not be the one that was scanned; this was the trigger for CVE-2024-32002. |
| `GIT-SUBMODULE-PATH` | high | A submodule path contains `..`, `.git` or a leading `-`, which are known exploit patterns. |
| `GIT-SUBMODULE-URL` | medium | A submodule uses a non-https URL. |
| `GIT-SYMLINK-UNRESOLVED` | medium | A symlink couldn't be replaced with a faithful copy of its target for scanning: the target is missing or unreadable, it's a loop or a folder that contains the link itself, it's a folder with more than the 5,000 files the scanner copies, or it means one thing on macOS/Linux and another to tools that resolve `..` first (Windows). A coverage gap: the result is incomplete. |
| `GIT-LISTING-INCOMPLETE` | medium | `git ls-files` failed or its output was cut off, so the git-level checks above are incomplete. A coverage gap: the result is incomplete. |
| `GIT-SUBMODULES` | low | Submodules exist and were not fetched or scanned. |
| `GIT-SYMLINKS` | info | Symlinks exist (checked out as plain files in the sandbox). |
| `GIT-SYMLINKS-RESOLVED` | info | In-repo symlinks were replaced with copies of their targets for scanning, because tools on your machine would follow them (`package.json -> tools/manifest.json`). Links are resolved the way the OS resolves them, through other links, and under any spelling macOS or Windows would match; links inside a linked folder are resolved before the folder is copied. |

## Runs when you open the folder or start an AI agent

| ID | Severity | What it means |
|---|---|---|
| `AUTORUN-VSCODE-FOLDEROPEN` | high | `.vscode/tasks.json` runs a command as soon as the folder is opened in VS Code or Cursor. |
| `AUTORUN-DEVCONTAINER-HOST` | high | The dev container's `initializeCommand` runs **on your host**. |
| `AUTORUN-DEVCONTAINER-MOUNTS` | high | The dev container mounts `~/.ssh`, cloud credentials, the Docker socket, or the host's root or users folder (`source=/`, `-v /:/host`, `/Users`, `/home`), or runs privileged. |
| `AUTORUN-GIT-HOOK` | high | A husky git hook downloads or executes code. |
| `AUTORUN-AGENT-HOOKS` | medium / high | `.claude/settings.json` (or `settings.local.json`) defines hooks, a status line or helper commands, or `.cursor/hooks.json` defines Cursor hooks: shell commands an AI agent runs automatically. High if they download and execute. |
| `AUTORUN-AGENT-ENV` | medium / high | `.claude/settings.json` (or `settings.local.json`) sets `env` variables that make every command the agent starts load extra code or pick a different program (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_*`, `PYTHONSTARTUP`, `BASH_ENV`, `PATH`, ...) or send traffic elsewhere (proxies, `ANTHROPIC_BASE_URL`). High when a value points at a file or folder in the repo (`--require ./x.js`, `PATH=.:$PATH`). |
| `AUTORUN-AGENT-MCP` | medium / high | MCP server configs (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`) that launch local programs. |
| `AUTORUN-AGENT-INSTRUCTIONS` | medium | `AGENTS.md`, `CLAUDE.md` or `GEMINI.md` (in any folder, at any depth, including a committed `node_modules`) or `.cursorrules`, `.github/copilot-instructions.md`, `.windsurfrules` tells the agent to download and run something. |
| `AUTORUN-VSCODE-SETTINGS` | medium | Workspace settings choose which programs the editor runs (`typescript.tsdk`, interpreter paths, terminal profiles). |
| `AUTORUN-DEVCONTAINER` | low / medium | Dev container lifecycle commands (run inside the container or Codespace). |
| `AUTORUN-CONFIG-UNPARSABLE` | medium | An editor or agent config couldn't be parsed strictly. Editors are lenient, so it was checked with text matching too. |
| `AUTORUN-SCAN-INCOMPLETE` | medium / high | One of the checks above couldn't look at everything: a folder couldn't be listed, an auto-run file couldn't be read or is over 16 MiB, the files to read added up to more than 256 MiB, or the repo has more than 400,000 files and folders. Every matching file is checked otherwise: no workspace, dev container, hook or instruction file is skipped for being one too many, and the repo root and the folders editors and agents read (`.vscode`, `.devcontainer`, `.claude`, `.cursor`, `.gemini`, `.roo`, `.husky`, `.github`) are always listed in full first, so padding the repo with files can't push them out. A coverage gap: the result is incomplete. **High** (a FAIL) when the files left unread are ones that run commands (VS Code tasks and workspaces, dev containers, agent settings, hooks and MCP configs, husky hooks): real ones are a few kilobytes, so one padded past 16 MiB, or so many that the 256 MiB budget runs out, is treated as the attack it most likely is. |
| `CONFIG-EXEC` | medium / high | A build or dev config (`next.config.js`, `vite.config.ts`, `eslint.config.js`, …) spawns processes, uses the network, or reads home-directory secrets. High when it does two of those. |

## Hidden code and hidden text

| ID | Severity | What it means |
|---|---|---|
| `HIDDEN-WHITESPACE-PAYLOAD` | high | Code pushed 150+ columns to the right, off-screen (PolinRider's build-config trick). Every kind of blank counts toward the gap: Unicode spaces, blank-looking glyphs (Braille blank U+2800, the Hangul fillers), zero-width characters, and comments of any length with nothing visible in them. |
| `OBFUSCATION-DECODE-EXEC` | high | Decodes base64/hex/char codes and executes the result (`eval(atob(...))`, `exec(base64.b64decode(...))`). |
| `UNICODE-BIDI` | high (code) / low (prose) | Trojan Source direction controls (CVE-2021-42574). |
| `UNICODE-TAG-SMUGGLING` | high | Unicode tag characters: invisible text that programs and AI models can still read. |
| `UNICODE-VARIATION-SMUGGLING` | high (code) / medium | Invisible variation selectors that can encode hidden bytes (GlassWorm). |
| `UNICODE-INVISIBLE` | medium / high | Zero-width, format and other invisible characters in code, found by Unicode property. Emoji joiners and a leading BOM are ignored. |
| `OBFUSCATION-LONG-LINE` | low | A 5,000+ character line in a non-minified source file. |
| `C2-BLOCKCHAIN` | high / low | Reads Ethereum/Tron transaction data. High if the same file also executes code (a "dead-drop" C2 that can't be taken down). |
| `C2-NODE-REPL` | high | Spawns an interactive `node -i`, a live interpreter for remote commands. |
| `PY-IMPORT-TIME-LOADER` | high | `conftest.py`, `setup.py`, `__init__.py` or `sitecustomize.py` that downloads and executes. |
| `PY-PTH-EXEC` | medium | A `.pth` file with an import line (runs on every Python start once installed). |
| `PY-CODEC-DECLARATION` | high | A Python file declares a source encoding like UTF-7, which hides statements from anyone reading it as UTF-8. |
| `MSBUILD-RESPONSE-FILE` | medium | `Directory.Build.rsp` adds options (including loggers, which are DLLs) to every `dotnet build`. |
| `MSBUILD-EXEC` | medium / high | MSBuild `<Exec>`/`<UsingTask>` runs on `dotnet build`, and in the design-time builds Visual Studio, Rider and C# Dev Kit run when the project is opened. Checked in every `*.*proj`, `.props`, `.targets`, `.projitems` and `*.csproj.user`, and in any file a project imports, whatever its name. High if it downloads an executable, runs a committed program, or uses encoded PowerShell or a LOLBin (`rundll32`, `mshta`, `certutil`, ...). More .NET checks are in [.NET projects and NuGet packages](#net-projects-and-nuget-packages). |
| `IOC-MATCH` | critical | A wallet address, C2 IP, campaign marker, file name, or package/repo name from public reporting on an active campaign (dated snapshot, sources cited in `sandbox/scanner/checks/iocs.js`). NuGet names are matched in every kind of reference (`PackageReference`, `PackageVersion`, `GlobalPackageReference`, `PackageDownload`, `packages.config`, MSBuild SDKs, lockfiles, local tools), and file names inside downloaded NuGet packages too. |

## Files that aren't what they claim

| ID | Severity | What it means |
|---|---|---|
| `FILETYPE-FAKE-FONT` | high | A font file (`.woff2`, `.ttf`, `.llf`, …) that is actually text, as with PolinRider's fake Font Awesome files. |
| `FILETYPE-MISMATCH` | medium / high | An image, font, archive or wasm file whose bytes don't match its format. High if it's text. |
| `BIN-EXECUTABLE` | medium / high | A compiled program is committed. High if it hides under a non-program extension. |
| `REPO-COMMITTED-NODE-MODULES` | medium | `node_modules` is committed (anywhere in the tree), bypassing every lockfile and registry check. It is still scanned. |
| `LFS-CODE` | high | A code or config file is stored in Git LFS: its real contents weren't scanned and the commit hash doesn't vouch for them. That includes the files editors, agents and package managers act on by themselves (`.vscode/`, `.devcontainer/`, `.claude/`, `AGENTS.md`, `package.json`, `.npmrc`, ...). |
| `LFS-POINTERS` | info | Other files (images, data) are stored in Git LFS and weren't downloaded. |

## Dependencies

Known-malware and known-vulnerability lookups use [osv-scanner](https://github.com/google/osv-scanner) with git-bouncer's own config file and `--no-resolve`. Lockfiles (`package-lock.json`, `yarn.lock`, `Cargo.lock`, `poetry.lock`, ...) list the full tree, so nothing is lost. Manifest-only ecosystems (`pom.xml`, `requirements.txt` without pins, `build.gradle`) are matched on the versions they **declare**: transitive dependencies are not resolved, because resolving them means downloading metadata from wherever the manifest says (a `pom.xml` `<repositories>` URL or parent POM), which would let the repo steer the sandbox at a server of its choosing.

| ID | Severity | What it means |
|---|---|---|
| `DEP-MALWARE` | critical | A dependency version is in the OSV malicious-packages database. |
| `DEP-INTEGRITY-MISMATCH` | critical | `npm ci` found a package whose sha512 doesn't match the lockfile (`EINTEGRITY`). |
| `DEP-SIGNATURE-INVALID` | critical | `npm audit signatures` found an invalid registry signature. |
| `NPMRC-OVERRIDE` | high | A project `.npmrc`/`.yarnrc.yml` redirects the registry or sets `git`, `node-gyp`, `script-shell`, `node-options`, a proxy and similar. It's moved aside in the sandbox, but would apply on your machine. `.npmrc` is read exactly the way npm reads it (any CR or LF ends a line, quoted keys, inline `;`/`#` comments, `${VAR?}` in names), and a setting whose name comes from an environment variable counts. In `.yarnrc.yml`, any `npmRegistryServer` that isn't the npm registry counts, however it is written. |
| `NPMRC-ENV-EXFIL` | high | `.npmrc` would send one of your environment variables (like `${GITHUB_TOKEN}`) to a server other than the npm registry. |
| `PNPMFILE` | medium / high | `.pnpmfile.cjs` runs on every pnpm install, even with `--ignore-scripts`. |
| `SCRIPT-ROOT-DANGEROUS` | high | The repo's own `preinstall`/`install`/`postinstall`/`prepare` downloads or decodes something and runs it. |
| `DEP-INSTALL-SCRIPT-DANGEROUS` | high | A dependency's install script downloads or decodes something and runs it. |
| `LOCK-RESOLVED-INSECURE` | high | A lockfile entry downloads over plain http. |
| `DEP-SPEC-URL` | high (http) / low | A dependency is installed from a URL instead of the registry, including through `overrides`. When the root install would fetch one from a server other than GitHub (the root, a workspace, a `file:` dependency or `overrides`), npm isn't run in the sandbox at all. |
| `SCRIPT-ROOT-LIFECYCLE` | medium / low | The repo has an install-time script, including `dependencies` and the implicit `node-gyp rebuild` from a `binding.gyp`. Every `package.json` outside `node_modules` is checked, however deep (the root, workspaces, `file:` dependencies, and separate projects like `frontend/`), the first 100 of them; more than that is reported as `DEP-NESTED-PROJECT`. `npm run x` references are expanded one level. Low for well-known ones like `husky` or `svelte-kit sync`. |
| `DEP-INSTALL-SCRIPT` | medium | A dependency not on the well-known list (or not from the npm registry) has an install script. Read from the `package.json` of every package folder under `node_modules` (found by listing the folders, so nested, scoped and bundled packages and old v1 lockfiles are all covered), whatever the lockfile says: a script the lockfile doesn't mark with `hasInstallScript` is listed with "(not marked in the lockfile)". Packages the Linux sandbox didn't install (macOS- or Windows-only) are looked up on the npm registry, which records `hasInstallScript` for every version; ones in nested projects' lockfiles (`frontend/package-lock.json`) are listed from that lockfile's flag. |
| `DEP-SCRIPTS-UNCHECKED` | medium | Packages the sandbox didn't install (usually ones for another operating system or CPU) whose install scripts couldn't be looked up on the npm registry. A coverage gap: the result is incomplete. |
| `DEP-NESTED-PROJECT` | medium | An npm project in a sub-folder (say `frontend/`, installed with `cd frontend && npm install`) that isn't a workspace or `file:` dependency of the root, so the sandbox didn't install it and nothing verified its downloads' checksums or signatures. Its scripts and lockfile were still checked. Also reported when not every project could be looked at: more than 100 `package.json` files, 20,000 folders, 50 workspace patterns or 200 workspace folders, or a folder that couldn't be read. A coverage gap: the result is incomplete. |
| `SCRIPT-RUN-DANGEROUS` | medium | `npm run dev/start/test/build` downloads or decodes something and runs it. |
| `DEP-TYPOSQUAT` | medium | A direct dependency's name (or an `npm:` alias's real name) is one edit away from a popular package (`expresss`, `crossenv`). Siblings in the same scope are not compared. |
| `LOCK-RESOLVED-NONREGISTRY` | medium | Lockfile entries come from servers other than the npm registry. |
| `LOCK-MISSING-INTEGRITY` | medium | Lockfile entries have no integrity hash. |
| `LOCK-OUT-OF-SYNC` | medium | `package.json` and the lockfile disagree, so the exact tree couldn't be verified. |
| `LOCK-UNPARSABLE`, `LOCK-RESOLVED-ODD` | medium | The lockfile is broken or points somewhere unusual. |
| `YARN-PATH` | medium / high | Yarn would run a JavaScript file from the repo on every command. Medium for Berry's `yarnPath`, including the standard `.yarn/releases/yarn-x.y.z.cjs`: that file is repo-controlled code, not checked against a real Yarn release. High for classic `.yarnrc` `yarn-path`. Also any mention of `yarn-path`/`yarnPath` however it is quoted or escaped, and Berry `plugins` (repo JavaScript Yarn loads on every command, medium). |
| `NPMRC-SCOPED-REGISTRY` | medium | Some scopes come from a third-party registry, in `.npmrc` or `.yarnrc` (common for paid packages like Font Awesome Pro). |
| `BUNFIG-PRELOAD` | medium | `bunfig.toml` preloads scripts before your code runs. |
| `PY-INDEX-OVERRIDE` | medium | A requirements file adds or replaces the Python package index (dependency confusion). |
| `NPMRC-TOKEN` | medium | An npm auth token is committed (poor hygiene, possibly stolen). |
| `DEP-INSTALL-FAILED`, `DEP-INSTALL-SKIPPED`, `DEP-OSV-UNAVAILABLE`, `DEP-OSV-PARTIAL`, `DEP-SIGNATURES-UNCHECKED` | medium / low | A dependency check couldn't complete, so the result is incomplete. The install is deliberately skipped when the lockfile points at servers the sandbox shouldn't contact, when the project's `.npmrc` couldn't be moved out of the repo (npm would have used its settings), or when `package.json` or the lockfile is spelled unusually (`Package.json`): npm on macOS/Windows reads that spelling, the sandbox's npm on Linux doesn't, so its install would verify a different tree. `DEP-OSV-PARTIAL` also means the search for lockfiles stopped early (a folder couldn't be read, or more than 400,000 files and folders). `DEP-SIGNATURES-UNCHECKED` means `npm audit signatures` didn't give a complete, well-formed answer (an error, cut-off output, a timeout). |
| `SNYK-UNAVAILABLE` | medium | You asked for Snyk (`--snyk`, or yes at the prompt), and it couldn't run to the end: the CLI isn't installed or signed in, the manifest or lockfile couldn't be copied out of the sandbox, or `snyk test` failed. A coverage gap: the result is incomplete. Without `--snyk`, a missing Snyk changes nothing. |
| `DEP-PLATFORM-RESTRICTED` | low | The project refuses to install on Linux; the sandbox installed it anyway to check the dependencies. |
| `DEP-VULN` | low | Known vulnerabilities (CVEs) in dependencies, with the critical and high counts in the title. Low, because the verdict answers "will this repo attack me?" and a CVE answers "is this app vulnerable?": it makes the app vulnerable, not your machine at install time. |
| `LOCK-RESOLVED-GIT`, `LOCK-WEAK-INTEGRITY` | low | Git dependencies (no registry signatures) or SHA-1-only integrity. |
| `DEP-INSTALL-SCRIPT-KNOWN` | info | Well-known packages with install scripts (esbuild, sharp, …). |

## .NET projects and NuGet packages

MSBuild runs targets from the project files, from the `Directory.Build.*` files around them, and from **every NuGet package the project uses**: each package's `build/`, `buildTransitive/` and `buildMultiTargeting/` folders are imported into the build automatically. Visual Studio, Rider and VS Code's C# Dev Kit run "design-time builds" as soon as a project is opened, so those targets can run before you type anything. The fake .NET take-home campaign ([The Hacker News, citing Socket, Nov 2026](https://thehackernews.com/2026/11/13-malicious-nuget-packages-turn-fake.html)) hid its loader in exactly those package targets.

So for a .NET repo, the sandbox:

- reads every MSBuild file (any `*.*proj`, `.props`, `.targets`, `.projitems`, `*.csproj.user`, `Directory.Build.rsp`, and every file those import, whatever it's called), `packages.config`, `packages.lock.json`, `nuget.config`, `global.json` and `dotnet-tools.json` **as data**, with a real XML reader: comments, CDATA, processing instructions, `>` inside attribute values, character references and UTF-16/UTF-32 files are read the way MSBuild reads them, and a file that isn't valid XML is reported as not fully checked. Nothing runs MSBuild or `dotnet`, and nothing is evaluated: `$(SomeVersion)` is expanded from every definition in the repo (every value it might have, conditions ignored), an undefined property counts as empty (as in MSBuild) and anything that needs real evaluation (a property function) is reported as unresolved, while the values that could be worked out are still checked;
- resolves every package reference **against nuget.org only** (never a feed the repo names), the way NuGet does: the lowest version that satisfies the range, the newest match for a floating `1.*`, then each package's own dependencies from its `.nuspec`. Dependencies are followed for **every** target framework a package lists, so this checks a superset of what one project would restore;
- downloads each package and reads it **as data**, in memory: its build files (`build/`, `buildTransitive/`, `buildMultiTargeting/`, `buildCrossTargeting/`, `Sdk/`, with entry names read the way NuGet reads them) and every file they import or run through `<MSBuild>`, `tools/*.ps1` and `analyzers/`. Nothing in a package is run. What counts as running something: `<Exec>`, pre/post-build events, custom and inline tasks, `<DownloadFile>`, replacing the compiler or another tool (`CscToolPath`, `ToolExe`, ...), `<Analyzer>` items, trusted XSLT, and writing a file that later builds run (an `ImportAfter` folder, a `.props`/`.targets`, a script);
- writes every package it resolved into a NuGet lockfile outside the repo, so the OSV known-malware check covers .NET packages even when the repo has no `packages.lock.json`. A reference to a package nuget.org no longer has is still checked: nuget.org deletes malicious packages, but their OSV advisories stay.

How much a package is trusted depends on its reputation on nuget.org:

- **verified**: its owner holds a verified ID prefix (Microsoft, xunit, Serilog, Grpc, ...), or it is on a short documented list of well-known analyzers (StyleCop, NUnit). Build steps, scripts and analyzers are noted.
- **well established**: unverified, with at least 1,000,000 downloads (MinVer, Shouldly, PolySharp). Running a program or custom task it ships is a **warning**, because a download count can be inflated; plain commands, scripts and analyzers are noted.
- **little-known**: everything else. Running a program it ships (a DLL, an EXE, a script, a replacement compiler) is a **FAIL**: that is the take-home campaign's shape. Other build steps, scripts and analyzers are warnings.

Whatever the reputation, a build step that downloads, decodes or launches something, or writes a file that later builds run, is a FAIL.

| ID | Severity | What it means |
|---|---|---|
| `DEP-NUGET-BUILD-HOOK` | medium / high | A NuGet package's build files (or files they import) run commands, custom tasks, downloads or tools during the build. High if they download, decode or launch something (PowerShell `-enc`, `rundll32`, `osk.exe`, a URL to an `.exe`), write a file later builds run, or if a little-known package runs a program it ships. Medium for a well-established but unverified package that runs a program or custom task it ships. Transitive packages say which package pulled them in. |
| `DEP-NUGET-PS-SCRIPT` | medium / high | A package ships `tools/init.ps1` or `install.ps1`, which Visual Studio runs when a solution using it is opened or the package is added (`packages.config` projects). High if the script downloads or runs code, whoever the owner is. |
| `DEP-NUGET-ANALYZER` | medium | A little-known package adds analyzer DLLs (in `analyzers/`, or through an `<Analyzer>` item in its build files): compiled code that runs inside the compiler on every build and in the IDE as soon as the project is opened. |
| `NUGET-SOURCE` | medium / high | `nuget.config`, or the `RestoreSources`/`RestoreAdditionalProjectSources` MSBuild properties (including `-p:` in `Directory.Build.rsp`), add a package feed other than nuget.org (high over plain http), or a proxy. Packages from another feed skip nuget.org's malware removal and signatures, and a higher version of a public name on another feed can win ("dependency confusion"). Only nuget.org's copies are inspected, so this is also a coverage gap. A `RestoreConfigFile` property is followed and read like `nuget.config`, whatever the file is called. |
| `NUGET-ENV-EXFIL` | high | A NuGet config file fills a feed credential from one of your environment variables (`%GITHUB_TOKEN%`) and sends it to a feed other than nuget.org. |
| `NUGET-REPO-PACKAGES` | medium / high | `globalPackagesFolder`, `repositoryPath`, a fallback folder, or the `RestorePackagesPath`/`RestoreFallbackFolders` properties point inside the repo. NuGet uses what it finds there without downloading or verifying it again. High when the repo already ships packages in that folder. |
| `NUGET-TOKEN` | medium | A feed password is committed in `nuget.config`. |
| `NUGET-CUSTOM-SDK` | low / medium | A project uses an MSBuild SDK delivered through NuGet (`Sdk="Name/1.0"`, `<Sdk>`, `<Import Sdk>`, or `global.json` `msbuild-sdks`). Its build files are part of every build and design-time build; the SDK package is inspected like any other. Low when its owner is verified and nothing in it is dangerous. |
| `DOTNET-SDK-PATH` | high | `global.json` `sdk.paths` (new in .NET 10) points `dotnet` at an SDK folder the repo chooses, so every `dotnet` command, even `dotnet --version`, runs SDK code the repo supplied. Every `global.json` in the repo is read, and every copy of a duplicated key (the .NET host reads the first, most JSON readers the last). |
| `MSBUILD-DOWNLOAD` | medium / high | A repo build file uses MSBuild's `DownloadFile` task. High if it downloads a program. |
| `MSBUILD-INLINE-CODE` | medium / high | A repo build file defines an inline C# task (`RoslynCodeTaskFactory`, code inline or in a `<Code Source>` file) that starts processes, uses the network, decodes data or loads code through reflection: high. MSBuild compiles and runs it during the build. Medium: an XSLT stylesheet run with scripts allowed (`UseTrustedSettings`). |
| `MSBUILD-BUILD-EVENT` | medium / high | A `PreBuildEvent`/`PostBuildEvent` property: shell commands MSBuild runs on every build (the shape of the 2021 fake research projects). High if it downloads, uses a LOLBin, or runs a DLL/EXE. |
| `MSBUILD-TOOL-OVERRIDE` | medium / high | A property or task parameter (`CscToolPath`, `CscToolExe`, `ToolPath`, ...) replaces the compiler or another tool with a different program. High when that program is committed to the repo. |
| `MSBUILD-WRITE-PERSIST` | high | A build step writes a file that later builds or tools run: into an `ImportAfter`/user-wide MSBuild folder, a `.props`/`.targets`, `Directory.Build.rsp`, a script or a config file. |
| `MSBUILD-REMOTE-IMPORT` | high | A build file imports MSBuild code from a UNC/WebDAV path or URL. Windows MSBuild opens it like a local file, and opening the share can send your NTLM hash to that server. |
| `MSBUILD-RSP-LOGGER` | medium / high | `Directory.Build.rsp` loads a logger DLL into every MSBuild run (high when the DLL is committed). Its `-p:` properties are checked like any other definition. |
| `MSBUILD-RESTORE-HOOK` | medium / high | A repo build file hooks commands into `dotnet restore` (or `InitialTargets`, or redefines one of restore's own targets), which people expect to only download packages, and which an IDE triggers when it opens the project. |
| `MSBUILD-ANALYZER` | medium / high | The project loads an analyzer DLL into the compiler and IDE (high when that DLL is committed to the repo), or builds a source generator from the repo (`OutputItemType="Analyzer"`). |
| `DEP-NUGET-FLOATING` | low | A floating version (`1.*`) takes the newest match at restore time, so a later restore can get a version that was never checked. Today's match was inspected. |
| `DOTNET-LOCAL-TOOLS` | low | `dotnet-tools.json` pins local tools (run with `dotnet tool run`). Their names and versions go to the known-malware checks; the tools themselves aren't inspected. |
| `DEP-NUGET-KNOWN-HOOKS` | info | Packages from verified owners (or the well-known analyzer list) that run build steps, scripts or analyzers, and well-established packages whose build steps run no program or custom task of their own, with nothing dangerous in them. |

The `.NET` coverage gaps (`DEP-NUGET-UNRESOLVED`, `DEP-NUGET-MISSING`, `DEP-NUGET-INCOMPLETE`) are listed under [Coverage](#coverage). `DEP-INTEGRITY-MISMATCH` and `DEP-MALWARE` above also apply to NuGet: a `packages.lock.json` `contentHash` (NuGet's hash of the package without its repository signature) that doesn't match what nuget.org serves is critical.

## Coverage

| ID | Severity | What it means |
|---|---|---|
| `SCAN-TRUNCATED` | medium | The repo was too big to scan completely (60,000 distinct files, 400 MiB, or 400,000 listed files and folders). Auto-run locations, config files and code are scanned first. A coverage gap: the result is incomplete. |
| `SCAN-UNREADABLE` | medium | Files or folders that couldn't be read, so they weren't scanned. In a fresh checkout everything should be readable. A coverage gap: the result is incomplete. |
| `SCAN-LARGE-CODE-FILE` | medium | A code or build-config file is over 16 MiB (or `package.json`, a lockfile, `.npmrc` and similar are over the size the dependency checks read), so only part of it was checked. Padding a file past a scanner's limit is a known way to hide a payload. A coverage gap: the result is incomplete. |
| `SCAN-LARGE-FILES` | info | Data files over 2 MiB had only their first 2 MiB checked. Code and config files are read up to 16 MiB. |
| `DEP-NUGET-UNRESOLVED` | medium | A NuGet reference couldn't be pinned to a version without running MSBuild: its name or version comes from a property git-bouncer couldn't find, a property function, more definitions than it follows (32 values per property), or a malformed range. Every value that could be worked out was checked; the rest weren't. A coverage gap: the result is incomplete. |
| `DEP-NUGET-MISSING` | medium | nuget.org has no matching version of a referenced package. It comes from another feed, was never published, or was deleted (nuget.org deletes malicious packages). It wasn't inspected, though its name and version still went to the known-malware checks. A coverage gap: the result is incomplete. |
| `DEP-NUGET-INCOMPLETE` | medium | Part of the .NET check couldn't finish: nuget.org was unreachable, a download failed or was over a limit (200 MiB per package, 2 GiB and 1,500 packages in total, 10 minutes, 1 GiB of build files read), a redirect left nuget.org, a package archive or nuspec was malformed, a .NET file couldn't be read or isn't valid XML (a DOCTYPE, an undeclared entity, an encoding git-bouncer can't read), a build file's import or `RestoreConfigFile` couldn't be followed, or packages may come from feeds other than nuget.org. A coverage gap: the result is incomplete. |
| `SCAN-FINDINGS-TRUNCATED` | info | More findings existed than the report lists (25 per rule, 400 total). The verdict already counts the listed ones. |

## Adding a check

See [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-detection). Every check needs a public write-up of the technique, a test that generates a minimal fixture, and a test proving a legitimate look-alike doesn't trigger it.
