# Contributing to git-bouncer

Thanks for helping. This repo is built in public on purpose: issues come before code, every change lands through a pull request, and review happens in the open. Reading the closed PRs in order is a decent way to learn how a security tool gets built.

## Ground rules

- **Zero runtime dependencies.** Node's standard library only. If you believe a dependency is truly necessary, open an issue first.
- **Never build shell command strings.** Every subprocess uses `spawn(cmd, [args])`, and user-supplied values go after `--`.
- **Treat everything from a scanned repo as hostile.** That includes file names, file contents, package metadata and error messages. Don't print it without going through the sanitizer.
- **The scanned repo can never configure the scanner.** No ignore files, no settings read from the target.
- **Tests generate their fixtures at runtime.** Don't commit "malicious-looking" files; build them in a temp directory inside the test.

## Workflow

1. Open (or pick) an issue describing the problem and the approach.
2. Branch as `<issue-number>-<short-slug>`.
3. Make small commits, and push often.
4. Open a PR using the template (What / Why / How it was tested / What to learn from this), with `Closes #N`.
5. CI must be green. Address review comments with new commits; please don't force-push them away.

## Adding a detection

New checks are very welcome. Please include:
- a link to the public write-up of the technique;
- a test that generates a minimal fixture and asserts the finding;
- a test showing a legitimate project doesn't trigger it (false positives teach people to ignore the tool);
- an entry in `docs/checks.md` with the ID, severity and plain-language explanation.

### Improving .NET coverage

If you know MSBuild or NuGet well, your help is especially welcome. git-bouncer reads .NET build files without running MSBuild (`sandbox/scanner/checks/dotnet.js`, with its own XML and zip readers), so the closer that reading gets to what MSBuild, the C++ project system and NuGet really do, the more precise its findings. Good places to start:

- **MSBuild evaluation fidelity:** conditions, property functions, the properties the SDK and Visual Studio define, and how imports and items are evaluated.
- **The C++ project system** (`.vcxproj`): its build events, custom build steps and targets.
- **NuGet behaviour:** how restore picks versions, central package management, `packages.config`, and how packages are extracted.

To add a case, write a test that builds the repo (and any packages) at runtime: `fixture()` in `test/helpers/fixture.js` for files, `makeNupkg()` in `test/helpers/zip.js` for packages, and `fakeNuget()` in `test/helpers/fake-nuget.js` for nuget.org. `test/scanner-dotnet-review3.test.js` is a short example, and `ruleVerdicts()` in `test/helpers/dotnet-verdict.js` gives you both what the .NET rules found and what the user sees. Please cite the Microsoft source (a targets file or a NuGet/MSBuild source line) for the behaviour your test relies on. A .NET repo stays at best "build it in a sandbox" (`DOTNET-BUILD-UNVERIFIED`) whatever the checks find; the aim is sharper findings and fewer false alarms, not PASS.

Detection gaps can be regular issues. Ways to **bypass or attack git-bouncer itself** go through [private reporting](SECURITY.md).
