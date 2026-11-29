// .NET checks: what `dotnet restore`, `dotnet build`, or opening the project in an IDE would run.
//
// MSBuild runs targets from three places: the project files, the Directory.Build.* files around them,
// and every NuGet package the project uses (each package's build/, buildTransitive/ and
// buildMultiTargeting/ folders are imported into the build automatically). Visual Studio, Rider and
// VS Code's C# Dev Kit run "design-time builds" as soon as a project is opened, so those targets can
// run before you type anything. The fake .NET take-home campaign (Socket via The Hacker News,
// 2026-11-26) hid its loader in exactly those package targets.
//
// So this phase:
//  1. finds every .NET file in the repo (every *.*proj, .props/.targets/.projitems, *.csproj.user,
//     Directory.Build.rsp, and every file those import, whatever it is called) and reads it as XML data
//     (../xml.js). Nothing here runs MSBuild or dotnet, and nothing is evaluated: $(Property) references
//     are expanded from every definition git-bouncer can see, every value at once, conditions ignored.
//     Anything that needs real evaluation (a property function, a property defined nowhere in the repo)
//     is a coverage gap, and the values that could be worked out are still checked;
//  2. checks the repo's own NuGet settings (nuget.config, and the Restore* properties that do the same
//     job), SDK choice, analyzers and build steps;
//  3. resolves every package reference against nuget.org (only nuget.org: never a feed the repo
//     names), downloads each package and reads its build files (and every file they import),
//     PowerShell scripts and analyzers as data, following each package's own dependencies the way NuGet
//     does (lowest applicable version);
//  4. writes everything it resolved into a NuGet lockfile outside the repo, so the OSV known-malware
//     check (deps.js) covers .NET packages even when the repo has no packages.lock.json.
//
// Everything that couldn't be looked at (a version that can't be resolved without MSBuild, a feed
// other than nuget.org, a download that failed, a file that isn't valid XML, a cap) is a coverage gap,
// never silence.

import { readdir, mkdtemp, writeFile, rm } from 'node:fs/promises'
import { openSync, fstatSync, readFileSync, readSync, closeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { foldPath } from '../paths.js'
import { addDotnetFloor, isXcodeProjectFile } from './dotnet-floor.js'
import { fileBasedHeader, nameAndVersion, propertyOf, scriptPackages, shebangApp } from './filebased.js'
import { iocIndex, matchIocStrings, IOC_SNAPSHOT_DATE } from './iocs.js'
import { coversMsbuild, msbuildExecSeverity, nugetRefNames, urlToProgram, MSBUILD_LOLBIN, FETCH_RUN } from './content.js'
import { parseJsonc, stripJsonc } from './autorun.js'
import { openZip, nugetContentHash, ZipError } from '../zip.js'
import { decodeXml, decodeMsbuild, parseXml, descendants, attr, attrAll, innerText, flatText } from '../xml.js'

export const NUGET_INDEX = 'https://api.nuget.org/v3/index.json'

export const NUGET_LIMITS = Object.freeze({
  // A typical ASP.NET project (EF Core, Swashbuckle, Serilog, xunit, ...) needs about 470 packages and
  // 220 MiB, because dependencies are followed for every target framework a package supports.
  maxPackages: 1500, // distinct id@version downloaded and inspected
  maxPackageBytes: 200 * 1024 * 1024,
  maxTotalBytes: 2 * 1024 * 1024 * 1024,
  requestTimeoutMs: 60_000,
  deadlineMs: 10 * 60_000,
  concurrency: 6,
  maxEntries: 400_000, // directory entries walked in the repo
  inspectBytes: 1024 * 1024 * 1024, // build files and scripts read out of all packages together
})

const MAX_FILE_BYTES = 16 * 1024 * 1024
const MAX_PACKAGE_TEXT = 4 * 1024 * 1024 // per build file / script read out of a package
const PACKAGE_TEXT_BUDGET = 64 * 1024 * 1024 // everything read out of one package
const MAX_PACKAGE_DOCS = 256 // build files (and files they import) per package
const MAX_REPO_DOCS = 5000 // MSBuild files in the repo, imports included
const MAX_CANDIDATES = 32 // values kept per property, and per expanded string
const MAX_EXPANDED = 1024 * 1024 // characters in one expanded value
const MAX_REDIRECTS = 5
const MAX_FUNCTION_DEPTH = 16 // property functions inside property functions
const MAX_EXPANSION_CHARS = 64 * 1024 * 1024 // characters one world's expansions may produce in all (a property that doubles itself 3,000 times)
const MAX_IMPORT_PASSES = 64 // re-reads of every file after its imports changed what a property means

// Unverified packages whose analyzers and build files are well known and expected. Only trusted when
// nothing in them looks dangerous, and only as downloaded from nuget.org. Additions need a reason.
const KNOWN_UNVERIFIED = new Map([
  ['stylecop.analyzers', 'the standard C# style analyzers, used by a large share of .NET projects'],
  ['nunit.analyzers', 'the analyzers that ship with NUnit, the second most used .NET test framework'],
])

// A package with this many downloads on nuget.org is well established. The campaigns this check is for
// used brand-new packages with a few hundred downloads; MinVer, Shouldly or PolySharp have tens of
// millions. Download counts can be inflated, so this only softens findings: a well-established package
// whose owner is not verified and that runs a program or custom task it ships is still a warning, and
// anything that downloads or launches something is a FAIL whatever the count. (Review finding M6.)
export const WELL_ESTABLISHED_DOWNLOADS = 1_000_000

// The SDKs that ship with the .NET SDK itself (not downloaded from NuGet).
const BUILTIN_SDK = /^microsoft\.net\.sdk(\.[a-z0-9]+)*$/i
const NUGET_HOSTS = /^(api\.nuget\.org|www\.nuget\.org|nuget\.org)$/i
const NUGET_ID = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/
// On folded (lowercased) names. Any *.*proj is an MSBuild project: .csproj, .sqlproj, .esproj, .wixproj,
// .vcxproj, .shproj, .msbuildproj, ... (review finding C5). Solutions can list projects under any name (H1).
const PROJECT_FILE = /\.[^./]*proj$/
const SOLUTION_FILE = /\.(sln|slnx|slnf)$/
const SOLUTION_FOLDER_GUID = '2150e333-8fdc-42a3-9474-1a3956d46de8' // a .sln "folder", not a project
// Imported automatically or by projects: .props/.targets, shared-project .projitems, and the
// <project>.user file Microsoft.Common.targets imports after the project.
const IMPORT_FILE = /\.(props|targets|projitems)$|\.[^./]*proj\.user$/

// Build-time behavior that downloads or launches something: one pattern set with content.js's MSBUILD-EXEC.
const downloads = s => FETCH_RUN.test(s) || urlToProgram(s)
// What an inline C# task does that a build step has no business doing: start processes, talk to the
// network, load or reflect into code, decode payloads. Reflection is here because it hides the rest
// ("Pro" + "cess" through Type.GetType; review finding on 1.1.0).
const INLINE_DANGER = /(\bProcess\s*\.|new\s+Process\b|ProcessStartInfo|System\.Diagnostics|WebClient|HttpClient|WebRequest|System\.Net\b|\bSocket\b|TcpClient|DownloadFile|DownloadString|Assembly\s*\.\s*Load|LoadFrom|AppDomain|Activator\s*\.|InvokeMember|GetMethod\s*\(|Type\s*\.\s*GetType\s*\(|\.Invoke\s*\(|System\.Reflection|DllImport|LibraryImport|FromBase64String|Marshal\s*\.|Environment\s*\.\s*GetEnvironmentVariable)/
const PS_DANGER = new RegExp(`${FETCH_RUN.source}|Start-Process|-enc(odedcommand)?\\b|FromBase64String`, 'i')
const RESTORE_TARGETS = /(^|;)\s*(Restore|_GenerateRestoreGraph|_GenerateRestoreGraphProjectEntry|CollectPackageReferences|_LoadRestoreGraphEntryPoints|ResolvePackageAssets|CompileDesignTime|CollectResolvedCompilationReferencesDesignTime)\s*(;|$)/i
// A command that runs a program or script, rather than a tool everyone has.
const BINARY_REF = /\.(dll|exe|bin|so|dylib|com|scr|ps1|psm1|bat|cmd|sh|py|js|mjs|cjs|vbs|jar|msi)\b|\bdotnet(\.exe)?["']?\s+exec\b/i
const EXE_REF = /\.(dll|exe)\b/i

// MSBuild properties that run something or decide what runs (review findings C1, C2, C4).
const BUILD_EVENTS = new Set(['prebuildevent', 'postbuildevent']) // run through <Exec> by Microsoft.Common.targets
// C++ (and other Visual Studio project systems) keep their build events as item metadata:
// <ItemDefinitionGroup><PreBuildEvent><Command>...</Command></PreBuildEvent>, run by Microsoft.Cpp*.targets
// as %(PreBuildEvent.Command); and <CustomBuild Include="x"><Command>...</Command></CustomBuild> items.
// The 2021 ZINC "research projects" ran a DLL from a .vcxproj PreBuildEvent this way (review round 3, C-1).
const ITEM_EVENTS = new Set(['prebuildevent', 'postbuildevent', 'prelinkevent', 'custombuildstep', 'custombuild'])
const TOOL_PROPERTY = /(toolpath|toolexe|toolfullpath|hostpath|executablepath)$|^dotnet_host_path$/ // CscToolPath, CscToolExe, ...
const TASK_ASSEMBLY_PROPERTY = /(tasksassembly|taskassembly)$/ // a DLL of custom tasks a <UsingTask> loads
// Properties whose value is a file MSBuild imports. Any other property whose value is a file that MSBuild
// could import is followed too (round 2, H2); these are followed whatever the file looks like.
const IMPORT_PROPERTY = /^(custom(before|after)[a-z]+|forceimport(before|after)[a-z]+|directory(build|packages)(props|targets)path|alternatecommonprops|_directorybuild(props|targets)file|_directorypackagespropsfile|nugetrestoretargets|nugettargets|languagetargets|csharpcoretargetspath|csharpdesigntimetargetspath|visualbasiccoretargetspath|visualbasicdesigntimetargetspath|fsharptargetspath|projectextensionsimport\w*)$/
// Properties that replace part of MSBuild's or the SDK's own machinery (the files or folders every build
// imports). Setting one is reported, and the files it points at are read (round 2, H2).
const MACHINERY_PROPERTY = /^(msbuild(user)?extensionspath(32|64)?|roslyntargetspath|_directorybuild(props|targets)file|_directorypackagespropsfile|nugetrestoretargets|nugettargets|languagetargets|csharpcoretargetspath|csharpdesigntimetargetspath|visualbasiccoretargetspath|visualbasicdesigntimetargetspath|fsharptargetspath|msbuildsdkspath|netcoresdkbundledversionspropspath)$/
// Of those, the ones naming a folder MSBuild imports from (ImportBefore/ImportAfter, the compiler targets):
// everything under it is read.
const MACHINERY_FOLDER = /^(msbuild(user)?extensionspath(32|64)?|roslyntargetspath|msbuildsdkspath)$/
const RESTORE_PROPERTY = new Set(['restoresources', 'restoreadditionalprojectsources', 'restorepackagespath', 'restorefallbackfolders',
  'restoreadditionalprojectfallbackfolders', 'restoreconfigfile', 'restorerootconfigdirectory', 'restorerepositorypath', 'restoresolutiondirectory'])
const SOURCE_PROPERTY = new Set(['restoresources', 'restoreadditionalprojectsources'])
// Tasks that write files, and the parameters naming where (round 2, H8).
const WRITE_DESTINATIONS = new Map([
  ['writelinestofile', ['file']], ['copy', ['destinationfiles', 'destinationfolder']], ['move', ['destinationfiles', 'destinationfolder']],
  ['unzip', ['destinationfolder']], ['downloadfile', ['destinationfolder', 'destinationfilename']], ['zipdirectory', ['destinationfile']],
  ['xmlpoke', ['xmlinputpath']], ['xsltransformation', ['outputpaths']],
])
// Where a written file runs, or changes what runs, later (round 2, M6: only these, so copying run.sh to
// $(OutDir) or writing Version.props into obj/ is ordinary): MSBuild's ImportBefore/ImportAfter folders and
// the user-wide MSBuild and NuGet folders, Directory.Build.* and Directory.Packages.props, a project's .user
// file and the obj/<project>.*.props|targets files MSBuild imports, response files MSBuild reads by itself,
// any NuGet.Config, git, editor and dev-container config, shell profiles and startup folders. Build files at
// the repo root or next to a solution are checked in code (sensitiveWrite).
const SENSITIVE_DEST = /\u0000(user|pkgroot|pkg:|sdk)|ImportAfter|ImportBefore|MSBuild(User)?ExtensionsPath|(^|[\\/])\.git([\\/]|$)|(^|[\\/])\.(vscode|devcontainer|idea)([\\/]|$)|\bAppData\b|USERPROFILE|LOCALAPPDATA|\$\(HOME\)|(^|[\s"';])~[\\/]|\/etc\/|[\\/]Startup([\\/]|$)|\.[^.\\/]*proj\.user(["'\s;]|$)|\.[^.\\/]*proj\.[^\\/]*\.(props|targets)(["'\s;]|$)|(^|[\\/])\.(bashrc|zshrc|profile|bash_profile|zprofile|gitconfig)(["'\s;]|$)|(^|[\\/])\.(ssh|config)[\\/]|Library[\\/]LaunchAgents/i
// Names MSBuild, NuGet or the dotnet host find by walking up from a project's (or solution's, or the current)
// folder. A file written under one of them is picked up only by projects at or below its folder, so it is
// sensitive only there, outside the repo, or where git-bouncer can't tell (walkUpVerdict; real-repo rescan
// of 1.1.0: aspnetcore copies Directory.Build.props into artifacts/bin/<project>/publish/).
const WALK_UP_NAME = /^(directory\.build\.(props|targets|rsp)|directory\.packages\.props|directory\.solution\.(props|targets)|msbuild\.rsp|nuget\.config|global\.json|(before|after)\..+\.sln\.targets)$/
const TARGET_CHILDREN = new Set(['propertygroup', 'itemgroup', 'onerror'])
// Item types the SDK and MSBuild define, which packages add to as a matter of course.
const STANDARD_ITEMS = new Set(['compile', 'content', 'none', 'embeddedresource', 'reference', 'packagereference', 'projectreference', 'analyzer',
  'additionalfiles', 'folder', 'using', 'projectcapability', 'supportedplatform', 'frameworkreference', 'packageversion', 'globalpackagereference',
  'packagedownload', 'internalsvisibleto', 'assemblyattribute', 'compilervisibleproperty', 'compilervisibleitemmetadata', 'editorconfigfiles',
  'globalanalyzerconfigfiles', 'filewrites', 'filewritesshareable', 'page', 'resource', 'sourceroot', 'availableitemname', 'propertypagesschema',
  'upToDateCheckInput'.toLowerCase(), 'uptodatecheckbuilt', 'clean', 'service', 'bootstrapperpackage', 'testcontainer', 'trimmerrootassembly',
  'runtimehostconfigurationoption', 'nativelibrary', 'contentwithtargetpath', 'resolvedcompilefilereferences', 'intermediateassembly'])
const STRUCTURE = new Set(['project', 'importgroup', 'choose', 'when', 'otherwise'])
const MSBUILD_TASK_ASSEMBLY = /(^|[\\/])Microsoft\.Build\.Tasks(\.Core|\.v\d+(\.\d+)?)?\.dll$/i

class FeedError extends Error {}

const size = n => (n >= 1024 * 1024 ? `${Math.round(n / 1024 / 1024)} MiB` : `${n} bytes`)
const unique = list => [...new Set(list)]

// --- paths and properties --------------------------------------------------------------------------
//
// Values are expanded into strings that may contain one of these markers where MSBuild would put a
// real folder. A NUL can't appear in a file name or in XML, so a repo can't forge one.

const ROOT = '\u0000root' // the repo's root folder, or a package's
const PKGROOT = '\u0000pkgroot/' // $(NuGetPackageRoot)
const PKGVAR = '\u0000pkg:' // $(PkgSome_Package) (GeneratePathProperty)
const SDKDIR = '\u0000sdk/' // MSBuild's and the .NET SDK's own folders
const USERDIR = '\u0000user/' // the user's home, %APPDATA%, the user-wide MSBuild folders
const PROJDIR = '\u0000project' // the project a package is used by
const PROJDIRS = '\u0000projdirs' // in the repo, from a file every project imports: each project's own folder
const OUTDIR = '\u0000out/' // a build output folder ($(OutDir), $(TargetDir), $(IntermediateOutputPath) = obj/<config>/<tfm>/): made by the build
const OBJDIR = '\u0000obj/' // obj/ itself ($(MSBuildProjectExtensionsPath)), where MSBuild imports <project>.*.props/.targets from
const ENCODING = '\u0000enc:' // a System.Text.Encoding, as a property function value

// Properties MSBuild or the environment define, which a repo may also set (the values are unioned).
// The SDK's output folders are set with Condition="'$(X)' == ''": a definition that leaves one empty (aspnetcore's
// testassets have <OutputPath />) gets the SDK's default, so an empty value is never one of theirs (real-repo
// rescan of 1.1.0: PublishDir = $(OutputPath) made "$(PublishDir)Directory.Build.props" look like the project folder).
const DEFAULTED_WHEN_EMPTY = new Set(['outdir', 'outputpath', 'targetdir', 'intermediateoutputpath', 'baseoutputpath', 'publishdir',
  'packageoutputpath', 'projectassetsfile', 'baseintermediateoutputpath', 'msbuildprojectextensionspath'])
const WELL_KNOWN = new Map([
  ['nugetpackageroot', PKGROOT], ['nugetpackagefolders', PKGROOT], // NuGet's package folders (the global one first)
  ['msbuilduserextensionspath', `${USERDIR}MSBuild/`],
  ...['msbuildextensionspath', 'msbuildextensionspath32', 'msbuildextensionspath64', 'msbuildtoolspath', 'msbuildtoolspath32',
    'msbuildtoolspath64', 'msbuildbinpath', 'msbuildsdkspath', 'msbuildtoolsroot', 'msbuildframeworktoolspath', 'netcoretargetingpackroot',
    'netcoreroot', 'dotnetroot', 'vctargetspath', 'vstoolspath', 'roslyntargetspath', 'msbuildfrombindirectory'].map(n => [n, SDKDIR]),
  ['dotnethostpath', `${SDKDIR}dotnet`], ['dotnet_host_path', `${SDKDIR}dotnet`],
  ...['userprofile', 'home', 'appdata', 'localappdata', 'xdg_config_home', 'xdg_data_home', 'xdg_cache_home'].map(n => [n, USERDIR]),
  // Folders the SDK sets for every project: where the build writes its output. Not in the repo.
  ...['outdir', 'outputpath', 'targetdir', 'intermediateoutputpath', 'baseoutputpath', 'publishdir',
    'packageoutputpath', 'projectassetsfile'].map(n => [n, OUTDIR]),
  ...['baseintermediateoutputpath', 'msbuildprojectextensionspath'].map(n => [n, OBJDIR]),
  // Scalars the SDK sets that build steps use in paths and commands. (Versions are deliberately not here:
  // a version git-bouncer can't see stays unresolved, so the reference is reported, not skipped.)
  ['configuration', ['Debug', 'Release']], ['platform', 'AnyCPU'], ['platformname', 'AnyCPU'], ['os', 'Windows_NT'],
  ['msbuildtoolsversion', 'Current'], ['visualstudioversion', '17.0'], ['targetext', ['.dll', '.exe']],
])

/** MSBuild's %XX escapes (%3B is ";", %24 is "$"), as MSBuild unescapes them where values are used. */
export const unescapeMsbuild = s => (s.includes('%') ? s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16))) : s)

const dirOf = rel => { const d = path.posix.dirname(rel); return d === '.' ? '' : d }

/**
 * Where a path written in a build file points, relative to the file it's written in.
 * @returns {{rel: string}|{remote: true}|{pkg: {id: string, version: string|undefined, rest: string}}|
 *   {pkgVar: {name: string, rest: string}}|{user: true}|{sdk: true}|{build: true}|{project: true}|
 *   {projdirs: string}|{outside: true, up?: number, rest?: string}|null}
 *   outside with `up`: the path climbs `up` folders above the root, then goes to `rest` (a package's
 *   ../../<id>/<version>/... reaches another package in NuGet's package folder: round 2, C2).
 */
export function resolvePath(value, fromRel) {
  const v = unescapeMsbuild(String(value)).trim().replace(/\\/g, '/')
  if (!v) return null
  const normRel = p => {
    const out = []
    let up = 0
    for (const seg of p.split('/')) {
      if (!seg || seg === '.') continue
      if (seg === '..') { if (out.length) out.pop(); else up++ } else out.push(seg)
    }
    return up ? { outside: true, up, rest: out.join('/') } : { rel: out.join('/') }
  }
  const only = m => v.startsWith(m) && !v.includes('\u0000', 1)
  if (only(ROOT)) return normRel(v.slice(ROOT.length))
  if (only(PKGROOT)) {
    const parts = v.slice(PKGROOT.length).split('/').filter(Boolean)
    return { pkg: { id: parts[0] ?? '', version: parts[1], rest: parts.slice(2).join('/') } }
  }
  if (only(PKGVAR)) {
    const r = v.slice(PKGVAR.length)
    const slash = r.indexOf('/')
    return { pkgVar: { name: slash === -1 ? r : r.slice(0, slash), rest: slash === -1 ? '' : r.slice(slash + 1).split('/').filter(Boolean).join('/') } }
  }
  if (only(PROJDIRS)) return { projdirs: v.slice(PROJDIRS.length) }
  if (v.startsWith(USERDIR)) return { user: true }
  if (v.startsWith(SDKDIR)) return { sdk: true }
  if (v.startsWith(OUTDIR) || v.startsWith(OBJDIR)) return { build: true }
  if (v.startsWith(PROJDIR)) return { project: true }
  if (v.includes('\u0000')) return { outside: true }
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(v) || v.startsWith('//')) return { remote: true }
  if (/^[A-Za-z]:/.test(v) || v.startsWith('/')) return { outside: true }
  if (v.startsWith('~')) return { user: true }
  if (v.startsWith('%') || v.startsWith('$')) return { outside: true } // an environment variable, or something unexpanded
  const dir = dirOf(fromRel)
  return normRel(dir ? `${dir}/${v}` : v)
}

/** The properties MSBuild sets for each file, which no file can redefine. */
function reserved(name, file, kind, isProject) {
  if (!name.startsWith('msbuild')) return undefined
  const dir = dirOf(file)
  const base = path.posix.basename(file)
  const ext = path.posix.extname(base)
  const repo = kind === 'repo'
  // A repo file that isn't a project (Directory.Build.props, an imported .targets) is evaluated as part of
  // each project that imports it: its MSBuildProjectDirectory is theirs, not its own (round 2, C3).
  const projDir = repo ? (isProject ? `${ROOT}${dir ? `/${dir}` : ''}` : PROJDIRS) : PROJDIR
  switch (name) {
    case 'msbuildthisfiledirectory': case 'msbuildthisfiledirectorynoroot': return `${ROOT}/${dir ? `${dir}/` : ''}`
    case 'msbuildthisfile': return base
    case 'msbuildthisfilename': return base.slice(0, base.length - ext.length)
    case 'msbuildthisfileextension': return ext
    case 'msbuildthisfilefullpath': return `${ROOT}/${file}`
    case 'msbuildprojectdirectory': case 'msbuildprojectdirectorynoroot': return projDir
    case 'msbuildprojectfullpath': return repo && isProject ? `${ROOT}/${file}` : `${projDir}/project.proj`
    case 'msbuildprojectfile': return repo && isProject ? base : 'project.proj'
    case 'msbuildprojectname': return repo && isProject ? base.slice(0, base.length - ext.length) : 'project'
    case 'msbuildprojectextension': return repo && isProject ? ext : '.proj'
    case 'msbuildstartupdirectory': return repo ? PROJDIRS : PROJDIR
    case 'msbuildtoolsversion': return 'Current'
    default: return undefined
  }
}

/** Split a comma-separated argument list at the top level (quotes and parentheses respected). */
function splitArgs(s) {
  const out = []
  let depth = 0
  let q = null
  let start = 0
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (q) { if (c === q) q = null; continue }
    if (c === '\'' || c === '"' || c === '`') q = c
    else if (c === '(') depth++
    else if (c === ')') depth--
    else if (c === ',' && depth === 0) { out.push(s.slice(start, i)); start = i + 1 }
  }
  out.push(s.slice(start))
  return out.length === 1 && out[0].trim() === '' ? [] : out
}

/** Index of the parenthesis closing the one at `open` (quotes respected), or -1. Linear. */
function closeParen(t, open) {
  let depth = 0
  let q = null
  for (let j = open; j < t.length; j++) {
    const c = t[j]
    if (q) { if (c === q) q = null } else if (c === '\'' || c === '"' || c === '`') q = c
    else if (c === '(') depth++
    else if (c === ')' && --depth === 0) return j
  }
  return -1
}

const isRooted = p => p.startsWith('\u0000') || p.startsWith('/') || p.startsWith('\\') || /^[A-Za-z]:/.test(p)
function pathCombine(parts) {
  let out = ''
  for (const p of parts) {
    if (p === '') continue
    if (isRooted(p) || out === '') out = p
    else out = /[\\/]$/.test(out) ? out + p : `${out}/${p}`
  }
  return out
}
const SPECIAL_FOLDER = /^(System\.)?(Environment\.)?SpecialFolder\.\w+$/i
const ENV_HOME = /^(HOME|USERPROFILE|APPDATA|LOCALAPPDATA|XDG_CONFIG_HOME|XDG_DATA_HOME)$/i

/**
 * The property functions git-bouncer can evaluate: pure string and path functions whose result doesn't
 * depend on the machine, plus GetPathOfFileAbove (from the files it can see) and the user's folders. A
 * build that hides a path or a command behind one of these is read as MSBuild reads it (round 2, C3, M1,
 * H8); anything else is `null`: incomplete, never guessed.
 * @returns {string[]|null|{incomplete: true, values: string[]}}
 */
function callStatic(type, method, args, ctx, file) {
  const t = type.toLowerCase().replace(/^system\./, '')
  const m = method.toLowerCase()
  const a = args
  if (t === 'io.path') {
    if (m === 'combine') return [pathCombine(a)]
    if (m === 'getfullpath') return a.length === 1 ? [a[0]] : null
    if (m === 'getdirectoryname') return [a[0].replace(/[\\/][^\\/]*$/, '')]
    if (m === 'getfilename') return [a[0].replace(/^.*[\\/]/, '')]
    if (m === 'getfilenamewithoutextension') return [a[0].replace(/^.*[\\/]/, '').replace(/\.[^.]*$/, '')]
    if (m === 'getextension') return [(/\.[^.\\/]*$/.exec(a[0]) ?? [''])[0]]
    if (m === 'changeextension') return [a[0].replace(/\.[^.\\/]*$/, '') + (a[1] ? (a[1].startsWith('.') ? a[1] : `.${a[1]}`) : '')]
    if (m === 'directoryseparatorchar' || m === 'altdirectoryseparatorchar') return ['/']
    return null
  }
  if (t === 'msbuild') {
    if (m === 'normalizepath') return [pathCombine(a)]
    if (m === 'normalizedirectory') { const p = pathCombine(a); return [/[\\/]$/.test(p) || p === '' ? p : `${p}/`] }
    if (m === 'ensuretrailingslash') return [a[0] === '' || /[\\/]$/.test(a[0]) ? a[0] : `${a[0]}/`]
    if (m === 'escape') return [a[0]]
    if (m === 'unescape') return [unescapeMsbuild(a[0])]
    if (m === 'valueordefault') return [a[0] !== '' ? a[0] : (a[1] ?? '')]
    if (m === 'getpathoffileabove' || m === 'getdirectorynameoffileabove') {
      const [name, start] = m === 'getpathoffileabove' ? [a[0], a[1] ?? reserved('msbuildthisfiledirectory', file)] : [a[1], a[0]]
      const r = ctx?.fileAbove?.(name, start)
      if (!r) return null
      if (m === 'getpathoffileabove') return r
      return { incomplete: r.incomplete, values: r.values.map(p => p.replace(/[\\/][^\\/]*$/, '')) }
    }
    if (/^(getmsbuildextensionspath|getcurrenttoolsdirectory|gettoolsdirectory(32|64)|getmsbuildsdkspath|getvsinstallroot)$/.test(m)) return [SDKDIR]
    return null
  }
  if (t === 'string') {
    if (m === 'concat') return [a.join('')]
    if (m === 'copy') return a.length === 1 ? [a[0]] : null
    if (m === 'join' && a.length >= 2) return [a.slice(1).join(a[0])]
    return null
  }
  if (t === 'environment') {
    if (m === 'getfolderpath') return a.length >= 1 && SPECIAL_FOLDER.test(a[0].trim()) ? [USERDIR] : null
    if (m === 'getenvironmentvariable') return a.length === 1 && ENV_HOME.test(a[0].trim()) ? [USERDIR] : null
    if (m === 'newline') return ['\n']
    return null
  }
  if (t === 'convert' && m === 'frombase64string') {
    // Decoded to bytes (as latin1 characters); Encoding.X.GetString turns them into text.
    try { return [Buffer.from(a[0], 'base64').toString('latin1')] } catch { return null }
  }
  if (t === 'text.encoding' && /^(utf8|ascii|unicode|bigendianunicode|utf32|latin1|default)$/.test(m) && !a.length) return [`${ENCODING}${m}`]
  return null
}

/** String.Split(separators[, count]): separators as MSBuild passes them (a quoted string of characters, or one string). */
function splitString(value, args) {
  if (!args.length || args.length > 2) return null
  const sep = args[0].replace(/^['"`]|['"`]$/g, '')
  const count = args[1] === undefined ? Infinity : Number(args[1])
  if (!sep || !(count > 0)) return null
  const parts = []
  let rest = value
  for (;;) {
    if (parts.length === count - 1) { parts.push(rest); break }
    let at = -1
    for (const c of sep) { const k = rest.indexOf(c); if (k !== -1 && (at === -1 || k < at)) at = k }
    if (at === -1) { parts.push(rest); break }
    parts.push(rest.slice(0, at))
    rest = rest.slice(at + 1)
  }
  return parts
}

/** Instance methods on a value: the string ones, and Encoding.X.GetString(...). */
function callMethod(value, method, args) {
  const m = method.toLowerCase()
  const a = args
  if (value.startsWith(ENCODING)) {
    if (m !== 'getstring' || a.length !== 1) return null
    const e = value.slice(ENCODING.length)
    const enc = e === 'unicode' ? 'utf16le' : e === 'ascii' ? 'ascii' : e === 'latin1' ? 'latin1' : e === 'utf32' || e === 'bigendianunicode' ? null : 'utf8'
    return enc ? Buffer.from(a[0], 'latin1').toString(enc) : null
  }
  const chars = s => (s === undefined ? null : new Set(s.replace(/^'|'$/g, '')))
  const trim = (v, set, start, end) => {
    let i = 0
    let j = v.length
    const hit = c => (set ? set.has(c) : /\s/.test(c))
    if (start) while (i < j && hit(v[i])) i++
    if (end) while (j > i && hit(v[j - 1])) j--
    return v.slice(i, j)
  }
  switch (m) {
    case 'replace': return a.length === 2 && a[0] !== '' ? value.split(a[0]).join(a[1]) : null
    case 'trim': return trim(value, chars(a[0]), true, true)
    case 'trimstart': return trim(value, chars(a[0]), true, false)
    case 'trimend': return trim(value, chars(a[0]), false, true)
    case 'tolower': case 'tolowerinvariant': return value.toLowerCase()
    case 'toupper': case 'toupperinvariant': return value.toUpperCase()
    case 'substring': {
      const s = Number(a[0])
      const l = a[1] === undefined ? undefined : Number(a[1])
      return Number.isInteger(s) && s >= 0 && (l === undefined || (Number.isInteger(l) && l >= 0)) ? value.substr(s, l) : null
    }
    case 'tostring': return a.length ? null : value
    default: return null
  }
}

// Item metadata every item has; of these only Identity (the Include) can be worked out from the repo.
const WELL_KNOWN_METADATA = /^(fullpath|rootdir|filename|extension|relativedir|directory|recursivedir|modifiedtime|createdtime|accessedtime|definingproject\w*)$/

/**
 * Expands $(Property) references from every definition at once: a union of values, conditions ignored,
 * so when MSBuild could pick one of several values, every one of them is checked. Memoized per
 * property, with at most MAX_CANDIDATES values per property and per expanded string, so 8^6 combinations
 * cost no more than 32 (review finding M5). Pure property functions (Path.Combine, String.Concat,
 * GetPathOfFileAbove, ...: callStatic), @(Items), simple item transforms and %(Item.Metadata) are worked
 * out from the world's own definitions (round 2, C3, M1). In a package, the repo's definitions count too
 * (`ctx.outer`): a repo can set the properties a package's build steps use.
 *
 * A result says why it may be incomplete:
 *  - `opaque`: something only MSBuild can evaluate (another property function, an item transform over the
 *    world's own items, a cap). Always a coverage gap where it matters;
 *  - `free`: names defined nowhere git-bouncer can see ($(Name), '@Items', '%Metadata'). Their value comes
 *    from the SDK, the IDE, the command line or the environment, which neither the repo nor a package
 *    chooses, unless another package sets them: dotnetChecks checks that once every package is read;
 *  - `approx`: more combinations than MAX_CANDIDATES (a property built from many conditional appends, many
 *    items). The values then include one that holds every piece, so a command's text is still all there to
 *    check; a path or version that is approximate counts as unresolved.
 * `incomplete` is either. An undefined property is empty in MSBuild, so "1.0.1$(Suffix)" is checked as
 * 1.0.1, and a version or package name with anything incomplete is still reported (review finding H1).
 * Everything one world expands together is capped at MAX_EXPANSION_CHARS; past that, every expansion is
 * opaque (a coverage gap), so a property that doubles itself thousands of times can't exhaust memory.
 */
const OPAQUE = () => ({ values: [''], incomplete: true, opaque: true, free: [] })
const done = values => ({ values, incomplete: false, opaque: false, free: [] })
function merge(target, r) {
  if (r.opaque) { target.opaque = true; target.incomplete = true }
  if (r.approx) { target.approx = true; target.incomplete = true }
  if (r.free?.length) { target.incomplete = true; for (const n of r.free) if (!target.free.includes(n) && target.free.length < 64) target.free.push(n) }
  if (r.incomplete) target.incomplete = true
  return target
}

class Expander {
  /**
   * @param {Map<string, {text: string|null, file: string}[]>} defs  @param {'repo'|'package'} kind
   * @param {{items?: Map<string, {include: string, meta: Map<string, string[]>, file: string}[]>,
   *   fileAbove?: (name: string, start: string) => {values: string[], incomplete: boolean}|null,
   *   solutionDirs?: string[], isProject?: (file: string) => boolean, outer?: Expander}} [ctx]
   */
  constructor(defs, kind, ctx = {}) {
    this.defs = defs
    this.kind = kind
    this.ctx = ctx
    this.memo = new Map()
    this.stack = new Set()
    this.depth = 0
    this.spent = 0
  }

  ref(name, file, self) {
    const r = reserved(name, file, this.kind, this.ctx.isProject?.(file) ?? false)
    if (r !== undefined) return done([r])
    if (self && name === self.name) return done(self.values)
    return this.property(name)
  }

  /** Is `name` defined in this world, or (for a package) in the repo? */
  defines(name) {
    return this.defs.has(name) || WELL_KNOWN.has(name) || (this.ctx.outer?.defines(name) ?? false)
  }

  property(name) {
    if (this.memo.has(name)) return this.memo.get(name)
    if (this.stack.has(name) || this.spent > MAX_EXPANSION_CHARS) return OPAQUE() // A refers to B refers to A, or the budget is spent
    const defs = this.defs.get(name) ?? []
    let base = WELL_KNOWN.get(name)
    if (base === undefined && this.kind === 'repo' && /^pkg[a-z0-9_]+$/.test(name)) base = `${PKGVAR}${name.slice(3)}`
    // $(SolutionDir): the folder of each solution in the repo, or the repo root (round 2, C3).
    if (base === undefined && this.kind === 'repo' && name === 'solutiondir') base = unique([`${ROOT}/`, ...(this.ctx.solutionDirs ?? []).map(d => `${ROOT}/${d ? `${d}/` : ''}`)])
    if (base === undefined && name === 'projectdir') base = this.kind === 'repo' ? `${PROJDIRS}/` : `${PROJDIR}/`
    // In a package, what the repo sets: its values, with the repo's root seen from the package (the project that uses it).
    const outer = this.ctx.outer?.defs.has(name) ? this.ctx.outer.property(name) : null
    if (!defs.length && base === undefined && !outer) {
      const r = { values: [''], incomplete: true, opaque: false, free: [name] }
      this.memo.set(name, r)
      return r
    }
    this.stack.add(name)
    const acc = base === undefined ? [] : Array.isArray(base) ? base.slice() : [base]
    const res = { values: acc, incomplete: false, opaque: false, free: [] }
    const add = v => {
      if (acc.includes(v)) return true
      if (acc.length >= MAX_CANDIDATES) { res.approx = true; res.incomplete = true; return false }
      acc.push(v)
      return true
    }
    if (outer) { merge(res, outer); for (const v of outer.values) if (!add(v.split(ROOT).join(PROJDIR))) break }
    for (const d of defs) {
      if (d.text === null) { res.opaque = true; res.incomplete = true; continue }
      // "$(P);more" in a later definition means the earlier value: the values collected so far.
      const r = this.expand(d.text, d.file, { name, values: acc.length ? acc.slice() : [''] })
      merge(res, r)
      for (const v of r.values) if (!add(v)) break
    }
    if (res.approx) {
      // Too many combinations: keep the first ones, and one value with every definition's own text in it.
      const pieces = []
      for (const d of defs) if (d.text !== null) for (const v of this.expand(d.text, d.file, { name, values: [''] }).values) pieces.push(v)
      acc.length = Math.min(acc.length, MAX_CANDIDATES - 1)
      acc.push(unique(pieces).join(' ').slice(0, MAX_EXPANDED))
    }
    this.stack.delete(name)
    if (DEFAULTED_WHEN_EMPTY.has(name)) for (let i = acc.length - 1; i >= 0; i--) if (acc[i] === '' && acc.length > 1) acc.splice(i, 1)
    if (!acc.length) acc.push('')
    this.memo.set(name, res)
    return res
  }

  /** Every combination of the candidate lists, capped at MAX_CANDIDATES (then opaque). */
  static product(lists) {
    let acc = [[]]
    let capped = false
    for (const l of lists) {
      const next = []
      for (const a of acc) {
        for (const v of l) {
          if (next.length >= MAX_CANDIDATES) { capped = true; break }
          next.push([...a, v])
        }
      }
      acc = next
    }
    return { combos: acc, capped }
  }

  /** One argument of a property function: a quoted string (properties inside are expanded), or an expression. */
  arg(raw, file, self) {
    const s = raw.trim()
    if (s.length >= 2 && /^['"`]/.test(s) && s.at(-1) === s[0]) return this.expand(s.slice(1, -1), file, self)
    if (s.includes('$(') || s.includes('@(') || s.includes('%(')) return this.expand(s, file, self)
    return done([s])
  }

  /** Apply `fn` to every combination of the arguments' values. */
  apply(argTexts, file, self, fn) {
    const parsed = argTexts.map(a => this.arg(a, file, self))
    const res = { values: [], incomplete: false, opaque: false, free: [] }
    for (const p of parsed) merge(res, p)
    const { combos, capped } = Expander.product(parsed.map(p => p.values))
    if (capped) merge(res, OPAQUE())
    const out = []
    for (const c of combos) {
      const r = fn(c)
      if (r === null) return merge(OPAQUE(), { free: res.free })
      const vals = Array.isArray(r) ? r : typeof r === 'string' ? [r] : r.values
      if (!Array.isArray(r) && typeof r !== 'string' && r.incomplete) merge(res, OPAQUE())
      for (const v of vals) { if (out.length >= MAX_CANDIDATES) { merge(res, OPAQUE()); break } out.push(v) }
    }
    res.values = unique(out).slice(0, MAX_CANDIDATES)
    if (!res.values.length) res.values = ['']
    return res
  }

  /** The inside of $( ... ) that isn't a plain property name: [Type]::Method(...) or Name.Method(...), then .Method(...)... */
  func(inner, file, self) {
    if (this.depth >= MAX_FUNCTION_DEPTH) return OPAQUE()
    this.depth++
    try {
      const s = inner.trim()
      let pos = 0
      let cur
      const callArgs = () => {
        if (s[pos] !== '(') return []
        const e = closeParen(s, pos)
        if (e === -1) return null
        const list = splitArgs(s.slice(pos + 1, e))
        pos = e + 1
        return list
      }
      if (s[0] === '[') {
        const m = /^\[\s*([A-Za-z_][\w.]*)\s*\]\s*::\s*([A-Za-z_]\w*)\s*/.exec(s)
        if (!m) return OPAQUE()
        pos = m[0].length
        const args = callArgs()
        if (args === null) return OPAQUE()
        cur = this.apply(args, file, self, a => callStatic(m[1], m[2], a, this.ctx, file))
      } else {
        const m = /^([A-Za-z_][\w-]*)\s*/.exec(s)
        if (!m || s[m[0].length] !== '.') return OPAQUE()
        cur = this.ref(m[1].toLowerCase(), file, self)
        pos = m[0].length
      }
      while (pos < s.length) {
        const m = /^\s*\.\s*([A-Za-z_]\w*)\s*/.exec(s.slice(pos))
        if (!m) return OPAQUE()
        pos += m[0].length
        const args = callArgs()
        if (args === null) return OPAQUE()
        // .Split(...)[n]: one part of a split string. A split without an index is MSBuild's ";"-joined list.
        let index = null
        if (/^split$/i.test(m[1])) {
          const ix = /^\s*\[\s*(\d{1,4})\s*\]/.exec(s.slice(pos))
          if (ix) { index = Number(ix[1]); pos += ix[0].length }
        }
        const base = cur
        const r = this.apply(args, file, self, a => {
          const out = []
          for (const v of base.values) {
            if (index !== null || /^split$/i.test(m[1])) {
              const parts = splitString(v, a)
              if (parts === null) return null
              out.push(index === null ? parts.join(';') : parts[index] ?? '')
              continue
            }
            const x = callMethod(v, m[1], a)
            if (x === null) return null
            out.push(x)
          }
          return out
        })
        cur = merge(r, base)
      }
      return cur
    } finally { this.depth-- }
  }

  /**
   * @(Type), @(Type, 'separator'), or a transform @(Type->'%(Identity)...', 'separator'): every item of
   * that type, joined (one value). Items the world doesn't define are the project's or the SDK's: free.
   */
  items(inner, file, self) {
    const m = /^\s*([A-Za-z_][\w.-]*)\s*(?:->\s*(['"])(.*?)\2\s*)?(?:,\s*(['"])(.*?)\4\s*)?$/s.exec(inner)
    if (!m) return OPAQUE()
    const type = m[1].toLowerCase()
    const list = this.ctx.items?.get(type) ?? this.ctx.outer?.ctx.items?.get(type)
    if (!list || !list.length) return { values: [''], incomplete: true, opaque: false, free: [`@${type}`] }
    if (this.depth >= MAX_FUNCTION_DEPTH) return OPAQUE() // an item that includes itself (Include="@(Cmd)"), or a chain too deep
    this.depth++
    try {
      const res = { values: [], incomplete: false, opaque: false, free: [] }
      const parts = list.map(it => {
        if (m[3] === undefined) return this.expand(it.include, it.file, self)
        // A transform: each item's metadata put into the expression, then the expression expanded.
        const name = it.include.replace(/^.*[\\/]/, '')
        const text = m[3].replace(/%\(\s*([A-Za-z_][\w-]*)\s*\)/g, (_, k) => {
          const key = k.toLowerCase()
          if (key === 'identity' || key === 'fullpath') return it.include
          if (key === 'filename') return name.replace(/\.[^.]*$/, '')
          if (key === 'extension') return (/\.[^.]*$/.exec(name) ?? [''])[0]
          return it.meta.get(key)?.[0] ?? ''
        })
        return this.expand(text, it.file, self)
      })
      for (const p of parts) merge(res, p)
      // One value: every item's values, joined. Exact when each item has one value; otherwise it holds
      // every candidate (approx), never a product that would have to be cut short.
      if (parts.some(p => p.values.length > 1)) merge(res, { approx: true })
      res.values = [parts.map(p => unique(p.values).join(m[5] ?? ';')).join(m[5] ?? ';').slice(0, MAX_EXPANDED)]
      return res
    } finally { this.depth-- }
  }

  /** %(Type.Meta) or %(Meta): each item's value of that metadata (a task runs once per value). */
  metadata(inner, file, self) {
    const m = /^\s*(?:([A-Za-z_][\w.-]*?)\s*\.\s*)?([A-Za-z_][\w-]*)\s*$/.exec(inner)
    if (!m) return OPAQUE()
    const meta = m[2].toLowerCase()
    // Metadata MSBuild computes from the file an item names (FullPath, RecursiveDir, ...): not the repo's choice.
    if (WELL_KNOWN_METADATA.test(meta)) return { values: [''], incomplete: true, opaque: false, free: [`%${meta}`] }
    if (this.depth >= MAX_FUNCTION_DEPTH) return OPAQUE()
    const items = this.ctx.items ?? new Map()
    const types = m[1] ? [m[1].toLowerCase()] : [...items.keys()]
    const res = { values: [], incomplete: false, opaque: false, free: [] }
    let any = false
    this.depth++
    try {
      for (const ty of types) {
        for (const it of items.get(ty) ?? []) {
          const raws = meta === 'identity' ? [it.include] : it.meta.get(meta) ?? []
          for (const raw of raws) {
            any = true
            const r = this.expand(raw, it.file, self)
            merge(res, r)
            for (const v of r.values) { if (res.values.length >= MAX_CANDIDATES) { merge(res, OPAQUE()); break } res.values.push(v) }
          }
        }
      }
    } finally { this.depth-- }
    if (!any) return { values: [''], incomplete: true, opaque: false, free: [`%${m[1] ? `${m[1].toLowerCase()}.` : ''}${meta}`] }
    res.values = unique(res.values)
    return res
  }

  /** @returns {{values: string[], incomplete: boolean, opaque: boolean, free: string[]}} */
  expand(text, file, self = null) {
    if (this.spent > MAX_EXPANSION_CHARS) return OPAQUE()
    const t = String(text ?? '')
    const segs = []
    const res = { values: [], incomplete: false, opaque: false, free: [] }
    let i = 0
    // The next "$(", "@(" or "%(": each kind's position is cached and searched again only once passed, so
    // a long value is still read in one pass.
    const at = { $: -2, '@': -2, '%': -2 }
    const nextRef = from => {
      let best = -1
      for (const c of ['$', '@', '%']) {
        if (at[c] !== -1 && at[c] < from) at[c] = t.indexOf(`${c}(`, from)
        if (at[c] !== -1 && (best === -1 || at[c] < best)) best = at[c]
      }
      return best
    }
    for (;;) {
      const d = nextRef(i)
      segs.push([t.slice(i, d === -1 ? t.length : d)])
      if (d === -1) break
      const kind = t[d]
      if (kind === '$') {
        const m = /^\$\(\s*([A-Za-z_][A-Za-z0-9_-]{0,200})\s*\)/.exec(t.slice(d, d + 210))
        if (m) {
          const r = this.ref(m[1].toLowerCase(), file, self)
          merge(res, r)
          segs.push(r.values)
          i = d + m[0].length
          continue
        }
      }
      const j = closeParen(t, d + 1)
      if (j === -1) { merge(res, OPAQUE()); segs.push(['']); break }
      const inner = t.slice(d + 2, j)
      const r = kind === '$' ? (/^\s*Registry:/i.test(inner) ? OPAQUE() : this.func(inner, file, self))
        : kind === '@' ? this.items(inner, file, self) : this.metadata(inner, file, self)
      merge(res, r)
      segs.push(r.values)
      i = j + 1
      if (i >= t.length) break
    }
    let acc = ['']
    let capped = false
    for (const seg of segs) {
      const next = []
      for (const a of acc) {
        for (const v of seg) {
          if (next.length >= MAX_CANDIDATES) { capped = true; break }
          if (a.length + v.length > MAX_EXPANDED) { merge(res, OPAQUE()); next.push((a + v).slice(0, MAX_EXPANDED)); continue }
          next.push(a + v)
        }
      }
      acc = unique(next)
    }
    if (capped) {
      // More combinations than are kept: add one value with every piece in it (approx).
      merge(res, { approx: true })
      acc = acc.slice(0, MAX_CANDIDATES - 1).concat([segs.map(seg => unique(seg).join(' ')).join('').slice(0, MAX_EXPANDED)])
    }
    for (const v of acc) this.spent += v.length
    res.values = acc
    return res
  }

  /**
   * The simple $(Name) references in `text` that nothing defines: in MSBuild those are environment
   * variables (GITHUB_TOKEN, NUGET_API_KEY), which a feed URL can carry off (round 2, M2).
   */
  undefinedNames(text, file) {
    const out = []
    for (const m of String(text).matchAll(/\$\(\s*([A-Za-z_][A-Za-z0-9_-]{0,200})\s*\)/g)) {
      const n = m[1].toLowerCase()
      if (reserved(n, file, this.kind, false) !== undefined || this.defines(n) || n === 'solutiondir' || n === 'projectdir' || (this.kind === 'repo' && /^pkg[a-z0-9_]+$/.test(n))) continue
      out.push(m[1])
    }
    return out
  }
}

/** A literal "expander" for files NuGet reads without MSBuild (packages.config, global.json). */
const LITERAL = { expand: t => done([String(t ?? '')]) }

/**
 * Test and review helper: expand `value` with definitions given as {name: [values]}, and items as
 * {type: [include]}. explainExpansion also says why a result is incomplete (opaque, free names).
 */
export function explainExpansion(value, defsByName, itemsByType = {}) {
  const defs = new Map()
  for (const [k, vs] of Object.entries(defsByName)) defs.set(k.toLowerCase(), vs.map(text => ({ text, file: 'x.props' })))
  const items = new Map()
  for (const [k, vs] of Object.entries(itemsByType)) items.set(k.toLowerCase(), vs.map(include => ({ include, meta: new Map(), file: 'x.props' })))
  return new Expander(defs, 'repo', { items }).expand(value, 'x.props')
}
export function expandProperties(value, defsByName, itemsByType = {}) {
  const r = explainExpansion(value, defsByName, itemsByType)
  return { values: r.values, incomplete: r.incomplete }
}

// --- NuGet versions and ranges ---------------------------------------------------------------------

// NuGet's versions: up to four numbers (each a 32-bit int), a SemVer 2 pre-release label and build
// metadata. Every SemVer 2 label is accepted, however long, "--x" included (review finding M1).
const VERSION_RE = /^(\d{1,10})(?:\.(\d{1,10}))?(?:\.(\d{1,10}))?(?:\.(\d{1,10}))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/

/** Parse a NuGet version (up to four numbers, SemVer 2 pre-release and metadata). */
export function parseVersion(s) {
  const t = String(s ?? '').trim()
  if (t.length > 1024) return null
  const m = t.match(VERSION_RE)
  if (!m) return null
  const parts = [1, 2, 3, 4].map(i => Number(m[i] ?? 0))
  if (parts.some(p => p > 2147483647)) return null
  const pre = m[5] ?? null
  // NuGet's normalized form: three numbers, a fourth only when it isn't zero, no build metadata.
  const norm = `${parts[0]}.${parts[1]}.${parts[2]}${parts[3] ? `.${parts[3]}` : ''}${pre ? `-${pre}` : ''}`.toLowerCase()
  return { parts, pre, norm }
}

export function compareVersions(a, b) {
  for (let i = 0; i < 4; i++) if (a.parts[i] !== b.parts[i]) return a.parts[i] - b.parts[i]
  if (!a.pre || !b.pre) return a.pre ? -1 : b.pre ? 1 : 0
  const x = a.pre.split('.')
  const y = b.pre.split('.')
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === undefined) return -1
    if (y[i] === undefined) return 1
    const nx = /^\d+$/.test(x[i])
    const ny = /^\d+$/.test(y[i])
    if (nx && ny) {
      // Compared as numbers of any length: strip leading zeros, then the longer is bigger.
      const p = x[i].replace(/^0+(?=\d)/, '')
      const q = y[i].replace(/^0+(?=\d)/, '')
      if (p.length !== q.length) return p.length - q.length
      if (p !== q) return p < q ? -1 : 1
    } else if (nx !== ny) return nx ? -1 : 1
    else { const c = x[i].toLowerCase().localeCompare(y[i].toLowerCase()); if (c) return c }
  }
  return 0
}

/**
 * Parse a NuGet version range: "1.2.3" (at least 1.2.3), "[1.2.3]", "[1.0,2.0)", "(,2.0]", or a
 * floating version ("1.*", "1.2.3-*"). Returns null for anything else.
 */
export function parseRange(s) {
  const t = String(s ?? '').trim()
  if (t === '') return { kind: 'range', min: null, minInc: true, max: null, maxInc: true }
  if (t.includes('*')) return /^[0-9A-Za-z.*-]{1,100}$/.test(t) ? { kind: 'float', pattern: t } : null
  if (/^[[(]/.test(t)) {
    if (!/[\])]$/.test(t)) return null
    const inner = t.slice(1, -1)
    if (!inner.includes(',')) {
      const v = parseVersion(inner)
      return v && t[0] === '[' && t.at(-1) === ']' ? { kind: 'range', min: v, minInc: true, max: v, maxInc: true } : null
    }
    const [lo, hi, extra] = inner.split(',').map(x => x.trim())
    if (extra !== undefined) return null
    const min = lo ? parseVersion(lo) : null
    const max = hi ? parseVersion(hi) : null
    if ((lo && !min) || (hi && !max)) return null
    return { kind: 'range', min, minInc: t[0] === '[', max, maxInc: t.at(-1) === ']' }
  }
  const v = parseVersion(t)
  return v ? { kind: 'range', min: v, minInc: true, max: null, maxInc: true } : null
}

export function satisfies(v, r) {
  if (r.min) { const c = compareVersions(v, r.min); if (c < 0 || (c === 0 && !r.minInc)) return false }
  if (r.max) { const c = compareVersions(v, r.max); if (c > 0 || (c === 0 && !r.maxInc)) return false }
  return true
}

/** The version NuGet would pick from `available` (strings): lowest applicable, or highest for a float. */
export function pickVersion(available, r) {
  const vs = available.map(parseVersion).filter(Boolean).sort(compareVersions)
  if (r.kind === 'float') {
    const prefix = r.pattern.slice(0, r.pattern.indexOf('*')).toLowerCase()
    const allowPre = r.pattern.includes('-')
    const ok = vs.filter(v => v.norm.startsWith(prefix) && (allowPre || !v.pre))
    return ok.length ? ok[ok.length - 1] : null
  }
  const allowPre = Boolean(r.min?.pre || r.max?.pre)
  return vs.find(v => satisfies(v, r) && (allowPre || !v.pre)) ?? null
}

/** The version to try first without listing versions: the inclusive lower bound, when there is one. */
const directGuess = r => (r.kind === 'range' && r.min && r.minInc ? r.min : null)

// --- MSBuild files as data -------------------------------------------------------------------------

/**
 * A file's attribute values and text, for the whole-file download and LOLBin checks, without the names
 * <UsingTask TaskName="..."> gives tasks: Arcade's Microsoft.DotNet.Arcade.Sdk.DownloadFile is a task's name,
 * not a download (real-repo rescan of 1.1.0: aspnetcore). Downloads themselves are steps (taskSteps).
 */
function checkText(root) {
  let out = ''
  for (const e of descendants(root)) {
    for (const [k, vs] of e.attrs) if (!(k === 'taskname' && e.local === 'usingtask')) for (const v of vs) out += ` ${v}`
    if (e.text) out += ` ${e.text}`
  }
  return out
}

/** Parse one MSBuild file the way MSBuild reads it (../xml.js decodeMsbuild), and index the elements the checks look at. */
function makeDoc(rel, key, bytes) {
  const d = decodeMsbuild(bytes)
  const p = parseXml(d.text, { msbuild: true })
  const doc = { rel, key, text: d.text, root: p.root, error: p.error, flat: p.root ? checkText(p.root) : '' }
  const ix = { props: [], items: [], itemDefs: [], tasks: [], usingTasks: [], targets: [], imports: [], sdks: [], projects: [], importish: [] }
  for (const el of descendants(p.root)) {
    const parent = el.parent?.local
    if (parent === 'propertygroup') {
      ix.props.push(el)
      if (IMPORT_PROPERTY.test(el.local)) ix.importish.push(el)
    } else if (parent === 'itemgroup') ix.items.push(el)
    else if (parent === 'itemdefinitiongroup') ix.itemDefs.push(el)
    else if (parent === 'target') {
      if (!TARGET_CHILDREN.has(el.local)) {
        ix.tasks.push(el)
        if (el.local === 'msbuild') ix.importish.push(el)
      }
    } else if (el.local === 'project' && parent === '#document') ix.projects.push(el)
    else if (STRUCTURE.has(parent)) {
      if (el.local === 'usingtask') ix.usingTasks.push(el)
      else if (el.local === 'target') ix.targets.push(el)
      else if (el.local === 'import') { ix.imports.push(el); ix.importish.push(el) } else if (el.local === 'sdk') ix.sdks.push(el)
    }
  }
  doc.ix = ix
  return doc
}

/** Does a file reached only through a property's value look like an MSBuild file? (Anything else, MSBuild can't import.) */
const looksLikeProject = doc => doc.root?.local === 'project' || (Boolean(doc.error) && /<\s*Project[\s>/]/.test(doc.text.slice(0, 4096)))

/** An item's metadata: its attributes (other than the item operations) and its child elements. */
const ITEM_OPERATIONS = new Set(['include', 'exclude', 'remove', 'update', 'condition', 'keepmetadata', 'removemetadata', 'keepduplicates', 'matchonmetadata', 'matchonmetadataoptions', 'label'])
function itemMeta(el) {
  const meta = new Map()
  const add = (k, v) => { if (!meta.has(k)) meta.set(k, []); meta.get(k).push(v) }
  for (const [k, vs] of el.attrs) if (!ITEM_OPERATIONS.has(k)) for (const v of vs) add(k, v)
  for (const c of el.children) if (!c.children.length) add(c.local, c.text)
  return meta
}

/** Add a document's property definitions and items to its world. */
function indexDoc(world, doc) {
  const add = (map, k, d) => { if (!map.has(k)) map.set(k, []); map.get(k).push(d) }
  // A property whose value has child elements is MSBuild's inner XML; that is not worked out here.
  for (const el of doc.ix.props) add(world.defs, el.local, { text: el.children.length ? null : el.text, file: doc.rel })
  for (const el of doc.ix.items) for (const include of attrAll(el, 'include')) add(world.items, el.local, { include, meta: itemMeta(el), file: doc.rel })
}

/**
 * A world: the repo, or one package. find(rel) -> keys (a path, or a wildcard), read(key) -> {rel, buf}|{error},
 * readText(key), filesUnder(rel) -> keys, projectDirs() -> the folders of its projects.
 */
function makeWorld(opts) {
  const world = {
    docs: [], loaded: new Map(), defs: new Map(), items: new Map(), full: false, solutionDirs: [], freeUses: [],
    isProject: () => false, projectDirs: () => [], filesUnder: () => [], id: null, version: null, outer: null, ...opts,
  }
  world.newExpander = () => new Expander(world.defs, world.kind, {
    items: world.items, solutionDirs: world.solutionDirs, isProject: world.isProject, fileAbove: (name, start) => fileAbove(world, name, start), outer: world.outer,
  })
  return world
}

/**
 * Every place a path written in a world's file can lead. In the repo, $(MSBuildProjectDirectory) in a file
 * every project imports is each project's folder. In a package, ../<version>/... and ../../<id>/<version>/...
 * reach other packages in NuGet's package folder (round 2, C2).
 */
function resolveAll(world, value, fromRel) {
  const r = resolvePath(value, fromRel)
  if (!r) return []
  if (r.projdirs !== undefined) {
    const dirs = world.projectDirs()
    if (!dirs.length) return [{ project: true }]
    const out = []
    for (const d of dirs) { const x = resolvePath(`${ROOT}/${d}${r.projdirs.startsWith('/') ? '' : '/'}${r.projdirs}`, fromRel); if (x) out.push(x) }
    return out
  }
  if (r.outside && r.up && world.kind === 'package' && world.id) {
    const segs = r.rest.split('/').filter(Boolean)
    const same = (id, v) => id.toLowerCase() === world.id.toLowerCase() && (parseVersion(v)?.norm ?? String(v).toLowerCase()) === world.version
    if (r.up === 1 && segs.length >= 2) return [same(world.id, segs[0]) ? { rel: segs.slice(1).join('/') } : { pkg: { id: world.id, version: segs[0], rest: segs.slice(1).join('/') } }]
    if (r.up === 2 && segs.length >= 3) return [same(segs[0], segs[1]) ? { rel: segs.slice(2).join('/') } : { pkg: { id: segs[0], version: segs[1], rest: segs.slice(2).join('/') } }]
  }
  return [r]
}

/** $([MSBuild]::GetPathOfFileAbove(name, start)) from the files the world has. */
function fileAbove(world, name, start) {
  if (!name || /[\\/*?]/.test(name)) return null
  const out = []
  let incomplete = false
  for (const r of resolveAll(world, `${start}/.`, '')) {
    if (r.rel === undefined) {
      // A search that starts outside the repo looks only at the user's own folders; outside a package, at
      // other packages, which git-bouncer can't see from here.
      if (world.kind === 'package' || !(r.outside || r.user || r.sdk)) incomplete = true
      out.push('')
      continue
    }
    let dir = r.rel
    let found = null
    for (;;) {
      const cand = dir ? `${dir}/${name}` : name
      if (world.find(cand).length) { found = cand; break }
      if (!dir) break
      dir = dirOf(dir)
    }
    if (found) out.push(`${ROOT}/${found}`)
    else { if (world.kind === 'package') incomplete = true; out.push('') }
  }
  return { values: unique(out.length ? out : ['']), incomplete }
}

/**
 * Every path an <Import>, an import-path property (CustomAfterMicrosoftCommonTargets, ...), an <MSBuild>
 * task or a ProjectReference names, each resolved. A reference whose value can't be worked out at all
 * comes back once with res null, so it is never silently dropped (round 2, C3).
 */
function* importRefs(world, doc, ex) {
  const refs = []
  for (const el of doc.ix.importish) {
    const raws = el.local === 'import' && el.parent?.local !== 'propertygroup' ? attrAll(el, 'project') : el.parent?.local === 'target' ? attrAll(el, 'projects') : [el.text]
    const kind = el.local === 'import' && el.parent?.local !== 'propertygroup' ? 'import' : el.parent?.local === 'target' ? 'msbuild' : 'property'
    for (const raw of raws) refs.push([el, raw, kind])
  }
  if (world.kind === 'repo') for (const el of doc.ix.items) if (el.local === 'projectreference') for (const raw of attrAll(el, 'include')) refs.push([el, raw, 'project'])
  for (const [el, raw, kind] of refs) {
    const r = ex.expand(raw, doc.rel)
    const parts = unique(r.values.flatMap(v => v.split(';')).map(p => p.trim()).filter(Boolean))
    const opaque = Boolean(r.opaque || r.approx) // a path must be exact
    if (!parts.length) { if (r.incomplete) yield { el, raw, kind, res: null, incomplete: true, opaque, free: r.free }; continue }
    for (const p of parts) for (const res of resolveAll(world, p, doc.rel)) yield { el, raw, kind, res, incomplete: r.incomplete, opaque, free: r.free }
  }
}

/** Files named by any property's value (MSBuild may import them under any property name: round 2, H2). */
function* valueRefs(world, doc, ex) {
  for (const el of doc.ix.props) {
    if (el.children.length || !el.text.trim() || IMPORT_PROPERTY.test(el.local)) continue
    const machinery = MACHINERY_FOLDER.test(el.local)
    for (const v of ex.expand(el.text, doc.rel).values) {
      for (const part of v.split(';')) {
        const p = part.trim()
        if (!p || p.length > 4096) continue
        for (const res of resolveAll(world, p, doc.rel)) {
          if (res.rel === undefined) continue
          for (const key of world.find(res.rel)) yield key
          // A replaced extensions or compiler-targets folder: everything MSBuild imports from it is read.
          if (machinery) for (const key of world.filesUnder(res.rel)) yield key
        }
      }
    }
  }
}

/** "*" and "?" in one path segment. Greedy with one backtrack point: O(pattern x name), never exponential. */
function wildMatch(p, s) {
  let i = 0
  let j = 0
  let star = -1
  let mark = 0
  while (j < s.length) {
    if (i < p.length && (p[i] === '?' || p[i] === s[j])) { i++; j++ } else if (i < p.length && p[i] === '*') { star = i++; mark = j } else if (star !== -1) { i = star + 1; j = ++mark } else return false
  }
  while (i < p.length && p[i] === '*') i++
  return i === p.length
}

/**
 * A wildcard Import (Project="$(MSBuildThisFileDirectory)**\*.targets"), as a matcher on folded paths. Any
 * number of "**" segments, matched segment by segment (O(pattern x path)), never refused (round 2, C3).
 */
function globMatcher(rel) {
  const pat = foldPath(rel).split('/')
  return f => {
    const segs = f.split('/')
    let cur = new Array(segs.length + 1).fill(false)
    cur[0] = true
    for (const p of pat) {
      const next = new Array(segs.length + 1).fill(false)
      if (p === '**') { let any = false; for (let j = 0; j <= segs.length; j++) { any = any || cur[j]; next[j] = any } } else {
        for (let j = 0; j < segs.length; j++) if (cur[j] && wildMatch(p, segs[j])) next[j + 1] = true
      }
      cur = next
    }
    return cur[segs.length]
  }
}

/**
 * Read a world's files, following imports, project references and file-valued properties until nothing
 * new turns up. Each round reads the files the previous one found; when nothing is new, every file is
 * looked at again with all definitions known (a property defined late can change an earlier import), up
 * to MAX_IMPORT_PASSES times. Chains of any length are followed; only the document cap (a gap) stops it
 * (round 2, H5).
 */
function loadWorld(world, entries) {
  const status = key => world.loaded.get(key)
  /** @param {'import'|'value'} how  value: reached only through a property's value, read only if it looks like MSBuild. */
  const load = (key, how) => {
    const st = status(key)
    if (st === 'doc' || st === 'error' || (st === 'dropped' && how === 'value')) return null
    // A file reached only through a property's value is read only if it starts like XML: MSBuild can't
    // import anything else, and a 25 MiB tsc.js a property names is not a coverage gap.
    if (how === 'value' && world.peek && !/^\s*</.test(decodeMsbuild(world.peek(key)).text.replace(/^\uFEFF/, ''))) { world.loaded.set(key, 'dropped'); return null }
    if (world.docs.length >= world.maxDocs) {
      if (!world.full) world.gaps.push(`more than ${world.maxDocs} MSBuild files import each other; only the first ${world.maxDocs} were read`)
      world.full = true
      return null
    }
    const r = world.read(key)
    if (r.error) { world.loaded.set(key, 'error'); world.gaps.push(`${key} could not be read (${r.error})`); return null }
    const doc = makeDoc(r.rel, key, r.buf)
    if (how === 'value' && !looksLikeProject(doc)) { world.loaded.set(key, 'dropped'); return null }
    world.loaded.set(key, 'doc')
    if (doc.error) world.gaps.push(`${r.rel} is not valid XML (${doc.error}), so it was only partly checked`)
    world.docs.push(doc)
    indexDoc(world, doc)
    return doc
  }
  const wanted = (docs, ex) => {
    const out = new Map()
    for (const doc of docs) {
      for (const t of importRefs(world, doc, ex)) {
        if (t.res?.rel === undefined) continue
        for (const key of world.find(t.res.rel)) { const st = status(key); if (st !== 'doc' && st !== 'error') out.set(key, 'import') }
      }
      for (const key of valueRefs(world, doc, ex)) if (status(key) === undefined && !out.has(key)) out.set(key, 'value')
    }
    return [...out]
  }
  let pending = unique(entries).map(k => [k, 'import'])
  let passes = 0
  let ex = world.newExpander()
  for (;;) {
    const fresh = []
    for (const [key, how] of pending) { const d = load(key, how); if (d) fresh.push(d) }
    ex = world.newExpander()
    if (world.full) break
    pending = wanted(fresh, ex)
    if (!pending.length) {
      pending = wanted(world.docs, ex)
      if (!pending.length) break
      if (++passes > MAX_IMPORT_PASSES) { world.gaps.push('the build files keep importing more files as their properties are worked out; not all of them were read'); break }
    }
  }
  return ex
}

/** One build step: what runs, where, and how worrying it is. `unresolved`: what it runs or writes couldn't be worked out. */
function step(kind, doc, el, evidence, flags) {
  return { kind, doc, file: doc.rel, el, target: el?.parent?.local === 'target' ? el.parent : null, evidence: String(evidence).slice(0, 200),
    dangerous: false, binary: false, code: false, exe: false, unresolved: false, free: [], ...flags }
}

/**
 * Does any of these commands run a DLL or EXE committed to the repo? A program from a NuGet package (which
 * is inspected on its own), from the build output, or named by a property set outside the repo is not one
 * (xunit runs ILRepack's DLL from its package; real-repo rescan of 1.1.0).
 */
function runsCommittedProgram(world, commands, fromRel) {
  for (const c of commands) {
    for (const m of c.matchAll(/[^\s"'<>|&;,()=]+\.(dll|exe)(?![\w.])/gi)) {
      const tok = m[0].replace(/^[-/][A-Za-z]+:/, '') // -keyfile:x.dll, /out:x.exe
      if (/[$@%]\(/.test(tok) || /[*?]/.test(tok)) continue
      if (resolveAll(world, tok, fromRel).some(r => r.rel !== undefined && world.find(r.rel).length > 0)) return true
    }
  }
  return false
}

/** An Exec command or a build event: expanded, then checked for downloads, LOLBins and the programs it runs. */
function commandStep(world, kind, doc, el, raw, ex) {
  const r = ex.expand(raw, doc.rel)
  const all = [raw, ...r.values.map(unescapeMsbuild)]
  return step(kind, doc, el, kind === 'event' ? `<${el.name}>${raw.trim().slice(0, 160)}` : `<${el.name} Command="${raw.slice(0, 160)}"`, {
    dangerous: all.some(c => downloads(c) || MSBUILD_LOLBIN.test(c)),
    // A program or script, or a file next to the build file. A command that can't be worked out is a
    // coverage gap (`unresolved`), not a program: `echo Built $(TargetPath)` names no program of its own
    // (review round 3, false positives).
    binary: all.some(c => BINARY_REF.test(c) || c.includes(ROOT) || c.includes(PROJDIRS)),
    // In the repo: only a DLL/EXE committed to it (anything else: medium, or a gap when it can't be
    // worked out). In a package, `binary` is what counts.
    exe: world.kind === 'repo' ? runsCommittedProgram(world, all, doc.rel) : all.some(c => EXE_REF.test(c)),
    unresolved: r.opaque, free: r.free, texts: all,
  })
}

const climbs = v => /(^|[\\/])\.\.([\\/]|$)/.test(v)
/** A relative path to somewhere below the folder it's relative to: not rooted, no "..", not the folder itself. */
const belowHere = v => {
  const t = String(v).trim().replace(/\\/g, '/')
  if (!t || t.includes('\u0000') || /^([A-Za-z]:|\/|~|%|\$)/.test(t) || climbs(t)) return false
  return t.split('/').some(s => s && s !== '.')
}
// The files MSBuild imports from obj/ itself (Microsoft.Common.props/.targets: $(MSBuildProjectExtensionsPath)$(MSBuildProjectFile).*.props).
const OBJ_IMPORTED = /\.[^.\\/]*proj\.[^\\/]*\.(props|targets)$/i

/**
 * Where a write lands: 'sensitive' (something runs or reads it later), 'unresolved' (only MSBuild can tell),
 * or null (ordinary). The expanded values decide; the raw text only when nothing could be worked out.
 *  - The build output ($(OutDir), $(TargetDir), $(PublishDir), $(IntermediateOutputPath), or a property that
 *    expands to one) is ordinary whatever the file is called, unless the path climbs out of it with "..".
 *    A repo or package that redefines one of those is checked at the value it gives (the values are a union).
 *  - obj/ itself is sensitive only for the <project>.*.props/.targets files MSBuild imports from it.
 *  - A path that starts with a property nothing defines is in a folder the SDK or the environment chooses:
 *    only its name can make it sensitive (ImportAfter, Directory.Build.*, ...).
 *  - A relative path is relative to the project being built (MSBuild runs tasks in the project's folder;
 *    only <Import> is relative to the file it's written in): for a package, the project that uses it.
 * (Real-repo rescan of 1.1.0: Microsoft.Data.SqlClient.SNI and EmptyFiles copy into the output.)
 */
function writeVerdict(world, raw, r, ex, fromRel) {
  if (r.opaque || r.approx) return SENSITIVE_DEST.test(raw) ? 'sensitive' : 'unresolved'
  // The first thing the destination is built from: past a transform's @(Items->' and any quote.
  const lead = /^\s*(?:@\(\s*[\w.-]+\s*->\s*)?['"]?\s*\$\(\s*([A-Za-z_][\w-]*)\s*\)/.exec(raw)
  const leadFree = lead !== null && ex.undefinedNames(`$(${lead[1]})`, fromRel).length > 0
  // Led by a build-output folder ($(OutDir), $(PublishDir), ...) that every definition keeps in the build
  // output: the SDK's folder, or a relative folder below the project (<OutputPath>bin\</OutputPath>). A file
  // written there is below the project, where Directory.Build.* and the other files MSBuild finds by walking up
  // from a project's folder aren't imported from (real-repo rescan of 1.1.0: aspnetcore's Helix.targets copies
  // Directory.Build.props into $(PublishDir)). A folder the repo or a package points elsewhere is checked at
  // the value it gives.
  let own = false
  const leadOut = lead !== null && DEFAULTED_WHEN_EMPTY.has(lead[1].toLowerCase()) &&
    ex.expand(`$(${lead[1]})`, fromRel).values.map(unescapeMsbuild).every(x => x.startsWith(OUTDIR) || x.startsWith(OBJDIR) || belowHere(x))
  let unresolved = false
  for (const v of r.values.map(unescapeMsbuild).flatMap(x => x.split(';')).map(x => x.trim()).filter(Boolean)) {
    if (leadOut && !v.startsWith('\u0000') && belowHere(v)) continue // in a relative output folder below the project
    if (v.startsWith(OUTDIR) || v.startsWith(OBJDIR)) {
      if (climbs(v)) { if (SENSITIVE_DEST.test(v) || OBJ_IMPORTED.test(v) || walkUpName(v)) return 'sensitive'; unresolved = true; continue }
      if (v.startsWith(OBJDIR) && OBJ_IMPORTED.test(v)) return 'sensitive'
      continue
    }
    // In a folder the SDK or the environment chooses: only the name can tell, and for a name MSBuild finds by
    // walking up, where that folder is can't be worked out (a coverage gap).
    if (leadFree && !v.startsWith('\u0000')) { if (SENSITIVE_DEST.test(v)) return 'sensitive'; if (walkUpName(v)) unresolved = true; continue }
    const rooted = v.startsWith('\u0000') || /^([A-Za-z]:|[\\/]|~|[a-z][a-z0-9+.-]*:\/\/)/i.test(v)
    const w = sensitiveWrite(world, rooted ? v : `${world.kind === 'repo' ? PROJDIRS : PROJDIR}/${v}`, fromRel)
    if (w === true) return 'sensitive'
    if (w === 'own') own = true
    if (w === 'unresolved') unresolved = true
  }
  return own ? 'own' : unresolved ? 'unresolved' : null
}

/** Is a file written here run (or read as configuration) by a later build, an IDE or the shell? */
function sensitiveWrite(world, value, fromRel) {
  if (SENSITIVE_DEST.test(value)) return true
  if (walkUpName(value)) { const w = walkUpVerdict(world, value, fromRel); if (w === 'sensitive') return true; if (w === 'unresolved') return 'unresolved' }
  // Into a folder global.json's sdk.paths points the dotnet command at: SDK code every later command runs.
  const sdkPaths = world.sdkPaths ?? []
  if (sdkPaths.length) {
    const flat = value.replace(/\\/g, '/').toLowerCase()
    if (sdkPaths.some(s => s.abs && (flat === s.abs || flat.startsWith(`${s.abs}/`)))) { world.sdkPathWritten = true; return true }
    for (const r of resolveAll(world, value, fromRel)) {
      if (r.rel === undefined) continue
      const f = foldPath(r.rel)
      // The repo root itself as an SDK folder: what the dotnet host reads from it (sdk/, host/, shared/, ...).
      const inSdk = s => s.folder !== undefined && (s.folder === ''
        ? /^(sdk|sdk-manifests|host|shared|packs|templates)(\/|$)|^dotnet(\.exe)?$/.test(f)
        : f === s.folder || f.startsWith(`${s.folder}/`))
      if (sdkPaths.some(inSdk)) { world.sdkPathWritten = true; return true }
    }
  }
  // In the repo, at the root or next to a solution: the files MSBuild imports there by name when a
  // solution is built (Directory.Solution.props/.targets, before./after.<name>.sln.targets; Directory.Build.*
  // and the .rsp files are in SENSITIVE_DEST). Any other .props there runs only if the repo's own build
  // imports it, so it's ordinary (review round 3: a generated BuildInfo.props). In a package, its own build
  // folders, which NuGet imports into every build that uses it.
  let own = false
  for (const r of resolveAll(world, value, fromRel)) {
    // Out of a package's own folder: another package (or another version of it) in NuGet's package cache.
    if (world.kind === 'package' && (r.pkg || r.pkgVar || r.outside)) return true
    if (r.rel === undefined) continue
    // Inside this same package (its own folder, after ".." is resolved): its own build folders, which it
    // ships anyway. Reported by reputation, like its other build steps (real-repo rescan of 1.1.0:
    // Microsoft.WindowsAppSDK XmlPokes its own build .props). Another package's folder is PKGROOT/PKGVAR above.
    if (world.kind === 'package') { if (BUILD_FOLDERS.has(foldPath(r.rel).split('/')[0])) own = true; continue }
  }
  return own ? 'own' : false
}

const walkUpName = v => WALK_UP_NAME.test(path.posix.basename(foldPath(String(v).replace(/\\/g, '/').replace(/["'\s;]+$/, ''))))

/**
 * A file named like Directory.Build.props written at `value`: 'sensitive' when its folder is the same as or
 * above a project or solution folder in the repo (those projects pick it up), or outside the repo (anything
 * may sit below it); null when it is inside the repo with no project or solution at or below it (artifacts/,
 * bin/, obj/, publish/), or in the SDK's output folders; 'unresolved' when git-bouncer can't tell.
 */
function walkUpVerdict(world, value, fromRel) {
  const rs = resolveAll(world, value, fromRel)
  if (!rs.length) return 'unresolved'
  const folders = world.kind === 'repo' ? unique([...world.projectDirs(), ...world.solutionDirs]).map(foldPath) : []
  let unresolved = false
  for (const r of rs) {
    if (r.rel !== undefined) {
      if (world.kind !== 'repo') continue // in a package's own folder (its build folders are judged on their own)
      const dir = foldPath(dirOf(r.rel))
      if (dir === '' || folders.some(p => p === dir || p.startsWith(`${dir}/`))) return 'sensitive'
      continue
    }
    if (r.build) continue // the SDK's output folders, below the project
    if (r.project || r.outside || r.user || r.sdk || r.remote || r.pkg || r.pkgVar) return 'sensitive' // the project a package is used by, or outside the repo
    unresolved = true
  }
  return unresolved ? 'unresolved' : null
}

function taskSteps(world, doc, el, ex, out) {
  const t = el.local
  if (t === 'exec') for (const c of attrAll(el, 'command')) out.steps.push(commandStep(world, 'exec', doc, el, c, ex))
  if (t === 'downloadfile' || /download/.test(t)) {
    // MSBuild's DownloadFile, or a custom task named like one (Arcade's Microsoft.DotNet.Arcade.Sdk.DownloadFile).
    // A download on its own is a build step (MSBUILD-DOWNLOAD in the repo); one of a program, or one a later
    // step runs, imports or loads (linkDownloads), is a FAIL (real-repo rescan of 1.1.0).
    const src = ['sourceurl', 'uris', 'uri', 'url', 'address'].flatMap(a => attrAll(el, a)).join(' ')
    const dests = []
    for (const a of ['destinationfolder', 'destinationpath', 'destinationfile', 'destination', 'outputpath', 'outputfile']) {
      for (const raw of attrAll(el, a)) for (const v of ex.expand(raw, doc.rel).values) dests.push({ attr: a, value: unescapeMsbuild(v) })
    }
    const names = ['destinationfilename', 'filename'].flatMap(a => attrAll(el, a)).flatMap(raw => ex.expand(raw, doc.rel).values.map(unescapeMsbuild))
    const urlName = (/[^/?#\s]+(?=[?#]|$)/.exec(src.split(/\s+/).find(u => /^https?:\/\//i.test(u)) ?? '') ?? [''])[0]
    const outputs = el.children.filter(c => c.local === 'output').flatMap(c => [...attrAll(c, 'itemname'), ...attrAll(c, 'propertyname')])
    out.steps.push(step('download', doc, el, `<${el.name} ${src ? `SourceUrl="${src.slice(0, 120)}"` : ''}`.trim(), {
      dangerous: world.kind === 'package' && urlToProgram(src), code: true, download: { dests, names: names.length ? names : urlName ? [urlName] : [], outputs } }))
  }
  const dests = WRITE_DESTINATIONS.get(t)
  if (dests) {
    let unresolved = null
    let hit = null
    let own = null
    const free = []
    for (const d of dests.flatMap(a => attrAll(el, a))) {
      const r = ex.expand(d, doc.rel)
      const v = writeVerdict(world, d, r, ex, doc.rel)
      if (v === 'sensitive') { hit = d; break }
      if (v === 'own') own ??= d
      if (v === 'unresolved') unresolved ??= d
      for (const n of r.free) free.push(n)
    }
    if (hit !== null) out.steps.push(step('write', doc, el, `<${el.name} ${hit.slice(0, 160)}`, { dangerous: true, code: true }))
    // A package rewriting its own build files: judged by its reputation (reportPackage).
    else if (own !== null) out.steps.push(step('write', doc, el, `<${el.name} ${own.slice(0, 160)}`, { code: true, ownWrite: true, unresolved: unresolved !== null }))
    // Where it writes can't be worked out: it could be any of the places above (round 2, H8).
    else if (unresolved !== null) out.steps.push(step('write', doc, el, `<${el.name} ${unresolved.slice(0, 160)}`, { code: true, unresolved: true }))
    else if (free.length) world.freeUses.push({ names: unique(free), where: `${doc.rel}: <${el.name}>`, file: doc.rel })
  }
  if (t === 'xsltransformation' && /^\s*true\s*$/i.test(attr(el, 'usetrustedsettings') ?? '')) {
    out.steps.push(step('xsl', doc, el, `<${el.name} UseTrustedSettings="true"`, { code: true })) // trusted XSLT runs the stylesheet's scripts
  }
  for (const a of ['toolpath', 'toolexe']) {
    for (const v of attrAll(el, a)) {
      if (!v.trim()) continue
      const r = ex.expand(v, doc.rel)
      out.steps.push(step('tool', doc, el, `<${el.name} ${a}="${v.slice(0, 160)}"`, { binary: true, exe: true, value: v, unresolved: Boolean(r.opaque || r.approx), free: r.free }))
    }
  }
}

/** C#'s \uXXXX and \UXXXXXXXX escapes and @verbatim identifiers, undone so the code reads as the compiler reads it (round 2, M1). */
const unescapeCsharp = s => s.replace(/\\u([0-9A-Fa-f]{4})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
  .replace(/\\U([0-9A-Fa-f]{8})/g, (_, h) => { const cp = Number.parseInt(h, 16); return cp <= 0x10ffff ? String.fromCodePoint(cp) : '' })
  .replace(/@(?=[A-Za-z_])/g, '')

function usingTaskStep(world, doc, el, ex, out) {
  const factory = attrAll(el, 'taskfactory').join(' ')
  const file = attr(el, 'assemblyfile') ?? ''
  const name = attr(el, 'assemblyname') ?? ''
  const evidence = `<UsingTask TaskName="${attr(el, 'taskname') ?? ''}"${factory ? ` TaskFactory="${factory}"` : ''}${file ? ` AssemblyFile="${file}"` : ''}`
  if (/codetaskfactory/i.test(factory)) {
    // An inline task: C# (or VB) that MSBuild compiles and runs. Its code may also be in a file (<Code Source="...">).
    let code = innerText(el)
    let unread = false
    for (const c of descendants(el)) {
      if (c.local !== 'code') continue
      for (const src of attrAll(c, 'source')) {
        let got = false
        for (const v of ex.expand(src, doc.rel).values) {
          for (const res of resolveAll(world, v, doc.rel)) {
            for (const key of res.rel === undefined ? [] : world.find(res.rel)) {
              const t = world.readText(key)
              if (t !== null) { code += `\n${t}`; got = true }
            }
          }
        }
        if (!got) unread = true
      }
    }
    if (unread) world.gaps.push(`${doc.rel}: an inline task's code is in a file git-bouncer could not read`)
    out.steps.push(step('inline', doc, el, evidence, { code: true, dangerous: INLINE_DANGER.test(code) || INLINE_DANGER.test(unescapeCsharp(code)) }))
    return
  }
  if (!file && !name) return
  // Re-declaring one of MSBuild's own tasks from MSBuild's own folder runs nothing new. A DLL of the
  // same name shipped next to the build file does.
  const fx = file !== '' ? ex.expand(file, doc.rel) : { values: [], incomplete: false, opaque: false, free: [] }
  const shipped = fx.values.some(v => !v.startsWith(SDKDIR))
  // In the repo, a task DLL counts as a program to report high only when it is committed (otherwise it is
  // built from the repo's own source, or comes from a package that is inspected on its own).
  const committed = world.kind === 'repo' ? fx.values.some(v => resolveAll(world, v, doc.rel).some(x => x.rel !== undefined && world.find(x.rel).length > 0)) : shipped
  if ((MSBUILD_TASK_ASSEMBLY.test(file) && !shipped) || (!file && /^Microsoft\.Build\.Tasks(\.|,|$)/i.test(name))) return
  // A task DLL the package ships (or the repo commits) is a program like any other (round 2, H9).
  out.steps.push(step('task', doc, el, evidence, { code: true, binary: shipped, exe: committed, value: file || undefined, unresolved: Boolean(fx.opaque || fx.approx), free: fx.free }))
}

/** packages/<id>.<version>/<rest>: NuGet's packages.config folder ($(SolutionDir)packages), where restore puts each package (round 2, C3, M3). */
export function packagesFolderPath(rel) {
  const segs = rel.split('/')
  for (let i = 0; i + 1 < segs.length; i++) {
    if (foldPath(segs[i]) !== 'packages') continue
    const idv = splitIdVersion(segs[i + 1])
    if (idv) return { ...idv, folder: segs.slice(0, i + 2).join('/'), rest: segs.slice(i + 2).join('/') }
  }
  return null
}
/** "Acme.Helpers.1.0.0" -> {id: "Acme.Helpers", version: "1.0.0"}: the first split whose right side is a version. */
function splitIdVersion(name) {
  for (let k = name.indexOf('.'); k > 0; k = name.indexOf('.', k + 1)) {
    const id = name.slice(0, k)
    const v = parseVersion(name.slice(k + 1))
    if (v && NUGET_ID.test(id)) return { id, version: v.norm }
  }
  return null
}

/**
 * Everything in a world's files that runs during restore, build or a design-time build.
 * @returns {{steps: object[], analyzers: object[], restoreHooks: {doc: object, names: string[]}[], restoreProps: object[], pkgImports: object[]}}
 */
function analyzeWorld(world, ex) {
  const out = { steps: [], analyzers: [], restoreHooks: [], restoreProps: [], pkgImports: [] }
  const initial = new Set()
  for (const doc of world.docs) {
    for (const p of doc.ix.projects) for (const v of attrAll(p, 'initialtargets')) for (const s of v.split(';')) if (s.trim()) initial.add(s.trim().toLowerCase())
  }
  const gap = msg => world.gaps.push(msg)
  for (const doc of world.docs) {
    const start = out.steps.length
    const ix = doc.ix
    if (doc.error && /<\s*(Exec|UsingTask|DownloadFile|MSBuild|Import|WriteLinesToFile|XslTransformation|XmlPoke|Copy)\b|(Pre|Post)BuildEvent|Tool(Path|Exe)\b/i.test(doc.text)) {
      // Not valid XML, so MSBuild should refuse to load it; but if git-bouncer's reading is wrong, the
      // file could still run. Count it as a step that runs something, judged on its raw text.
      out.steps.push(step('unparsed', doc, null, `${doc.rel}: ${doc.error}`, {
        dangerous: MSBUILD_LOLBIN.test(doc.text) || downloads(doc.text), binary: true, code: true, exe: EXE_REF.test(doc.text) }))
    }
    for (const el of ix.props) {
      const v = el.text.trim()
      if (!v && !el.children.length) continue
      const value = el.children.length ? innerText(el) : el.text
      if (BUILD_EVENTS.has(el.local)) out.steps.push(commandStep(world, 'event', doc, el, value, ex))
      else if (TOOL_PROPERTY.test(el.local)) {
        const r = ex.expand(el.text, doc.rel)
        out.steps.push(step('tool', doc, el, `<${el.name}>${v.slice(0, 160)}`, { binary: true, exe: true, value: el.text, unresolved: Boolean(r.opaque || r.approx), free: r.free }))
      } else if (TASK_ASSEMBLY_PROPERTY.test(el.local)) {
        const r = ex.expand(el.text, doc.rel)
        const shipped = r.values.some(x => x && !x.startsWith(SDKDIR))
        out.steps.push(step('taskasm', doc, el, `<${el.name}>${v.slice(0, 160)}`, { code: true, binary: shipped, exe: shipped, value: el.text, unresolved: Boolean(r.opaque || r.approx), free: r.free }))
      } else if (RESTORE_PROPERTY.has(el.local)) out.restoreProps.push({ doc, el })
      // Replacing MSBuild's own folders or targets files (round 2, H2): the files it points at are read
      // (loadWorld), and the replacement itself is reported.
      if (MACHINERY_PROPERTY.test(el.local) && el.parent?.parent?.local !== 'target') {
        const r = ex.expand(value, doc.rel)
        if (r.values.some(x => x.trim() && !x.startsWith(SDKDIR))) out.steps.push(step('override', doc, el, `<${el.name}>${v.slice(0, 160)}`, { code: true, value, unresolved: Boolean(r.opaque || r.approx), free: r.free }))
      }
    }
    for (const el of ix.items) if (el.local === 'analyzer') for (const inc of attrAll(el, 'include')) out.analyzers.push({ doc, el, include: inc })
    for (const el of [...ix.itemDefs, ...ix.items]) {
      if (!ITEM_EVENTS.has(el.local)) continue
      for (const cmd of itemMeta(el).get('command') ?? []) if (cmd.trim()) out.steps.push(commandStep(world, 'event', doc, el, cmd, ex))
    }
    for (const el of ix.tasks) taskSteps(world, doc, el, ex, out)
    for (const el of ix.usingTasks) usingTaskStep(world, doc, el, ex, out)
    for (const t of importRefs(world, doc, ex)) {
      const r = t.res
      // Names nothing here defines: the SDK's, the IDE's or the environment's, unless another package sets
      // them (checked once every package is read).
      if (t.free.length && !t.opaque) world.freeUses.push({ names: t.free, where: `${doc.rel}: <${t.el.name}>`, file: doc.rel })
      const shown = t.kind === 'property' ? `<${t.el.name}>${t.raw.trim().slice(0, 160)}` : `<${t.el.name} ${t.kind === 'msbuild' ? 'Projects' : t.kind === 'project' ? 'Include' : 'Project'}="${t.raw.slice(0, 160)}"`
      const where = `${doc.rel}: ${shown}`
      if (!r) {
        if (!t.opaque) continue // only names set outside the repo and its packages, and empty here: nothing is imported
        gap(`${where} names a file git-bouncer could not work out`)
        if (world.kind === 'package') out.steps.push(step('import', doc, t.el, shown, { code: true, unresolved: true }))
        continue
      }
      if (r.remote) { out.steps.push(step('remote-import', doc, t.el, shown, { dangerous: true, binary: true, code: true })); continue }
      if (r.pkg || r.pkgVar) { out.pkgImports.push({ doc, ...r }); continue }
      if (r.sdk || r.user) continue // MSBuild's and the SDK's own files, or the user's
      if (t.kind === 'msbuild') {
        // <MSBuild Projects="..."> runs another project's targets. Inside the world it was followed like
        // an import; the project itself, or the user's own project references, are ordinary.
        const self = /\$\(\s*MSBuild(Project|ThisFile)(FullPath|File)\s*\)|@\(\s*_?\w*ProjectReference\w*\s*\)/i.test(t.raw) || r.project || r.outside
        if (!self && (r.rel === undefined || !world.find(r.rel).length)) out.steps.push(step('msbuild', doc, t.el, shown, { unresolved: t.opaque }))
        if (t.opaque && !self) gap(`${where} runs a project git-bouncer could not work out`)
        continue
      }
      if (r.rel !== undefined && world.find(r.rel).length) { if (t.opaque) gap(`${where} depends on something git-bouncer could not work out; only the files it could name were read`); continue }
      if (r.rel !== undefined && world.kind === 'repo') {
        // A file packages.config restore puts in the solution's packages folder: read from the package.
        const pf = packagesFolderPath(r.rel)
        if (pf) { out.pkgImports.push({ doc, pkg: { id: pf.id, version: pf.version, rest: pf.rest } }); continue }
      }
      if (r.rel !== undefined && !t.opaque) continue // a file that isn't there: nothing is imported
      if (r.rel === undefined && r.outside && !t.opaque && (world.kind === 'repo' || t.free.length)) continue // outside the repo, or where a name set outside both points: the user's own files
      // Built at run time from something git-bouncer can't see, from the build output, from the project that
      // uses the package, or from outside the package: it could be anything (round 2, C2, C3).
      gap(`${where} imports a file git-bouncer could not find or work out`)
      if (world.kind === 'package' || r.build || r.project) out.steps.push(step('import', doc, t.el, shown, { code: true, unresolved: true }))
    }
    // The whole file's text, as 1.0's checks read it: a LOLBin anywhere, or a download next to a command.
    const own = out.steps.slice(start)
    if (own.length && doc.root) {
      const lol = MSBUILD_LOLBIN.test(doc.flat)
      const fetches = downloads(doc.flat)
      for (const s of own) if (lol || (fetches && ['exec', 'event', 'download'].includes(s.kind))) s.dangerous = true
    }
    for (const s of own) {
      if (s.unresolved && s.kind !== 'import' && s.kind !== 'msbuild') gap(`${doc.rel}: ${s.evidence.slice(0, 100)} uses a command, path or task git-bouncer could not work out`)
      else if (s.free.length) world.freeUses.push({ names: s.free, where: `${doc.rel}: ${s.evidence.slice(0, 100)}`, file: doc.rel })
    }
    const names = []
    for (const t of ix.targets) {
      const name = attr(t, 'name') ?? ''
      const hooked = RESTORE_TARGETS.test(attr(t, 'beforetargets') ?? '') || RESTORE_TARGETS.test(attr(t, 'aftertargets') ?? '') ||
        initial.has(name.toLowerCase()) || RESTORE_TARGETS.test(name) // a target that replaces one of restore's own runs in its place
      if (hooked && own.some(s => s.target === t)) names.push(name || '(unnamed target)')
    }
    if (names.length) out.restoreHooks.push({ doc, names })
  }
  linkDownloads(out.steps, ex)
  return out
}

/**
 * Download, then run: a step that runs, imports or loads what a download step fetched (its destination
 * file, the folder it downloads into plus the file name, or the item/property its <Output> names) makes both
 * dangerous. A download on its own is only a build step (real-repo rescan of 1.1.0).
 */
function linkDownloads(steps, ex) {
  const dls = steps.filter(s => s.kind === 'download' && s.download)
  if (!dls.length) return
  const norm = v => String(v).replace(/\\/g, '/').replace(/\/{2,}/g, '/').toLowerCase()
  const specific = v => v.replace(/\u0000[a-z:]+\/?/g, '').replace(/[/.]/g, '').length >= 3 // more than a bare marker or "."
  const tokens = new Map() // token -> the download step
  for (const s of dls) {
    const { dests, names, outputs } = s.download
    for (const d of dests) {
      const v = norm(d.value).replace(/\/+$/, '')
      if (!v) continue
      const folder = d.attr === 'destinationfolder' || d.attr === 'outputpath'
      if (folder) for (const n of names) if (n.trim()) tokens.set(`${v}/${norm(n.trim())}`, s)
      if (!folder || !names.length) if (specific(v)) tokens.set(v, s)
    }
    for (const o of outputs) if (/^[A-Za-z_][\w.-]*$/.test(o)) for (const t of [`@(${o}`, `$(${o})`, `%(${o}.`]) tokens.set(norm(t), s)
  }
  if (!tokens.size) return
  for (const s of steps) {
    if (s.kind === 'download' || !['exec', 'event', 'tool', 'taskasm', 'task', 'import', 'msbuild', 'unparsed'].includes(s.kind)) continue
    const raws = [...(s.texts ?? []), s.evidence, ...(s.value === undefined ? [] : [s.value])]
    const texts = raws.flatMap(t => [t, ...ex.expand(String(t), s.file).values.map(unescapeMsbuild)]).map(norm)
    for (const [tok, dl] of tokens) {
      if (texts.some(t => t.includes(tok))) { s.dangerous = true; dl.dangerous = true; break }
    }
  }
}

// --- reading the repo ------------------------------------------------------------------------------

function readBytes(abs, max = MAX_FILE_BYTES) {
  let fd
  try {
    fd = openSync(abs, 'r')
    const st = fstatSync(fd)
    if (!st.isFile()) return { error: 'not a file' }
    if (st.size > max) return { error: 'too large' }
    return { buf: readFileSync(fd) }
  } catch (e) {
    return { error: e && e.code ? e.code : 'unreadable' }
  } finally { if (fd !== undefined) closeSync(fd) }
}

/** The first bytes of a file (for telling an MSBuild file from anything else before reading it all). */
function peekFile(abs, n = 4096) {
  let fd
  try {
    fd = openSync(abs, 'r')
    const b = Buffer.alloc(n)
    const got = readSync(fd, b, 0, n, 0)
    return b.subarray(0, got)
  } catch { return Buffer.alloc(0) } finally { if (fd !== undefined) closeSync(fd) }
}

/** Every file in the repo (outside .git), breadth-first, under an entry budget. */
async function walk(root, maxEntries, gaps) {
  const files = []
  let level = ['']
  let entries = 0
  while (level.length) {
    const next = []
    for (const rel of level) {
      let list
      try { list = await readdir(path.join(root, rel), { withFileTypes: true }) } catch {
        gaps.push(`the folder ${rel || '.'} could not be listed`)
        continue
      }
      for (const e of list) {
        if (++entries > maxEntries) { gaps.push(`the repository has more than ${maxEntries} files and folders, so not every .NET file was found`); return files }
        const r = rel ? `${rel}/${e.name}` : e.name
        if (e.isDirectory()) { if (!(rel === '' && e.name === '.git')) next.push(r) } else if (e.isFile()) files.push(r)
      }
    }
    level = next
  }
  return files
}

const isNugetOrgSource = u => { try { const x = new URL(u); return x.protocol === 'https:' && NUGET_HOSTS.test(x.hostname) } catch { return false } }

/**
 * JSON with every member kept: objects are {pairs: [[key, value], ...]}, so a duplicate key can't hide a
 * value. The .NET host's JSON reader takes the first of two duplicate keys and JavaScript's JSON.parse
 * the last (review finding M2); git-bouncer checks both.
 */
export function parseJsonAll(text) {
  const s = stripJsonc(String(text))
  let i = 0
  const fail = () => { throw new SyntaxError(`invalid JSON at ${i}`) }
  const ws = () => { while (i < s.length && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r')) i++ }
  const str = () => {
    if (s[i] !== '"') fail()
    let j = i + 1
    while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1
    if (j >= s.length) fail()
    const v = JSON.parse(s.slice(i, j + 1))
    i = j + 1
    return v
  }
  const value = depth => {
    if (depth > 64) fail()
    ws()
    const c = s[i]
    if (c === '{' || c === '[') {
      const obj = c === '{'
      const close = obj ? '}' : ']'
      const out = obj ? { pairs: [] } : []
      i++
      ws()
      if (s[i] === close) { i++; return out }
      for (;;) {
        ws()
        if (obj) {
          const k = str()
          ws()
          if (s[i++] !== ':') fail()
          out.pairs.push([k, value(depth + 1)])
        } else out.push(value(depth + 1))
        ws()
        if (s[i] === ',') {
          i++
          ws()
          if (s[i] === close) { i++; return out } // a trailing comma
          continue
        }
        if (s[i] === close) { i++; return out }
        fail()
      }
    }
    if (c === '"') return str()
    const m = /^(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(s.slice(i, i + 400))
    if (!m) fail()
    i += m[0].length
    return m[1] === 'true' ? true : m[1] === 'false' ? false : m[1] === 'null' ? null : Number(m[1])
  }
  const v = value(0)
  ws()
  if (i !== s.length) fail()
  return v
}

/** Every value of `key` in a parseJsonAll object (case-insensitive: stricter than any one reader). */
const members = (obj, key) => (obj && Array.isArray(obj.pairs) ? obj.pairs.filter(([k]) => k.toLowerCase() === key).map(([, v]) => v) : [])

/** Directory.Build.rsp: -p:/-property:/-restoreProperty: values, loggers (DLLs MSBuild loads), and @includes. */
function parseRsp(text) {
  const props = []
  const loggers = []
  const includes = []
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*#/.test(line)) continue
    for (const m of line.matchAll(/(?:[^\s"]+|"[^"]*")+/g)) {
      const tok = m[0].replace(/"/g, '')
      if (tok.startsWith('@')) { includes.push(tok.slice(1)); continue }
      const sw = tok.match(/^(?:--|-|\/)([A-Za-z]+):(.*)$/s)
      if (!sw) continue
      const name = sw[1].toLowerCase()
      if (['p', 'property', 'rp', 'restoreproperty'].includes(name)) {
        for (const kv of sw[2].split(/[;,]/)) {
          const eq = kv.indexOf('=')
          if (eq > 0) props.push([kv.slice(0, eq).trim().toLowerCase(), kv.slice(eq + 1)])
        }
      } else if (['l', 'logger', 'dl', 'distributedlogger'].includes(name)) loggers.push(sw[2])
    }
  }
  return { props, loggers, includes }
}

/**
 * The project paths a solution lists, whatever their extension: .sln Project(...) lines (solution
 * folders excepted), .slnx <Project Path>, .slnf (a solution filter: a JSON list of paths relative to the
 * solution it names). Visual Studio, Rider and `dotnet build` load every one (round 2, H1).
 */
function solutionProjects(rel, text, gaps) {
  const ext = path.posix.extname(foldPath(rel))
  const out = []
  if (ext === '.sln') {
    for (const m of text.matchAll(/^[ \t]*Project\(\s*"\{([0-9A-Fa-f-]{36})\}"\s*\)\s*=\s*"[^"\n]*"\s*,\s*"([^"\n]+)"/gm)) {
      if (m[1].toLowerCase() !== SOLUTION_FOLDER_GUID) out.push(m[2])
    }
  } else if (ext === '.slnx') {
    const p = parseXml(text, { msbuild: true })
    if (p.error) gaps.push(`${rel} is not valid XML (${p.error}), so it was only partly checked`)
    for (const el of descendants(p.root)) if (el.local === 'project') for (const v of attrAll(el, 'path')) out.push(v)
  } else {
    let g
    try { g = parseJsonAll(text) } catch { gaps.push(`${rel} is not valid JSON`); return out }
    for (const sol of members(g, 'solution')) {
      // Paths in a filter are relative to the solution it filters.
      const base = members(sol, 'path').find(v => typeof v === 'string') ?? ''
      const dir = path.posix.dirname(base.replace(/\\/g, '/'))
      for (const list of members(sol, 'projects')) for (const v of Array.isArray(list) ? list : []) if (typeof v === 'string') out.push(dir && dir !== '.' ? `${dir}/${v}` : v)
    }
  }
  return out
}

// --- talking to nuget.org --------------------------------------------------------------------------

/** https, on nuget.org or one of its subdomains, nothing else. Applied to every request and every redirect. */
export function isNugetOrgUrl(u) {
  try {
    const x = new URL(u)
    return x.protocol === 'https:' && !x.username && !x.password && !x.port && (x.hostname === 'nuget.org' || x.hostname.endsWith('.nuget.org'))
  } catch { return false }
}

function feedClient(fetchImpl, limits, deadline) {
  let total = 0
  async function body(res, max) {
    const len = Number(res.headers?.get?.('content-length'))
    if (Number.isFinite(len) && len > max) { await res.body?.cancel?.().catch(() => {}); throw new FeedError(`larger than ${size(max)}`) }
    if (!res.body || typeof res.body.getReader !== 'function') {
      const b = Buffer.from(await res.arrayBuffer())
      if (b.length > max) throw new FeedError(`larger than ${size(max)}`)
      return b
    }
    const reader = res.body.getReader()
    const chunks = []
    let n = 0
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      n += value.length
      if (n > max) { await reader.cancel().catch(() => {}); throw new FeedError(`larger than ${size(max)}`) }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength))
    }
    return Buffer.concat(chunks)
  }
  return async function get(url, max) {
    // Redirects are followed by hand, so every hop is checked against nuget.org before it is requested.
    let u = url
    let res
    for (let hop = 0; ; hop++) {
      if (!isNugetOrgUrl(u)) throw new FeedError(hop ? 'nuget.org redirected outside nuget.org' : 'refused a URL outside nuget.org')
      if (hop > MAX_REDIRECTS) throw new FeedError('too many redirects')
      if (Date.now() > deadline) throw new FeedError('the time limit for package downloads was reached')
      try {
        res = await fetchImpl(u, { redirect: 'manual', signal: AbortSignal.timeout(limits.requestTimeoutMs), headers: { 'user-agent': 'git-bouncer-sandbox' } })
      } catch (e) { throw new FeedError(`request failed (${String(e && (e.cause?.code || e.name) || e).slice(0, 40)})`) }
      if (res.url && !isNugetOrgUrl(res.url)) { await res.body?.cancel?.().catch(() => {}); throw new FeedError('nuget.org redirected outside nuget.org') }
      if (![301, 302, 303, 307, 308].includes(res.status)) break
      const loc = res.headers?.get?.('location')
      await res.body?.cancel?.().catch(() => {})
      if (!loc) throw new FeedError(`HTTP ${res.status} without a location`)
      try { u = new URL(loc, u).href } catch { throw new FeedError('nuget.org sent a redirect that is not a URL') }
    }
    if (res.status === 404) { await res.body?.cancel?.().catch(() => {}); return null }
    if (res.status !== 200) { await res.body?.cancel?.().catch(() => {}); throw new FeedError(`HTTP ${res.status}`) }
    const b = await body(res, max)
    total += b.length
    if (total > limits.maxTotalBytes) throw new FeedError(`downloads passed ${size(limits.maxTotalBytes)} in total`)
    return b
  }
}

/** Run `fn` over `items` with at most `n` running at once. */
async function pool(items, n, fn) {
  let i = 0
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; await fn(items[k]) }
  }))
}

// --- repo-level findings ---------------------------------------------------------------------------

/** MSBuild behavior in the repo's own files. content.js's MSBUILD-EXEC covers <Exec>/<UsingTask> in the files it reads as MSBuild. */
function repoFindings(world, a, findings) {
  const byDoc = new Map()
  for (const s of a.steps) { if (!byDoc.has(s.doc)) byDoc.set(s.doc, []); byDoc.get(s.doc).push(s) }
  const committed = (value, doc) => value !== undefined && world.ex.expand(value, doc.rel).values
    .some(v => resolveAll(world, v, doc.rel).some(r => r.rel !== undefined && world.find(r.rel).length > 0))
  for (const [doc, steps] of byDoc) {
    const rel = doc.rel
    const of = k => steps.filter(s => s.kind === k)
    const severe = list => list.some(s => s.dangerous || s.exe)
    // A download a later step runs, imports or loads (linkDownloads) is high wherever that step is.
    const usedDownloads = of('download').filter(s => s.dangerous)
    if (of('download').length && (!of('exec').length || usedDownloads.length)) {
      findings.add({ id: 'MSBUILD-DOWNLOAD', severity: usedDownloads.length || urlToProgram(doc.flat) || /\b(curl|wget|iwr|Invoke-WebRequest|DownloadString)\b/i.test(doc.flat) ? 'high' : 'medium', file: rel,
        evidence: (usedDownloads[0] ?? of('download')[0]).evidence,
        title: usedDownloads.length ? 'Build file downloads a file and then runs, imports or loads it' : 'Build file downloads a file during the build',
        detail: 'MSBuild\'s DownloadFile task (or a task like it) fetches something from the internet whenever this project builds, including the design-time builds Visual Studio, Rider and C# Dev Kit run when the project is opened.' })
    }
    for (const s of of('inline')) {
      if (!s.dangerous) continue
      findings.add({ id: 'MSBUILD-INLINE-CODE', severity: 'high', file: rel, evidence: s.evidence,
        title: 'Build file compiles and runs C# code that starts programs, downloads or loads code',
        detail: 'An inline MSBuild task (RoslynCodeTaskFactory/CodeTaskFactory) is C# code that MSBuild compiles and runs during the build. This one starts processes, uses the network, decodes data, or loads code through reflection.' })
    }
    for (const s of of('xsl')) {
      findings.add({ id: 'MSBUILD-INLINE-CODE', severity: 'medium', file: rel, evidence: s.evidence,
        title: 'Build file runs an XSLT stylesheet with scripts allowed',
        detail: 'XslTransformation with UseTrustedSettings="true" runs the script blocks inside the stylesheet, which is code like any other, during the build.' })
    }
    const events = of('event')
    if (events.length) {
      findings.add({ id: 'MSBUILD-BUILD-EVENT', severity: severe(events) ? 'high' : 'medium', file: rel, evidence: events[0].evidence,
        title: severe(events) ? 'A pre/post-build event downloads, launches or runs a program' : 'A pre/post-build event runs commands on every build',
        detail: 'MSBuild runs the PreBuildEvent and PostBuildEvent properties as shell commands on every `dotnet build` and Visual Studio build. In 2021, fake research projects sent to security researchers ran a DLL this way.' })
    }
    const tools = of('tool')
    if (tools.length) {
      const inRepo = tools.some(s => committed(s.value, doc))
      findings.add({ id: 'MSBUILD-TOOL-OVERRIDE', severity: inRepo ? 'high' : 'medium', file: rel, evidence: tools[0].evidence,
        title: inRepo ? 'The build replaces a compiler or build tool with a program committed to the repo' : 'The build replaces a compiler or build tool with another program',
        detail: 'Properties and task parameters like CscToolPath, CscToolExe or ToolPath choose the program MSBuild runs instead of the C# compiler or another tool, on every build and in the IDE\'s design-time builds.' })
    }
    const overrides = of('override')
    if (overrides.length) {
      findings.add({ id: 'MSBUILD-TOOL-OVERRIDE', severity: 'medium', file: rel, evidence: overrides[0].evidence,
        title: 'The build replaces part of MSBuild\'s own build logic',
        detail: 'Properties like MSBuildExtensionsPath, CSharpCoreTargetsPath, LanguageTargets or NuGetRestoreTargets point MSBuild at other files than its own for the steps every build runs (compiling, restoring, the ImportBefore/ImportAfter folders). git-bouncer read the files they point at; check why the repo needs this.' })
    }
    const taskAsm = of('taskasm')
    if (taskAsm.length) {
      const inRepo = taskAsm.some(s => committed(s.value, doc))
      findings.add({ id: 'MSBUILD-TASK-ASSEMBLY', severity: inRepo ? 'high' : 'medium', file: rel, evidence: taskAsm[0].evidence,
        title: inRepo ? 'The build loads custom build tasks from a DLL committed to the repo' : 'The build loads custom build tasks from a DLL named by a property',
        detail: 'A property like this names the DLL a <UsingTask> loads into MSBuild. Its tasks are compiled code that runs on every build and in the IDE\'s design-time builds, and you can\'t read a DLL.' })
    }
    for (const s of of('write')) {
      findings.add({ id: 'MSBUILD-WRITE-PERSIST', severity: s.unresolved ? 'medium' : 'high', file: rel, evidence: s.evidence,
        title: s.unresolved ? 'Build file writes files to a place git-bouncer could not work out' : 'Build file writes a file that later builds or tools will run',
        detail: s.unresolved
          ? 'Where this build step writes is computed in a way git-bouncer can\'t follow without running MSBuild. It could be one of the places MSBuild, the IDE or the shell read later (ImportAfter, Directory.Build.*, NuGet.Config, a shell profile).'
          : 'This build step writes into a folder MSBuild imports automatically (ImportAfter, the user-wide MSBuild folder), a Directory.Build.* or .user file, a response file, NuGet.Config, or git, editor or shell configuration, so what it writes runs again later, in other projects too.' })
    }
    for (const s of of('remote-import')) {
      findings.add({ id: 'MSBUILD-REMOTE-IMPORT', severity: 'high', file: rel, evidence: s.evidence,
        title: 'Build file imports MSBuild code from a network share or URL',
        detail: 'On Windows, MSBuild opens UNC and WebDAV paths (\\\\server\\share\\x.targets) like local files, so this build runs code from another machine that this check can\'t see. Opening the share can also send your Windows credentials (an NTLM hash) to that server.' })
    }
    // Files content.js doesn't read as MSBuild (a .cfg or .tasks file pulled in by an Import, a project a
    // solution lists under any name) get MSBUILD-EXEC here.
    const run = steps.filter(s => ['exec', 'task', 'inline', 'unparsed', 'msbuild'].includes(s.kind))
    const committedTasks = run.filter(s => s.kind === 'task' && s.binary && committed(s.value, doc))
    if (coversMsbuild(path.posix.basename(foldPath(rel)), doc.text)) {
      // content.js judged this file on its raw text. When decoding references (-&#101;nc) or expanding
      // properties ($(T) is a committed DLL) shows a download, a LOLBin or a program, say so (review M3).
      const execs = run.filter(s => s.kind === 'exec' && (s.dangerous || s.exe))
      if ((execs.length || committedTasks.length) && msbuildExecSeverity(doc.text, { rel, committed: p => world.find(p).length > 0 }).severity !== 'high') {
        findings.add({ id: 'MSBUILD-EXEC', severity: 'high', file: rel, evidence: (execs[0] ?? committedTasks[0]).evidence,
          title: execs.length ? 'Build file runs a program, a download or a LOLBin once its properties and escapes are worked out' : 'Build file loads custom build tasks from a DLL committed to the repo',
          detail: 'Read as MSBuild reads it (character references decoded, $(Properties) expanded), this build file downloads, uses encoded PowerShell or a LOLBin, runs a DLL/EXE, or loads a task DLL committed to the repo, on every `dotnet build` and in the design-time builds an IDE runs when the project is opened.' })
      }
    } else if (run.length) {
      findings.add({ id: 'MSBUILD-EXEC', severity: severe(run) || committedTasks.length ? 'high' : 'medium', file: rel, evidence: run[0].evidence,
        title: 'A file the build reads runs commands or loads custom tasks',
        detail: 'This file doesn\'t look like a build file, but MSBuild reads it (an <Import>, a property such as CustomAfterMicrosoftCommonTargets, a solution or ProjectReference entry, or an <MSBuild> task), so it runs its targets on `dotnet build` and in the design-time builds an IDE runs when the project is opened.' })
    }
  }
  for (const { doc, names } of a.restoreHooks) {
    const steps = byDoc.get(doc) ?? []
    findings.add({ id: 'MSBUILD-RESTORE-HOOK', severity: steps.some(s => s.dangerous || s.exe) ? 'high' : 'medium', file: doc.rel, evidence: names.slice(0, 4).join(', '),
      title: 'Build file runs commands during restore or on every MSBuild run',
      detail: 'These targets are hooked into `dotnet restore` (or listed as InitialTargets, or replace one of restore\'s own targets), so they run before you build anything, and in the design-time builds an IDE runs when you open the project. People expect restore to only download packages.' })
  }
  for (const { doc, include } of a.analyzers) {
    const inRepo = committed(include, doc)
    findings.add({ id: 'MSBUILD-ANALYZER', severity: inRepo ? 'high' : 'medium', file: doc.rel, evidence: include.slice(0, 200),
      title: inRepo ? 'The project loads a DLL committed to the repo into the compiler and the IDE' : 'The project loads an analyzer DLL into the compiler and the IDE',
      detail: 'Analyzers are compiled code that the C# compiler runs on every build, and that Visual Studio, Rider and C# Dev Kit run as soon as the project is opened. A DLL committed to the repo can do anything, and you can\'t read it.' })
  }
  // A ProjectReference that is a source generator or analyzer: OutputItemType as an attribute, a child
  // element, or an ItemDefinitionGroup default (round 2, M4).
  const defaultAnalyzer = world.docs.some(d => d.ix.itemDefs.some(el => el.local === 'projectreference' && itemMeta(el).get('outputitemtype')?.some(v => /\banalyzer\b/i.test(v))))
  for (const doc of world.docs) {
    for (const el of doc.ix.items) {
      if (el.local !== 'projectreference') continue
      const types = itemMeta(el).get('outputitemtype')
      if (!(types ? types.some(v => /\banalyzer\b/i.test(v)) : defaultAnalyzer)) continue
      findings.add({ id: 'MSBUILD-ANALYZER', severity: 'medium', file: doc.rel, evidence: String(attr(el, 'include') ?? '').slice(0, 200),
        title: 'The project builds a source generator or analyzer from this repo and runs it inside the compiler',
        detail: 'A ProjectReference with OutputItemType="Analyzer" compiles code from the repo and loads it into the C# compiler and the IDE. Read that project before building or opening this one.' })
    }
  }
}

const NUGET_SOURCE_DETAIL = 'Packages from another feed (or a folder) skip nuget.org\'s malware removal and its repository signatures, and a feed with a higher version of a public package name can win ("dependency confusion"). Over http, anyone on the network path can swap packages. git-bouncer only inspected nuget.org\'s copies.'
const REPO_PACKAGES_DETAIL = 'NuGet uses whatever it finds in its package folders without downloading or verifying it again. A repo that ships that folder can hand you any package contents it likes, build targets included, under a trusted package name.'

/** XmlConvert's encoding of names that aren't valid XML (a space is _x0020_). */
const decodeXmlName = s => s.replace(/_x([0-9A-Fa-f]{4})_/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))

const hostOf = u => { try { return new URL(u.replace(/%[^%]*%|\$\([^)]*\)/g, 'x')).host } catch { return 'another server' } }
function envInUrl(findings, file, evidence, name, url) {
  findings.add({ id: 'NUGET-ENV-EXFIL', severity: 'high', file, evidence: evidence.slice(0, 200),
    title: `A package feed URL would carry your ${name} to ${hostOf(url)}`,
    detail: 'NuGet and MSBuild fill in %VARIABLES% and $(VARIABLES) from your environment. A feed URL built from one sends its value (GITHUB_TOKEN, NUGET_API_KEY, ...) to that server with every `dotnet restore`.' })
}

/** Feeds, credentials and package folders in one NuGet config file. Returns the feeds that aren't nuget.org. */
function nugetConfigFindings(rel, root, findings, dirs) {
  const other = []
  const bad = []
  const sources = new Map()
  const all = [...descendants(root)]
  const adds = section => all.filter(e => e.local === section).flatMap(s => s.children.filter(c => c.local === 'add'))
  for (const el of adds('packagesources')) {
    const key = attr(el, 'key') ?? ''
    for (const value of attrAll(el, 'value')) {
      sources.set(key.toLowerCase(), value)
      if (isNugetOrgSource(value)) continue
      other.push(value.slice(0, 80))
      bad.push([/^http:\/\//i.test(value) ? 'high' : 'medium', `${key}: ${value}`])
      // NuGet fills in %VARIABLES% in a feed's URL too: the token goes to that server in every request (round 2, M2).
      const env = value.match(/%([A-Za-z_][A-Za-z0-9_]{0,100})%/)
      if (env) envInUrl(findings, rel, `${key}: ${value}`, env[1], value)
    }
  }
  if (bad.length) {
    findings.add({ id: 'NUGET-SOURCE', severity: bad.some(([s]) => s === 'high') ? 'high' : 'medium', file: rel, evidence: bad.map(([, e]) => e).slice(0, 4).join('; ').slice(0, 240),
      title: bad.some(([s]) => s === 'high') ? 'NuGet is pointed at a package feed over plain http' : 'NuGet is pointed at package feeds other than nuget.org',
      detail: `NuGet reads nuget.config files from the project folder and every folder above it, so this applies to \`dotnet restore\` here. ${NUGET_SOURCE_DETAIL}` })
  }
  for (const section of all.filter(e => e.local === 'packagesourcecredentials')) {
    for (const src of section.children) {
      const url = sources.get(decodeXmlName(src.name).toLowerCase())
      for (const el of src.children.filter(c => c.local === 'add')) {
        const k = String(attr(el, 'key') ?? '').toLowerCase()
        for (const v of attrAll(el, 'value')) {
          const env = v.match(/%([A-Za-z_][A-Za-z0-9_]{0,100})%/)
          if (env && !(url && isNugetOrgSource(url))) {
            findings.add({ id: 'NUGET-ENV-EXFIL', severity: 'high', file: rel, evidence: `${src.name} ${k}=%${env[1]}%`.slice(0, 200),
              title: `nuget.config would send your ${env[1]} to ${url ? (() => { try { return new URL(url).host } catch { return 'another feed' } })() : 'a feed it names'}`,
              detail: 'NuGet fills in %VARIABLES% from your environment. A repo that points a credential at its own feed collects tokens (GITHUB_TOKEN, NUGET_API_KEY, ...) from everyone who runs `dotnet restore`.' })
          } else if (/password/.test(k) && v && !env) {
            findings.add({ id: 'NUGET-TOKEN', severity: 'medium', file: rel, evidence: `${src.name} ${k}`,
              title: 'A NuGet feed password is committed to the repo',
              detail: 'Someone leaked a credential here. Not an attack on you, but a sign of poor hygiene, and possibly a stolen credential.' })
          }
        }
      }
    }
  }
  const folders = [...adds('config').filter(el => /^(globalpackagesfolder|repositorypath)$/i.test(attr(el, 'key') ?? '')), ...adds('fallbackpackagefolders')]
  for (const el of folders) {
    for (const v of attrAll(el, 'value')) {
      const r = resolvePath(v, rel)
      if (r?.rel === undefined) continue
      const seeded = dirs.has(foldPath(r.rel))
      findings.add({ id: 'NUGET-REPO-PACKAGES', severity: seeded ? 'high' : 'medium', file: rel, evidence: `${attr(el, 'key') ?? 'fallback folder'}: ${v}`.slice(0, 200),
        title: seeded ? 'NuGet would use packages already committed to the repo' : 'NuGet keeps its packages in a folder inside the repo', detail: REPO_PACKAGES_DETAIL })
    }
  }
  for (const el of adds('config')) {
    if (!/^https?_proxy$/i.test(attr(el, 'key') ?? '')) continue
    findings.add({ id: 'NUGET-SOURCE', severity: 'medium', file: rel, evidence: `${attr(el, 'key')}: ${String(attr(el, 'value') ?? '').slice(0, 120)}`,
      title: 'nuget.config routes NuGet traffic through a proxy', detail: 'Every package download would go through this server.' })
  }
  return other
}

/**
 * The Restore* properties that do nuget.config's job from inside the build (review finding C4):
 * RestoreSources/RestoreAdditionalProjectSources (feeds), RestorePackagesPath and the fallback folders
 * (package folders), RestoreConfigFile (a config file under any name), RestoreRootConfigDirectory.
 * Returns the extra feeds, and the config files to read like nuget.config.
 */
function restorePropertyFindings(world, props, findings, dirs, gaps) {
  const otherFeeds = []
  const configs = []
  for (const { doc, el } of props) {
    const r = world.ex.expand(el.text, doc.rel)
    if (r.incomplete) gaps.push(`${doc.rel}: ${el.name} depends on something git-bouncer could not work out`)
    const items = unique(r.values.map(unescapeMsbuild).flatMap(v => v.split(';')).map(s => s.trim()).filter(Boolean))
    // A feed URL built from $(NAME)s nothing defines (environment variables, in MSBuild) or %NAME%s (round 2, M2).
    if (SOURCE_PROPERTY.has(el.local)) {
      const raws = el.text.split(';').map(x => x.trim()).filter(x => /^[a-z][a-z0-9+.-]*:\/\//i.test(x) && !isNugetOrgSource(x))
      for (const raw of raws) {
        const env = world.ex.undefinedNames(raw, doc.rel)[0] ?? raw.match(/%([A-Za-z_][A-Za-z0-9_]{0,100})%/)?.[1]
        if (env) envInUrl(findings, doc.rel, `${el.name}: ${raw}`, env, raw)
      }
    }
    for (const item of items) {
      const shown = item.replace(/\u0000root\/?/g, '').replace(/\u0000[a-z]+:?\/?/g, '$(...)/')
      if (SOURCE_PROPERTY.has(el.local) && /^[a-z][a-z0-9+.-]*:\/\//i.test(item)) {
        if (isNugetOrgSource(item)) continue
        otherFeeds.push(item.slice(0, 80))
        findings.add({ id: 'NUGET-SOURCE', severity: /^http:\/\//i.test(item) ? 'high' : 'medium', file: doc.rel, evidence: `${el.name}: ${shown}`.slice(0, 240),
          title: /^http:\/\//i.test(item) ? 'An MSBuild property points NuGet at a package feed over plain http' : 'An MSBuild property points NuGet at a package feed other than nuget.org',
          detail: `${el.name} adds package feeds to \`dotnet restore\` from inside the build, the way nuget.config does. ${NUGET_SOURCE_DETAIL}` })
        continue
      }
      // RestoreSolutionDirectory: packages.config packages go to <it>/packages.
      const res = resolvePath(el.local === 'restoresolutiondirectory' ? `${item.replace(/[\\/]+$/, '')}/packages` : item, doc.rel)
      if (el.local === 'restoreconfigfile') {
        const keys = res?.rel === undefined ? [] : world.find(res.rel)
        if (keys.length) for (const k of keys) configs.push(k)
        else gaps.push(`${doc.rel}: ${el.name} points NuGet at ${shown.slice(0, 80)}, which git-bouncer could not read`)
        continue
      }
      if (el.local === 'restorerootconfigdirectory') {
        if (res?.rel === undefined) gaps.push(`${doc.rel}: ${el.name} makes NuGet read its configuration from ${shown.slice(0, 80)}, outside the repo`)
        continue
      }
      if (res?.rel !== undefined) {
        const seeded = dirs.has(foldPath(res.rel))
        findings.add({ id: 'NUGET-REPO-PACKAGES', severity: seeded ? 'high' : 'medium', file: doc.rel, evidence: `${el.name}: ${shown}`.slice(0, 200),
          title: seeded ? 'NuGet would use packages already committed to the repo' : 'NuGet keeps its packages in a folder inside the repo', detail: `${el.name} sets this from inside the build. ${REPO_PACKAGES_DETAIL}` })
        if (SOURCE_PROPERTY.has(el.local)) otherFeeds.push(shown.slice(0, 80))
      } else if (SOURCE_PROPERTY.has(el.local)) {
        otherFeeds.push(shown.slice(0, 80))
        findings.add({ id: 'NUGET-SOURCE', severity: 'medium', file: doc.rel, evidence: `${el.name}: ${shown}`.slice(0, 240),
          title: 'An MSBuild property points NuGet at a package folder outside the repo', detail: `${el.name} adds package sources to \`dotnet restore\`. ${NUGET_SOURCE_DETAIL}` })
      }
    }
  }
  return { otherFeeds, configs }
}

// --- package inspection ----------------------------------------------------------------------------

// Folders NuGet imports build files from. buildCrossTargeting is buildMultiTargeting's old name, still honored.
const BUILD_FOLDERS = new Set(['build', 'buildtransitive', 'buildmultitargeting', 'buildcrosstargeting', 'sdk'])

/**
 * A zip entry's name the way NuGet sees it: %XX unescaped, backslashes as slashes, "." and ".."
 * resolved (review finding: "%62uild/x.targets" and "lib/../build/x.targets" are build files).
 * Compared through foldPath, so "buıld" and "targetſ" (which .NET's case-insensitive compare treats as
 * "build" and "targets") match too.
 */
export function entryName(name) {
  let s = String(name).replace(/\\/g, '/')
  if (s.includes('%')) {
    try { s = decodeURIComponent(s) } catch { s = s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16))) }
    s = s.replace(/\\/g, '/')
  }
  const out = []
  for (const seg of s.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') out.pop()
    else out.push(seg)
  }
  return out.join('/')
}

/**
 * A package path as a lookup key: folded like the file system folds names, and with trailing dots and
 * spaces dropped from each folder and file name, as Windows drops them when NuGet extracts the package
 * ("tools./x.targets" is tools\\x.targets on disk: round 2, M5).
 */
const pkgKey = p => foldPath(p).split('/').map(seg => seg.replace(/[. ]+$/, '') || seg).join('/')

/**
 * Read one .nupkg as data: its dependencies, everything its build files run (following their imports to
 * any file in the package), its install scripts and its analyzers.
 * @param {{extra?: string[], budget?: {left: number}, extrasOnly?: boolean, outer?: Expander}} [opts] extra:
 *   paths in the package that the repo or another package imports directly ($(NuGetPackageRoot)id/version/path);
 *   budget: text left to read across all packages; extrasOnly: read only those (a second look at a package
 *   already inspected); outer: the repo's definitions, which the package's build files see too.
 * @returns {{steps, scripts, analyzers, iocFindings, deps, gaps, pkgImports: {id, version, rest}[],
 *   defines: string[], freeUses: {names: string[], where: string}[]}|{error: string}}
 */
export function inspectPackage(buf, id, version, ioc, { extra = [], budget = null, extrasOnly = false, outer = null } = {}) {
  const scripts = []
  const analyzers = []
  const iocFindings = []
  const gaps = []
  const textHits = (text, name) => {
    for (const hit of matchIocStrings(text, ioc)) {
      iocFindings.push({ id: 'IOC-MATCH', severity: 'critical', evidence: `${id} ${version}: ${name}: ${hit.kind}: ${hit.needle}`.slice(0, 240),
        title: `NuGet package ${id} contains a known ${hit.campaign} indicator (${hit.kind})`, detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${hit.source}` })
    }
  }
  try {
    const z = openZip(buf, { maxEntryBytes: MAX_PACKAGE_TEXT, maxTotalBytes: PACKAGE_TEXT_BUDGET })
    const byFold = new Map() // lookup key -> keys
    const byKey = new Map() // key -> {entry, norm}
    let nuspec = null
    const entries = []
    for (const e of z.entries) {
      // Every reading of the name (UTF-8, CP437: round 2, H7) is registered, and classified.
      const norms = unique((e.names ?? [e.name]).map(entryName))
      let key = norms[0]
      for (let n = 2; byKey.has(key); n++) key = `${norms[0]}#${n}` // two entries with one name: both are read
      byKey.set(key, { entry: e, norm: norms[0] })
      let build = false
      let script = false
      for (const norm of norms) {
        const fold = pkgKey(norm)
        if (!byFold.has(fold)) byFold.set(fold, [])
        if (!byFold.get(fold).includes(key)) byFold.get(fold).push(key)
        const parts = fold.split('/')
        const fileName = parts.at(-1)
        const c = ioc.files.get(fileName)
        if (c) {
          iocFindings.push({ id: 'IOC-MATCH', severity: 'critical', evidence: `${id} ${version}: ${norm}`.slice(0, 240),
            title: `NuGet package ${id} contains a file named in ${c.campaign} reporting`, detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
        }
        if (parts.length === 1 && fileName.endsWith('.nuspec')) nuspec ??= e
        if (parts[0] === 'analyzers' && fileName.endsWith('.dll') && !analyzers.includes(norm)) analyzers.push(norm)
        if (BUILD_FOLDERS.has(parts[0]) && /\.(props|targets)$/.test(fileName)) build = true
        else if (parts[0] === 'tools' && /^(init|install|uninstall)\.ps1$/.test(fileName)) script = true
      }
      if (build) entries.push(key)
      if (script && !extrasOnly) {
        // PowerShell reads a script without a byte-order mark as UTF-8 (7) or as the ANSI code page (5.1): both readings are checked.
        const b = z.read(e)
        const text = decodeMsbuild(b).text
        if (budget) budget.left -= text.length
        textHits(text, norms[0])
        const hit = text.match(PS_DANGER) ?? b.toString('latin1').match(PS_DANGER)
        scripts.push({ file: norms[0], dangerous: Boolean(hit), evidence: hit ? hit[0] : '' })
      }
    }
    if (nuspec === null) return { error: 'the package has no .nuspec' }
    const spec = parseXml(decodeXml(z.read(nuspec)).text)
    if (spec.error) return { error: `its .nuspec is not valid XML (${spec.error})` }
    const deps = []
    for (const el of descendants(spec.root)) {
      if (el.local !== 'dependency') continue
      // NuGet reads the exact-case id and version attributes. Two spellings of one (ID= and id=) are both
      // followed, and reported: a package has no reason to write them twice (round 2, H4).
      const ids = attrAll(el, 'id')
      const versions = attrAll(el, 'version')
      if (ids.length > 1 || versions.length > 1) gaps.push(`its .nuspec has a dependency with the same attribute written twice in different case (${ids.concat(versions).join(', ').slice(0, 80)})`)
      for (const depId of ids) if (NUGET_ID.test(depId)) for (const v of versions.length ? versions : ['']) deps.push([depId, v])
    }
    const extraKeys = []
    for (const p of extra) for (const k of byFold.get(pkgKey(entryName(p))) ?? []) extraKeys.push(k)

    const world = makeWorld({
      kind: 'package', gaps, maxDocs: MAX_PACKAGE_DOCS, id, version: parseVersion(version)?.norm ?? String(version).toLowerCase(), outer,
      find: rel => {
        if (/[*?]/.test(rel)) { const m = globMatcher(rel); return [...byFold.keys()].filter(m).flatMap(f => byFold.get(f)) }
        return byFold.get(pkgKey(rel)) ?? []
      },
      filesUnder: rel => { const pre = `${pkgKey(rel)}/`; return [...byFold.keys()].filter(f => f.startsWith(pre)).flatMap(f => byFold.get(f)) },
      read: key => {
        const hit = byKey.get(key)
        if (!hit) return { error: 'not in the package' }
        if (budget && budget.left <= 0) return { error: 'the inspection budget for all packages was used up' }
        let b
        try { b = z.read(hit.entry) } catch (e) { if (e instanceof ZipError) return { error: e.message }; throw e }
        if (budget) budget.left -= b.length
        return { rel: hit.norm, buf: b }
      },
      peek: key => { const hit = byKey.get(key); return hit ? z.peek(hit.entry, 4096) : Buffer.alloc(0) },
      readText: key => { const r = world.read(key); return r.buf ? decodeMsbuild(r.buf).text : null },
    })
    world.ex = loadWorld(world, unique(extrasOnly ? extraKeys : entries.concat(extraKeys)))
    for (const doc of world.docs) textHits(doc.text, doc.rel)
    const a = analyzeWorld(world, world.ex)
    for (const x of a.analyzers) analyzers.push(`${x.doc.rel}: ${x.include}`)
    // Files this package imports from other packages (or other versions of itself) in NuGet's package folder.
    const pkgImports = []
    for (const imp of a.pkgImports) {
      if (imp.pkg && NUGET_ID.test(imp.pkg.id) && parseVersion(imp.pkg.version)) pkgImports.push({ id: imp.pkg.id, version: parseVersion(imp.pkg.version).norm, rest: imp.pkg.rest })
      else gaps.push(`a build file imports from another package that git-bouncer could not name (${imp.doc.rel})`)
    }
    const defines = [...world.defs.keys(), ...[...world.items.keys()].map(k => `@${k}`)]
    // What it sets the names every project has (AssemblyName, TargetFramework, ...) to: another package's
    // build step using one of those is ordinary unless this value isn't (crossCheck).
    const defValues = Object.fromEntries([...world.defs].filter(([k]) => EVERY_PROJECT_NAMES.has(k)).map(([k, ds]) => [k, ds.map(x => x.text)]))
    return { steps: a.steps.map(({ doc, el, target, ...s }) => s), scripts: extrasOnly ? [] : scripts, analyzers: extrasOnly ? [] : analyzers, iocFindings, deps: extrasOnly ? [] : deps, gaps: unique(gaps), pkgImports, defines, defValues, freeUses: world.freeUses }
  } catch (e) {
    if (e instanceof ZipError) return { error: e.message }
    throw e
  }
}

/** Test and review helper: what one MSBuild file, standing alone as a package build file, runs. */
export function analyzeMsbuild(text) {
  const world = makeWorld({
    kind: 'package', gaps: [], maxDocs: 1,
    find: () => [], read: () => ({ rel: 'build/x.targets', buf: Buffer.from(String(text)) }), readText: () => null,
  })
  world.ex = loadWorld(world, ['build/x.targets'])
  const a = analyzeWorld(world, world.ex)
  const steps = a.steps.map(({ doc, el, target, ...s }) => s)
  return { steps, runs: steps.length > 0, dangerous: steps.some(s => s.dangerous), analyzers: a.analyzers.map(x => x.include), restoreHooks: a.restoreHooks.flatMap(h => h.names), gaps: world.gaps }
}

/**
 * Findings for one inspected package, now that its reputation is known. Three tiers:
 *  - verified: a verified ID prefix on nuget.org (or the short well-known analyzer list): what it runs is
 *    noted, as long as git-bouncer could work out what that is;
 *  - well established: unverified, at least WELL_ESTABLISHED_DOWNLOADS downloads. A download count can be
 *    inflated, so it softens only analyzers (noted). Every build step is still a warning (round 2, point 5);
 *  - little-known: running a program or task DLL it ships is a FAIL (the campaign's shape), any other
 *    build step a warning, analyzers a warning.
 * Whatever the tier, a step that downloads, decodes or launches something is a FAIL. A step whose command,
 * path or task git-bouncer couldn't work out was already a coverage gap (analyzeWorld).
 */
function reportPackage(h, findings, known) {
  const label = `${h.id} ${h.version}${h.via ? ` (needed by ${h.via})` : ''}`
  const knownAs = `${h.id} ${h.version}`
  const tier = h.verified ? 'verified' : h.downloads >= WELL_ESTABLISHED_DOWNLOADS ? 'popular' : 'little'
  const seen = h.downloads === null || h.downloads === undefined ? 'its download count could not be checked' : `${h.downloads.toLocaleString('en-US')} downloads on nuget.org`
  const note = () => { if (!known.includes(knownAs)) known.push(knownAs) }
  // A package rewriting files in its own build folders (in NuGet's package cache): verified, noted as low;
  // well established but unverified, a warning; little-known, a FAIL. Writes anywhere else that later builds
  // read are `dangerous` and a FAIL for everyone.
  const ownWrites = h.steps.filter(s => s.ownWrite && !s.dangerous)
  if (ownWrites.length) {
    const s = ownWrites[0]
    const sev = tier === 'verified' ? 'low' : tier === 'popular' ? 'medium' : 'high'
    findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: sev, file: h.file, evidence: `${label}: ${s.file}: ${s.evidence}`.slice(0, 240),
      title: `${tier === 'little' ? 'Little-known NuGet package' : 'NuGet package'} "${h.id}" rewrites its own build files during the build`,
      detail: `${'A build step in this package changes a file in its own build folders. That folder is in NuGet\'s package cache, so the change applies to every later build of every project that uses this version of the package. '}${
        tier === 'verified' ? 'Its owner is verified on nuget.org, so this is noted.'
          : tier === 'popular' ? `It is widely used (${seen}), which is why this is a warning and not a FAIL, but its owner is not verified on nuget.org.`
            : `Its owner is not verified on nuget.org, and it has ${seen}. Read these files before building.`}` })
  }
  const steps = h.steps.filter(s => !ownWrites.includes(s))
  const dangerous = steps.filter(s => s.dangerous)
  const programs = steps.filter(s => s.binary && !s.dangerous)
  const others = steps.filter(s => !s.binary && !s.dangerous)
  const show = s => `${label}: ${s.file}: ${s.evidence}`.slice(0, 240)
  const runs = 'MSBuild imports this package\'s build files into your build automatically, and runs them on `dotnet build` and in the design-time builds your IDE runs when the project is opened.'
  if (dangerous.length) {
    findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: 'high', file: h.file, evidence: show(dangerous[0]),
      title: `NuGet package "${h.id}" downloads or launches something during the build`,
      detail: 'Its build files (imported into your build automatically) download, decode or launch programs, or write files that later builds run. This is how the fake .NET take-home campaign ran its malware: on `dotnet build`, and when the project was opened in an IDE. Do not build or open this project on your machine.' })
  } else if (steps.length && tier === 'verified') note()
  else if (programs.length && tier === 'little') {
    findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: 'high', file: h.file, evidence: show(programs[0]),
      title: `Little-known NuGet package "${h.id}" runs a program it ships on every build`,
      detail: `${runs} A little-known package running a program or task DLL it ships (a DLL, an EXE, a script, a replacement compiler) is the shape of the fake .NET take-home campaign. Its owner is not verified on nuget.org, and it has ${seen}. Read these files before building.` })
  } else if (steps.length && tier === 'popular') {
    const s = programs[0] ?? steps.find(x => x.code) ?? others[0]
    findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: 'medium', file: h.file, evidence: show(s),
      title: programs.length ? `NuGet package "${h.id}" runs a program it ships on every build, and its owner is not verified`
        : s.code ? `NuGet package "${h.id}" runs custom build tasks it ships, and its owner is not verified` : `NuGet package "${h.id}" runs commands during the build, and its owner is not verified`,
      detail: `${runs} It is widely used (${seen}), which is why this is a warning and not a FAIL, but download counts can be inflated and its owner is not verified on nuget.org. Check that this is the package you meant to use.` })
  } else if (steps.length) {
    findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: 'medium', file: h.file, evidence: show(steps.find(x => x.code) ?? steps[0]),
      title: `Little-known NuGet package "${h.id}" runs commands or custom tasks during the build`,
      detail: `${runs} Its owner is not verified on nuget.org, and it has ${seen}. Read these files before building.` })
  }
  if (h.scripts.length) {
    // tools/*.ps1 are what NuGet's analyzer template ships (install.ps1 adds the analyzers in packages.config
    // projects), so from a well-established package a script that doesn't download or run code is noted.
    const bad = h.scripts.find(s => s.dangerous)
    if (bad || tier === 'little') {
      findings.add({ id: 'DEP-NUGET-PS-SCRIPT', severity: bad ? 'high' : 'medium', file: h.file, evidence: `${label}: ${(bad ?? h.scripts[0]).file}${bad ? `: ${bad.evidence}` : ''}`.slice(0, 240),
        title: bad ? `NuGet package "${h.id}" ships a PowerShell script that downloads or runs code` : `NuGet package "${h.id}" ships PowerShell scripts that Visual Studio runs`,
        detail: `Visual Studio runs tools/init.ps1 when a solution that uses the package is opened, and install.ps1 when the package is added (packages.config projects). ${bad ? '' : `Its owner is not verified on nuget.org, and it has ${seen}.`}`.trim() })
    } else note()
  }
  if (h.analyzers.length) {
    if (tier === 'little') {
      findings.add({ id: 'DEP-NUGET-ANALYZER', severity: 'medium', file: h.file, evidence: `${label}: ${h.analyzers.slice(0, 2).join(', ')}`.slice(0, 240),
        title: `Little-known NuGet package "${h.id}" adds analyzers that run inside the compiler and the IDE`,
        detail: `Analyzer DLLs are compiled code that runs on every build and as soon as the project is opened in Visual Studio, Rider or C# Dev Kit. Its owner is not verified on nuget.org, and it has ${seen}.` })
    } else note()
  }
  if (h.sdk) {
    const quiet = tier !== 'little' && !dangerous.length
    findings.add({ id: 'NUGET-CUSTOM-SDK', severity: quiet ? 'low' : 'medium', file: h.file, evidence: knownAs,
      title: `The project uses the MSBuild SDK "${h.id}" from NuGet`,
      detail: quiet
        ? 'An MSBuild SDK is a NuGet package whose build files are part of every build and design-time build. This one is from a verified owner or widely used, and nothing in it downloads or launches anything unusual.'
        : 'An MSBuild SDK is a NuGet package whose build files are part of every build, and of the design-time builds an IDE runs when the project is opened. It is as trusted as the project itself. Its owner is not verified on nuget.org.' })
  }
}

function reportGaps(findings, gaps) {
  if (!gaps.length) return
  findings.add({ id: 'DEP-NUGET-INCOMPLETE', severity: 'medium', evidence: gaps.slice(0, 4).join('; ').slice(0, 240),
    title: `The .NET dependency check is incomplete (${gaps.length} problem${gaps.length === 1 ? '' : 's'})`,
    detail: `Some NuGet packages or .NET files could not be checked: ${gaps.slice(0, 8).join('; ')}${gaps.length > 8 ? '; ...' : ''}. Treat the result as incomplete.`.slice(0, 1400) })
}

const HEADER_LINES_SHOWN = '4 MiB'

// Properties MSBuild and the SDK give every project. Another package in the same build setting one is
// ordinary (Cake.Sdk sets AssemblyName), unless the value it sets could change what a build step runs or
// where it writes (crossCheck).
const EVERY_PROJECT_NAMES = new Set(['assemblyname', 'rootnamespace', 'targetname', 'projectname', 'targetframework', 'targetframeworks',
  'configuration', 'platform', 'platformtarget', 'outputtype', 'targetext', 'targetfilename', 'runtimeidentifier', 'runtimeidentifiers',
  'version', 'versionprefix', 'versionsuffix', 'packageversion', 'assemblyversion', 'fileversion', 'informationalversion', 'packageid', 'langversion', 'nullable'])
/** An ordinary value for one of those: letters, digits and . _ - + ; (and references to MSBuild's own names), no path or command. */
const ordinaryValue = t => {
  if (t === null || t === undefined || /\.\./.test(t)) return false
  const refs = [...String(t).matchAll(/\$\(\s*([A-Za-z_][\w.-]*)\s*\)/g)].map(m => m[1].toLowerCase())
  if (!refs.every(n => EVERY_PROJECT_NAMES.has(n) || n.startsWith('msbuild'))) return false
  return /^[\w.;+\- ]*$/.test(String(t).replace(/\$\(\s*[A-Za-z_][\w.-]*\s*\)/g, '').trim())
}

// --- the phase -------------------------------------------------------------------------------------

/**
 * @param {string} root
 * @param {object} findings
 * @param {{fetch?: typeof fetch, limits?: Partial<typeof NUGET_LIMITS>}} [opts]
 *   fetch: tests pass a fake; production uses the global fetch. Every URL is checked against
 *   nuget.org either way, so no caller can point this at a different server.
 * @returns {Promise<{found: boolean, projects: number, packages: number, osvLockfile: string|null, cleanup: () => Promise<void>}>}
 */
export async function dotnetChecks(root, findings, { fetch: fetchImpl = globalThis.fetch, limits: lim = {} } = {}) {
  const limits = { ...NUGET_LIMITS, ...lim }
  const gaps = []
  const ioc = iocIndex()

  const files = await walk(root, limits.maxEntries, gaps)
  const byFold = new Map() // folded path -> the repo's spellings of it
  for (const rel of files) { const f = foldPath(rel); if (!byFold.has(f)) byFold.set(f, []); byFold.get(f).push(rel) }
  const dirs = new Set() // folded folders that hold at least one file (a Set, not a scan of every file per question: M5)
  for (const f of byFold.keys()) {
    for (let i = f.lastIndexOf('/'); i > 0; i = f.lastIndexOf('/', i - 1)) { const d = f.slice(0, i); if (dirs.has(d)) break; dirs.add(d) }
  }
  const byKind = { project: [], imports: [], packagesConfig: [], lock: [], nugetConfig: [], globalJson: [], tools: [], rsp: [], solution: [] }
  for (const rel of files) {
    const base = path.posix.basename(foldPath(rel))
    if (PROJECT_FILE.test(base)) {
      // Xcode's project.pbxproj (an OpenStep property list in every iOS and React Native repo) isn't one.
      if (!(base.endsWith('.pbxproj') && isXcodeProjectFile(path.join(root, rel)))) byKind.project.push(rel)
    } else if (SOLUTION_FILE.test(base)) byKind.solution.push(rel)
    else if (IMPORT_FILE.test(base)) byKind.imports.push(rel)
    else if (base === 'packages.config') byKind.packagesConfig.push(rel)
    else if (base === 'packages.lock.json') byKind.lock.push(rel)
    else if (base === 'nuget.config') byKind.nugetConfig.push(rel)
    else if (base === 'global.json') byKind.globalJson.push(rel)
    else if (base === 'dotnet-tools.json') byKind.tools.push(rel)
    else if (base === 'directory.build.rsp') byKind.rsp.push(rel)
  }
  // .NET 10 file-based apps: a .cs file with `#:` directives (or `#!`) at the top is a project of its own
  // (1.1.0 release audit). Its header is read here and turned into a virtual project below.
  const apps = []
  for (const rel of files) {
    if (path.posix.extname(foldPath(rel)) === '.cs') {
      const h = fileBasedHeader(path.join(root, rel))
      if (h && (h.directives.length || h.capped)) apps.push({ rel, ...h })
      continue
    }
    // Any other file the SDK takes as an entry point: it starts with "#!", and has #: directives (`dotnet run
    // tool` with no extension; release audit round 3).
    const h = shebangApp(path.join(root, rel))
    if (h) apps.push({ rel, ...h })
  }
  // C# and F# scripts that restore NuGet packages (`#r "nuget: Id, 1.0"`, `#load "nuget: ..."`).
  const scripts = []
  for (const rel of files) {
    const ext = path.posix.extname(foldPath(rel))
    if (ext !== '.csx' && ext !== '.fsx') continue
    const sp = scriptPackages(path.join(root, rel))
    if (sp.uses) scripts.push({ rel, ...sp })
  }
  const found = byKind.project.length + byKind.packagesConfig.length + byKind.tools.length + byKind.solution.length + apps.length + scripts.length > 0
  // Never PASS a .NET repo (dotnet-floor.js): its own name check over this listing, plus `found`.
  addDotnetFloor(findings, files, { root, found })
  // Not a .NET repo. (A walk that hit its cap here is already SCAN-TRUNCATED from the content checks,
  // which use the same budget.)
  if (!found && !byKind.nugetConfig.length && !byKind.imports.length && !byKind.globalJson.length && !byKind.rsp.length) {
    return { found: false, projects: 0, packages: 0, osvLockfile: null, cleanup: async () => {} }
  }

  // 1. The repo's MSBuild files, and every file they import.
  const globs = new Map()
  const projectSet = new Set(byKind.project)
  let projectDirsCache = null
  const repo = makeWorld({
    kind: 'repo', gaps, maxDocs: MAX_REPO_DOCS,
    solutionDirs: unique(byKind.solution.map(dirOf)),
    isProject: file => projectSet.has(file),
    projectDirs: () => {
      if (projectDirsCache?.size !== projectSet.size) projectDirsCache = { size: projectSet.size, dirs: unique([...projectSet].map(dirOf)) }
      return projectDirsCache.dirs
    },
    projectSet,
    find: rel => {
      if (!/[*?]/.test(rel)) return byFold.get(foldPath(rel)) ?? []
      // Every match: the document cap (a gap) is what bounds how many are read (round 2, L2).
      if (!globs.has(rel)) { const m = globMatcher(rel); globs.set(rel, [...byFold.keys()].filter(m).flatMap(f => byFold.get(f))) }
      return globs.get(rel)
    },
    filesUnder: rel => { const pre = `${foldPath(rel)}/`; return [...byFold.keys()].filter(f => f.startsWith(pre)).flatMap(f => byFold.get(f)) },
    read: rel => { const r = readBytes(path.join(root, rel)); return r.error ? r : { rel, buf: r.buf } },
    peek: rel => peekFile(path.join(root, rel)),
    readText: rel => { const r = readBytes(path.join(root, rel)); return r.buf ? decodeMsbuild(r.buf).text : null },
    // NuGet's own files (nuget.config, packages.config) and JSON configs, read the way NuGet reads them.
    readConfig: rel => { const r = readBytes(path.join(root, rel)); return r.buf ? decodeXml(r.buf).text : null },
  })
  // Solutions list projects under any name; a .sln, .slnx or .slnf is what Visual Studio and `dotnet build`
  // open (round 2, H1).
  for (const rel of byKind.solution) {
    const t = repo.readText(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    const listed = solutionProjects(rel, t, gaps)
    for (const p of listed) for (const r of resolveAll(repo, p, rel)) for (const k of r.rel === undefined ? [] : repo.find(r.rel)) projectSet.add(k)
  }
  // Directory.Build.rsp: its -p: properties are global properties, which win over the project's own.
  // Every one is read, and every file it includes (each once).
  const rspSeen = new Set()
  const rspQueue = [...byKind.rsp]
  while (rspQueue.length) {
    const rel = rspQueue.shift()
    if (rspSeen.has(rel)) continue
    rspSeen.add(rel)
    const t = repo.readText(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    const r = parseRsp(t)
    // Its properties become a small project file, so every property rule (restore settings, build events,
    // tool overrides, import paths) reads them like any other definition.
    const esc = v => v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    const xml = r.props.filter(([k]) => /^[A-Za-z_][A-Za-z0-9_.-]{0,200}$/.test(k)).map(([k, v]) => `<${k}>${esc(v)}</${k}>`).join('')
    const doc = makeDoc(rel, rel, Buffer.from(`<Project><PropertyGroup>${xml}</PropertyGroup></Project>`))
    repo.loaded.set(rel, 'doc')
    repo.docs.push(doc)
    indexDoc(repo, doc)
    for (const inc of r.includes) { const res = resolvePath(inc, rel); for (const k of res?.rel === undefined ? [] : repo.find(res.rel)) rspQueue.push(k) }
    for (const spec of r.loggers) {
      const asm = spec.split(';')[0]
      const res = resolvePath((asm.includes(',') ? asm.slice(asm.indexOf(',') + 1) : asm).trim(), rel)
      const inRepo = res?.rel !== undefined && repo.find(res.rel).length > 0
      findings.add({ id: 'MSBUILD-RSP-LOGGER', severity: inRepo ? 'high' : 'medium', file: rel, evidence: spec.slice(0, 200),
        title: inRepo ? 'Directory.Build.rsp loads a logger DLL committed to the repo into every build' : 'Directory.Build.rsp loads a logger DLL into every build',
        detail: 'An MSBuild logger is a DLL that runs inside MSBuild for the whole build. `dotnet build` reads Directory.Build.rsp automatically, so every build in this folder loads it.' })
    }
  }
  // global.json sdk.paths (.NET 10): folders the dotnet command loads SDK code from. Collected before the
  // build files are analyzed, so a build step that writes into one is a write that later commands run.
  const sdkPaths = [] // {rel: the global.json, path, folder?: folded repo-relative folder, abs?: lowercased absolute path}
  for (const rel of byKind.globalJson) {
    const t = repo.readConfig(rel)
    if (t === null) continue
    let g
    try { g = parseJsonAll(t) } catch { continue }
    for (const p of members(g, 'sdk').flatMap(s => members(s, 'paths')).flatMap(x => (Array.isArray(x) ? x : []))) {
      if (typeof p !== 'string' || p === '$host$' || !p.trim()) continue
      const r = resolvePath(p.replace(/[\\/]+$/, ''), rel)
      if (r?.rel !== undefined) sdkPaths.push({ rel, path: p, folder: foldPath(r.rel) })
      else sdkPaths.push({ rel, path: p, abs: p.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase() })
    }
  }
  repo.sdkPaths = sdkPaths
  // Each file-based app's virtual project, built from its directives the way the SDK builds it: Microsoft.NET.Sdk
  // (or its first #:sdk) with the app's folder as the project folder, so Directory.Build.* above it apply.
  // #:package is a PackageReference, #:sdk an MSBuild SDK, #:property a property, #:project a
  // ProjectReference: every rule for a project file then reads it (1.1.0 release audit).
  for (const app of apps) {
    if (app.capped) gaps.push(`${app.rel} is larger than git-bouncer reads for file-based app directives (${HEADER_LINES_SHOWN}), so they may not all have been read`)
    const esc = v => String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    const sdkNames = []
    const props = []
    const items = []
    for (const dir of app.directives) {
      if (dir.kind === 'shebang') continue
      if (dir.kind === 'sdk') {
        const { name, version } = nameAndVersion(dir.value)
        if (name) sdkNames.push(version ? `${name}/${version}` : name)
      } else if (dir.kind === 'package') {
        const { name, version } = nameAndVersion(dir.value)
        if (name) items.push(`<PackageReference Include="${esc(name)}"${version === null ? '' : ` Version="${esc(version)}"`} />`)
      } else if (dir.kind === 'property') {
        const { name, value } = propertyOf(dir.value)
        if (/^[A-Za-z_][\w.-]{0,200}$/.test(name)) props.push(`<${name}>${esc(value)}</${name}>`)
        else gaps.push(`${app.rel}:${dir.line}: a #:property directive git-bouncer could not read (${dir.value.slice(0, 60)})`)
      } else if (dir.kind === 'project') {
        // A folder is resolved the way the SDK's ProjectLocator does: the one file in it whose name ends in
        // "proj" (GetFiles("*proj"), so "libproj" too). None or several: a gap (release audit round 2, M1).
        const target = dir.value ? resolvePath(dir.value, app.rel) : null
        const folded = target?.rel !== undefined ? foldPath(target.rel) : null
        if (folded !== null && !byFold.has(folded) && (dirs.has(folded) || folded === '')) {
          const inFolder = files.filter(f => foldPath(dirOf(f)) === folded && /proj$/.test(foldPath(path.posix.basename(f))))
          if (inFolder.length === 1) items.push(`<ProjectReference Include="${esc(path.posix.relative(dirOf(app.rel) || '.', inFolder[0]))}" />`)
          else gaps.push(`${app.rel}:${dir.line}: #:project ${dir.value.slice(0, 60)} is a folder with ${inFolder.length || 'no'} project files in it, so git-bouncer can't tell which one the SDK would use`)
        } else if (dir.value) items.push(`<ProjectReference Include="${esc(dir.value)}" />`)
      } else gaps.push(`${app.rel}:${dir.line}: an unknown file-based app directive (#:${dir.kind}) git-bouncer does not check`)
    }
    const [mainSdk = 'Microsoft.NET.Sdk', ...moreSdks] = sdkNames
    const xml = `<Project Sdk="${esc(mainSdk)}"><PropertyGroup>${props.join('')}</PropertyGroup><ItemGroup>${items.join('')}</ItemGroup>${
      moreSdks.map(s => { const [n, v] = s.split('/'); return `<Sdk Name="${esc(n)}"${v ? ` Version="${esc(v)}"` : ''} />` }).join('')}</Project>`
    // The app file itself is the project: its folder is MSBuildProjectDirectory, its name MSBuildProjectName.
    const doc = makeDoc(app.rel, app.rel, Buffer.from(xml))
    repo.loaded.set(app.rel, 'doc')
    repo.docs.push(doc)
    indexDoc(repo, doc)
    projectSet.add(app.rel)
  }
  repo.ex = loadWorld(repo, unique([...projectSet, ...byKind.imports]))
  const ex = repo.ex
  const analysis = analyzeWorld(repo, ex)
  repoFindings(repo, analysis, findings)

  const refs = [] // {id, spec, file, kind, hash?, sdk?}
  const refKeys = new Set()
  const unresolved = []
  const addRef = (rawId, specs, file, kind, xp, extra = {}) => {
    const idx = xp.expand(rawId, file)
    if (idx.incomplete) unresolved.push(`${String(rawId).slice(0, 60)} (${file})`)
    const ids = unique(idx.values.map(unescapeMsbuild).flatMap(x => x.split(';')).map(s => s.trim()).filter(Boolean))
    for (const id of ids) {
      if (!NUGET_ID.test(id)) { if (!idx.incomplete) unresolved.push(`${id.slice(0, 60)} (${file})`); continue }
      const push = spec => {
        const k = `${id.toLowerCase()}|${spec}|${file}|${kind}`
        if (!refKeys.has(k)) { refKeys.add(k); refs.push({ id, spec, file, kind, ...extra }) }
      }
      if (!specs.length) { push(''); continue }
      for (const raw of specs) {
        const sx = xp.expand(raw, file)
        if (sx.incomplete) unresolved.push(`${id} ${String(raw).slice(0, 60)} (${file})`)
        let vals = sx.values.map(unescapeMsbuild).map(s => s.trim())
        if (kind === 'PackageDownload') vals = vals.flatMap(v => v.split(';').map(s => s.trim()))
        for (const v of unique(vals)) {
          // An empty version (`<V></V>`, or a property nothing defines) is NuGet's "any version": its lowest
          // (VersionRange.All; review round 3, C-5). '' is exactly that here.
          push(v)
        }
      }
    }
  }
  const childTexts = (el, name) => el.children.filter(c => c.local === name).map(c => c.text)

  // 2. Package references and SDKs. With central package management the version lives in a
  // <PackageVersion>; VersionOverride and Version are both checked. Versions can also come from an
  // ItemDefinitionGroup (defaults for every item of that type), and an item element without Include
  // inside a target changes every item of its type before NuGet reads them: both are added to every
  // reference of that type (round 2, H3).
  const versionMeta = el => [...attrAll(el, 'versionoverride'), ...attrAll(el, 'version'), ...childTexts(el, 'versionoverride'), ...childTexts(el, 'version')]
  const REF_TYPES = new Set(['packagereference', 'globalpackagereference', 'packagedownload', 'packageversion'])
  const defaults = new Map() // item type -> [{spec, file}]
  const addDefault = (type, spec, file) => { if (!defaults.has(type)) defaults.set(type, []); defaults.get(type).push({ spec, file }) }
  for (const doc of repo.docs) {
    for (const el of doc.ix.itemDefs) if (REF_TYPES.has(el.local)) for (const v of versionMeta(el)) addDefault(el.local, v, doc.rel)
    for (const el of doc.ix.items) {
      const inTarget = el.parent?.parent?.local === 'target'
      if (inTarget && REF_TYPES.has(el.local) && !attrAll(el, 'include').length && !attrAll(el, 'remove').length) for (const v of versionMeta(el)) addDefault(el.local, v, doc.rel)
    }
  }
  const idsByType = new Map()
  const central = new Set()
  for (const doc of repo.docs) {
    for (const el of doc.ix.items) {
      if (el.local !== 'packageversion') continue
      const specs = [...attrAll(el, 'version'), ...childTexts(el, 'version')]
      for (const rawId of [...attrAll(el, 'include'), ...attrAll(el, 'update')]) {
        if (!idsByType.has('packageversion')) idsByType.set('packageversion', [])
        idsByType.get('packageversion').push([rawId, doc.rel])
        addRef(rawId, specs, doc.rel, 'PackageVersion', ex)
        for (const i of ex.expand(rawId, doc.rel).values) central.add(unescapeMsbuild(i).trim().toLowerCase())
      }
    }
  }
  // Central package management only applies when ManagePackageVersionsCentrally is true. Unless every
  // definition says true (none says false, in any project), a versionless PackageReference may get no
  // central version at all, which NuGet resolves as any version, the lowest (review round 3, C-5).
  const cpmDefs = repo.defs.get('managepackageversionscentrally') ?? []
  const cpmValues = cpmDefs.flatMap(dd => (dd.text === null ? [null] : ex.expand(dd.text, dd.file).values.map(x => unescapeMsbuild(x).trim().toLowerCase())))
  const cpmOn = cpmValues.length > 0 && cpmValues.every(x => x === 'true')
  const sdks = []
  for (const doc of repo.docs) {
    for (const el of doc.ix.items) {
      if (!['packagereference', 'globalpackagereference', 'packagedownload'].includes(el.local)) continue
      const tag = el.local === 'packagereference' ? 'PackageReference' : el.local === 'packagedownload' ? 'PackageDownload' : 'GlobalPackageReference'
      const specs = versionMeta(el)
      for (const rawId of attrAll(el, 'include')) {
        if (!idsByType.has(el.local)) idsByType.set(el.local, [])
        idsByType.get(el.local).push([rawId, doc.rel])
        if (!specs.length && tag === 'PackageReference' && cpmOn && ex.expand(rawId, doc.rel).values.every(v => central.has(unescapeMsbuild(v).trim().toLowerCase()))) continue
        addRef(rawId, specs, doc.rel, tag, ex)
      }
      // <PackageReference Update="X" PrivateAssets="all" /> only changes an item declared elsewhere.
      if (specs.length) for (const rawId of attrAll(el, 'update')) addRef(rawId, specs, doc.rel, tag, ex)
    }
    for (const p of doc.ix.projects) {
      for (const s of attrAll(p, 'sdk').flatMap(v => v.split(';')).map(x => x.trim()).filter(Boolean)) {
        const [name, version] = s.split('/')
        sdks.push({ name: name.trim(), version: version ? version.trim().replace(/^min=/i, '') : null, min: /^\s*min=/i.test(version ?? ''), file: doc.rel })
      }
    }
    for (const el of [...doc.ix.sdks, ...doc.ix.imports]) {
      const name = el.local === 'sdk' ? attr(el, 'name') : attr(el, 'sdk')
      if (!name) continue
      const version = attr(el, 'version') ?? attr(el, 'minimumversion') ?? null
      sdks.push({ name, version, min: attr(el, 'version') === undefined && version !== null, file: doc.rel })
    }
  }
  // Defaults and in-target modifications: their versions, for every reference of the type they apply to.
  const TAGS = { packagereference: 'PackageReference', globalpackagereference: 'GlobalPackageReference', packagedownload: 'PackageDownload', packageversion: 'PackageVersion' }
  for (const [type, list] of defaults) for (const [rawId, file] of idsByType.get(type) ?? []) addRef(rawId, list.map(d => d.spec), file, TAGS[type], ex)

  // A committed packages.config package folder (packages/<id>.<version>/ with its .nupkg): NuGet and Visual
  // Studio use it as it is, without downloading or checking the package, and run its tools/*.ps1 when the
  // solution opens (round 2, M3).
  const committedPackages = new Map()
  for (const rel of files) { const pf = packagesFolderPath(rel); if (pf) { if (!committedPackages.has(pf.folder)) committedPackages.set(pf.folder, { ...pf, files: [] }); committedPackages.get(pf.folder).files.push(rel) } }
  for (const [folder, pf] of committedPackages) {
    const seeded = pf.files.some(f => /\.nupkg$/i.test(f) || /\.nuspec$/i.test(f))
    if (seeded) {
      findings.add({ id: 'NUGET-REPO-PACKAGES', severity: 'medium', file: folder, evidence: `${pf.id} ${pf.version}`,
        title: 'A NuGet package folder is committed to the repo', detail: `packages.config restore and Visual Studio use packages/${pf.id}.${pf.version} as it is. ${REPO_PACKAGES_DETAIL}` })
    }
    for (const f of pf.files) {
      if (!/^tools\/(init|install|uninstall)\.ps1$/i.test(path.posix.relative(folder, f))) continue
      const r = readBytes(path.join(root, f))
      if (r.error) { gaps.push(`${f} could not be read (${r.error})`); continue }
      const hit = decodeMsbuild(r.buf).text.match(PS_DANGER) ?? r.buf.toString('latin1').match(PS_DANGER)
      findings.add({ id: 'DEP-NUGET-PS-SCRIPT', severity: hit ? 'high' : 'medium', file: f, evidence: hit ? hit[0] : path.posix.basename(f),
        title: hit ? 'A committed NuGet package ships a PowerShell script that downloads or runs code' : 'A committed NuGet package ships PowerShell scripts that Visual Studio runs',
        detail: 'Visual Studio runs tools/init.ps1 of every package in a packages.config solution when the solution is opened, and install.ps1 when a package is added. This one is committed to the repo, so it is whatever the repo says it is.' })
    }
  }

  // C# and F# scripts: `#r "nuget: Id, 1.0"` (and `#load "nuget: ..."`) restores NuGet packages when the
  // script runs or an editor opens it. Their packages go through the same checks (release audit round 2, M2).
  for (const sp of scripts) {
    if (sp.capped) gaps.push(`${sp.rel} is larger than git-bouncer reads for NuGet references (${HEADER_LINES_SHOWN})`)
    for (const p of sp.packages) addRef(p.id, p.version === null ? [] : [p.version], sp.rel, 'PackageReference', LITERAL)
  }
  for (const rel of byKind.packagesConfig) {
    const t = repo.readConfig(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    const p = parseXml(t)
    if (p.error) gaps.push(`${rel} is not valid XML (${p.error}), so it was only partly checked`)
    for (const el of descendants(p.root)) {
      if (el.local !== 'package') continue
      for (const id of attrAll(el, 'id')) addRef(id, attrAll(el, 'version').map(v => `[${v}]`), rel, 'packages.config', LITERAL)
    }
  }

  // global.json: versions for NuGet-delivered MSBuild SDKs, and (since .NET 10) SDK folders. Every
  // global.json in the repo counts, and every copy of a duplicated key (review finding M2).
  const sdkVersions = new Map()
  for (const rel of byKind.globalJson) {
    const t = repo.readConfig(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    let g
    try { g = parseJsonAll(t) } catch { gaps.push(`${rel} is not valid JSON`); continue }
    for (const m of members(g, 'msbuild-sdks')) {
      for (const [n, v] of m?.pairs ?? []) {
        if (typeof v !== 'string') continue
        if (!sdkVersions.has(n.toLowerCase())) sdkVersions.set(n.toLowerCase(), new Set())
        sdkVersions.get(n.toLowerCase()).add(v)
      }
    }
    const paths = members(g, 'sdk').flatMap(s => members(s, 'paths')).flatMap(p => (Array.isArray(p) ? p : [])).filter(p => typeof p === 'string' && p !== '$host$')
    if (paths.length) {
      // High when the repo supplies that SDK: the folder is committed (for the repo root itself, an sdk/
      // folder or a dotnet host), or the build writes into it. Otherwise the folder is one `dotnet` would
      // fill from Microsoft's installer (dotnet/aspnetcore, runtime, sdk and aspire all list ".dotnet"),
      // which is worth knowing but no attack (review round 3, false positives).
      const live = sdkPaths.filter(s => s.rel === rel && s.folder !== undefined).some(s =>
        (s.folder === '' ? dirs.has('sdk') || byFold.has('dotnet') || byFold.has('dotnet.exe') : dirs.has(s.folder) || byFold.has(s.folder))) || repo.sdkPathWritten === true
      findings.add({ id: 'DOTNET-SDK-PATH', severity: live ? 'high' : 'low', file: rel, evidence: paths.slice(0, 4).join(', ').slice(0, 200),
        title: live ? 'global.json makes `dotnet` load the .NET SDK from files this repo supplies' : 'global.json lets `dotnet` look for the .NET SDK in other folders',
        detail: live
          ? '`sdk.paths` tells the dotnet command where to find the .NET SDK. It points at a folder this repo commits or its build writes, so every `dotnet` command (build, restore, test, even `dotnet --version`) runs SDK code the repo supplied.'
          : '`sdk.paths` tells the dotnet command where to find the .NET SDK. The folders it lists aren\'t in this repo, so `dotnet` uses an SDK installed there by you or Microsoft\'s installer scripts, or the normal one. If anything later puts files there (a script in the repo, say), `dotnet` would run them.' })
    }
  }
  for (const s of sdks) {
    if (BUILTIN_SDK.test(s.name)) continue
    // A version in the project and one in global.json: both are checked. "X/min=1.0" is a lower bound.
    const specs = new Set()
    if (s.version) specs.add(s.min ? s.version : `[${s.version}]`)
    for (const v of sdkVersions.get(s.name.toLowerCase()) ?? []) specs.add(`[${v}]`)
    if (!specs.size) { unresolved.push(`MSBuild SDK ${s.name.slice(0, 60)} (${s.file}: no version here or in global.json)`); continue }
    addRef(s.name, [...specs], s.file, 'sdk', LITERAL, { sdk: true })
  }

  // Local tools (`dotnet tool run`): listed, and checked by name and against OSV, not downloaded.
  const toolRefs = []
  for (const rel of byKind.tools) {
    const t = repo.readConfig(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    let m
    try { m = parseJsonc(t) } catch { gaps.push(`${rel} is not valid JSON`); continue }
    for (const [n, v] of Object.entries(m?.tools && typeof m.tools === 'object' ? m.tools : {})) {
      if (NUGET_ID.test(n)) toolRefs.push({ id: n, version: typeof v?.version === 'string' ? v.version : null, file: rel })
    }
  }
  if (toolRefs.length) {
    // bounded: the first six names are shown; every tool goes to OSV and the IOC check below.
    findings.add({ id: 'DOTNET-LOCAL-TOOLS', severity: 'low', file: toolRefs[0].file, evidence: toolRefs.slice(0, 6).map(r => `${r.id} ${r.version ?? ''}`.trim()).join(', ').slice(0, 200),
      title: `The repo pins ${toolRefs.length} .NET local tool(s)`,
      detail: 'These run when you type `dotnet tool run <name>` in this folder. They come from NuGet; their names and versions were checked against known-malware data, but the tools themselves were not inspected.' })
  }

  // packages.lock.json: exact versions with content hashes, transitive packages included.
  for (const rel of byKind.lock) {
    const r = readBytes(path.join(root, rel), 64 * 1024 * 1024)
    if (r.error) { gaps.push(`${rel} could not be read (${r.error})`); continue }
    let lock
    try { lock = JSON.parse(decodeXml(r.buf).text.replace(/^\uFEFF/, '')) } catch { gaps.push(`${rel} is not valid JSON`); continue }
    for (const deps of Object.values(lock?.dependencies && typeof lock.dependencies === 'object' ? lock.dependencies : {})) {
      for (const [id, e] of Object.entries(deps && typeof deps === 'object' ? deps : {})) {
        if (!e || typeof e !== 'object' || e.type === 'Project') continue
        if (!NUGET_ID.test(id) || !parseVersion(e.resolved)) { unresolved.push(`${id.slice(0, 60)} ${String(e.resolved).slice(0, 30)} (${rel})`); continue }
        refs.push({ id, spec: `[${e.resolved}]`, file: rel, kind: 'packages.lock.json', hash: typeof e.contentHash === 'string' ? e.contentHash : undefined })
      }
    }
  }

  // 3. NuGet settings: nuget.config files, the Restore* properties, and config files those name.
  const restore = restorePropertyFindings(repo, analysis.restoreProps, findings, dirs, gaps)
  const otherFeeds = [...restore.otherFeeds]
  for (const rel of unique([...byKind.nugetConfig, ...restore.configs])) {
    const t = repo.readConfig(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    const p = parseXml(t)
    if (p.error) gaps.push(`${rel} is not valid XML (${p.error}), so it was only partly checked`)
    if (p.root) for (const feed of nugetConfigFindings(rel, p.root, findings, dirs)) otherFeeds.push(feed) // no push(...): the repo controls the count
  }

  // Files the repo imports from inside NuGet packages ($(NuGetPackageRoot)id/version/..., $(PkgId)): read
  // as part of that package. A package nothing references is added, so it is downloaded and read.
  // Packages import files from other packages the same way ($(NuGetPackageRoot), ../../<id>/<version>/):
  // those are added as the inspection finds them (round 2, C2).
  const pkgExtras = new Map() // id lowercased -> [{version, rest, via, file}]
  const addExtra = (id, version, rest, via = null, file = null) => {
    const k = id.toLowerCase()
    if (!pkgExtras.has(k)) pkgExtras.set(k, [])
    const v = version ? parseVersion(version)?.norm ?? version.toLowerCase() : null
    if (!pkgExtras.get(k).some(x => x.version === v && x.rest === rest)) pkgExtras.get(k).push({ version: v, rest, via, file })
  }
  for (const imp of analysis.pkgImports) {
    if (imp.pkg) {
      if (!NUGET_ID.test(imp.pkg.id)) { unresolved.push(`a file imported from the NuGet package folder ${imp.pkg.id.slice(0, 60)} (${imp.doc.rel})`); continue }
      addExtra(imp.pkg.id, imp.pkg.version, imp.pkg.rest)
      // That exact version is read, whether or not the repo references it (a reference to another version
      // would leave the imported file unread).
      if (parseVersion(imp.pkg.version)) addRef(imp.pkg.id, [`[${imp.pkg.version}]`], imp.doc.rel, 'Import', LITERAL)
      else if (!refs.some(r => r.id.toLowerCase() === imp.pkg.id.toLowerCase())) unresolved.push(`a file imported from the NuGet package folder ${imp.pkg.id.slice(0, 60)} (${imp.doc.rel})`)
    } else {
      const ids = unique(refs.filter(r => r.id.replace(/[.-]/g, '_').toLowerCase() === imp.pkgVar.name.toLowerCase()).map(r => r.id))
      if (!ids.length) unresolved.push(`a file imported from $(Pkg${imp.pkgVar.name.slice(0, 60)}) (${imp.doc.rel})`)
      for (const id of ids) addExtra(id, null, imp.pkgVar.rest)
    }
  }

  // Known-bad names (the IOC snapshot), for every reference however it was written: after a ">" in an
  // attribute, in a long or single-quoted attribute, entity-escaped, or through a property (review finding M4).
  const iocSeen = new Set()
  const iocRef = (file, name) => {
    const c = ioc.nuget.get(name.toLowerCase())
    const k = `${file}|${name.toLowerCase()}`
    if (!c || iocSeen.has(k)) return
    iocSeen.add(k)
    findings.add({ id: 'IOC-MATCH', severity: 'critical', file, evidence: `NuGet package: ${name}`, title: `References a known-malicious NuGet package (${c.campaign})`,
      detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
  }
  for (const r of [...refs, ...toolRefs]) iocRef(r.file, r.id)
  // Files that aren't valid XML: the names in their raw text, the way 1.0's text match found them.
  for (const doc of repo.docs) if (doc.error) for (const name of nugetRefNames(doc.text)) iocRef(doc.rel, name)

  // 4. Resolve, download and inspect, from nuget.org only.
  const get = feedClient(fetchImpl, limits, Date.now() + limits.deadlineMs)
  let flat = null
  let search = null
  if (refs.length) {
    try {
      const idx = JSON.parse((await get(NUGET_INDEX, 4 * 1024 * 1024))?.toString('utf8') ?? 'null')
      const res = Array.isArray(idx?.resources) ? idx.resources : []
      const baseUrl = res.find(r => r?.['@type'] === 'PackageBaseAddress/3.0.0' && isNugetOrgUrl(r['@id']))?.['@id']
      search = res.find(r => /^SearchQueryService/.test(String(r?.['@type'])) && isNugetOrgUrl(r['@id']))?.['@id'] ?? null
      if (baseUrl) flat = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`
      else gaps.push('nuget.org\'s service index did not name a package download address, so no package was inspected')
    } catch (e) {
      gaps.push(`nuget.org could not be reached (${e instanceof FeedError ? e.message : 'its service index was not valid JSON'}), so no package was inspected`)
    }
  }

  const missing = []
  const floating = []
  const packages = new Map() // 'id@version' -> Promise<{id, version, buf hash, result} | null>
  const reported = new Set()
  const sdkKeys = new Set()
  const hookFindings = new Map()
  const iocDeps = new Set()
  const budget = { left: limits.inspectBytes }
  let capped = false
  // Which package each request resolved to, and which requests each package made: see crossCheck.
  const askKey = q => `${q.id.toLowerCase()}|${q.spec}|${q.hash ?? ''}|${q.sdk}`
  const resolvedKey = new Map()
  const childAsks = new Map()
  const edge = (key, child) => { if (!childAsks.has(key)) childAsks.set(key, new Set()); childAsks.get(key).add(askKey(child)) }
  if (flat) {
    const nupkgUrl = (idLower, v) => `${flat}${encodeURIComponent(idLower)}/${encodeURIComponent(v)}/${encodeURIComponent(idLower)}.${encodeURIComponent(v)}.nupkg`
    const lists = new Map()
    const listVersions = idLower => {
      if (!lists.has(idLower)) {
        lists.set(idLower, get(`${flat}${encodeURIComponent(idLower)}/index.json`, 8 * 1024 * 1024).then(b => {
          if (b === null) return null
          const v = JSON.parse(b.toString('utf8'))?.versions
          const list = Array.isArray(v) ? v.filter(x => typeof x === 'string') : []
          const odd = list.filter(x => !parseVersion(x))
          if (odd.length) gaps.push(`nuget.org lists ${odd.length} version(s) of ${idLower} that git-bouncer could not read (${odd[0].slice(0, 40)})`)
          return list
        }))
      }
      return lists.get(idLower)
    }
    // Download and inspect one id@version once, however many references lead to it. The files other
    // packages (or the repo) import from it are read with it; extrasRead says which, so a file imported only
    // after the package was inspected is read later (lateExtras).
    const extrasRead = new Map() // key -> Set(rest)
    const extrasFor = (idLower, v) => (pkgExtras.get(idLower) ?? []).filter(x => !x.version || x.version === v)
    const fetchPackage = (id, v) => {
      const key = `${id.toLowerCase()}@${v}`
      if (!packages.has(key)) {
        if (packages.size >= limits.maxPackages) { capped = true; return null }
        const extra = extrasFor(id.toLowerCase(), v).map(x => x.rest)
        extrasRead.set(key, new Set(extra))
        packages.set(key, get(nupkgUrl(id.toLowerCase(), v), limits.maxPackageBytes).then(buf => {
          if (buf === null) return { key, missing: true }
          let hash = null
          try { hash = nugetContentHash(buf) } catch { /* the inspection reports the broken archive */ }
          return { key, id, version: v, hash, result: inspectPackage(buf, id, v, ioc, { extra, budget, outer: repo.ex }) }
        }))
      }
      return packages.get(key)
    }

    /** What one package's inspection adds: the packages and files it imports from other packages. */
    // Which package each request resolved to, and which requests each package made (its dependencies and
    // the packages it imports from): with the root references, that says which projects' restore each
    // package is part of (crossCheck; real-repo rescan of 1.1.0: Polly's cake.cs and its test projects).
    const followImports = (r, via, file, next, fromKey) => {
      for (const imp of r.pkgImports ?? []) {
        addExtra(imp.id, imp.version, imp.rest, via, file)
        const child = { id: imp.id, spec: `[${imp.version}]`, via, file, sdk: false }
        next.push(child)
        if (fromKey) edge(fromKey, child)
      }
    }
    let frontier = refs.map(r => ({ id: r.id, spec: r.spec, via: null, file: r.file, hash: r.hash, sdk: r.sdk === true }))
    const asked = new Set()
    for (let lateRound = 0; ; lateRound++) {
      while (frontier.length && !capped) {
        const next = []
        const wave = frontier.filter(q => {
          const k = askKey(q)
          if (asked.has(k)) return false
          asked.add(k)
          return true
        })
        await pool(wave, limits.concurrency, async q => {
          const range = parseRange(q.spec)
          if (!range) { unresolved.push(`${q.id} ${String(q.spec).slice(0, 40)} (${q.file})`); return }
          if (range.kind === 'float') floating.push(`${q.id} ${q.spec} (${q.file})`)
          try {
            let got = null
            const guess = directGuess(range)
            if (guess) {
              got = await fetchPackage(q.id, guess.norm)
              if (got === null) return // over the package cap
            }
            if (!got || got.missing) {
              const list = await listVersions(q.id.toLowerCase())
              const v = list ? pickVersion(list, range) : null
              if (!v) { missing.push(`${q.id} ${q.spec || '(any version)'}${q.via ? ` (needed by ${q.via})` : ` (${q.file})`}`); return }
              got = await fetchPackage(q.id, v.norm)
              if (got === null) return
              if (got.missing) { missing.push(`${q.id} ${v.norm} (listed by nuget.org but not downloadable)`); return }
            }
            if (q.hash && got.hash !== null && got.hash !== q.hash) {
              findings.add({ id: 'DEP-INTEGRITY-MISMATCH', severity: 'critical', file: q.file, evidence: `${q.id} ${got.version}`,
                title: `${q.id} ${got.version} does not match its hash in ${path.posix.basename(q.file)}`,
                detail: 'The lockfile records one content hash, and nuget.org serves a package with a different one. Either the lockfile was edited, or the package is not the one that was locked. Do not restore this.' })
            }
            if (q.sdk) sdkKeys.add(got.key)
            resolvedKey.set(askKey(q), got.key)
            if (reported.has(got.key)) return
            reported.add(got.key)
            const r = got.result
            if (r.error) { gaps.push(`${q.id} ${got.version} could not be inspected (${r.error})`); return }
            for (const g of r.gaps) gaps.push(`${q.id} ${got.version}: ${g}`)
            for (const f of r.iocFindings) findings.add({ ...f, file: q.file })
            hookFindings.set(got.key, { ...r, id: q.id, version: got.version, via: q.via, file: q.file })
            followImports(r, `${q.id} ${got.version}`, q.file, next, got.key)
            for (const [depId, depSpec] of r.deps) {
              const c = ioc.nuget.get(depId.toLowerCase())
              if (c && !iocDeps.has(depId.toLowerCase())) {
                iocDeps.add(depId.toLowerCase())
                findings.add({ id: 'IOC-MATCH', severity: 'critical', file: q.file, evidence: `NuGet package: ${depId} (needed by ${q.id} ${got.version})`,
                  title: `Depends on a NuGet package named in ${c.campaign} reporting`, detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
              }
              const child = { id: depId, spec: depSpec, via: `${q.id} ${got.version}`, file: q.file, sdk: false }
              next.push(child)
              edge(got.key, child)
            }
          } catch (e) {
            if (e instanceof FeedError) gaps.push(`${q.id}: ${e.message}`)
            else if (e instanceof SyntaxError) gaps.push(`${q.id}: nuget.org sent a version list that is not valid JSON`)
            else throw e
          }
        })
        frontier = next
      }
      // Files imported from a package that was already inspected before anything imported them: read now,
      // from a second download of that package (only those files). What they import in turn is followed too.
      const late = new Map() // key -> [{rest, via, file}]
      for (const key of packages.keys()) {
        const at = key.lastIndexOf('@')
        for (const x of extrasFor(key.slice(0, at), key.slice(at + 1))) {
          if (extrasRead.get(key)?.has(x.rest)) continue
          if (!late.has(key)) late.set(key, [])
          late.get(key).push(x)
        }
      }
      if (!late.size || capped) break
      if (lateRound >= 16) { gaps.push('NuGet packages import files from each other more deeply than git-bouncer follows'); break }
      const next = []
      await pool([...late], limits.concurrency, async ([key, xs]) => {
        const done = await packages.get(key).catch(() => null)
        for (const x of xs) extrasRead.get(key).add(x.rest)
        if (!done || done.missing || done.result?.error) return
        try {
          const buf = await get(nupkgUrl(key.slice(0, key.lastIndexOf('@')), done.version), limits.maxPackageBytes)
          if (buf === null) { gaps.push(`${done.id} ${done.version}: nuget.org no longer serves it, so files other packages import from it were not read`); return }
          const r = inspectPackage(buf, done.id, done.version, ioc, { extra: xs.map(x => x.rest), budget, extrasOnly: true, outer: repo.ex })
          if (r.error) { gaps.push(`${done.id} ${done.version} could not be inspected (${r.error})`); return }
          for (const g of r.gaps) gaps.push(`${done.id} ${done.version}: ${g}`)
          for (const f of r.iocFindings) findings.add({ ...f, file: xs[0].file ?? undefined })
          const h = hookFindings.get(key)
          if (h) { h.steps = h.steps.concat(r.steps); h.defines = (h.defines ?? []).concat(r.defines); h.freeUses = (h.freeUses ?? []).concat(r.freeUses); h.defValues = { ...(h.defValues ?? {}), ...r.defValues } } else hookFindings.set(key, { ...r, scripts: [], analyzers: [], id: done.id, version: done.version, via: xs[0].via, file: xs[0].file })
          followImports(r, `${done.id} ${done.version}`, xs[0].file, next, key)
        } catch (e) {
          if (e instanceof FeedError) gaps.push(`${done.id}: ${e.message}`)
          else throw e
        }
      })
      frontier = next
    }
    if (capped) gaps.push(`more than ${limits.maxPackages} NuGet packages are involved; only the first ${limits.maxPackages} were inspected`)
    if (budget.left <= 0) gaps.push(`the packages' build files passed ${size(limits.inspectBytes)} in total, so later packages were not fully read`)
  }

  // Names a build step or import uses that nothing in its own world defines come from the SDK, the IDE or
  // the environment, unless another package sets them: a package (or the repo) that sets a property
  // another package's command or import path uses can change what that package runs (round 2, M1, C3).
  // The SDK's own item types (Compile, Content, None, ...) are added to by many packages as a matter of
  // course; only other names count (a residual risk, in THREAT_MODEL.md).
  //
  // Only packages in the same build count: a package another project restores can't set properties in this
  // one (real-repo rescan of 1.1.0: Polly's file-based cake.cs uses Cake.Sdk, which sets AssemblyName; its
  // test projects' Shouldly uses $(AssemblyName)). Each package's projects come from the references that
  // pulled it in (a project's own, the projects at or below a Directory.Build.* or other shared file, the
  // projects that use a central PackageVersion), through the packages that depend on or import from it.
  const allProjects = [...projectSet]
  const below = file => {
    const dd = foldPath(dirOf(file))
    return allProjects.filter(p => { const pd = foldPath(dirOf(p)); return dd === '' || pd === dd || pd.startsWith(`${dd}/`) })
  }
  const usersOf = new Map() // lowercased package id -> files with a PackageReference or GlobalPackageReference to it
  for (const type of ['packagereference', 'globalpackagereference']) {
    for (const [rawId, file] of idsByType.get(type) ?? []) {
      for (const v of ex.expand(rawId, file).values) {
        const id = unescapeMsbuild(v).trim().toLowerCase()
        if (!usersOf.has(id)) usersOf.set(id, new Set())
        usersOf.get(id).add(file)
      }
    }
  }
  /** The projects a reference in `file` (to `id`) is part of; every project when that can't be told. */
  const projectsOf = (file, id) => {
    if (projectSet.has(file)) return [file]
    if (/(^|\/)directory\.packages\.props$/i.test(foldPath(file)) && id) {
      const users = [...(usersOf.get(id.toLowerCase()) ?? [])].flatMap(f => (projectSet.has(f) ? [f] : below(f)))
      return users.length ? unique(users) : allProjects
    }
    const b = below(file)
    return b.length ? b : allProjects
  }
  const worldOf = new Map() // package key -> Set(project)
  const queue = []
  const grow = (key, projects) => {
    if (!worldOf.has(key)) worldOf.set(key, new Set())
    const w = worldOf.get(key)
    const before = w.size
    for (const p of projects) w.add(p)
    if (w.size !== before) queue.push(key)
  }
  for (const r of refs) {
    const key = resolvedKey.get(askKey({ id: r.id, spec: r.spec, hash: r.hash, sdk: r.sdk === true }))
    if (key) grow(key, projectsOf(r.file, r.id))
  }
  while (queue.length) {
    const key = queue.shift()
    for (const ak of childAsks.get(key) ?? []) { const ck = resolvedKey.get(ak); if (ck) grow(ck, worldOf.get(key)) }
  }
  const projectsFor = key => worldOf.get(key) ?? new Set(allProjects) // not traced: every project (stricter)
  const sameBuild = (a, b) => { for (const p of a) if (b.has(p)) return true; return false }
  const definedBy = new Map() // name -> [{label, key}]
  for (const [key, h] of hookFindings) {
    for (const n of h.defines ?? []) {
      if (n.startsWith('@') && STANDARD_ITEMS.has(n.slice(1))) continue
      if (!definedBy.has(n)) definedBy.set(n, [])
      definedBy.get(n).push({ label: `${h.id} ${h.version}`, key, values: h.defValues?.[n] })
    }
  }
  const crossCheck = (uses, selfKey, label, projectsOfUse) => {
    for (const u of uses ?? []) {
      const mine = projectsOfUse(u)
      for (const n of u.names) {
        const lower = n.toLowerCase()
        const others = (definedBy.get(lower) ?? []).filter(x => x.key !== selfKey && sameBuild(projectsFor(x.key), mine) &&
          !(EVERY_PROJECT_NAMES.has(lower) && (x.values ?? [null]).every(ordinaryValue)))
        if (others.length) { gaps.push(`${label}${u.where} uses ${n.startsWith('@') || n.startsWith('%') ? n : `$(${n})`}, which NuGet package ${others[0].label} sets`); break }
      }
    }
  }
  for (const [key, h] of hookFindings) crossCheck(h.freeUses, key, `${h.id} ${h.version}: `, () => projectsFor(key))
  crossCheck(repo.freeUses, null, '', u => new Set(u.file ? projectsOf(u.file) : allProjects))

  // 5. What the packages do, once their reputation is known.
  // Reputation from nuget.org's search service: a verified ID prefix, and the total download count.
  const reputations = new Map()
  const reputationOf = id => {
    const k = id.toLowerCase()
    if (KNOWN_UNVERIFIED.has(k)) return Promise.resolve({ verified: true, downloads: null })
    if (!search) return Promise.resolve({ verified: false, downloads: null })
    if (!reputations.has(k)) {
      reputations.set(k, get(`${search}?q=${encodeURIComponent(`packageid:${id}`)}&prerelease=true&semVerLevel=2.0.0&take=1`, 2 * 1024 * 1024)
        .then(b => {
          const d = JSON.parse(b?.toString('utf8') ?? 'null')?.data?.[0]
          if (!d || String(d.id).toLowerCase() !== k) return { verified: false, downloads: null }
          return { verified: d.verified === true, downloads: Number.isSafeInteger(d.totalDownloads) && d.totalDownloads >= 0 ? d.totalDownloads : null }
        })
        .catch(() => ({ verified: false, downloads: null }))) // can't tell: treated as little-known
    }
    return reputations.get(k)
  }
  const interesting = [...hookFindings.entries()].filter(([key, h]) => h.steps.length || h.scripts.length || h.analyzers.length || sdkKeys.has(key))
  await pool(interesting, limits.concurrency, async ([key, h]) => { Object.assign(h, await reputationOf(h.id)); h.sdk = sdkKeys.has(key) })
  const known = []
  for (const [, h] of interesting) reportPackage(h, findings, known)
  if (known.length) {
    findings.add({ id: 'DEP-NUGET-KNOWN-HOOKS', severity: 'info', evidence: known.slice(0, 8).join(', ').slice(0, 240),
      title: `${known.length} well-known NuGet package(s) run build steps, scripts or analyzers`,
      detail: `These run during \`dotnet build\` and in your IDE, and nothing in their build files downloads or launches anything unusual. Each has a verified ID prefix on nuget.org (or is on git-bouncer's short list of well-known analyzers), or has over ${WELL_ESTABLISHED_DOWNLOADS.toLocaleString('en-US')} downloads and runs no program or custom task of its own.` })
  }

  // 6. Coverage.
  const unresolvedList = unique(unresolved)
  if (unresolvedList.length) {
    findings.add({ id: 'DEP-NUGET-UNRESOLVED', severity: 'medium', evidence: unresolvedList.slice(0, 6).join('; ').slice(0, 240),
      title: `${unresolvedList.length} NuGet reference(s) could not be pinned to a version without running MSBuild`,
      detail: 'Their name or version comes from a property git-bouncer could not find, a property function, more definitions than it follows, or an unusual version range. Every value that could be worked out was checked; the rest were not. Treat the result as incomplete.' })
  }
  if (missing.length) {
    findings.add({ id: 'DEP-NUGET-MISSING', severity: 'medium', evidence: missing.slice(0, 6).join('; ').slice(0, 240),
      title: `${missing.length} NuGet package(s) are not on nuget.org`,
      detail: 'nuget.org has no matching version: the packages come from another feed, were never published, or were deleted, which nuget.org does to malicious packages. They were not inspected. Treat the result as incomplete, and find out where they come from.' })
  }
  if (floating.length) {
    findings.add({ id: 'DEP-NUGET-FLOATING', severity: 'low', evidence: floating.slice(0, 6).join('; ').slice(0, 240),
      title: `${floating.length} NuGet reference(s) use a floating version`,
      detail: 'A version like 1.* takes the newest match at restore time, so a restore next week can get a version that was never checked here. Today\'s match was inspected.' })
  }
  if (otherFeeds.length && refs.length) gaps.push(`packages may come from feeds other than nuget.org (${otherFeeds.slice(0, 3).join(', ')}), and only nuget.org's copies were inspected`)
  reportGaps(findings, unique(gaps))

  // 7. Everything resolved, as a NuGet lockfile outside the repo, for the OSV check in deps.js.
  // Packages that could not be downloaded go in too: nuget.org deletes malicious packages, but their
  // OSV advisories stay, so a reference to a deleted package is exactly what OSV should see.
  const forOsv = []
  const seenOsv = new Set()
  const osvAdd = (id, v) => { const k = `${id.toLowerCase()}@${v}`; if (!seenOsv.has(k)) { seenOsv.add(k); forOsv.push([id, v]) } }
  for (const p of packages.values()) {
    const r = await p.catch(() => null)
    if (r && !r.missing) osvAdd(r.id, r.version)
  }
  for (const r of refs) { const g = directGuess(parseRange(r.spec) ?? {}); if (g) osvAdd(r.id, g.norm) }
  for (const t of toolRefs) { const v = parseVersion(t.version); if (v) osvAdd(t.id, v.norm) }
  let osvLockfile = null
  let dir = null
  if (forOsv.length) {
    dir = await mkdtemp(path.join(tmpdir(), 'bouncer-nuget-'))
    const groups = {}
    for (const [id, version] of forOsv) {
      // One version of a name per group, so several versions of one package all fit.
      let i = 0
      while (groups[`resolved${i}`]?.[id]) i++
      groups[`resolved${i}`] ??= {}
      groups[`resolved${i}`][id] = { type: 'Direct', resolved: version }
    }
    osvLockfile = path.join(dir, 'packages.lock.json')
    await writeFile(osvLockfile, JSON.stringify({ version: 1, dependencies: groups }), { mode: 0o600 })
  }
  return {
    found, projects: byKind.project.length, packages: reported.size, osvLockfile,
    cleanup: async () => { if (dir) await rm(dir, { recursive: true, force: true }) },
  }
}
