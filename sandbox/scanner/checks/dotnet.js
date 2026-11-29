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
import { openSync, fstatSync, readFileSync, closeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { foldPath } from '../paths.js'
import { iocIndex, matchIocStrings, IOC_SNAPSHOT_DATE } from './iocs.js'
import { coversMsbuild, msbuildExecSeverity, nugetRefNames, urlToProgram, MSBUILD_LOLBIN } from './content.js'
import { parseJsonc, stripJsonc } from './autorun.js'
import { openZip, nugetContentHash, ZipError } from '../zip.js'
import { decodeXml, parseXml, descendants, attr, attrAll, innerText, flatText } from '../xml.js'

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
// .vcxproj, .shproj, .msbuildproj, ... (review finding C5).
const PROJECT_FILE = /\.[^./]*proj$/
// Imported automatically or by projects: .props/.targets, shared-project .projitems, and the
// <project>.user file Microsoft.Common.targets imports after the project.
const IMPORT_FILE = /\.(props|targets|projitems)$|\.[^./]*proj\.user$/

// Build-time behavior that downloads or launches something (shared with content.js's MSBUILD-EXEC).
const DOWNLOAD_WORDS = /(DownloadFile|Invoke-WebRequest|\biwr\b|DownloadString|\bcurl\b|\bwget\b)/i
const downloads = s => DOWNLOAD_WORDS.test(s) || urlToProgram(s)
// What an inline C# task does that a build step has no business doing: start processes, talk to the
// network, load or reflect into code, decode payloads. Reflection is here because it hides the rest
// ("Pro" + "cess" through Type.GetType; review finding on 1.1.0).
const INLINE_DANGER = /(\bProcess\s*\.|new\s+Process\b|ProcessStartInfo|System\.Diagnostics|WebClient|HttpClient|WebRequest|System\.Net\b|\bSocket\b|TcpClient|DownloadFile|DownloadString|Assembly\s*\.\s*Load|LoadFrom|AppDomain|Activator\s*\.|InvokeMember|GetMethod\s*\(|Type\s*\.\s*GetType\s*\(|\.Invoke\s*\(|System\.Reflection|DllImport|LibraryImport|FromBase64String|Marshal\s*\.|Environment\s*\.\s*GetEnvironmentVariable)/
const PS_DANGER = /(Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|DownloadString|DownloadFile|Invoke-Expression|\biex\b|Start-Process|-enc(odedcommand)?\b|FromBase64String)/i
const RESTORE_TARGETS = /(^|;)\s*(Restore|_GenerateRestoreGraph|_GenerateRestoreGraphProjectEntry|CollectPackageReferences|_LoadRestoreGraphEntryPoints|ResolvePackageAssets|CompileDesignTime|CollectResolvedCompilationReferencesDesignTime)\s*(;|$)/i
// A command that runs a program or script, rather than a tool everyone has.
const BINARY_REF = /\.(dll|exe|bin|so|dylib|com|scr|ps1|psm1|bat|cmd|sh|py|js|mjs|cjs|vbs|jar|msi)\b|\bdotnet(\.exe)?["']?\s+exec\b/i
const EXE_REF = /\.(dll|exe)\b/i

// MSBuild properties that run something or decide what runs (review findings C1, C2, C4).
const BUILD_EVENTS = new Set(['prebuildevent', 'postbuildevent']) // run through <Exec> by Microsoft.Common.targets
const TOOL_PROPERTY = /(toolpath|toolexe|toolfullpath|tasksassembly|taskassembly|hostpath|executablepath)$|^dotnet_host_path$/ // CscToolPath, CscToolExe, ...
const IMPORT_PROPERTY = /^(custom(before|after)[a-z]+|forceimport(before|after)[a-z]+|directory(build|packages)(props|targets)path|alternatecommonprops)$/
const RESTORE_PROPERTY = new Set(['restoresources', 'restoreadditionalprojectsources', 'restorepackagespath', 'restorefallbackfolders',
  'restoreadditionalprojectfallbackfolders', 'restoreconfigfile', 'restorerootconfigdirectory'])
const SOURCE_PROPERTY = new Set(['restoresources', 'restoreadditionalprojectsources'])
const FOLDER_PROPERTY = new Set(['restorepackagespath', 'restorefallbackfolders', 'restoreadditionalprojectfallbackfolders'])
// Tasks that write files, and where a written file runs later: an ImportAfter folder (every build of
// every project), a .props/.targets the next build imports, an auto-read response file (Directory.Build.rsp,
// MSBuild.rsp; a tool's own .rsp in obj/ is ordinary), a script or shell profile, the repo's own config.
const WRITE_TASKS = new Set(['writelinestofile', 'copy', 'move', 'unzip', 'downloadfile', 'zipdirectory'])
const SENSITIVE_DEST = /\u0000user|ImportAfter|ImportBefore|MSBuild(User)?ExtensionsPath|\.(props|targets|ps1|psm1|bat|cmd|sh|bash|zsh|profile|bashrc|zshrc)(["'\s;]|$)|Directory\.(Build|Packages)\.|(^|[\\/])MSBuild\.rsp|nuget\.config|\.git\/|\.vscode|\.devcontainer|\bAppData\b|USERPROFILE|LOCALAPPDATA|\$\(HOME\)|~\/|\/etc\/|[\\/]Startup\b/i
const TARGET_CHILDREN = new Set(['propertygroup', 'itemgroup', 'onerror'])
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

// Properties MSBuild or the environment define, which a repo may also set (the values are unioned).
const WELL_KNOWN = new Map([
  ['nugetpackageroot', PKGROOT],
  ['msbuilduserextensionspath', `${USERDIR}MSBuild/`],
  ...['msbuildextensionspath', 'msbuildextensionspath32', 'msbuildextensionspath64', 'msbuildtoolspath', 'msbuildtoolspath32',
    'msbuildtoolspath64', 'msbuildbinpath', 'msbuildsdkspath', 'msbuildtoolsroot', 'msbuildframeworktoolspath', 'netcoretargetingpackroot',
    'netcoreroot', 'dotnetroot', 'vctargetspath'].map(n => [n, SDKDIR]),
  ...['userprofile', 'home', 'appdata', 'localappdata'].map(n => [n, USERDIR]),
])

/** MSBuild's %XX escapes (%3B is ";", %24 is "$"), as MSBuild unescapes them where values are used. */
export const unescapeMsbuild = s => (s.includes('%') ? s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16))) : s)

const dirOf = rel => { const d = path.posix.dirname(rel); return d === '.' ? '' : d }

/**
 * Where a path written in a build file points, relative to the file it's written in.
 * @returns {{rel: string}|{remote: true}|{pkg: {id: string, version: string|undefined, rest: string}}|
 *   {pkgVar: {name: string, rest: string}}|{user: true}|{outside: true}|null}
 */
export function resolvePath(value, fromRel) {
  const v = unescapeMsbuild(String(value)).trim().replace(/\\/g, '/')
  if (!v) return null
  const normRel = p => {
    const out = []
    for (const seg of p.split('/')) {
      if (!seg || seg === '.') continue
      if (seg === '..') { if (!out.length) return { outside: true }; out.pop() } else out.push(seg)
    }
    return { rel: out.join('/') }
  }
  if (v.startsWith(ROOT) && !v.includes('\u0000', 1)) return normRel(v.slice(ROOT.length))
  if (v.startsWith(PKGROOT) && !v.includes('\u0000', 1)) {
    const parts = v.slice(PKGROOT.length).split('/').filter(Boolean)
    return { pkg: { id: parts[0] ?? '', version: parts[1], rest: parts.slice(2).join('/') } }
  }
  if (v.startsWith(PKGVAR) && !v.includes('\u0000', 1)) {
    const r = v.slice(PKGVAR.length)
    const slash = r.indexOf('/')
    return { pkgVar: { name: slash === -1 ? r : r.slice(0, slash), rest: slash === -1 ? '' : r.slice(slash + 1).split('/').filter(Boolean).join('/') } }
  }
  if (v.startsWith(USERDIR)) return { user: true }
  if (v.includes('\u0000')) return { outside: true }
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(v) || v.startsWith('//')) return { remote: true }
  if (/^[A-Za-z]:/.test(v) || v.startsWith('/')) return { outside: true }
  if (v.startsWith('~')) return { user: true }
  if (v.startsWith('%') || v.startsWith('$')) return { outside: true } // an environment variable, or something unexpanded
  const dir = dirOf(fromRel)
  return normRel(dir ? `${dir}/${v}` : v)
}

/** The properties MSBuild sets for each file, which no file can redefine. */
function reserved(name, file, kind) {
  if (!name.startsWith('msbuild')) return undefined
  const dir = dirOf(file)
  const base = path.posix.basename(file)
  const ext = path.posix.extname(base)
  const repo = kind === 'repo'
  switch (name) {
    case 'msbuildthisfiledirectory': case 'msbuildthisfiledirectorynoroot': return `${ROOT}/${dir ? `${dir}/` : ''}`
    case 'msbuildthisfile': return base
    case 'msbuildthisfilename': return base.slice(0, base.length - ext.length)
    case 'msbuildthisfileextension': return ext
    case 'msbuildthisfilefullpath': return `${ROOT}/${file}`
    // In the repo, a project's own folder (for an imported file, its folder is the best guess); in a
    // package, the project that uses it, which is outside the package.
    case 'msbuildprojectdirectory': case 'msbuildprojectdirectorynoroot': return repo ? `${ROOT}${dir ? `/${dir}` : ''}` : PROJDIR
    case 'msbuildprojectfullpath': return repo ? `${ROOT}/${file}` : `${PROJDIR}/project.proj`
    case 'msbuildprojectfile': return repo ? base : 'project.proj'
    case 'msbuildprojectname': return repo ? base.slice(0, base.length - ext.length) : 'project'
    case 'msbuildprojectextension': return repo ? ext : '.proj'
    case 'msbuildstartupdirectory': return PROJDIR
    default: return undefined
  }
}

/**
 * Expands $(Property) references from every definition at once: a union of values, conditions ignored,
 * so when MSBuild could pick one of several values, every one of them is checked. Memoized per
 * property, with at most MAX_CANDIDATES values per property and per expanded string, so 8^6 combinations
 * cost no more than 32 (review finding M5). Anything MSBuild has to evaluate (a property function,
 * @(items), %(metadata), a property defined nowhere here) makes the result `incomplete`, and the values
 * that could be worked out are still returned: an undefined property is empty in MSBuild, so
 * "1.0.1$(Suffix)" is checked as 1.0.1 and reported as incomplete, never dropped (review finding H1).
 */
class Expander {
  /** @param {Map<string, {text: string|null, file: string}[]>} defs  @param {'repo'|'package'} kind */
  constructor(defs, kind) {
    this.defs = defs
    this.kind = kind
    this.memo = new Map()
    this.stack = new Set()
  }

  ref(name, file, self) {
    const r = reserved(name, file, this.kind)
    if (r !== undefined) return { values: [r], incomplete: false }
    if (self && name === self.name) return { values: self.values, incomplete: false }
    return this.property(name)
  }

  property(name) {
    if (this.memo.has(name)) return this.memo.get(name)
    if (this.stack.has(name)) return { values: [''], incomplete: true } // A refers to B refers to A
    const defs = this.defs.get(name) ?? []
    let base = WELL_KNOWN.get(name)
    if (base === undefined && this.kind === 'repo' && /^pkg[a-z0-9_]+$/.test(name)) base = `${PKGVAR}${name.slice(3)}`
    if (!defs.length && base === undefined) {
      const r = { values: [''], incomplete: true }
      this.memo.set(name, r)
      return r
    }
    this.stack.add(name)
    const acc = base === undefined ? [] : [base]
    let incomplete = false
    for (const d of defs) {
      if (d.text === null) { incomplete = true; continue }
      // "$(P);more" in a later definition means the earlier value: the values collected so far.
      const r = this.expand(d.text, d.file, { name, values: acc.length ? acc.slice() : [''] })
      if (r.incomplete) incomplete = true
      for (const v of r.values) {
        if (acc.includes(v)) continue
        if (acc.length >= MAX_CANDIDATES) { incomplete = true; break }
        acc.push(v)
      }
    }
    this.stack.delete(name)
    const r = { values: acc.length ? acc : [''], incomplete }
    this.memo.set(name, r)
    return r
  }

  /** @returns {{values: string[], incomplete: boolean}} */
  expand(text, file, self = null) {
    const t = String(text ?? '')
    const segs = []
    let incomplete = false
    let i = 0
    for (;;) {
      const d = t.indexOf('$(', i)
      const lit = t.slice(i, d === -1 ? t.length : d)
      if (/[@%]\(/.test(lit)) incomplete = true
      segs.push([lit])
      if (d === -1) break
      const m = /^\$\(\s*([A-Za-z_][A-Za-z0-9_-]{0,200})\s*\)/.exec(t.slice(d, d + 210))
      if (m) {
        const r = this.ref(m[1].toLowerCase(), file, self)
        if (r.incomplete) incomplete = true
        segs.push(r.values)
        i = d + m[0].length
        continue
      }
      // A property function ($([System.IO.Path]::Combine(...)), $(Name.Replace(...))) or a registry
      // lookup: only MSBuild can evaluate it. Skip to its closing parenthesis.
      incomplete = true
      let depth = 0
      let q = null
      let j = d + 1
      for (; j < t.length; j++) {
        const c = t[j]
        if (q) { if (c === q) q = null } else if (c === '\'' || c === '"' || c === '`') q = c
        else if (c === '(') depth++
        else if (c === ')' && --depth === 0) break
      }
      segs.push([''])
      i = j + 1
      if (i >= t.length) break
    }
    let acc = ['']
    for (const seg of segs) {
      const next = []
      for (const a of acc) {
        for (const v of seg) {
          if (next.length >= MAX_CANDIDATES) { incomplete = true; break }
          if (a.length + v.length > MAX_EXPANDED) { incomplete = true; next.push((a + v).slice(0, MAX_EXPANDED)); continue }
          next.push(a + v)
        }
      }
      acc = unique(next)
    }
    return { values: acc, incomplete }
  }
}

/** A literal "expander" for files NuGet reads without MSBuild (packages.config, global.json). */
const LITERAL = { expand: t => ({ values: [String(t ?? '')], incomplete: false }) }

/** Test and review helper: expand `value` with definitions given as {name: [values]}. */
export function expandProperties(value, defsByName) {
  const defs = new Map()
  for (const [k, vs] of Object.entries(defsByName)) defs.set(k.toLowerCase(), vs.map(text => ({ text, file: 'x.props' })))
  return new Expander(defs, 'repo').expand(value, 'x.props')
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

/** Parse one MSBuild file and index the elements the checks look at. */
function makeDoc(rel, key, bytes) {
  const d = decodeXml(bytes)
  const p = parseXml(d.text)
  const doc = { rel, key, text: d.text, root: p.root, error: d.error || p.error, flat: p.root ? flatText(p.root) : '' }
  const ix = { props: [], items: [], tasks: [], usingTasks: [], targets: [], imports: [], sdks: [], projects: [], importish: [] }
  for (const el of descendants(p.root)) {
    const parent = el.parent?.local
    if (parent === 'propertygroup') {
      ix.props.push(el)
      if (IMPORT_PROPERTY.test(el.local)) ix.importish.push(el)
    } else if (parent === 'itemgroup') ix.items.push(el)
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

/** Property definitions from every file of a world, name lowercased -> definitions in file order. */
function collectDefs(world) {
  const defs = new Map()
  const add = (k, d) => { if (!defs.has(k)) defs.set(k, []); defs.get(k).push(d) }
  for (const doc of world.docs) {
    // A property whose value has child elements is MSBuild's inner XML; that is not worked out here.
    for (const el of doc.ix.props) add(el.local, { text: el.children.length ? null : el.text, file: doc.rel })
  }
  return defs
}

/** Every path an <Import>, an import-path property (CustomAfterMicrosoftCommonTargets, ...) or an <MSBuild> task names. */
function* importRefs(doc, ex) {
  for (const el of doc.ix.importish) {
    const raws = el.local === 'import' && el.parent?.local !== 'propertygroup' ? attrAll(el, 'project') : el.parent?.local === 'target' ? attrAll(el, 'projects') : [el.text]
    for (const raw of raws) {
      const r = ex.expand(raw, doc.rel)
      for (const v of r.values) {
        for (const part of v.split(';')) {
          const p = part.trim()
          if (p) yield { el, raw, res: resolvePath(p, doc.rel), incomplete: r.incomplete }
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

/** A wildcard Import (Project="$(MSBuildThisFileDirectory)*.targets"), as a matcher on folded paths. */
function globMatcher(rel) {
  const pat = foldPath(rel).split('/')
  if (pat.filter(s => s === '**').length > 2) return null
  const match = (pi, segs, si) => {
    if (pi === pat.length) return si === segs.length
    if (pat[pi] === '**') { for (let k = si; k <= segs.length; k++) if (match(pi + 1, segs, k)) return true; return false }
    return si < segs.length && wildMatch(pat[pi], segs[si]) && match(pi + 1, segs, si + 1)
  }
  return f => match(0, f.split('/'), 0)
}

/**
 * Read a world's files, following imports until nothing new turns up. A "world" is the repo, or one
 * package: {kind, docs, loaded, gaps, maxDocs, find(rel) -> keys, read(key) -> {rel, buf}|{error}, readText(key)}.
 */
function loadWorld(world, entries) {
  let pending = entries
  let ex = null
  let full = false
  for (let round = 0; round < 12; round++) {
    for (const key of pending) {
      if (world.loaded.has(key)) continue
      if (world.docs.length >= world.maxDocs) {
        if (!full) world.gaps.push(`more than ${world.maxDocs} MSBuild files import each other; only the first ${world.maxDocs} were read`)
        full = true
        break
      }
      world.loaded.add(key)
      const r = world.read(key)
      if (r.error) { world.gaps.push(`${key} could not be read (${r.error})`); continue }
      const doc = makeDoc(r.rel, key, r.buf)
      if (doc.error) world.gaps.push(`${r.rel} is not valid XML (${doc.error}), so it was only partly checked`)
      world.docs.push(doc)
    }
    ex = new Expander(collectDefs(world), world.kind)
    pending = []
    if (full) break
    for (const doc of world.docs) {
      for (const t of importRefs(doc, ex)) {
        if (t.res?.rel === undefined) continue
        for (const key of world.find(t.res.rel)) if (!world.loaded.has(key)) pending.push(key)
      }
    }
    pending = unique(pending)
    if (!pending.length) break
  }
  return ex
}

/** One build step: what runs, where, and how worrying it is. */
function step(kind, doc, el, evidence, flags) {
  return { kind, doc, file: doc.rel, el, target: el?.parent?.local === 'target' ? el.parent : null, evidence: String(evidence).slice(0, 200),
    dangerous: false, binary: false, code: false, exe: false, ...flags }
}

/** An Exec command or a build event: expanded, then checked for downloads, LOLBins and the programs it runs. */
function commandStep(kind, doc, el, raw, ex) {
  const r = ex.expand(raw, doc.rel)
  const all = [raw, ...r.values.map(unescapeMsbuild)]
  return step(kind, doc, el, kind === 'event' ? `<${el.name}>${raw.trim().slice(0, 160)}` : `<${el.name} Command="${raw.slice(0, 160)}"`, {
    dangerous: all.some(c => downloads(c) || MSBUILD_LOLBIN.test(c)),
    // A program or script, a file next to the build file, or a command that can't be worked out.
    binary: r.incomplete || all.some(c => BINARY_REF.test(c) || c.includes(ROOT)),
    exe: all.some(c => EXE_REF.test(c)),
  })
}

function taskSteps(world, doc, el, ex, out) {
  const t = el.local
  if (t === 'exec') for (const c of attrAll(el, 'command')) out.steps.push(commandStep('exec', doc, el, c, ex))
  if (t === 'downloadfile') {
    // In a package, a download during the build is the campaign's first stage; in the repo it is MSBUILD-DOWNLOAD.
    out.steps.push(step('download', doc, el, `<DownloadFile SourceUrl="${attr(el, 'sourceurl') ?? ''}"`, { dangerous: world.kind === 'package' }))
  }
  if (WRITE_TASKS.has(t)) {
    for (const d of ['file', 'destinationfiles', 'destinationfolder'].flatMap(a => attrAll(el, a))) {
      const r = ex.expand(d, doc.rel)
      if ([d, ...r.values.map(unescapeMsbuild)].some(c => SENSITIVE_DEST.test(c))) {
        out.steps.push(step('write', doc, el, `<${el.name} ${d.slice(0, 160)}`, { dangerous: true, code: true }))
        break
      }
    }
  }
  if (t === 'xsltransformation' && /^\s*true\s*$/i.test(attr(el, 'usetrustedsettings') ?? '')) {
    out.steps.push(step('xsl', doc, el, `<${el.name} UseTrustedSettings="true"`, { code: true })) // trusted XSLT runs the stylesheet's scripts
  }
  for (const a of ['toolpath', 'toolexe']) {
    for (const v of attrAll(el, a)) if (v.trim()) out.steps.push(step('tool', doc, el, `<${el.name} ${a}="${v.slice(0, 160)}"`, { binary: true, exe: true, value: v }))
  }
}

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
          const res = resolvePath(v, doc.rel)
          for (const key of res?.rel === undefined ? [] : world.find(res.rel)) {
            const t = world.readText(key)
            if (t !== null) { code += `\n${t}`; got = true }
          }
        }
        if (!got) unread = true
      }
    }
    if (unread) world.gaps.push(`${doc.rel}: an inline task's code is in a file git-bouncer could not read`)
    out.steps.push(step('inline', doc, el, evidence, { code: true, dangerous: INLINE_DANGER.test(code) }))
    return
  }
  if (!file && !name) return
  // Re-declaring one of MSBuild's own tasks from MSBuild's own folder runs nothing new. A DLL of the
  // same name shipped next to the build file does.
  const shipped = file !== '' && ex.expand(file, doc.rel).values.some(v => !v.startsWith(SDKDIR))
  if ((MSBUILD_TASK_ASSEMBLY.test(file) && !shipped) || (!file && /^Microsoft\.Build\.Tasks(\.|,|$)/i.test(name))) return
  out.steps.push(step('task', doc, el, evidence, { code: true }))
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
  for (const doc of world.docs) {
    const start = out.steps.length
    const ix = doc.ix
    if (doc.error && /<\s*(Exec|UsingTask|DownloadFile|MSBuild|Import|WriteLinesToFile|XslTransformation)\b|(Pre|Post)BuildEvent|Tool(Path|Exe)\b/i.test(doc.text)) {
      // Not valid XML, so MSBuild should refuse to load it; but if git-bouncer's reading is wrong, the
      // file could still run. Count it as a step that runs something, judged on its raw text.
      out.steps.push(step('unparsed', doc, null, `${doc.rel}: ${doc.error}`, {
        dangerous: MSBUILD_LOLBIN.test(doc.text) || downloads(doc.text), binary: true, code: true, exe: EXE_REF.test(doc.text) }))
    }
    for (const el of ix.props) {
      const v = el.text.trim()
      if (!v && !el.children.length) continue
      if (BUILD_EVENTS.has(el.local)) out.steps.push(commandStep('event', doc, el, el.children.length ? innerText(el) : el.text, ex))
      else if (TOOL_PROPERTY.test(el.local)) out.steps.push(step('tool', doc, el, `<${el.name}>${v.slice(0, 160)}`, { binary: true, exe: true, value: el.text }))
      else if (RESTORE_PROPERTY.has(el.local)) out.restoreProps.push({ doc, el })
    }
    for (const el of ix.items) if (el.local === 'analyzer') for (const inc of attrAll(el, 'include')) out.analyzers.push({ doc, el, include: inc })
    for (const el of ix.tasks) taskSteps(world, doc, el, ex, out)
    for (const el of ix.usingTasks) usingTaskStep(world, doc, el, ex, out)
    for (const t of importRefs(doc, ex)) {
      const r = t.res
      if (!r) continue
      const isTask = t.el.parent?.local === 'target'
      if (r.remote) {
        out.steps.push(step('remote-import', doc, t.el, `<${t.el.name} ${isTask ? 'Projects' : 'Project'}="${t.raw.slice(0, 160)}"`, { dangerous: true, binary: true, code: true }))
      } else if (r.pkg || r.pkgVar) out.pkgImports.push({ doc, ...r })
      else if (isTask) {
        // <MSBuild Projects="..."> runs another project's targets. Inside the world it was followed like
        // an import; the project itself, or the user's own project references, are ordinary.
        const self = /\$\(\s*MSBuild(Project|ThisFile)(FullPath|File)\s*\)|@\(\s*_?\w*ProjectReference\w*\s*\)/i.test(t.raw) || r.outside
        if (!self && (r.rel === undefined || !world.find(r.rel).length)) out.steps.push(step('msbuild', doc, t.el, `<MSBuild Projects="${t.raw.slice(0, 160)}"`, {}))
      } else if (world.kind === 'package' && t.incomplete && r.rel !== undefined && !world.find(r.rel).length) {
        out.steps.push(step('import', doc, t.el, `<Import Project="${t.raw.slice(0, 160)}"`, {})) // imports a file it names at run time
      }
    }
    // The whole file's text, as 1.0's checks read it: a LOLBin anywhere, or a download next to a command.
    const own = out.steps.slice(start)
    if (own.length && doc.root) {
      const lol = MSBUILD_LOLBIN.test(doc.flat)
      const fetches = downloads(doc.flat)
      for (const s of own) if (lol || (fetches && ['exec', 'event', 'download'].includes(s.kind))) s.dangerous = true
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
  return out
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
    .some(v => { const r = resolvePath(v, doc.rel); return r?.rel !== undefined && world.find(r.rel).length > 0 })
  for (const [doc, steps] of byDoc) {
    const rel = doc.rel
    const of = k => steps.filter(s => s.kind === k)
    const severe = list => list.some(s => s.dangerous || s.exe)
    if (of('download').length && !of('exec').length) {
      findings.add({ id: 'MSBUILD-DOWNLOAD', severity: urlToProgram(doc.flat) || /\b(curl|wget|iwr|Invoke-WebRequest|DownloadString)\b/i.test(doc.flat) ? 'high' : 'medium', file: rel,
        evidence: of('download')[0].evidence,
        title: 'Build file downloads a file during the build',
        detail: 'MSBuild\'s DownloadFile task fetches something from the internet whenever this project builds, including the design-time builds Visual Studio, Rider and C# Dev Kit run when the project is opened.' })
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
    for (const s of of('write')) {
      findings.add({ id: 'MSBUILD-WRITE-PERSIST', severity: 'high', file: rel, evidence: s.evidence,
        title: 'Build file writes a file that later builds or tools will run',
        detail: 'This build step writes into a folder MSBuild imports automatically (ImportAfter, the user-wide MSBuild folder), a .props/.targets/.rsp file, a script, or a config file, so what it writes runs again later, in other projects too.' })
    }
    for (const s of of('remote-import')) {
      findings.add({ id: 'MSBUILD-REMOTE-IMPORT', severity: 'high', file: rel, evidence: s.evidence,
        title: 'Build file imports MSBuild code from a network share or URL',
        detail: 'On Windows, MSBuild opens UNC and WebDAV paths (\\\\server\\share\\x.targets) like local files, so this build runs code from another machine that this check can\'t see. Opening the share can also send your Windows credentials (an NTLM hash) to that server.' })
    }
    // Files content.js doesn't read as MSBuild (a .cfg or .tasks file pulled in by an Import) get MSBUILD-EXEC here.
    const run = steps.filter(s => ['exec', 'task', 'inline', 'unparsed', 'msbuild'].includes(s.kind))
    if (coversMsbuild(path.posix.basename(foldPath(rel)), doc.text)) {
      // content.js judged this file on its raw text. When decoding references (-&#101;nc) or expanding
      // properties ($(T) is a committed DLL) shows a download, a LOLBin or a program, say so (review M3).
      const execs = run.filter(s => s.kind === 'exec' && (s.dangerous || s.exe))
      if (execs.length && msbuildExecSeverity(doc.text).severity !== 'high') {
        findings.add({ id: 'MSBUILD-EXEC', severity: 'high', file: rel, evidence: execs[0].evidence,
          title: 'Build file runs a program, a download or a LOLBin once its properties and escapes are worked out',
          detail: 'Read as MSBuild reads it (character references decoded, $(Properties) expanded), this <Exec> downloads, uses encoded PowerShell or a LOLBin, or runs a DLL/EXE, on every `dotnet build` and in the design-time builds an IDE runs when the project is opened.' })
      }
    } else {
      if (run.length) {
        findings.add({ id: 'MSBUILD-EXEC', severity: severe(run) ? 'high' : 'medium', file: rel, evidence: run[0].evidence,
          title: 'A file imported into the build runs commands or loads custom tasks',
          detail: 'This file doesn\'t look like a build file, but a project imports it (an <Import>, a property such as CustomAfterMicrosoftCommonTargets, or an <MSBuild> task), so MSBuild runs its targets on `dotnet build` and in the design-time builds an IDE runs when the project is opened.' })
      }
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
  for (const doc of world.docs) {
    for (const el of doc.ix.items) {
      if (el.local !== 'projectreference' || !attrAll(el, 'outputitemtype').some(v => /\banalyzer\b/i.test(v))) continue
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
      const res = resolvePath(item, doc.rel)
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
 * Read one .nupkg as data: its dependencies, everything its build files run (following their imports to
 * any file in the package), its install scripts and its analyzers.
 * @param {{extra?: string[], budget?: {left: number}}} [opts] extra: paths in the package that the repo
 *   imports directly ($(NuGetPackageRoot)id/version/path); budget: text left to read across all packages.
 */
export function inspectPackage(buf, id, version, ioc, { extra = [], budget = null } = {}) {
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
    const byFold = new Map() // folded NuGet name -> keys
    const byKey = new Map() // key -> {entry, norm}
    let nuspec = null
    const entries = []
    for (const e of z.entries) {
      const norm = entryName(e.name)
      const fold = foldPath(norm)
      let key = norm
      for (let n = 2; byKey.has(key); n++) key = `${norm}#${n}` // two entries with one name: both are read
      byKey.set(key, { entry: e, norm })
      if (!byFold.has(fold)) byFold.set(fold, [])
      byFold.get(fold).push(key)
      const parts = fold.split('/')
      const fileName = parts.at(-1)
      const c = ioc.files.get(fileName)
      if (c) {
        iocFindings.push({ id: 'IOC-MATCH', severity: 'critical', evidence: `${id} ${version}: ${e.name}`.slice(0, 240),
          title: `NuGet package ${id} contains a file named in ${c.campaign} reporting`, detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
      }
      if (parts.length === 1 && fileName.endsWith('.nuspec')) { nuspec ??= e; continue }
      if (parts[0] === 'analyzers' && fileName.endsWith('.dll')) analyzers.push(norm)
      if (BUILD_FOLDERS.has(parts[0]) && /\.(props|targets)$/.test(fileName)) entries.push(key)
      else if (parts[0] === 'tools' && /^(init|install|uninstall)\.ps1$/.test(fileName)) {
        const text = decodeXml(z.read(e)).text
        if (budget) budget.left -= text.length
        textHits(text, norm)
        scripts.push({ file: norm, dangerous: PS_DANGER.test(text), evidence: (text.match(PS_DANGER) || [''])[0] })
      }
    }
    if (nuspec === null) return { error: 'the package has no .nuspec' }
    const spec = parseXml(decodeXml(z.read(nuspec)).text)
    if (spec.error) return { error: `its .nuspec is not valid XML (${spec.error})` }
    const deps = []
    for (const el of descendants(spec.root)) {
      if (el.local !== 'dependency') continue
      const depId = attr(el, 'id')
      if (depId && NUGET_ID.test(depId)) deps.push([depId, attr(el, 'version') ?? ''])
    }
    for (const p of extra) for (const k of byFold.get(foldPath(entryName(p))) ?? []) entries.push(k)

    const world = {
      kind: 'package', docs: [], loaded: new Set(), gaps, maxDocs: MAX_PACKAGE_DOCS,
      find: rel => {
        if (/[*?]/.test(rel)) { const m = globMatcher(rel); return m ? [...byFold.keys()].filter(m).flatMap(f => byFold.get(f)) : [] }
        return byFold.get(foldPath(rel)) ?? []
      },
      read: key => {
        const hit = byKey.get(key)
        if (!hit) return { error: 'not in the package' }
        if (budget && budget.left <= 0) return { error: 'the inspection budget for all packages was used up' }
        const b = z.read(hit.entry)
        if (budget) budget.left -= b.length
        return { rel: hit.norm, buf: b }
      },
      readText: key => { const r = world.read(key); return r.buf ? decodeXml(r.buf).text : null },
    }
    world.ex = loadWorld(world, unique(entries))
    for (const doc of world.docs) textHits(doc.text, doc.rel)
    const a = analyzeWorld(world, world.ex)
    for (const x of a.analyzers) analyzers.push(`${x.doc.rel}: ${x.include}`)
    return { steps: a.steps.map(({ doc, el, target, ...s }) => s), scripts, analyzers, iocFindings, deps, gaps: unique(gaps) }
  } catch (e) {
    if (e instanceof ZipError) return { error: e.message }
    throw e
  }
}

/** Test and review helper: what one MSBuild file, standing alone as a package build file, runs. */
export function analyzeMsbuild(text) {
  const world = {
    kind: 'package', docs: [], loaded: new Set(), gaps: [], maxDocs: 1,
    find: () => [], read: () => ({ rel: 'build/x.targets', buf: Buffer.from(String(text)) }), readText: () => null,
  }
  world.ex = loadWorld(world, ['build/x.targets'])
  const a = analyzeWorld(world, world.ex)
  const steps = a.steps.map(({ doc, el, target, ...s }) => s)
  return { steps, runs: steps.length > 0, dangerous: steps.some(s => s.dangerous), analyzers: a.analyzers.map(x => x.include), restoreHooks: a.restoreHooks.flatMap(h => h.names), gaps: world.gaps }
}

/**
 * Findings for one inspected package, now that its reputation is known. Three tiers:
 *  - verified: a verified ID prefix on nuget.org (or the short well-known analyzer list): noted;
 *  - well established: unverified, at least WELL_ESTABLISHED_DOWNLOADS downloads: running a program or a
 *    custom task it ships is a warning (download counts can be inflated); plain commands, scripts and
 *    analyzers are noted;
 *  - little-known: running a program it ships is a FAIL (the campaign's shape), anything else that runs is a warning.
 * Whatever the tier, a step that downloads, decodes or launches something is a FAIL.
 */
function reportPackage(h, findings, known) {
  const label = `${h.id} ${h.version}${h.via ? ` (needed by ${h.via})` : ''}`
  const knownAs = `${h.id} ${h.version}`
  const tier = h.verified ? 'verified' : h.downloads >= WELL_ESTABLISHED_DOWNLOADS ? 'popular' : 'little'
  const seen = h.downloads === null || h.downloads === undefined ? 'its download count could not be checked' : `${h.downloads.toLocaleString('en-US')} downloads on nuget.org`
  const note = () => { if (!known.includes(knownAs)) known.push(knownAs) }
  const steps = h.steps
  const dangerous = steps.filter(s => s.dangerous)
  const programs = steps.filter(s => s.binary && !s.dangerous)
  const tasks = steps.filter(s => s.code && !s.binary && !s.dangerous)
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
      detail: `${runs} A little-known package running a program it ships (a DLL, an EXE, a script, a replacement compiler) is the shape of the fake .NET take-home campaign. Its owner is not verified on nuget.org, and it has ${seen}. Read these files before building.` })
  } else if (programs.length || (tasks.length && tier === 'popular')) {
    const s = programs[0] ?? tasks[0]
    findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: 'medium', file: h.file, evidence: show(s),
      title: programs.length ? `NuGet package "${h.id}" runs a program it ships on every build, and its owner is not verified` : `NuGet package "${h.id}" runs custom build tasks it ships, and its owner is not verified`,
      detail: `${runs} It is widely used (${seen}), which is why this is a warning and not a FAIL, but download counts can be inflated and its owner is not verified on nuget.org. Check that this is the package you meant to use.` })
  } else if (steps.length && tier === 'little') {
    findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: 'medium', file: h.file, evidence: show(tasks[0] ?? steps[0]),
      title: `Little-known NuGet package "${h.id}" runs commands or custom tasks during the build`,
      detail: `${runs} Its owner is not verified on nuget.org, and it has ${seen}. Read these files before building.` })
  } else if (steps.length) note()
  if (h.scripts.length) {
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
  const byKind = { project: [], imports: [], packagesConfig: [], lock: [], nugetConfig: [], globalJson: [], tools: [], rsp: [] }
  for (const rel of files) {
    const base = path.posix.basename(foldPath(rel))
    if (PROJECT_FILE.test(base)) byKind.project.push(rel)
    else if (IMPORT_FILE.test(base)) byKind.imports.push(rel)
    else if (base === 'packages.config') byKind.packagesConfig.push(rel)
    else if (base === 'packages.lock.json') byKind.lock.push(rel)
    else if (base === 'nuget.config') byKind.nugetConfig.push(rel)
    else if (base === 'global.json') byKind.globalJson.push(rel)
    else if (base === 'dotnet-tools.json') byKind.tools.push(rel)
    else if (base === 'directory.build.rsp') byKind.rsp.push(rel)
  }
  const found = byKind.project.length + byKind.packagesConfig.length + byKind.tools.length > 0
  // Not a .NET repo. (A walk that hit its cap here is already SCAN-TRUNCATED from the content checks,
  // which use the same budget.)
  if (!found && !byKind.nugetConfig.length && !byKind.imports.length && !byKind.globalJson.length && !byKind.rsp.length) {
    return { found: false, projects: 0, packages: 0, osvLockfile: null, cleanup: async () => {} }
  }

  // 1. The repo's MSBuild files, and every file they import.
  const globs = new Map()
  const repo = {
    kind: 'repo', docs: [], loaded: new Set(), gaps, maxDocs: MAX_REPO_DOCS,
    find: rel => {
      if (!/[*?]/.test(rel)) return byFold.get(foldPath(rel)) ?? []
      if (!globs.has(rel)) {
        const m = globMatcher(rel)
        globs.set(rel, m ? [...byFold.keys()].filter(m).slice(0, 1000).flatMap(f => byFold.get(f)) : [])
      }
      return globs.get(rel)
    },
    read: rel => { const r = readBytes(path.join(root, rel)); return r.error ? r : { rel, buf: r.buf } },
    readText: rel => { const r = readBytes(path.join(root, rel)); return r.buf ? decodeXml(r.buf).text : null },
  }
  // Directory.Build.rsp: its -p: properties are global properties, which win over the project's own.
  const rspSeen = new Set()
  const rspQueue = [...byKind.rsp]
  while (rspQueue.length && rspSeen.size < 32) {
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
    repo.loaded.add(rel)
    repo.docs.push(makeDoc(rel, rel, Buffer.from(`<Project><PropertyGroup>${xml}</PropertyGroup></Project>`)))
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
  repo.ex = loadWorld(repo, [...byKind.project, ...byKind.imports])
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
          if (v === '' && (sx.incomplete || String(raw).trim() !== '')) continue // empty only because something wasn't defined
          push(v)
        }
      }
    }
  }
  const childTexts = (el, name) => el.children.filter(c => c.local === name).map(c => c.text)

  // 2. Package references and SDKs. With central package management the version lives in a
  // <PackageVersion>; VersionOverride and Version are both checked.
  const central = new Set()
  for (const doc of repo.docs) {
    for (const el of doc.ix.items) {
      if (el.local !== 'packageversion') continue
      const specs = [...attrAll(el, 'version'), ...childTexts(el, 'version')]
      for (const rawId of [...attrAll(el, 'include'), ...attrAll(el, 'update')]) {
        addRef(rawId, specs, doc.rel, 'PackageVersion', ex)
        for (const i of ex.expand(rawId, doc.rel).values) central.add(unescapeMsbuild(i).trim().toLowerCase())
      }
    }
  }
  const sdks = []
  for (const doc of repo.docs) {
    for (const el of doc.ix.items) {
      if (!['packagereference', 'globalpackagereference', 'packagedownload'].includes(el.local)) continue
      const tag = el.local === 'packagereference' ? 'PackageReference' : el.local === 'packagedownload' ? 'PackageDownload' : 'GlobalPackageReference'
      const specs = [...attrAll(el, 'versionoverride'), ...attrAll(el, 'version'), ...childTexts(el, 'versionoverride'), ...childTexts(el, 'version')]
      for (const rawId of attrAll(el, 'include')) {
        if (!specs.length && tag === 'PackageReference' && ex.expand(rawId, doc.rel).values.every(v => central.has(unescapeMsbuild(v).trim().toLowerCase()))) continue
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
  for (const rel of byKind.packagesConfig) {
    const t = repo.readText(rel)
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
    const t = repo.readText(rel)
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
      findings.add({ id: 'DOTNET-SDK-PATH', severity: 'high', file: rel, evidence: paths.slice(0, 4).join(', ').slice(0, 200),
        title: 'global.json makes `dotnet` look for the .NET SDK in folders this repo chooses',
        detail: '`sdk.paths` tells the dotnet command where to find the .NET SDK. Pointed at a folder in the repo, every `dotnet` command (build, restore, test, even `dotnet --version`) runs SDK code the repo supplied.' })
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
    const t = repo.readText(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    let m
    try { m = parseJsonc(t) } catch { gaps.push(`${rel} is not valid JSON`); continue }
    for (const [n, v] of Object.entries(m?.tools && typeof m.tools === 'object' ? m.tools : {})) {
      if (NUGET_ID.test(n)) toolRefs.push({ id: n, version: typeof v?.version === 'string' ? v.version : null, file: rel })
    }
  }
  if (toolRefs.length) {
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
    const t = repo.readText(rel)
    if (t === null) { gaps.push(`${rel} could not be read`); continue }
    const p = parseXml(t)
    if (p.error) gaps.push(`${rel} is not valid XML (${p.error}), so it was only partly checked`)
    if (p.root) for (const feed of nugetConfigFindings(rel, p.root, findings, dirs)) otherFeeds.push(feed) // no push(...): the repo controls the count
  }

  // Files the repo imports from inside NuGet packages ($(NuGetPackageRoot)id/version/..., $(PkgId)): read
  // as part of that package. A package nothing references is added, so it is downloaded and read.
  const pkgExtras = new Map() // id lowercased -> [{version, rest}]
  const addExtra = (id, version, rest) => {
    const k = id.toLowerCase()
    if (!pkgExtras.has(k)) pkgExtras.set(k, [])
    pkgExtras.get(k).push({ version: version ? parseVersion(version)?.norm ?? version.toLowerCase() : null, rest })
  }
  for (const imp of analysis.pkgImports) {
    if (imp.pkg) {
      if (!NUGET_ID.test(imp.pkg.id)) { unresolved.push(`a file imported from the NuGet package folder ${imp.pkg.id.slice(0, 60)} (${imp.doc.rel})`); continue }
      addExtra(imp.pkg.id, imp.pkg.version, imp.pkg.rest)
      if (!refs.some(r => r.id.toLowerCase() === imp.pkg.id.toLowerCase()) && parseVersion(imp.pkg.version)) addRef(imp.pkg.id, [`[${imp.pkg.version}]`], imp.doc.rel, 'Import', LITERAL)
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
    // Download and inspect one id@version once, however many references lead to it.
    const fetchPackage = (id, v) => {
      const key = `${id.toLowerCase()}@${v}`
      if (!packages.has(key)) {
        if (packages.size >= limits.maxPackages) { capped = true; return null }
        const extra = (pkgExtras.get(id.toLowerCase()) ?? []).filter(x => !x.version || x.version === v).map(x => x.rest)
        packages.set(key, get(nupkgUrl(id.toLowerCase(), v), limits.maxPackageBytes).then(buf => {
          if (buf === null) return { key, missing: true }
          let hash = null
          try { hash = nugetContentHash(buf) } catch { /* the inspection reports the broken archive */ }
          return { key, id, version: v, hash, result: inspectPackage(buf, id, v, ioc, { extra, budget }) }
        }))
      }
      return packages.get(key)
    }

    let frontier = refs.map(r => ({ id: r.id, spec: r.spec, via: null, file: r.file, hash: r.hash, sdk: r.sdk === true }))
    const asked = new Set()
    while (frontier.length && !capped) {
      const next = []
      const wave = frontier.filter(q => {
        const k = `${q.id.toLowerCase()}|${q.spec}|${q.hash ?? ''}|${q.sdk}`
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
          if (reported.has(got.key)) return
          reported.add(got.key)
          const r = got.result
          if (r.error) { gaps.push(`${q.id} ${got.version} could not be inspected (${r.error})`); return }
          for (const g of r.gaps) gaps.push(`${q.id} ${got.version}: ${g}`)
          for (const f of r.iocFindings) findings.add({ ...f, file: q.file })
          hookFindings.set(got.key, { ...r, id: q.id, version: got.version, via: q.via, file: q.file })
          for (const [depId, depSpec] of r.deps) {
            const c = ioc.nuget.get(depId.toLowerCase())
            if (c && !iocDeps.has(depId.toLowerCase())) {
              iocDeps.add(depId.toLowerCase())
              findings.add({ id: 'IOC-MATCH', severity: 'critical', file: q.file, evidence: `NuGet package: ${depId} (needed by ${q.id} ${got.version})`,
                title: `Depends on a NuGet package named in ${c.campaign} reporting`, detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
            }
            next.push({ id: depId, spec: depSpec, via: `${q.id} ${got.version}`, file: q.file, sdk: false })
          }
        } catch (e) {
          if (e instanceof FeedError) gaps.push(`${q.id}: ${e.message}`)
          else if (e instanceof SyntaxError) gaps.push(`${q.id}: nuget.org sent a version list that is not valid JSON`)
          else throw e
        }
      })
      frontier = next
    }
    if (capped) gaps.push(`more than ${limits.maxPackages} NuGet packages are involved; only the first ${limits.maxPackages} were inspected`)
    if (budget.left <= 0) gaps.push(`the packages' build files passed ${size(limits.inspectBytes)} in total, so later packages were not fully read`)
  }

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
