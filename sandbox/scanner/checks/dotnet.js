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
//  1. finds every .NET file in the repo and reads it as TEXT: nothing here runs MSBuild or dotnet, and
//     nothing is evaluated (versions written as $(Property) are looked up in simple PropertyGroups);
//  2. checks the repo's own NuGet config, SDK choice, analyzers and build hooks;
//  3. resolves every package reference against nuget.org (only nuget.org: never a feed the repo
//     names), downloads each package and reads its build files, PowerShell scripts and analyzers as
//     data, following each package's own dependencies the way NuGet does (lowest applicable version);
//  4. writes everything it resolved into a NuGet lockfile outside the repo, so the OSV known-malware
//     check (deps.js) covers .NET packages even when the repo has no packages.lock.json.
//
// Everything that couldn't be looked at (a version that can't be resolved without MSBuild, a feed
// other than nuget.org, a download that failed, a cap) is a coverage gap, never silence.

import { readdir, open, mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { foldPath } from '../paths.js'
import { iocIndex, matchIocStrings, IOC_SNAPSHOT_DATE } from './iocs.js'
import { decode } from './content.js'
import { parseJsonc } from './autorun.js'
import { openZip, nugetContentHash, ZipError } from '../zip.js'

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
})

const MAX_FILE_BYTES = 16 * 1024 * 1024
const MAX_PACKAGE_TEXT = 4 * 1024 * 1024 // per build file / script read out of a package

// Unverified packages whose analyzers and build files are well known and expected. Only trusted when
// nothing in them looks dangerous, and only as downloaded from nuget.org. Additions need a reason.
const KNOWN_UNVERIFIED = new Map([
  ['stylecop.analyzers', 'the standard C# style analyzers, used by a large share of .NET projects'],
  ['nunit.analyzers', 'the analyzers that ship with NUnit, the second most used .NET test framework'],
])

// A package with this many downloads on nuget.org is well established. Its build steps, scripts and
// analyzers are only noted (unless they download or launch something). The campaigns this check is for
// used brand-new packages with a few hundred downloads; MinVer, Shouldly or PolySharp have tens of millions.
// Download counts can be inflated, which is why the dangerous shapes are checked whatever the count.
export const WELL_ESTABLISHED_DOWNLOADS = 1_000_000

// The SDKs that ship with the .NET SDK itself (not downloaded from NuGet).
const BUILTIN_SDK = /^microsoft\.net\.sdk(\.[a-z0-9]+)*$/i
const NUGET_HOSTS = /^(api\.nuget\.org|www\.nuget\.org|nuget\.org)$/i
const NUGET_ID = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/
const PROJECT_FILE = /\.(csproj|fsproj|vbproj|proj)$/
const IMPORT_FILE = /\.(props|targets)$/

// Build-time behavior that downloads or launches something (shared with content.js's MSBUILD-EXEC).
const MSBUILD_DOWNLOAD = /(DownloadFile|Invoke-WebRequest|\biwr\b|DownloadString|\bcurl\b|\bwget\b|https?:\/\/[^"'<\s]+\.(exe|dll|ps1|zip|msi|bat|cmd))/i
const MSBUILD_LOLBIN = /\b(rundll32|regsvr32|mshta|certutil|bitsadmin|wscript|cscript|osk\.exe)\b|powershell(\.exe)?\s+(-\w+\s+)*-(e|enc|encodedcommand)\b/i
const INLINE_DANGER = /(Process\.Start|ProcessStartInfo|WebClient|HttpClient|DownloadFile|DownloadString|Assembly\.Load|DllImport|Convert\.FromBase64String|Marshal\.GetDelegateForFunctionPointer)/
const PS_DANGER = /(Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|DownloadString|DownloadFile|Invoke-Expression|\biex\b|Start-Process|-enc(odedcommand)?\b|FromBase64String)/i
const RESTORE_TARGETS = /(^|;)\s*(Restore|_GenerateRestoreGraph|_GenerateRestoreGraphProjectEntry|CollectPackageReferences|_LoadRestoreGraphEntryPoints|ResolvePackageAssets|CompileDesignTime|CollectResolvedCompilationReferencesDesignTime)\s*(;|$)/i

class FeedError extends Error {}

const size = n => (n >= 1024 * 1024 ? `${Math.round(n / 1024 / 1024)} MiB` : `${n} bytes`)

// --- text helpers ---------------------------------------------------------------------------------

/** Remove XML comments. indexOf, not a regex: an unclosed "<!--" repeated a million times stays linear. */
export function stripXmlComments(text) {
  let out = ''
  let i = 0
  for (;;) {
    const a = text.indexOf('<!--', i)
    if (a === -1) return out + text.slice(i)
    out += text.slice(i, a)
    const b = text.indexOf('-->', a + 4)
    if (b === -1) return out
    i = b + 3
  }
}

const unescapeXml = s => s.replace(/&(lt|gt|amp|quot|apos|#\d{1,7}|#x[0-9a-fA-F]{1,6});/g, (_, e) => {
  if (e === 'lt') return '<'
  if (e === 'gt') return '>'
  if (e === 'amp') return '&'
  if (e === 'quot') return '"'
  if (e === 'apos') return '\''
  const cp = e[1] === 'x' ? Number.parseInt(e.slice(2), 16) : Number.parseInt(e.slice(1), 10)
  return cp <= 0x10ffff ? String.fromCodePoint(cp) : ''
})

/** Attributes of one start tag, keys lowercased (MSBuild treats them case-insensitively). */
function attrs(s) {
  const out = {}
  for (const m of s.matchAll(/([A-Za-z_][\w.:-]{0,100})\s*=\s*(?:"([^"]{0,4000})"|'([^']{0,4000})')/g)) out[m[1].toLowerCase()] = unescapeXml(m[2] ?? m[3])
  return out
}

/**
 * Every <Tag ...> or <Tag ...>body</Tag> for the given tag names (case-insensitive). Bounded: a start
 * tag is at most 4,000 characters and a body at most 8,000, so hostile input can't make this slow.
 * @returns {{tag: string, attrs: object, body: string, index: number}[]}
 */
function elements(text, names) {
  const out = []
  const re = new RegExp(`<\\s*(${names.join('|')})(?=[\\s/>])([^>]{0,4000}?)(\\/?)\\s*>`, 'gi')
  const closers = new Map(names.map(n => [n.toLowerCase(), new RegExp(`<\\/\\s*${n}\\s*>`, 'i')]))
  for (const m of text.matchAll(re)) {
    let body = ''
    if (!m[3]) {
      const rest = text.slice(m.index + m[0].length, m.index + m[0].length + 8000)
      const close = rest.search(closers.get(m[1].toLowerCase()))
      if (close !== -1) body = rest.slice(0, close)
    }
    out.push({ tag: m[1], attrs: attrs(m[2]), body, index: m.index })
  }
  return out
}

/** The text of a simple child element, <Version>1.2.3</Version>. */
const childText = (body, name) => {
  const m = body.match(new RegExp(`<\\s*${name}\\b[^>]{0,2000}>([^<]{0,2000})<\\/\\s*${name}\\s*>`, 'i'))
  return m ? unescapeXml(m[1]).trim() : null
}

/** Every <Name>value</Name> inside <PropertyGroup> blocks, into `props` (name lowercased -> Set of values). */
function collectProperties(text, props) {
  // Index-based: each block is sliced once, so the whole pass is linear in the file's size.
  const openRe = /<\s*PropertyGroup\b[^>]{0,4000}>/gi
  const closeRe = /<\/\s*PropertyGroup\s*>/gi
  for (let m = openRe.exec(text); m; m = openRe.exec(text)) {
    closeRe.lastIndex = openRe.lastIndex
    const c = closeRe.exec(text)
    const block = text.slice(openRe.lastIndex, c ? c.index : text.length)
    for (const p of block.matchAll(/<\s*([A-Za-z_][\w.-]{0,100})\b[^>]{0,2000}>([^<]{0,2000})<\/\s*\1\s*>/g)) {
      const k = p[1].toLowerCase()
      if (!props.has(k)) props.set(k, new Set())
      if (props.get(k).size < 8) props.get(k).add(unescapeXml(p[2]).trim())
    }
    if (!c) return
    openRe.lastIndex = closeRe.lastIndex
  }
}

/** The inside of every <name>...</name> section, joined (nuget.config sections). Linear, like the above. */
function sections(text, name) {
  const openRe = new RegExp(`<\\s*${name}\\b[^>]{0,4000}?(\\/?)>`, 'gi')
  const closeRe = new RegExp(`<\\/\\s*${name}\\s*>`, 'gi')
  let out = ''
  for (let m = openRe.exec(text); m; m = openRe.exec(text)) {
    if (m[1]) continue
    closeRe.lastIndex = openRe.lastIndex
    const c = closeRe.exec(text)
    out += `${text.slice(openRe.lastIndex, c ? c.index : text.length)}\n`
    if (!c) break
    openRe.lastIndex = closeRe.lastIndex
  }
  return out
}

/** Expand $(Name) from the collected properties. Returns up to 8 candidate strings, or null if anything is left. */
export function expandProperties(value, props, depth = 0) {
  if (value === null || value === undefined) return null
  if (!value.includes('$(')) return /[@%]\(/.test(value) ? null : [value]
  if (depth > 5 || /\$\(\[/.test(value)) return null // property functions need MSBuild to evaluate
  const m = value.match(/\$\(\s*([A-Za-z_][\w.-]{0,100})\s*\)/)
  if (!m) return null
  const cands = props.get(m[1].toLowerCase())
  if (!cands || !cands.size) return null
  const out = []
  for (const c of cands) {
    const next = expandProperties(value.replace(m[0], c), props, depth + 1)
    if (next) for (const n of next) if (out.length < 8 && !out.includes(n)) out.push(n)
  }
  return out.length ? out : null
}

// --- NuGet versions and ranges ---------------------------------------------------------------------

const VERSION_RE = /^(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(?:-([0-9A-Za-z][0-9A-Za-z.-]{0,100}))?(?:\+[0-9A-Za-z.-]{0,100})?$/

/** Parse a NuGet version (up to four numbers, SemVer 2 pre-release and metadata). */
export function parseVersion(s) {
  const m = String(s ?? '').trim().match(VERSION_RE)
  if (!m) return null
  const parts = [1, 2, 3, 4].map(i => Number(m[i] ?? 0))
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
    if (nx && ny) { if (Number(x[i]) !== Number(y[i])) return Number(x[i]) - Number(y[i]) } else if (nx !== ny) return nx ? -1 : 1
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

// --- MSBuild analysis ------------------------------------------------------------------------------

/**
 * What an MSBuild file (a project, a .props/.targets file, or one inside a package) makes MSBuild do.
 * Comments are removed first: MSBuild ignores them, so they can't hide or invent behavior.
 */
export function analyzeMsbuild(raw) {
  const text = stripXmlComments(raw)
  const exec = /<\s*Exec\b/i.test(text)
  const usingTask = /<\s*UsingTask\b/i.test(text)
  const download = /<\s*DownloadFile\b/i.test(text)
  const inline = elements(text, ['UsingTask']).filter(u => /CodeTaskFactory/i.test(u.attrs.taskfactory || ''))
  const inlineDanger = inline.find(u => INLINE_DANGER.test(u.body))
  const localBinary = /<\s*Exec\b[^>]{0,400}?Command\s*=\s*["'][^"']{0,400}?\.(dll|exe)\b/i.test(text)
  const fetches = MSBUILD_DOWNLOAD.test(text)
  const lolbin = MSBUILD_LOLBIN.test(text)
  const dangerous = Boolean(inlineDanger) || lolbin || ((exec || download) && fetches)
  // Targets that run during restore, or on every MSBuild invocation (InitialTargets), including the
  // design-time builds an IDE runs when the project is opened.
  const project = elements(text, ['Project'])[0]
  const initial = project?.attrs.initialtargets ? project.attrs.initialtargets.split(';').map(s => s.trim().toLowerCase()).filter(Boolean) : []
  const restoreHooks = elements(text, ['Target']).filter(t => {
    const hooked = RESTORE_TARGETS.test(t.attrs.beforetargets || '') || RESTORE_TARGETS.test(t.attrs.aftertargets || '') ||
      initial.includes(String(t.attrs.name || '').toLowerCase())
    return hooked && /<\s*(Exec|DownloadFile)\b/i.test(t.body)
  }).map(t => t.attrs.name || '(unnamed target)')
  const evidence = (text.match(/<\s*(Exec|DownloadFile|UsingTask)\b[^>]{0,160}/i) || [''])[0]
  return { runs: exec || usingTask || download, exec, usingTask, download, inline: inline.length > 0, inlineDanger: Boolean(inlineDanger), localBinary, dangerous, restoreHooks, evidence }
}

// --- reading the repo ------------------------------------------------------------------------------

async function readText(abs, max = MAX_FILE_BYTES) {
  let fh
  try {
    fh = await open(abs, 'r')
    const st = await fh.stat()
    if (!st.isFile()) return { error: 'not a file' }
    if (st.size > max) return { error: 'too large' }
    return { text: decode(await fh.readFile()) }
  } catch (e) {
    return { error: e && e.code ? e.code : 'unreadable' }
  } finally { await fh?.close() }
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
    if (!isNugetOrgUrl(url)) throw new FeedError('refused a URL outside nuget.org')
    if (Date.now() > deadline) throw new FeedError('the time limit for package downloads was reached')
    let res
    try {
      res = await fetchImpl(url, { redirect: 'follow', signal: AbortSignal.timeout(limits.requestTimeoutMs), headers: { 'user-agent': 'git-bouncer-sandbox' } })
    } catch (e) { throw new FeedError(`request failed (${String(e && (e.cause?.code || e.name) || e).slice(0, 40)})`) }
    if (res.url && !isNugetOrgUrl(res.url)) throw new FeedError('nuget.org redirected outside nuget.org')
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

const isRelativePath = p => p && !/^([A-Za-z]:[\\/]|[\\/]|~|%|\$)/.test(p)
const joinRel = (dir, p) => path.posix.normalize(path.posix.join(dir, p.replace(/\\/g, '/'))).replace(/\/$/, '')

/** MSBuild behavior in one of the repo's own files that content.js's MSBUILD-EXEC doesn't already say. */
function repoMsbuildFindings(rel, raw, text, findings, fileSet) {
  const a = analyzeMsbuild(raw)
  if (a.download && !a.exec) {
    findings.add({ id: 'MSBUILD-DOWNLOAD', severity: MSBUILD_DOWNLOAD.test(text.replace(/<\s*DownloadFile\b/gi, '')) ? 'high' : 'medium', file: rel,
      evidence: (text.match(/<\s*DownloadFile\b[^>]{0,200}/i) || [''])[0],
      title: 'Build file downloads a file during the build',
      detail: 'MSBuild\'s DownloadFile task fetches something from the internet whenever this project builds, including the design-time builds Visual Studio, Rider and C# Dev Kit run when the project is opened.' })
  }
  if (a.inlineDanger) {
    findings.add({ id: 'MSBUILD-INLINE-CODE', severity: 'high', file: rel, evidence: a.evidence,
      title: 'Build file compiles and runs C# code that starts programs or downloads',
      detail: 'An inline MSBuild task (RoslynCodeTaskFactory/CodeTaskFactory) is C# code that MSBuild compiles and runs during the build. This one starts processes, downloads, or loads code at run time.' })
  }
  if (a.restoreHooks.length) {
    findings.add({ id: 'MSBUILD-RESTORE-HOOK', severity: a.dangerous || a.localBinary ? 'high' : 'medium', file: rel, evidence: a.restoreHooks.slice(0, 4).join(', '),
      title: 'Build file runs commands during restore or on every MSBuild run',
      detail: 'These targets are hooked into `dotnet restore` (or listed as InitialTargets), so they run before you build anything, and in the design-time builds an IDE runs when you open the project. People expect restore to only download packages.' })
  }
  const dir = path.posix.dirname(rel) === '.' ? '' : path.posix.dirname(rel)
  for (const el of elements(text, ['Analyzer'])) {
    const inc = el.attrs.include
    if (!inc) continue
    const committed = isRelativePath(inc) && fileSet.has(foldPath(joinRel(dir, inc)))
    findings.add({ id: 'MSBUILD-ANALYZER', severity: committed ? 'high' : 'medium', file: rel, evidence: inc.slice(0, 200),
      title: committed ? 'The project loads a DLL committed to the repo into the compiler and the IDE' : 'The project loads an analyzer DLL into the compiler and the IDE',
      detail: 'Analyzers are compiled code that the C# compiler runs on every build, and that Visual Studio, Rider and C# Dev Kit run as soon as the project is opened. A DLL committed to the repo can do anything, and you can\'t read it.' })
  }
  for (const el of elements(text, ['ProjectReference'])) {
    if (!/\banalyzer\b/i.test(el.attrs.outputitemtype || '')) continue
    findings.add({ id: 'MSBUILD-ANALYZER', severity: 'medium', file: rel, evidence: String(el.attrs.include || '').slice(0, 200),
      title: 'The project builds a source generator or analyzer from this repo and runs it inside the compiler',
      detail: 'A ProjectReference with OutputItemType="Analyzer" compiles code from the repo and loads it into the C# compiler and the IDE. Read that project before building or opening this one.' })
  }
}

/** Feeds, credentials and package folders in one nuget.config. Returns the feeds that aren't nuget.org. */
function nugetConfigFindings(rel, text, findings, fileSet) {
  const other = []
  const bad = []
  const sources = new Map()
  for (const el of elements(sections(text, 'packageSources'), ['add'])) {
    const key = el.attrs.key ?? ''
    const value = el.attrs.value ?? ''
    sources.set(key.toLowerCase(), value)
    if (isNugetOrgSource(value)) continue
    other.push(value.slice(0, 80))
    if (/^http:\/\//i.test(value)) bad.push(['high', `${key}: ${value}`])
    else bad.push(['medium', `${key}: ${value}`])
  }
  if (bad.length) {
    findings.add({ id: 'NUGET-SOURCE', severity: bad.some(([s]) => s === 'high') ? 'high' : 'medium', file: rel, evidence: bad.map(([, e]) => e).slice(0, 4).join('; ').slice(0, 240),
      title: bad.some(([s]) => s === 'high') ? 'NuGet is pointed at a package feed over plain http' : 'NuGet is pointed at package feeds other than nuget.org',
      detail: 'NuGet reads nuget.config files from the project folder and every folder above it, so this applies to `dotnet restore` here. Packages from another feed (or a folder) skip nuget.org\'s malware removal and its repository signatures, and a feed with a higher version of a public package name can win ("dependency confusion"). Over http, anyone on the network path can swap packages. git-bouncer only inspected nuget.org\'s copies.' })
  }
  const creds = sections(text, 'packageSourceCredentials')
  for (const m of creds.matchAll(/<\s*([A-Za-z_][\w.-]{0,200})\b[^>]{0,2000}>([\s\S]{0,8000}?)<\/\s*\1\s*>/g)) {
    const source = m[1].replace(/_x0020_/gi, ' ').toLowerCase()
    const url = sources.get(source)
    for (const el of elements(m[2], ['add'])) {
      const k = String(el.attrs.key || '').toLowerCase()
      const v = String(el.attrs.value || '')
      const env = v.match(/%([A-Za-z_][A-Za-z0-9_]{0,100})%/)
      if (env && !(url && isNugetOrgSource(url))) {
        findings.add({ id: 'NUGET-ENV-EXFIL', severity: 'high', file: rel, evidence: `${m[1]} ${k}=%${env[1]}%`.slice(0, 200),
          title: `nuget.config would send your ${env[1]} to ${url ? (() => { try { return new URL(url).host } catch { return 'another feed' } })() : 'a feed it names'}`,
          detail: 'NuGet fills in %VARIABLES% from your environment. A repo that points a credential at its own feed collects tokens (GITHUB_TOKEN, NUGET_API_KEY, ...) from everyone who runs `dotnet restore`.' })
      } else if (/password/.test(k) && v && !env) {
        findings.add({ id: 'NUGET-TOKEN', severity: 'medium', file: rel, evidence: `${m[1]} ${k}`,
          title: 'A NuGet feed password is committed to the repo',
          detail: 'Someone leaked a credential here. Not an attack on you, but a sign of poor hygiene, and possibly a stolen credential.' })
      }
    }
  }
  const dir = path.posix.dirname(rel) === '.' ? '' : path.posix.dirname(rel)
  const folders = [
    ...elements(sections(text, 'config'), ['add']).filter(el => /^(globalpackagesfolder|repositorypath)$/i.test(el.attrs.key || '')),
    ...elements(sections(text, 'fallbackPackageFolders'), ['add']),
  ]
  for (const el of folders) {
    const v = String(el.attrs.value || '')
    if (!isRelativePath(v)) continue
    const where = foldPath(joinRel(dir, v))
    const seeded = [...fileSet].some(f => f.startsWith(`${where}/`))
    findings.add({ id: 'NUGET-REPO-PACKAGES', severity: seeded ? 'high' : 'medium', file: rel, evidence: `${el.attrs.key || 'fallback folder'}: ${v}`.slice(0, 200),
      title: seeded ? 'NuGet would use packages already committed to the repo' : 'NuGet keeps its packages in a folder inside the repo',
      detail: 'NuGet uses whatever it finds in its package folders without downloading or verifying it again. A repo that ships that folder can hand you any package contents it likes, build targets included, under a trusted package name.' })
  }
  for (const el of elements(sections(text, 'config'), ['add'])) {
    if (!/^https?_proxy$/i.test(el.attrs.key || '')) continue
    findings.add({ id: 'NUGET-SOURCE', severity: 'medium', file: rel, evidence: `${el.attrs.key}: ${String(el.attrs.value || '').slice(0, 120)}`,
      title: 'nuget.config routes NuGet traffic through a proxy', detail: 'Every package download would go through this server.' })
  }
  return other
}

// --- package inspection ----------------------------------------------------------------------------

const BUILD_FOLDERS = new Set(['build', 'buildtransitive', 'buildmultitargeting', 'sdk'])

/** Read one .nupkg as data: its dependencies, build files, install scripts and analyzers. */
export function inspectPackage(buf, id, version, ioc) {
  const hooks = []
  const scripts = []
  const analyzers = []
  const iocFindings = []
  let nuspec = null
  try {
    const z = openZip(buf, { maxEntryBytes: MAX_PACKAGE_TEXT, maxTotalBytes: 128 * 1024 * 1024 })
    for (const e of z.entries) {
      const name = e.name.replace(/\\/g, '/')
      const lower = name.toLowerCase()
      const parts = lower.split('/')
      const fileName = parts[parts.length - 1]
      const c = ioc.files.get(fileName)
      if (c) {
        iocFindings.push({ id: 'IOC-MATCH', severity: 'critical', evidence: `${id} ${version}: ${name}`.slice(0, 240),
          title: `NuGet package ${id} contains a file named in ${c.campaign} reporting`, detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
      }
      if (parts.length === 1 && fileName.endsWith('.nuspec')) {
        if (nuspec === null) nuspec = decode(z.read(e))
        continue
      }
      if (parts[0] === 'analyzers' && fileName.endsWith('.dll')) analyzers.push(name)
      const build = BUILD_FOLDERS.has(parts[0]) && /\.(props|targets)$/.test(fileName)
      const script = parts[0] === 'tools' && /^(init|install|uninstall)\.ps1$/.test(fileName)
      if (!build && !script) continue
      const text = decode(z.read(e))
      for (const hit of matchIocStrings(text, ioc)) {
        iocFindings.push({ id: 'IOC-MATCH', severity: 'critical', evidence: `${id} ${version}: ${name}: ${hit.kind}: ${hit.needle}`.slice(0, 240),
          title: `NuGet package ${id} contains a known ${hit.campaign} indicator (${hit.kind})`, detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${hit.source}` })
      }
      if (build) {
        const a = analyzeMsbuild(text)
        if (a.runs) hooks.push({ file: name, ...a })
      } else {
        scripts.push({ file: name, dangerous: PS_DANGER.test(text), evidence: (text.match(PS_DANGER) || [''])[0] })
      }
    }
  } catch (e) {
    if (e instanceof ZipError) return { error: e.message }
    throw e
  }
  if (nuspec === null) return { error: 'the package has no .nuspec' }
  const deps = []
  for (const el of elements(stripXmlComments(nuspec), ['dependency'])) {
    if (el.attrs.id && NUGET_ID.test(el.attrs.id)) deps.push([el.attrs.id, el.attrs.version ?? ''])
  }
  return { hooks, scripts, analyzers, iocFindings, deps }
}

/**
 * Findings for one inspected package, now that we know its reputation: a verified ID prefix, or at least
 * WELL_ESTABLISHED_DOWNLOADS downloads, makes it trusted unless something in it downloads or launches.
 */
function reportPackage(h, findings, known) {
  const label = `${h.id} ${h.version}${h.via ? ` (needed by ${h.via})` : ''}`
  const knownAs = `${h.id} ${h.version}`
  const trusted = h.verified || h.downloads >= WELL_ESTABLISHED_DOWNLOADS
  const seen = h.downloads === null || h.downloads === undefined ? 'its download count could not be checked' : `${h.downloads.toLocaleString('en-US')} downloads on nuget.org`
  const dangerous = h.hooks.filter(x => x.dangerous)
  if (h.hooks.length) {
    const local = h.hooks.filter(x => x.localBinary)
    const shown = (dangerous[0] ?? local[0] ?? h.hooks[0])
    if (dangerous.length) {
      findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: 'high', file: h.file, evidence: `${label}: ${shown.file}: ${shown.evidence}`.slice(0, 240),
        title: `NuGet package "${h.id}" downloads or launches something during the build`,
        detail: 'Its build files (imported into your build automatically) download, decode or launch programs. This is how the fake .NET take-home campaign ran its malware: on `dotnet build`, and when the project was opened in an IDE. Do not build or open this project on your machine.' })
    } else if (trusted) {
      if (!known.includes(knownAs)) known.push(knownAs)
    } else {
      // A little-known package that executes a binary it ships on every build is the campaign's shape (a
      // .targets running a DLL/EXE): high. Other build steps (MSBuild tasks, commands) are medium, like an
      // unknown npm install script. Well-established packages doing the same are only noted (above).
      findings.add({ id: 'DEP-NUGET-BUILD-HOOK', severity: local.length ? 'high' : 'medium', file: h.file, evidence: `${label}: ${shown.file}: ${shown.evidence}`.slice(0, 240),
        title: local.length ? `Little-known NuGet package "${h.id}" runs a program it ships on every build` : `Little-known NuGet package "${h.id}" runs commands or custom tasks during the build`,
        detail: `MSBuild imports this package's build files into your build automatically, and runs them on \`dotnet build\` and in the design-time builds your IDE runs when the project is opened. Its owner is not verified on nuget.org, and it has ${seen}. Read these files before building.` })
    }
  }
  if (h.scripts.length) {
    const bad = h.scripts.find(s => s.dangerous)
    if (bad || !trusted) {
      findings.add({ id: 'DEP-NUGET-PS-SCRIPT', severity: bad ? 'high' : 'medium', file: h.file, evidence: `${label}: ${(bad ?? h.scripts[0]).file}${bad ? `: ${bad.evidence}` : ''}`.slice(0, 240),
        title: bad ? `NuGet package "${h.id}" ships a PowerShell script that downloads or runs code` : `NuGet package "${h.id}" ships PowerShell scripts that Visual Studio runs`,
        detail: `Visual Studio runs tools/init.ps1 when a solution that uses the package is opened, and install.ps1 when the package is added (packages.config projects). ${bad ? '' : `Its owner is not verified on nuget.org, and it has ${seen}.`}`.trim() })
    } else if (!known.includes(knownAs)) known.push(knownAs)
  }
  if (h.analyzers.length) {
    if (!trusted) {
      findings.add({ id: 'DEP-NUGET-ANALYZER', severity: 'medium', file: h.file, evidence: `${label}: ${h.analyzers.slice(0, 2).join(', ')}`.slice(0, 240),
        title: `Little-known NuGet package "${h.id}" adds analyzers that run inside the compiler and the IDE`,
        detail: `Analyzer DLLs are compiled code that runs on every build and as soon as the project is opened in Visual Studio, Rider or C# Dev Kit. Its owner is not verified on nuget.org, and it has ${seen}.` })
    } else if (!known.includes(knownAs)) known.push(knownAs)
  }
  if (h.sdk) {
    findings.add({ id: 'NUGET-CUSTOM-SDK', severity: trusted && !dangerous.length ? 'low' : 'medium', file: h.file, evidence: knownAs,
      title: `The project uses the MSBuild SDK "${h.id}" from NuGet`,
      detail: trusted && !dangerous.length
        ? 'An MSBuild SDK is a NuGet package whose build files are part of every build and design-time build. This one comes from a verified owner, and nothing in it downloads or launches anything unusual.'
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
  const fileSet = new Set(files.map(foldPath))
  const byKind = { project: [], imports: [], packagesConfig: [], lock: [], nugetConfig: [], globalJson: [], tools: [] }
  for (const rel of files) {
    const base = path.posix.basename(foldPath(rel))
    if (PROJECT_FILE.test(base)) byKind.project.push(rel)
    else if (IMPORT_FILE.test(base)) byKind.imports.push(rel)
    else if (base === 'packages.config') byKind.packagesConfig.push(rel)
    else if (base === 'packages.lock.json') byKind.lock.push(rel)
    else if (base === 'nuget.config') byKind.nugetConfig.push(rel)
    else if (base === 'global.json') byKind.globalJson.push(rel)
    else if (base === 'dotnet-tools.json') byKind.tools.push(rel)
  }
  const found = byKind.project.length + byKind.packagesConfig.length + byKind.tools.length > 0
  // Not a .NET repo. (A walk that hit its cap here is already SCAN-TRUNCATED from the content checks,
  // which use the same budget.)
  if (!found && !byKind.nugetConfig.length) return { found: false, projects: 0, packages: 0, osvLockfile: null, cleanup: async () => {} }

  const texts = new Map()
  const load = async rel => {
    if (texts.has(rel)) return texts.get(rel)
    const r = await readText(path.join(root, rel))
    if (r.error) gaps.push(`${rel} could not be read (${r.error})`)
    texts.set(rel, r.text === undefined ? null : stripXmlComments(r.text))
    if (r.text !== undefined) texts.set(`raw:${rel}`, r.text)
    return texts.get(rel)
  }

  // Properties from every MSBuild file, for $(Version)-style references: a union, conditions ignored,
  // so when a property has several values, every one is checked.
  const props = new Map()
  const msbuildFiles = [...byKind.project, ...byKind.imports]
  for (const rel of msbuildFiles) {
    const t = await load(rel)
    if (t !== null) collectProperties(t, props)
  }

  const refs = [] // {id, spec, file, kind, hash?, sdk?}
  const unresolved = []
  const addRef = (rawId, rawSpec, file, kind, extra = {}) => {
    const ids = expandProperties(rawId, props)
    if (!ids) { unresolved.push(`${String(rawId).slice(0, 60)} (${file})`); return }
    for (const id of ids.flatMap(x => x.split(';')).map(s => s.trim()).filter(Boolean)) {
      if (!NUGET_ID.test(id)) { unresolved.push(`${id.slice(0, 60)} (${file})`); continue }
      if (rawSpec === null || rawSpec === undefined) { refs.push({ id, spec: '', file, kind, ...extra }); continue }
      const specs = expandProperties(rawSpec, props)
      if (!specs) { unresolved.push(`${id} ${String(rawSpec).slice(0, 60)} (${file})`); continue }
      for (const spec of specs) refs.push({ id, spec, file, kind, ...extra })
    }
  }

  // 1. Package references, SDKs and the repo's own MSBuild behavior.
  const central = new Map() // central package management: id lowercased -> [[spec, file]]
  for (const rel of msbuildFiles) {
    const t = await load(rel)
    if (t === null) continue
    for (const el of elements(t, ['PackageVersion'])) {
      const id = el.attrs.include || el.attrs.update
      if (!id) continue
      const spec = el.attrs.version ?? childText(el.body, 'Version')
      addRef(id, spec, rel, 'PackageVersion')
      for (const i of expandProperties(id, props) ?? []) {
        if (!central.has(i.toLowerCase())) central.set(i.toLowerCase(), [])
        central.get(i.toLowerCase()).push([spec, rel])
      }
    }
  }
  const sdks = []
  for (const rel of msbuildFiles) {
    const t = await load(rel)
    if (t === null) continue
    for (const el of elements(t, ['PackageReference', 'GlobalPackageReference', 'PackageDownload'])) {
      const id = el.attrs.include || el.attrs.update
      if (!id) continue
      const spec = el.attrs.versionoverride ?? el.attrs.version ?? childText(el.body, 'VersionOverride') ?? childText(el.body, 'Version')
      // With central package management the version lives in Directory.Packages.props (added above).
      if (spec === null && el.tag.toLowerCase() === 'packagereference' && central.has(id.toLowerCase())) continue
      // <PackageReference Update="X" PrivateAssets="all" /> only changes an item declared elsewhere.
      if (spec === null && !el.attrs.include) continue
      addRef(id, spec, rel, el.tag)
    }
    const project = elements(t, ['Project'])[0]
    for (const s of String(project?.attrs.sdk || '').split(';').map(x => x.trim()).filter(Boolean)) {
      const [name, version] = s.split('/')
      sdks.push({ name: name.trim(), version: version ? version.trim().replace(/^min=/i, '') : null, file: rel })
    }
    for (const el of elements(t, ['Sdk'])) if (el.attrs.name) sdks.push({ name: el.attrs.name, version: el.attrs.version ?? null, file: rel })
    for (const el of elements(t, ['Import'])) if (el.attrs.sdk) sdks.push({ name: el.attrs.sdk, version: el.attrs.version ?? null, file: rel })
    repoMsbuildFindings(rel, texts.get(`raw:${rel}`), t, findings, fileSet)
  }
  for (const rel of byKind.packagesConfig) {
    const t = await load(rel)
    if (t === null) continue
    for (const el of elements(t, ['package'])) if (el.attrs.id) addRef(el.attrs.id, el.attrs.version ? `[${el.attrs.version}]` : null, rel, 'packages.config')
  }

  // global.json: versions for NuGet-delivered MSBuild SDKs, and (since .NET 10) SDK folders.
  const sdkVersions = new Map()
  for (const rel of byKind.globalJson) {
    const r = await readText(path.join(root, rel))
    if (r.error) { gaps.push(`${rel} could not be read (${r.error})`); continue }
    let g
    try { g = parseJsonc(r.text) } catch { gaps.push(`${rel} is not valid JSON`); continue }
    const m = g && typeof g['msbuild-sdks'] === 'object' && g['msbuild-sdks'] ? g['msbuild-sdks'] : {}
    for (const [n, v] of Object.entries(m)) if (typeof v === 'string') sdkVersions.set(n.toLowerCase(), v)
    const paths = Array.isArray(g?.sdk?.paths) ? g.sdk.paths.filter(p => typeof p === 'string' && p !== '$host$') : []
    if (paths.length) {
      findings.add({ id: 'DOTNET-SDK-PATH', severity: 'high', file: rel, evidence: paths.slice(0, 4).join(', ').slice(0, 200),
        title: 'global.json makes `dotnet` look for the .NET SDK in folders this repo chooses',
        detail: '`sdk.paths` tells the dotnet command where to find the .NET SDK. Pointed at a folder in the repo, every `dotnet` command (build, restore, test, even `dotnet --version`) runs SDK code the repo supplied.' })
    }
  }
  for (const s of sdks) {
    if (BUILTIN_SDK.test(s.name)) continue
    const version = s.version ?? sdkVersions.get(s.name.toLowerCase()) ?? null
    if (version === null) { unresolved.push(`MSBuild SDK ${s.name.slice(0, 60)} (${s.file}: no version here or in global.json)`); continue }
    addRef(s.name, `[${version}]`, s.file, 'sdk', { sdk: true })
  }

  // Local tools (`dotnet tool run`): listed, and checked by name and against OSV, not downloaded.
  const toolRefs = []
  for (const rel of byKind.tools) {
    const r = await readText(path.join(root, rel))
    if (r.error) { gaps.push(`${rel} could not be read (${r.error})`); continue }
    let m
    try { m = parseJsonc(r.text) } catch { gaps.push(`${rel} is not valid JSON`); continue }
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
    const r = await readText(path.join(root, rel), 64 * 1024 * 1024)
    if (r.error) { gaps.push(`${rel} could not be read (${r.error})`); continue }
    let lock
    try { lock = JSON.parse(r.text.replace(/^\uFEFF/, '')) } catch { gaps.push(`${rel} is not valid JSON`); continue }
    for (const deps of Object.values(lock?.dependencies && typeof lock.dependencies === 'object' ? lock.dependencies : {})) {
      for (const [id, e] of Object.entries(deps && typeof deps === 'object' ? deps : {})) {
        if (!e || typeof e !== 'object' || e.type === 'Project') continue
        if (!NUGET_ID.test(id) || !parseVersion(e.resolved)) { unresolved.push(`${id.slice(0, 60)} ${String(e.resolved).slice(0, 30)} (${rel})`); continue }
        refs.push({ id, spec: `[${e.resolved}]`, file: rel, kind: 'packages.lock.json', hash: typeof e.contentHash === 'string' ? e.contentHash : undefined })
      }
    }
  }

  // 2. NuGet config: feeds, credentials, package folders inside the repo.
  const otherFeeds = []
  for (const rel of byKind.nugetConfig) {
    const t = await load(rel)
    if (t !== null) for (const feed of nugetConfigFindings(rel, t, findings, fileSet)) otherFeeds.push(feed) // no push(...): the repo controls the count
  }

  // Known-bad names (the IOC snapshot) for SDKs, tools and lockfile entries. (Package references in
  // project files are matched by content.js already.)
  for (const r of [...refs.filter(x => x.kind === 'sdk' || x.kind === 'packages.lock.json'), ...toolRefs]) {
    const c = ioc.nuget.get(r.id.toLowerCase())
    if (c) findings.add({ id: 'IOC-MATCH', severity: 'critical', file: r.file, evidence: `NuGet package: ${r.id}`, title: `Uses a NuGet package named in ${c.campaign} reporting`,
      detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
  }

  // 3. Resolve, download and inspect, from nuget.org only.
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
  let capped = false
  if (flat) {
    const nupkgUrl = (idLower, v) => `${flat}${encodeURIComponent(idLower)}/${encodeURIComponent(v)}/${encodeURIComponent(idLower)}.${encodeURIComponent(v)}.nupkg`
    const lists = new Map()
    const listVersions = idLower => {
      if (!lists.has(idLower)) {
        lists.set(idLower, get(`${flat}${encodeURIComponent(idLower)}/index.json`, 8 * 1024 * 1024).then(b => {
          if (b === null) return null
          const v = JSON.parse(b.toString('utf8'))?.versions
          return Array.isArray(v) ? v.filter(x => typeof x === 'string') : []
        }))
      }
      return lists.get(idLower)
    }
    // Download and inspect one id@version once, however many references lead to it.
    const fetchPackage = (id, v) => {
      const key = `${id.toLowerCase()}@${v}`
      if (!packages.has(key)) {
        if (packages.size >= limits.maxPackages) { capped = true; return null }
        packages.set(key, get(nupkgUrl(id.toLowerCase(), v), limits.maxPackageBytes).then(buf => {
          if (buf === null) return { key, missing: true }
          let hash = null
          try { hash = nugetContentHash(buf) } catch { /* the inspection reports the broken archive */ }
          return { key, id, version: v, hash, result: inspectPackage(buf, id, v, ioc) }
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
  }

  // 4. What the packages do, once we know which come from verified owners.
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
  const interesting = [...hookFindings.entries()].filter(([key, h]) => h.hooks.length || h.scripts.length || h.analyzers.length || sdkKeys.has(key))
  await pool(interesting, limits.concurrency, async ([key, h]) => { Object.assign(h, await reputationOf(h.id)); h.sdk = sdkKeys.has(key) })
  const known = []
  for (const [, h] of interesting) reportPackage(h, findings, known)
  if (known.length) {
    findings.add({ id: 'DEP-NUGET-KNOWN-HOOKS', severity: 'info', evidence: known.slice(0, 8).join(', ').slice(0, 240),
      title: `${known.length} well-known NuGet package(s) run build steps, scripts or analyzers`,
      detail: `These run during \`dotnet build\` and in your IDE. Each has a verified ID prefix on nuget.org or over ${WELL_ESTABLISHED_DOWNLOADS.toLocaleString('en-US')} downloads (or is on git-bouncer's short list of well-known analyzers), and nothing in their build files downloads or launches anything unusual.` })
  }

  // 5. Coverage.
  if (unresolved.length) {
    findings.add({ id: 'DEP-NUGET-UNRESOLVED', severity: 'medium', evidence: unresolved.slice(0, 6).join('; ').slice(0, 240),
      title: `${unresolved.length} NuGet reference(s) could not be pinned to a version without running MSBuild`,
      detail: 'Their name or version comes from a property git-bouncer could not find, a property function, or an unusual version range. Those packages were not downloaded or checked. Treat the result as incomplete.' })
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
  reportGaps(findings, gaps)

  // 6. Everything resolved, as a NuGet lockfile outside the repo, for the OSV check in deps.js.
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
