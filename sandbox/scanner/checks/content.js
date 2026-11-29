// Content checks: walk every file in the checked-out repo and look for the techniques
// real campaigns used to hide code in "normal-looking" repositories.
//
// Sources for these patterns (public reporting, Nov 2026):
//  - PolinRider (Apiiro, SafeDep, OpenSourceMalware via The Hacker News, 2026-11-26):
//    loaders in conftest.py / small utils packages, a loader hidden after hundreds of spaces
//    in a build config, fake font files (fa-solid-400.woff2, fa-solid-300.llf), payloads
//    read from Ethereum transaction input data, then run with Node.js.
//  - Fake .NET take-home tests (Socket via The Hacker News, 2026-11-26): MSBuild .targets
//    that run a DLL after every build; DLL sideloading.
//  - Trojan Source (CVE-2021-42574) and invisible-Unicode smuggling (GlassWorm, 2025).
//
// Nothing here executes repository code. Files are read as bytes and inspected. Every regex here
// is linear-time on hostile input (no nested quantifiers over overlapping classes).

import { readdir, open, constants } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import path from 'node:path'
import { excerpt } from '../findings.js'
import { iocIndex, matchIocStrings, IOC_SNAPSHOT_DATE } from './iocs.js'
import { foldPath } from '../paths.js'
import { decodeXml, decodeMsbuild, sniffEncoding } from '../xml.js'
import { addDotnetFloor } from './dotnet-floor.js'
import { addCargoFloor } from './cargo-floor.js'

const MAX_FILE_BYTES = 2 * 1024 * 1024
// Code and build config are read further: PolinRider-style padding pushes a payload past whatever limit
// the scanner has, and these are the files where that matters. Anything still cut off is reported.
export const MAX_CODE_FILE_BYTES = 16 * 1024 * 1024
const MAX_TOTAL_BYTES = 400 * 1024 * 1024
const MAX_FILES = 60000 // distinct, non-empty files
const MAX_ENTRIES = 400000 // directory entries we're willing to list at all

// Files that are executed as code by some tool (interpreters, shells, build systems).
const EXEC_EXT = new Set(['js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'vue', 'svelte', 'astro',
  'py', 'pyw', 'rb', 'php', 'pl', 'sh', 'bash', 'zsh', 'fish', 'ps1', 'psm1', 'bat', 'cmd', 'cs', 'vb', 'fs',
  'csproj', 'vbproj', 'fsproj', 'props', 'targets', 'proj', 'java', 'kt', 'kts', 'groovy', 'gradle', 'go', 'rs',
  'lua', 'mk', 'cmake', 'swift', 'dart', 'scala', 'r', 'jl', 'ex', 'exs'])
const EXEC_NAMES = new Set(['makefile', 'gnumakefile', 'rakefile', 'gemfile', 'cmakelists.txt', 'dockerfile', 'vagrantfile', 'justfile', 'build', 'build.bazel', 'workspace'])
// Data and markup: shown to people, parsed by programs, but not executed by themselves.
const DATA_EXT = new Set(['json', 'jsonc', 'json5', 'toml', 'yml', 'yaml', 'html', 'htm', 'xml', 'md', 'mdx', 'txt', 'po', 'properties', 'csv', 'svg', 'ini', 'cfg', 'conf'])
const SCRIPT_EXT = new Set(['js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'vue', 'svelte', 'py', 'pyw', 'rb', 'php', 'pl', 'sh', 'bash', 'zsh', 'fish', 'ps1', 'psm1', 'bat', 'cmd'])
// MSBuild files by name: every *.*proj (.csproj, .sqlproj, .vcxproj, ...), .props/.targets/.projitems, and
// the <project>.user file MSBuild imports after a project. (.NET review finding C5, 1.1.0.)
const isMsbuildName = base => /\.[^./]*proj$|\.(props|targets|projitems)$|\.[^./]*proj\.user$/.test(base)

/** Does contentChecks read this file as MSBuild (for MSBUILD-EXEC)? dotnet.js covers the files it doesn't. */
export function coversMsbuild(base, text) {
  const ext = base.includes('.') ? base.slice(base.lastIndexOf('.') + 1) : ''
  return isMsbuildName(base) || (ext === 'xml' && /<Project[\s>]/.test(text))
}

// Magic bytes for formats that malware has impersonated.
const MAGIC = {
  woff: [[0x77, 0x4f, 0x46, 0x46]],
  woff2: [[0x77, 0x4f, 0x46, 0x32]],
  ttf: [[0x00, 0x01, 0x00, 0x00], [0x74, 0x72, 0x75, 0x65]],
  otf: [[0x4f, 0x54, 0x54, 0x4f]],
  png: [[0x89, 0x50, 0x4e, 0x47]],
  jpg: [[0xff, 0xd8, 0xff]],
  jpeg: [[0xff, 0xd8, 0xff]],
  gif: [[0x47, 0x49, 0x46, 0x38]],
  ico: [[0x00, 0x00, 0x01, 0x00]],
  pdf: [[0x25, 0x50, 0x44, 0x46]],
  wasm: [[0x00, 0x61, 0x73, 0x6d]],
  zip: [[0x50, 0x4b, 0x03, 0x04], [0x50, 0x4b, 0x05, 0x06]],
}
// Looked up with hasOwn: a file named x.constructor or x.__proto__ must not find Object's own properties.
const magicOf = ext => (Object.hasOwn(MAGIC, ext) ? MAGIC[ext] : undefined)
const FONT_EXT = new Set(['woff', 'woff2', 'ttf', 'otf', 'eot', 'llf'])

const startsWith = (buf, sig, at = 0) => sig.every((b, i) => buf[at + i] === b)

/** A real font, judged by its header, not just its first four bytes (which anyone can copy). */
function isRealFont(buf, ext, size) {
  if (ext === 'llf') return false // not a real font format; PolinRider used it as a disguise
  if (ext === 'eot') return buf.length > 36 && buf[34] === 0x4c && buf[35] === 0x50 && buf.readUInt32LE(0) === size // "LP" magic + EOTSize
  if (!(magicOf(ext) || []).some(sig => startsWith(buf, sig))) return false
  if (ext === 'woff' || ext === 'woff2') return buf.length >= 12 && buf.readUInt32BE(8) === size // header's total-length field
  // TrueType/OpenType: a sane table count, and room for the table directory.
  if (buf.length < 12) return false
  const tables = buf.readUInt16BE(4)
  return tables >= 1 && tables <= 100 && size >= 12 + 16 * tables
}

function executableKind(buf, ext) {
  if (buf.length >= 4 && startsWith(buf, [0x7f, 0x45, 0x4c, 0x46])) return 'ELF (Linux executable)'
  if (buf.length >= 8) {
    const be = buf.readUInt32BE(0)
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(be)) return 'Mach-O (macOS executable)'
    // Universal ("fat") Mach-O shares 0xCAFEBABE with Java .class files; the arch count tells them apart
    // (Java's version field there is always 45 or more).
    if (be === 0xcafebabe && ext !== 'class') {
      const n = buf.readUInt32BE(4)
      if (n >= 1 && n <= 20) return 'Mach-O universal (macOS executable)'
    }
  }
  if (buf.length >= 0x40 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const peOffset = buf.readUInt32LE(0x3c)
    if (peOffset + 4 <= buf.length && buf.readUInt32BE(peOffset) === 0x50450000) return 'PE (Windows .exe/.dll)'
  }
  return null
}

const isLfsPointer = text => text.startsWith('version https://git-lfs.github.com/spec/v1')

/**
 * Decode bytes as text the way the tools that read most files do (1.0.1's reading): a UTF-8/16/32 byte-order
 * mark, else UTF-8. An XML declaration is just text to an AI agent, a shell or a Markdown renderer, so it can't
 * change what this file says (1.1.0 release audit: `<?xml encoding="windows-1252"?>` hid Unicode tag
 * smuggling in CLAUDE.md). MSBuild reads its files this way too.
 */
export const decode = buf => decodeMsbuild(buf).text

// Files read by an XML reader that honours the encoding declaration (and BOM-less UTF-16/32): NuGet's
// .nuspec and config files, .NET's .config/.resx/.xaml, XML documents and stylesheets, WiX and VSIX
// manifests, SVG. MSBuild files are not here: MSBuild ignores the declaration (isMsbuildName).
const POWERSHELL_EXT = new Set(['ps1', 'psm1', 'psd1'])
const XML_DECLARED_EXT = new Set(['nuspec', 'config', 'resx', 'resw', 'xaml', 'xml', 'xsl', 'xslt', 'xsd', 'svg', 'wxs', 'wxi', 'wxl', 'vsixmanifest', 'appxmanifest', 'manifest'])

/**
 * The text a file's consumer sees, and (for files an XML reader decodes by their declaration) the plain
 * BOM-or-UTF-8 reading as well when it differs: the checks run on both and keep the worse result, so a
 * declaration can't hide anything from either reader.
 * @returns {{text: string, alt: string|null, wide: boolean}}
 */
export function textsOf(base, buf) {
  const plain = decodeMsbuild(buf)
  const ext = base.includes('.') ? base.slice(base.lastIndexOf('.') + 1) : ''
  const msbuild = isMsbuildName(base) || (ext === 'xml' && /<Project[\s>]/.test(plain.text))
  const wideBom = /^utf-(16|32)/.test(plain.encoding)
  if (msbuild || !XML_DECLARED_EXT.has(ext)) {
    // A UTF-16/32 byte-order mark in front of a UTF-8 body: tools that read UTF-8 regardless (Node-based
    // agents, sh, PHP) see the UTF-8 text. PowerShell and MSBuild honour the mark. (Release audit round 2, M3;
    // since 1.0.0.)
    const alt = wideBom && !msbuild && !POWERSHELL_EXT.has(ext) ? buf.toString('utf8') : null
    return { text: plain.text, alt: alt === plain.text ? null : alt, wide: wideBom }
  }
  const x = decodeXml(buf)
  return { text: x.text, alt: x.text === plain.text ? null : plain.text, wide: /^utf-(16|32)/.test(sniffEncoding(buf) ?? plain.encoding) }
}

// --- text patterns -----------------------------------------------------------------------

const CODEISH = /[;(){}=]|\b(require|import|eval|exec|Function|fetch|http|atob|Buffer|subprocess|base64)\b/

// Characters that render as nothing: whitespace of every kind (\s covers NBSP, em space, ideographic
// space and more), glyphs that are blank without being whitespace (Braille blank, the Hangul fillers),
// and zero-width code points, which add no width but mustn't break a run either.
const GAP_RE = /[\s\u2800\u3164\uFFA0\u115F\u1160\p{Default_Ignorable_Code_Point}]/u
const GAP_BMP = new Uint8Array(0x10000)
for (let c = 0; c < 0x10000; c++) if (c < 0xd800 || c > 0xdfff) GAP_BMP[c] = GAP_RE.test(String.fromCharCode(c)) ? 1 : 0
/** Width (in UTF-16 units) of the gap character at i, or 0 if the character there is visible. */
function gapAt(line, i) {
  const c = line.charCodeAt(i)
  if (c < 0xd800 || c > 0xdbff) return GAP_BMP[c]
  const cp = line.codePointAt(i)
  return cp > 0xffff && GAP_RE.test(String.fromCodePoint(cp)) ? 2 : 0
}

/**
 * Longest run of "nothing visible" between two visible characters on one line: whitespace of any kind,
 * blank-looking glyphs, and comments with nothing visible in them (of any length), which attackers use
 * to break up a run of spaces. A single pass over the line (a failed comment look-ahead only re-reads
 * gap characters), so it stays linear on a 16 MiB one-line file.
 * @returns {{len: number, after: string}}
 */
export function longestHiddenGap(line) {
  let best = 0
  let bestEnd = -1
  let run = 0
  let seenVisible = false
  for (let i = 0; i < line.length;) {
    if (line.charCodeAt(i) === 0x2f && line.charCodeAt(i + 1) === 0x2a) { // "/*" ... "*/" with only gap inside
      let j = i + 2
      for (let w; j < line.length && (w = gapAt(line, j)); j += w);
      if (line.charCodeAt(j) === 0x2a && line.charCodeAt(j + 1) === 0x2f) { run += j + 2 - i; i = j + 2; continue }
    }
    const w = gapAt(line, i)
    if (w) { run += w; i += w; continue }
    if (seenVisible && run > best) { best = run; bestEnd = i }
    seenVisible = true
    run = 0
    i++
  }
  return { len: best, after: bestEnd >= 0 ? line.slice(bestEnd, bestEnd + 120) : '' }
}

// Decode-then-execute: the core move of most JS/Python droppers.
const JS_EXEC = /(?<![.\w$])(eval|Function|execSync|exec|spawn|runInNewContext|runInThisContext)\s*\(|\(\s*0\s*,\s*eval\s*\)|\b(globalThis|window|self|global)\s*(\.\s*eval|\[\s*['"`]eval['"`]\s*\])/
const JS_DECODE = /\batob\s*\(|Buffer\.from\s*\([^)]{0,200}['"](base64|base64url|hex)['"]|String\.fromCharCode\s*\(\s*(\d+\s*,\s*){8,}|(\\x[0-9a-fA-F]{2}){24,}|\bunescape\s*\(/
// Patterns that are suspicious even in minified or vendored code.
const JS_NESTED = /\b(eval|Function)\s*\(\s*(atob|Buffer\.from|String\.fromCharCode|unescape|decodeURIComponent)\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(\s*(atob|Buffer\.from)|\bimport\s*\(\s*['"`]data:(text|application)\/javascript/
const PY_EXEC = /\b(exec|eval)\s*\(/
const PY_DECODE = /\b(b64decode|b32decode|b16decode|a85decode|b85decode|urlsafe_b64decode|decompress|unhexlify|fromhex|marshal\.loads|codecs\.decode)\s*\(/
// Source encodings that let a .py file hide statements from anyone reading it as UTF-8.
const PY_DANGEROUS_CODEC = /^(utf[-_]?7|u7|unicode[-_]escape|raw[-_]unicode[-_]escape|punycode|idna|utf[-_]?(16|32)(?:[-_]?[lb]e)?|rot[-_]?13|hex|base64|zlib|bz2|uu|quopri)$/i

// Ethereum/Tron transaction data used as a dead-drop for the next stage (PolinRider, EtherHiding).
// (Written with groups so this file's own source doesn't contain the literal method names it looks for.)
const CHAIN_RPC = /(eth_get(?:Transaction(?:ByHash|Receipt)|BlockByNumber)|eth_cal[l]|getTransaction\s*\(|api\.etherscan\.io|api\.trongrid\.io|bsc-datase[e]d|mainnet\.infura\.io|cloudflare-eth\.com|eth\.llamarpc\.com|rpc\.ankr\.com|ethereum\.publicnode\.com|g\.alchemy\.com)/
const CHAIN_EXEC = /\b(eval|new\s+Function|Function\s*\(|vm\.run\w*|child_[p]rocess|exec[S]ync|spawn\s*\(\s*['"`]node)/
const DETACHED_NODE_REPL = /spawn\s*\(\s*['"`](process\.execPath|node)['"`]?\s*,\s*\[\s*['"`]-i['"`]/

// Download, decode, or pipe-to-shell inside a command string (install scripts, tasks, hooks).
// Plain "node -e" or "bash -c" isn't enough: lots of legitimate install scripts use them locally.
export const DOWNLOAD_EXEC = /(\b(curl|wget|iwr|Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|iex|certutil|bitsadmin|mshta|nc|ncat)\b|https?:\/\/|powershell(\.exe)?\s+(-\w+\s+)*-(e|enc|encodedcommand)\b|base64\s+(-d|--decode)|\batob\s*\(|\|\s*(ba|z|da)?sh\b)/i

/**
 * A URL to a program or archive: http(s)://...something.exe (or .dll .ps1 .zip .msi .bat .cmd). Token by
 * token rather than one regex over the file: "[^\s]+\.exe" after every "http://" re-reads the rest of the
 * token each time, which is quadratic on a file of "http://http://http://...".
 */
// Build steps that download, or fetch and run, code. Shared by MSBUILD-EXEC here and by the .NET checks in
// dotnet.js (their PowerShell-script check adds a few PowerShell-only words), so the two can't drift apart.
// Includes the one-step fetch-and-run tools (npx -y, dotnet dnx, pip install, node -e with a URL), PowerShell's
// irm/iex and WebClient + Assembly.Load (1.1.0 review round 2, H6).
export const FETCH_RUN = /(\bDownload(File|String|Data)\b|\bInvoke-(WebRequest|RestMethod|Expression)\b|\b(iwr|irm|iex)\b|\bcurl\b|\bwget\b|\bWebClient\b|Start-BitsTransfer|Reflection\.Assembly\]?\s*::\s*Load|\bAssembly\]?\s*::\s*Load(From|File)?\b|\bnpx(\.cmd)?\s+(?:-\S+\s+)*(-y|--yes)\b|\bdotnet(\.exe)?["']?\s+(dnx|tool\s+exec)\b|\bpip3?(\.exe)?\s+install\b|-m\s+pip\s+install\b|\b(node|python3?|ruby|perl|php)(\.exe)?["']?\s+(-e|-c|--eval)\b[^\n]{0,400}?\bhttps?\b)/i

// Windows programs that run or fetch code for someone else ("living off the land"), and encoded PowerShell.
export const MSBUILD_LOLBIN = /\b(rundll32|regsvr32|mshta|certutil|bitsadmin|wscript|cscript|osk\.exe)\b|powershell(\.exe)?\s+(-\w+\s+)*-(e|enc|encodedcommand)\b/i

/**
 * A build file's text without its element names and <UsingTask TaskName="..."> values. Those name a task
 * (MSBuild's own DownloadFile, Arcade's Microsoft.DotNet.Arcade.Sdk.DownloadFile): a download on its own is
 * a build step, not fetch-and-run. What the steps' attributes and text say still counts, and dotnet.js
 * links a download to a step that runs what it downloaded (real-repo rescan of 1.1.0: aspnetcore's
 * WindowsHostingBundle/Product.targets).
 */
export function withoutTaskNames(text) {
  return String(text).replace(/<\s*\/?\s*[A-Za-z_][\w.:-]*/g, '<').replace(/\bTaskName\s*=\s*(?:"[^"]*"|'[^']*')/gi, '')
}

/**
 * MSBUILD-EXEC's severity from a build file's raw text (dotnet.js raises it when expansion shows more).
 * A DLL or EXE an <Exec> runs makes it high only when that file is committed to the repo: one from a NuGet
 * package (inspected on its own), from the build output or behind a property is medium here (real-repo
 * rescan of 1.1.0: xunit runs ILRepack's DLL). `committed(path)` answers for repo-relative paths.
 * @param {{rel?: string, committed?: (p: string) => boolean}} [opts]
 */
export function msbuildExecSeverity(text, { rel = '', committed = () => false } = {}) {
  const t = withoutTaskNames(text)
  const dl = FETCH_RUN.test(t) || urlToProgram(t) || MSBUILD_LOLBIN.test(t)
  let localBinary = false
  const dir = path.posix.dirname(rel) === '.' ? '' : path.posix.dirname(rel)
  for (const m of String(text).matchAll(/<\s*Exec\b[^>]{0,400}?\bCommand\s*=\s*(?:"([^"]{0,4000})"|'([^']{0,4000})')/gi)) {
    const cmd = (m[1] ?? m[2]).replace(/&quot;/g, '"').replace(/&apos;/g, '\'').replace(/&amp;/g, '&')
    for (const t of cmd.matchAll(/[^\s"'<>|&;,()=]+\.(dll|exe)(?![\w.])/gi)) {
      const tok = t[0].replace(/^[-/][A-Za-z]+:/, '').replace(/\\/g, '/')
      if (/[$@%]\(|[*?]/.test(tok) || tok.startsWith('/') || /^[A-Za-z]:/.test(tok)) continue
      const p = path.posix.normalize(dir ? `${dir}/${tok}` : tok)
      if (!p.startsWith('../') && committed(p)) { localBinary = true; break }
    }
    if (localBinary) break
  }
  return { severity: dl || localBinary ? 'high' : 'medium', localBinary }
}

export function urlToProgram(text) {
  for (const tok of String(text).split(/["'<\s]+/)) {
    const m = /https?:\/\//i.exec(tok)
    if (m && /.\.(exe|dll|ps1|zip|msi|bat|cmd)/i.test(tok.slice(m.index + m[0].length))) return true
  }
  return false
}

/** Package names in NuGet reference elements, read from raw text (dotnet.js uses it for files that aren't valid XML). */
export function nugetRefNames(text) {
  const out = []
  for (const m of String(text).matchAll(/<\s*(?:PackageReference|PackageVersion|GlobalPackageReference|PackageDownload|package)\b[^>]{0,4000}?\b(?:Include|Update|id)\s*=\s*(?:"([^"]{1,200})"|'([^']{1,200})')/gi)) out.push(m[1] ?? m[2])
  return out
}

const BIDI = /[\u202A-\u202E\u2066-\u2069]/g
// Invisible characters by Unicode property, not a hand-made list (which always misses some).
const INVISIBLE = /[\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu
const HANDLED_ELSEWHERE = /[\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}\uFE00-\uFE0F]/u
const TAGS = /[\u{E0000}-\u{E007F}]/gu
// Subdivision flags (England, Scotland, Wales) are legitimate tag sequences: black flag + tag letters + cancel tag.
const FLAG_TAG_SEQUENCE = /\u{1F3F4}[\u{E0061}-\u{E007A}\u{E0030}-\u{E0039}]{2,6}\u{E007F}/gu
const VARIATION_SUPPLEMENT = /[\u{E0100}-\u{E01EF}]/gu
const VS_RUN = /[\uFE00-\uFE0F]{4,}/g
const PICTO = /\p{Extended_Pictographic}/u
const EMOJI_MODIFIER = /[\u{1F3FB}-\u{1F3FF}\uFE0E\uFE0F]/u
const NON_LATIN_LETTER = /[\p{L}\p{M}]/u
const IDEOGRAPH = /\p{Ideographic}/u

const codePointName = cp => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`

/** The code point just before index i (surrogate-aware). */
function prevCodePoint(text, i) {
  if (i <= 0) return null
  const lo = text.charCodeAt(i - 1)
  if (lo >= 0xdc00 && lo <= 0xdfff && i >= 2) return { cp: text.codePointAt(i - 2), at: i - 2 }
  return { cp: lo, at: i - 1 }
}

/** Is the zero-width joiner at index i part of an emoji sequence (rainbow flag, skin tones, families)? */
function zwjInEmoji(text, i) {
  let p = prevCodePoint(text, i)
  while (p && EMOJI_MODIFIER.test(String.fromCodePoint(p.cp))) p = prevCodePoint(text, p.at)
  const next = text.codePointAt(i + 1)
  return Boolean(p && PICTO.test(String.fromCodePoint(p.cp)) && next !== undefined && PICTO.test(String.fromCodePoint(next)))
}

/** Joiners and direction marks next to letters of another script (Persian, Hebrew, Hindi, ...) are ordinary text. */
function joinerInWord(text, i) {
  const p = prevCodePoint(text, i)
  const next = text.codePointAt(i + 1)
  const isScript = cp => cp !== undefined && cp > 0x7f && NON_LATIN_LETTER.test(String.fromCodePoint(cp))
  return Boolean((p && isScript(p.cp)) || isScript(next))
}

/** 1-based line number of a character index. */
function lineOf(text, index) {
  let line = 1
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++
  return line
}

function kindOf(ext, base) {
  if (EXEC_EXT.has(ext) || EXEC_NAMES.has(base) || isMsbuildName(base)) return 'exec'
  if (DATA_EXT.has(ext)) return 'data'
  return 'other'
}

function unicodeChecks(rel, text, kind, findings) {
  const isCode = kind === 'exec'
  const bidi = text.search(BIDI)
  if (bidi !== -1) {
    findings.add({
      id: 'UNICODE-BIDI', severity: isCode ? 'high' : 'low', file: rel, line: lineOf(text, bidi),
      evidence: codePointName(text.codePointAt(bidi)),
      title: 'Bidirectional control character (Trojan Source)',
      detail: isCode
        ? 'Invisible Unicode direction controls can make code display differently from how it runs (CVE-2021-42574). There is almost never a legitimate reason for them in source code.'
        : 'Direction controls are normal in right-to-left text (Hebrew, Arabic). Noted, not a problem in a data or text file by itself.',
    })
  }
  const withoutFlags = text.includes('\u{1F3F4}') ? text.replace(FLAG_TAG_SEQUENCE, '') : text
  const tag = withoutFlags.search(TAGS)
  if (tag !== -1) {
    findings.add({ id: 'UNICODE-TAG-SMUGGLING', severity: 'high', file: rel, evidence: codePointName(withoutFlags.codePointAt(tag)),
      title: 'Unicode "tag" characters (invisible text)',
      detail: 'Characters from the Unicode Tags block are invisible but readable by programs and AI models. They have been used to hide instructions and payloads. (Flag emoji like England\'s are recognized and ignored.)' })
  }
  for (const m of text.matchAll(VARIATION_SUPPLEMENT)) {
    const p = prevCodePoint(text, m.index)
    if (p && IDEOGRAPH.test(String.fromCodePoint(p.cp))) continue // ideographic variation sequences (Japanese, Chinese)
    findings.add({ id: 'UNICODE-VARIATION-SMUGGLING', severity: isCode ? 'high' : 'medium', file: rel, line: lineOf(text, m.index), evidence: codePointName(m[0].codePointAt(0)),
      title: 'Invisible variation-selector characters',
      detail: 'Variation selectors that don\'t follow an ideograph can encode hidden bytes. The GlassWorm campaign used invisible Unicode like this to hide malware in plain sight.' })
    break
  }
  const vs = VS_RUN.exec(text)
  VS_RUN.lastIndex = 0
  if (vs) findings.add({ id: 'UNICODE-VARIATION-SMUGGLING', severity: isCode ? 'high' : 'medium', file: rel, line: lineOf(text, vs.index), evidence: codePointName(vs[0].codePointAt(0)),
    title: 'Run of invisible variation selectors', detail: 'Long runs of variation selectors can encode hidden bytes.' })

  if (isCode) {
    let count = 0
    let first = null
    for (const m of text.matchAll(INVISIBLE)) {
      const cp = m[0].codePointAt(0)
      if (HANDLED_ELSEWHERE.test(m[0])) continue
      if (cp === 0xfeff && m.index === 0) continue // a byte-order mark at the start of a file is normal
      if (cp === 0x200d && zwjInEmoji(text, m.index)) continue
      if ([0x200c, 0x200d, 0x200e, 0x200f, 0x00ad].includes(cp) && joinerInWord(text, m.index)) continue
      count++
      if (!first) first = m
    }
    if (count) {
      findings.add({
        id: 'UNICODE-INVISIBLE', severity: count >= 5 ? 'high' : 'medium', file: rel, line: lineOf(text, first.index),
        evidence: `${count}\u00D7 invisible, first ${codePointName(first[0].codePointAt(0))}`,
        title: 'Invisible characters in code',
        detail: 'Zero-width and other format characters can hide identifiers or split keywords so code looks harmless when reviewed.',
      })
    }
  }
}

// child_process calls, written however they're imported (cp.execSync, execSync, require('child_process').exec).
// A bare `.exec(` is only counted on a child_process-looking object, because RegExp#exec is everywhere.
const PROC_CALL = /(?:\b(?:cp|child_process|childProcess|proc|\))\s*\.\s*exec|\b(?:execSync|execFileSync|spawnSync|execFile|spawn|fork)|(?<![.\w$])exec)\s*\(\s*['"`]?([^'"`)]{0,60})/g
const NET_USE = /\b(https?\.(get|request)\s*\(|fetch\s*\(|axios\b|XMLHttpRequest|net\.connect|dgram\b|new\s+WebSocket\s*\()/
const HOME_SECRETS = /(os\.homedir|process\.env\.(HOME|USERPROFILE)|~\/\.ssh|\.npmrc|\.gitconfig|\.aws\/credentials|id_rsa|id_ed25519|\.config\/gh)/
export const CONFIG_FILE = /^(next|vite|vitest|tailwind|postcss|webpack|rollup|babel|jest|nuxt|svelte|astro|eslint|tsup|esbuild|metro|hardhat|prettier|playwright|cypress|docusaurus|remix|quasar|gatsby-(config|node)|karma\.conf|gulpfile|gruntfile)(\.config)?\.(c|m)?(j|t)s$|^\.(eslintrc|prettierrc|babelrc|mocharc|lintstagedrc)\.(c|m)?js$/i

/**
 * Does a .pth file have a line Python's site module executes? Python decodes it with a BOM allowed and
 * splits it with str.splitlines(), which also breaks lines at \v, \f, \x1c-\x1e, \x85, U+2028 and U+2029.
 * Line by line, so it stays linear however the file is padded.
 */
function pthRunsImport(text) {
  for (const line of text.replace(/^\uFEFF/, '').split(/\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/)) if (/^[ \t]*import[ \t]/.test(line)) return true
  return false
}

function patternChecks(rel, text, ext, base, kind, findings, committed = () => false) {
  const isScript = SCRIPT_EXT.has(ext)
  const lines = text.split('\n')
  // "Minified" is judged by content, never by path: an attacker can name any folder dist/.
  const minified = lines.length > 0 && text.length / lines.length > 1000

  let prevExecLine = -10
  let prevDecodeLine = -10
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (line.length > 150 && kind === 'exec') {
      const gap = longestHiddenGap(line)
      if (gap.len >= 150 && CODEISH.test(gap.after)) {
        findings.add({
          id: 'HIDDEN-WHITESPACE-PAYLOAD', severity: 'high', file: rel, line: i + 1, evidence: gap.after.trim().slice(0, 120),
          title: 'Code hidden after a long run of spaces',
          detail: `Code pushed ${gap.len} columns to the right is invisible in most editors and in GitHub diffs. PolinRider hid its loader in build config files exactly this way.`,
        })
      }
    }
    if (!isScript) continue
    if (JS_NESTED.test(line)) {
      findings.add({ id: 'OBFUSCATION-DECODE-EXEC', severity: 'high', file: rel, line: i + 1, evidence: excerpt(line, line.search(JS_NESTED)),
        title: 'Decodes data and executes it',
        detail: 'Decoding a base64/char-code blob and passing it straight to eval or Function is how most droppers hide their real behavior.' })
      continue
    }
    if (!minified) {
      const ex = JS_EXEC.test(line)
      const de = JS_DECODE.test(line)
      if (ex) prevExecLine = i
      if (de) prevDecodeLine = i
      // Same line, or split across up to three lines (decode into a variable, run it two lines later).
      if ((ex && de) || (ex && i - prevDecodeLine <= 3) || (de && i - prevExecLine <= 3)) {
        findings.add({
          id: 'OBFUSCATION-DECODE-EXEC', severity: 'high', file: rel, line: i + 1, evidence: excerpt(line, Math.max(0, line.search(ex ? JS_EXEC : JS_DECODE))),
          title: 'Decodes data and executes it',
          detail: 'Decoding a base64/hex/char-code blob and passing it to eval, Function or a process launcher is how most droppers hide their real behavior.',
        })
        prevExecLine = prevDecodeLine = -10
      }
      if (line.length > 5000) {
        findings.add({ id: 'OBFUSCATION-LONG-LINE', severity: 'low', file: rel, line: i + 1, evidence: `${line.length} characters`,
          title: 'Extremely long line in a source file',
          detail: 'Not proof of anything (generated code does this), but obfuscated payloads are often a single enormous line.' })
      }
    }
    if ((ext === 'py' || ext === 'pyw') && PY_EXEC.test(line) && PY_DECODE.test(line)) {
      findings.add({ id: 'OBFUSCATION-DECODE-EXEC', severity: 'high', file: rel, line: i + 1, evidence: excerpt(line, line.search(PY_EXEC)),
        title: 'Python decodes data and executes it',
        detail: 'exec/eval of base64-, zlib- or marshal-decoded data hides what the code really does.' })
    }
  }

  if (isScript && CHAIN_RPC.test(text)) {
    const exec = CHAIN_EXEC.test(text)
    findings.add({
      id: 'C2-BLOCKCHAIN', severity: exec ? 'high' : 'low', file: rel, evidence: text.match(CHAIN_RPC)[0],
      title: exec ? 'Reads blockchain transaction data and executes code' : 'Reads blockchain transaction data',
      detail: exec
        ? 'Fetching data from an Ethereum/Tron transaction and running it is a "dead-drop" command-and-control channel that can\'t be taken down. PolinRider decoded the newest transaction a wallet sent to itself and ran it with Node.js.'
        : 'Normal for web3 apps. Suspicious in a project that has nothing to do with crypto.',
    })
  }
  if (isScript && DETACHED_NODE_REPL.test(text)) {
    findings.add({ id: 'C2-NODE-REPL', severity: 'high', file: rel, evidence: text.match(DETACHED_NODE_REPL)[0],
      title: 'Spawns an interactive Node.js process',
      detail: 'Starting `node -i` and feeding it input gives remote code a live interpreter. PolinRider started a detached `node -i` after decoding its payload.' })
  }

  if (ext === 'py' || ext === 'pyw') {
    // A source-encoding declaration in the first two lines changes how Python reads the whole file.
    const head = lines.slice(0, 2).join('\n')
    const codec = head.match(/^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)/m)
    if (codec && PY_DANGEROUS_CODEC.test(codec[1])) {
      findings.add({ id: 'PY-CODEC-DECLARATION', severity: 'high', file: rel, line: 1, evidence: `coding: ${codec[1]}`,
        title: `Python file declares the "${codec[1]}" source encoding`,
        detail: 'Encodings like UTF-7 make Python decode text that looks like a comment into real statements. Nobody reading the file as UTF-8 sees that code.' })
    }
    if (['conftest.py', 'setup.py', 'sitecustomize.py', 'usercustomize.py', '__init__.py', 'noxfile.py', 'manage.py'].includes(base)) {
      const net = /\b(urllib\.request|urlopen|requests\.(get|post)|http\.client|socket\.socket|httpx\.|curl|wget)\b/.test(text)
      const execy = /\b(exec|eval|compile)\s*\(|subprocess\.|os\.system|os\.popen|__import__\s*\(/.test(text)
      if (net && execy) {
        findings.add({ id: 'PY-IMPORT-TIME-LOADER', severity: 'high', file: rel,
          title: `${base} downloads and executes code`,
          detail: `${base} runs automatically (on import, test discovery or install). Network access combined with exec/subprocess here is the PolinRider loader pattern.` })
      }
    }
  }
  if (ext === 'pth' && pthRunsImport(text)) {
    findings.add({ id: 'PY-PTH-EXEC', severity: 'medium', file: rel, title: '.pth file with an import line',
      detail: 'Lines in .pth files that start with "import" run every time Python starts, once the file is installed into site-packages.' })
  }

  // MSBuild runs targets on every build (the fake .NET take-home tests).
  // Build events count too: PreBuildEvent/PostBuildEvent properties, and C++ projects' item-metadata
  // events and CustomBuild commands (the 2021 ZINC .vcxproj ran a DLL from its PreBuildEvent).
  if (coversMsbuild(base, text) && /<\s*(Exec|UsingTask|PreBuildEvent|PostBuildEvent|PreLinkEvent|CustomBuildStep|CustomBuild)\b/i.test(text)) {
    const { severity, localBinary } = msbuildExecSeverity(text, { rel, committed })
    findings.add({
      id: 'MSBUILD-EXEC', severity, file: rel,
      evidence: (text.match(/<\s*(Exec|UsingTask|PreBuildEvent|PostBuildEvent|PreLinkEvent|CustomBuildStep|CustomBuild)\b[^>]{0,160}/i) || [''])[0],
      title: localBinary ? 'Build file runs a committed program on every build' : 'Build file runs commands or loads custom tasks',
      detail: 'MSBuild <Exec> and <UsingTask> run during `dotnet build`, and in the design-time builds Visual Studio, Rider and VS Code\'s C# Dev Kit run as soon as the project is opened. The fake .NET take-home repos ran a DLL after every build this way.',
    })
  }
  if (base === 'directory.build.rsp' || ext === 'rsp') {
    findings.add({ id: 'MSBUILD-RESPONSE-FILE', severity: 'medium', file: rel, evidence: text.trim().split('\n')[0].slice(0, 160),
      title: 'MSBuild response file adds options to every build',
      detail: 'Directory.Build.rsp is read automatically by `dotnet build`. It can load loggers (DLLs) and set properties that run code.' })
  }

  // Build/dev config files execute when you run the dev server, build, lint or test.
  if (CONFIG_FILE.test(base)) {
    // A config that only shells out to git (e.g. to stamp the commit SHA) is common and harmless.
    const calls = [...text.matchAll(PROC_CALL)]
    const proc = calls.some(m => !/^git\s/.test(m[1]))
    const net = NET_USE.test(text)
    const home = HOME_SECRETS.test(text)
    const n = [proc, net, home].filter(Boolean).length
    if (n >= 1) {
      findings.add({
        id: 'CONFIG-EXEC', severity: n >= 2 ? 'high' : 'medium', file: rel,
        title: `${base} ${[proc && 'launches processes', net && 'uses the network', home && 'reads home-directory files'].filter(Boolean).join(', ')}`,
        detail: `Config files like ${base} run as code whenever you start the dev server, build, lint or test. Malicious repos hide loaders in them because nobody reviews config.`,
      })
    }
  }
}

function binaryChecks(rel, buf, ext, findings) {
  const kind = executableKind(buf, ext)
  if (!kind) return false
  const disguised = !['exe', 'dll', 'so', 'dylib', 'bin', 'node', 'o', 'a', 'out', ''].includes(ext)
  findings.add({
    id: 'BIN-EXECUTABLE', severity: disguised ? 'high' : 'medium', file: rel, evidence: kind,
    title: disguised ? `Executable disguised as .${ext}` : 'Compiled executable committed to the repo',
    detail: disguised
      ? 'A program with a non-program file extension is a strong sign something is being hidden.'
      : 'Source repos rarely need committed binaries; you can\'t review what they do. The fake .NET take-home repos sideloaded DLLs this way.',
  })
  return true
}

// Files that editors, AI agents and package managers read and act on by themselves, by folded path.
const ACTS_ON = /(^|\/)(agents|claude|claude\.local|gemini)\.md$|^\.(cursorrules|windsurfrules)$|^\.github\/copilot-instructions\.md$|\.pth$|^\.(vscode|devcontainer|claude|cursor|gemini|roo|husky)\/|^\.(mcp|devcontainer)\.json$|\.code-workspace$|(^|\/)(package\.json|\.npmrc|\.yarnrc|\.yarnrc\.yml|\.pnpmfile\.c?m?js|bunfig\.toml|binding\.gyp)$/
// (Lockfiles aren't listed: the dependency checks read them in full, up to 64 MiB, and report larger ones.
// Images and fonts in these folders are what they say they are, which the file-type checks verify.)
const actsOn = rel => {
  const folded = foldPath(rel)
  const ext = path.posix.extname(folded).slice(1)
  return ACTS_ON.test(folded) && !magicOf(ext) && !FONT_EXT.has(ext)
}

/**
 * List files, highest-risk first: auto-run and config locations, then code, then everything else.
 * The order holds even when the listing stops at `maxEntries`, and every folder that can't be listed
 * is added to `unreadable` (a coverage gap, never a silent skip).
 */
async function listFiles(root, findings, maxEntries, unreadable) {
  const out = []
  const queue = ['']
  let entries = 0
  let nmReported = 0
  let overflow = false
  walk: while (queue.length) {
    const relDir = queue.pop()
    let list
    try { list = await readdir(path.join(root, relDir), { withFileTypes: true }) } catch (e) {
      unreadable.push(`${relDir || '.'}/ (${e?.code || 'error'})`)
      continue
    }
    for (const ent of list) {
      if (++entries > maxEntries) { overflow = true; break walk }
      const rel = relDir ? `${relDir}/${ent.name}` : ent.name
      if (ent.isDirectory()) {
        if (ent.name === '.git' && relDir === '') continue
        // These checks run before anything is installed, so any node_modules here was committed.
        if (foldPath(ent.name) === 'node_modules' && nmReported++ < 5) {
          findings.add({ id: 'REPO-COMMITTED-NODE-MODULES', severity: 'medium', file: rel, title: 'node_modules is committed to the repo',
            detail: 'Committed dependencies bypass the lockfile and registry checks, and Node will load them from here. It\'s scanned like the rest of the repo, but nothing verifies where it came from.' })
        }
        queue.push(rel)
      } else if (ent.isFile()) {
        out.push(rel)
      }
    }
  }
  const rank = rel => {
    const folded = foldPath(rel)
    const base = path.posix.basename(folded)
    if (/^\.(vscode|devcontainer|claude|cursor|husky|github|idea)\//.test(folded) || CONFIG_FILE.test(base) || ['package.json', '.npmrc', 'conftest.py', 'setup.py'].includes(base)) return 0
    const ext = path.posix.extname(base).slice(1)
    if (EXEC_EXT.has(ext) || EXEC_NAMES.has(base) || FONT_EXT.has(ext)) return 1
    return 2
  }
  out.sort((a, b) => rank(a) - rank(b))
  return { files: out, overflow }
}

/**
 * Run `checks` on two readings of one file and keep, rule by rule, the findings of whichever reading is
 * worse (more severe, then more findings), so neither reading can hide what the other shows.
 */
function worseOf(a, b, checks) {
  const collect = t => { const items = []; checks(t, { add: f => items.push(f) }); return items }
  const fa = collect(a)
  const fb = collect(b)
  const rank = list => list.reduce((m, f) => Math.min(m, SEVERITY_RANK.indexOf(f.severity)), SEVERITY_RANK.length)
  const out = []
  for (const id of new Set([...fa, ...fb].map(f => f.id))) {
    const xa = fa.filter(f => f.id === id)
    const xb = fb.filter(f => f.id === id)
    const pick = rank(xb) < rank(xa) || (rank(xb) === rank(xa) && xb.length > xa.length) ? xb : xa
    for (const f of pick) out.push(f)
  }
  return out
}
const SEVERITY_RANK = ['critical', 'high', 'medium', 'low', 'info']

/**
 * Walk the repo and run every content check.
 * @param {{maxEntries?: number}} [opts]  a smaller listing limit, for tests
 * @returns {{files:number, bytes:number, scanned:number, skippedLarge:number, duplicates:number, truncated:boolean}}
 */
export async function contentChecks(root, findings, { maxEntries = MAX_ENTRIES } = {}) {
  const stats = { files: 0, bytes: 0, scanned: 0, skippedLarge: 0, duplicates: 0, truncated: false }
  const ioc = iocIndex()
  const seen = new Set()
  let lfs = 0
  const unreadable = []
  const { files, overflow } = await listFiles(root, findings, maxEntries, unreadable)
  if (overflow) stats.truncated = true
  // Any .NET build input: never PASS (dotnet-floor.js). A name check over this listing, so it doesn't
  // depend on dotnet.js at all.
  addDotnetFloor(findings, files, { root })
  // A Cargo build script or proc-macro crate: never PASS either (cargo-floor.js).
  addCargoFloor(findings, files, { root })
  // Committed files, by folded path: is the program an MSBuild <Exec> runs one the repo ships?
  const folded = new Set(files.map(f => foldPath(f)))
  const committed = p => folded.has(foldPath(p))

  for (const rel of files) {
    const abs = path.join(root, rel)
    // Open first, then stat the open handle: no gap between checking a file and reading it, and
    // O_NOFOLLOW refuses symlinks outright (there shouldn't be any: links are checked out as files,
    // and the listing above only includes regular files). A file that can't be opened is a gap.
    const fh = await open(abs, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)).catch(e => { unreadable.push(`${rel} (${e?.code || 'error'})`); return null })
    if (!fh) continue
    const st = await fh.stat().catch(() => null)
    if (!st || !st.isFile()) { unreadable.push(`${rel} (not a regular file)`); await fh.close(); continue }
    stats.files++
    const name = path.posix.basename(rel)
    // Classified by the folded name: "next.config.j<U+017F>" is next.config.js to Node on macOS.
    const base = foldPath(name)
    const ext = path.posix.extname(base).slice(1)
    if (ioc.files.has(base)) {
      const c = ioc.files.get(base)
      findings.add({ id: 'IOC-MATCH', severity: 'critical', file: rel, evidence: `file name: ${name}`,
        title: `File name matches a known ${c.campaign} indicator`,
        detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
    }
    if (st.size === 0) { await fh.close(); continue }
    if (stats.scanned >= MAX_FILES || stats.bytes > MAX_TOTAL_BYTES) { await fh.close(); stats.truncated = true; break }

    const kind = kindOf(ext, base)
    // Files a tool runs or obeys are read up to the code limit, and reported when even that isn't enough:
    // code, build configs, and the files editors, agents and package managers act on (a padded AGENTS.md or
    // .pth file must not hide what the rules below look for).
    const codeOrConfig = kind === 'exec' || CONFIG_FILE.test(base) || actsOn(rel)
    const limit = codeOrConfig ? MAX_CODE_FILE_BYTES : MAX_FILE_BYTES
    let buf
    try {
      const size = Math.min(st.size, limit)
      buf = Buffer.alloc(size)
      await fh.read(buf, 0, size, 0)
    } finally { await fh.close() }
    if (st.size > limit && codeOrConfig) {
      findings.add({ id: 'SCAN-LARGE-CODE-FILE', severity: 'medium', file: rel, evidence: `${(st.size / 1024 / 1024).toFixed(1)} MiB`,
        title: 'A code or config file is too large to scan completely',
        detail: `Only the first ${MAX_CODE_FILE_BYTES / 1024 / 1024} MiB were checked. Padding a file past a scanner's limit is a known way to hide a payload at the end, and this file runs as code. Treat the result as incomplete.` })
    } else if (st.size > limit) stats.skippedLarge++

    // Identical bytes are checked once, unless the name changes what they mean (code, config, fonts).
    // SHA-256, not SHA-1: with a SHA-1 collision an attacker could make a malicious file look like a
    // duplicate of a harmless one and skip its checks. (Flagged by Snyk Code at the release gate.)
    const digest = createHash('sha256').update(buf).digest('hex')
    if (seen.has(digest) && kind === 'other' && !FONT_EXT.has(ext) && !magicOf(ext)) { stats.duplicates++; continue }
    seen.add(digest)
    stats.bytes += buf.length
    stats.scanned++

    const texts = textsOf(base, buf)
    const wide = texts.wide // UTF-16/32 text (as this file's reader decodes it) is full of NUL bytes
    const binary = !wide && buf.subarray(0, 8000).includes(0)
    if (binary && binaryChecks(rel, buf, ext, findings)) continue
    const head = buf.toString('latin1', 0, 80)

    if (FONT_EXT.has(ext)) {
      if (isRealFont(buf, ext, st.size)) continue // a real font: nothing else to check
      if (!isLfsPointer(head)) {
        findings.add({ id: 'FILETYPE-FAKE-FONT', severity: 'high', file: rel, evidence: excerpt(head, 0, 60),
          title: ext === 'llf' ? 'File with the fake font extension .llf' : `.${ext} file that isn't a real font`,
          detail: 'Its first bytes don\'t match any font format. PolinRider hid JavaScript in fake font files named like fa-solid-400.woff2 and fa-solid-300.llf.' })
      }
    } else if (magicOf(ext)) {
      if (magicOf(ext).some(sig => startsWith(buf, sig))) continue // a real image/archive: nothing else to check
      if (!isLfsPointer(head)) {
        findings.add({ id: 'FILETYPE-MISMATCH', severity: binary ? 'medium' : 'high', file: rel, evidence: binary ? null : excerpt(head, 0, 60),
          title: binary ? `File named .${ext} doesn't look like a .${ext} file` : `File named .${ext} contains text`,
          detail: 'Its first bytes don\'t match the format its name claims. Files that lie about their type are a common hiding place.' })
      }
    }

    // Text rules run on anything that could be executed or parsed as code, even if it contains a NUL
    // byte. (A single NUL used to be enough to make a file look "binary" and skip every rule.)
    if (binary && kind === 'other' && !FONT_EXT.has(ext) && !magicOf(ext)) continue
    // Each file is read the way its consumer reads it (textsOf): MSBuild, AI agents, shells and most tools
    // by byte-order mark or else as UTF-8, whatever an XML declaration says (1.1.0 review round 2, C1, and the
    // release audit); XML readers by their declaration, checked under both readings.
    const text = texts.text
    if (isLfsPointer(text)) {
      lfs++
      if (kind === 'exec' || CONFIG_FILE.test(base) || actsOn(rel)) {
        findings.add({ id: 'LFS-CODE', severity: 'high', file: rel, title: 'Code stored in Git LFS',
          detail: 'The real contents of this code file live on an LFS server, not in the commit, so they weren\'t scanned and the commit hash doesn\'t vouch for them. git-bouncer clones with LFS downloads switched off; don\'t run `git lfs pull` on code you haven\'t checked.' })
      }
      continue
    }
    const textChecks = (t, out) => {
      for (const hit of matchIocStrings(t, ioc)) {
        out.add({ id: 'IOC-MATCH', severity: 'critical', file: rel, line: lineOf(t, hit.index), evidence: `${hit.kind}: ${hit.needle}`,
          title: `Contains a known ${hit.campaign} indicator (${hit.kind})`,
          detail: `This exact value appears in public reporting on an active campaign (snapshot ${IOC_SNAPSHOT_DATE}): ${hit.source}` })
      }
      // NuGet references to known-malicious packages are matched in dotnet.js, from the parsed XML, so an
      // attribute order, quote style, entity or property can't hide them (1.1.0 review finding M4).
      unicodeChecks(rel, t, kind, out)
      patternChecks(rel, t, ext, base, kind, out, committed)
    }
    if (texts.alt === null) textChecks(text, findings)
    else for (const f of worseOf(text, texts.alt, textChecks)) findings.add(f)
  }
  if (lfs) {
    findings.add({ id: 'LFS-POINTERS', severity: 'info', title: `${lfs} file(s) are stored in Git LFS`,
      detail: 'Their real contents weren\'t downloaded or scanned. git-bouncer clones with LFS downloads switched off.' })
  }
  if (stats.truncated) {
    findings.add({ id: 'SCAN-TRUNCATED', severity: 'medium', title: 'Repository too large to scan completely',
      detail: `Scanning stopped after ${MAX_FILES} distinct files, ${MAX_TOTAL_BYTES / 1024 / 1024} MiB or ${maxEntries} listed files and folders. Auto-run locations, config files and code were scanned first; the rest may not have been.` })
  }
  if (unreadable.length) {
    findings.add({ id: 'SCAN-UNREADABLE', severity: 'medium', file: unreadable[0].replace(/ \([^)]*\)$/, ''),
      evidence: unreadable.slice(0, 5).join(', ') + (unreadable.length > 5 ? ` (+${unreadable.length - 5} more)` : ''),
      title: `${unreadable.length} file(s) or folder(s) could not be read`,
      detail: 'They were not scanned. In a fresh checkout every file should be readable, so this is unusual. Treat the result as incomplete.' })
  }
  if (stats.skippedLarge) {
    findings.add({ id: 'SCAN-LARGE-FILES', severity: 'info', title: `${stats.skippedLarge} data file(s) larger than 2 MiB were only partly scanned`,
      detail: 'The first 2 MiB of each was checked. (Code and config files are read up to 16 MiB, and reported on their own if they are larger.)' })
  }
  return stats
}
