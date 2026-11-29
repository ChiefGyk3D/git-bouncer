// .NET 10 file-based apps (1.1.0 release audit): a lone app.cs whose first lines carry `#:` directives
// (`#:package Id@version`, `#:sdk Name@version`, `#:property Name=Value`, `#:project path`) and maybe a
// `#!/usr/bin/env dotnet` line. `dotnet run app.cs`, `dotnet build app.cs` and the C# extension for VS Code
// (Roslyn's file-based programs, on by default) turn those into a virtual project and restore and build it,
// with no *.csproj in sight. C# scripts (.csx) and F# scripts (.fsx) pull NuGet packages with `#r "nuget: ..."`.

import { openSync, readSync, closeSync, fstatSync } from 'node:fs'

import { decodeMsbuild } from '../xml.js'

// How much of a file is read for its directives. A file past this is a file-based app anyway (fail closed).
export const HEADER_LIMITS = Object.freeze({ bytes: 4 * 1024 * 1024 })

/** The first `n` bytes of a file (all of it if smaller), and its size. */
export function readHead(abs, n) {
  let fd
  try {
    fd = openSync(abs, 'r')
    const size = fstatSync(fd).size
    const b = Buffer.alloc(Math.min(n, size))
    const got = readSync(fd, b, 0, b.length, 0)
    return { buf: b.subarray(0, got), size }
  } catch { return null } finally { if (fd !== undefined) closeSync(fd) }
}

// Roslyn ends a line at \r, \n, U+0085, U+2028 and U+2029, and skips \t, \v, \f, U+001A (Ctrl-Z) and every
// Unicode space separator (and a byte-order mark) as whitespace. Its exact rules for where the directive
// header ends aren't re-implemented here: git-bouncer fails closed instead (1.1.0 release audit, round 2).
const LINE_BREAK = /\r\n|[\r\n\u0085\u2028\u2029]/
const EDGE = /^[\s\u001A\uFEFF]+|[\s\u001A\uFEFF]+$/gu
const DIRECTIVE_LINE = /(?:^|[\r\n\u0085\u2028\u2029])[\s\u001A\uFEFF]*#[:!]/u

/**
 * The ways a compiler could read these bytes: by byte-order mark (UTF-8/16/32, else UTF-8), and as Latin-1
 * (what a file that isn't valid UTF-8 may fall back to, where the byte 0x85 is U+0085, a line break).
 */
export function readings(buf) {
  const a = decodeMsbuild(buf).text
  const b = buf.toString('latin1')
  return a === b ? [a] : [a, b]
}

/**
 * Every `#:` and `#!` line in a C# file, in any reading of it, anywhere in it: Roslyn reads `#:` directives
 * only at the top, but where "the top" ends depends on whitespace and line-break rules a scanner can get
 * wrong, so every such line counts (a directive after code is a compile error, so ordinary code has none).
 * @returns {{directives: {kind: string, value: string, line: number}[], capped: boolean}}
 *   kind: 'shebang', or the word after `#:` (package, sdk, property, project, ...), lowercased;
 *   capped: the file is larger than git-bouncer reads (it counts as an app, and its directives as unread)
 */
export function directivesOf(buf, { truncated = false } = {}) {
  const seen = new Set()
  const directives = []
  for (const text of readings(buf)) {
    if (!DIRECTIVE_LINE.test(text)) continue
    const lines = text.split(LINE_BREAK)
    for (let i = 0; i < lines.length; i++) {
      const t = lines[i].replace(EDGE, '')
      let d = null
      if (t.startsWith('#!')) d = { kind: 'shebang', value: t.slice(2).replace(EDGE, ''), line: i + 1 }
      else if (t.startsWith('#:')) {
        const m = /^#:[\s\u001A\uFEFF]*([A-Za-z][\w-]*)[\s\u001A\uFEFF]*(.*)$/u.exec(t)
        d = { kind: m ? m[1].toLowerCase() : '', value: (m ? m[2] : t.slice(2)).replace(EDGE, ''), line: i + 1 }
      }
      if (!d) continue
      const k = `${d.kind}\u0000${d.value}`
      if (seen.has(k)) continue
      seen.add(k)
      directives.push(d)
    }
  }
  return { directives, capped: truncated }
}

/** Read a .cs file's directives from disk. null: not readable (the content checks report unreadable files). */
export function fileBasedHeader(abs) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return null
  return directivesOf(h.buf, { truncated: h.size > h.buf.length })
}

/**
 * Does the file start with the two bytes "#!"? The SDK takes any such file as a file-based app's entry point,
 * whatever its name (VirtualProjectBuilder.IsValidEntryPointPath: `dotnet run tool`; release audit round 3).
 */
export function startsWithShebang(abs) {
  const h = readHead(abs, 2)
  return h !== null && h.buf.length === 2 && h.buf[0] === 0x23 && h.buf[1] === 0x21
}

// The directives the SDK acts on (and the ones newer SDKs add). In a file that isn't .cs, a `#:` line of
// another kind is a comment style some shell scripts use ("#: Usage: ..."), and the SDK would only stop
// with an error on it, so it doesn't make the file an app.
const SDK_DIRECTIVES = new Set(['package', 'sdk', 'property', 'project', 'include', 'exclude', 'ref', 'reference', 'file'])

/**
 * A file of any name that starts with "#!" and has a `#:` directive the SDK acts on: a file-based app it
 * would build (`#!/usr/bin/env dotnet` + `#:package ...` in a file called `tool`). An ordinary shell or
 * Python script starting with "#!" has none, and isn't one.
 * @returns {{directives: object[], capped: boolean}|null}  the directives, or null when it isn't one
 */
export function shebangApp(abs) {
  if (!startsWithShebang(abs)) return null
  const h = fileBasedHeader(abs)
  return h && h.directives.some(d => SDK_DIRECTIVES.has(d.kind)) ? h : null
}

/** Is this C# file a file-based app (any `#:` or `#!` line, or too large to read)? */
export function isFileBasedApp(abs) {
  const h = fileBasedHeader(abs)
  return h !== null && (h.directives.length > 0 || h.capped)
}

// `#r "nuget: Id, 1.0"` (C# and F# scripts), `#r @"nuget: ..."` and `#r """nuget: ..."""` (F#), and
// dotnet-script's `#load "nuget: Id, 1.0"`.
const NUGET_DIRECTIVE = /#(?:r|load)[\s\u001A\uFEFF]+(?:@|""")?"?[\s\u001A\uFEFF]*nuget[\s\u001A\uFEFF]*:([^"\r\n\u0085\u2028\u2029]*)/giu

/**
 * The NuGet packages a .csx/.fsx script pulls, read by byte-order mark (and as Latin-1). `capped`: the
 * script is larger than git-bouncer reads (it counts as pulling packages, and the rest is unread).
 * @returns {{packages: {id: string, version: string|null}[], uses: boolean, capped: boolean}}
 */
export function scriptPackages(abs) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return { packages: [], uses: false, capped: false }
  const packages = []
  const seen = new Set()
  let uses = false
  for (const text of readings(h.buf)) {
    for (const m of text.matchAll(NUGET_DIRECTIVE)) {
      uses = true
      const [idPart, ...rest] = m[1].split(',')
      const id = idPart.replace(EDGE, '')
      const version = rest.join(',').replace(EDGE, '').replace(/^version\s*=\s*/i, '') || null
      const k = `${id}\u0000${version}`
      if (!id || seen.has(k)) continue
      seen.add(k)
      packages.push({ id, version })
    }
  }
  const capped = h.size > h.buf.length
  return { packages, uses: uses || capped, capped }
}

/** Does a .csx/.fsx script pull NuGet packages? Past the read limit: yes (fail closed). */
export function scriptUsesNuget(abs) {
  return scriptPackages(abs).uses
}

/**
 * Split a `#:package` or `#:sdk` value into a name and a version: "Id@1.0.0", "Id@[1.0,2.0)", "Id@1.*",
 * or (older previews) "Id 1.0.0". A bare "Id" has no version: NuGet takes any version, the lowest.
 */
export function nameAndVersion(value) {
  const v = String(value).trim()
  const at = v.indexOf('@')
  if (at > 0) return { name: v.slice(0, at).trim(), version: v.slice(at + 1).trim() }
  const sp = v.search(/\s/)
  if (sp > 0) return { name: v.slice(0, sp), version: v.slice(sp).trim() }
  return { name: v, version: null }
}

/** Split a `#:property` value: "Name=Value", or (older previews) "Name Value". */
export function propertyOf(value) {
  const v = String(value).trim()
  const eq = v.indexOf('=')
  if (eq > 0) return { name: v.slice(0, eq).trim(), value: v.slice(eq + 1).trim() }
  const sp = v.search(/\s/)
  if (sp > 0) return { name: v.slice(0, sp), value: v.slice(sp).trim() }
  return { name: v, value: '' }
}
