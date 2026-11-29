// .NET 10 file-based apps (1.1.0 release audit): a lone app.cs whose first lines carry `#:` directives
// (`#:package Id@version`, `#:sdk Name@version`, `#:property Name=Value`, `#:project path`) and maybe a
// `#!/usr/bin/env dotnet` line. `dotnet run app.cs`, `dotnet build app.cs` and the C# extension for VS Code
// (Roslyn's file-based programs, on by default) turn those into a virtual project and restore and build it,
// with no *.csproj in sight. C# scripts (.csx) and F# scripts (.fsx) pull NuGet packages with `#r "nuget: ..."`.

import { openSync, readSync, closeSync, fstatSync } from 'node:fs'

// How much of a file's start is read for its header, and how many lines it may have. A header still going
// at either limit counts as a file-based app (fail closed).
export const HEADER_LIMITS = Object.freeze({ bytes: 64 * 1024, lines: 2000, scriptBytes: 1024 * 1024 })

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

/**
 * The directives at the top of a C# file: before its first line that isn't blank, a comment, a `#!` line,
 * a `#:` directive or another preprocessor line (`#nullable`, `#region`, ...), which is where the SDK reads them.
 * @returns {{directives: {kind: string, value: string, line: number}[], capped: boolean}}
 *   kind: 'shebang', or the word after `#:` (package, sdk, property, project, ...), lowercased;
 *   capped: the header was still going when the text (or `maxLines`) ran out at a read limit
 */
export function leadingDirectives(text, { maxLines = HEADER_LIMITS.lines, truncated = false } = {}) {
  const lines = String(text).replace(/^\uFEFF/, '').split(/\r\n|\n|\r/)
  const directives = []
  let inBlock = false
  let i = 0
  let ended = false
  for (; i < lines.length && i < maxLines; i++) {
    let t = lines[i].trim()
    if (inBlock) {
      const end = t.indexOf('*/')
      if (end === -1) continue
      inBlock = false
      t = t.slice(end + 2).trim()
      if (!t || t.startsWith('//')) continue
      ended = true
      break
    }
    if (!t || t.startsWith('//')) continue
    if (t.startsWith('/*')) {
      const end = t.indexOf('*/', 2)
      if (end === -1) { inBlock = true; continue }
      const rest = t.slice(end + 2).trim()
      if (!rest || rest.startsWith('//')) continue
      ended = true
      break
    }
    if (t.startsWith('#!')) { directives.push({ kind: 'shebang', value: t.slice(2).trim(), line: i + 1 }); continue }
    if (t.startsWith('#:')) {
      const m = /^#:\s*([A-Za-z][\w-]*)\s*(.*)$/.exec(t)
      directives.push({ kind: m ? m[1].toLowerCase() : '', value: m ? m[2].trim() : t.slice(2).trim(), line: i + 1 })
      continue
    }
    if (t.startsWith('#')) continue // #nullable, #region, #if, ...
    ended = true
    break
  }
  // Still in the header when the lines (or the bytes read) ran out at a limit: can't tell what follows.
  const capped = !ended && (i >= maxLines || truncated)
  return { directives, capped }
}

/** Read a .cs file's header from disk. null: not readable (the content checks report unreadable files). */
export function fileBasedHeader(abs) {
  const h = readHead(abs, HEADER_LIMITS.bytes)
  if (!h) return null
  return leadingDirectives(h.buf.toString('utf8'), { truncated: h.size > h.buf.length })
}

/** Is this C# file a file-based app (any `#:` or `#!` directive in its header, or a header past the limits)? */
export function isFileBasedApp(abs) {
  const h = fileBasedHeader(abs)
  return h !== null && (h.directives.length > 0 || h.capped)
}

const NUGET_REF = /#r\s+"nuget:/i

/** Does a .csx/.fsx script pull NuGet packages (`#r "nuget: ..."`)? Past the read limit without one: yes (fail closed). */
export function scriptUsesNuget(abs) {
  const h = readHead(abs, HEADER_LIMITS.scriptBytes)
  if (!h) return false
  return NUGET_REF.test(h.buf.toString('utf8')) || h.size > h.buf.length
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
