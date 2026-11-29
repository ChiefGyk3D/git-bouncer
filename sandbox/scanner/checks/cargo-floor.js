// Cargo builds that run repo code are never called safe (issue #36, Cargo first).
//
// `cargo build`, `cargo check` and rust-analyzer (which runs when an IDE opens the folder) compile and RUN
// a crate's `build.rs` build script and any procedural-macro crate it depends on, and cargo reads
// `.cargo/config(.toml)` (which can name a compiler wrapper or a runner) and `rust-toolchain(.toml)`.
// git-bouncer reads those files like any other but doesn't model what they do, so a repo that has one gets
// CARGO-BUILD-UNVERIFIED, a coverage gap: the result is never PASS (same mechanism as the .NET floor in
// dotnet-floor.js: exit code 2, "incomplete", shown as "BUILD IT IN A SANDBOX" when it is the only gap).
//
// Fail closed, no TOML parser (this repo has no dependencies). A repo triggers it when, for any Cargo.toml
// in any folder (so workspace members count):
//   - a build.rs sits beside it (always, even with `build = false`), or [package] has a `build` key, or
//   - [lib] is a proc-macro crate: `proc-macro` / `proc_macro` set to anything but false, or a `crate-type`
//     that mentions proc-macro (string or array, any spelling), or
//   - a `.cargo/config` or `.cargo/config.toml` exists in that folder or any folder above it, up to the
//     repo root (existence alone triggers), or
//   - a `rust-toolchain` or `rust-toolchain.toml` in that folder or above has a `path` key, or
//   - a line of the manifest can't be read with confidence (an unreadable or oversized file, a NUL byte,
//     bytes that aren't UTF-8, a line break other than \n, \r\n or a lone \r, or a line that isn't a table
//     header, a key = value, a comment, or part of a multi-line value).
// NOT covered: the build scripts and proc macros of crates.io dependencies (they only exist once cargo
// downloads them).

import { openSync, readSync, closeSync, fstatSync } from 'node:fs'
import path from 'node:path'
import { foldPath } from '../paths.js'
import { CARGO_FLOOR_ID } from '../findings.js'

export { CARGO_FLOOR_ID }

const MAX_TOML = 2 * 1024 * 1024
// \n, \r\n and a lone \r end a line. Any other break (VT, FF, NEL, LS, PS), a NUL or a replacement
// character (bytes that weren't UTF-8) means the file can't be read with confidence: a trigger.
const ODD = new RegExp('[\\v\\f' + String.fromCharCode(0x85, 0x2028, 0x2029, 0, 0xfffd) + ']')

/** Remove a trailing `# comment` that is outside quotes. */
function stripComment(line) {
  let q = null
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (q) { if (ch === '\\' && q === '"') i++; else if (ch === q) q = null } else if (ch === '"' || ch === "'") q = ch
    else if (ch === '#') return line.slice(0, i)
  }
  return line
}

/** Net open brackets/braces of a value, outside quotes (>0: the value continues on the next line). */
function depthOf(s) {
  let q = null
  let d = 0
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    if (q) { if (ch === '\\' && q === '"') i++; else if (ch === q) q = null } else if (ch === '"' || ch === "'") q = ch
    else if (ch === '[' || ch === '{') d++
    else if (ch === ']' || ch === '}') d--
  }
  return d
}

const unquote = s => s.trim().replace(/^["']|["']$/g, '').trim()
const squash = s => s.toLowerCase().replace(/[-_\s]/g, '')
const PROC = /proc[-_\s]*macro/i

/**
 * What a Cargo.toml says about running code at build time.
 * @returns {{buildKey: boolean, procMacro: boolean, unreadable: boolean}}
 */
export function readCargoToml(text) {
  const r = { buildKey: false, procMacro: false, unreadable: false }
  const t = String(text).replace(new RegExp('^' + String.fromCharCode(0xFEFF)), '')
  if (ODD.test(t)) { r.unreadable = true; return r }
  let table = ''
  let pending = null // a multi-line value: { full, text, tri }
  const decide = (full, val) => {
    // `build = false` alone runs nothing (a build.rs beside the manifest still triggers, see cargoBuildInputs).
    if (full === 'package.build') { if (!/^false\s*$/.test(val.trim())) r.buildKey = true }
    else if (full === 'package' && /(^|[{,\s])["']?build["']?\s*=\s*(?!false\b)/.test(val)) r.buildKey = true
    const parts = full.split('.')
    const last = parts[parts.length - 1]
    const inLib = parts.length === 2 && parts[0] === 'lib'
    if (inLib && squash(last) === 'procmacro' && !/^false\b/.test(val.trim())) r.procMacro = true
    if (inLib && squash(last) === 'cratetype' && (PROC.test(val) || val.includes('\\'))) r.procMacro = true
    if (full === 'lib' && (PROC.test(val) || val.includes('\\'))) r.procMacro = true
  }
  for (const raw of t.split(/\r\n|[\n\r]/)) {
    if (pending) {
      pending.text += `\n${pending.tri ? raw : stripComment(raw)}`
      const done = pending.tri ? raw.includes(pending.tri) : depthOf(pending.text) <= 0
      if (done) { decide(pending.full, pending.text); pending = null }
      continue
    }
    const line = stripComment(raw).trim()
    if (!line) continue
    const h = /^\[\[?\s*([^\]]*?)\s*\]\]?$/.exec(line)
    if (h) { table = h[1].split('.').map(unquote).join('.'); continue }
    const kv = /^((?:"[^"]*"|'[^']*'|[A-Za-z0-9_.\- ])+?)\s*=\s*(.*)$/.exec(line)
    if (!kv) { r.unreadable = true; return r }
    const full = (table ? `${table}.` : '') + kv[1].split('.').map(unquote).join('.')
    const val = kv[2]
    const tri = /^("""|''')/.exec(val.trim())
    if (tri && !val.trim().slice(3).includes(tri[1])) { pending = { full, text: val, tri: tri[1] }; continue }
    if (depthOf(stripComment(val)) > 0) { pending = { full, text: stripComment(val), tri: null }; continue }
    decide(full, val)
  }
  if (pending) r.unreadable = true
  return r
}

function readSmall(abs) {
  let fd
  try {
    fd = openSync(abs, 'r')
    const size = fstatSync(fd).size
    if (size > MAX_TOML) return null
    const b = Buffer.alloc(size)
    readSync(fd, b, 0, size, 0)
    return b.toString('utf8')
  } catch { return null } finally { if (fd !== undefined) closeSync(fd) }
}

const norm = rel => foldPath(String(rel).replace(/\\/g, '/'))
const baseOf = rel => path.posix.basename(norm(rel))
const dirOf = rel => { const d = path.posix.dirname(norm(rel)); return d === '.' ? '' : d }
const join = (d, n) => (d ? `${d}/${n}` : n)
/** The folder and every folder above it, up to the repo root (''). */
function* upFrom(d) {
  for (;;) { yield d; if (!d) return; const i = d.lastIndexOf('/'); d = i < 0 ? '' : d.slice(0, i) }
}

/**
 * Paths (at most `limit`) that make a Cargo build run repo code. Needs `root` to read the manifests.
 * @returns {string[]}
 */
export function cargoBuildInputs(files, root, limit = 4) {
  const hits = []
  const add = rel => { if (!hits.includes(rel) && hits.length < limit) hits.push(rel) }
  const byFolded = new Map(files.map(f => [norm(f), f]))
  const scripts = new Set(files.filter(f => baseOf(f) === 'build.rs').map(dirOf))
  const read = rel => (root ? readSmall(path.join(root, rel)) : null)
  for (const rel of files) {
    if (baseOf(rel) !== 'cargo.toml') continue
    const dir = dirOf(rel)
    const text = read(rel)
    if (text === null) { add(rel); continue } // unreadable: can't tell
    const t = readCargoToml(text)
    if (t.buildKey || t.procMacro || t.unreadable || scripts.has(dir)) add(rel)
    for (const d of upFrom(dir)) {
      for (const n of ['.cargo/config', '.cargo/config.toml']) { const hit = byFolded.get(join(d, n)); if (hit) add(hit) }
      for (const n of ['rust-toolchain', 'rust-toolchain.toml']) {
        const hit = byFolded.get(join(d, n))
        if (!hit) continue
        const tt = read(hit)
        if (tt === null || ODD.test(tt) || /(^|[\s,{])["']?path["']?\s*=/.test(tt)) add(hit)
      }
    }
  }
  return hits
}

/**
 * Add CARGO-BUILD-UNVERIFIED once, when the Cargo build may run repo code.
 * @param {{root?: string}} [opts]  root: the repo folder (to read the manifests)
 * @returns {boolean} whether the repo has such a Cargo build
 */
export function addCargoFloor(findings, files, { root } = {}) {
  const hits = cargoBuildInputs(files, root)
  if (!hits.length) return false
  if (findings.has(CARGO_FLOOR_ID)) return true
  findings.add({
    id: CARGO_FLOOR_ID, severity: 'medium', file: hits[0], evidence: hits.join(', '),
    title: 'Build this Rust project only in a throwaway environment',
    detail: 'This Cargo project has something that runs code when it is built: a build script (build.rs), a procedural-macro crate, a .cargo/config file or a rust-toolchain path, or a Cargo.toml git-bouncer could not read with confidence. `cargo build` and `cargo check` run that code, and so does rust-analyzer as soon as an IDE opens the folder. git-bouncer never calls this build safe, even when it finds nothing wrong. Build it, and open the folder in an IDE, only in a throwaway VM, container or Codespace with no credentials, not on your own machine. Build scripts of crates.io dependencies are not analysed.',
  })
  return true
}
