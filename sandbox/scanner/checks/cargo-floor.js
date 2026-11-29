// Cargo builds that run repo code are never called safe (issue #36, Cargo first).
//
// `cargo build`, `cargo check` and rust-analyzer (which runs when an IDE opens the folder) compile and RUN
// a crate's `build.rs` build script and any procedural-macro crate it depends on. git-bouncer reads the
// source of those files like any other, but it doesn't model what they do, so a repo that has one gets
// CARGO-BUILD-UNVERIFIED, a coverage gap: the result is never PASS (same mechanism as the .NET floor in
// dotnet-floor.js: exit code 2, "incomplete", shown as "BUILD IT IN A SANDBOX" when it is the only gap).
//
// A repo triggers it when, in any folder, a Cargo.toml has
//   - a build script: a build.rs beside it, or `build = "..."` / `build = true` under [package]
//     (`build = false` turns the script off), or
//   - a procedural-macro crate: `proc-macro = true` under [lib].
// Workspace members are found because every Cargo.toml in the repo is looked at. NOT covered: the build
// scripts and proc macros of crates.io dependencies (they only exist once cargo downloads them).
//
// A plain name check plus a small line reader over each Cargo.toml, deliberately separate from the content
// checks so a bug or blind spot there can't stop it. A Cargo.toml that can't be read counts as a trigger.

import { openSync, readSync, closeSync, fstatSync } from 'node:fs'
import path from 'node:path'
import { foldPath } from '../paths.js'
import { CARGO_FLOOR_ID } from '../findings.js'

export { CARGO_FLOOR_ID }

const LINE_BREAK = new RegExp('\\r\\n|[\\n\\r' + String.fromCharCode(0x2028, 0x2029) + ']')
const MAX_TOML = 2 * 1024 * 1024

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

const unquote = s => s.trim().replace(/^["']|["']$/g, '').trim()

/**
 * What a Cargo.toml says about running code at build time.
 * @returns {{buildScript: boolean, buildOff: boolean, procMacro: boolean}}
 */
export function readCargoToml(text) {
  const r = { buildScript: false, buildOff: false, procMacro: false }
  let table = ''
  const setBuild = v => { const t = v.trim(); if (t === 'false') r.buildOff = true; else if (t) r.buildScript = true }
  const setProc = v => { if (/^true\b/.test(v.trim())) r.procMacro = true }
  for (const raw of String(text).split(LINE_BREAK)) {
    const line = stripComment(raw).trim()
    if (!line) continue
    const h = /^\[\[?\s*([^\]]*?)\s*\]\]?$/.exec(line)
    if (h) { table = h[1].split('.').map(unquote).join('.'); continue }
    const kv = /^((?:"[^"]*"|'[^']*'|[A-Za-z0-9_.\- ])+?)\s*=\s*(.*)$/.exec(line)
    if (!kv) continue
    const key = kv[1].split('.').map(unquote).join('.')
    const full = table ? `${table}.${key}` : key
    const val = kv[2]
    if (full === 'package.build') setBuild(val)
    else if (full === 'lib.proc-macro' || full === 'lib.proc_macro') setProc(val)
    else if (full === 'package' && val.trim().startsWith('{')) {
      const m = /(?:^|[{,\s])build\s*=\s*("[^"]*"|'[^']*'|true|false)/.exec(val)
      if (m) setBuild(m[1])
    } else if (full === 'lib' && val.trim().startsWith('{')) {
      const m = /(?:^|[{,\s])proc[-_]macro\s*=\s*(true|false)/.exec(val)
      if (m) setProc(m[1])
    }
  }
  return r
}

function readSmall(abs) {
  let fd
  try {
    fd = openSync(abs, 'r')
    if (fstatSync(fd).size > MAX_TOML) return null
    const b = Buffer.alloc(fstatSync(fd).size)
    readSync(fd, b, 0, b.length, 0)
    return b.toString('utf8')
  } catch { return null } finally { if (fd !== undefined) closeSync(fd) }
}

const baseOf = rel => path.posix.basename(foldPath(String(rel).replace(/\\/g, '/')))
const dirOf = rel => path.posix.dirname(foldPath(String(rel).replace(/\\/g, '/')))

/**
 * Paths (at most `limit`) that make a Cargo build run repo code. Needs `root` to read Cargo.toml files.
 * @returns {string[]}
 */
export function cargoBuildInputs(files, root, limit = 4) {
  const hits = []
  const scripts = new Set(files.filter(f => baseOf(f) === 'build.rs').map(dirOf))
  for (const rel of files) {
    if (baseOf(rel) !== 'cargo.toml') continue
    const text = root ? readSmall(path.join(root, rel)) : null
    if (text === null) { hits.push(rel); if (hits.length >= limit) break; continue } // unreadable: can't tell
    const t = readCargoToml(text)
    const dir = dirOf(rel)
    if (t.buildScript || t.procMacro || (scripts.has(dir) && !t.buildOff)) { hits.push(rel); if (hits.length >= limit) break }
  }
  return hits
}

/**
 * Add CARGO-BUILD-UNVERIFIED once, when a Cargo.toml says the build runs repo code.
 * @param {{root?: string}} [opts]  root: the repo folder (to read Cargo.toml files)
 * @returns {boolean} whether the repo has such a Cargo build
 */
export function addCargoFloor(findings, files, { root } = {}) {
  const hits = cargoBuildInputs(files, root)
  if (!hits.length) return false
  if (findings.has(CARGO_FLOOR_ID)) return true
  findings.add({
    id: CARGO_FLOOR_ID, severity: 'medium', file: hits[0], evidence: hits.join(', '),
    title: 'Build this Rust project only in a throwaway environment',
    detail: 'This Cargo project has a build script (build.rs) or a procedural-macro crate. `cargo build` and `cargo check` run that code, and so does rust-analyzer as soon as an IDE opens the folder. git-bouncer reads the files but does not model what they do, so it never calls this build safe, even when it finds nothing wrong. Build it, and open the folder in an IDE, only in a throwaway VM, container or Codespace with no credentials, not on your own machine. Build scripts of crates.io dependencies are not analysed.',
  })
  return true
}
