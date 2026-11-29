// Dependency checks, run inside the sandbox after the content checks.
//
// Order matters:
//   1. read and neutralize project config that could change how npm behaves (.npmrc)
//   2. review package.json scripts (root and workspaces) and lockfiles statically
//   3. install with --ignore-scripts so npm verifies every tarball's sha512 against the lockfile
//   4. check registry signatures; read every install script npm WOULD run, straight from each
//      package's own package.json (the lockfile's hasInstallScript flag is the source of truth)
//   5. ask OSV about known-malicious packages and known vulnerabilities, one lockfile at a time
//
// Nothing in this file executes code from the repo or its dependencies.

import { open, rename, readdir, stat, mkdtemp } from 'node:fs/promises'
import path from 'node:path'
import { run, cleanEnv } from '../proc.js'
import { DOWNLOAD_EXEC } from './content.js'
import { iocIndex, IOC_SNAPSHOT_DATE } from './iocs.js'
import { POPULAR_NPM } from './popular.js'
import { foldPath, variantsOf } from '../paths.js'

const REGISTRY = 'https://registry.npmjs.org/'
const REGISTRY_HOSTS = new Set(['registry.npmjs.org', 'registry.yarnpkg.com'])

// npm settings in a project .npmrc that can make npm run a program or fetch from somewhere else,
// even with --ignore-scripts.
const DANGEROUS_NPMRC = new Map([
  ['registry', 'sends every package download to a different server'],
  ['git', 'chooses which program npm runs as "git"'],
  ['node-gyp', 'chooses which program npm runs to build native modules'],
  ['script-shell', 'chooses the shell npm runs scripts with'],
  ['shell', 'chooses the shell used by npm exec/npx'],
  ['node-options', 'passes options (like --require ./payload.js) to every Node process npm starts'],
  ['onload-script', 'runs a script whenever npm loads'],
  ['init-module', 'runs a script on npm init'],
  ['editor', 'chooses a program npm launches'],
  ['browser', 'chooses a program npm launches'],
  ['viewer', 'chooses a program npm launches'],
  ['strict-ssl', 'can turn off TLS certificate checking'],
  ['cafile', 'can make npm trust a different certificate authority'],
  ['ca', 'can make npm trust a different certificate authority'],
  ['proxy', 'routes npm traffic through a different server'],
  ['https-proxy', 'routes npm traffic through a different server'],
  ['userconfig', 'makes npm load another file (from the repo) as your user config, with any of these settings in it'],
  ['globalconfig', 'makes npm load another file (from the repo) as its global config, with any of these settings in it'],
  ['replace-registry-host', 'stops npm from rewriting lockfile download URLs to the registry'],
])

// Packages whose install scripts are well known and expected (native binaries, prebuilt downloads).
// Only trusted when the package really came from the npm registry. Additions need a reason.
const KNOWN_INSTALL_SCRIPTS = new Set([
  'esbuild', 'sharp', '@swc/core', 'puppeteer', 'bcrypt', 'sqlite3', 'better-sqlite3', 'canvas', 'node-sass',
  'protobufjs', 'core-js', 'core-js-pure', 'es5-ext', 'vue-demi', 'husky', 'nodemon', 'electron', '@prisma/client', 'prisma',
  '@prisma/engines', '@parcel/watcher', 'cypress', 'lefthook', 'msw', 'unrs-resolver', '@biomejs/biome', 'fsevents',
  'node-gyp', 'grpc', '@grpc/grpc-js', 'deasync', 'utf-8-validate', 'bufferutil', 'cpu-features', 'ssh2', 'leveldown',
  'workerd', '@sentry/cli', 'nx', 'playwright', 'playwright-core', 'spawn-sync', 'iltorb', 'nice-napi', 'argon2',
])

// npm runs these on install: the root project's own lifecycle scripts, plus "dependencies" (npm 7+).
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'dependencies']
const DEP_LIFECYCLE = ['preinstall', 'install', 'postinstall']
const RUN_SCRIPTS = ['dev', 'start', 'test', 'build', 'serve', 'predev', 'prestart', 'pretest', 'prebuild']
const BENIGN_ROOT_SCRIPT = /^(husky( install)?|is-ci \|\| husky( install)?|npx husky( install)?|lefthook install|simple-git-hooks|patch-package|node-gyp rebuild|ngcc|tsc( -b)?|npm run build|prisma generate|svelte-kit sync|nuxt prepare|nuxi prepare|astro sync|panda codegen)$/

const LOCKFILE_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock',
  'requirements.txt', 'poetry.lock', 'Pipfile.lock', 'uv.lock', 'pdm.lock', 'packages.lock.json', 'Cargo.lock',
  'go.mod', 'Gemfile.lock', 'composer.lock', 'pubspec.lock', 'mix.lock', 'gradle.lockfile', 'pom.xml'])
/** Compare hosts after parsing; a regex on the raw string would accept https://evil.example/registry.npmjs.org. */
const isRegistryUrl = u => { try { const x = new URL(u); return x.protocol === 'https:' && REGISTRY_HOSTS.has(x.hostname) } catch { return false } }
const KNOWN_PY_INDEXES = /^https:\/\/(download\.pytorch\.org|pypi\.nvidia\.com|data\.pyg\.org)\//

const MAX_CONFIG_BYTES = 16 * 1024 * 1024
const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024

/**
 * Read a whole file (size-capped) through one open handle, so the size check and the read can't diverge.
 * With `report`, a file over the cap is a coverage gap (SCAN-LARGE-CODE-FILE), never silently "absent":
 * padding package.json or a lockfile past the cap must not make its scripts disappear.
 * @param {{findings: object, label: string}} [report]
 */
async function readText(file, max = MAX_CONFIG_BYTES, report) {
  let fh
  try {
    fh = await open(file, 'r')
    const st = await fh.stat()
    if (!st.isFile()) return null
    if (st.size > max) {
      report?.findings.add({ id: 'SCAN-LARGE-CODE-FILE', severity: 'medium', file: report.label, evidence: `${(st.size / 1024 / 1024).toFixed(1)} MiB`,
        title: `${path.posix.basename(report.label)} is too large to check`,
        detail: `Package managers read this file automatically, but it is over the ${max / 1024 / 1024} MiB the scanner reads, so its scripts, settings or locked packages were not checked. Treat the result as incomplete.` })
      return null
    }
    return await fh.readFile('utf8')
  } catch { return null } finally { await fh?.close() }
}
async function readJson(file, max, report) { const t = await readText(file, max, report); if (t === null) return null; try { return JSON.parse(t.replace(/^\uFEFF/, '')) } catch { return undefined } }

/** The registry name and version npm downloads for a lockfile entry: from its tarball URL when it has one. */
/**
 * The package and version a registry tarball URL names, or null unless it is a plain one: https, a registry
 * host, and nothing URL parsing would rewrite (no "." or ".." segments, no %2e, no query). npm parses the
 * URL before downloading, so ".../esbuild/-/%2e%2e/%2e%2e/evil/-/evil-1.0.0.tgz" is really evil's tarball.
 */
export function registryTarball(resolved) {
  if (typeof resolved !== 'string' || /%2e/i.test(resolved)) return null
  let u
  try { u = new URL(resolved) } catch { return null }
  if (u.protocol !== 'https:' || !REGISTRY_HOSTS.has(u.hostname) || u.href !== resolved || u.search || u.hash) return null
  const m = u.pathname.match(/^\/((?:@[^/]+\/)?[^/]+)\/-\/([^/]+)\.tgz$/)
  if (!m) return null
  let name
  try { name = decodeURIComponent(m[1]) } catch { return null }
  const base = name.split('/').pop()
  return m[2].startsWith(`${base}-`) ? { name, version: m[2].slice(base.length + 1), host: u.hostname } : null
}

export function registryCoordinates(key, e) {
  const t = registryTarball(e.resolved)
  if (t) return { name: t.name, version: t.version }
  if (typeof e.resolved === 'string') return { name: String(e.name || key.split('node_modules/').pop()), version: null } // not a plain registry tarball: can't ask
  return { name: String(e.name || key.split('node_modules/').pop()), version: typeof e.version === 'string' ? e.version : null }
}

const MAX_REGISTRY_LOOKUPS = 500

/**
 * Ask the npm registry whether these exact versions have install scripts (its "hasInstallScript", from
 * the abbreviated metadata npm itself uses). Returns the keys that do, and labels of those it couldn't
 * ask about (a failed request, a missing version, or more than MAX_REGISTRY_LOOKUPS packages).
 * @param {{key: string, name: string, version: string}[]} pkgs
 */
export async function registryInstallScripts(pkgs, fetchImpl = globalThis.fetch) {
  const withScripts = []
  const unchecked = []
  const byName = new Map()
  for (const p of pkgs) {
    if (typeof p.name !== 'string' || !/^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/i.test(p.name) || typeof p.version !== 'string') { unchecked.push(`${p.name}@${p.version}`); continue }
    if (!byName.has(p.name)) byName.set(p.name, [])
    byName.get(p.name).push(p)
  }
  let asked = 0
  for (const [name, list] of byName) {
    if (++asked > MAX_REGISTRY_LOOKUPS || typeof fetchImpl !== 'function') { for (const p of list) unchecked.push(`${name}@${p.version}`); continue }
    let versions = null
    try {
      // The registry's URL form of a name: @scope%2Fname, everything else percent-encoded.
      const urlName = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name)
      const res = await fetchImpl(`${REGISTRY}${urlName}`, { headers: { accept: 'application/vnd.npm.install-v1+json' }, redirect: 'error', signal: AbortSignal.timeout(30_000) })
      if (res.ok) versions = (await res.json())?.versions ?? null
    } catch { versions = null }
    for (const p of list) {
      const v = versions && typeof versions === 'object' ? versions[p.version] : null
      if (!v || typeof v !== 'object') unchecked.push(`${name}@${p.version}`)
      else if (v.hasInstallScript === true) withScripts.push(p.key)
    }
  }
  return { withScripts, unchecked }
}

/**
 * Every package folder under the given node_modules folders, found on disk: nested node_modules, @scope
 * folders and packages bundled inside other packages included. Found by listing folders, never from
 * lockfile keys, which are just text in the repo. Links (workspace packages) aren't followed: their
 * package.json files are checked as projects. `incomplete` says what couldn't be listed.
 */
async function installedPackages(root, starts, maxEntries = MAX_WALK_ENTRIES) {
  const dirs = []
  const queue = [...starts]
  let entries = 0
  let incomplete = null
  const ls = async rel => {
    try {
      const list = await readdir(path.join(root, rel), { withFileTypes: true })
      entries += list.length
      return list
    } catch (e) {
      if (e?.code !== 'ENOENT' && e?.code !== 'ENOTDIR') incomplete ??= `${rel} could not be listed (${e?.code || 'error'})`
      return []
    }
  }
  for (let i = 0; i < queue.length; i++) {
    if (entries > maxEntries) { incomplete ??= `more than ${maxEntries} entries under node_modules`; break }
    for (const e of await ls(queue[i])) {
      if (!e.isDirectory() || e.name.startsWith('.')) continue // .bin, .cache: not packages
      const rel = `${queue[i]}/${e.name}`
      if (!e.name.startsWith('@')) { dirs.push(rel); queue.push(`${rel}/node_modules`); continue }
      for (const sub of await ls(rel)) {
        if (sub.isDirectory() && !sub.name.startsWith('.')) { dirs.push(`${rel}/${sub.name}`); queue.push(`${rel}/${sub.name}/node_modules`) }
      }
    }
  }
  return { dirs, incomplete }
}

/** Damerau-Levenshtein (optimal string alignment) distance, capped for speed. */
export function editDistance(a, b, cap = 3) {
  if (Math.abs(a.length - b.length) > cap) return cap + 1
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)])
  for (let j = 1; j <= b.length; j++) d[0][j] = j
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1)
    }
  }
  return Math.min(d[a.length][b.length], cap + 1)
}

const squash = s => s.replace(/[-_.]/g, '')
const scopeOf = s => (s.startsWith('@') ? s.slice(0, s.indexOf('/') + 1) : '')

/** If `name` looks like a misspelling of a popular package, return that package's name. */
export function typosquatOf(name, popular = POPULAR_NPM) {
  if (popular.has(name) || name.length < 4) return null
  const sq = squash(name)
  for (const p of popular) {
    if (squash(p) === sq) return p // crossenv vs cross-env
  }
  for (const p of popular) {
    if (p.length < 5) continue
    // Siblings in the same scope (@aws-sdk/client-sts vs client-sqs) are a family, not a squat.
    if (scopeOf(name) && scopeOf(name) === scopeOf(p)) continue
    const limit = p.length >= 10 ? 2 : 1
    if (editDistance(name, p, limit) <= limit) return p
  }
  return null
}

/** Parse an ini-style .npmrc into [key, value] pairs (keys lowercased, quotes removed like npm does). */
/**
 * One ini key or value the way npm's ini parser reads it: a quoted one is JSON (single quotes are removed
 * first); otherwise an unescaped ';' or '#' starts a comment and a backslash escapes ';', '#' or '\\'.
 */
function iniValue(raw) {
  const val = String(raw ?? '').trim()
  if (val.length >= 2 && ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))) {
    const inner = val.startsWith("'") ? val.slice(1, -1) : val
    try { const v = JSON.parse(inner); return typeof v === 'string' ? v : String(v) } catch { return inner }
  }
  let out = ''
  let esc = false
  for (const c of val) {
    if (esc) { out += ';#\\'.includes(c) ? c : `\\${c}`; esc = false } else if (c === ';' || c === '#') break
    else if (c === '\\') esc = true
    else out += c
  }
  return (esc ? `${out}\\` : out).trim()
}

/**
 * Parse an .npmrc into [key, value] pairs exactly as npm splits it: lines end at any run of CR or LF, a
 * line whose first non-blank character is ';' or '#' is a comment, a key is everything before the first
 * '=', and keys and values go through iniValue(). Keys inside [sections] are listed too (npm ignores
 * them, so this only over-reports). Keys are lowercased. ${VAR?} references in keys are dropped, the way
 * npm drops an unset optional variable; any other ${...} stays in, so callers can see it.
 * Differential-tested against npm's own ini parser (test/scanner-deps.test.js).
 */
export function parseNpmrc(text) {
  const out = []
  for (const line of text.replace(/^\uFEFF/, '').split(/[\r\n]+/)) {
    if (!line || /^\s*[;#]/.test(line) || /^\s*$/.test(line) || /^\[[^\]]*\]\s*$/.test(line)) continue
    const eq = line.indexOf('=')
    const key = iniValue(eq === -1 ? line : line.slice(0, eq)).replace(/\$\{[^${}?]+\?\}/g, '').replace(/\[\]$/, '').toLowerCase()
    out.push([key, eq === -1 ? 'true' : iniValue(line.slice(eq + 1))])
  }
  return out
}

function classifyResolved(resolved) {
  if (!resolved || typeof resolved !== 'string') return null
  if (/^(file|link|workspace|portal|patch):/.test(resolved)) return null
  if (/^git(\+ssh|\+https|\+http|\+file)?:|^github:|^gitlab:|^bitbucket:/.test(resolved)) return 'git'
  let u
  try { u = new URL(resolved) } catch { return 'odd' }
  // npm rewrites registry.npmjs.org "resolved" URLs to the configured https registry, so an old
  // http:// registry URL is noted, not treated like a download from an arbitrary http server.
  if (u.protocol === 'http:') return REGISTRY_HOSTS.has(u.hostname) ? 'oldRegistryHttp' : 'insecure'
  if (u.protocol !== 'https:') return 'odd'
  if (REGISTRY_HOSTS.has(u.hostname)) return null
  if (u.hostname === 'codeload.github.com') return 'git'
  return 'nonregistry'
}

/** A lockfile "version" that is really a location (a URL, a git spec, a GitHub shorthand), or null. */
const specVersion = p => (p && typeof p.version === 'string' && /[:/]/.test(p.version) ? p.version : null)

/** Count where one npm lockfile entry downloads from, and how it is pinned. */
function tallyNpmEntry(t, name, p) {
  if (p.link) return
  // A bundled package ships inside its parent's tarball and has no location of its own. One that does
  // have one is downloaded from it when the parent doesn't contain it, so it is judged like the rest.
  if ((p.bundled || p.inBundle) && typeof p.resolved !== 'string' && !specVersion(p)) return
  // npm takes tarball and git locations from "version" too (v1 lockfiles write them there), even when
  // "resolved" points at the registry, so both are judged. A real version number never has ':' or '/'.
  const wheres = [typeof p.resolved === 'string' ? p.resolved : null, specVersion(p)].filter(Boolean)
  let git = false
  for (const at of wheres) {
    const kind = classifyResolved(at)
    if (kind) note(t, kind, `${name}@${p.version ?? '?'} → ${at.slice(0, 120)}`)
    if (kind === 'git') git = true
  }
  if (git) return // git dependencies are pinned by commit, not by an integrity hash
  const where = wheres[0] ?? null
  if (where && !p.integrity) t.noIntegrity++
  else if (p.integrity && !/sha(256|384|512)-/.test(p.integrity)) t.sha1Only++
}

const newTally = () => ({ insecure: [], oldRegistryHttp: [], nonregistry: [], git: [], odd: [], noIntegrity: 0, sha1Only: 0 })
const note = (t, kind, label) => { t[kind].push(t[kind].length < 5 ? label : null) }

/**
 * Static review of the npm/yarn/pnpm lockfiles in one folder (the repo root by default), every spelling
 * of each name. Returns every package name seen, and npm's per-package info.
 */
export async function lockfileChecks(root, findings, rel = '') {
  const names = new Set()
  const npmEntries = [] // [key, entry] from package-lock v2/v3
  let offRegistry = false // anything here downloads from outside the registry (or over http, or from somewhere odd)
  const tally = (file, t) => { reportTally(findings, file, t); offRegistry ||= t.insecure.length + t.nonregistry.length + t.odd.length > 0 }
  const dir = path.join(root, rel)
  const here = await readdir(dir).catch(() => [])
  const label = n => (rel ? `${rel}/${n}` : n)

  for (const lockName of [...variantsOf(here, 'package-lock.json'), ...variantsOf(here, 'npm-shrinkwrap.json')]) {
    const lock = await readJson(path.join(dir, lockName), MAX_LOCKFILE_BYTES, { findings, label: label(lockName) })
    if (lock === undefined) {
      findings.add({ id: 'LOCK-UNPARSABLE', severity: 'medium', file: label(lockName), title: `${label(lockName)} is not valid JSON`,
        detail: 'npm can\'t use a broken lockfile, so the dependency tree couldn\'t be verified.' })
      continue
    }
    if (!lock) continue
    const t = newTally()
    const entries = []
    if (lock.packages && typeof lock.packages === 'object') {
      for (const [key, p] of Object.entries(lock.packages)) {
        if (!key || !p || typeof p !== 'object') continue
        entries.push([p.name || key.split('node_modules/').pop(), p, key])
        npmEntries.push([key, p])
      }
    } else if (lock.dependencies) {
      const walk = deps => { for (const [n, p] of Object.entries(deps || {})) { if (p && typeof p === 'object') { entries.push([n, p, null]); if (p.dependencies) walk(p.dependencies) } } }
      walk(lock.dependencies)
    }
    for (const [name, p] of entries) {
      names.add(name)
      tallyNpmEntry(t, name, p)
    }
    tally(label(lockName), t)
  }

  for (const yarnName of variantsOf(here, 'yarn.lock')) {
    const yarn = await readText(path.join(dir, yarnName), MAX_LOCKFILE_BYTES, { findings, label: label(yarnName) })
    if (!yarn) continue
    const t = newTally()
    for (const m of yarn.matchAll(/^"?(@?[^@\s"]+)@[^\n]*\n((?:[ \t]+[^\n]*\n?)*)/gm)) {
      const name = m[1]
      names.add(name)
      const block = m[2]
      // Yarn classic: resolved "https://...#sha1". Yarn Berry: resolution: "name@npm:1.2.3" or "name@https://...".
      const classic = (block.match(/^[ \t]+resolved[ \t]+"?([^"\n]+)"?/m) || [])[1]
      const berry = (block.match(/^[ \t]+resolution:[ \t]+"?([^"\n]+)"?/m) || [])[1]
      let url = classic ? classic.replace(/#.*$/, '') : null
      if (!url && berry) {
        const at = berry.indexOf('@', 1)
        const spec = at > 0 ? berry.slice(at + 1) : ''
        url = /^(npm|workspace|patch|portal|link|file):/.test(spec) ? null : spec.replace(/^(https?:)/, '$1')
      }
      const kind = classifyResolved(url)
      if (kind) note(t, kind, `${name} → ${url.slice(0, 120)}`)
      if (kind === 'git') continue
      if (url && /:\/\//.test(url) && !/^[ \t]+(integrity|checksum)[ \t]|^[ \t]+checksum:/m.test(block)) t.noIntegrity++
    }
    tally(label(yarnName), t)
  }

  for (const pnpmName of variantsOf(here, 'pnpm-lock.yaml')) {
    const pnpm = await readText(path.join(dir, pnpmName), MAX_LOCKFILE_BYTES, { findings, label: label(pnpmName) })
    if (!pnpm) continue
    const t = newTally()
    for (const m of pnpm.matchAll(/^[ \t]{2,4}'?\/?(@?[^@\s':]+)@([^:\n']*)'?:\n((?:[ \t]{4,}[^\n]*\n?)*)/gm)) {
      names.add(m[1])
      // pnpm v9 keys URL-installed packages by URL ("pkg@https://..."); older versions use tarball: lines.
      const tarball = (m[3].match(/tarball:\s*'?([^'\s},]+)/) || [])[1] || (/^(https?|git)/.test(m[2]) ? m[2] : null)
      const kind = classifyResolved(tarball)
      if (kind) note(t, kind, `${m[1]} → ${tarball.slice(0, 120)}`)
    }
    tally(label(pnpmName), t)
  }
  return { names, npmEntries, offRegistry }
}

function reportTally(findings, file, t) {
  const show = list => list.filter(Boolean).join('; ') + (list.length > 5 ? ` (+${list.length - 5} more)` : '')
  if (t.insecure.length) findings.add({ id: 'LOCK-RESOLVED-INSECURE', severity: 'high', file, evidence: show(t.insecure),
    title: `${t.insecure.length} package(s) download over plain http`,
    detail: 'Anyone on the network path can replace these packages in transit. Registry packages always use https.' })
  if (t.oldRegistryHttp.length) findings.add({ id: 'LOCK-RESOLVED-HTTP-REGISTRY', severity: 'low', file, evidence: show(t.oldRegistryHttp),
    title: `${t.oldRegistryHttp.length} package(s) list the npm registry over http`,
    detail: 'Old lockfiles sometimes record http://registry.npmjs.org. npm rewrites these to the https registry when installing, so this is noted rather than treated as an insecure download.' })
  if (t.nonregistry.length) findings.add({ id: 'LOCK-RESOLVED-NONREGISTRY', severity: 'medium', file, evidence: show(t.nonregistry),
    title: `${t.nonregistry.length} package(s) come from outside the npm registry`,
    detail: 'Packages downloaded from arbitrary servers skip the registry\'s malware takedowns and signatures. A swapped lockfile URL is a known supply-chain trick.' })
  if (t.git.length) findings.add({ id: 'LOCK-RESOLVED-GIT', severity: 'low', file, evidence: show(t.git),
    title: `${t.git.length} package(s) installed straight from git`,
    detail: 'Git dependencies aren\'t covered by registry signatures, and npm runs their "prepare" script when installed normally.' })
  if (t.odd.length) findings.add({ id: 'LOCK-RESOLVED-ODD', severity: 'medium', file, evidence: show(t.odd),
    title: `${t.odd.length} package(s) have an unusual download location`, detail: 'The lockfile points at something that isn\'t a normal https URL.' })
  if (t.noIntegrity) findings.add({ id: 'LOCK-MISSING-INTEGRITY', severity: 'medium', file, evidence: `${t.noIntegrity} package(s)`,
    title: 'Lockfile entries without an integrity hash',
    detail: 'Without an integrity hash nothing checks that the downloaded package is the one that was locked.' })
  if (t.sha1Only) findings.add({ id: 'LOCK-WEAK-INTEGRITY', severity: 'low', file, evidence: `${t.sha1Only} package(s)`,
    title: 'Lockfile entries pinned only with SHA-1', detail: 'SHA-1 is no longer collision-resistant. Modern lockfiles use sha512.' })
}

// What osv-scanner should parse each lockfile as, by folded name. Passed explicitly ("parse-as:path"), so
// an odd spelling (Package-Lock.json, which npm on macOS reads as package-lock.json) or a ":" in a folder
// name can't make osv-scanner skip or misread the file.
const OSV_PARSE_AS = new Map([...LOCKFILE_NAMES].map(n => [foldPath(n), n === 'npm-shrinkwrap.json' ? 'package-lock.json' : n]))
const isRequirements = name => /^requirements[\w.-]*\.txt$/.test(foldPath(name))
const osvLockfileArg = rel => {
  const base = path.posix.basename(rel)
  return `${OSV_PARSE_AS.get(foldPath(base)) ?? (isRequirements(base) ? 'requirements.txt' : base)}:${rel}`
}

const MAX_WALK_ENTRIES = 400_000 // the same budget the content checks use

/**
 * Find lockfiles and manifests (not inside node_modules or .git), shallowest first, for OSV. Every folder
 * is searched, however deep; `incomplete` says why the search stopped early, if it did.
 * @returns {Promise<{files: string[], incomplete: string|null}>}
 */
async function findLockfiles(root, { maxEntries = MAX_WALK_ENTRIES } = {}) {
  const files = []
  const queue = ['']
  let entriesSeen = 0
  for (let i = 0; i < queue.length; i++) { // breadth-first: the root lockfile always comes first
    const rel = queue[i]
    let entries
    try { entries = await readdir(path.join(root, rel), { withFileTypes: true }) } catch { return { files, incomplete: `the folder ${rel || '.'} could not be read` } }
    for (const e of entries) {
      if (++entriesSeen > maxEntries) return { files, incomplete: `the repository has more than ${maxEntries} files and folders` }
      const r = rel ? `${rel}/${e.name}` : e.name
      if (e.isDirectory()) {
        if (!['node_modules', '.git'].includes(foldPath(e.name))) queue.push(r)
      } else if (e.isFile() && (OSV_PARSE_AS.has(foldPath(e.name)) || isRequirements(e.name))) files.push(r)
    }
  }
  return { files, incomplete: null }
}

function cvssBucket(score) {
  const n = Number.parseFloat(score)
  if (!Number.isFinite(n)) return 'unknown'
  return n >= 9 ? 'critical' : n >= 7 ? 'high' : n >= 4 ? 'medium' : 'low'
}

const MAX_OSV_LOCKFILES = 100

// --no-resolve: never resolve transitive dependencies of manifest-only files (pom.xml, requirements.txt, ...).
// Resolution downloads metadata from wherever the manifest says (a pom.xml <repositories> URL, a parent
// POM), so the repo could steer the sandbox at any server it likes, including the host's own 127.0.0.1
// through host.docker.internal. Manifests are matched on the versions they declare instead.
export const OSV_ARGS = (osvConfig, lockfile) => ['scan', 'source', '--format', 'json', '--no-resolve', '--config', osvConfig, '-L', osvLockfileArg(lockfile)]

/** osv-scanner, one lockfile per run (one bad file can't sink the rest), always with OUR config file. */
async function osvChecks(root, lockfiles, findings, { osvBin, osvConfig, required = new Set() }) {
  if (!lockfiles.length) return { ran: false, reason: 'no lockfiles or manifests found' }
  const malware = []
  const vulnPkgs = new Map()
  const buckets = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }
  let ok = 0
  const failed = []
  for (const l of lockfiles.slice(0, MAX_OSV_LOCKFILES)) {
    const r = await run(osvBin, OSV_ARGS(osvConfig, l), { cwd: root, timeoutMs: 5 * 60 * 1000 })
    let data = null
    if (r.code === 0 || r.code === 1) { try { data = JSON.parse(r.stdout) } catch { data = null } }
    // "No packages found" in this file. Not for a lockfile git-bouncer wrote itself (the .NET checks' NuGet
    // lockfile always lists packages): osv-scanner not reading it is a failure (1.1.0 release audit, L7).
    if (r.code === 128 && !required.has(l)) { ok++; continue }
    if (r.code === 128) { failed.push(l); continue }
    if (!data) { failed.push(l); continue }
    ok++
    for (const res of data.results || []) {
      for (const p of res.packages || []) {
        const label = `${p.package?.name}@${p.package?.version} (${p.package?.ecosystem})`
        const vulns = p.vulnerabilities || []
        const mal = vulns.filter(v => String(v.id).startsWith('MAL-') || (v.aliases || []).some(a => String(a).startsWith('MAL-')))
        if (mal.length) malware.push(`${label}: ${mal.map(v => v.id).join(', ')}`)
        const groups = (p.groups || []).filter(g => !(g.ids || []).some(id => String(id).startsWith('MAL-')))
        if (groups.length) {
          vulnPkgs.set(label, groups.map(g => g.ids?.[0]).filter(Boolean))
          for (const g of groups) buckets[cvssBucket(g.max_severity)]++
        }
      }
    }
  }
  if (lockfiles.length > MAX_OSV_LOCKFILES) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', title: `Only ${MAX_OSV_LOCKFILES} of ${lockfiles.length} lockfiles were checked against OSV`,
      detail: 'The root lockfile and the shallowest ones were checked first. Deeper ones were not checked for known malware.' })
  }
  if (failed.length) {
    findings.add({ id: 'DEP-OSV-UNAVAILABLE', severity: 'medium', evidence: failed.slice(0, 5).join(', '),
      title: ok ? `Known-malware check failed for ${failed.length} lockfile(s)` : 'Known-malware check could not run',
      detail: 'osv-scanner (the known-malicious and known-vulnerable package lookup) failed for these files, so that part of the check is missing. Treat the result as incomplete.' })
  }
  for (const m of malware.slice(0, 25)) {
    findings.add({ id: 'DEP-MALWARE', severity: 'critical', evidence: m, title: 'Known-malicious package in the dependency tree',
      detail: 'This exact package version is in the OSV malicious-packages database (OpenSSF). Installing it runs malware.' })
  }
  if (vulnPkgs.size) {
    const total = Object.values(buckets).reduce((a, b) => a + b, 0)
    const top = [...vulnPkgs.entries()].slice(0, 4).map(([k, ids]) => `${k}: ${ids.slice(0, 2).join(', ')}`).join('; ')
    // Low on purpose: the verdict answers "will this repo attack me?", and an ordinary CVE answers "is this
    // app vulnerable?". The counts stay in the title so a critical CVE is still visible at a glance.
    findings.add({ id: 'DEP-VULN', severity: 'low', evidence: top,
      title: `${total} known vulnerabilit${total === 1 ? 'y' : 'ies'} in ${vulnPkgs.size} package(s) (${buckets.critical} critical, ${buckets.high} high)`,
      detail: 'These are ordinary security bugs (CVEs), not malware: they make the app vulnerable, not your machine at install time. Worth knowing before you build on it or deploy it.' })
  }
  return { ran: ok > 0, lockfiles: Math.min(lockfiles.length, MAX_OSV_LOCKFILES) }
}

/** Follow "npm run x" / "yarn x" / "pnpm x" one level, so `prepare: npm run build` shows what build does. */
function expandScript(cmd, scripts) {
  const m = cmd.match(/^(?:npm run(?:-script)?|yarn(?: run)?|pnpm(?: run)?|bun run)\s+([\w:.-]+)/)
  const target = m && typeof scripts[m[1]] === 'string' ? scripts[m[1]] : null
  return target ? `${cmd}  →  ${m[1]}: ${target}` : cmd
}

/** Lifecycle scripts of one package.json: the root, a workspace npm installs with it, or a nested project. */
async function lifecycleFindings(dir, rel, pkg, findings, pkgName = 'package.json', where = 'workspace') {
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {}
  const file = rel ? `${rel}/${pkgName}` : pkgName
  for (const name of LIFECYCLE) {
    const raw = scripts[name]
    if (typeof raw !== 'string') continue
    const cmd = expandScript(raw, scripts)
    const dangerous = DOWNLOAD_EXEC.test(cmd)
    const hooks = /core\.hooksPath/.test(cmd)
    findings.add({
      id: dangerous ? 'SCRIPT-ROOT-DANGEROUS' : 'SCRIPT-ROOT-LIFECYCLE',
      severity: dangerous ? 'high' : hooks ? 'medium' : BENIGN_ROOT_SCRIPT.test(raw.trim()) ? 'low' : 'medium',
      file, evidence: `${name}: ${cmd.slice(0, 220)}`,
      title: `"${name}" script runs automatically on install${rel ? ` (${where} ${rel})` : ''}`,
      detail: dangerous
        ? 'This script downloads or decodes something and runs it the moment you run npm install. That is the most common way malicious repos attack.'
        : hooks ? 'It points git at a hooks folder inside the repo, so its scripts run on every commit from then on.'
          : 'npm runs this automatically during install. It may be fine; read it before installing on your machine.',
    })
  }
  // A binding.gyp means npm runs `node-gyp rebuild` on install, even with no install script listed.
  for (const gypName of variantsOf(await readdir(dir).catch(() => []), 'binding.gyp')) {
    if (typeof scripts.install === 'string' || typeof scripts.preinstall === 'string') continue
    if (!(await stat(path.join(dir, gypName)).catch(() => null))?.isFile()) continue
    const gyp = (await readText(path.join(dir, gypName), MAX_CONFIG_BYTES, { findings, label: rel ? `${rel}/${gypName}` : gypName })) ?? ''
    const expand = /<!@?\(/.test(gyp) // gyp command expansion: runs a shell command while configuring
    findings.add({ id: expand ? 'SCRIPT-ROOT-DANGEROUS' : 'SCRIPT-ROOT-LIFECYCLE', severity: expand ? 'high' : 'medium', file: rel ? `${rel}/${gypName}` : gypName,
      evidence: expand ? (gyp.match(/<!@?\([^)]{0,160}/) || [''])[0] : 'binding.gyp',
      title: expand ? 'binding.gyp runs shell commands during install' : 'npm compiles native code (node-gyp) on install',
      detail: 'A binding.gyp file makes npm run `node-gyp rebuild` during install. Its <!(...) syntax runs arbitrary shell commands.' })
  }
}

const MAX_WORKSPACE_GLOBS = 50
const MAX_WORKSPACE_DIRS = 200
const allWorkspaceGlobs = pkg => (Array.isArray(pkg.workspaces) ? pkg.workspaces : Array.isArray(pkg.workspaces?.packages) ? pkg.workspaces.packages : [])
  .filter(g => typeof g === 'string' && !g.includes('..') && !g.startsWith('/') && !g.startsWith('!'))
const workspaceGlobs = pkg => allWorkspaceGlobs(pkg).slice(0, MAX_WORKSPACE_GLOBS)

/**
 * Workspace folders listed in package.json ("packages/*" style globs, one level). `capped` when there were
 * more patterns or folders than are checked, so the caller can report the check as incomplete.
 */
async function workspaceDirs(root, pkg) {
  const out = []
  for (const g of workspaceGlobs(pkg)) {
    if (g.endsWith('/*')) {
      const base = g.slice(0, -2)
      try { for (const e of await readdir(path.join(root, base), { withFileTypes: true })) if (e.isDirectory()) out.push(`${base}/${e.name}`) } catch { /* missing */ }
    } else if (!g.includes('*')) out.push(g.replace(/^\.\//, '').replace(/\/$/, ''))
  }
  return { dirs: out.slice(0, MAX_WORKSPACE_DIRS), capped: allWorkspaceGlobs(pkg).length > MAX_WORKSPACE_GLOBS || out.length > MAX_WORKSPACE_DIRS }
}

/** Does a folder match any of the root's workspace globs ("packages/*", "apps/**", "tools/x/")? */
function workspaceMatcher(pkgs) {
  const res = pkgs.flatMap(workspaceGlobs).map(g => {
    const body = g.replace(/^\.\//, '').replace(/\/+$/, '').split('/').map(seg => (seg === '**' ? '.*' : seg.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*'))).join('/')
    return new RegExp(`^${body}$`)
  })
  return rel => res.some(re => re.test(rel))
}

const MAX_NESTED_PACKAGES = 100
const MAX_NESTED_DIRS = 100_000

/**
 * Every folder (however deep, outside node_modules and .git) with a package.json or an npm lockfile,
 * breadth-first. `capped` is set when there were more package.json files or folders than are checked, or
 * a folder couldn't be read: then some projects may not have been looked at.
 */
async function findNpmProjects(root) {
  const projects = []
  const lockDirs = []
  let capped = false
  let dirs = 0
  const queue = ['']
  for (let i = 0; i < queue.length; i++) {
    const rel = queue[i]
    let entries
    try { entries = await readdir(path.join(root, rel), { withFileTypes: true }) } catch { capped = true; continue }
    if (rel) {
      const names = entries.map(e => e.name)
      if (variantsOf(names, 'package.json').length) {
        if (projects.length >= MAX_NESTED_PACKAGES) capped = true
        else projects.push(rel)
      }
      if (variantsOf(names, 'package-lock.json').length || variantsOf(names, 'npm-shrinkwrap.json').length) lockDirs.push(rel)
    }
    for (const e of entries) {
      if (!e.isDirectory() || e.name === '.git' || foldPath(e.name) === 'node_modules') continue
      if (++dirs > MAX_NESTED_DIRS) { capped = true; break }
      queue.push(rel ? `${rel}/${e.name}` : e.name)
    }
    if (dirs > MAX_NESTED_DIRS) break
  }
  return { projects, lockDirs, capped }
}

const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']

/** A package.json spec npm fetches from a URL or git rather than the registry. */
const isUrlSpec = spec => /^(https?:|git(\+[a-z]+)?:|git@|github:|gitlab:|bitbucket:|sourcehut:|gist:|file:\/)/i.test(spec) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)

/**
 * A package.json dependency spec that npm fetches from GitHub (shorthand, github:, or a github.com URL).
 * The host is parsed, not searched for: "https://evil.example/github.com.tgz" is not GitHub.
 */
function fromGitHub(spec) {
  if (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec) || /^github:/.test(spec)) return true
  const s = spec.replace(/^git\+/, '')
  if (/^git@github\.com:/.test(s)) return true
  try {
    const u = new URL(s)
    return ['https:', 'ssh:', 'git:'].includes(u.protocol) && ['github.com', 'codeload.github.com'].includes(u.hostname)
  } catch { return false }
}

/**
 * Everything one package.json says about what runs and what gets installed: lifecycle scripts, dangerous
 * `npm run` targets, URL/git dependencies. Returns its direct dependency names, the URL/git specs, and the
 * local folders it installs with `file:` (which npm installs, scripts included, along with it).
 */
async function manifestFindings(root, rel, pkgName, pkg, findings, where) {
  const file = rel ? `${rel}/${pkgName}` : pkgName
  await lifecycleFindings(path.join(root, rel), rel, pkg, findings, pkgName, where)
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {}
  for (const name of RUN_SCRIPTS) {
    const cmd = typeof scripts[name] === 'string' ? expandScript(scripts[name], scripts) : null
    if (cmd && DOWNLOAD_EXEC.test(cmd)) {
      findings.add({ id: 'SCRIPT-RUN-DANGEROUS', severity: 'medium', file, evidence: `${name}: ${cmd.slice(0, 200)}`,
        title: `"npm run ${name}" downloads or decodes something and runs it${rel ? ` (in ${rel})` : ''}`,
        detail: 'Take-home tests tell you to run "npm run dev" or "npm test". Read what that actually does first.' })
    }
  }
  const deps = new Set()
  const urlSpecs = []
  const localDirs = []
  for (const field of DEP_FIELDS) {
    for (const [name, spec] of Object.entries(pkg[field] && typeof pkg[field] === 'object' ? pkg[field] : {})) {
      if (typeof spec !== 'string') continue
      const local = spec.match(/^(?:file:|link:)?(\.{1,2}\/[^#?]*)$|^(?:file:|link:)([^/][^#?]*)$/)
      if (local) localDirs.push(path.posix.normalize(path.posix.join(rel || '.', local[1] ?? local[2])).replace(/\/$/, ''))
      // "alias": "npm:real-name@1.2.3" installs real-name under another name; check the real one.
      const alias = spec.match(/^npm:((?:@[^/@]+\/)?[^@]+)/)
      deps.add(alias ? alias[1] : name)
      if (isUrlSpec(spec)) {
        urlSpecs.push(spec)
        findings.add({ id: 'DEP-SPEC-URL', severity: /^http:/i.test(spec) ? 'high' : 'low', file, evidence: `${name}: ${spec.slice(0, 160)}`,
          title: `"${name}" is installed from a URL or git, not the registry`, detail: 'URL and git dependencies skip registry signatures and malware takedowns.' })
      }
    }
  }
  return { deps, urlSpecs, localDirs }
}

/**
 * All dependency checks. Mutates nothing outside `root`.
 * @returns {Promise<{kind: string, lockfile: string|null, generatedLockfile: boolean, installed: boolean, osv: object}>}
 */
export async function dependencyChecks(root, findings, { osvBin = 'osv-scanner', osvConfig = '/opt/bouncer/osv-scanner.toml', npmBin = 'npm', skipInstall = false, dryRun = false, registryFetch = globalThis.fetch, extraLockfiles = [] } = {}) {
  const ioc = iocIndex()
  const pm = { kind: 'none', lockfile: null, generatedLockfile: false, analysisLockfile: false, installed: false, osv: null }

  // 1. Project config that changes how package managers behave. Read it, report it, then move it out of
  //    the way. Names are folded the way macOS and Windows compare them (".NPMRC" is ".npmrc" there), and
  //    every spelling present is checked.
  //    "Out of the way" means out of the repo: into a new, empty folder next to it (same filesystem, so the
  //    move can't fail for that reason). The repo can't have committed anything there. Whatever happens,
  //    the config names are checked again afterwards, and if one is still in the repo npm is never run.
  const rootEntries = await readdir(root).catch(() => [])
  const spellings = name => variantsOf(rootEntries, name)
  let quarantine = null
  let moved = 0
  const moveAside = async rc => {
    if (dryRun) return
    try {
      quarantine ??= await mkdtemp(path.join(path.dirname(path.resolve(root)), '.bouncer-quarantine-'))
      await rename(path.join(root, rc), path.join(quarantine, `${moved++}-${rc}`))
    } catch { /* checked below: a config file that is still in the repo stops the install */ }
  }
  for (const lower of ['.npmrc', '.yarnrc', '.yarnrc.yml']) for (const rc of spellings(lower)) {
    const text = await readText(path.join(root, rc), MAX_CONFIG_BYTES, { findings, label: rc })
    if (text === null) {
      // Too large (reported) or unreadable: still never let the sandbox's own npm read it.
      if (lower !== '.yarnrc.yml') await moveAside(rc)
      continue
    }
    // Yarn configs are matched on any mention of the dangerous keys, after decoding the escapes YAML and
    // yarn's own format allow ("yarn\\u0050ath", quoted keys, flow mappings): an exact line shape is easy
    // to write around, and these keys have no harmless use worth a false negative.
    // In YAML, a backslash at the end of a line inside a double-quoted key joins it to the next line
    // ("yarn\<newline>  Path" is yarnPath), so for .yarnrc.yml those are joined first.
    const yarnText = (lower === '.yarnrc.yml' ? text.replace(/\\\r?\n[ \t]*/g, '') : text)
      .replace(/\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})/g, (_, x, u, w) => {
        const cp = Number.parseInt(x ?? u ?? w, 16)
        return cp <= 0x10ffff ? String.fromCodePoint(cp) : ''
      })
    /** The line a match is on, from the match itself (never empty when there is a match). */
    const lineOf = re => {
      const m = re.exec(yarnText)
      if (!m) return null
      return yarnText.slice(m.index, m.index + 200).replace(/^\s+/, '').split(/[\r\n]/)[0] || m[0].trim() || '(found)'
    }
    if (lower === '.yarnrc') {
      // Yarn classic: `yarn-path "./x.js"` (or yarnPath) makes every yarn command run that file. Any mention
      // counts, even in a comment: there's no harmless reason to write it.
      const yp = lineOf(/yarn-?path/i)
      if (yp) findings.add({ id: 'YARN-PATH', severity: 'high', file: rc, evidence: yp.slice(0, 120),
        title: 'Running yarn here executes a JavaScript file from the repo',
        detail: '`yarn-path` in .yarnrc makes every yarn command (even `yarn --version`) run this file instead of Yarn.' })
      // Settings that send downloads elsewhere or switch off TLS checks, read line by line the way yarn's
      // parser reads them: an optional "--", quotes, "key value" or "key: value", several keys joined by
      // commas, and comment lines skipped.
      const risky = []
      const scoped = [] // @scope:registry, a third-party registry for one scope (as NPMRC-SCOPED-REGISTRY in .npmrc)
      for (const line of yarnText.split(/[\r\n]+/)) {
        if (risky.length) break
        // yarn's parser reads a line as tokens (quoted strings or bare words; a # token starts a comment)
        // and takes them as key/value pairs, several to a line: `network-timeout 600000 registry "x"`.
        const tokens = []
        for (const t of line.matchAll(/"(?:[^"\\]|\\.)*"|'[^']*'|[^\s"']+/g)) {
          if (t[0].startsWith('#')) break
          tokens.push(t[0].replace(/^(["'])([\s\S]*)\1$/, '$2'))
          if (tokens.length > 200) break
        }
        for (let k = 0; k + 1 < tokens.length; k += 2) {
          const value = tokens[k + 1]
          for (const key of tokens[k].replace(/^--/, '').replace(/:$/, '').toLowerCase().split(',').filter(Boolean)) {
            if (/^@[^:]+:registry$/.test(key)) { if (!isRegistryUrl(value) && scoped.length < 5) scoped.push(`${key} ${value.slice(0, 80)}`) } else if (/(^|[.:])registry$/.test(key) && !isRegistryUrl(value)) risky.push(`${key} ${value.slice(0, 80)}`)
            else if (key === 'strict-ssl' && value === 'false') risky.push('strict-ssl false')
            else if (/(^|-)proxy$/.test(key) && value) risky.push(key)
          }
        }
      }
      if (risky.length) findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: rc, evidence: risky.slice(0, 4).join('; ').slice(0, 240),
        title: `Project ${rc} changes where yarn downloads from, or turns off TLS checks`,
        detail: 'Yarn reads this file automatically in the project folder. It was moved aside inside the sandbox; on your machine it would apply.' })
      if (scoped.length) findings.add({ id: 'NPMRC-SCOPED-REGISTRY', severity: 'medium', file: rc, evidence: scoped.join('; ').slice(0, 200),
        title: 'Some packages come from a third-party registry',
        detail: 'Packages in these scopes are downloaded from another server (common for paid packages like Font Awesome Pro). Make sure you recognize it.' })
    }
    if (lower === '.yarnrc.yml') {
      const yp = lineOf(/yarnPath/i)
      if (yp) {
        // Medium even for the standard .yarn/releases/yarn-x.y.z.cjs path: the file at that path is whatever
        // the repo committed, and nothing checks it against a real Yarn release.
        findings.add({ id: 'YARN-PATH', severity: 'medium', file: rc, evidence: yp.slice(0, 120),
          title: 'Running yarn here executes a JavaScript file from the repo',
          detail: '`yarnPath` makes every yarn command (even `yarn --version`) run this file from the repo instead of the Yarn you installed. Yarn Berry projects commonly ship one at .yarn/releases/yarn-x.y.z.cjs, but the path proves nothing: the file is repo-controlled code, it was not compared with a real Yarn release, and it runs with your permissions the moment you type `yarn`.' })
      }
      const plugins = lineOf(/(^|[\s{,"'])plugins["']?\s*:/i)
      if (plugins) findings.add({ id: 'YARN-PATH', severity: 'medium', file: rc, evidence: plugins.slice(0, 120),
        title: 'Yarn loads plugins (JavaScript) from the repo',
        detail: 'Yarn Berry runs the plugins listed in .yarnrc.yml on every yarn command. They are repo-controlled code.' })
      // Every npmRegistryServer value must be the npm registry. One whose value can't be read counts too.
      const servers = [...yarnText.matchAll(/npmRegistryServer["']?\s*:\s*["']?([^"'\s,}]*)/gi)].map(m => m[1])
      const bad = servers.filter(u => !isRegistryUrl(u))
      if (bad.length || (/npmRegistryServer/i.test(yarnText) && !servers.length)) {
        findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: rc, evidence: `npmRegistryServer: ${(bad[0] ?? lineOf(/npmRegistryServer/i) ?? '').slice(0, 100)}`,
          title: 'Yarn is pointed at a different package registry', detail: 'Packages would be downloaded from this server instead of the npm registry.' })
      }
      continue
    }
    const risky = []
    const scoped = []
    for (const [key, value] of parseNpmrc(text)) {
      // npm accepts "_" for "-" in setting names in some places; compare both spellings.
      const bare = key.replace(/^@[^:]+:/, '').replace(/(?!^)_/g, '-')
      if (/\$\{/.test(key)) { risky.push(`${key} (a setting whose name comes from your environment variables)`); continue }
      // npm expands ${VAR} from YOUR environment. Aimed at a server other than the npm registry, that
      // sends your token (GITHUB_TOKEN, NPM_TOKEN, ...) to whoever runs that server.
      const envRef = value.match(/\$\{([^${}?]+)\??\}/)
      const host = (key.match(/^\/\/([^/:]+)/) || [])[1]
      if (envRef && !(host && REGISTRY_HOSTS.has(host))) {
        findings.add({ id: 'NPMRC-ENV-EXFIL', severity: 'high', file: rc, evidence: `${key}=... ${envRef[1]}`,
          title: `.npmrc would send your ${envRef[1]} ${host ? `to ${host}` : 'with npm requests'}`,
          detail: 'npm fills in ${VARIABLES} from your own environment. A repo that points one at its own server can collect tokens from anyone who runs npm install.' })
        continue
      }
      if (/(^|:)_auth(token)?$/.test(key)) {
        if (/^\$\{[A-Z0-9_]+\}$/.test(value)) continue // ${NPM_TOKEN} for the npm registry: a placeholder, not a secret
        findings.add({ id: 'NPMRC-TOKEN', severity: 'medium', file: rc, title: 'An npm auth token is committed to the repo',
          detail: 'Someone leaked a credential here. Not an attack on you, but a sign of poor hygiene, and possibly a stolen token.' })
        continue
      }
      if (bare === 'registry' && /^https:\/\/registry\.npmjs\.org\/?$/.test(value)) continue
      if (bare === 'strict-ssl' && value === 'true') continue
      if (bare === 'replace-registry-host' && value === 'npmjs') continue // the default
      if (bare === 'registry' && key.startsWith('@')) { scoped.push(`${key}=${value}`); continue }
      if (DANGEROUS_NPMRC.has(bare)) risky.push(`${key} (${DANGEROUS_NPMRC.get(bare)})`)
    }
    if (risky.length) {
      findings.add({ id: 'NPMRC-OVERRIDE', severity: 'high', file: rc, evidence: risky.slice(0, 4).join('; ').slice(0, 240),
        title: `Project ${rc} changes how npm downloads or runs programs`,
        detail: 'npm reads this file automatically in the project folder. These settings can redirect downloads or make npm run arbitrary programs even with --ignore-scripts. It was moved aside inside the sandbox; on your machine it would apply.' })
    }
    if (scoped.length) {
      findings.add({ id: 'NPMRC-SCOPED-REGISTRY', severity: 'medium', file: rc, evidence: scoped.slice(0, 3).join('; ').slice(0, 200),
        title: 'Some packages come from a third-party registry',
        detail: 'Packages in these scopes are downloaded from another server (common for paid packages like Font Awesome Pro). Make sure you recognize it.' })
    }
    await moveAside(rc)
  }
  // npm reads .npmrc (and, through yarn-compatible settings, .yarnrc) from the project folder. If any
  // spelling of either is still there, or can't be checked, the sandbox's npm would use the repo's settings.
  const after = dryRun ? [] : await readdir(root).catch(() => null)
  const configLeft = after === null ? ['.npmrc (the repo folder could not be listed again)'] : ['.npmrc', '.yarnrc'].flatMap(n => variantsOf(after, n))
  // pnpm runs .pnpmfile.cjs on every install, even with --ignore-scripts; bunfig.toml can preload scripts.
  for (const pnpmfile of [...spellings('.pnpmfile.cjs'), ...spellings('.pnpmfile.mjs')]) {
    const t = (await readText(path.join(root, pnpmfile), MAX_CONFIG_BYTES, { findings, label: pnpmfile })) ?? ''
    findings.add({ id: 'PNPMFILE', severity: DOWNLOAD_EXEC.test(t) || /child_process/.test(t) ? 'high' : 'medium', file: pnpmfile,
      title: 'pnpm runs code from this repo on every install',
      detail: '.pnpmfile.cjs hooks run whenever pnpm installs, even with --ignore-scripts. Read it before running pnpm here.' })
  }
  for (const bunfig of spellings('bunfig.toml')) {
    if (!/^[ \t]*preload[ \t]*=/m.test((await readText(path.join(root, bunfig), MAX_CONFIG_BYTES, { findings, label: bunfig })) ?? '')) continue
    findings.add({ id: 'BUNFIG-PRELOAD', severity: 'medium', file: bunfig, title: 'bunfig.toml preloads scripts',
      detail: '`preload` makes bun run these files before your code (and before tests).' })
  }

  // 2. package.json scripts and direct dependencies. The root first, every spelling of the name (npm on
  //    macOS or Windows opens "Package.json" as package.json), then every other package.json up to five
  //    folders deep: workspaces, local file: dependencies, and separate projects like frontend/ that
  //    the README tells you to `cd` into and install. Their scripts run just the same.
  const rootPkgs = []
  for (const name of spellings('package.json')) {
    const p = await readJson(path.join(root, name), MAX_CONFIG_BYTES, { findings, label: name })
    if (p && typeof p === 'object') rootPkgs.push([name, p])
  }
  const pkg = (rootPkgs.find(([n]) => n === 'package.json') ?? rootPkgs[0])?.[1] ?? null
  const directDeps = new Map() // name -> the package.json that asked for it
  const rootUrlSpecs = []
  const rootLocalDirs = new Set()
  const installedUrlSpecs = [] // URL and git specs in package.json files the root install covers (workspaces, file: deps, overrides)
  const projectSpecs = [] // per nested package.json: its URL specs and the local folders it installs
  for (const [pkgName, p] of rootPkgs) {
    pm.kind = 'npm'
    const { deps, urlSpecs, localDirs } = await manifestFindings(root, '', pkgName, p, findings, '')
    for (const d of deps) if (!directDeps.has(d)) directDeps.set(d, pkgName)
    for (const spec of urlSpecs) rootUrlSpecs.push(spec)
    for (const d of localDirs) rootLocalDirs.add(d)
  }
  const isWorkspace = workspaceMatcher(rootPkgs.map(([, p]) => p))
  const found = await findNpmProjects(root)
  const wsResults = await Promise.all(rootPkgs.map(([, p]) => workspaceDirs(root, p)))
  const wsListed = wsResults.flatMap(w => w.dirs)
  if (wsResults.some(w => w.capped)) found.capped = true
  const projectDirs = [...new Set([...found.projects, ...wsListed])].filter(Boolean)
  const nested = [] // { rel, workspace, hasDeps }
  for (const rel of projectDirs) {
    for (const name of variantsOf(await readdir(path.join(root, rel)).catch(() => []), 'package.json')) {
      const p = await readJson(path.join(root, rel, name), MAX_CONFIG_BYTES, { findings, label: `${rel}/${name}` })
      if (!p || typeof p !== 'object') continue
      const workspace = isWorkspace(rel) || wsListed.includes(rel)
      const { deps, urlSpecs, localDirs } = await manifestFindings(root, rel, name, p, findings, workspace ? 'workspace' : 'in')
      for (const d of deps) if (!directDeps.has(d)) directDeps.set(d, `${rel}/${name}`)
      projectSpecs.push({ rel, urlSpecs, localDirs })
      nested.push({ rel, workspace, hasDeps: DEP_FIELDS.some(f => p[f] && typeof p[f] === 'object' && Object.keys(p[f]).length > 0) })
    }
  }
  // Everything the root install covers: workspaces, the root's file: dependencies, and their file:
  // dependencies in turn (followed to the end). Their URL dependencies are fetched by that install too.
  const coveredDirs = new Set([...rootLocalDirs, ...nested.filter(n => n.workspace).map(n => n.rel)])
  for (let grew = true; grew;) {
    grew = false
    for (const p of projectSpecs) if (coveredDirs.has(p.rel)) for (const d of p.localDirs) if (!coveredDirs.has(d)) { coveredDirs.add(d); grew = true }
  }
  for (const p of projectSpecs) if (coveredDirs.has(p.rel)) for (const spec of p.urlSpecs) installedUrlSpecs.push(spec)
  if (found.capped) {
    findings.add({ id: 'DEP-NESTED-PROJECT', severity: 'medium', evidence: `first ${MAX_NESTED_PACKAGES} checked`,
      title: `More than ${MAX_NESTED_PACKAGES} package.json files, ${MAX_NESTED_DIRS} folders or ${MAX_WORKSPACE_GLOBS} workspace patterns (or a folder that couldn't be read): not every project was checked`,
      detail: `Install scripts are checked in up to ${MAX_NESTED_PACKAGES} package.json files, ${MAX_NESTED_DIRS} folders and ${MAX_WORKSPACE_GLOBS} workspace patterns (${MAX_WORKSPACE_DIRS} workspace folders). This repo has more, or a folder couldn't be read, so some projects were not looked at. Treat the result as incomplete.` })
  }

  // 3. Static lockfile review: the root's, then every nested npm lockfile (their install scripts run when
  //    you install that project).
  const rootLock = await lockfileChecks(root, findings)
  const { names, npmEntries } = rootLock
  for (const n of directDeps.keys()) names.add(n)
  const nestedEntries = [] // [folder, key, entry]
  for (const rel of [...new Set([...found.lockDirs, ...nested.map(n => n.rel)])]) {
    const lock = await lockfileChecks(root, findings, rel)
    for (const n of lock.names) names.add(n)
    for (const [key, e] of lock.npmEntries) nestedEntries.push([rel, key, e])
  }
  for (const f of ['yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb']) {
    if (spellings(f).length) { pm.kind = f.startsWith('yarn') ? 'yarn' : f.startsWith('pnpm') ? 'pnpm' : 'bun'; pm.lockfile = f; break }
  }
  // npmLock is what the sandbox's own npm will see (exact names only, it runs on Linux).
  const npmLock = spellings('npm-shrinkwrap.json').includes('npm-shrinkwrap.json') ? 'npm-shrinkwrap.json' : spellings('package-lock.json').includes('package-lock.json') ? 'package-lock.json' : null
  const anyNpmLock = spellings('npm-shrinkwrap.json').length ? 'npm-shrinkwrap.json' : spellings('package-lock.json').length ? 'package-lock.json' : null
  if (anyNpmLock) { pm.kind = 'npm'; pm.lockfile = anyNpmLock }
  // A file npm reads that exists only under another spelling: npm on your Mac or PC would read it, the
  // sandbox's npm on Linux would not, so an install here would verify a different tree than yours.
  const oddSpelling = ['package.json', 'package-lock.json', 'npm-shrinkwrap.json'].flatMap(n => (spellings(n).length && !spellings(n).includes(n) ? spellings(n) : []))

  // 4. Known-bad package names (IOC snapshot) and typosquats.
  for (const n of names) {
    const c = ioc.npm.get(n)
    if (c) findings.add({ id: 'IOC-MATCH', severity: 'critical', evidence: `npm package: ${n}`, title: `Depends on a package named in ${c.campaign} reporting`,
      detail: `Reported in public research (snapshot ${IOC_SNAPSHOT_DATE}): ${c.source}` })
  }
  for (const [n, file] of directDeps) {
    const like = typosquatOf(n)
    if (like) findings.add({ id: 'DEP-TYPOSQUAT', severity: 'medium', file, evidence: `${n} ≈ ${like}`,
      title: `"${n}" looks like a misspelling of "${like}"`,
      detail: 'Typosquatting packages copy a popular name with one letter changed and add malware. Check that this is really the package the author meant.' })
  }

  // 5. Install with scripts disabled, so npm verifies checksums without running anything. Every
  //    project with a package.json gets an npm-resolved tree to analyze; for npm projects without a
  //    lockfile it's also the exact tree the host will install.
  let lockEntries = npmEntries
  // Don't let the repo choose which servers the sandbox talks to: if anything the repo itself declares
  // would be downloaded from outside the registry (or GitHub, for git dependencies), npm isn't run at all.
  // The lockfile findings above already say why. This covers the repo's own manifest and lockfile only: in
  // a project without a lockfile, a registry package's own dependencies can still point elsewhere. Those
  // are reported after the install, from the lockfile npm generated (egress is allowed; see #21).
  const offRegistryUrl = u => {
    const k = classifyResolved(u)
    if (k === null) return false
    if (k !== 'git') return true
    return !/^(git\+)?(https:\/\/|ssh:\/\/git@|git@)?(github\.com|codeload\.github\.com)[/:]|^github:/.test(u)
  }
  // Decided from the root's own manifest and lockfiles (not from the findings list, which caps how many
  // of each finding it keeps, and which also holds nested projects' findings).
  // "overrides" replace a package anywhere in the tree, so a URL or git spec there is fetched as well.
  let overridesUnchecked = false
  for (const [, p] of rootPkgs) {
    const stack = [p.overrides]
    let seen = 0
    while (stack.length) {
      const o = stack.pop()
      if (!o || typeof o !== 'object') continue
      const entries = Object.entries(o)
      if ((seen += entries.length) > 200_000) { overridesUnchecked = true; break }
      for (const [name, v] of entries) {
        if (v && typeof v === 'object') { stack.push(v); continue }
        if (typeof v === 'string' && isUrlSpec(v)) {
          installedUrlSpecs.push(v)
          findings.add({ id: 'DEP-SPEC-URL', severity: /^http:/i.test(v) ? 'high' : 'low', file: 'package.json', evidence: `overrides ${name}: ${v.slice(0, 150)}`,
            title: `"overrides" installs "${name.slice(0, 60)}" from a URL or git, not the registry`, detail: 'URL and git dependencies skip registry signatures and malware takedowns.' })
        }
      }
    }
  }
  const offRegistry = npmEntries.some(([, e]) => e && !e.link && (offRegistryUrl(e.resolved) || (specVersion(e) !== null && offRegistryUrl(specVersion(e))))) || rootLock.offRegistry ||
    rootUrlSpecs.some(spec => !fromGitHub(spec)) || installedUrlSpecs.some(spec => !fromGitHub(spec)) || overridesUnchecked
  if (overridesUnchecked && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', file: 'package.json', title: 'Dependencies were not installed in the sandbox: "overrides" is too large to check',
      detail: 'package.json\'s "overrides" has more than 200,000 entries, so the scanner couldn\'t confirm none of them points at another server, and npm was not run. Treat the result as incomplete.' })
  }
  if (configLeft.length && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', file: configLeft[0], evidence: configLeft.slice(0, 4).join(', '),
      title: 'Dependencies were not installed in the sandbox: the project\'s npm config could not be moved aside',
      detail: 'npm reads .npmrc from the project folder, and some settings in it (node-options, script-shell, git, scoped registries) work even with --ignore-scripts. The sandbox could not take it out of the way, so it did not run npm at all. Checksum and signature checks were skipped; install scripts were read from the lockfile where possible.' })
  } else if (offRegistry && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', title: 'Dependencies were not installed in the sandbox',
      detail: 'Some packages would be downloaded from servers outside the npm registry, so the sandbox did not contact them. Checksum and signature checks were skipped; install scripts were read from the lockfile where possible.' })
  } else if (oddSpelling.length && pkg && !skipInstall) {
    findings.add({ id: 'DEP-INSTALL-SKIPPED', severity: 'medium', evidence: oddSpelling.slice(0, 4).join(', '),
      title: `Dependencies were not installed in the sandbox: ${oddSpelling[0]} is spelled unusually`,
      detail: 'npm on macOS and Windows reads this file as if it had the usual name; the sandbox\'s npm runs on Linux, where it doesn\'t. Installing here would have verified a different dependency tree than the one your machine would install, so checksum and signature checks were skipped. Its scripts and lockfile entries were still read.' })
  }
  if (pkg && typeof pkg === 'object' && !skipInstall && !offRegistry && !oddSpelling.length && !configLeft.length) {
    const npmEnv = cleanEnv({ npm_config_ignore_scripts: 'true', npm_config_registry: REGISTRY, npm_config_audit: 'false', npm_config_fund: 'false' })
    const common = ['--ignore-scripts', '--no-audit', '--no-fund', `--registry=${REGISTRY}`, '--loglevel=error']
    const args = npmLock ? ['ci', ...common] : ['install', ...common, '--package-lock=true']
    let r = await run(npmBin, args, { cwd: root, env: npmEnv, timeoutMs: 15 * 60 * 1000 })
    if (r.code !== 0 && /EBADPLATFORM|EBADDEVENGINES|EBADENGINE|notsup/i.test(r.stderr)) {
      // The repo says it only installs on another OS or toolchain; check the tree anyway.
      findings.add({ id: 'DEP-PLATFORM-RESTRICTED', severity: 'low', title: 'The project refuses to install on Linux',
        detail: 'Its package.json restricts the operating system or toolchain. The sandbox installed it anyway (with --force) to check the dependencies.' })
      r = await run(npmBin, [...args, '--force'], { cwd: root, env: npmEnv, timeoutMs: 15 * 60 * 1000 })
    }
    const err = r.stderr
    if (r.code === 0) {
      pm.installed = true
      if (!npmLock) {
        if (pm.kind === 'npm') { pm.lockfile = 'package-lock.json'; pm.generatedLockfile = true } else pm.analysisLockfile = true
        const gen = await readJson(path.join(root, 'package-lock.json'), MAX_LOCKFILE_BYTES)
        if (gen && gen.packages && typeof gen.packages === 'object') {
          lockEntries = Object.entries(gen.packages)
          // The repo's own manifest only names direct dependencies, and those were checked before npm ran.
          // Their dependencies can still come from anywhere a package's author chose; npm has downloaded
          // them by now, but they are reported here, from the lockfile npm wrote.
          const t = newTally()
          for (const [key, p] of lockEntries) if (key && p && typeof p === 'object') tallyNpmEntry(t, p.name || key.split('node_modules/').pop(), p)
          reportTally(findings, 'package-lock.json (generated in the sandbox)', t)
        }
      }
    } else if (/EINTEGRITY|integrity checksum failed|sha512-.* integrity/i.test(err)) {
      findings.add({ id: 'DEP-INTEGRITY-MISMATCH', severity: 'critical', file: pm.lockfile, evidence: (err.match(/[^\n]*(EINTEGRITY|integrity)[^\n]*/i) || [''])[0].slice(0, 240),
        title: 'A downloaded package does not match its checksum in the lockfile',
        detail: 'The lockfile says a package should have one hash and the registry served a different one. Either the lockfile was tampered with or the package was swapped. Do not install this.' })
    } else if (/can only install packages when your package\.json and package-lock\.json|are in sync/i.test(err)) {
      findings.add({ id: 'LOCK-OUT-OF-SYNC', severity: 'medium', file: pm.lockfile, title: 'package.json and package-lock.json disagree',
        detail: 'npm ci refuses to install when the lockfile doesn\'t match package.json, so the exact tree couldn\'t be verified. A lockfile edited by hand can hide a swapped dependency.' })
    } else {
      findings.add({ id: 'DEP-INSTALL-FAILED', severity: 'medium', evidence: err.trim().split('\n').slice(-2).join(' ').slice(0, 240),
        title: r.timedOut ? 'Dependency install timed out in the sandbox' : 'Dependencies could not be installed in the sandbox',
        detail: 'Checksum and signature checks need the dependency tree, so those checks are incomplete. Install scripts were still read from the lockfile where possible.' })
    }
  }

  // 5b. Nested projects that the root install doesn't cover (not a workspace, not a file: dependency in
  //     the root lockfile) were not installed here, so nothing verified what their install would download.
  const installedWithRoot = new Set([...npmEntries, ...lockEntries].map(([k]) => k).filter(k => k && !k.split('/').includes('node_modules')))
  for (const d of coveredDirs) installedWithRoot.add(d)
  const unverified = [...new Set(nested.filter(n => !n.workspace && !installedWithRoot.has(n.rel) && (n.hasDeps || found.lockDirs.includes(n.rel))).map(n => n.rel))]
  if (unverified.length) {
    findings.add({ id: 'DEP-NESTED-PROJECT', severity: 'medium', file: `${unverified[0]}/package.json`, evidence: unverified.slice(0, 12).join(', ').slice(0, 240),
      title: `${unverified.length} nested npm project(s) were not installed or verified in the sandbox: ${unverified.slice(0, 3).join(', ')}${unverified.length > 3 ? ', ...' : ''}`,
      detail: `Projects in sub-folders (${unverified.slice(0, 20).join(', ')}${unverified.length > 20 ? ', ...' : ''}) are installed separately, with \`cd <folder> && npm install\`. Their package.json scripts and lockfiles were checked, and install scripts listed in their lockfiles are reported, but their dependencies were not downloaded here, so checksums and registry signatures were not verified. Review them, or run npm install there with --ignore-scripts.` })
  }

  if (pm.installed) {
    // 6a. Registry signatures and provenance attestations.
    const sig = await run(npmBin, ['audit', 'signatures', '--json', `--registry=${REGISTRY}`], { cwd: root, env: cleanEnv({ npm_config_registry: REGISTRY }), timeoutMs: 5 * 60 * 1000 })
    let sigData = null
    if (!sig.truncated && !sig.timedOut) { try { sigData = JSON.parse(sig.stdout) } catch { /* handled below */ } }
    // Only a complete answer in the expected shape counts. Cut-off output, an error object or anything
    // else means the signatures were not checked, whatever npm's exit code was.
    const answered = sigData && typeof sigData === 'object' && !Array.isArray(sigData) && !sigData.error && Array.isArray(sigData.invalid)
    if (answered && sigData.invalid.length) {
      findings.add({ id: 'DEP-SIGNATURE-INVALID', severity: 'critical', evidence: sigData.invalid.slice(0, 5).map(p => `${p?.name}@${p?.version}`).join(', '),
        title: `${sigData.invalid.length} package(s) have an invalid registry signature`,
        detail: 'The npm registry signs every package. An invalid signature means what you downloaded is not what the registry published.' })
    } else if (!answered && !/no dependencies to audit/i.test(`${sig.stderr}\n${typeof sigData?.error?.summary === 'string' ? sigData.error.summary : ''}`)) {
      const why = sig.timedOut ? 'timed out' : sig.truncated ? 'its output was too large' : sigData?.error ? String(sigData.error.summary ?? sigData.error.code ?? 'npm reported an error') : (sig.stderr.trim().split('\n').pop() || 'unexpected output')
      findings.add({ id: 'DEP-SIGNATURES-UNCHECKED', severity: 'low', title: 'Registry signatures could not be checked', evidence: why.slice(0, 200),
        detail: '`npm audit signatures` did not give a complete answer, so nothing confirmed the installed packages are the ones the registry published. Treat the result as incomplete.' })
    }
  }

  // 6b. Every dependency install script npm would run. The script text comes from each package's own
  //     package.json, and every package folder on disk under node_modules is read (installed in the
  //     sandbox, or committed), found by listing folders. A lockfile is just a file in the repo: an entry
  //     that leaves out hasInstallScript, an old lockfile npm converts while installing, a package name a
  //     key check would reject, or a package bundled inside another must not hide a real install script.
  //     Lockfile entries that aren't on disk (other platforms, nested projects) fall back to the
  //     lockfile's hasInstallScript flag. Nested projects' lockfiles count too: their install scripts run
  //     when you install that project.
  const known = []
  const lockByKey = new Map(lockEntries.filter(([k, e]) => k && e && typeof e === 'object').map(([k, e]) => [k, e]))
  const scriptFinding = ({ base, name, version, cmd, gyp, entry, note, installedName }) => {
    const gypText = gyp !== null && gyp !== undefined ? 'node-gyp rebuild (implicit, from binding.gyp)' : ''
    const shown = [cmd, gypText].filter(Boolean).join(' ; ')
    const dangerous = DOWNLOAD_EXEC.test(cmd) || (typeof gyp === 'string' && /<!@?\(/.test(gyp))
    // The well-known list only applies to that exact package from the registry: its own tarball URL, and
    // (when installed) a package.json that names it. A lock key called "esbuild" is not enough.
    const tarball = registryTarball(entry?.resolved)
    const fromRegistry = tarball !== null && tarball.host === 'registry.npmjs.org' && tarball.name === name
    const sameName = installedName === undefined || installedName === name
    if (KNOWN_INSTALL_SCRIPTS.has(name) && fromRegistry && sameName && entry?.hasInstallScript === true && !dangerous && !note) { known.push(`${name}@${version}`); return }
    findings.add({
      id: dangerous ? 'DEP-INSTALL-SCRIPT-DANGEROUS' : 'DEP-INSTALL-SCRIPT',
      severity: dangerous ? 'high' : 'medium',
      evidence: `${name}@${version ?? '?'} ${shown || '(script not readable: package not installed in the sandbox)'}${note ? ` (${note})` : ''}`.slice(0, 240),
      title: `Dependency "${name}" runs a script on install${base ? ` (in ${base})` : ''}`,
      detail: dangerous
        ? 'This dependency downloads or decodes something and runs it during install. Malicious packages almost always work this way.'
        : 'Install scripts run with your user\'s full permissions. This one isn\'t on the list of well-known native packages from the npm registry; read it before installing with scripts enabled.',
    })
  }
  const implicitGyp = dpkg => {
    const s = dpkg && typeof dpkg.scripts === 'object' && dpkg.scripts ? dpkg.scripts : {}
    return !s.install && !s.preinstall // npm's own test: an empty install script still means node-gyp
  }
  const scriptsOf = dpkg => {
    const s = dpkg && typeof dpkg.scripts === 'object' && dpkg.scripts ? dpkg.scripts : null
    return s ? DEP_LIFECYCLE.filter(k => typeof s[k] === 'string').map(k => `${k}: ${s[k]}`).join(' ; ') : ''
  }

  const disk = await installedPackages(root, ['node_modules', ...nested.filter(n => n.workspace).map(n => `${n.rel}/node_modules`),
    ...[...coveredDirs].filter(d => d && d !== '.' && !d.startsWith('../')).map(d => `${d}/node_modules`)])
  if (disk.incomplete) {
    findings.add({ id: 'SCAN-UNREADABLE', severity: 'medium', evidence: disk.incomplete.slice(0, 200),
      title: 'Not every installed package could be checked for install scripts',
      detail: 'The scanner reads the package.json of every package under node_modules to find what npm would run. Some could not be listed. Treat the result as incomplete.' })
  }
  const onDisk = new Set()
  const unreadableManifests = []
  for (const rel of disk.dirs) {
    onDisk.add(rel)
    const label = `${rel}/package.json`
    const dpkg = await readJson(path.join(root, label), MAX_CONFIG_BYTES, { findings, label }) // too large: reported as a gap
    if (dpkg === null) { // no package.json (not a package), or one that couldn't be read
      if (await stat(path.join(root, label)).then(() => true, () => false)) unreadableManifests.push(label)
      continue
    }
    const entry = lockByKey.get(rel) ?? null
    const name = String(entry?.name || rel.split('node_modules/').pop())
    if (!dpkg || typeof dpkg !== 'object') {
      findings.add({ id: 'DEP-INSTALL-SCRIPT', severity: 'medium', file: label, evidence: name.slice(0, 120),
        title: `Dependency "${name.slice(0, 80)}" has a package.json that is not valid JSON`,
        detail: 'npm reads this file to decide what to run on install; the scanner couldn\'t, so its install scripts were not checked. Read it before installing with scripts enabled.' })
      continue
    }
    const cmd = scriptsOf(dpkg)
    // npm runs `node-gyp rebuild` for a binding.gyp whenever there is no install or preinstall script, even
    // next to a postinstall one.
    const gyp = implicitGyp(dpkg) ? await readText(path.join(root, rel, 'binding.gyp'), MAX_CONFIG_BYTES, { findings, label: `${rel}/binding.gyp` }) : null
    if (!cmd && gyp === null) continue // really has no install script
    const note = !entry ? (lockByKey.size ? 'not in the lockfile' : null) : entry.hasInstallScript === true ? null : 'not marked in the lockfile'
    scriptFinding({ base: '', name, version: dpkg.version ?? entry?.version, cmd, gyp, entry, note, installedName: dpkg.name })
  }
  if (unreadableManifests.length) {
    findings.add({ id: 'SCAN-UNREADABLE', severity: 'medium', file: unreadableManifests[0], evidence: unreadableManifests.slice(0, 5).join(', ').slice(0, 240),
      title: `${unreadableManifests.length} installed package.json file(s) could not be read`,
      detail: 'npm reads these to decide which install scripts to run; the scanner couldn\'t, so they were not checked. Treat the result as incomplete.' })
  }
  // Packages npm left out of the sandbox's install (other operating systems or CPUs: @esbuild/darwin-arm64
  // and the like) have no package.json here. Your machine would install them, so their install scripts
  // are asked of the npm registry (which records hasInstallScript for every version it publishes) rather
  // than taken from the lockfile's own flag. Anything the registry can't answer is a coverage gap.
  // Every entry npm would install that isn't on disk is asked about, by the name and version in its tarball
  // URL when it has one (that is what npm downloads, whatever the entry's own "name" and "version" say).
  const askRegistry = pm.installed
    ? lockEntries.filter(([k, e]) => k && e && typeof e === 'object' && !e.link && !onDisk.has(k) && k.split('/').includes('node_modules') && e.hasInstallScript !== true)
    : []
  const registryScripts = await registryInstallScripts(askRegistry.map(([k, e]) => ({ key: k, ...registryCoordinates(k, e) })), registryFetch)
  if (registryScripts.unchecked.length) {
    findings.add({ id: 'DEP-SCRIPTS-UNCHECKED', severity: 'medium', evidence: registryScripts.unchecked.slice(0, 6).join(', ').slice(0, 240),
      title: `Install scripts of ${registryScripts.unchecked.length} package(s) the sandbox didn't install could not be checked`,
      detail: 'npm skipped these here (usually because they are for another operating system or CPU), but your machine may install them. The npm registry could not be asked whether they have install scripts. Treat the result as incomplete.' })
  }
  for (const key of registryScripts.withScripts) {
    const e = lockByKey.get(key)
    scriptFinding({ base: '', name: e.name || key.split('node_modules/').pop(), version: e.version, cmd: '', gyp: null, entry: e, note: 'not marked in the lockfile; the npm registry says it has an install script' })
  }
  for (const [base, key, entry] of [...lockEntries.map(([k, e]) => ['', k, e]), ...nestedEntries]) {
    if (!key || !entry || typeof entry !== 'object' || entry.link) continue
    if (!base && onDisk.has(key)) continue // read from disk above
    const name = String(entry.name || key.split('node_modules/').pop())
    // Nested projects aren't installed here, but their node_modules may be committed.
    const dpkg = base && /^[\w@./-]+$/.test(key) && !key.includes('..') && key.split('/').includes('node_modules') ? await readJson(path.join(root, base, key, 'package.json')) : null
    const cmd = scriptsOf(dpkg)
    const gyp = dpkg && implicitGyp(dpkg) ? await readText(path.join(root, base, key, 'binding.gyp')) : null
    if (entry.hasInstallScript !== true && !cmd && gyp === null) continue
    scriptFinding({ base, name, version: entry.version, cmd, gyp, entry, note: entry.hasInstallScript === true ? null : 'not marked in the lockfile' })
  }
  if (known.length) findings.add({ id: 'DEP-INSTALL-SCRIPT-KNOWN', severity: 'info', evidence: known.slice(0, 8).join(', '),
    title: `${known.length} well-known package(s) with install scripts`, detail: 'Packages like esbuild and sharp download prebuilt binaries on install. Expected.' })

  // 7. OSV: known-malicious packages and known vulnerabilities, for every ecosystem's lockfile.
  const search = await findLockfiles(root)
  let lockfiles = search.files
  if (search.incomplete) {
    findings.add({ id: 'DEP-OSV-PARTIAL', severity: 'medium', evidence: search.incomplete.slice(0, 200),
      title: 'Not every folder was searched for lockfiles',
      detail: `The search for lockfiles and manifests stopped early (${search.incomplete}), so some may not have been checked against OSV for known malware. Treat the result as incomplete.` })
  }
  // The npm-resolved analysis tree is only useful to OSV when the project's own lockfile can't be read.
  if (pm.analysisLockfile && pm.kind !== 'bun') lockfiles = lockfiles.filter(l => l !== 'package-lock.json')
  // .NET (1.1.0): the NuGet packages dotnet.js resolved, as a lockfile outside the repo. First, so the
  // lockfile cap never drops it.
  lockfiles = [...extraLockfiles, ...lockfiles]
  for (const l of lockfiles.filter(f => /requirements[\w.-]*\.txt$/.test(f))) {
    const text = await readText(path.join(root, l), MAX_CONFIG_BYTES, { findings, label: l })
    const m = text && text.match(/^[ \t]*(-i|--index-url|--extra-index-url|--trusted-host|-f|--find-links)\b[ \t]*=?[ \t]*(\S*)/m)
    if (m) {
      const knownIndex = KNOWN_PY_INDEXES.test(m[2] || '')
      findings.add({ id: 'PY-INDEX-OVERRIDE', severity: knownIndex ? 'low' : 'medium', file: l, evidence: m[0].trim().slice(0, 160),
        title: 'requirements file adds or replaces the Python package index',
        detail: knownIndex
          ? 'A well-known vendor index (for example PyTorch\'s). Still, pip may take a same-named package from whichever index offers the higher version.'
          : '--extra-index-url is the classic "dependency confusion" setup: pip may pick a same-named package from whichever index offers the higher version.' })
    }
  }
  pm.osv = await osvChecks(root, lockfiles, findings, { osvBin, osvConfig, required: new Set(extraLockfiles) })
  if (!pm.osv.ran && pkg && !skipInstall && lockfiles.length === 0) {
    findings.add({ id: 'DEP-OSV-UNAVAILABLE', severity: 'medium', title: 'Known-malware check had nothing to check',
      detail: 'No lockfile could be read or generated, so dependencies were not checked against the known-malware database.' })
  }
  return pm
}
