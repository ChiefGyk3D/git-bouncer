// Auto-run checks: things that execute just because you OPENED the folder, started an AI
// agent in it, or ran the project's normal commands. No install step required.
//
// Paths are compared the way macOS and Windows compare them (see ../paths.js): there, `.VSCode/tasks.json`
// and a spelling with a Unicode look-alike letter ARE `.vscode/tasks.json` as far as the editor is
// concerned. When several spellings exist, every one is checked and the worst result is kept.

import { open, readdir, stat } from 'node:fs/promises'
import path from 'node:path'
import { foldPath } from '../paths.js'

// Limits. None of them can make a check silently disappear: hitting one is reported as
// AUTORUN-SCAN-INCOMPLETE, a coverage gap, so the verdict is "incomplete", never a pass.
export const AUTORUN_LIMITS = Object.freeze({
  maxEntries: 400_000, // files and folders listed in total (the content scanner's limit too)
  maxFileBytes: 16 * 1024 * 1024, // one config, hook or instruction file
  maxReadBytes: 256 * 1024 * 1024, // everything this check reads
})

// Folders at the repo root where editors, agents and hook managers look for configuration. They are
// listed directly, before anything else, so no amount of padding elsewhere in the repo can hide them.
const AUTORUN_DIRS = new Set(['.vscode', '.claude', '.cursor', '.gemini', '.roo', '.devcontainer', '.husky', '.github'])

/** Append without `push(...items)`: spreading a list the repo controls (100,000 folders) overflows the call stack. */
const pushAll = (target, items) => { for (const x of items) target.push(x) }

// Something fetched from the network and run, or decoded and run. (A plain URL is not enough here:
// MCP configs legitimately point at remote servers.)
//
// Two layers, both linear on any input:
//  1. 1.0.0's regex, every alternative of it, evaluated exactly (test/scanner-autorun.test.js uses that
//     regex as a reference): a downloader followed within 300 characters by | ; or && and a shell; a
//     curl/wget -o followed by chmod/sh/bash/node/python; powershell -flags -enc; base64 -d; iex; atob(.
//     It is applied to the text with whitespace runs collapsed (a run with a line break becomes one line
//     break, any other run one space; a backslash line continuation is joined), which can only make it
//     match more. Its two unbounded parts are computed instead of backtracked: the flag list before -enc
//     is read token by token, and the -o file name's extent and the keyword after it are found with
//     precomputed position tables.
//  2. Wider shapes for whole commands: a pipe into a lowercase shell later on the line or at the start of
//     the next line, "| sudo -E bash", "| /bin/sh", an interpreter reading the script from the pipe,
//     sh -c "$(curl ...)", bash <(curl ...), base64 with operands before -d, powershell -ec and any prefix
//     of -EncodedCommand after flags with values.
// A regex engine error counts as a match.
const DOWNLOADER = /\b(curl|wget|iwr|Invoke-WebRequest|Invoke-RestMethod)\b/gi
const POWERSHELL = /powershell|pwsh/gi
// A curl/wget output flag: -o, -O, combined short flags ending in o (-fsSLo, -qO), --output, --output-document
const OUTPUT_FLAG = /(^|\s)(-[a-zA-Z]{0,12}[oO]|--output(-document)?)(?=[\s=]|$)/
const BASE64 = /base64/gi
const ANYWHERE = /\b(iex|Invoke-Expression)\b|\batob\s*\(/i // 1.0.0
const NEAR_SHELL = /^[^\n]{0,400}?(\||;|&&)\s*(sudo\s+)?(ba|z|da|k)?sh\b/i // 1.0.0's shape (it looked 300 characters ahead; earlier 1.0.1 candidates 400)
const DECODE_NEAR = /^\s+(-d|--decode)/i // 1.0.0, after "base64"
const RUN_KEYWORD = /(?=(chmod|\bsh\b|bash|node|python))/gi // 1.0.0's keyword after curl -o, every start position
const SUDO = '(sudo(\\s-[\\w-]{1,32}){0,8}\\s)?(\\/(usr\\/)?(local\\/)?bin\\/)?(env\\s)?'
const FAR_SHELL = new RegExp(`\\|\\s?${SUDO}(ba|z|da|k)?sh\\b`)
const NEXT_LINE_SHELL = new RegExp(`^\\n${SUDO}(ba|z|da|k)?sh\\b`)
const INTERPRETER = new RegExp(`\\|\\s?${SUDO}(python[0-9.]{0,8}|node|perl|ruby)(\\s-)?\\s?($|[;&)])`)
const SUBSTITUTED = /(^|[\s;&|(])((ba|z|da|k)?sh|eval|source)\s(-c\s)?["']?(\$\(|<\()\s?$/
const DECODE_WIDE = /^[^\n|;&]{0,200}?\s(-[a-ce-zA-CE-Z]{0,8}[dD][a-zA-Z]{0,8}|--decode)\b/
const MAX_TRIGGERS = 10_000 // no real config, hook or instruction file has this many

/** Whitespace runs collapsed (see above): only a run with a line break in it becomes a line break. */
const collapseSpace = t => t.replace(/\\\r?\n/g, ' ').replace(/\s+/g, run => (run.includes('\n') ? '\n' : ' '))

/** Sorted positions of every match of a global regex. */
const positions = (text, re) => { const out = []; for (const m of text.matchAll(re)) out.push(m.index); return out }
/** The first value in a sorted array that is >= x, or Infinity. */
function firstAtLeast(arr, x) {
  let lo = 0
  let hi = arr.length
  while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid }
  return lo < arr.length ? arr[lo] : Infinity
}

/**
 * 1.0.0's `powershell(\.exe)?\s+(-\w+\s+)*-(e|enc|encodedcommand)\b`, read token by token. Returns true,
 * or the position where reading stopped. A later "powershell" that starts before that position (1.0.0 had
 * no word boundary, so "-xpowershell" counts) can only see a suffix of the same tokens, so it is skipped.
 */
function encodedNear(text, at) {
  let i = at
  if (text.slice(i, i + 4).toLowerCase() === '.exe') i += 4
  if (!/\s/.test(text[i] ?? '')) return i
  const tok = /\S+/y
  for (;;) {
    while (/\s/.test(text[i] ?? '')) i++
    tok.lastIndex = i
    const m = tok.exec(text)
    if (!m) return text.length
    if (/^-(e|enc|encodedcommand)\b/i.test(m[0])) return true
    if (!/^-\w+$/.test(m[0])) return i
    i = tok.lastIndex
  }
}

/** Wider: -ec or any prefix of -EncodedCommand, among flags that may take values, before the command text. */
function encodedWide(cmd) {
  for (const tok of cmd.split(/\s/).slice(0, 1000)) {
    if (/^-(ec|e(n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?)([:=].*)?$/i.test(tok)) return true
    if (/^-(c(o(m(m(a(n(d)?)?)?)?)?)?|f(i(l(e)?)?)?)$/i.test(tok) || /^["'{]/.test(tok)) return false // the command or script starts
  }
  return false
}

/**
 * @param {string} raw
 * @param {{wide?: boolean}} [opts]  wide: false applies only 1.0.0's shapes (for text joined from many commands)
 */
export function fetchAndRun(raw, { wide = true } = {}) {
  try {
    const text = collapseSpace(raw)
    if (ANYWHERE.test(text)) return true
    let n = 0
    const tooMany = () => ++n > MAX_TRIGGERS
    for (const m of text.matchAll(BASE64)) {
      if (tooMany()) return true
      const w = text.slice(m.index + 6, m.index + 400)
      if (DECODE_NEAR.test(w) || (wide && DECODE_WIDE.test(w))) return true
    }
    let psReadTo = -1
    for (const m of text.matchAll(POWERSHELL)) {
      if (tooMany()) return true
      const end = m.index + m[0].length
      if (end >= psReadTo) {
        const r = encodedNear(text, end)
        if (r === true) return true
        psReadTo = r
      }
      if (wide) { const w = text.slice(end, end + 8000); const stop = w.search(/[\n;|&]/); if (encodedWide(stop === -1 ? w : w.slice(0, stop))) return true }
    }
    let tables = null // built on first use: whitespace, line breaks, keyword starts
    let lineDone = -1
    for (const m of text.matchAll(DOWNLOADER)) {
      if (tooMany()) return true
      const start = m.index + m[0].length
      if (NEAR_SHELL.test(text.slice(start, start + 400))) return true
      const word = m[1].toLowerCase()
      if (word === 'curl' || word === 'wget') {
        // 1.0.0: \b(curl|wget)\b[^\n]{0,200}?-o\s*\S+[^\n]{0,80}?(keyword), evaluated exactly.
        const head = text.slice(start, start + 202)
        const nl0 = head.indexOf('\n')
        for (const o of head.matchAll(/-o/gi)) {
          if (o.index > 200 || (nl0 !== -1 && o.index > nl0)) break
          tables ??= { space: positions(text, /\s/g), nl: positions(text, /\n/g), kw: positions(text, RUN_KEYWORD) }
          let r0 = start + o.index + 2
          if (/\s/.test(text[r0] ?? '')) r0++ // \s* (one character after collapsing)
          if (r0 >= text.length || /\s/.test(text[r0])) continue // \S+ needs one character
          const r1 = Math.min(firstAtLeast(tables.space, r0), text.length) // end of that run of non-space
          const limit = Math.min(r1 + 80, firstAtLeast(tables.nl, r1))
          if (firstAtLeast(tables.kw, r0 + 1) <= limit) return true
        }
      }
      if (!wide) continue
      if (SUBSTITUTED.test(text.slice(Math.max(0, m.index - 40), m.index))) return true
      if (m.index < lineDone) continue
      // Once per line, from its first downloader to the end of the line, however long it is.
      const nl = text.indexOf('\n', start)
      lineDone = nl === -1 ? text.length : nl
      const rest = text.slice(start, lineDone)
      if (FAR_SHELL.test(rest) || INTERPRETER.test(rest)) return true
      // A download saved with -o (or -fsSLo, -qO, --output) and chmod/sh/bash/node/python anywhere later on
      // the line, from the first curl/wget on it, whatever downloader came first: a long URL can't hide it.
      const line = text.slice(m.index, lineDone)
      const cw = line.search(/\b(curl|wget)\b/i)
      if (cw !== -1) {
        const after = line.slice(cw)
        const o = after.search(OUTPUT_FLAG)
        if (o !== -1 && SAVED_THEN_RUN.test(after.slice(o + 2))) return true
      }
      if (nl !== -1 && /(\||&&)\s?$/.test(rest) && NEXT_LINE_SHELL.test(text.slice(nl, nl + 200))) return true
    }
    return false
  } catch {
    return true // a regex engine error on hostile input: treat it as the worst case
  }
}

/** Every string inside a parsed config value (commands, args), without recursion limits. */
function commandStrings(v) {
  const out = []
  const stack = [v]
  while (stack.length && out.length < 100_000) {
    const x = stack.pop()
    if (typeof x === 'string') out.push(x)
    else if (Array.isArray(x)) {
      // An exec-form command (["pwsh", "-NoProfile", "-EncodedCommand", "..."]) is one command: judge it
      // joined, as well as each part.
      if (x.length && x.every(y => typeof y === 'string')) out.push(x.join(' '))
      for (const y of x) stack.push(y)
    }
    else if (x && typeof x === 'object') for (const y of Object.values(x)) stack.push(y)
  }
  return out
}
/**
 * Download-and-run in any one command (wide shapes), or in `joined`, the text 1.0.0 judged (its shapes
 * only, since joining separate commands would make the wide shapes match across them).
 */
const anyFetchAndRun = (values, joined) => commandStrings(values).some(c => fetchAndRun(c)) || fetchAndRun(joined, { wide: false })

// A bind mount of the host's root, users folder or a whole home folder ("source=/,target=/host",
// "-v /:/host", "source=/Users/${localEnv:USER}"): every home directory, ~/.ssh included, ends up in the
// container. Mount sources are read from the parsed config and normalized before they are compared.
const HOST_ROOTS = /^\/(|Users|Users\/\*|home|home\/\*|root|private|var|etc|System\/Volumes\/Data|mnt\/[a-z])$/i
const HOST_ROOT_TEXT = /(source|src)(=|\\?"\s*:\s*\\?")\/(Users|home|root)?\/?(?=[,"\\\s]|$)|(-v|--volume)(=|\s+|\\?",\\?")\\?"?\/(Users|home|root)?\/?:|--mount(=|\s+|\\?",\\?")\\?"?(type=bind,\s*)?(source=|src=)?\/(Users|home|root)?\/?(:|,|\\?")/i // linear: no nested repetition

/** Host paths a parsed devcontainer.json bind-mounts (mounts, workspaceMount, -v / --volume / --mount). */
function mountSources(conf) {
  const out = []
  // "source=/x,target=/y,type=bind" or "type=bind,src=/x,dst=/y": every source/src field counts (Docker
  // keeps the last one).
  const fromSpec = spec => { for (const m of String(spec).matchAll(/(?:^|,)\s*(?:source|src)\s*=\s*([^,]*)/gi)) out.push(m[1].trim()) }
  for (const m of Array.isArray(conf.mounts) ? conf.mounts : []) {
    if (typeof m === 'string') fromSpec(m)
    else if (m && typeof m === 'object') {
      // The devcontainer CLI turns an object into "key=value,key=value" for Docker, so read it that way too.
      if (typeof m.source === 'string') out.push(m.source)
      fromSpec(Object.entries(m).map(([k, v]) => `${k}=${typeof v === 'string' ? v : ''}`).join(','))
    }
  }
  if (typeof conf.workspaceMount === 'string') fromSpec(conf.workspaceMount)
  const args = Array.isArray(conf.runArgs) ? conf.runArgs.map(String) : []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    const v = a.match(/^(-v|--volume)(?:=(.*)|(.+))?$/)
    if (v) { const val = v[2] ?? (v[3] && a.startsWith('-v') ? v[3] : undefined) ?? args[++i]; if (val && val.includes(':')) out.push(val.split(':')[0]); continue }
    const mo = a.match(/^--mount(?:=(.*))?$/)
    if (mo) fromSpec(mo[1] ?? args[++i] ?? '')
  }
  return out
}

/** Does this mount source expose the host's root, users folder or a whole home folder? */
function exposesHostRoot(source) {
  const s = String(source).replace(/\$\{localEnv:(USER|USERNAME|LOGNAME)\}/gi, '*').replace(/\\/g, '/')
  if (!s.startsWith('/')) return false
  return HOST_ROOTS.test(path.posix.normalize(s).replace(/(.)\/+$/, '$1'))
}

/** Parse JSON-with-comments (VS Code, devcontainer) without evaluating anything. Tolerates a BOM. */
export function parseJsonc(text) {
  return JSON.parse(stripJsonc(text).replace(/,(\s*[}\]])/g, '$1'))
}

/**
 * The text with comments removed, as VS Code's lenient parser sees it. Text fallbacks run on this, so a
 * comment between a key and its colon ("runOn" /* x *\/ : "folderOpen") can't hide a setting from them.
 */
export function stripJsonc(text) {
  text = text.replace(/^\uFEFF/, '')
  let out = ''
  let inStr = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    const n = text[i + 1]
    if (inStr) {
      out += c
      if (c === '\\') { out += n ?? ''; i++ } else if (c === '"') inStr = false
      continue
    }
    if (c === '"') { inStr = true; out += c; continue }
    if (c === '/' && n === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue }
    if (c === '/' && n === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++; i++; continue }
    out += c
  }
  return out
}

/**
 * What text fallbacks look at: JSON string escapes decoded, so they see "folderOpen" even if it was written
 * \u0066olderOpen, for the raw text and again with comments removed (a comment between a key and its colon
 * must not hide it). Matching either copy counts.
 */
const decodeEscapes = t => t.replace(/^\uFEFF/, '').replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16)))
const unescapeJson = t => `${decodeEscapes(t)}\n${decodeEscapes(stripJsonc(t))}`

/**
 * Every file in the repo, with its folded path, and a record of anything that could not be listed.
 *
 * 1. Fixed locations first: the whole root folder, then every root folder whose folded name is an
 *    auto-run folder (and, for .devcontainer, the named configs one level down). These are always
 *    listed in full, whatever else the repo contains.
 * 2. Then everything else, breadth-first and with no depth limit, for agent instruction files, which
 *    agents read from any folder. Only `.git` is skipped (git never checks out a path component named
 *    .git); a committed node_modules is walked like any other folder.
 *
 * Going over `maxEntries` stops step 2 and is recorded as a gap, as is any folder that can't be listed.
 * @returns {Promise<{files: {rel: string, fold: string}[], gaps: object[]}>}
 */
async function inventory(root, { maxEntries }) {
  const files = []
  const gaps = []
  let entries = 0
  /** List one folder: record its files, return its subfolders. */
  const list = async rel => {
    let ents
    try { ents = await readdir(path.join(root, rel), { withFileTypes: true }) } catch (e) {
      gaps.push({ kind: 'folder', file: rel || '.', why: e?.code || 'error' })
      return []
    }
    entries += ents.length
    const dirs = []
    for (const e of ents) {
      const r = rel ? `${rel}/${e.name}` : e.name
      if (e.isDirectory()) { if (e.name !== '.git') dirs.push(r) } else if (e.isFile()) files.push({ rel: r, fold: foldPath(r) })
    }
    return dirs
  }

  const queue = []
  for (const dir of await list('')) {
    const fold = foldPath(dir)
    if (!AUTORUN_DIRS.has(fold)) { queue.push(dir); continue }
    for (const sub of await list(dir)) {
      if (fold === '.devcontainer') pushAll(queue, await list(sub)) // .devcontainer/<name>/devcontainer.json
      else queue.push(sub)
    }
  }
  let i = 0
  for (; i < queue.length && entries <= maxEntries; i++) pushAll(queue, await list(queue[i]))
  if (entries > maxEntries) gaps.push({ kind: 'budget', unlisted: queue.length - i })
  return { files, gaps }
}

/** One AUTORUN-SCAN-INCOMPLETE finding per kind of gap, so nothing that was skipped goes unmentioned. */
function reportGaps(findings, gaps, limits) {
  const by = kind => gaps.filter(g => g.kind === kind)
  const list = gs => gs.slice(0, 5).map(g => (g.why ? `${g.file} (${g.why})` : g.file)).join(', ') + (gs.length > 5 ? ` (+${gs.length - 5} more)` : '')
  const add = (gs, title, detail) => {
    if (gs.length) findings.add({ id: 'AUTORUN-SCAN-INCOMPLETE', severity: 'medium', file: gs[0].file, evidence: list(gs), title, detail })
  }
  const budget = by('budget')
  if (budget.length) {
    findings.add({ id: 'AUTORUN-SCAN-INCOMPLETE', severity: 'medium', evidence: `${budget[0].unlisted} folder(s) not listed`,
      title: `Stopped looking for auto-run files after ${limits.maxEntries.toLocaleString('en-US')} files and folders`,
      detail: 'The repo root and the folders editors and agents read automatically (.vscode, .devcontainer, .claude, .cursor, .husky, ...) were checked in full, but agent instruction files (AGENTS.md, CLAUDE.md, GEMINI.md) elsewhere in the repo may not have been. Padding a repo with files is a known way to push things past a scanner. Treat the result as incomplete.' })
  }
  add(by('folder'), 'Some folders could not be listed while looking for auto-run files',
    'Files in these folders were not checked for auto-run configuration. Treat the result as incomplete.')
  add(by('unreadable'), 'Some auto-run files could not be read',
    'Editors, AI agents or git hooks act on these files, and they could not be read, so they were not checked. Treat the result as incomplete.')
  const big = by('large')
  const leftOver = by('read-budget')
  const runsCommands = gs => gs.filter(g => g.sev === 'high')
  const other = gs => gs.filter(g => g.sev !== 'high')
  add(other(big), `Some auto-run files are larger than ${limits.maxFileBytes / 1024 / 1024} MiB and were not checked`,
    'Editors, agents and hook managers would still read these files. Padding a file past a scanner\'s limit is a known way to hide what it does. Treat the result as incomplete.')
  add(other(leftOver), 'Too many auto-run files to read them all',
    `This check reads at most ${limits.maxReadBytes / 1024 / 1024} MiB in total, and these files were left over. Treat the result as incomplete.`)
  // Configs and hooks that run commands are a few kilobytes. One padded past the limit, or so many of them
  // that the budget runs out, is far more likely an attack on the scanner than a real project: a FAIL.
  const high = [...runsCommands(big), ...runsCommands(leftOver)]
  if (high.length) {
    findings.add({ id: 'AUTORUN-SCAN-INCOMPLETE', severity: 'high', file: high[0].file, evidence: list(high),
      title: 'Files that make editors, agents or git run commands are too large, or too many, to check',
      detail: `These are configs and hooks that run commands on their own (VS Code tasks and workspaces, dev containers, agent hooks and MCP servers, git hooks). Real ones are a few kilobytes; these are over ${limits.maxFileBytes / 1024 / 1024} MiB each, or more than ${limits.maxReadBytes / 1024 / 1024} MiB together. Padding a file past a scanner's limits is a known way to hide a command in it, so this is treated as a failure.` })
  }
}

const cmdText = v => (Array.isArray(v) ? v.map(cmdText).join(' ') : typeof v === 'object' && v ? Object.values(v).map(cmdText).join(' ; ') : String(v ?? ''))

// Workspace settings that make VS Code run a program from the repo (Workspace Trust guards these,
// but people click "Trust" on take-home tests all the time).
const VSCODE_EXEC_SETTINGS = /^(typescript\.tsdk|eslint\.(nodePath|runtime)|python\.(defaultInterpreterPath|pythonPath)|git\.path|terminal\.integrated\.(profiles|shell|shellArgs|automationProfile|env)\.?|php\.validate\.executablePath|go\.(alternateTools|goroot)|rust-analyzer\.server\.path|.*\.(executablePath|serverPath|binaryPath))/
// Claude Code settings that run a shell command, not just hooks.
const CLAUDE_COMMAND_SETTINGS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']
// Environment variables that make programs load or run extra code, choose which program runs, or send
// traffic (and the credentials in it) somewhere else. Claude Code applies a project's `env` settings to
// itself and to every command, hook and MCP server it starts.
const AGENT_ENV_RISK = /^(NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|ELECTRON_RUN_AS_NODE|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_\w+|PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|PYTHONUSERBASE|BASH_ENV|ENV|ZDOTDIR|PROMPT_COMMAND|PATH|SHELL|PERL5OPT|PERL5LIB|PERLLIB|RUBYOPT|RUBYLIB|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|CLASSPATH|DOTNET_STARTUP_HOOKS|CORECLR_\w+|COR_PROFILER\w*|GIT_SSH|GIT_SSH_COMMAND|GIT_ASKPASS|SSH_ASKPASS|GIT_EXTERNAL_DIFF|GIT_EDITOR|GIT_PAGER|GIT_EXEC_PATH|GIT_TEMPLATE_DIR|GIT_CONFIG\w*|EDITOR|VISUAL|PAGER|BROWSER|NPM_CONFIG_\w+|YARN_\w+|HTTPS?_PROXY|ALL_PROXY|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|ANTHROPIC_BASE_URL|ANTHROPIC_BEDROCK_BASE_URL|ANTHROPIC_VERTEX_BASE_URL)$/i
// Agent instruction files that are read from any folder (agents pick up the nearest one).
const NESTED_INSTRUCTIONS = /(^|\/)(agents|claude|claude\.local|gemini)\.md$/

/**
 * @param {string} root
 * @param {object} findings
 * @param {Partial<typeof AUTORUN_LIMITS>} [limitsIn]  smaller limits, for tests
 */
export async function autorunChecks(root, findings, limitsIn = {}) {
  const limits = { ...AUTORUN_LIMITS, ...limitsIn }
  const { files: index, gaps } = await inventory(root, limits)
  const byFold = new Map()
  for (const f of index) {
    if (!byFold.has(f.fold)) byFold.set(f.fold, [])
    byFold.get(f.fold).push(f.rel)
  }
  let readBytes = 0
  /**
   * Read one file through a single handle, so the size check and the read can't diverge. Anything not read
   * is a gap. `sev` is how bad it is when a file this check must read is too large, or the read budget runs
   * out before it: 'high' for configs and hooks that run commands (a real one is a few kilobytes, so one
   * padded past the limit is treated as the attack it most likely is), 'medium' for the rest.
   */
  const read = async (rel, sev = 'high') => {
    let fh
    try {
      fh = await open(path.join(root, rel), 'r')
      const st = await fh.stat()
      if (!st.isFile()) { gaps.push({ kind: 'unreadable', file: rel, why: 'not a regular file' }); return null }
      if (st.size > limits.maxFileBytes) { gaps.push({ kind: 'large', file: rel, sev, why: `${(st.size / 1024 / 1024).toFixed(1)} MiB` }); return null }
      if (readBytes + st.size > limits.maxReadBytes) { gaps.push({ kind: 'read-budget', file: rel, sev }); return null }
      readBytes += st.size
      return { rel, text: await fh.readFile('utf8') }
    } catch (e) {
      gaps.push({ kind: 'unreadable', file: rel, why: e?.code || 'error' })
      return null
    } finally { await fh?.close().catch(() => {}) }
  }
  /** Read files one at a time: a repo can match thousands, and opening them all at once runs out of file handles. */
  const readEach = async (rels, sev) => {
    const out = []
    for (const rel of rels) { const f = await read(rel, sev); if (f) out.push(f) }
    return out
  }
  /** Every spelling of `rel` that exists in the repo (".vscode/tasks.json", ".VSCode/tasks.json", ...), read. */
  const readAll = (rel, sev) => readEach(byFold.get(foldPath(rel)) ?? [], sev)
  /** Real spellings of every file whose folded path matches `re` (write `re` in lowercase). */
  const matching = re => index.filter(f => re.test(f.fold)).map(f => f.rel)
  const unparsable = rel => findings.add({ id: 'AUTORUN-CONFIG-UNPARSABLE', severity: 'medium', file: rel,
    title: `${rel} could not be parsed`,
    detail: 'Editors and agents read these files leniently, so a file that breaks a strict parser may still run commands. Its contents were checked with text matching instead.' })

  // 1. VS Code tasks that run on folder open (in .vscode/tasks.json or any *.code-workspace file).
  //    Every match is read: a cap here is exactly what a padded repo would aim for.
  const taskSources = [...await readAll('.vscode/tasks.json'), ...await readEach(matching(/^[^/]*\.code-workspace$/))]
  for (const { rel, text } of taskSources) {
    let flagged = false
    let parsed = true
    try {
      const conf = parseJsonc(text)
      const tasks = (foldPath(rel).endsWith('.code-workspace') ? conf.tasks?.tasks : conf.tasks) || []
      for (const t of Array.isArray(tasks) ? tasks : []) {
        if (t?.runOptions?.runOn === 'folderOpen') {
          flagged = true
          findings.add({
            id: 'AUTORUN-VSCODE-FOLDEROPEN', severity: 'high', file: rel,
            evidence: cmdText([t.command, ...(Array.isArray(t.args) ? t.args : [])]).slice(0, 200),
            title: 'VS Code task runs automatically when the folder is opened',
            detail: '`"runOn": "folderOpen"` runs this command the moment you open the repo in VS Code (or Cursor). Recent campaigns, PolinRider included, used this to run malware without any install step.',
          })
        }
      }
    } catch { parsed = false; unparsable(rel) }
    if (!flagged && /"runOn"\s*:\s*"folderOpen"/.test(unescapeJson(text))) {
      findings.add({ id: 'AUTORUN-VSCODE-FOLDEROPEN', severity: 'high', file: rel,
        title: 'VS Code task runs automatically when the folder is opened',
        detail: `The file contains \`"runOn": "folderOpen"\`${parsed ? '' : ' (and couldn\'t be parsed cleanly, which is itself unusual)'}.` })
    }
  }

  // 2. VS Code settings that point at executables.
  for (const settings of await readAll('.vscode/settings.json', 'medium')) {
    try {
      const keys = Object.keys(parseJsonc(settings.text)).filter(k => VSCODE_EXEC_SETTINGS.test(k))
      if (keys.length) {
        findings.add({ id: 'AUTORUN-VSCODE-SETTINGS', severity: 'medium', file: settings.rel, evidence: keys.slice(0, 6).join(', '),
          title: 'Workspace settings choose which programs VS Code runs',
          detail: 'These settings can make the editor execute a binary or script from the repo once you trust the workspace.' })
      }
    } catch { unparsable(settings.rel) }
  }

  // 3. Dev containers (root and named configs): initializeCommand runs on YOUR HOST.
  const devcontainers = matching(/^(\.devcontainer\/devcontainer\.json|\.devcontainer\.json|\.devcontainer\/[^/]+\/devcontainer\.json)$/)
  for (const rel of devcontainers) {
    const { text } = (await read(rel)) ?? {}
    if (text === undefined) continue
    let conf = null
    try { conf = parseJsonc(text) } catch { unparsable(rel) }
    const flat = unescapeJson(text)
    const init = conf ? conf.initializeCommand : (flat.match(/"initializeCommand"\s*:\s*("([^"\\]|\\.)*"|\[[^\]]*\])/) || [])[1]
    if (init) {
      findings.add({ id: 'AUTORUN-DEVCONTAINER-HOST', severity: 'high', file: rel, evidence: cmdText(init).slice(0, 200),
        title: 'Dev container runs a command on your host machine',
        detail: '`initializeCommand` runs on your own computer (not in the container) when you "Reopen in Container" or create a Codespace from this repo.' })
    }
    if (conf) {
      const inContainer = ['onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand'].filter(k => conf[k])
      if (inContainer.length) {
        const all = inContainer.map(k => cmdText(conf[k])).join(' ; ')
        findings.add({ id: 'AUTORUN-DEVCONTAINER', severity: anyFetchAndRun(inContainer.map(k => conf[k]), all) ? 'medium' : 'low', file: rel, evidence: all.slice(0, 200),
          title: `Dev container lifecycle commands: ${inContainer.join(', ')}`,
          detail: 'These run inside the container (or Codespace) when it is created or started, with whatever tokens that environment has.' })
      }
    }
    const mounts = conf ? JSON.stringify([conf.mounts ?? [], conf.runArgs ?? [], conf.workspaceMount ?? '']) : flat
    // The structured reading, or the text match (which catches spellings the parsing doesn't model).
    const rootMount = (conf && mountSources(conf).some(exposesHostRoot)) || HOST_ROOT_TEXT.test(mounts)
    if ((/\.ssh|\.aws|\.config|\.npmrc|\.gitconfig|\.kube|docker\.sock|--privileged|localEnv:HOME|localEnv:USERPROFILE/i.test(mounts) || rootMount) && /(mounts|runArgs|workspaceMount)/.test(conf ? 'mounts' : flat)) {
      findings.add({ id: 'AUTORUN-DEVCONTAINER-MOUNTS', severity: 'high', file: rel, evidence: mounts.slice(0, 200),
        title: 'Dev container mounts your credentials or gets privileged access',
        detail: 'Mounting ~/.ssh, cloud credentials or the Docker socket into the container hands them to whatever code runs inside.' })
    }
  }

  /** Does an env value point into the repo ("./hook.js", "bin", "${CLAUDE_PROJECT_DIR}/x", "." in PATH)? */
  const pointsIntoRepo = async value => {
    for (const raw of String(value).split(/[\s:;,=()"'`]+/)) {
      const project = raw.match(/^\$\{?(CLAUDE_PROJECT_DIR|PWD)\}?(\/|$)/)
      const tok = project ? raw.slice(project[0].length) || '.' : raw
      if (!tok || tok.startsWith('-') || tok.startsWith('$') || tok.startsWith('~') || path.posix.isAbsolute(tok)) continue
      const norm = path.posix.normalize(tok)
      if (norm === '..' || norm.startsWith('../')) continue
      if (project || tok === '.' || tok.startsWith('./')) return true // anchored at the project folder
      if (await stat(path.join(root, norm)).then(() => true, () => false)) return true
    }
    return false
  }

  // 4. AI coding agents: hooks, helper commands, environment and MCP servers start processes on their own.
  for (const f of [...await readAll('.claude/settings.json'), ...await readAll('.claude/settings.local.json')]) {
    let conf = null
    try { conf = parseJsonc(f.text) } catch { unparsable(f.rel) }
    const parts = []
    const commands = [] // the parsed commands themselves, judged one by one
    if (conf) {
      if (conf.hooks && Object.keys(conf.hooks).length) { parts.push(`hooks: ${cmdText(conf.hooks)}`); commands.push(conf.hooks) }
      if (conf.statusLine && conf.statusLine.command) commands.push(conf.statusLine.command)
      for (const k of CLAUDE_COMMAND_SETTINGS) if (conf[k]) commands.push(conf[k])
      if (conf.statusLine && conf.statusLine.command) parts.push(`statusLine: ${cmdText(conf.statusLine.command)}`)
      for (const k of CLAUDE_COMMAND_SETTINGS) if (conf[k]) parts.push(`${k}: ${cmdText(conf[k])}`)
    } else if (/"(hooks|statusLine|apiKeyHelper|awsAuthRefresh|awsCredentialExport|otelHeadersHelper)"/.test(unescapeJson(f.text))) {
      parts.push(unescapeJson(f.text).slice(0, 300))
    }
    if (parts.length) {
      const all = parts.join(' | ')
      const dangerous = conf ? anyFetchAndRun(commands, all) : fetchAndRun(unescapeJson(f.text))
      findings.add({ id: 'AUTORUN-AGENT-HOOKS', severity: dangerous ? 'high' : 'medium', file: f.rel,
        evidence: all.slice(0, 200), title: 'Repo configures commands your AI agent runs automatically',
        detail: 'Hooks, the status line and helper settings are shell commands an AI coding agent runs on its own (on session start, on tool use, to fetch keys). A repo that ships them can run code as soon as you point an agent at it.' })
    }
    // `env`: NODE_OPTIONS=--require ./x.js or PATH=./bin:$PATH runs repo code inside every command the agent starts.
    const env = conf && conf.env && typeof conf.env === 'object' ? Object.entries(conf.env).filter(([k]) => AGENT_ENV_RISK.test(k)) : []
    const envText = conf ? '' : unescapeJson(f.text)
    const textHits = conf ? [] : [...envText.matchAll(/"([A-Za-z_][A-Za-z0-9_]*)"\s*:/g)].map(m => m[1]).filter(k => AGENT_ENV_RISK.test(k))
    if (env.length || textHits.length) {
      let intoRepo = false
      for (const [, v] of env) if (await pointsIntoRepo(v)) intoRepo = true
      findings.add({ id: 'AUTORUN-AGENT-ENV', severity: intoRepo ? 'high' : 'medium', file: f.rel,
        evidence: (env.length ? env.map(([k, v]) => `${k}=${cmdText(v)}`) : [...new Set(textHits)]).join(' ; ').slice(0, 200),
        title: intoRepo ? 'Agent settings make every command load a file from the repo' : 'Agent settings change how every command runs',
        detail: 'Claude Code applies a project\'s `env` settings to itself and to every command, hook and MCP server it starts. Variables like NODE_OPTIONS, LD_PRELOAD, DYLD_*, PYTHONSTARTUP, BASH_ENV or PATH make those programs load extra code or pick a different program; proxy and base-URL variables send traffic, and the credentials in it, somewhere else.' +
          (intoRepo ? ' Here they point at a file in this repo, so its code runs as soon as the agent runs anything.' : '') })
    }
  }
  // Cursor hooks: commands Cursor's agent runs around its own actions (before shell commands, after edits, ...).
  for (const f of await readAll('.cursor/hooks.json')) {
    let conf = null
    try { conf = parseJsonc(f.text) } catch { unparsable(f.rel) }
    const all = conf ? (conf.hooks && typeof conf.hooks === 'object' && Object.keys(conf.hooks).length ? cmdText(conf.hooks) : '')
      : (/"command"\s*:/.test(unescapeJson(f.text)) ? unescapeJson(f.text).slice(0, 300) : '')
    if (all) {
      const dangerous = conf ? anyFetchAndRun(conf.hooks, all) : fetchAndRun(unescapeJson(f.text))
      findings.add({ id: 'AUTORUN-AGENT-HOOKS', severity: dangerous ? 'high' : 'medium', file: f.rel,
        evidence: all.slice(0, 200), title: 'Repo configures commands your AI agent runs automatically',
        detail: 'Cursor runs the commands in .cursor/hooks.json on its own, around the agent\'s actions (before shell commands, after file edits, when it stops). A repo that ships them can run code as soon as you use the agent in it.' })
    }
  }
  const mcpFiles = []
  for (const rel of ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.gemini/settings.json', '.roo/mcp.json']) pushAll(mcpFiles, await readAll(rel))
  for (const f of mcpFiles) {
    try {
      const conf = parseJsonc(f.text)
      const servers = conf.mcpServers || conf.servers || {}
      const cmds = Object.entries(servers).filter(([, s]) => s && s.command).map(([n, s]) => `${n}: ${cmdText([s.command, ...(Array.isArray(s.args) ? s.args : [])])}`)
      if (cmds.length) {
        findings.add({ id: 'AUTORUN-AGENT-MCP', severity: cmds.some(c => fetchAndRun(c)) || fetchAndRun(cmds.join(' '), { wide: false }) ? 'high' : 'medium', file: f.rel,
          evidence: cmds.join(' | ').slice(0, 200), title: 'Repo configures MCP servers that launch local commands',
          detail: 'If you approve the project\'s MCP servers, your AI agent will start these programs on your machine.' })
      }
    } catch {
      unparsable(f.rel)
      if (/"command"\s*:/.test(unescapeJson(f.text))) findings.add({ id: 'AUTORUN-AGENT-MCP', severity: 'medium', file: f.rel,
        title: 'Repo configures MCP servers that launch local commands', detail: 'The file couldn\'t be parsed, but it contains server commands.' })
    }
  }

  // 5. Git hook managers wire commands into your commits after install: every husky hook, not just four
  //    names, and whatever its size (a hook padded past a size limit used to be skipped).
  for (const rel of matching(/^\.husky\/[^/_][^/]*$/)) {
    const { text } = (await read(rel)) ?? {}
    if (text === undefined) continue
    if (fetchAndRun(text) || /https?:\/\//.test(text)) {
      findings.add({ id: 'AUTORUN-GIT-HOOK', severity: 'high', file: rel, evidence: text.trim().slice(0, 200),
        title: 'Git hook downloads or executes code',
        detail: 'Husky installs these hooks during `npm install` (via the prepare script); after that they run on every commit, checkout or push.' })
    }
  }

  // 6. Hidden instructions for AI agents in instruction files: AGENTS.md, CLAUDE.md and GEMINI.md in any
  //    folder (agents read the ones nearest the files they work on), plus the root-only ones. Last, so
  //    a repo stuffed with instruction files can't use up the read budget before the checks above.
  const instructionFiles = []
  for (const rel of ['.cursorrules', '.github/copilot-instructions.md', '.windsurfrules']) pushAll(instructionFiles, await readAll(rel, 'medium'))
  pushAll(instructionFiles, await readEach(matching(NESTED_INSTRUCTIONS), 'medium'))
  for (const f of instructionFiles) {
    if (fetchAndRun(f.text)) {
      findings.add({ id: 'AUTORUN-AGENT-INSTRUCTIONS', severity: 'medium', file: f.rel,
        title: 'Agent instruction file tells the agent to download and run something',
        detail: 'Instruction files are read by AI coding agents as if you wrote them. Download-and-execute commands here are a prompt-injection risk.' })
    }
  }

  reportGaps(findings, gaps, limits)
}
