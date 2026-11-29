// Bring a repo that passed the pat-down onto this machine: the commit that was scanned, written by a
// git that can't be steered by the repo or by your own global settings, and dependencies installed
// only when the sandbox actually exercised the same install.
//
// Time-of-check vs time-of-use: between the scan and this clone, the repo's owner could push something
// new, or serve this machine different data than it served the sandbox. So nothing is cloned: an empty
// repository is created and only the commit the sandbox scanned is fetched, by its ID, and the commit and
// tree IDs are verified. Git object IDs are hashes of content. With filters, hooks and LFS switched off
// (below), what git writes to disk is exactly what it stores, so matching IDs mean matching files.
//
// Nothing here runs inside the new folder until it's verified, and nothing ever resolves a program from
// inside it: a repo can ship its own `npm.cmd` or `node_modules/.bin/git`, and on Windows the current
// folder is searched before PATH.

import { lstat, rm, writeFile, readdir, open, constants, realpath } from 'node:fs/promises'
import { devNull } from 'node:os'
import path from 'node:path'
import { run, which, trustedPathDirs } from './proc.js'
import { validateDir } from './cli.js'
import { DOTNET_FLOOR_ID, CARGO_FLOOR_ID } from '../sandbox/scanner/findings.js'

// Host git runs with none of the system's or your global configuration (no LFS smudge filter, no hooks
// path, no fsmonitor, no aliases), plus explicit hardening on every command.
export const HOST_GIT = [
  '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', '-c', 'protocol.file.allow=never',
  '-c', 'init.templateDir=', '-c', `core.hooksPath=${devNull}`, '-c', 'core.fsmonitor=false',
  '-c', 'transfer.fsckObjects=true', '-c', 'fetch.fsckObjects=true',
  '-c', 'submodule.recurse=false', '-c', 'credential.helper=',
  '-c', 'filter.lfs.smudge=', '-c', 'filter.lfs.process=', '-c', 'filter.lfs.required=false',
  '-c', 'core.protectNTFS=true', '-c', 'core.protectHFS=true',
  // Symlinks are written as small text files holding their target, exactly as the sandbox saw them.
  // A link can't redirect a later tool (npm, your editor) to files the scan never looked at.
  '-c', 'core.symlinks=false',
]
// The environment every host program starts with: what processes need to run at all, where your own
// config lives, and your own network setup (proxies, the certificate authorities you trust). Nothing
// else from your shell is passed on. That drops variables that make git ask some other program for a
// password (GIT_ASKPASS, SSH_ASKPASS: VS Code terminals, dev containers and Codespaces set these, and
// they answer for any host), run a program to connect (GIT_PROXY_COMMAND), skip TLS checks
// (GIT_SSL_NO_VERIFY), add config behind our back (GIT_CONFIG_PARAMETERS), or reach your ssh agent.
const BASE_ENV = new Set(['PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LANGUAGE', 'TERM', 'TZ', 'TMPDIR', 'TMP', 'TEMP',
  'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'PATHEXT', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'APPDATA', 'LOCALAPPDATA',
  'PROGRAMDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)', 'COMMONPROGRAMFILES', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS',
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY', 'SSL_CERT_FILE', 'SSL_CERT_DIR'])
const GIT_EXTRA_ENV = new Set(['GIT_SSL_CAINFO', 'GIT_SSL_CAPATH', 'CURL_CA_BUNDLE'])
// Node version managers (nvm, Volta, asdf, fnm, corepack) need these to start the npm you installed.
const NODE_EXTRA_ENV = new Set(['NODE_EXTRA_CA_CERTS', 'NVM_DIR', 'NVM_BIN', 'NVM_INC', 'VOLTA_HOME', 'ASDF_DIR', 'ASDF_DATA_DIR',
  'FNM_DIR', 'FNM_MULTISHELL_PATH', 'COREPACK_HOME', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME'])
const SECRET_NAME = /(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_?KEY|PRIVATE|SESSION|AUTH)/i

/**
 * PATH for programs started inside the new folder: the folder of the node running git-bouncer first,
 * then only the PATH entries which() trusts (no relative entries such as "" or ".", nothing inside the
 * new folder, no node_modules). npm's `#!/usr/bin/env node`, and anything git looks up on PATH, would
 * otherwise find a program the repo ships, such as a file named `node` in its root.
 */
export function safePath(env, { cwd, platform = process.platform, execPath = process.execPath } = {}) {
  const p = platform === 'win32' ? path.win32 : path.posix
  return [...new Set([p.dirname(execPath), ...trustedPathDirs(env, { cwd, platform })])].join(platform === 'win32' ? ';' : ':')
}

function pickEnv(env, keep, { cwd } = {}) {
  const out = {}
  for (const [k, v] of Object.entries(env)) {
    if (typeof v !== 'string' || SECRET_NAME.test(k)) continue
    if (BASE_ENV.has(k.toUpperCase()) || /^LC_[A-Z]+$/i.test(k) || keep(k)) out[k] = v
  }
  const pathKey = Object.keys(out).find(k => k.toUpperCase() === 'PATH') ?? 'PATH'
  out[pathKey] = safePath(env, { cwd })
  return out
}

// Fixed git settings that apply to every host git process, including ones npm starts.
const GIT_FIXED_ENV = {
  GIT_TERMINAL_PROMPT: '0', GIT_ALLOW_PROTOCOL: 'https',
  GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: devNull, GIT_ATTR_NOSYSTEM: '1', GIT_LFS_SKIP_SMUDGE: '1',
  GIT_CONFIG_COUNT: '0',
}

/** Environment for host git: an allowlist (see BASE_ENV) plus the fixed hardening. */
export function hostGitEnv(env = process.env, { cwd = process.cwd() } = {}) {
  return { ...pickEnv(env, k => GIT_EXTRA_ENV.has(k.toUpperCase()), { cwd }), ...GIT_FIXED_ENV }
}

export class HandoffError extends Error {}

/** A lockfile generated in the sandbox must look exactly like an npm registry lockfile before it touches disk. */
export function validateGeneratedLockfile(text) {
  let lock
  try { lock = JSON.parse(text) } catch { throw new HandoffError('the lockfile generated in the sandbox is not valid JSON') }
  if (!lock || typeof lock !== 'object' || ![2, 3].includes(lock.lockfileVersion) || !lock.packages || typeof lock.packages !== 'object') {
    throw new HandoffError('the lockfile generated in the sandbox has an unexpected format')
  }
  const KEY = /^(node_modules\/(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*\/?)+$/i
  for (const [key, p] of Object.entries(lock.packages)) {
    if (key === '') continue
    if (!KEY.test(key.replace(/\/$/, '')) || key.includes('..')) throw new HandoffError(`the generated lockfile has an unexpected entry (${key.slice(0, 80)})`)
    if (!p || typeof p !== 'object' || p.link || p.bundled || p.inBundle) throw new HandoffError(`the generated lockfile has a linked or bundled entry (${key.slice(0, 80)})`)
    const plain = typeof p.resolved === 'string' && (() => { try { return new URL(p.resolved).href === p.resolved && !/%2e/i.test(p.resolved) } catch { return false } })()
    if (typeof p.resolved !== 'string' || !plain || !/^https:\/\/registry\.npmjs\.org\/[^?#]+\.tgz$/.test(p.resolved) ||
        typeof p.integrity !== 'string' || !/^sha512-[A-Za-z0-9+/=]+$/.test(p.integrity)) {
      throw new HandoffError(`the generated lockfile has an entry outside the npm registry or without a sha512 hash (${key.slice(0, 80)})`)
    }
  }
  return text
}

/**
 * Why the repo's own npm lockfile isn't safe to install from on this machine, or null when it is: every
 * package from the npm registry over https, pinned by a sha512 hash. Then host npm never contacts another
 * server and never runs git (a git dependency makes npm run git against whatever repository the lockfile
 * names, with your machine's network access). Workspace folders and links inside the repo are fine.
 * @returns {string|null}
 */
export function lockfileNotRegistryOnly(text) {
  let lock
  try { lock = JSON.parse(text) } catch { return 'its lockfile is not valid JSON' }
  if (!lock || typeof lock !== 'object' || Array.isArray(lock)) return 'its lockfile has an unexpected format'
  // npm also takes a download location from "version" when it holds a URL or git spec instead of a
  // version number, so a registry "resolved" alone proves nothing: the version must be a plain one too.
  // The URL must also be one that URL parsing leaves alone: npm parses it before downloading, and
  // ".../esbuild/-/%2e%2e/%2e%2e/evil/-/evil-1.0.0.tgz" is really another package's tarball.
  const plainUrl = u => { try { return new URL(u).href === u && !/%2e/i.test(u) } catch { return false } }
  const fromRegistry = p => typeof p.resolved === 'string' && /^https:\/\/registry\.npmjs\.org\/[^?#]+\.tgz$/.test(p.resolved) && plainUrl(p.resolved) &&
    typeof p.integrity === 'string' && /^sha512-[A-Za-z0-9+/=]+$/.test(p.integrity) &&
    typeof p.version === 'string' && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(p.version)
  // A relative path that stays inside the repo (workspace folders, links to them).
  const inside = r => typeof r === 'string' && r !== '' && !/^([A-Za-z]:|[\\/])/.test(r) && !/^\.\.(\/|$)/.test(path.posix.normalize(r.replace(/\\/g, '/')))
  const label = k => String(k).slice(0, 80)
  if (lock.packages && typeof lock.packages === 'object') {
    for (const [key, p] of Object.entries(lock.packages)) {
      if (key === '') continue
      if (!p || typeof p !== 'object') return `its lockfile has an unexpected entry (${label(key)})`
      if (!key.split('/').includes('node_modules')) {
        if (inside(key)) continue // a workspace folder in the repo
        return `its lockfile lists a project outside the repo (${label(key)})`
      }
      if (p.inBundle || p.bundled) {
        // A bundled package ships inside its parent's tarball, which is hash-checked. npm ignores the flag on
        // a top-level entry (it installs it like any other), and downloads a nested one from its own
        // "resolved" when the parent turns out not to contain it. So only a nested entry with no location of
        // its own (or a registry one) is accepted.
        const nested = key.split('/').filter(seg => seg === 'node_modules').length >= 2
        const plain = p.version === undefined || (typeof p.version === 'string' && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(p.version))
        if (nested && plain && (p.resolved === undefined || fromRegistry(p))) continue
        return `its lockfile marks a package as bundled in a way npm would download from elsewhere (${label(key)})`
      }
      if (p.link) {
        if (inside(p.resolved)) continue
        return `its lockfile links a package to a folder outside the repo (${label(key)})`
      }
      if (!fromRegistry(p)) return `its lockfile has packages from outside the npm registry, or without a sha512 hash (${label(key)})`
    }
    // lockfileVersion 2 also carries the old "dependencies" section, which an older npm reads instead.
    // The repo can choose which npm runs (a Volta pin, for one), so that section must be clean too.
    if (lock.dependencies && typeof lock.dependencies === 'object') {
      const stack = [[lock.dependencies, false]]
      let n = 0
      while (stack.length) {
        const [deps, nested] = stack.pop()
        for (const [name, p] of Object.entries(deps)) {
          if (++n > 500_000) return 'its lockfile is too large to check'
          if (!p || typeof p !== 'object') return `its lockfile has an unexpected entry (${label(name)})`
          const bundled = p.bundled && nested && p.resolved === undefined
          if (!bundled && !fromRegistry(p) && !(typeof p.version === 'string' && /^file:/.test(p.version) && inside(p.version.slice(5)))) {
            return `its lockfile has packages from outside the npm registry, or without a sha512 hash (${label(name)})`
          }
          if (p.dependencies && typeof p.dependencies === 'object') stack.push([p.dependencies, true])
        }
      }
    }
    return null
  }
  // lockfileVersion 1 (npm 6) has no "packages" section. npm 7 and later convert it while installing,
  // reading locations from fields this check can't vouch for, so it is never installed automatically.
  if (lock.dependencies && typeof lock.dependencies === 'object') return 'its lockfile is in the old npm 6 format (lockfileVersion 1)'
  return 'its lockfile lists no packages'
}

/** The repo's lockfile npm ci would use, read as text; undefined when it is not a plain file or too large. */
async function readRepoLockfile(dest) {
  for (const name of ['npm-shrinkwrap.json', 'package-lock.json']) { // npm prefers the shrinkwrap
    // `dest` is the folder this run just created and verified; `name` is a constant. Opened once, without
    // following links (checkout writes links as plain files anyway), and only the open handle is checked:
    // no separate check of the path that the file could be swapped behind.
    let fh
    try { fh = await open(path.join(dest, name), constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)) } catch (e) {
      if (e?.code === 'ENOENT') continue
      return undefined // a link (ELOOP), or unreadable
    }
    try {
      const now = await fh.stat()
      if (!now.isFile() || now.size > 64 * 1024 * 1024) return undefined
      return await fh.readFile('utf8')
    } finally { await fh.close() }
  }
  return null
}

// A branch name git-bouncer is willing to create: plain characters, nothing git or a shell treats specially.
const BRANCH = /^(?!-)(?!\.)(?!.*\.\.)(?!.*@\{)(?!.*\/\/)(?!.*\/\.)(?!.*\.lock(\/|$))(?!.*[/.]$)[A-Za-z0-9._/-]{1,200}$/
/** The name itself when it is a usable branch name, else null (the checkout is then a detached HEAD). */
export const branchName = name => (typeof name === 'string' && name !== 'HEAD' && BRANCH.test(name) ? name : null)

/**
 * The git commands that bring the scanned commit onto this machine (exported so tests can check them).
 * Nothing is downloaded until we know exactly what we want: an empty repository, then only the one commit
 * the sandbox scanned, by its ID. A `git clone` would first download whatever the server chose to send,
 * history included, and let this machine's git parse all of it before anything was compared with the scan.
 * `fallback` asks for the scanned branch by name instead, for servers that won't serve a commit by its ID;
 * its result is only used if it is the scanned commit.
 */
export function fetchSteps({ url, dest, commit, ref }) {
  const fetch = want => ['-C', dest, 'fetch', '--depth=1', '--no-tags', '--no-recurse-submodules', 'origin', '--', want]
  return {
    init: [
      ['-c', 'init.defaultBranch=main', 'init', '--quiet', '--', dest],
      // A config value, not an argument, so the URL can never be read as an option (as in the sandbox).
      ['-C', dest, 'config', 'remote.origin.url', url],
      ['-C', dest, 'config', 'remote.origin.fetch', '+refs/heads/*:refs/remotes/origin/*'],
    ],
    fetch: fetch(commit),
    fallback: fetch(ref || 'HEAD'),
  }
}

const SCRIPT_FINDINGS = new Set(['SCRIPT-ROOT-LIFECYCLE', 'SCRIPT-ROOT-DANGEROUS', 'DEP-INSTALL-SCRIPT', 'DEP-INSTALL-SCRIPT-DANGEROUS', 'DEP-INSTALL-SCRIPT-KNOWN'])
// Files that make a package manager run repo code or talk to other servers, whatever flags you pass.
const STEERING_FILES = ['.npmrc', '.yarnrc', '.yarnrc.yml', '.pnpmfile.cjs', '.pnpmfile.mjs', 'bunfig.toml', '.yarn']

/**
 * .NET (1.1.0): what to tell someone who just cloned a .NET project. MSBuild runs the project's own build
 * hooks and every NuGet package's, on restore, on build, and when an IDE opens the project, so
 * git-bouncer never restores or builds .NET projects itself.
 * @returns {string|null}
 */
export function dotnetHandoffNote(pm, findings = []) {
  // Whenever the .NET floor fired, not only when dotnet.js found a project (a global.json, a NuGet-pulling
  // script or a file-based app is enough; 1.1.0 release audit, L4).
  const floor = Array.isArray(findings) && findings.some(f => f?.id === DOTNET_FLOOR_ID)
  if (!floor && (!pm || (pm.kind !== 'dotnet' && pm.dotnet !== true))) return null
  return 'This is a .NET project. `dotnet restore`, `dotnet build`, and opening it in Visual Studio, Rider or VS Code\'s C# Dev Kit all run MSBuild, ' +
    'which runs the build steps in the project and in its NuGet packages (the scan listed any it found), and can run code in ways no static check fully sees. ' +
    'git-bouncer never calls a .NET build safe and does not restore or build it for you: build and open it only in a throwaway environment (a VM, container or Codespace with no credentials).'
}

/**
 * Cargo (issue #36): a build.rs or proc-macro crate runs on `cargo build`/`cargo check` and in rust-analyzer when
 * an IDE opens the folder. git-bouncer never builds it.
 * @returns {string|null}
 */
export function cargoHandoffNote(findings = []) {
  if (!Array.isArray(findings) || !findings.some(f => f?.id === CARGO_FLOOR_ID)) return null
  return 'This Rust project has a build script (build.rs) or a procedural-macro crate. `cargo build`, `cargo check` and rust-analyzer (which runs when an IDE such as VS Code or RustRover opens the folder) run that code, ' +
    'and the build scripts of its crates.io dependencies too, which git-bouncer does not analyse. Do not open the folder in an IDE on this machine, and do not build it here: use a throwaway environment (a VM, container or Codespace with no credentials).'
}

/** Submodules weren't fetched or checked: bringing them in brings in unchecked code (1.1.0 release audit, L5). */
export function submoduleHandoffNote(findings) {
  if (!Array.isArray(findings) || !findings.some(f => f?.id === 'GIT-SUBMODULES')) return null
  return 'This repo has git submodules, which were not fetched or checked. `git submodule update --init` (or `git clone --recurse-submodules`) would bring in code git-bouncer did not check: check each submodule\'s repository with git-bouncer first.'
}

/** The install command for npm, the one package manager the sandbox actually runs. Constant arguments only. */
export function installCommand(kind, { ignoreScripts }) {
  if (kind !== 'npm') return null
  return ['npm', ['ci', ...(ignoreScripts ? ['--ignore-scripts'] : [])]]
}

/** What we'd tell someone to run themselves when git-bouncer won't install for them. */
export function manualInstallHint(kind, { berry = false } = {}) {
  if (kind === 'yarn') {
    // Yarn 1 silently ignores Berry's flags, so the right command depends on the version. Berry also runs
    // the repo's own copy of Yarn from .yarn/releases, which is repo-controlled code.
    return berry
      ? 'yarn install --immutable --mode=skip-build   (note: this runs the Yarn release committed in .yarn/releases; review it first)'
      : 'yarn install --frozen-lockfile --ignore-scripts'
  }
  return { npm: 'npm ci --ignore-scripts', pnpm: 'pnpm install --frozen-lockfile --ignore-scripts', bun: 'bun install --frozen-lockfile --ignore-scripts' }[kind] || null
}

/**
 * Environment for the install: the same allowlist as host git, plus what Node version managers need and
 * your own npm settings (npm_config_*, which npm would also read from your ~/.npmrc). Anything named like a
 * token or password is removed even then.
 */
export function installEnv(env = process.env, { cwd = process.cwd() } = {}) {
  return pickEnv(env, k => NODE_EXTRA_ENV.has(k.toUpperCase()) || (/^npm_config_/i.test(k) && !/^npm_config__/i.test(k)), { cwd })
}

/**
 * Where npm's own entry point would be, next to the node running git-bouncer: Windows installs put it at
 * <node dir>\\node_modules\\npm, everything else at <node dir>/../lib/node_modules/npm.
 */
export function bundledNpmCli(execPath = process.execPath, platform = process.platform) {
  if (platform === 'win32') return path.win32.join(path.win32.dirname(execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js')
  return path.posix.join(path.posix.dirname(execPath), '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js')
}

/**
 * How to start npm: always as `node npm-cli.js`, with the node running git-bouncer. Never a shell (the
 * Windows npm is a .cmd shim that would need cmd.exe), never a version-manager shim (Volta, asdf and mise
 * pick the version from files in the repo), and never `#!/usr/bin/env node`, which looks node up on PATH
 * from inside the repo. The npm on PATH is used when it is a plain npm-cli.js, else the one installed
 * with this node. Neither found: the user gets the command to run themselves.
 * @returns {Promise<{cmd: string, args: string[]}|null>}
 */
async function npmCommand() {
  const candidates = []
  const bin = process.platform === 'win32' ? null : await which('npm')
  const real = bin ? await realpath(bin).catch(() => null) : null
  if (real && path.basename(real) === 'npm-cli.js') candidates.push(real)
  candidates.push(bundledNpmCli())
  for (const cli of candidates) if ((await lstat(cli).catch(() => null))?.isFile()) return { cmd: process.execPath, args: [cli] }
  return null
}

/**
 * @param {{target: object, report: object, findings: object[], dir: string, install: boolean,
 *          runtime: object, session: object, prompter: object, out: object, cwd?: string,
 *          onCreated?: (dest: string|null) => void}} p
 * @returns {Promise<{dest: string, installed: boolean, ignoreScripts: boolean|null, manual: string|null}>}
 */
export async function handoff({ target, report, findings, dir, install, runtime, session, prompter, out, cwd = process.cwd(), onCreated = () => {} }) {
  // The folder name was validated by the CLI; validate it again here, where it becomes a path, so this
  // function is safe whoever calls it. Plain relative names only, inside the current folder.
  let safeDir
  try { safeDir = validateDir(dir) } catch { throw new HandoffError('that destination folder name is not allowed') }
  const dest = path.resolve(cwd, safeDir)
  const rel = path.relative(cwd, dest)
  if (rel.startsWith('..') || path.isAbsolute(rel)) throw new HandoffError('the destination must be inside the current folder')
  if (await lstat(dest).catch(() => null)) throw new HandoffError(`"${dir}" already exists. Choose a new folder name; git-bouncer never writes into an existing folder.`)

  // Resolve the programs we'll run BEFORE the clone exists, from absolute PATH entries only.
  const gitBin = await which('git')
  if (!gitBin) throw new HandoffError('git is not installed')
  const git = (args, timeoutMs = 15 * 60_000) => run(gitBin, [...HOST_GIT, ...args], { cwd, env: hostGitEnv(process.env, { cwd: dest }), timeoutMs })

  const commit = report.target.commit
  const tree = report.target.tree
  if (!commit || !tree) throw new HandoffError('the report did not include the scanned commit and tree')

  let created = false
  try {
    out.step(`Fetching the scanned commit ${commit.slice(0, 12)} into ./${dir}`)
    const isSha = /^[0-9a-f]{40}$/.test(target.ref || '')
    const ref = target.ref && !isSha ? target.ref : null
    const steps = fetchSteps({ url: target.url, dest, commit, ref })
    created = true
    onCreated(dest)
    for (const args of steps.init) {
      const r = await git(args)
      if (r.code !== 0) throw new HandoffError(`could not create the repository: ${r.stderr.trim().split('\n').pop()}`)
    }
    let fetched = await git(steps.fetch)
    if (fetched.code !== 0 && !isSha) {
      // This server won't hand out a commit by its ID. Ask for the branch by name (still one commit), and
      // accept it only if it is still the commit that was scanned.
      fetched = await git(steps.fallback)
      if (fetched.code === 0) {
        const head = (await git(['-C', dest, 'rev-parse', '--verify', '--quiet', 'FETCH_HEAD^{commit}'])).stdout.trim()
        if (head !== commit) {
          throw new HandoffError(`the repository changed after the scan (now at ${head.slice(0, 12) || '?'}, scanned ${commit.slice(0, 12)}). Run git-bouncer again to check the new version.`)
        }
      }
    }
    if (fetched.code !== 0) throw new HandoffError(`could not fetch the scanned commit: ${fetched.stderr.trim().split('\n').pop()}`)
    if ((await git(['-C', dest, 'cat-file', '-e', `${commit}^{commit}`])).code !== 0) throw new HandoffError('the server did not send the scanned commit')

    // The default branch is checked out on a local branch of the same name that tracks it, as `git clone`
    // would. Anything asked for with --ref (a commit ID, a tag or a branch: git-bouncer can't tell a tag
    // from a branch without asking the server) gets a detached HEAD, so no tag turns into a local branch.
    const branch = target.ref ? null : branchName(report.target.defaultBranch)
    let co = branch ? await git(['-C', dest, 'checkout', '--quiet', '-b', branch, commit, '--']) : null
    const onBranch = co?.code === 0
    if (onBranch) {
      await git(['-C', dest, 'config', `branch.${branch}.remote`, 'origin'])
      await git(['-C', dest, 'config', `branch.${branch}.merge`, `refs/heads/${branch}`])
      // Where the remote's branch pointed when it was scanned, so `git status` compares against that.
      await git(['-C', dest, 'update-ref', `refs/remotes/origin/${branch}`, commit])
    } else co = await git(['-C', dest, 'checkout', '--quiet', '--detach', commit, '--'])
    if (co.code !== 0) throw new HandoffError(`checkout failed: ${co.stderr.trim().split('\n').pop()}`)
    const [nowCommit, nowTree] = (await git(['-C', dest, 'rev-parse', 'HEAD', 'HEAD^{tree}'])).stdout.trim().split('\n')
    if (nowCommit !== commit || nowTree !== tree) throw new HandoffError('the checked-out files do not match what was scanned')
    // Commit and tree IDs describe what git stored. What landed on disk can still differ on this
    // filesystem: on macOS and Windows, two paths that fold to the same name (".VSCode" and ".vscode",
    // or Unicode look-alikes) overwrite each other. git status catches any such difference.
    const st = await git(['-C', dest, 'status', '--porcelain', '--untracked-files=no', '--ignore-submodules'])
    if (st.code !== 0 || st.stdout.trim() !== '') {
      throw new HandoffError('on this filesystem the checked-out files differ from what was scanned (usually two paths that only differ by case or by look-alike characters). Nothing was kept.')
    }
    const links = (await git(['-C', dest, 'ls-files', '-s'])).stdout.split('\n').filter(l => l.startsWith('120000 ')).length
    out.note(`verified: commit ${commit.slice(0, 12)} and tree ${tree.slice(0, 12)} match the scan, and the files on disk match the commit (written with filters, hooks, LFS and symlinks off)`)
    out.note(onBranch
      ? `This is a one-commit copy of exactly what was scanned, on branch ${branch} (tracking origin/${branch}). Its history and anything newer were not downloaded: \`git pull\` or \`git fetch --unshallow\` would bring in commits git-bouncer has not checked, so run git-bouncer again before you do.`
      : `This is a one-commit copy of exactly what was scanned${target.ref ? ` (${target.ref}, as a detached HEAD)` : ' (detached HEAD)'}. Its history and anything newer were not downloaded: \`git fetch --unshallow origin\` would bring in commits git-bouncer has not checked, so run git-bouncer again before you do.`)
    if (links) out.note(`${links} symlink(s) were written as plain text files holding their targets. After reviewing them, restore real links with: cd ${dir} && git config core.symlinks true && git checkout -- .`)
    created = false // from here on, the folder is the user's
    onCreated(null)

    // Dependencies: only npm, only when the sandbox installed the same tree, and only when nothing in the
    // repo could steer the package manager. Everything else gets clear instructions instead.
    const pm = report.packageManager
    const dotnet = dotnetHandoffNote(pm, findings)
    if (dotnet) out.note(dotnet)
    const cargo = cargoHandoffNote(findings)
    if (cargo) out.note(cargo)
    const sub = submoduleHandoffNote(findings)
    if (sub) out.note(sub)
    if (pm && pm.kind === 'dotnet') return { dest, installed: false, ignoreScripts: null, manual: null }
    if (!install || !pm || pm.kind === 'none') return { dest, installed: false, ignoreScripts: null, manual: null }
    const present = new Set((await readdir(dest)).map(n => n.toLowerCase()))
    const steering = STEERING_FILES.filter(f => present.has(f))
    const reason =
      links ? 'the repo contains symlinks, and npm would follow them once they are restored' :
      pm.kind !== 'npm' ? `${pm.kind} projects aren't installed automatically (the sandbox only exercises npm)` :
      !pm.installed ? 'the sandbox could not install this project, so its install was never checked' :
      steering.length ? `the repo ships ${steering.join(', ')}, which can change what the package manager runs` :
      pm.generatedLockfile ? null : await (async () => {
        const text = await readRepoLockfile(dest)
        if (text === undefined) return 'its lockfile is not a plain file, or is too large to check'
        if (text === null) return 'the repo has no lockfile here'
        return lockfileNotRegistryOnly(text)
      })()
    if (reason) {
      const hint = manualInstallHint(pm.kind, { berry: present.has('.yarnrc.yml') })
      out.note(`Dependencies were not installed: ${reason}. Review it, then run: cd ${dir} && ${hint}`)
      return { dest, installed: false, ignoreScripts: null, manual: hint }
    }
    if (pm.generatedLockfile) {
      const text = await runtime.readFile(session, 'package-lock.json')
      if (!text) {
        // Cloud sandboxes are gone when the build ends, so the verified lockfile can't come back.
        out.note(`Dependencies were not installed: the repo has no lockfile, and the one verified in the sandbox can't be copied back from ${runtime.name}. Review it, then run: cd ${dir} && npm install --ignore-scripts`)
        return { dest, installed: false, ignoreScripts: null, manual: 'npm install --ignore-scripts' }
      }
      await writeFile(path.join(dest, 'package-lock.json'), validateGeneratedLockfile(text), { flag: 'wx' })
      out.note('the repo had no lockfile; copied in the one generated and checked in the sandbox, so you get the exact same packages')
    }

    // git-bouncer never runs install scripts for you. The scan can't see everything npm would run
    // (old lockfiles, file: and git dependencies, packages in subfolders), so "no scripts found" is not
    // proof there are none. Scripts are always skipped; running them is a separate, deliberate step.
    const ignoreScripts = true
    const scriptFindings = findings.filter(f => SCRIPT_FINDINGS.has(f.id))
    const npm = await npmCommand()
    if (!npm) {
      out.note(`npm is not installed; the code is cloned. Install dependencies with: cd ${dir} && npm ci --ignore-scripts`)
      return { dest, installed: false, ignoreScripts, manual: 'npm ci --ignore-scripts' }
    }
    const [, args] = installCommand('npm', { ignoreScripts })
    out.step(`Installing dependencies: npm ${args.join(' ')}`)
    // npm runs with the same allowlisted environment, and any git it starts gets the same hardening.
    const [cmd, cmdArgs, extraEnv] = [npm.cmd, [...npm.args, ...args], GIT_FIXED_ENV]
    const r = await run(cmd, cmdArgs, { cwd: dest, env: { ...installEnv(process.env, { cwd: dest }), ...extraEnv }, inherit: true, timeoutMs: 60 * 60_000 })
    if (r.code !== 0) {
      out.note(`npm exited with code ${r.code}; the code is cloned, dependencies may be incomplete.`)
      return { dest, installed: false, ignoreScripts, manual: null }
    }
    out.note(`Install scripts were not run${scriptFindings.length ? ' (the scan listed some above)' : ''}. If the project needs them, read them first, then run: cd ${dir} && npm rebuild`)
    return { dest, installed: true, ignoreScripts, manual: null }
  } catch (e) {
    if (created) await rm(dest, { recursive: true, force: true }) // only ever a folder we created in this run
    onCreated(null)
    throw e
  }
}
