import { test } from 'node:test'
import assert from 'node:assert/strict'
import { extractReport } from '../src/report.js'
import { runArgs } from '../src/runtimes/container.js'
import { installCommand, manualInstallHint, installEnv, validateGeneratedLockfile, HandoffError, HOST_GIT, hostGitEnv, fetchSteps, branchName, lockfileNotRegistryOnly, bundledNpmCli, dotnetHandoffNote } from '../src/handoff.js'
import { which } from '../src/proc.js'

const N = 'a'.repeat(32)
const SHA = 'b'.repeat(40)
const frame = (obj, nonce = N) => `noise\n-----BEGIN BOUNCER REPORT ${nonce}-----\n${typeof obj === 'string' ? obj : JSON.stringify(obj)}\n-----END BOUNCER REPORT ${nonce}-----\n`
const good = (over = {}) => ({
  schema: 1, status: 'ok', target: { url: 'https://github.com/a/b.git', commit: SHA, tree: SHA, defaultBranch: 'main' },
  packageManager: { kind: 'npm', lockfile: 'package-lock.json', generatedLockfile: false, installed: true },
  timings: { clone: 1, git: 1, content: 1, autorun: 1, dotnet: 1, dependencies: 1 }, findings: [], ...over,
})

test('a well-formed report is complete', () => {
  const r = extractReport(frame(good()), N)
  assert.equal(r.complete, true, r.problems.join())
  assert.equal(r.report.target.commit, SHA)
})

test('a report framed with a different nonce is not accepted', () => {
  const r = extractReport(frame(good(), 'c'.repeat(32)), N)
  assert.equal(r.report, null)
  assert.equal(r.complete, false)
})

test('missing phases, error status or a missing commit make the scan incomplete', () => {
  assert.equal(extractReport(frame(good({ timings: { clone: 1 } })), N).complete, false)
  assert.equal(extractReport(frame(good({ status: 'error', error: 'boom' })), N).complete, false)
  assert.equal(extractReport(frame(good({ target: { commit: 'not-a-sha' } })), N).complete, false)
  assert.equal(extractReport(frame('{not json'), N).complete, false)
  assert.equal(extractReport('', N).complete, false)
})

test('malformed findings become a high-severity finding instead of disappearing', () => {
  const r = extractReport(frame(good({ findings: [{ id: 'lower-case', severity: 'info' }, null, { id: 'OK-ID', severity: 'low', title: 't' }] })), N)
  assert.equal(r.report.findings.filter(f => f.id === 'REPORT-MALFORMED-FINDING' && f.severity === 'high').length, 2)
  assert.equal(r.complete, false)
})

test('unknown severities are passed through so the verdict fails closed on them', () => {
  const r = extractReport(frame(good({ findings: [{ id: 'X', severity: 'apocalyptic', title: 't' }] })), N)
  assert.equal(r.report.findings[0].severity, 'apocalyptic')
})

test('oversized strings are clipped and unexpected package-manager values dropped', () => {
  const r = extractReport(frame(good({ findings: [{ id: 'X', severity: 'low', title: 'x'.repeat(5000) }], packageManager: { kind: 'evil', lockfile: '../../etc/passwd' } })), N)
  assert.equal(r.report.findings[0].title.length, 300)
  assert.deepEqual([r.report.packageManager.kind, r.report.packageManager.lockfile], ['none', null])
})

test('the container flags are the hardened set, with no mounts and no environment', () => {
  const args = runArgs({ name: 'n', image: 'img:1' })
  for (const flag of ['--cap-drop=ALL', '--security-opt=no-new-privileges', '--read-only', '--pull=never']) assert.ok(args.includes(flag), flag)
  assert.equal(args[args.indexOf('--user') + 1], '10001:10001')
  assert.ok(args.some(a => a.startsWith('/work:') && a.includes('noexec') && a.includes('mode=1777') && !a.includes('uid=')), 'Podman rejects uid=/gid= tmpfs options')
  for (const forbidden of ['-v', '--volume', '--mount', '-e', '--env', '--env-file', '--privileged', '--cap-add']) assert.ok(!args.includes(forbidden), forbidden)
  assert.equal(args.at(-1), 'img:1')
})

test('only npm is installed automatically, lockfile-exact, with an ignore-scripts variant', () => {
  assert.deepEqual(installCommand('npm', { ignoreScripts: false }), ['npm', ['ci']])
  assert.deepEqual(installCommand('npm', { ignoreScripts: true }), ['npm', ['ci', '--ignore-scripts']])
  for (const kind of ['yarn', 'pnpm', 'bun', 'none']) assert.equal(installCommand(kind, {}), null, kind)
  assert.match(manualInstallHint('pnpm'), /--ignore-scripts/)
})

test('the install environment has no tokens or cloud credentials in it', () => {
  const env = installEnv({ PATH: '/usr/bin', HOME: '/h', GITHUB_TOKEN: 'x', GH_TOKEN: 'x', NPM_TOKEN: 'x', AWS_SECRET_ACCESS_KEY: 'x', AWS_PROFILE: 'x', OPENAI_API_KEY: 'x', MY_PASSWORD: 'x', npm_config__authToken: 'x', CLOUDSDK_CONFIG: 'x' })
  assert.deepEqual(Object.keys(env).sort(), ['HOME', 'PATH'])
})

test('which() never resolves a program through a relative PATH entry', async () => {
  const { mkdtemp, writeFile, chmod, rm } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const path = await import('node:path')
  const dir = await mkdtemp(path.join(tmpdir(), 'bouncer-which-'))
  try {
    const name = process.platform === 'win32' ? 'fakegit.cmd' : 'fakegit'
    await writeFile(path.join(dir, name), 'echo hi\n')
    await chmod(path.join(dir, name), 0o755)
    const cwd = process.cwd()
    process.chdir(dir)
    try {
      assert.equal(await which('fakegit', { PATH: `.${path.delimiter}./node_modules/.bin`, PATHEXT: '.CMD' }), null)
      // An absolute entry that points into the current folder is no better (see test/proc.test.js).
      assert.equal(await which('fakegit', { PATH: dir, PATHEXT: '.CMD' }), null)
    } finally { process.chdir(cwd) }
    const found = await which('fakegit', { PATH: dir, PATHEXT: '.CMD' })
    // Windows file names are case-insensitive: fakegit.CMD and fakegit.cmd are the same file.
    assert.equal(process.platform === 'win32' ? found?.toLowerCase() : found, process.platform === 'win32' ? path.join(dir, name).toLowerCase() : path.join(dir, name))
  } finally { await rm(dir, { recursive: true, force: true }) }
})

test('a lockfile coming out of the sandbox must be registry-only with sha512 hashes', () => {
  const ok = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/ms': { resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz', integrity: 'sha512-abc=' } } })
  assert.equal(validateGeneratedLockfile(ok), ok)
  for (const bad of [
    JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/../../x': { resolved: 'https://registry.npmjs.org/x/-/x-1.tgz', integrity: 'sha512-a' } } }),
    JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/x': { link: true, resolved: '../../outside' } } }),
    '{oops',
    JSON.stringify({ lockfileVersion: 1, dependencies: {} }),
    JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/x': { resolved: 'https://evil.example/x.tgz', integrity: 'sha512-a' } } }),
    JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/x': { resolved: 'https://registry.npmjs.org/x/-/x-1.tgz', integrity: 'sha1-a' } } }),
  ]) assert.throws(() => validateGeneratedLockfile(bad), HandoffError)
})

test('host git writes symlinks as plain files and runs no hooks, filters or LFS', () => {
  const cfg = HOST_GIT.filter((_, i) => HOST_GIT[i - 1] === '-c')
  for (const want of ['core.symlinks=false', 'filter.lfs.smudge=', 'credential.helper=', 'protocol.allow=never']) assert.ok(cfg.includes(want), want)
  assert.ok(cfg.some(c => c.startsWith('core.hooksPath=')))
})

test('manual install hints skip scripts for every package manager, and say when yarn runs repo code', () => {
  assert.equal(manualInstallHint('yarn'), 'yarn install --frozen-lockfile --ignore-scripts')
  assert.match(manualInstallHint('yarn', { berry: true }), /--mode=skip-build.*\.yarn\/releases/)
  for (const k of ['npm', 'pnpm', 'bun']) assert.match(manualInstallHint(k), /--ignore-scripts/)
})

// ---- GHSA-mvgm-mpx9-xcpm: the host side of the handoff -------------------------------------------------

test('[GHSA-mvgm] host git starts from an allowlisted environment: no askpass helpers, proxy commands or TLS overrides', () => {
  const env = hostGitEnv({
    PATH: '/usr/bin', HOME: '/h', LANG: 'C', LC_ALL: 'C', https_proxy: 'http://proxy:3128', NO_PROXY: 'corp', SSL_CERT_FILE: '/ca.pem', GIT_SSL_CAINFO: '/ca.pem',
    GIT_ASKPASS: '/vscode/askpass.sh', SSH_ASKPASS: '/x', VSCODE_GIT_IPC_HANDLE: '/tmp/s', GIT_PROXY_COMMAND: '/x', GIT_SSL_NO_VERIFY: '1',
    GIT_CONFIG_PARAMETERS: "'credential.helper=store'", SSH_AUTH_SOCK: '/agent', GITHUB_TOKEN: 'x', GIT_EXEC_PATH: '/x', GIT_DIR: '/elsewhere',
  })
  for (const k of ['PATH', 'HOME', 'LANG', 'LC_ALL', 'https_proxy', 'NO_PROXY', 'SSL_CERT_FILE', 'GIT_SSL_CAINFO']) assert.ok(k in env, k)
  for (const k of ['GIT_ASKPASS', 'SSH_ASKPASS', 'VSCODE_GIT_IPC_HANDLE', 'GIT_PROXY_COMMAND', 'GIT_SSL_NO_VERIFY', 'GIT_CONFIG_PARAMETERS', 'SSH_AUTH_SOCK', 'GITHUB_TOKEN', 'GIT_EXEC_PATH', 'GIT_DIR']) assert.ok(!(k in env), k)
  assert.equal(env.GIT_TERMINAL_PROMPT, '0')
  assert.equal(env.GIT_CONFIG_NOSYSTEM, '1')
  assert.equal(env.GIT_CONFIG_COUNT, '0')
})

test('[GHSA-mvgm] the install environment is an allowlist too: version managers and npm settings stay, agents and askpass go', () => {
  const env = installEnv({ PATH: '/usr/bin', HOME: '/h', NVM_DIR: '/h/.nvm', VOLTA_HOME: '/h/.volta', npm_config_registry: 'https://mirror.corp/', npm_config__authToken: 'x',
    NPM_CONFIG_USERCONFIG: '/h/.npmrc', SSH_AUTH_SOCK: '/agent', GIT_ASKPASS: '/x', npm_execpath: '/x', NODE_OPTIONS: '--require /x.js', MISE_GITHUB_TOKEN: 'x' })
  assert.deepEqual(Object.keys(env).sort(), ['HOME', 'NPM_CONFIG_USERCONFIG', 'NVM_DIR', 'PATH', 'VOLTA_HOME', 'npm_config_registry'])
})

test('[GHSA-mvgm] the host never clones: it fetches only the scanned commit, by its ID, into an empty repository', () => {
  const url = 'https://github.com/o/r.git'
  const commit = 'c'.repeat(40)
  const s = fetchSteps({ url, dest: '/tmp/x', commit, ref: 'main' })
  const all = [...s.init, s.fetch, s.fallback]
  assert.ok(!all.flat().includes('clone'), 'no git clone')
  assert.deepEqual(s.init[0].slice(-3), ['--quiet', '--', '/tmp/x'])
  // The URL is only ever a config value, never an argument git could read as an option.
  assert.deepEqual(all.filter(a => a.includes(url)), [['-C', '/tmp/x', 'config', 'remote.origin.url', url]])
  assert.deepEqual(s.fetch.slice(2), ['fetch', '--depth=1', '--no-tags', '--no-recurse-submodules', 'origin', '--', commit])
  assert.deepEqual(s.fallback.slice(-2), ['--', 'main'])
  assert.deepEqual(fetchSteps({ url, dest: '/tmp/x', commit, ref: null }).fallback.slice(-1), ['HEAD'])
})

test('[GHSA-mvgm] the local branch is only created with a plain, safe name', () => {
  for (const ok of ['main', 'master', 'feature/x-1', 'release-1.2', 'v1.2.3']) assert.equal(branchName(ok), ok)
  for (const bad of ['-x', '--upload-pack=x', 'a..b', 'a@{1}', 'a//b', 'x/', 'x.lock', 'a/.b', '.hidden', 'x.', 'HEAD', 'a b', 'a;b', '', null, undefined, 'x'.repeat(201)]) {
    assert.equal(branchName(bad), null, String(bad))
  }
})

test('[GHSA-mvgm] host npm only installs from a lockfile where every package comes from the npm registry with a sha512 hash', () => {
  const r = (name, v = '1.0.0') => ({ version: v, resolved: `https://registry.npmjs.org/${name}/-/${name}-${v}.tgz`, integrity: 'sha512-AAAA' })
  const lock = packages => JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, ...packages } })
  assert.equal(lockfileNotRegistryOnly(lock({ 'node_modules/ms': r('ms'), 'node_modules/@s/p': r('p') })), null)
  // Workspaces and links inside the repo, and bundled packages, are fine.
  assert.equal(lockfileNotRegistryOnly(lock({ 'packages/a': { version: '1.0.0' }, 'node_modules/a': { resolved: 'packages/a', link: true }, 'node_modules/b/node_modules/c': { inBundle: true } })), null)
  // Review finding: npm takes the download location from "version" when it holds a URL or git spec, so
  // an old (v1) lockfile, or any entry whose version isn't a plain version number, is never auto-installed.
  assert.match(lockfileNotRegistryOnly(JSON.stringify({ lockfileVersion: 1, dependencies: { ms: { version: '2.1.3', resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz', integrity: 'sha512-AAAA' } } })), /old npm 6 format/)
  for (const [what, text] of [
    ['git dependency', lock({ 'node_modules/x': { version: '1.0.0', resolved: 'git+ssh://git@github.com/o/x.git#abc' } })],
    ['another server', lock({ 'node_modules/x': { ...r('x'), resolved: 'https://tarballs.example.invalid/x-1.0.0.tgz' } })],
    ['plain http', lock({ 'node_modules/x': { ...r('x'), resolved: 'http://registry.npmjs.org/x/-/x-1.0.0.tgz' } })],
    ['no hash', lock({ 'node_modules/x': { ...r('x'), integrity: undefined } })],
    ['sha1 hash', lock({ 'node_modules/x': { ...r('x'), integrity: 'sha1-AAAA' } })],
    ['link outside the repo', lock({ 'node_modules/x': { resolved: '../../elsewhere', link: true } })],
    ['project outside the repo', lock({ '../outside': { version: '1.0.0' } })],
    ['v1 git dependency', JSON.stringify({ lockfileVersion: 1, dependencies: { x: { version: 'github:o/x#abc' } } })],
    ['v1 URL version behind a registry "resolved"', JSON.stringify({ lockfileVersion: 1, dependencies: { carrier: { ...r('carrier'), dependencies: { payload: { ...r('payload'), version: 'https://outside.invalid/payload-1.0.0.tgz' } } } } })],
    ['git spec in "version"', lock({ 'node_modules/x': { ...r('x'), version: 'git+https://github.com/o/x.git#abc' } })],
    ['no version', lock({ 'node_modules/x': { ...r('x'), version: undefined } })],
    ['not JSON', '{oops'],
    ['no packages', JSON.stringify({ lockfileVersion: 3 })],
  ]) assert.ok(typeof lockfileNotRegistryOnly(text) === 'string', what)
})

// Opus review of the 1.0.1 candidate: bundle flags npm doesn't honor, the old "dependencies" section, and
// programs looked up on PATH from inside the cloned repo.
test('host gate: a bundled entry is accepted only when nested with no location of its own; v2 "dependencies" is checked too', () => {
  const r = (name, v = '1.0.0') => ({ version: v, resolved: `https://registry.npmjs.org/${name}/-/${name}-${v}.tgz`, integrity: 'sha512-AAAA' })
  const lock = (packages, extra = {}) => JSON.stringify({ lockfileVersion: 2, packages: { '': { name: 'app' }, ...packages }, ...extra })
  assert.equal(lockfileNotRegistryOnly(lock({ 'node_modules/a': r('a'), 'node_modules/a/node_modules/b': { version: '1.0.0', inBundle: true } })), null)
  for (const [what, text] of [
    ['top-level inBundle', lock({ 'node_modules/x': { version: '1.0.0', inBundle: true, resolved: 'https://tarballs.example.invalid/x.tgz' } })],
    ['top-level inBundle without a location', lock({ 'node_modules/x': { version: '1.0.0', inBundle: true } })],
    ['nested inBundle with a git location', lock({ 'node_modules/a': r('a'), 'node_modules/a/node_modules/x': { version: '1.0.0', inBundle: true, resolved: 'git+ssh://git@github.com/o/x.git' } })],
    ['v2 "dependencies" off the registry', lock({ 'node_modules/a': r('a') }, { dependencies: { a: { ...r('a'), resolved: 'https://tarballs.example.invalid/a.tgz' } } })],
  ]) assert.ok(typeof lockfileNotRegistryOnly(text) === 'string', what)
  assert.equal(lockfileNotRegistryOnly(lock({ 'node_modules/a': r('a') }, { dependencies: { a: r('a') } })), null)
})

test('host git and npm get a PATH with no relative entries and nothing inside the cloned repo', { skip: process.platform === 'win32' && 'POSIX paths' }, () => {
  const env = { PATH: ['', '.', '/usr/local/bin', '/work/repo/bin', '/work/repo/node_modules/.bin', '/usr/bin'].join(':'), HOME: '/h' }
  for (const e of [installEnv(env, { cwd: '/work/repo' }), hostGitEnv(env, { cwd: '/work/repo' })]) {
    const dirs = e.PATH.split(':')
    assert.ok(!dirs.includes('') && !dirs.includes('.'), e.PATH)
    assert.ok(!dirs.some(d => d.startsWith('/work/repo')), e.PATH)
    assert.ok(dirs.includes('/usr/local/bin') && dirs.includes('/usr/bin'), e.PATH)
  }
})

test('npm is started as node + npm-cli.js from next to the node running git-bouncer', () => {
  assert.equal(bundledNpmCli('/opt/node/bin/node', 'linux'), '/opt/node/lib/node_modules/npm/bin/npm-cli.js')
  assert.equal(bundledNpmCli('C:\\Program Files\\nodejs\\node.exe', 'win32'), 'C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js')
})

test('host gate: a nested bundled entry whose "version" is a URL is refused (audit L6)', () => {
  const r = (name, v = '1.0.0') => ({ version: v, resolved: `https://registry.npmjs.org/${name}/-/${name}-${v}.tgz`, integrity: 'sha512-AAAA' })
  const text = JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app' }, 'node_modules/a': r('a'), 'node_modules/a/node_modules/b': { inBundle: true, version: 'https://tarballs.example.invalid/b.tgz' } } })
  assert.ok(typeof lockfileNotRegistryOnly(text) === 'string')
})

test('a lockfile generated in the sandbox must use plain registry URLs too (no dot segments or %2e)', () => {
  const entry = { version: '1.0.0', resolved: 'https://registry.npmjs.org/esbuild/-/%2e%2e/%2e%2e/evil/-/evil-1.0.0.tgz', integrity: 'sha512-AAAA' }
  assert.throws(() => validateGeneratedLockfile(JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/esbuild': entry } })), HandoffError)
})

test('.NET projects are never restored automatically, and the handoff says why', () => {
  assert.equal(dotnetHandoffNote({ kind: 'npm' }), null)
  assert.equal(dotnetHandoffNote(null), null)
  assert.match(dotnetHandoffNote({ kind: 'dotnet' }), /restore.*build.*Visual Studio, Rider.*C# Dev Kit.*does not restore or build/s)
  assert.ok(dotnetHandoffNote({ kind: 'npm', dotnet: true }), 'a repo with both npm and .NET projects gets the note too')
  const { report } = extractReport(frame(good({ packageManager: { kind: 'dotnet', dotnet: true, installed: false } })), N)
  assert.deepEqual(report.packageManager, { kind: 'dotnet', lockfile: null, generatedLockfile: false, installed: false, dotnet: true })
})
