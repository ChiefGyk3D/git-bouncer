import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { killWindowsTree, run, safeSystemRoot, trustedPathDirs, which } from '../src/proc.js'

const procModule = pathToFileURL(path.join(import.meta.dirname, '..', 'src', 'proc.js')).href

test('trustedPathDirs drops relative entries, node_modules folders and folders inside the current one', () => {
  const env = { PATH: ['', '.', 'bin', './node_modules/.bin', '/srv/proj/node_modules/.bin', '/srv/proj/bin', '/srv/proj', '/srv/other/node_modules/.bin', '/srv/projX/bin', '/opt/tools/bin', '/usr/bin'].join(':') }
  assert.deepEqual(trustedPathDirs(env, { cwd: '/srv/proj', home: '/srv/me', platform: 'linux' }), ['/srv/projX/bin', '/opt/tools/bin', '/usr/bin'])
  // Case-insensitive filesystems: /SRV/PROJ/bin is inside /srv/proj on macOS.
  assert.deepEqual(trustedPathDirs({ PATH: '/SRV/PROJ/bin:/usr/bin' }, { cwd: '/srv/proj', home: '/srv/me', platform: 'darwin' }), ['/usr/bin'])
})

test('trustedPathDirs: from your home folder (or above it), your own tool folders still count', () => {
  const env = { PATH: '/srv/me/.local/bin:/srv/me/.nvm/versions/node/v24/bin:/srv/me/proj/node_modules/.bin:/usr/bin' }
  const want = ['/srv/me/.local/bin', '/srv/me/.nvm/versions/node/v24/bin', '/usr/bin']
  assert.deepEqual(trustedPathDirs(env, { cwd: '/srv/me', home: '/srv/me', platform: 'linux' }), want)
  assert.deepEqual(trustedPathDirs(env, { cwd: '/', home: '/srv/me', platform: 'linux' }), want)
  // ...but not from inside a project folder.
  assert.deepEqual(trustedPathDirs({ PATH: '/srv/me/proj/.venv/bin:/usr/bin' }, { cwd: '/srv/me/proj', home: '/srv/me', platform: 'linux' }), ['/usr/bin'])
})

test('trustedPathDirs on Windows: only drive paths and network paths, never "\\Tools" or "C:Tools"', () => {
  const PATH = [
    'C:\\Tools', 'c:/Tools2', '"C:\\Program Files\\Git\\cmd"', '\\\\server\\share\\bin',
    '\\Tools', '/Tools', 'C:Tools', '.', '', 'bin',
    'D:\\proj\\bin', 'd:\\PROJ\\scripts', 'C:\\x\\node_modules\\.bin', 'C:\\x\\Node_Modules\\.bin',
  ].join(';')
  assert.deepEqual(trustedPathDirs({ PATH }, { cwd: 'D:\\proj', home: 'C:\\me', platform: 'win32' }), [
    'C:\\Tools', 'c:/Tools2', 'C:\\Program Files\\Git\\cmd', '\\\\server\\share\\bin',
  ])
  assert.deepEqual(trustedPathDirs({ Path: 'C:\\Tools' }, { cwd: 'D:\\proj', home: 'C:\\me', platform: 'win32' }), ['C:\\Tools'])
})

test('which() ignores a program planted in the project, even through an absolute PATH entry (npx, npm run, direnv)', t => {
  const root = mkdtempSync(path.join(tmpdir(), 'bouncer-which-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const win = process.platform === 'win32'
  const plant = dir => {
    mkdirSync(dir, { recursive: true })
    const file = path.join(dir, win ? 'brew.exe' : 'brew')
    writeFileSync(file, '')
    chmodSync(file, 0o755)
    return file
  }
  const project = path.join(root, 'take-home')
  plant(path.join(project, 'node_modules', '.bin'))
  plant(path.join(project, 'bin'))
  const trusted = plant(path.join(root, 'tools'))
  const PATH = [path.join(project, 'node_modules', '.bin'), path.join(project, 'bin'), path.join(root, 'tools')].join(path.delimiter)

  // Run from inside the project, the way `npx bouncer ...` would.
  const lookup = `import { which } from ${JSON.stringify(procModule)}
console.log(await which('brew', { PATH: process.env.LOOKUP_PATH, PATHEXT: '.EXE' }))`
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', lookup], { cwd: project, encoding: 'utf8', env: { ...process.env, LOOKUP_PATH: PATH } })
  assert.equal(child.status, 0, child.stderr)
  const found = child.stdout.trim()
  assert.equal(win ? found.toLowerCase() : found, win ? trusted.toLowerCase() : trusted)
  assert.ok(!found.includes('take-home'))
})

test('which() can be limited to the extensions a program can be started from without a shell', async t => {
  if (process.platform !== 'win32') return t.skip('Windows only')
  const dir = mkdtempSync(path.join(tmpdir(), 'bouncer-ext-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(path.join(dir, 'tool.cmd'), '@echo off\n')
  assert.ok(await which('tool', { PATH: dir, PATHEXT: '.CMD' }))
  assert.equal(await which('tool', { PATH: dir, PATHEXT: '.CMD' }, { exts: ['.EXE', '.COM'] }), null)
})

test('run() reports the signal that stopped a program, instead of a bare -1', async t => {
  if (process.platform === 'win32') return t.skip('Windows has no POSIX signals')
  const r = await run(process.execPath, ['-e', 'process.kill(process.pid, "SIGTERM"); setTimeout(() => {}, 5000)'])
  assert.equal(r.code, -1)
  assert.equal(r.signal, 'SIGTERM')
  const ok = await run(process.execPath, ['-e', 'process.exit(3)'])
  assert.deepEqual([ok.code, ok.signal], [3, null])
})

test('run() timeout kills a descendant that holds the pipes, and returns within the bound (#38)', { skip: process.platform === 'win32' && 'POSIX process groups; Windows uses taskkill /T' }, async t => {
  const root = mkdtempSync(path.join(tmpdir(), 'bouncer-run-tree-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const pidFile = path.join(root, 'descendant.pid')
  // The descendant inherits stdout/stderr (the pipes run() reads), so 'close' can't fire while it lives.
  const descendant = `setInterval(() => {}, 1000)`
  const top = `
    const { spawn } = require('node:child_process')
    const { writeFileSync } = require('node:fs')
    const d = spawn(process.execPath, ['-e', ${JSON.stringify(descendant)}], { stdio: 'inherit' })
    writeFileSync(${JSON.stringify(pidFile)}, String(d.pid))
    setInterval(() => {}, 1000)`
  const script = path.join(root, 'top.js')
  writeFileSync(script, top)
  const started = Date.now()
  const r = await run(process.execPath, [script], { timeoutMs: 1500 })
  const elapsed = Date.now() - started
  const pid = Number(readFileSync(pidFile, 'utf8'))
  t.after(() => { try { process.kill(pid, 'SIGKILL') } catch { /* already gone */ } })
  assert.equal(r.timedOut, true)
  assert.ok(elapsed < 5000, `run() took ${elapsed} ms for a 1500 ms timeout`)
  // Give the kernel a moment to reap, then the descendant must be gone.
  await new Promise(res => setTimeout(res, 300))
  assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' }, 'descendant is still alive')
})

test('killWindowsTree starts taskkill by absolute System32 path with an args array, and falls back to child.kill', () => {
  const calls = []
  const handlers = {}
  const stub = (file, args, options) => { calls.push({ file, args, options }); return { on: (ev, fn) => { handlers[ev] = fn } } }
  const killed = []
  const child = { pid: 4242, kill: sig => killed.push(sig) }
  killWindowsTree(child, { spawnFn: stub, env: { SystemRoot: 'D:\\WinRoot' } })
  assert.equal(calls.length, 1)
  assert.equal(calls[0].file, 'D:\\WinRoot\\System32\\taskkill.exe')
  assert.deepEqual(calls[0].args, ['/T', '/F', '/PID', '4242'])
  assert.equal(calls[0].options.cwd, 'D:\\WinRoot\\System32')
  assert.equal(calls[0].options.shell, false)
  handlers.error(new Error('boom'))
  assert.deepEqual(killed, ['SIGKILL'])
  // No SystemRoot: default folder, still absolute.
  calls.length = 0
  killWindowsTree(child, { spawnFn: stub, env: {} })
  assert.equal(calls[0].file, 'C:\\Windows\\System32\\taskkill.exe')
  // A synchronous spawn failure also falls back.
  killed.length = 0
  killWindowsTree(child, { spawnFn: () => { throw new Error('x') }, env: {} })
  assert.deepEqual(killed, ['SIGKILL'])
})

test('killWindowsTree ignores a hostile SystemRoot and uses C:\\Windows', () => {
  for (const bad of ['Windows', '.\\evil', '..\\evil', 'C:evil', '\\\\server\\share\\Windows', '//server/share', 'C:\\Windows\\..\\evil', 'C:\\..\\evil', 'C:\\.\\x', 'C:/Windows', '', '   ', 'C:\\Win|dows']) {
    assert.equal(safeSystemRoot(bad), 'C:\\Windows', `SystemRoot ${JSON.stringify(bad)}`)
    const calls = []
    killWindowsTree({ pid: 1, kill() {} }, { spawnFn: (file, args, o) => { calls.push({ file, cwd: o.cwd }); return { on() {} } }, env: { SystemRoot: bad } })
    assert.equal(calls[0].file, 'C:\\Windows\\System32\\taskkill.exe', `SystemRoot ${JSON.stringify(bad)}`)
    assert.equal(calls[0].cwd, 'C:\\Windows\\System32')
  }
  assert.equal(safeSystemRoot(undefined), 'C:\\Windows')
  assert.equal(safeSystemRoot('D:\\WinRoot'), 'D:\\WinRoot')
  assert.equal(safeSystemRoot('C:\\WINDOWS'), 'C:\\WINDOWS')
})

test('run() timeout still returns on time when a descendant escapes into its own session (documented boundary)', { skip: process.platform === 'win32' && 'POSIX sessions' }, async t => {
  const root = mkdtempSync(path.join(tmpdir(), 'bouncer-run-escape-'))
  const pidFile = path.join(root, 'escaped.pid')
  const escaped = []
  t.after(() => {
    for (const p of escaped) { try { process.kill(p, 'SIGKILL') } catch { /* gone */ } }
    rmSync(root, { recursive: true, force: true })
  })
  // The descendant is detached (new session) but still holds the inherited pipes.
  const top = `
    const { spawn } = require('node:child_process')
    const { writeFileSync } = require('node:fs')
    const d = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 20000)'], { stdio: 'inherit', detached: true })
    writeFileSync(${JSON.stringify(pidFile)}, String(d.pid))
    setInterval(() => {}, 1000)`
  const script = path.join(root, 'top.js')
  writeFileSync(script, top)
  const started = Date.now()
  const r = await run(process.execPath, [script], { timeoutMs: 1500 })
  const elapsed = Date.now() - started
  escaped.push(Number(readFileSync(pidFile, 'utf8')))
  assert.equal(r.timedOut, true)
  assert.ok(elapsed < 5000, `run() took ${elapsed} ms for a 1500 ms timeout`)
  // Deliberately not asserting the escaped process dies: that is the documented boundary.
})
