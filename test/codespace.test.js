import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { shQuote, scanCommand, setupScript, createArgs, createCodespaceRuntime, OSV, DEVCONTAINER, scannerCopyScript } from '../src/runtimes/codespace.js'

test('shQuote makes any value a single inert shell word', () => {
  assert.equal(shQuote("it's"), "'it'\\''s'")
  if (process.platform !== 'win32') {
    for (const v of ['$(touch /tmp/x)', '`id`', 'a b', "'; rm -rf ~; '", '\\n', '$HOME']) {
      assert.equal(execFileSync('sh', ['-c', `printf %s ${shQuote(v)}`], { encoding: 'utf8' }), v)
    }
  }
})

test('the scan command starts from an empty environment and quotes every input', () => {
  const cmd = scanCommand({ url: 'https://github.com/a/b.git', ref: 'v1.0.0' })
  assert.ok(cmd.includes('--nonce-stdin') && !/[0-9a-f]{32}/.test(cmd), 'the nonce must not be on the command line')
  assert.ok(cmd.startsWith('env -i '), 'starts from an empty environment')
  assert.ok(cmd.includes("--url 'https://github.com/a/b.git'"))
  assert.ok(cmd.includes("--ref 'v1.0.0'"))
  assert.ok(cmd.includes('--osv-config "$HOME/bouncer/osv-scanner.toml"'))
})

test('the Codespace is created from git-bouncer itself with the pinned sandbox devcontainer', () => {
  const args = createArgs()
  assert.equal(args[args.indexOf('--repo') + 1], 'ylove/git-bouncer')
  assert.equal(args[args.indexOf('--devcontainer-path') + 1], DEVCONTAINER)
  assert.ok(args.includes('--retention-period') && args.includes('--idle-timeout'))
})

test('the sandbox devcontainer has a pinned image and no lifecycle commands', async () => {
  const text = await readFile(new URL(`../${DEVCONTAINER}`, import.meta.url), 'utf8')
  const conf = JSON.parse(text.replace(/^\s*\/\/.*$/gm, ''))
  assert.match(conf.image, /@sha256:[0-9a-f]{64}$/)
  // One feature only: the devcontainers SSH server (gh codespace ssh needs it), pinned by digest.
  assert.deepEqual(Object.keys(conf.features ?? {}).map(k => k.replace(/@sha256:[0-9a-f]{64}$/, '@sha256')), ['ghcr.io/devcontainers/features/sshd@sha256'])
  for (const k of ['initializeCommand', 'onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand', 'mounts', 'runArgs']) {
    assert.equal(conf[k], undefined, k)
  }
})

test('osv-scanner pins match the Dockerfile', async () => {
  const df = await readFile(new URL('../sandbox/Dockerfile', import.meta.url), 'utf8')
  assert.ok(df.includes(`OSV_VERSION=${OSV.version}`))
  assert.ok(df.includes(`OSV_SHA256_amd64=${OSV.sha256.amd64}`))
  assert.ok(df.includes(`OSV_SHA256_arm64=${OSV.sha256.arm64}`))
  assert.ok(setupScript().includes(OSV.sha256.amd64) && setupScript().includes('sha256sum -c'))
})

test('available() explains exactly what is missing', async () => {
  const fake = responses => async (cmd, args) => responses[args.slice(0, 2).join(' ')] ?? { code: 0, stdout: '', stderr: '' }
  const noScope = createCodespaceRuntime({ exec: fake({ 'api user/codespaces?per_page=1': { code: 1, stdout: '', stderr: 'This API operation needs the "codespace" scope.' } }) })
  assert.match((await noScope.available()).reason, /gh auth refresh -h github\.com -s codespace/)
  const notInstalled = createCodespaceRuntime({ exec: async () => ({ code: -1, stdout: '', stderr: '', error: Object.assign(new Error('x'), { code: 'ENOENT' }) }) })
  assert.match((await notInstalled.available()).reason, /not installed/)
  assert.equal((await createCodespaceRuntime({ exec: fake({}) }).available()).ok, true)
})

test('a failed setup still reports the Codespace so it gets deleted', async () => {
  const calls = []
  const exec = async (cmd, args) => {
    calls.push(args.slice(0, 2).join(' '))
    if (args[1] === 'create') return { code: 0, stdout: 'crispy-space-xyz\n', stderr: '' }
    if (args[0] === 'api' && args[1] === 'user/codespaces/crispy-space-xyz') return { code: 0, stdout: 'Available\n', stderr: '' }
    if (args[1] === 'ssh') return { code: 1, stdout: '', stderr: 'boom' }
    return { code: 0, stdout: '', stderr: '' }
  }
  const rt = createCodespaceRuntime({ exec })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), e => e.session?.name === 'crispy-space-xyz')
  await rt.destroy({ name: 'crispy-space-xyz' })
  assert.ok(calls.includes('codespace delete'))
})

test('the scanner starts from an empty environment: no Codespace token reaches it', () => {
  const cmd = scanCommand({ url: 'https://github.com/a/b.git' })
  assert.match(cmd, /^env -i PATH="\$PATH" HOME="\$HOME" LANG=C\.UTF-8 node /)
  assert.ok(!/GITHUB_TOKEN|GH_TOKEN/.test(cmd))
})

test('stale git-bouncer Codespaces (ours, over two hours old) are swept; others are left alone', async () => {
  const now = Date.parse('2026-11-29T12:00:00Z')
  const list = [
    { name: 'old-ours', displayName: 'git-bouncer sandbox', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z' },
    { name: 'new-ours', displayName: 'git-bouncer sandbox', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T11:30:00Z' },
    { name: 'someone-elses', displayName: 'my work', repository: 'me/app', createdAt: '2026-11-01T08:00:00Z' },
    { name: 'same-name-other-repo', displayName: 'git-bouncer sandbox', repository: 'me/app', createdAt: '2026-11-01T08:00:00Z' },
  ]
  const deleted = []
  const exec = async (cmd, args) => {
    if (args[1] === 'list') return { code: 0, stdout: JSON.stringify(list), stderr: '' }
    if (args[1] === 'delete') { deleted.push(args[args.indexOf('--codespace') + 1]); return { code: 0, stdout: '', stderr: '' } }
    return { code: 0, stdout: '', stderr: '' }
  }
  assert.equal(await createCodespaceRuntime({ exec }).sweepStale(now), 1)
  assert.deepEqual(deleted, ['old-ours'])
})

test('a Codespace that fails to delete is reported, with the command to delete it', async () => {
  const logs = []
  const rt = createCodespaceRuntime({ exec: async () => ({ code: 1, stdout: '', stderr: 'nope' }), onLog: s => logs.push(s) })
  await assert.rejects(rt.destroy({ name: 'crispy-space-xyz' }))
  assert.match(logs.join('\n'), /gh codespace delete --codespace crispy-space-xyz/)
})

test('the scan waits until the Codespace is Available, and gives up clearly if it never starts', async () => {
  const states = ['Provisioning', 'Starting', 'Available']
  const seen = []
  const exec = async (cmd, args) => {
    seen.push(args.slice(0, 2).join(' '))
    if (args[1] === 'create') return { code: 0, stdout: 'slow-start\n', stderr: '' }
    if (args[0] === 'api' && args[1] === 'user/codespaces/slow-start') return { code: 0, stdout: `${states.shift() ?? 'Available'}\n`, stderr: '' }
    if (args[1] === 'ssh') return { code: 1, stdout: '', stderr: 'stop here' }
    return { code: 0, stdout: '', stderr: '' }
  }
  const slept = []
  const rt = createCodespaceRuntime({ exec, pollMs: 5, sleep: async ms => { slept.push(ms) } })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /could not prepare/)
  assert.equal(slept.length, 2, 'polled until Available, then went on to set up')
  assert.ok(seen.indexOf('codespace ssh') > seen.lastIndexOf('api user/codespaces/slow-start'))

  const failed = createCodespaceRuntime({ exec: async (cmd, args) => (args[1] === 'create' ? { code: 0, stdout: 'bad\n', stderr: '' } : args[0] === 'api' ? { code: 0, stdout: 'Failed\n', stderr: '' } : { code: 0, stdout: '', stderr: '' }), sleep: async () => {} })
  await assert.rejects(failed.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /did not start \(state: Failed\)/)

  let clock = 0
  const stuck = createCodespaceRuntime({ exec: async (cmd, args) => (args[1] === 'create' ? { code: 0, stdout: 'stuck\n', stderr: '' } : args[0] === 'api' ? { code: 0, stdout: 'Provisioning\n', stderr: '' } : { code: 0, stdout: '', stderr: '' }),
    startTimeoutMs: 50, pollMs: 10, now: () => clock, sleep: async ms => { clock += ms; if (clock > 1000) throw new Error('never gave up') } })
  await assert.rejects(stuck.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /did not start within/)
})

test('the scanner is copied in over ssh as base64, not with scp (small images have none)', async () => {
  const { mkdtemp, mkdir, writeFile, rm } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const p = (await import('node:path')).default
  const dir = await mkdtemp(p.join(tmpdir(), 'bouncer-scanner-'))
  const home = await mkdtemp(p.join(tmpdir(), 'bouncer-copy-'))
  const text = "console.log('a $HOME `x` \\'q\\' BOUNCER_EOF')\n"
  try {
    await mkdir(p.join(dir, 'checks'), { recursive: true })
    await writeFile(p.join(dir, 'main.js'), text)
    await writeFile(p.join(dir, 'checks', 'x.js'), Buffer.from([0, 1, 2, 255]))
    const script = await scannerCopyScript(dir)
    assert.doesNotMatch(script, /console\.log/, 'file contents only ever travel as base64')
    if (process.platform !== 'win32') {
      execFileSync('sh', ['-s'], { input: script, env: { ...process.env, HOME: home } })
      assert.equal(await readFile(p.join(home, 'bouncer', 'scanner', 'main.js'), 'utf8'), text)
      assert.deepEqual([...await readFile(p.join(home, 'bouncer', 'scanner', 'checks', 'x.js'))], [0, 1, 2, 255])
    }
  } finally { await rm(dir, { recursive: true, force: true }); await rm(home, { recursive: true, force: true }) }
})
