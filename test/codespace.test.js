import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { shQuote, scanCommand, setupScript, createArgs, createCodespaceRuntime, OSV, DEVCONTAINER, DEVCONTAINER_SHA256, SSH_OPTIONS, validBranch, scannerCopyScript } from '../src/runtimes/codespace.js'

// The real sandbox config as committed (a Windows checkout may have turned its LFs into CRLFs; GitHub serves
// the committed bytes), and as GitHub's contents API returns it (base64, wrapped).
const CONFIG = Buffer.from((await readFile(new URL(`../${DEVCONTAINER}`, import.meta.url), 'utf8')).replace(/\r\n/g, '\n'))
const CONFIG_B64 = CONFIG.toString('base64').replace(/.{60}/g, '$&\n')
const isConfigLookup = args => args[0] === 'api' && String(args[1]).startsWith('repos/ylove/git-bouncer/contents/')
const isHeadLookup = args => args[0] === 'api' && String(args[1]).startsWith('repos/ylove/git-bouncer/commits/')
const HEAD = 'c'.repeat(40)
/** Answers the branch-head and sandbox-config lookups (the real file, at HEAD), and passes everything else to exec. */
const withConfig = (exec, b64 = CONFIG_B64, head = () => HEAD) => async (cmd, args, o) => (
  isHeadLookup(args) ? { code: 0, stdout: `${head()}\n`, stderr: '' }
    : isConfigLookup(args) ? (String(args[1]).endsWith(`?ref=${HEAD}`) ? { code: 0, stdout: `${b64}\n`, stderr: '' } : { code: 1, stdout: '', stderr: 'HTTP 404' })
      : exec(cmd, args, o))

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
  assert.equal((await createCodespaceRuntime({ exec: fake({ 'api repos/ylove/git-bouncer': { code: 0, stdout: 'false\n', stderr: '' } }) }).available()).ok, true)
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
  const rt = createCodespaceRuntime({ exec: withConfig(exec) })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), e => e.session?.name === 'crispy-space-xyz')
  await rt.destroy({ name: 'crispy-space-xyz' })
  assert.ok(calls.includes('codespace delete'))
})

test('the scanner starts from an empty environment: no Codespace token reaches it', () => {
  const cmd = scanCommand({ url: 'https://github.com/a/b.git' })
  assert.match(cmd, /^env -i PATH="\$PATH" HOME="\$HOME" LANG=C\.UTF-8 node /)
  assert.ok(!/GITHUB_TOKEN|GH_TOKEN/.test(cmd))
})

test('left-behind git-bouncer Codespaces (ours, stopped, not brand new) are swept; running and other ones are left alone', async () => {
  const now = Date.parse('2026-11-29T12:00:00Z')
  const list = [
    { name: 'old-ours', displayName: 'git-bouncer sandbox', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Shutdown' },
    { name: 'old-ours-run', displayName: 'git-bouncer sandbox 0a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T11:00:00Z', state: 'Shutdown' },
    { name: 'new-ours', displayName: 'git-bouncer sandbox 1a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T11:50:00Z', state: 'Shutdown' },
    { name: 'kept-in-use', displayName: 'git-bouncer sandbox 2a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Available' },
    { name: 'scan-starting', displayName: 'git-bouncer sandbox 3a1b2c3d', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Provisioning' },
    { name: 'no-state', displayName: 'git-bouncer sandbox', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z' },
    { name: 'renamed', displayName: 'git-bouncer sandbox kept', repository: 'ylove/git-bouncer', createdAt: '2026-11-29T08:00:00Z', state: 'Shutdown' },
    { name: 'someone-elses', displayName: 'my work', repository: 'me/app', createdAt: '2026-11-01T08:00:00Z', state: 'Shutdown' },
    { name: 'same-name-other-repo', displayName: 'git-bouncer sandbox', repository: 'me/app', createdAt: '2026-11-01T08:00:00Z', state: 'Shutdown' },
  ]
  const deleted = []
  const exec = async (cmd, args) => {
    if (args[1] === 'list') return { code: 0, stdout: JSON.stringify(list), stderr: '' }
    if (args[1] === 'delete') { deleted.push(args[args.indexOf('--codespace') + 1]); return { code: 0, stdout: '', stderr: '' } }
    return { code: 0, stdout: '', stderr: '' }
  }
  assert.equal(await createCodespaceRuntime({ exec }).sweepStale(now), 2)
  assert.deepEqual(deleted, ['old-ours', 'old-ours-run'])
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
  const rt = createCodespaceRuntime({ exec: withConfig(exec), pollMs: 5, sleep: async ms => { slept.push(ms) } })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /could not prepare/)
  assert.equal(slept.length, 2, 'polled until Available, then went on to set up')
  assert.ok(seen.indexOf('codespace ssh') > seen.lastIndexOf('api user/codespaces/slow-start'))

  const failed = createCodespaceRuntime({ exec: withConfig(async (cmd, args) => (args[1] === 'create' ? { code: 0, stdout: 'bad\n', stderr: '' } : args[0] === 'api' ? { code: 0, stdout: 'Failed\n', stderr: '' } : { code: 0, stdout: '', stderr: '' })), sleep: async () => {} })
  await assert.rejects(failed.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /did not start \(state: Failed\)/)

  let clock = 0
  const stuck = createCodespaceRuntime({ exec: withConfig(async (cmd, args) => (args[1] === 'create' ? { code: 0, stdout: 'stuck\n', stderr: '' } : args[0] === 'api' ? { code: 0, stdout: 'Provisioning\n', stderr: '' } : { code: 0, stdout: '', stderr: '' })),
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

test('DEVCONTAINER_SHA256 is the hash of the sandbox config this version ships', async () => {
  assert.equal(createHash('sha256').update(CONFIG).digest('hex'), DEVCONTAINER_SHA256)
})

test('no Codespace is created when the sandbox config on GitHub is not the one this version was released with', async () => {
  for (const answer of [
    { code: 0, stdout: `${Buffer.from('{"image":"evil","postCreateCommand":"x"}').toString('base64')}\n`, stderr: '' },
    { code: 1, stdout: '', stderr: 'HTTP 404' },
    { code: 0, stdout: 'not base64 at all\n', stderr: '' },
  ]) {
    const calls = []
    const exec = async (cmd, args) => { calls.push(args.slice(0, 2).join(' ')); return isHeadLookup(args) ? { code: 0, stdout: `${HEAD}\n`, stderr: '' } : isConfigLookup(args) ? answer : { code: 0, stdout: 'x\n', stderr: '' } }
    await assert.rejects(createCodespaceRuntime({ exec, startTimeoutMs: 0, sleep: async () => {} }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /not the one this version/)
    assert.ok(!calls.includes('codespace create'), 'nothing created')
  }
  // The lookup names the branch being used.
  const seen = []
  const exec = withConfig(async (cmd, args) => { seen.push(args); return { code: 1, stdout: '', stderr: 'stop' } })
  await assert.rejects(createCodespaceRuntime({ exec: async (c, a, o) => { seen.push(a); return exec(c, a, o) }, branch: 'feature/x' }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }))
  assert.ok(seen.some(a => isHeadLookup(a) && a[1].endsWith('/commits/feature%2Fx')), 'the branch head is looked up')
  assert.ok(seen.some(a => isConfigLookup(a) && a[1].endsWith(`?ref=${HEAD}`)), 'and the config is checked at that commit')
})

test('people who can push to git-bouncer are not offered a Codespace created from it (unless they opt in)', async () => {
  const exec = push => async (cmd, args) => (args[0] === 'api' && args[1] === 'repos/ylove/git-bouncer' ? { code: 0, stdout: `${push}\n`, stderr: '' } : { code: 0, stdout: '[]', stderr: '' })
  const maintainer = await createCodespaceRuntime({ exec: exec('true') }).available()
  assert.equal(maintainer.ok, false)
  assert.match(maintainer.reason, /can push to ylove\/git-bouncer/)
  assert.equal((await createCodespaceRuntime({ exec: exec('false') }).available()).ok, true)
  process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER = '1'
  try { assert.equal((await createCodespaceRuntime({ exec: exec('true') }).available()).ok, true) } finally { delete process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER }
})

test('every ssh session turns off agent, X11 and port forwarding, whatever ~/.ssh/config says', async () => {
  const sshCalls = []
  const exec = withConfig(async (cmd, args) => {
    if (args[1] === 'create') return { code: 0, stdout: 'fwd-test\n', stderr: '' }
    if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
    if (args[1] === 'ssh') { sshCalls.push(args); return { code: 0, stdout: '', stderr: '' } }
    return { code: 0, stdout: '', stderr: '' }
  })
  const rt = createCodespaceRuntime({ exec })
  const r = await rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) })
  await rt.readFile(r.session, 'package.json')
  assert.ok(sshCalls.length >= 4)
  for (const a of sshCalls) {
    const i = a.indexOf('--')
    assert.deepEqual(a.slice(i + 1, i + 1 + SSH_OPTIONS.length), SSH_OPTIONS)
    assert.equal(a.length, i + 2 + SSH_OPTIONS.length, 'then exactly one command word')
  }
  for (const flag of ['-a', '-x', 'ClearAllForwardings=yes']) assert.ok(SSH_OPTIONS.includes(flag))
})

test('an interrupt while the Codespace is being created still finds and deletes it, by this run\'s name', async () => {
  let session = null
  let release
  const created = new Promise(r => { release = r })
  const deleted = []
  const exec = withConfig(async (cmd, args) => {
    if (args[1] === 'create') { await created; return { code: 130, stdout: '', stderr: 'interrupted' } }
    if (args[1] === 'list') return { code: 0, stdout: JSON.stringify([{ name: 'someone-else', displayName: 'git-bouncer sandbox 00000000', repository: 'ylove/git-bouncer' }, { name: 'ours-xyz', displayName: session.displayName, repository: 'ylove/git-bouncer' }]), stderr: '' }
    if (args[1] === 'delete') { deleted.push(args[args.indexOf('--codespace') + 1]); return { code: 0, stdout: '', stderr: '' } }
    return { code: 0, stdout: '', stderr: '' }
  })
  const rt = createCodespaceRuntime({ exec })
  const scanning = rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32), onSession: s => { session = s } })
  await new Promise(r => setImmediate(r))
  assert.ok(session && session.name === null && /^git-bouncer sandbox [0-9a-f]{8}$/.test(session.displayName), 'registered before create returns')
  await rt.destroy(session) // what the interrupt handler does
  assert.deepEqual(deleted, ['ours-xyz'])
  release()
  await assert.rejects(scanning)
})

test('create output with extra lines still yields the Codespace name; no name at all is looked up by display name', async () => {
  const run = async stdout => {
    let session
    const exec = withConfig(async (cmd, args) => {
      if (args[1] === 'create') return { code: 0, stdout, stderr: '' }
      if (args[1] === 'list') return { code: 0, stdout: JSON.stringify([{ name: 'by-display-name', displayName: session.displayName, repository: 'ylove/git-bouncer' }]), stderr: '' }
      if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
      return { code: 1, stdout: '', stderr: 'stop' }
    })
    return createCodespaceRuntime({ exec }).scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32), onSession: s => { session = s } }).catch(e => e.session?.name)
  }
  assert.equal(await run('named-xyz\nhttps://github.com/codespaces/named-xyz\n'), 'named-xyz')
  assert.equal(await run('https://github.com/codespaces/whatever\n'), 'by-display-name')
})

test('BOUNCER_CODESPACE_BRANCH must be a plain branch of git-bouncer; a bad one makes the runtime unavailable, not a crash', async () => {
  for (const ok of ['main', '8-codespaces', 'feature/x', 'v1.1']) assert.ok(validBranch(ok), ok)
  for (const bad of ['refs/pull/1/head', 'a'.repeat(40).replace(/a/g, 'f'), '../../x', 'a..b', 'x.lock', '/main', 'main/', 'a//b', '-x', 'my branch', '', 'a'.repeat(101)]) assert.ok(!validBranch(bad), bad)
  let calls = 0
  const rt = createCodespaceRuntime({ exec: async () => { calls++; return { code: 0, stdout: '', stderr: '' } }, branch: 'refs/pull/1/head' })
  const a = await rt.available()
  assert.equal(a.ok, false)
  assert.match(a.reason, /BOUNCER_CODESPACE_BRANCH/)
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /BOUNCER_CODESPACE_BRANCH/)
  assert.equal(calls, 0, 'gh never called')
})

test('a branch that moves while the Codespace is being created means its config was not checked: refused, and deleted', async () => {
  let heads = [HEAD, 'd'.repeat(40)]
  const calls = []
  const exec = withConfig(async (cmd, args) => {
    calls.push(args.slice(0, 2).join(' '))
    if (args[1] === 'create') return { code: 0, stdout: 'moved-xyz\n', stderr: '' }
    if (args[0] === 'api') return { code: 0, stdout: 'Available\n', stderr: '' }
    return { code: 0, stdout: '', stderr: '' }
  }, CONFIG_B64, () => heads.shift() ?? 'd'.repeat(40))
  const rt = createCodespaceRuntime({ exec })
  await assert.rejects(rt.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), e => /changed while the Codespace was being created/.test(e.message) && e.session?.name === 'moved-xyz')
  assert.ok(!calls.includes('codespace ssh'), 'nothing ran in it')
  // A branch head that can't be looked up at all: nothing is created.
  const none = []
  const unknown = createCodespaceRuntime({ exec: async (cmd, args) => { none.push(args.slice(0, 2).join(' ')); return isHeadLookup(args) ? { code: 1, stdout: '', stderr: 'HTTP 502' } : { code: 0, stdout: '', stderr: '' } } })
  await assert.rejects(unknown.scan({ url: 'https://github.com/a/b.git', nonce: 'f'.repeat(32) }), /could not look up branch/)
  assert.ok(!none.includes('codespace create'))
})

test('when GitHub does not say whether you can push to git-bouncer, the Codespace runtime is refused (fail closed)', async () => {
  for (const answer of [{ code: 1, stdout: '', stderr: 'HTTP 502: Bad Gateway' }, { code: 0, stdout: 'null\n', stderr: '' }, { code: 0, stdout: '\n', stderr: '' }]) {
    const exec = async (cmd, args) => (args[0] === 'api' && args[1] === 'repos/ylove/git-bouncer' ? answer : { code: 0, stdout: '[]', stderr: '' })
    const a = await createCodespaceRuntime({ exec }).available()
    assert.equal(a.ok, false, JSON.stringify(answer))
    assert.match(a.reason, /could not check your access/)
  }
})
