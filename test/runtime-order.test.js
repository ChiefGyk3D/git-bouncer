// Which sandbox runtime git-bouncer uses when there's no local Docker or Podman: each fallback runs on the
// user's own account, so each one is offered only with a yes, and the default answer is no.
// No network, no gh, no cloud CLIs: every runtime here is a stub.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { main } from '../src/cli.js'
import { EXIT } from '../src/verdict.js'

const sink = () => ({ text: '', write(s) { this.text += s } })
const idCheck = async () => ({ findings: [], facts: {}, complete: true })
const frame = nonce => {
  const report = { schema: 1, status: 'ok', target: { url: 'https://github.com/owner/repo.git', commit: 'a'.repeat(40), tree: 'b'.repeat(40) },
    packageManager: { kind: 'none' }, timings: { clone: 1, git: 1, content: 1, autorun: 1, dotnet: 1, dependencies: 1 }, findings: [] }
  return `-----BEGIN BOUNCER REPORT ${nonce}-----\n${JSON.stringify(report)}\n-----END BOUNCER REPORT ${nonce}-----\n`
}
const stub = (name, ok, log) => ({
  name, describe: () => name, available: async () => (ok ? { ok: true } : { ok: false, reason: `${name} is not set up` }),
  scan: async ({ nonce, onSession }) => { log.push(`${name}.scan`); const session = { name: `${name}-1` }; onSession(session); return { reportText: frame(nonce), session } },
  readFile: async () => null, destroy: async () => { log.push(`${name}.destroy`) },
})
async function run({ codespaceOk = true, gcpOk = false, answers = () => false }) {
  const log = []
  const asked = []
  const prompter = { interactive: true, confirm: async (q, o) => { asked.push({ q, o }); return answers(q) } }
  const out = sink()
  const err = sink()
  const code = await main(['scan', 'owner/repo', '--no-snyk'], {
    stdout: out, stderr: err, prompter, idCheck,
    detectLocal: async () => ({ runtime: null, reasons: ['Docker and Podman are not installed'] }),
    createCodespace: () => stub('codespace', codespaceOk, log),
    cloud: { gcp: () => stub('gcp', gcpOk, log), aws: () => stub('aws', false, log) },
  })
  return { code, log, asked, err: err.text }
}

test('with no local engine, a Codespace is offered first, and the default answer is no', async () => {
  const r = await run({})
  const q = r.asked.find(a => /Codespace/.test(a.q))
  assert.ok(q, JSON.stringify(r.asked))
  assert.equal(q.o.defaultYes, false)
  assert.equal(q.o.safeAnswer, false)
  assert.match(q.q, /allowance/)
  assert.ok(!r.log.includes('codespace.scan'), 'declined: nothing runs')
  assert.equal(r.code, EXIT.ERROR)
  assert.match(r.err, /Codespaces: declined/)
})

test('saying yes runs the check in the Codespace and deletes it afterwards', async () => {
  const r = await run({ answers: q => /Codespace/.test(q) })
  assert.deepEqual(r.log, ['codespace.scan', 'codespace.destroy'])
  assert.equal(r.code, EXIT.PASS)
})

test('declining the Codespace still leaves the cloud offers, each also default no', async () => {
  const r = await run({ gcpOk: true })
  const gcp = r.asked.find(a => /Google Cloud/.test(a.q))
  assert.ok(gcp, JSON.stringify(r.asked.map(a => a.q)))
  assert.equal(gcp.o.defaultYes, false)
  assert.ok(r.asked.findIndex(a => /Codespace/.test(a.q)) < r.asked.indexOf(gcp), 'the Codespace is offered before the cloud')
})

test('an unavailable Codespace is never offered, and the reason is shown', async () => {
  const r = await run({ codespaceOk: false })
  assert.ok(!r.asked.some(a => /Codespace/.test(a.q)), JSON.stringify(r.asked))
  assert.match(r.err, /Codespaces: codespace is not set up/)
})

test('--keep says what was kept, in --json mode too, and never prints a Codespace name it does not have', async () => {
  for (const [json, name] of [[false, 'kept-xyz'], [true, 'kept-xyz'], [false, null]]) {
    const err = sink()
    const keeper = { name: 'codespace', describe: () => 'codespace', available: async () => ({ ok: true }),
      scan: async ({ nonce, onSession }) => { const session = { name, displayName: 'git-bouncer sandbox 0a1b2c3d' }; onSession(session); return { reportText: frame(nonce), session } },
      readFile: async () => null, destroy: async () => { throw new Error('must not be deleted with --keep') } }
    await main(['scan', 'owner/repo', '--no-snyk', '--keep', '--runtime', 'codespace', ...(json ? ['--json'] : [])], {
      stdout: sink(), stderr: err, prompter: { interactive: true, confirm: async () => false }, idCheck,
      detectLocal: async () => ({ runtime: null, reasons: [] }), createCodespace: () => keeper, cloud: {},
    })
    if (name) assert.match(err.text, /Codespace kept: kept-xyz/, `json=${json}`)
    else {
      assert.doesNotMatch(err.text, /kept: null/)
      assert.match(err.text, /git-bouncer sandbox 0a1b2c3d/)
    }
  }
})

test('a sandbox the runtime says must not be used is removed even with --keep', async () => {
  const log = []
  const bad = { name: 'codespace', describe: () => 'codespace', available: async () => ({ ok: true }),
    scan: async ({ onSession }) => { const session = { name: 'moved-xyz' }; onSession(session); throw Object.assign(new Error('config changed while it was being created'), { discardSandbox: true, session }) },
    readFile: async () => null, destroy: async s => { log.push(`destroy ${s.name}`) } }
  const err = sink()
  const code = await main(['scan', 'owner/repo', '--no-snyk', '--keep', '--runtime', 'codespace'], {
    stdout: sink(), stderr: err, prompter: { interactive: true, confirm: async () => false }, idCheck,
    detectLocal: async () => ({ runtime: null, reasons: [] }), createCodespace: () => bad, cloud: {},
  })
  assert.equal(code, EXIT.ERROR)
  assert.deepEqual(log, ['destroy moved-xyz'])
  assert.doesNotMatch(err.text, /Codespace kept/)
})
