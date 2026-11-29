// Contract for `--json` (docs/json-output.md). If a field, an outcome or an exit code changes, these fail:
// wrappers parse this output, so a change has to be deliberate (bump "schema" and the docs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { main } from '../src/cli.js'
import { EXIT } from '../src/verdict.js'
import { OUTCOMES, REASON_CODES, reasonCodes, jsonResult } from '../src/json-result.js'

const ESC = String.fromCharCode(27)
const sink = () => ({ text: '', write(s) { this.text += s } })
const run = (args, deps) => { const out = sink(); const err = sink(); return main(args, { stdout: out, stderr: err, prompter: { interactive: false, confirm: async () => false }, ...deps }).then(code => ({ code, json: out.text.trim() ? JSON.parse(out.text) : null, raw: out.text, err: err.text })) }
const COMMIT = 'a'.repeat(40)
const TREE = 'b'.repeat(40)
const cleanId = async () => ({ findings: [], facts: {}, complete: true })
const frame = (nonce, { findings = [], extra = {} } = {}) => {
  const report = { schema: 1, status: 'ok', target: { url: 'https://github.com/owner/repo.git', commit: COMMIT, tree: TREE },
    packageManager: { kind: 'none' }, scanner: { version: '9.8.7', iocSnapshot: '2026-01-01' },
    timings: { clone: 1, git: 1, content: 1, autorun: 1, dotnet: 1, dependencies: 1 }, findings, ...extra }
  return `-----BEGIN BOUNCER REPORT ${nonce}-----\n${JSON.stringify(report)}\n-----END BOUNCER REPORT ${nonce}-----\n`
}
const runtimeFor = text => ({ name: 'stub', describe: () => 'stub', available: async () => ({ ok: true }), scan: async ({ nonce }) => ({ reportText: typeof text === 'function' ? text(nonce) : text, session: { name: 'x' } }), readFile: async () => null, destroy: async () => {} })
const crashRuntime = { ...runtimeFor(''), scan: async () => { throw new Error(`queue failed ${ESC}[31m`) } }
const scan = deps => run(['scan', 'owner/repo', '--no-snyk', '--json'], deps)

const KEYS = ['commit', 'outcome', 'reason_codes', 'schema', 'scanner_version', 'target', 'tree', 'verdict']
const assertEnvelope = (j, { outcome, verdict, reasons }) => {
  for (const k of KEYS) assert.ok(k in j, `missing field ${k}`)
  assert.equal(j.schema, 1)
  assert.ok(OUTCOMES.includes(j.outcome))
  assert.equal(j.outcome, outcome)
  assert.equal(j.verdict, verdict)
  assert.deepEqual(j.reason_codes, reasons)
  assert.ok(j.reason_codes.every(c => REASON_CODES.includes(c)))
  for (const k of ['commit', 'tree', 'scanner_version']) assert.ok(j[k] === null || typeof j[k] === 'string')
}

test('the exit codes and outcomes are the documented ones', () => {
  assert.deepEqual({ ...EXIT }, { PASS: 0, FAIL: 1, ERROR: 2, WARN: 3 })
  assert.deepEqual([...OUTCOMES], ['pass', 'warn', 'fail', 'incomplete', 'error'])
})

test('pass: schema, tree, commit, scanner_version, no reasons, exit 0', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(frame) })
  assertEnvelope(r.json, { outcome: 'pass', verdict: 'pass', reasons: [] })
  assert.equal(r.json.commit, COMMIT); assert.equal(r.json.tree, TREE); assert.equal(r.json.scanner_version, '9.8.7')
  assert.equal(r.code, 0)
})

test('warn: exit 3', async () => {
  const f = [{ id: 'SOME-WARNING', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'warn', verdict: 'warn', reasons: [] })
  assert.equal(r.code, 3)
})

test('fail from the pat-down: exit 1', async () => {
  const f = [{ id: 'SOME-ATTACK', severity: 'high', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'fail', verdict: 'fail', reasons: [] })
  assert.equal(r.json.tree, TREE)
  assert.equal(r.code, 1)
})

test('incomplete (a check did not finish) is "incomplete", exit 2, with the gap as a reason', async () => {
  const f = [{ id: 'SCAN-UNREADABLE', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: ['SCAN-UNREADABLE'] })
  assert.equal(r.code, 2)
})

test('a .NET repo is incomplete with DOTNET-BUILD-UNVERIFIED', async () => {
  const f = [{ id: 'DOTNET-BUILD-UNVERIFIED', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f })) })
  assertEnvelope(r.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: ['DOTNET-BUILD-UNVERIFIED'] })
  assert.equal(r.code, 2)
})

test('an ID check that could not run is incomplete with ID-CHECK-FAILED', async () => {
  const idCheck = async () => { throw new Error('boom') }
  const r = await scan({ idCheck, runtime: runtimeFor(frame) })
  assertEnvelope(r.json, { outcome: 'incomplete', verdict: 'incomplete', reasons: ['ID-API-UNAVAILABLE', 'ID-CHECK-FAILED'] })
  assert.equal(r.code, 2)
})

test('error: the sandbox reports it could not scan (exit 2, outcome "error", not "incomplete")', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { extra: { status: 'error', error: 'clone failed' } })) })
  assert.equal(r.json.outcome, 'error')
  assert.equal(r.json.verdict, 'incomplete')
  assert.ok(r.json.reason_codes.includes('SANDBOX-ERROR') && r.json.reason_codes.includes('SCAN-INCOMPLETE'))
  assert.equal(r.code, 2)
})

test('error: no report at all', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor('garbage') })
  assert.equal(r.json.outcome, 'error')
  assert.equal(r.json.tree, null); assert.equal(r.json.commit, null); assert.equal(r.json.scanner_version, null)
  assert.equal(r.code, 2)
})

test('sandbox crash path: schema, outcome "error", SANDBOX-ERROR, exit 2', async () => {
  const r = await scan({ idCheck: cleanId, runtime: crashRuntime })
  assertEnvelope(r.json, { outcome: 'error', verdict: 'incomplete', reasons: ['SANDBOX-ERROR'] })
  assert.equal(r.json.stage, 'sandbox')
  assert.equal(r.json.tree, null)
  assert.equal(r.code, 2)
})

test('ID-check turn-away path: schema, outcome "fail", ID-CHECK-FAILED, exit 1, nothing downloaded', async () => {
  const idCheck = async () => ({ findings: [{ id: 'ID-LOOKALIKE-OWNER', severity: 'high', title: 'x' }], facts: {}, complete: true })
  const r = await scan({ idCheck, runtime: { ...runtimeFor(''), scan: async () => { throw new Error('must not start') } } })
  assertEnvelope(r.json, { outcome: 'fail', verdict: 'fail', reasons: ['ID-CHECK-FAILED'] })
  assert.equal(r.json.stage, 'id-check')
  assert.equal(r.code, 1)
})

test('every JSON output is exactly one line', async () => {
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(frame) })
  assert.equal(r.raw.trimEnd().split('\n').length, 1)
})

test('reason_codes are fixed program strings: repo-supplied ids and text never get through', async () => {
  const f = [{ id: 'EVIL-ID-FROM-REPO', severity: 'medium', title: 't' }, { id: 'SCAN-UNREADABLE', severity: 'medium', title: 't' }]
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { findings: f, extra: { scanner: { version: `x${ESC}[31m evil text`, iocSnapshot: 's' } } })) })
  assert.deepEqual(r.json.reason_codes, ['SCAN-UNREADABLE'])
  assert.equal(r.json.scanner_version, null, 'a version that is not a plain version string is dropped')
  // negative: the guard itself bites
  assert.deepEqual(reasonCodes(['EVIL', 'sandbox-error', 42, null, 'SANDBOX-ERROR', 'SANDBOX-ERROR']), ['SANDBOX-ERROR'])
})

test('a commit or tree that is not 40 hex characters is printed as null', () => {
  const j = JSON.parse(jsonResult({ verdict: 'pass', outcome: 'pass', target: 't', commit: 'nothex', tree: 'Z'.repeat(40) }))
  assert.equal(j.commit, null); assert.equal(j.tree, null)
})

test('scanner_version is git-bouncer\'s own version, never the scanner placeholder 0.0.0', async () => {
  const root = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version
  const r = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { extra: { scanner: { version: '0.0.0', iocSnapshot: 's' } } })) })
  assert.notEqual(r.json.scanner_version, '0.0.0')
  assert.equal(r.json.scanner_version, root)
  const none = await scan({ idCheck: cleanId, runtime: runtimeFor(n => frame(n, { extra: { scanner: null } })) })
  assert.equal(none.json.scanner_version, root)
  const noReport = await scan({ idCheck: cleanId, runtime: runtimeFor('garbage') })
  assert.equal(noReport.json.scanner_version, null)
})
