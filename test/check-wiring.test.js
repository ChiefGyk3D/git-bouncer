// How the ID check feeds the verdict. No network, no container: both are replaced with stubs.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { main } from '../src/cli.js'
import { EXIT } from '../src/verdict.js'

const sink = () => ({ text: '', write(s) { this.text += s } })
const neverUsedRuntime = {
  name: 'stub', describe: () => 'stub',
  available: async () => ({ ok: true }),
  scan: async () => { throw new Error('the sandbox must not start') },
  readFile: async () => null, destroy: async () => {},
}
const run = (args, deps) => { const out = sink(); const err = sink(); return main(args, { stdout: out, stderr: err, prompter: { interactive: false, confirm: async () => false }, ...deps }).then(code => ({ code, out: out.text, err: err.text })) }

test('a high ID-check finding turns the repo away before any sandbox starts', async () => {
  const idCheck = async () => ({ findings: [{ id: 'ID-LOOKALIKE-OWNER', severity: 'high', title: 'looks like microsoft' }], facts: {}, complete: true })
  const r = await run(['scan', 'github.com/micr0s0ft/vscode', '--no-snyk'], { idCheck, runtime: neverUsedRuntime })
  assert.equal(r.code, EXIT.FAIL)
  assert.match(r.err, /nothing was downloaded/)
})

test('an ID check that crashes is incomplete, never a pass', async () => {
  const idCheck = async () => { throw new Error('boom') }
  const runtime = { ...neverUsedRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce), session: { name: 'x' } }) }
  const r = await run(['scan', 'owner/repo', '--no-snyk'], { idCheck, runtime })
  assert.equal(r.code, EXIT.ERROR)
})

test('GitHub unreachable (rate limit, offline) makes the verdict incomplete even if the pat-down is clean', async () => {
  const idCheck = async () => ({ findings: [{ id: 'ID-API-UNAVAILABLE', severity: 'low', title: 'rate limited' }], facts: {}, complete: false })
  const runtime = { ...neverUsedRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce), session: { name: 'x' } }) }
  const r = await run(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck, runtime })
  assert.equal(JSON.parse(r.out.trim()).verdict, 'incomplete')
  assert.equal(r.code, EXIT.ERROR)
})

test('a clean ID check and a clean pat-down let the repo in', async () => {
  const idCheck = async () => ({ findings: [], facts: { ownerType: 'Organization' }, complete: true })
  const runtime = { ...neverUsedRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce), session: { name: 'x' } }) }
  const r = await run(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck, runtime })
  assert.equal(JSON.parse(r.out.trim()).verdict, 'pass')
  assert.equal(r.code, EXIT.PASS)
})

// GHSA-mqx2-c936-684c: a scanner that couldn't look everywhere must never produce a pass.
for (const id of ['AUTORUN-SCAN-INCOMPLETE', 'SCAN-UNREADABLE']) {
  test(`a pat-down that reports ${id} is incomplete, not a pass`, async () => {
    const idCheck = async () => ({ findings: [], facts: {}, complete: true })
    const gap = { id, severity: 'medium', title: 'some files were not checked' }
    const runtime = { ...neverUsedRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce, [gap]), session: { name: 'x' } }) }
    const r = await run(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck, runtime })
    assert.equal(JSON.parse(r.out.trim()).verdict, 'incomplete')
    assert.equal(r.code, EXIT.ERROR)
  })
}

// ylove/git-bouncer#37: a runtime that ran the scan but exited nonzero or timed out must not yield a clean
// verdict, even when a valid report was recovered from its output.
const runtimeEnding = extra => ({ ...neverUsedRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce), session: { name: 'x' }, ...extra }) })
const scanWith = extra => run(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck: async () => ({ findings: [], facts: {}, complete: true }), runtime: runtimeEnding(extra) })

test('a valid report with a nonzero sandbox exit code is incomplete, not a pass', async () => {
  const r = await scanWith({ exitCode: 1, timedOut: false })
  const j = JSON.parse(r.out.trim())
  assert.equal(j.verdict, 'incomplete')
  assert.ok(j.findings.some(f => f.id === 'SCAN-INCOMPLETE'))
  assert.equal(r.code, EXIT.ERROR)
})

test('a valid report from a sandbox that timed out is incomplete, not a pass', async () => {
  const r = await scanWith({ exitCode: 0, timedOut: true })
  const j = JSON.parse(r.out.trim())
  assert.equal(j.verdict, 'incomplete')
  assert.ok(j.findings.some(f => f.id === 'SCAN-INCOMPLETE'))
  assert.equal(r.code, EXIT.ERROR)
})

test('a valid report with exit code 0 and no timeout is still a pass', async () => {
  const r = await scanWith({ exitCode: 0, timedOut: false })
  assert.equal(JSON.parse(r.out.trim()).verdict, 'pass')
  assert.equal(r.code, EXIT.PASS)
})

function frame(nonce, findings = []) {
  const report = { schema: 1, status: 'ok', target: { url: 'https://github.com/owner/repo.git', commit: 'a'.repeat(40), tree: 'b'.repeat(40) },
    packageManager: { kind: 'none' }, timings: { clone: 1, git: 1, content: 1, autorun: 1, dotnet: 1, dependencies: 1 }, findings }
  return `-----BEGIN BOUNCER REPORT ${nonce}-----\n${JSON.stringify(report)}\n-----END BOUNCER REPORT ${nonce}-----\n`
}

test('--dry-run prints the cloud plan as JSON and runs nothing', async () => {
  const idCheck = async () => ({ findings: [], facts: {}, complete: true })
  const r = await run(['scan', 'owner/repo', '--runtime', 'gcp', '--dry-run', '--no-snyk'], { idCheck })
  assert.equal(r.code, EXIT.ERROR, 'a dry run checks nothing, so it must never exit 0')
  const plan = JSON.parse(r.out)
  assert.equal(plan.runtime, 'gcp')
  assert.ok(plan.steps.length > 0 && plan.steps.every(s => typeof s.cmd === 'string' && Array.isArray(s.args)))
})

test('--dry-run without a cloud runtime is a usage error', async () => {
  const idCheck = async () => ({ findings: [], facts: {}, complete: true })
  const r = await run(['scan', 'owner/repo', '--dry-run', '--no-snyk'], { idCheck })
  assert.equal(r.code, EXIT.ERROR)
})

test('`bouncer shell-init bash` prints a snippet that never calls git for --bouncer', async () => {
  const r = await run(['shell-init', 'bash'], {})
  assert.equal(r.code, EXIT.PASS)
  assert.match(r.out, /git-bouncer clone/)
})

// ---- GHSA-mvgm-mpx9-xcpm: a Snyk test you asked for never disappears silently ---------------------------

const cleanRuntime = { ...neverUsedRuntime, scan: async ({ nonce }) => ({ reportText: frame(nonce), session: { name: 'x' } }) }
const cleanId = async () => ({ findings: [], facts: {}, complete: true })
const fakeSnyk = ({ installed = true, ready = true, test } = {}) => ({
  installed: async () => installed, ready: async () => ready,
  test: test ?? (async () => { throw new Error('this test must not run Snyk') }),
})

test('[GHSA-mvgm] --snyk without the Snyk CLI makes the result incomplete instead of passing', async () => {
  for (const snyk of [fakeSnyk({ installed: false }), fakeSnyk({ ready: false })]) {
    const r = await run(['scan', 'owner/repo', '--snyk', '--json'], { idCheck: cleanId, runtime: cleanRuntime, snyk })
    const out = JSON.parse(r.out.trim())
    assert.equal(out.verdict, 'incomplete')
    assert.ok(out.findings.some(f => f.id === 'SNYK-UNAVAILABLE' && f.severity === 'medium'), JSON.stringify(out.findings))
    assert.equal(r.code, EXIT.ERROR)
  }
})

test('[GHSA-mvgm] a Snyk run that could not finish makes the result incomplete', async () => {
  const { snykUnavailable } = await import('../src/snyk.js')
  const snyk = fakeSnyk({ test: async () => ({ ran: false, findings: [snykUnavailable('snyk test timed out')] }) })
  const r = await run(['scan', 'owner/repo', '--snyk', '--json'], { idCheck: cleanId, runtime: cleanRuntime, snyk })
  assert.equal(JSON.parse(r.out.trim()).verdict, 'incomplete')
})

test('[GHSA-mvgm] without --snyk, a missing Snyk CLI changes nothing (it is optional)', async () => {
  const r = await run(['scan', 'owner/repo', '--json'], { idCheck: cleanId, runtime: cleanRuntime, snyk: fakeSnyk({ installed: false }) })
  assert.equal(JSON.parse(r.out.trim()).verdict, 'pass')
})

test('a sandbox that cannot start is a clear error (exit 2), not an internal crash', async () => {
  const idCheck = async () => ({ findings: [], facts: {}, complete: true })
  const runtime = { ...neverUsedRuntime, scan: async () => { throw new Error('the Codespace did not start (state: Failed)') } }
  const r = await run(['scan', 'owner/repo', '--no-snyk', '--json'], { idCheck, runtime })
  assert.equal(r.code, EXIT.ERROR)
  assert.equal(JSON.parse(r.out.trim()).verdict, 'incomplete')
  assert.match(r.err, /The sandbox could not run: the Codespace did not start/)
  assert.doesNotMatch(r.err, /internal error/)
})
