// Optional Snyk check, for people who already use Snyk.
//
// The Snyk CLI needs your Snyk token. A token must never enter the sandbox, because the sandbox is
// where the untrusted files are. So Snyk runs here on the host, but only against COPIES of the
// dependency manifests and lockfile, taken out of the sandbox into a private temp folder. Snyk's
// open-source test reads those files as data; no code from the repo is on this machine, and none runs.

import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { run, which } from './proc.js'

const MANIFESTS = {
  npm: ['package.json', 'package-lock.json', 'npm-shrinkwrap.json'],
  yarn: ['package.json', 'yarn.lock'],
  pnpm: ['package.json', 'pnpm-lock.yaml'],
}

/** Is the Snyk CLI installed and signed in? (`snyk whoami` doesn't use test quota.) */
export async function snykReady() {
  const bin = await which('snyk')
  if (!bin) return false
  const r = await run(bin, ['whoami', '--experimental'], { timeoutMs: 20_000 })
  return r.code === 0
}

/**
 * You asked for Snyk and it couldn't finish. A coverage gap, so the result is incomplete rather than
 * looking as if Snyk had found nothing.
 */
export function snykUnavailable(reason) {
  return { id: 'SNYK-UNAVAILABLE', severity: 'medium', title: 'Snyk could not complete', evidence: String(reason).slice(0, 300),
    detail: 'You asked for a Snyk test, and it did not run to the end, so its results are missing. Treat the result as incomplete.' }
}

/**
 * Only called when Snyk was asked for. Anything that stops it is reported as SNYK-UNAVAILABLE; a repo with
 * no npm, yarn or pnpm project simply has nothing for this check to test.
 * @returns {Promise<{ran: boolean, findings: object[], note?: string}>}
 */
export async function snykTest({ runtime, session, packageManager }) {
  const files = MANIFESTS[packageManager?.kind]
  if (!files) return { ran: false, findings: [], note: 'Snyk was skipped: no npm, yarn or pnpm project found.' }
  const dir = await mkdtemp(path.join(tmpdir(), 'git-bouncer-snyk-')) // created 0700 by Node
  try {
    let copied = 0
    for (const f of files) {
      const text = await runtime.readFile(session, f, 50 * 1024 * 1024)
      if (text !== null) { await writeFile(path.join(dir, f), text, { mode: 0o600 }); copied++ }
    }
    if (copied < 2) {
      return { ran: false, findings: [snykUnavailable('the manifest or lockfile could not be copied out of the sandbox (missing, or over 50 MiB)')],
        note: 'Snyk could not run: the manifest or lockfile could not be copied out of the sandbox.' }
    }
    const bin = await which('snyk')
    if (!bin) return { ran: false, findings: [snykUnavailable('the snyk CLI was not found')], note: 'Snyk could not run: the snyk CLI was not found.' }
    const r = await run(bin, ['test', '--json'], { cwd: dir, timeoutMs: 10 * 60_000 })
    let data
    try { data = JSON.parse(r.stdout) } catch { data = null }
    if (r.truncated || r.timedOut || !data || typeof data !== 'object' || (r.code !== 0 && r.code !== 1)) {
      const why = r.timedOut ? 'snyk test timed out' : r.truncated ? 'snyk test printed more output than git-bouncer reads' : String(data?.error || r.stderr || `snyk test exited with code ${r.code}`)
      return { ran: false, findings: [snykUnavailable(why)], note: 'Snyk could not complete; its results are missing.' }
    }
    const vulns = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : []
    const findings = []
    const malicious = vulns.filter(v => /malicious/i.test(String(v.title)))
    for (const v of malicious.slice(0, 25)) {
      findings.push({ id: 'SNYK-MALWARE', severity: 'critical', title: `Snyk: malicious package ${v.packageName}@${v.version}`, evidence: String(v.id).slice(0, 80),
        detail: 'Snyk\'s database marks this package version as malicious.' })
    }
    const ordinary = vulns.filter(v => !/malicious/i.test(String(v.title)))
    if (ordinary.length) {
      const high = ordinary.filter(v => ['critical', 'high'].includes(v.severity)).length
      findings.push({ id: 'SNYK-VULN', severity: 'medium', title: `Snyk: ${ordinary.length} known vulnerabilit${ordinary.length === 1 ? 'y' : 'ies'} (${high} critical/high)`,
        evidence: [...new Set(ordinary.map(v => `${v.packageName}@${v.version}`))].slice(0, 5).join(', '),
        detail: 'Ordinary security bugs in dependencies (not malware). Worth fixing before you build on this code.' })
    }
    return { ran: true, findings }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}
