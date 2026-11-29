// The machine-readable result `--json` prints on every exit path. See docs/json-output.md.
//
// Every value here is a number, a fixed program string, or a validated hex id or version. Nothing
// from the scanned repo is copied into `reason_codes`: a code is printed only if it is in the
// allowlist below, which is built from constants in this program.

import { COVERAGE_GAPS } from '../sandbox/scanner/findings.js'

export const JSON_SCHEMA = 1
export const OUTCOMES = Object.freeze(['pass', 'warn', 'fail', 'incomplete', 'error'])

// Codes this module adds itself (not scanner findings).
export const ID_CHECK_FAILED = 'ID-CHECK-FAILED'
export const SANDBOX_ERROR = 'SANDBOX-ERROR'
const OWN_CODES = [ID_CHECK_FAILED, SANDBOX_ERROR]

/** Every reason code that can ever be printed. */
export const REASON_CODES = Object.freeze([...OWN_CODES, ...COVERAGE_GAPS].sort())
const ALLOWED = new Set(REASON_CODES)

const SHA = /^[0-9a-f]{40}$/
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$/

/** Keep only allowlisted codes, once each, in a stable order. */
export function reasonCodes(candidates) {
  return [...new Set((candidates ?? []).filter(c => typeof c === 'string' && ALLOWED.has(c)))].sort()
}

/**
 * @param {{verdict: string, outcome: string, target: string, commit?: string|null, tree?: string|null,
 *          scannerVersion?: string|null, reasons?: string[], extra?: object}} r
 * `extra` holds the older fields (counts, problems, findings, stage, error); they are kept as they were.
 */
export function jsonResult({ verdict, outcome, target, commit = null, tree = null, scannerVersion = null, reasons = [], extra = {} }) {
  return JSON.stringify({
    schema: JSON_SCHEMA,
    outcome,
    verdict,
    reason_codes: reasonCodes(reasons),
    target,
    commit: typeof commit === 'string' && SHA.test(commit) ? commit : null,
    tree: typeof tree === 'string' && SHA.test(tree) ? tree : null,
    scanner_version: typeof scannerVersion === 'string' && VERSION.test(scannerVersion) ? scannerVersion : null,
    ...extra,
  })
}
