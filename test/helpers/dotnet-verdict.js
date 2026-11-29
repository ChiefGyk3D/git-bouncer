// Verdicts for .NET test fixtures (1.1.0): git-bouncer never calls a .NET build safe, so every .NET repo
// carries DOTNET-BUILD-UNVERIFIED (a coverage gap) and is at best INCOMPLETE for the user.
//
// The rule tests keep asking what the .NET rules found (`verdict`, computed without that floor), so an
// "incomplete" there still means a real gap; `final` is what the user sees. Every fixture that has a .NET
// build input is checked here to carry the floor and never to be PASS for the user.
import assert from 'node:assert/strict'
import { COVERAGE_GAPS, DOTNET_FLOOR_ID } from '../../sandbox/scanner/findings.js'
import { isDotnetBuildInput } from '../../sandbox/scanner/checks/dotnet-floor.js'

export { DOTNET_FLOOR_ID }

export function verdictOf(findings) {
  const sev = findings.map(x => x.severity)
  return sev.includes('critical') || sev.includes('high') ? 'fail' : findings.some(x => COVERAGE_GAPS.has(x.id)) ? 'incomplete' : sev.includes('medium') ? 'warn' : 'pass'
}

/**
 * {verdict: the rules' verdict, final: the user's, floor} for a fixture's findings.
 * @param {string[]} [paths]  the fixture's file names: if any is a .NET build input, the floor must be there
 */
export function ruleVerdicts(findings, paths = []) {
  const rest = findings.filter(x => x.id !== DOTNET_FLOOR_ID)
  const floor = rest.length !== findings.length
  const final = verdictOf(findings)
  if (paths.some(p => isDotnetBuildInput(p))) assert.ok(floor, `${DOTNET_FLOOR_ID} missing for a .NET fixture (${paths.slice(0, 3).join(', ')})`)
  if (floor) assert.notEqual(final, 'pass', 'a .NET repo is never PASS')
  return { verdict: verdictOf(rest), final, floor }
}

/** A .NET fixture with nothing else wrong: the rules pass it, and the user sees INCOMPLETE with only the floor. */
export function assertOnlyFloor(r, msg) {
  assert.ok(r.floor, `${DOTNET_FLOOR_ID} is missing: ${msg}`)
  assert.equal(r.verdict, 'pass', msg)
  assert.equal(r.final, 'incomplete', msg)
}
