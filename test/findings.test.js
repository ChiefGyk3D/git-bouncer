// The findings collector's caps (25 per rule, 400 in total) must never hide a coverage gap.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Findings, COVERAGE_GAPS } from '../sandbox/scanner/findings.js'
import { computeVerdict } from '../src/verdict.js'

const flood = (f, severity = 'medium') => {
  for (let r = 0; r < 16; r++) for (let i = 0; i < 25; i++) f.add({ id: `RULE-${r}`, severity, title: `t${i}` })
}
const verdictOf = list => computeVerdict(list, { complete: !list.some(x => COVERAGE_GAPS.has(x.id)) }).verdict

test('a coverage gap reported after 400 other findings is still in the report (review finding on 1.0.1)', () => {
  const f = new Findings()
  flood(f)
  f.add({ id: 'DEP-NESTED-PROJECT', severity: 'medium', title: 'not every project was checked' })
  const out = f.toJSON()
  assert.ok(out.some(x => x.id === 'DEP-NESTED-PROJECT'))
  assert.equal(verdictOf(out), 'incomplete')
})

test('a more severe finding never evicts another rule\'s coverage gap, and still counts', () => {
  const f = new Findings()
  f.add({ id: 'AUTORUN-SCAN-INCOMPLETE', severity: 'medium', title: 'gap' })
  flood(f, 'low')
  for (let i = 0; i < 30; i++) f.add({ id: 'MORE', severity: 'high', title: `h${i}` })
  const out = f.toJSON()
  assert.ok(out.some(x => x.id === 'AUTORUN-SCAN-INCOMPLETE'))
  assert.equal(verdictOf(out), 'fail')
})

test('only the first finding of each gap rule gets past the total cap', () => {
  const f = new Findings()
  flood(f)
  for (let i = 0; i < 5; i++) f.add({ id: 'SCAN-UNREADABLE', severity: 'medium', title: `u${i}` })
  assert.equal(f.toJSON().filter(x => x.id === 'SCAN-UNREADABLE').length, 1)
  assert.ok(f.toJSON().length <= 400 + COVERAGE_GAPS.size + 1)
})
