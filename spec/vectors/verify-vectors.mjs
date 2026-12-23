// Cross-language reference vector verifier (Node.js) for AXP Native Scoring.
// Proves an independent implementation in another language produces identical scores and rounding.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const vectors = JSON.parse(readFileSync(new URL('./scoring-vectors.json', import.meta.url), 'utf8'))

function round2(x) {
  if (!Number.isFinite(x)) return 0.0
  return Math.floor(x * 100.0 + 0.5) / 100.0
}

function weightedGeometricMean(pairs) {
  const valid = pairs.filter(([, w]) => w > 0.0)
  const wSum = valid.reduce((acc, [, w]) => acc + w, 0.0)
  if (wSum <= 0.0) return 0.0
  let logSum = 0.0
  for (const [score, w] of valid) {
    if (score <= 0.0) return 0.0
    const clamped = Math.min(Math.max(score, 0.0), 100.0)
    logSum += (w / wSum) * Math.log(clamped / 100.0)
  }
  return round2(100.0 * Math.exp(logSum))
}

function wilsonLowerBound95Pct(passed, total) {
  if (total === 0) return 0.0
  const n = total
  const p = Math.min(passed, total) / n
  const z = 1.959963984540054
  const z2 = z * z
  const denom = 1.0 + z2 / n
  const center = p + z2 / (2.0 * n)
  const margin = z * Math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
  const lb = Math.max(0.0, (center - margin) / denom)
  return round2(lb * 100.0)
}

// null means a dimension with no applicable checks. Keep earned zeroes.
const rubric = JSON.parse(readFileSync(new URL('../v1.0/rubric.json', import.meta.url), 'utf8'))
assert.equal(rubric.scoring.aggregate.rounding, 'integer_half_up')
for (const {scores, expected} of vectors.aggregate) {
  const applicable = scores.filter(x => x !== null)
  const n = BigInt(applicable.length)
  const sum = applicable.reduce((a, b) => a + BigInt(b), 0n)
  const total = n ? (20n * sum + n) / (2n * n) : BigInt(rubric.scoring.aggregate.zero_denominator)
  assert.equal(Number(total), expected, JSON.stringify(scores))
}
console.log(`PASS — ${vectors.aggregate.length} integer aggregate vectors`)

for (const tc of vectors.geometric_mean) {
  const actual = weightedGeometricMean(tc.inputs)
  assert.equal(actual, tc.expected, `geometric_mean mismatch for ${JSON.stringify(tc.inputs)}`)
}
for (const tc of vectors.wilson_95_lb_pct) {
  const actual = wilsonLowerBound95Pct(tc.passed, tc.total)
  assert.equal(actual, tc.expected, `wilson_95_lb_pct mismatch for ${tc.passed}/${tc.total}`)
}
console.log(`PASS — ${vectors.geometric_mean.length} geometric_mean + ${vectors.wilson_95_lb_pct.length} wilson_95_lb_pct cross-language vectors verified`)
