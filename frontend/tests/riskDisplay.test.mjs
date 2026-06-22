import assert from 'node:assert/strict'
import test from 'node:test'

import { requestRiskDisplay } from '../src/riskDisplay.js'

test('request risk 3 with session risk 64 displays 3', () => {
  assert.deepEqual(
    requestRiskDisplay({
      request_risk_score: 3,
      session_risk_score: 64,
      legacy_risk_score: 64,
      risk_score: 64,
    }),
    { kind: 'score', value: 3 },
  )
})

test('missing request risk does not display legacy 64', () => {
  assert.deepEqual(
    requestRiskDisplay({
      request_risk_score: null,
      session_risk_score: 64,
      legacy_risk_score: 64,
      risk_score: 64,
    }),
    { kind: 'legacy', label: 'legacy' },
  )
})
