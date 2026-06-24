import assert from 'node:assert/strict'
import test from 'node:test'

import {
  localDateInputValue,
  localDayUtcRange,
  parseUtcTimestamp,
} from '../src/dateTime.js'

test('naive backend timestamps are treated as UTC', () => {
  assert.equal(
    parseUtcTimestamp('2026-06-24T10:00:00').toISOString(),
    '2026-06-24T10:00:00.000Z',
  )
})

test('local date values do not use UTC calendar day', () => {
  const date = new Date(2026, 5, 24, 1, 30, 0)
  assert.equal(localDateInputValue(date), '2026-06-24')
})

test('live monitor sends a full local-day UTC range', () => {
  const { startUtc, endUtc } = localDayUtcRange(new Date(2026, 5, 24, 12, 0, 0))
  assert.equal(new Date(startUtc).getTime() <= new Date(endUtc).getTime(), true)
  assert.equal(new Date(startUtc).getMilliseconds(), 0)
  assert.equal(new Date(endUtc).getMilliseconds(), 999)
})
