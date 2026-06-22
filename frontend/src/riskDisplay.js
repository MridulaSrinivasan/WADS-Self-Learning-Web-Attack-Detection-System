export function requestRiskDisplay(row) {
  if (typeof row.request_risk_score === 'number' && Number.isFinite(row.request_risk_score)) {
    return { kind: 'score', value: row.request_risk_score }
  }
  if (typeof row.legacy_risk_score === 'number' || typeof row.risk_score === 'number') {
    return { kind: 'legacy', label: 'legacy' }
  }
  return { kind: 'unavailable', label: 'unavailable' }
}
