import type { TrafficRequest } from './types/api'

export type RequestRiskDisplay =
  | { kind: 'score'; value: number }
  | { kind: 'legacy'; label: 'legacy' }
  | { kind: 'unavailable'; label: 'unavailable' }

export function requestRiskDisplay(row: TrafficRequest): RequestRiskDisplay
