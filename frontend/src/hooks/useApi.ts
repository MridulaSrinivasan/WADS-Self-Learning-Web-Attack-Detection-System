import { useQuery } from '@tanstack/react-query'
import { api } from '../services/api'

export function useDashboardData() {
  const summary = useQuery({ queryKey: ['summary'], queryFn: api.summary, refetchInterval: 15000 })
  const health = useQuery({ queryKey: ['health'], queryFn: api.health, refetchInterval: 15000 })
  const ready = useQuery({ queryKey: ['ready'], queryFn: api.ready, refetchInterval: 15000 })
  const requests = useQuery({
    queryKey: ['requests', 'overview'],
    queryFn: () => api.requests({ limit: 100, sort: '-timestamp' }),
    refetchInterval: 15000,
  })
  const alerts = useQuery({
    queryKey: ['alerts', 'overview'],
    queryFn: () => api.alerts({ limit: 100, sort: '-timestamp' }),
    refetchInterval: 15000,
  })
  const chains = useQuery({
    queryKey: ['chains', 'overview'],
    queryFn: () => api.chains({ limit: 50, sort: '-last_seen' }),
    refetchInterval: 15000,
  })
  const actions = useQuery({
    queryKey: ['response-actions', 'overview'],
    queryFn: () => api.responseActions({ limit: 20 }),
    refetchInterval: 15000,
  })
  const models = useQuery({
    queryKey: ['models', 'active'],
    queryFn: () => api.models({ active: true }),
    refetchInterval: 30000,
  })

  return { summary, health, ready, requests, alerts, chains, actions, models }
}
