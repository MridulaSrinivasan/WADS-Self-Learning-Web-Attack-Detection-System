import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../services/api'
import type { WebSocketEvent } from '../types/api'

export function useDashboardSocket(paused: boolean) {
  const [status, setStatus] = useState<'connecting' | 'connected' | 'disconnected'>('connecting')
  const [events, setEvents] = useState<WebSocketEvent[]>([])
  const socketRef = useRef<WebSocket | null>(null)

  const wsUrl = useMemo(() => {
    const base = api.baseUrl.replace(/^http/, 'ws')
    return `${base}/api/v1/ws`
  }, [])

  useEffect(() => {
    let reconnectTimer: number | undefined
    let heartbeat: number | undefined
    let closed = false

    const connect = () => {
      setStatus('connecting')
      const socket = new WebSocket(wsUrl)
      socketRef.current = socket

      socket.onopen = () => {
        setStatus('connected')
        heartbeat = window.setInterval(() => {
          if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: 'ping' }))
        }, 25000)
      }

      socket.onmessage = (message) => {
        if (paused) return
        try {
          const event = JSON.parse(message.data) as WebSocketEvent
          setEvents((current) => [event, ...current].slice(0, 100))
        } catch {
          setEvents((current) => [
            {
              type: 'system_health',
              timestamp: new Date().toISOString(),
              data: { error: 'malformed websocket event' },
            },
            ...current,
          ])
        }
      }

      socket.onclose = () => {
        setStatus('disconnected')
        if (heartbeat) window.clearInterval(heartbeat)
        if (!closed) reconnectTimer = window.setTimeout(connect, 3000)
      }

      socket.onerror = () => setStatus('disconnected')
    }

    connect()

    return () => {
      closed = true
      if (heartbeat) window.clearInterval(heartbeat)
      if (reconnectTimer) window.clearTimeout(reconnectTimer)
      socketRef.current?.close()
    }
  }, [paused, wsUrl])

  return { status, events, clearEvents: () => setEvents([]) }
}
