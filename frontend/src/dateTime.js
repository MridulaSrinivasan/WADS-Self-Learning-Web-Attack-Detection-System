const DATE_TIME_FORMAT = {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  timeZoneName: 'short',
}

const TIME_FORMAT = {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  timeZoneName: 'short',
}

export function parseUtcTimestamp(timestamp) {
  if (timestamp instanceof Date) return timestamp
  if (typeof timestamp !== 'string') return new Date(Number.NaN)
  const trimmed = timestamp.trim()
  if (!trimmed) return new Date(Number.NaN)
  const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed)
  return new Date(hasZone ? trimmed : `${trimmed}Z`)
}

export function formatDateTimeLocal(timestamp) {
  const date = parseUtcTimestamp(timestamp)
  if (Number.isNaN(date.getTime())) return String(timestamp ?? '')
  return new Intl.DateTimeFormat(undefined, DATE_TIME_FORMAT).format(date)
}

export function formatTimeLocal(timestamp) {
  const date = parseUtcTimestamp(timestamp)
  if (Number.isNaN(date.getTime())) return String(timestamp ?? '')
  return new Intl.DateTimeFormat(undefined, TIME_FORMAT).format(date)
}

export function formatRelativeTime(timestamp, now = new Date()) {
  const date = parseUtcTimestamp(timestamp)
  if (Number.isNaN(date.getTime())) return String(timestamp ?? '')
  const seconds = Math.round((date.getTime() - now.getTime()) / 1000)
  const units = [
    ['year', 31536000],
    ['month', 2592000],
    ['day', 86400],
    ['hour', 3600],
    ['minute', 60],
    ['second', 1],
  ]
  const [unit, size] = units.find(([, size]) => Math.abs(seconds) >= size) ?? ['second', 1]
  return new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' }).format(
    Math.round(seconds / size),
    unit,
  )
}

export function formatTimezoneLabel(date = new Date()) {
  const parts = new Intl.DateTimeFormat(undefined, { timeZoneName: 'short' }).formatToParts(date)
  return parts.find((part) => part.type === 'timeZoneName')?.value ?? Intl.DateTimeFormat().resolvedOptions().timeZone
}

export function localDateInputValue(date) {
  const year = date.getFullYear()
  const month = String(date.getMonth() + 1).padStart(2, '0')
  const day = String(date.getDate()).padStart(2, '0')
  return `${year}-${month}-${day}`
}

export function localDayUtcRange(date = new Date()) {
  const start = new Date(date)
  start.setHours(0, 0, 0, 0)
  const end = new Date(date)
  end.setHours(23, 59, 59, 999)
  return { startUtc: start.toISOString(), endUtc: end.toISOString() }
}
