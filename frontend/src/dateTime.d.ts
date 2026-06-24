export function parseUtcTimestamp(timestamp: string | Date | null | undefined): Date
export function formatDateTimeLocal(timestamp: string | Date | null | undefined): string
export function formatTimeLocal(timestamp: string | Date | null | undefined): string
export function formatRelativeTime(
  timestamp: string | Date | null | undefined,
  now?: Date,
): string
export function formatTimezoneLabel(date?: Date): string
export function localDateInputValue(date: Date): string
export function localDayUtcRange(date?: Date): { startUtc: string; endUtc: string }
