import type { ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Loader2, X } from 'lucide-react'

export function Badge({ children, tone = 'neutral' }: { children: ReactNode; tone?: 'neutral' | 'good' | 'warn' | 'bad' | 'info' }) {
  const tones = {
    neutral: 'border-zinc-700 bg-zinc-900 text-zinc-300',
    good: 'border-emerald-700 bg-emerald-950 text-emerald-300',
    warn: 'border-amber-700 bg-amber-950 text-amber-300',
    bad: 'border-red-700 bg-red-950 text-red-300',
    info: 'border-cyan-700 bg-cyan-950 text-cyan-300',
  }
  return <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-medium ${tones[tone]}`}>{children}</span>
}

export function RiskBadge({ value }: { value: number }) {
  const tone = value >= 80 ? 'bad' : value >= 60 ? 'warn' : value >= 30 ? 'info' : 'good'
  return <Badge tone={tone}>{Math.round(value)} risk</Badge>
}

export function MethodBadge({ method }: { method: string }) {
  const tone = method === 'GET' ? 'good' : method === 'POST' ? 'info' : method === 'DELETE' ? 'bad' : 'warn'
  return <Badge tone={tone}>{method}</Badge>
}

export function StatusBadge({ status }: { status: number | string }) {
  const numeric = typeof status === 'number' ? status : Number(status)
  const tone = Number.isNaN(numeric)
    ? 'bad'
    : numeric >= 500
      ? 'bad'
      : numeric >= 400
        ? 'warn'
        : numeric >= 300
          ? 'info'
          : 'good'
  return <Badge tone={tone}>{status}</Badge>
}

export function LoadingSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2" aria-label="Loading">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="h-10 animate-pulse rounded bg-zinc-800" />
      ))}
    </div>
  )
}

export function EmptyState({ title, detail }: { title: string; detail?: string }) {
  return (
    <div className="flex min-h-32 flex-col items-center justify-center border border-dashed border-zinc-700 bg-zinc-950 p-6 text-center">
      <CheckCircle2 className="mb-2 h-5 w-5 text-zinc-500" />
      <p className="font-medium text-zinc-200">{title}</p>
      {detail ? <p className="mt-1 text-sm text-zinc-500">{detail}</p> : null}
    </div>
  )
}

export function ErrorState({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : 'Unable to load data'
  return (
    <div className="border border-red-900 bg-red-950/40 p-4 text-sm text-red-200">
      <div className="flex items-center gap-2 font-medium">
        <AlertTriangle className="h-4 w-4" />
        Request failed
      </div>
      <p className="mt-1 text-red-300">{message}</p>
    </div>
  )
}

export function Spinner() {
  return <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
}

export function Drawer({
  title,
  children,
  onClose,
}: {
  title: string
  children: ReactNode
  onClose: () => void
}) {
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/50" role="dialog" aria-modal="true">
      <div className="h-full w-full max-w-2xl overflow-y-auto border-l border-zinc-800 bg-zinc-950 p-5 shadow-xl">
        <div className="mb-4 flex items-center justify-between border-b border-zinc-800 pb-3">
          <h2 className="text-lg font-semibold text-zinc-100">{title}</h2>
          <button className="rounded p-2 text-zinc-400 hover:bg-zinc-900 hover:text-white" onClick={onClose} aria-label="Close details">
            <X className="h-5 w-5" />
          </button>
        </div>
        {children}
      </div>
    </div>
  )
}

export function Section({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <section className="border-t border-zinc-800 py-4">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-zinc-400">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  )
}
