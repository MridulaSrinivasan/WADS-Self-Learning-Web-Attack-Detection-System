import type { ReactNode } from 'react'
import { ArrowDownUp } from 'lucide-react'
import { EmptyState } from './ui'

export type Column<T> = {
  key: string
  header: string
  render: (row: T) => ReactNode
  className?: string
}

export function DataTable<T>({
  rows,
  columns,
  onRowClick,
  empty,
}: {
  rows: T[]
  columns: Column<T>[]
  onRowClick?: (row: T) => void
  empty?: string
}) {
  if (rows.length === 0) return <EmptyState title={empty || 'No records'} detail="The backend returned an empty result set." />

  return (
    <div className="overflow-x-auto border border-zinc-800">
      <table className="min-w-full table-fixed text-left text-sm">
        <thead className="bg-zinc-950 text-xs uppercase text-zinc-500">
          <tr>
            {columns.map((column) => (
              <th key={column.key} className={`px-3 py-2 font-medium ${column.className || ''}`}>
                <span className="inline-flex items-center gap-1">
                  {column.header}
                  <ArrowDownUp className="h-3 w-3" aria-hidden="true" />
                </span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-800">
          {rows.map((row, index) => (
            <tr
              key={index}
              className="bg-zinc-950/70 hover:bg-zinc-900"
              onClick={() => onRowClick?.(row)}
              tabIndex={onRowClick ? 0 : undefined}
            >
              {columns.map((column) => (
                <td key={column.key} className={`truncate px-3 py-2 text-zinc-200 ${column.className || ''}`}>
                  {column.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
