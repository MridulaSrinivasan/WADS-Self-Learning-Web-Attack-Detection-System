import { QueryClient, QueryClientProvider, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bell,
  Blocks,
  Brain,
  ChevronRight,
  Download,
  Eye,
  Filter,
  GitBranch,
  History,
  Lock,
  Menu,
  Pause,
  Play,
  RefreshCcw,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Wifi,
  WifiOff,
} from 'lucide-react'
import { type ReactNode, useEffect, useMemo, useState } from 'react'
import { BrowserRouter, Navigate, NavLink, Route, Routes } from 'react-router-dom'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { DataTable, type Column } from './components/DataTable'
import { Badge, Drawer, EmptyState, ErrorState, LoadingSkeleton, MethodBadge, RiskBadge, Section, Spinner, StatusBadge } from './components/ui'
import { formatDateTimeLocal, formatTimezoneLabel, localDateInputValue, localDayUtcRange, parseUtcTimestamp } from './dateTime.js'
import { useDashboardSocket } from './hooks/useWebSocket'
import { requestRiskDisplay } from './riskDisplay.js'
import { api } from './services/api'
import type {
  Alert,
  AttackChain,
  AuditLog,
  BlockedEntity,
  ModelArtifact,
  ModelMetric,
  ResponseAction,
  SystemSetting,
  TrafficRequest,
  WebSocketEvent,
} from './types/api'

const queryClient = new QueryClient()

const navItems = [
  { path: '/live', label: 'Live Monitor', icon: Activity },
  { path: '/history', label: 'History', icon: History },
  { path: '/alerts', label: 'Alerts', icon: ShieldAlert },
  { path: '/attack-chains', label: 'Attack Chains', icon: GitBranch },
  { path: '/models', label: 'Models', icon: Brain },
  { path: '/response-audit', label: 'Response & Audit', icon: Blocks },
  { path: '/analytics', label: 'Analytics', icon: BarChart3 },
  { path: '/settings', label: 'Settings', icon: Settings },
]

const categories = ['xss', 'sql_injection', 'brute_force', 'path_traversal', 'command_injection', 'ssrf', 'recon', 'normal']
const severities = ['low', 'medium', 'high', 'critical']

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <DashboardApp />
      </BrowserRouter>
    </QueryClientProvider>
  )
}

function DashboardApp() {
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [paused, setPaused] = useState(false)
  const socket = useDashboardSocket(paused)
  const client = useQueryClient()
  const health = useQuery({ queryKey: ['health'], queryFn: api.health, refetchInterval: 15000 })
  const settings = useQuery({ queryKey: ['settings'], queryFn: api.settings, refetchInterval: 30000 })
  const models = useQuery({ queryKey: ['models', 'active'], queryFn: () => api.models({ active: true }), refetchInterval: 30000 })

  useEffect(() => {
    const latest = socket.events[0]
    if (!latest) return
    const affected: Record<string, string[][]> = {
      traffic_created: [['requests'], ['analytics']],
      alert_created: [['alerts'], ['analytics']],
      risk_updated: [['requests'], ['analytics']],
      attack_chain_updated: [['chains'], ['analytics']],
      response_action_created: [['response-actions'], ['audits']],
      block_created: [['blocked-entities'], ['response-actions'], ['audits']],
      block_updated: [['blocked-entities'], ['response-actions'], ['audits']],
      settings_updated: [['settings']],
      model_status: [['models']],
    }
    affected[latest.type]?.forEach((queryKey) => {
      void client.invalidateQueries({ queryKey })
    })
  }, [client, socket.events])

  return (
    <div className="min-h-screen bg-[#080b10] text-zinc-100">
      <div className="flex min-h-screen">
        <Sidebar collapsed={collapsed} mobileOpen={mobileOpen} onCollapse={() => setCollapsed((value) => !value)} onCloseMobile={() => setMobileOpen(false)} />
        <div className="min-w-0 flex-1">
          <TopBar
            backendStatus={health.data?.status ?? (health.isError ? 'offline' : 'checking')}
            socketStatus={socket.status}
            responseMode={settingValue(settings.data?.items, 'response_mode') ?? 'unknown'}
            modelVersion={models.data?.items[0]?.version ?? 'none'}
            onRefresh={() => void client.invalidateQueries()}
            onMenu={() => setMobileOpen(true)}
          />
          <main className="mx-auto max-w-[1680px] px-4 py-5 md:px-6">
            <Routes>
              <Route path="/" element={<Navigate to="/live" replace />} />
              <Route path="/live" element={<LiveMonitorPage paused={paused} setPaused={setPaused} events={socket.events} />} />
              <Route path="/history" element={<HistoryPage />} />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/attack-chains" element={<AttackChainsPage />} />
              <Route path="/models" element={<ModelsPage />} />
              <Route path="/response-audit" element={<ResponseAuditPage />} />
              <Route path="/analytics" element={<AnalyticsPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/live" replace />} />
            </Routes>
          </main>
        </div>
      </div>
    </div>
  )
}

function Sidebar({
  collapsed,
  mobileOpen,
  onCollapse,
  onCloseMobile,
}: {
  collapsed: boolean
  mobileOpen: boolean
  onCollapse: () => void
  onCloseMobile: () => void
}) {
  const sidebar = (
    <aside className={`${collapsed ? 'md:w-20' : 'md:w-72'} flex h-full w-72 shrink-0 flex-col border-r border-white/10 bg-[#0c1118] transition-all`}>
      <div className="flex h-16 items-center justify-between border-b border-white/10 px-4">
        <div className="flex min-w-0 items-center gap-3">
          <div className="grid h-9 w-9 place-items-center rounded bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30">
            <Shield className="h-5 w-5" />
          </div>
          {!collapsed ? (
            <div className="min-w-0">
              <div className="font-semibold tracking-wide">WADS SOC</div>
              <div className="text-xs text-emerald-300">Monitoring active</div>
            </div>
          ) : null}
        </div>
        <button className="hidden rounded p-2 text-zinc-400 hover:bg-white/5 md:block" onClick={onCollapse} aria-label="Collapse sidebar">
          <ChevronRight className={`h-4 w-4 transition ${collapsed ? '' : 'rotate-180'}`} />
        </button>
      </div>
      <nav className="space-y-1 p-3" aria-label="Primary navigation">
        {navItems.map((item) => {
          const Icon = item.icon
          return (
            <NavLink
              key={item.path}
              to={item.path}
              onClick={onCloseMobile}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded px-3 py-2.5 text-sm transition ${isActive ? 'bg-cyan-500/12 text-cyan-100 ring-1 ring-cyan-500/20' : 'text-zinc-400 hover:bg-white/5 hover:text-zinc-100'}`
              }
              title={collapsed ? item.label : undefined}
            >
              <Icon className="h-4 w-4 shrink-0" />
              {!collapsed ? <span className="truncate">{item.label}</span> : null}
            </NavLink>
          )
        })}
      </nav>
    </aside>
  )
  return (
    <>
      <div className="hidden md:block">{sidebar}</div>
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 bg-black/60 md:hidden" onClick={onCloseMobile}>
          <div className="h-full" onClick={(event) => event.stopPropagation()}>
            {sidebar}
          </div>
        </div>
      ) : null}
    </>
  )
}

function TopBar({
  backendStatus,
  socketStatus,
  responseMode,
  modelVersion,
  onRefresh,
  onMenu,
}: {
  backendStatus: string
  socketStatus: string
  responseMode: string
  modelVersion: string
  onRefresh: () => void
  onMenu: () => void
}) {
  const [now, setNow] = useState(new Date())
  useEffect(() => {
    const interval = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(interval)
  }, [])
  return (
    <header className="sticky top-0 z-30 border-b border-white/10 bg-[#0a0f16]/95 px-4 py-3 backdrop-blur md:px-6">
      <div className="flex flex-wrap items-center gap-3">
        <button className="rounded p-2 text-zinc-400 hover:bg-white/5 md:hidden" onClick={onMenu} aria-label="Open navigation">
          <Menu className="h-5 w-5" />
        </button>
        <div className="mr-auto min-w-0">
          <div className="text-sm font-semibold text-zinc-100">Security Operations Console</div>
          <div className="text-xs text-zinc-500">{formatDateTimeLocal(now)} ({formatTimezoneLabel(now)})</div>
        </div>
        <StatusPill icon={<Server className="h-3 w-3" />} label="Backend" value={backendStatus} good={backendStatus === 'healthy'} />
        <StatusPill icon={socketStatus === 'connected' ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />} label="Socket" value={socketStatus} good={socketStatus === 'connected'} />
        <StatusPill icon={<Lock className="h-3 w-3" />} label="Mode" value={responseMode} good={responseMode === 'monitor_only'} />
        <StatusPill icon={<Brain className="h-3 w-3" />} label="Model" value={modelVersion} good={modelVersion !== 'none'} />
        <button className="btn" onClick={onRefresh}>
          <RefreshCcw className="h-4 w-4" />
          Refresh
        </button>
      </div>
    </header>
  )
}

function StatusPill({ icon, label, value, good }: { icon: ReactNode; label: string; value: string; good: boolean }) {
  return (
    <div className="inline-flex h-9 items-center gap-2 rounded border border-white/10 bg-white/[0.03] px-3 text-xs">
      <span className={good ? 'text-emerald-300' : 'text-amber-300'}>{icon}</span>
      <span className="text-zinc-500">{label}</span>
      <span className="max-w-32 truncate text-zinc-200">{value}</span>
    </div>
  )
}

function LiveMonitorPage({ paused, setPaused, events }: { paused: boolean; setPaused: (value: boolean) => void; events: WebSocketEvent[] }) {
  const [filters, setFilters] = useState<LiveFilters>(() => defaultLiveFilters())
  const [selected, setSelected] = useState<TrafficRequest | null>(null)
  const query = useMemo(() => liveQuery(filters), [filters])
  const requests = useQuery({ queryKey: ['requests', 'live', query], queryFn: () => api.requests(query), refetchInterval: paused ? false : 8000 })
  const rows = applyTrafficFilters(requests.data?.items ?? [], filters, true)
  return (
    <PageFrame
      title="Live Monitor"
      subtitle="Current-day traffic only. Older records move to History."
      action={<button className="btn" onClick={() => setPaused(!paused)}>{paused ? <Play className="h-4 w-4" /> : <Pause className="h-4 w-4" />}{paused ? 'Resume' : 'Pause'}</button>}
    >
      <KpiStrip rows={rows} />
      <QuickChips
        value={filters.quick}
        options={['All', 'High risk', 'Blocked', 'Attacks', 'Login failures', 'Admin probing']}
        onChange={(quick) => setFilters((current) => ({ ...current, quick }))}
      />
      <TrafficFilterPanel filters={filters} onChange={setFilters} todayOnly />
      <RealtimeStrip events={events} />
      <QueryState query={requests} />
      {!requests.isLoading && !requests.error ? <TrafficTable rows={rows} onSelect={setSelected} /> : null}
      {selected ? <RequestDetailsDrawer data={selected} onClose={() => setSelected(null)} /> : null}
    </PageFrame>
  )
}

function HistoryPage() {
  const [filters, setFilters] = useState<HistoryFilters>(() => defaultHistoryFilters())
  const [selected, setSelected] = useState<TrafficRequest | null>(null)
  const query = useMemo(() => historyQuery(filters), [filters])
  const requests = useQuery({ queryKey: ['requests', 'history', query], queryFn: () => api.requests(query) })
  const rows = applyTrafficFilters(requests.data?.items ?? [], filters, false)
  return (
    <PageFrame
      title="History"
      subtitle="Historical requests with focused filters and pagination."
      action={<button className="btn" disabled title="Export requires a backend export endpoint"><Download className="h-4 w-4" />Export</button>}
    >
      <TrafficFilterPanel filters={filters} onChange={setFilters} todayOnly={false} />
      <PaginationControls filters={filters} onChange={setFilters} total={requests.data?.total ?? 0} />
      <QueryState query={requests} />
      {!requests.isLoading && !requests.error ? <TrafficTable rows={rows} onSelect={setSelected} /> : null}
      {selected ? <RequestDetailsDrawer data={selected} onClose={() => setSelected(null)} /> : null}
    </PageFrame>
  )
}

function AlertsPage() {
  const [filters, setFilters] = useState(defaultAlertFilters)
  const [selected, setSelected] = useState<Alert | null>(null)
  const client = useQueryClient()
  const query = useMemo(
    () => ({
      limit: 100,
      sort: '-timestamp',
      status: filters.status,
      severity: filters.severity,
      category: filters.category,
      search: filters.search,
      date_from: filters.fromDate,
      date_to: filters.toDate,
    }),
    [filters],
  )
  const alerts = useQuery({ queryKey: ['alerts', query], queryFn: () => api.alerts(query), refetchInterval: 15000 })
  const action = useMutation({
    mutationFn: ({ id, name }: { id: string; name: string }) => api.alertAction(id, name, { notes: `Updated from SOC dashboard at ${new Date().toISOString()}` }),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['alerts'] }),
  })
  const rows = applyAlertFilters(alerts.data?.items ?? [], filters)
  return (
    <PageFrame title="Alerts" subtitle="Security alerts only, separate from raw traffic.">
      <AlertFilterPanel filters={filters} onChange={setFilters} />
      <QueryState query={alerts} />
      {!alerts.isLoading && !alerts.error ? <AlertTable rows={rows} onSelect={setSelected} onAction={(id, name) => action.mutate({ id, name })} busy={action.isPending} /> : null}
      {selected ? (
        <Drawer title="Alert details" onClose={() => setSelected(null)}>
          <DetailGrid
            data={{
              Severity: selected.severity,
              Status: selected.status,
              Category: selected.alert_type,
              'Risk score': selected.risk_score,
              Time: formatTime(selected.timestamp),
            }}
          />
          <Section title="Safe alert context">
            <DetailObject data={selected} />
          </Section>
        </Drawer>
      ) : null}
    </PageFrame>
  )
}

function AttackChainsPage() {
  const [filters, setFilters] = useState(defaultChainFilters)
  const [selected, setSelected] = useState<AttackChain | null>(null)
  const listQuery = useMemo(() => ({ limit: 50, sort: '-last_seen', status: filters.status }), [filters.status])
  const chains = useQuery({ queryKey: ['chains', listQuery], queryFn: () => api.chains(listQuery), refetchInterval: 15000 })
  const detail = useQuery({ queryKey: ['chains', selected?.id], queryFn: () => api.chain(selected?.id ?? ''), enabled: Boolean(selected?.id) })
  const rows = applyChainFilters(chains.data?.items ?? [], filters)
  return (
    <PageFrame title="Attack Chains" subtitle="Correlated activity timelines for presentation and investigation.">
      <ChainFilterPanel filters={filters} onChange={setFilters} />
      <QueryState query={chains} />
      {!chains.isLoading && !chains.error ? (
        rows.length ? <div className="grid gap-3 xl:grid-cols-2">{rows.map((chain) => <ChainCard key={chain.id} chain={chain} onSelect={setSelected} />)}</div> : <EmptyState title="No attack chains" detail="No correlated chains matched the current filters." />
      ) : null}
      {selected ? (
        <Drawer title="Attack chain timeline" onClose={() => setSelected(null)}>
          {detail.isLoading ? <LoadingSkeleton /> : <ChainDetail chain={detail.data ?? selected} />}
        </Drawer>
      ) : null}
    </PageFrame>
  )
}

function ModelsPage() {
  const [selected, setSelected] = useState<ModelArtifact | null>(null)
  const models = useQuery({ queryKey: ['models'], queryFn: () => api.models({ limit: 100 }), refetchInterval: 30000 })
  const runs = useQuery({ queryKey: ['training-runs'], queryFn: () => api.trainingRuns({ limit: 20 }) })
  const metrics = useQuery({ queryKey: ['model-metrics', selected?.id], queryFn: () => api.modelMetrics(selected?.id ?? ''), enabled: Boolean(selected?.id) })
  const active = models.data?.items.find((model) => model.is_active)
  const activeMetrics = useModelMetricMap(active)
  const rows = models.data?.items ?? []
  return (
    <PageFrame title="Models" subtitle="Real model registry and quality signals.">
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <Metric label="Active model" value={active?.model_name ?? 'Unavailable'} icon={Brain} tone={active ? 'good' : 'warn'} />
        <Metric label="Version" value={active?.version ?? 'none'} icon={GitBranch} tone="info" />
        <Metric label="Macro F1" value={formatMetric(activeMetrics.macro_f1)} icon={Activity} />
        <Metric label="Attack recall" value={formatMetric(activeMetrics.attack_recall ?? activeMetrics.recall)} icon={ShieldAlert} />
      </div>
      <div className="my-4 rounded border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-100">
        Anomaly model unavailable because no artifact passed the quality gate.
      </div>
      <QueryState query={models} />
      {!models.isLoading && !models.error ? <ModelTable rows={rows} onSelect={setSelected} /> : null}
      <Section title="Training history">
        <DataTable
          rows={runs.data?.items ?? []}
          columns={[
            { key: 'run', header: 'Run', render: (row) => row.run_name },
            { key: 'status', header: 'Status', render: (row) => <Badge tone={row.status === 'completed' ? 'good' : 'warn'}>{row.status}</Badge> },
            { key: 'dataset', header: 'Dataset', render: (row) => row.dataset_size },
            { key: 'created', header: 'Created', render: (row) => formatTime(row.created_at) },
          ]}
          empty="No training runs"
        />
      </Section>
      {selected ? (
        <Drawer title="Model metrics" onClose={() => setSelected(null)}>
          <DetailObject data={selected} />
          <Section title="Recorded metrics">{metrics.isLoading ? <LoadingSkeleton /> : <MetricTable rows={metrics.data?.items ?? []} />}</Section>
        </Drawer>
      ) : null}
    </PageFrame>
  )
}

function ResponseAuditPage() {
  const [tab, setTab] = useState<'actions' | 'blocks' | 'audit'>('actions')
  const [filters, setFilters] = useState(defaultResponseFilters)
  const actions = useQuery({ queryKey: ['response-actions'], queryFn: () => api.responseActions({ limit: 100 }), refetchInterval: 15000 })
  const blocks = useQuery({ queryKey: ['blocked-entities'], queryFn: () => api.blocks({ limit: 100 }), refetchInterval: 15000 })
  const audits = useQuery({ queryKey: ['audits'], queryFn: () => api.auditLogs({ limit: 100 }), refetchInterval: 15000 })
  return (
    <PageFrame title="Response & Audit" subtitle="Operational actions, blocks, and audit trail in one compact workspace.">
      <ResponseFilterPanel filters={filters} onChange={setFilters} />
      <Tabs value={tab} onChange={setTab} items={[['actions', 'Response Actions'], ['blocks', 'Blocked Entities'], ['audit', 'Audit Logs']]} />
      {tab === 'actions' ? <ActionTable rows={applyActionFilters(actions.data?.items ?? [], filters)} query={actions} /> : null}
      {tab === 'blocks' ? <BlockedTable rows={applyBlockFilters(blocks.data?.items ?? [], filters)} query={blocks} /> : null}
      {tab === 'audit' ? <AuditTable rows={applyAuditFilters(audits.data?.items ?? [], filters)} query={audits} /> : null}
    </PageFrame>
  )
}

function AnalyticsPage() {
  const requests = useQuery({ queryKey: ['analytics', 'requests'], queryFn: () => api.requests({ limit: 500, sort: '-timestamp' }), refetchInterval: 30000 })
  const alerts = useQuery({ queryKey: ['analytics', 'alerts'], queryFn: () => api.alerts({ limit: 500, sort: '-timestamp' }), refetchInterval: 30000 })
  const rows = requests.data?.items ?? []
  const alertRows = alerts.data?.items ?? []
  return (
    <PageFrame title="Analytics" subtitle="Charts and comparison tables only.">
      <QueryState query={requests} />
      {!requests.isLoading && !requests.error ? (
        <>
          <div className="grid gap-4 xl:grid-cols-2">
            <ChartPanel title="Risk trend"><LineChartView data={riskTrend(rows)} /></ChartPanel>
            <ChartPanel title="Attack category distribution"><PieChartView data={groupCount(alertRows, 'alert_type')} /></ChartPanel>
            <ChartPanel title="Top risky endpoints"><BarChartView data={topRiskyEndpoints(rows)} /></ChartPanel>
            <ChartPanel title="Normal vs suspicious traffic"><BarChartView data={normalVsSuspicious(rows)} /></ChartPanel>
            <ChartPanel title="Model vs rule detection"><BarChartView data={modelVsRule(rows)} /></ChartPanel>
            <ChartPanel title="Decision mix"><PieChartView data={groupCount(rows, 'decision')} /></ChartPanel>
          </div>
          <Section title="Request risk vs session risk">
            <DataTable
              rows={rows.slice(0, 40)}
              columns={[
                { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
                { key: 'path', header: 'Path', render: (row) => row.path },
                { key: 'request', header: 'Request risk', render: (row) => <RequestRiskCell row={row} /> },
                { key: 'session', header: 'Session risk', render: (row) => <RiskBadge value={Number(row.session_risk_score ?? 0)} /> },
                { key: 'source', header: 'Source risk', render: (row) => <RiskBadge value={Number(row.entity_risk_score ?? 0)} /> },
              ]}
              empty="No comparison data"
            />
          </Section>
        </>
      ) : null}
    </PageFrame>
  )
}

function SettingsPage() {
  const client = useQueryClient()
  const [drafts, setDrafts] = useState<Record<string, string>>({})
  const [message, setMessage] = useState<string | null>(null)
  const settings = useQuery({ queryKey: ['settings'], queryFn: api.settings })
  const saveOne = useMutation({
    mutationFn: ({ key, value }: { key: string; value: string }) => api.updateSetting(key, value),
    onSuccess: () => {
      setMessage('Settings saved')
      void client.invalidateQueries({ queryKey: ['settings'] })
    },
    onError: (error) => setMessage(error instanceof Error ? error.message : 'Settings save failed'),
  })
  const saveMany = useMutation({
    mutationFn: async (values: Record<string, string>) => {
      for (const [key, value] of Object.entries(values)) await api.updateSetting(key, value)
    },
    onSuccess: () => {
      setDrafts({})
      setMessage('Demo mode applied')
      void client.invalidateQueries({ queryKey: ['settings'] })
    },
    onError: (error) => setMessage(error instanceof Error ? error.message : 'Demo mode update failed'),
  })
  const resetRecommended = { response_mode: 'monitor_only', block_enabled: 'false', block_threshold: '80', temporary_block_minutes: '5', ml_enabled: 'true' }
  const strictDemo = { response_mode: 'strict', block_enabled: 'true', block_threshold: '60', temporary_block_minutes: '5' }
  const monitorDemo = { response_mode: 'monitor_only', block_enabled: 'false', block_threshold: '80' }
  const visible = safeSettings(settings.data?.items ?? [])
  return (
    <PageFrame
      title="Settings"
      subtitle="Safe demo configuration only. Secrets and internal tokens are hidden."
      action={
        <div className="flex flex-wrap gap-2">
          <button className="btn" onClick={() => saveMany.mutate(resetRecommended)} disabled={saveMany.isPending}>Reset demo defaults</button>
          <button className="btn" onClick={() => saveMany.mutate(strictDemo)} disabled={saveMany.isPending}>Apply Strict Demo Mode</button>
          <button className="btn" onClick={() => saveMany.mutate(monitorDemo)} disabled={saveMany.isPending}>Apply Monitor Demo Mode</button>
        </div>
      }
    >
      {message ? <div className="mb-3 rounded border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-sm text-cyan-100">{message}</div> : null}
      <QueryState query={settings} />
      {!settings.isLoading && !settings.error ? (
        <div className="grid gap-4 xl:grid-cols-3">
          <SettingsGroup title="Detection and risk" keys={['ml_enabled', 'rule_weight', 'behavior_weight', 'ml_weight', 'normal_request_risk_cap', 'ml_attack_probability_threshold']} rows={visible} drafts={drafts} setDrafts={setDrafts} onSave={(key, value) => saveOne.mutate({ key, value })} busy={saveOne.isPending} />
          <SettingsGroup title="Response policy" keys={['response_mode', 'block_enabled', 'block_threshold', 'temporary_block_minutes', 'critical_override']} rows={visible} drafts={drafts} setDrafts={setDrafts} onSave={(key, value) => saveOne.mutate({ key, value })} busy={saveOne.isPending} />
          <SettingsGroup title="Dashboard" keys={['dashboard_refresh_seconds', 'dashboard_page_size', 'dashboard_show_low_risk', 'dashboard_theme']} rows={visible} drafts={drafts} setDrafts={setDrafts} onSave={(key, value) => saveOne.mutate({ key, value })} busy={saveOne.isPending} />
        </div>
      ) : null}
    </PageFrame>
  )
}

type LiveFilters = {
  quick: string
  search: string
  method: string
  status: string
  decision: string
  severity: string
  category: string
  source: string
  startTime: string
  endTime: string
  pageSize: number
}

type HistoryFilters = LiveFilters & { fromDate: string; toDate: string; offset: number }
type AlertFilters = { status: string; severity: string; category: string; source: string; search: string; fromDate: string; toDate: string }
type ChainFilters = { status: string; severity: string; source: string; fromDate: string; toDate: string }
type ResponseFilters = { actionType: string; status: string; entity: string; search: string; fromDate: string; toDate: string }

function defaultLiveFilters(): LiveFilters {
  return { quick: 'All', search: '', method: '', status: '', decision: '', severity: '', category: '', source: '', startTime: '00:00', endTime: '23:59', pageSize: 100 }
}

function defaultHistoryFilters(): HistoryFilters {
  const yesterday = new Date()
  yesterday.setDate(yesterday.getDate() - 1)
  return { ...defaultLiveFilters(), fromDate: '', toDate: ymd(yesterday), offset: 0 }
}

function defaultAlertFilters(): AlertFilters {
  return { status: '', severity: '', category: '', source: '', search: '', fromDate: '', toDate: '' }
}

function defaultChainFilters(): ChainFilters {
  return { status: '', severity: '', source: '', fromDate: '', toDate: '' }
}

function defaultResponseFilters(): ResponseFilters {
  return { actionType: '', status: '', entity: '', search: '', fromDate: '', toDate: '' }
}

function liveQuery(filters: LiveFilters) {
  const { startUtc, endUtc } = localDayUtcRange()
  return {
    limit: filters.pageSize,
    sort: '-timestamp',
    date_from: startUtc,
    date_to: endUtc,
    method: filters.method,
    decision: filters.decision,
    category: filters.category,
    status_code: /^\d{3}$/.test(filters.status) ? Number(filters.status) : undefined,
    min_risk: filters.severity === 'critical' ? 80 : filters.severity === 'high' ? 60 : filters.severity === 'medium' ? 30 : undefined,
    source: filters.source,
    path_search: filters.search,
  }
}

function historyQuery(filters: HistoryFilters) {
  return {
    limit: filters.pageSize,
    offset: filters.offset,
    sort: '-timestamp',
    date_from: filters.fromDate,
    date_to: filters.toDate,
    method: filters.method,
    decision: filters.decision,
    category: filters.category,
    status_code: /^\d{3}$/.test(filters.status) ? Number(filters.status) : undefined,
    source: filters.source,
    path_search: filters.search,
  }
}

function TrafficFilterPanel<T extends LiveFilters | HistoryFilters>({ filters, onChange, todayOnly }: { filters: T; onChange: (value: T) => void; todayOnly: boolean }) {
  return (
    <div className="mb-4 rounded border border-white/10 bg-white/[0.025] p-3">
      <div className="mb-3 flex items-center gap-2 text-xs font-medium uppercase text-zinc-500"><Filter className="h-3 w-3" />Filters</div>
      <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-5">
        {!todayOnly ? <Input label="From date" type="date" value={(filters as HistoryFilters).fromDate} onChange={(fromDate) => onChange({ ...filters, fromDate } as T)} /> : null}
        {!todayOnly ? <Input label="To date" type="date" value={(filters as HistoryFilters).toDate} onChange={(toDate) => onChange({ ...filters, toDate } as T)} /> : null}
        {todayOnly ? <Input label="Start time" type="time" value={filters.startTime} onChange={(startTime) => onChange({ ...filters, startTime })} /> : null}
        {todayOnly ? <Input label="End time" type="time" value={filters.endTime} onChange={(endTime) => onChange({ ...filters, endTime })} /> : null}
        <Input label="Path/query" value={filters.search} onChange={(search) => onChange({ ...filters, search })} placeholder="/login, admin, q=" />
        <Select label="Method" value={filters.method} onChange={(method) => onChange({ ...filters, method })} options={['', 'GET', 'POST', 'PUT', 'DELETE', 'PATCH']} />
        <Input label="Status code" value={filters.status} onChange={(status) => onChange({ ...filters, status })} placeholder="200, 403, 5" />
        <Select label="Decision" value={filters.decision} onChange={(decision) => onChange({ ...filters, decision })} options={['', 'allowed', 'blocked']} />
        <Select label="Severity" value={filters.severity} onChange={(severity) => onChange({ ...filters, severity })} options={['', ...severities]} />
        <Select label="Category" value={filters.category} onChange={(category) => onChange({ ...filters, category })} options={['', ...categories]} />
        <Input label="Source/session" value={filters.source} onChange={(source) => onChange({ ...filters, source })} placeholder="fingerprint" />
        <Select label="Page size" value={String(filters.pageSize)} onChange={(pageSize) => onChange({ ...filters, pageSize: Number(pageSize) })} options={['25', '50', '100', '250']} />
      </div>
    </div>
  )
}

function AlertFilterPanel({ filters, onChange }: { filters: AlertFilters; onChange: (value: AlertFilters) => void }) {
  return (
    <div className="mb-4 grid gap-2 rounded border border-white/10 bg-white/[0.025] p-3 md:grid-cols-2 xl:grid-cols-6">
      <Select label="Status" value={filters.status} onChange={(status) => onChange({ ...filters, status })} options={['', 'open', 'acknowledged', 'resolved']} />
      <Select label="Severity" value={filters.severity} onChange={(severity) => onChange({ ...filters, severity })} options={['', ...severities]} />
      <Select label="Category" value={filters.category} onChange={(category) => onChange({ ...filters, category })} options={['', ...categories]} />
      <Input label="From" type="date" value={filters.fromDate} onChange={(fromDate) => onChange({ ...filters, fromDate })} />
      <Input label="To" type="date" value={filters.toDate} onChange={(toDate) => onChange({ ...filters, toDate })} />
      <Input label="Search/source" value={filters.search} onChange={(search) => onChange({ ...filters, search })} />
    </div>
  )
}

function ChainFilterPanel({ filters, onChange }: { filters: ChainFilters; onChange: (value: ChainFilters) => void }) {
  return (
    <div className="mb-4 grid gap-2 rounded border border-white/10 bg-white/[0.025] p-3 md:grid-cols-2 xl:grid-cols-5">
      <Select label="Status" value={filters.status} onChange={(status) => onChange({ ...filters, status })} options={['', 'active', 'investigating', 'closed']} />
      <Select label="Severity" value={filters.severity} onChange={(severity) => onChange({ ...filters, severity })} options={['', ...severities]} />
      <Input label="From" type="date" value={filters.fromDate} onChange={(fromDate) => onChange({ ...filters, fromDate })} />
      <Input label="To" type="date" value={filters.toDate} onChange={(toDate) => onChange({ ...filters, toDate })} />
      <Input label="Source/session" value={filters.source} onChange={(source) => onChange({ ...filters, source })} />
    </div>
  )
}

function ResponseFilterPanel({ filters, onChange }: { filters: ResponseFilters; onChange: (value: ResponseFilters) => void }) {
  return (
    <div className="mb-4 grid gap-2 rounded border border-white/10 bg-white/[0.025] p-3 md:grid-cols-2 xl:grid-cols-6">
      <Input label="From" type="date" value={filters.fromDate} onChange={(fromDate) => onChange({ ...filters, fromDate })} />
      <Input label="To" type="date" value={filters.toDate} onChange={(toDate) => onChange({ ...filters, toDate })} />
      <Input label="Action type" value={filters.actionType} onChange={(actionType) => onChange({ ...filters, actionType })} />
      <Input label="Status" value={filters.status} onChange={(status) => onChange({ ...filters, status })} />
      <Input label="Entity/source" value={filters.entity} onChange={(entity) => onChange({ ...filters, entity })} />
      <Input label="Search" value={filters.search} onChange={(search) => onChange({ ...filters, search })} />
    </div>
  )
}

function QuickChips({ value, options, onChange }: { value: string; options: string[]; onChange: (value: string) => void }) {
  return (
    <div className="mb-3 flex flex-wrap gap-2">
      {options.map((option) => (
        <button key={option} className={`rounded-full border px-3 py-1 text-xs ${value === option ? 'border-cyan-500/60 bg-cyan-500/15 text-cyan-100' : 'border-white/10 bg-white/[0.03] text-zinc-400 hover:text-zinc-100'}`} onClick={() => onChange(option)}>
          {option}
        </button>
      ))}
    </div>
  )
}

function KpiStrip({ rows }: { rows: TrafficRequest[] }) {
  const blocked = rows.filter((row) => decision(row) === 'blocked').length
  const high = rows.filter((row) => risk(row) >= 60).length
  const attacks = rows.filter((row) => category(row) !== 'normal').length
  return (
    <div className="mb-4 grid gap-3 md:grid-cols-2 xl:grid-cols-4">
      <Metric label="Today requests" value={rows.length} icon={Activity} />
      <Metric label="High risk" value={high} icon={AlertTriangle} tone={high ? 'warn' : 'good'} />
      <Metric label="Blocked" value={blocked} icon={Lock} tone={blocked ? 'bad' : 'good'} />
      <Metric label="Attacks" value={attacks} icon={ShieldAlert} tone={attacks ? 'bad' : 'good'} />
    </div>
  )
}

function TrafficTable({ rows, onSelect }: { rows: TrafficRequest[]; onSelect: (row: TrafficRequest) => void }) {
  const columns: Column<TrafficRequest>[] = [
    { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
    { key: 'method', header: 'Method', render: (row) => <MethodBadge method={row.method} /> },
    { key: 'path', header: 'Path', render: (row) => row.path, className: 'min-w-56' },
    { key: 'status', header: 'Status', render: (row) => <StatusBadge status={trafficStatus(row)} /> },
    { key: 'risk', header: 'Request risk', render: (row) => <RequestRiskCell row={row} /> },
    { key: 'category', header: 'Category', render: (row) => <Badge tone={category(row) === 'normal' ? 'neutral' : 'warn'}>{category(row)}</Badge> },
    { key: 'decision', header: 'Decision', render: (row) => <Badge tone={decision(row) === 'blocked' ? 'bad' : 'good'}>{decision(row)}</Badge> },
    { key: 'source', header: 'Source/session', render: (row) => `${short(row.source_ip_fingerprint)} / ${short(row.session_id)}` },
    { key: 'model', header: 'Model prediction', render: (row) => modelPrediction(row) },
    { key: 'action', header: 'Action', render: () => <span className="inline-flex items-center gap-1 text-cyan-300"><Eye className="h-3 w-3" />Details</span> },
  ]
  return <DataTable rows={rows} columns={columns} onRowClick={onSelect} empty="No traffic records matched these filters" />
}

function RequestRiskCell({ row }: { row: TrafficRequest }) {
  const display = requestRiskDisplay(row)
  if (display.kind === 'score') return <RiskBadge value={display.value} />
  return <Badge tone="neutral">{display.label}</Badge>
}

function RequestDetailsDrawer({ data, onClose }: { data: TrafficRequest; onClose: () => void }) {
  const metadata = data.metadata ?? {}
  const ml = isRecord(metadata.ml_prediction) ? metadata.ml_prediction : null
  return (
    <Drawer title="Request details" onClose={onClose}>
      <DetailGrid
        data={{
          'Request risk': risk(data),
          'Session risk': data.session_risk_score ?? 0,
          'Source risk': data.entity_risk_score ?? 0,
          Category: category(data),
          Decision: decision(data),
          Source: data.source_ip_fingerprint,
          Session: data.session_id,
        }}
      />
      <Section title="Detection evidence">
        <DetailObject data={{ rule_detections: metadata.detection_categories ?? [], behavior_detections: metadata.behavior_detections ?? [], risk_components: metadata.risk_components ?? {} }} />
      </Section>
      <Section title="ML prediction">
        <DetailObject data={ml ?? { available: false }} />
      </Section>
      <Section title="Redacted request metadata">
        <DetailObject data={data} />
      </Section>
    </Drawer>
  )
}

function AlertTable({ rows, onSelect, onAction, busy }: { rows: Alert[]; onSelect: (row: Alert) => void; onAction: (id: string, action: string) => void; busy: boolean }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
        { key: 'severity', header: 'Severity', render: (row) => <Badge tone={severityTone(row.severity)}>{row.severity}</Badge> },
        { key: 'title', header: 'Title', render: (row) => row.summary, className: 'min-w-64' },
        { key: 'category', header: 'Category', render: (row) => <Badge tone="info">{row.alert_type}</Badge> },
        { key: 'risk', header: 'Risk score', render: (row) => <RiskBadge value={row.risk_score} /> },
        { key: 'source', header: 'Source/session', render: (row) => short(String(row.details?.source_ip_fingerprint ?? row.request_id)) },
        { key: 'status', header: 'Status', render: (row) => <Badge tone={row.status === 'OPEN' ? 'warn' : 'good'}>{row.status}</Badge> },
        {
          key: 'actions',
          header: 'Actions',
          render: (row) => (
            <div className="flex flex-wrap gap-1">
              <button className="btn" disabled={busy} onClick={(event) => { event.stopPropagation(); onAction(row.id, 'acknowledge') }}>Ack</button>
              <button className="btn" disabled={busy} onClick={(event) => { event.stopPropagation(); onAction(row.id, 'investigate') }}>Investigate</button>
              <button className="btn" disabled={busy} onClick={(event) => { event.stopPropagation(); onAction(row.id, 'resolve') }}>Resolve</button>
            </div>
          ),
        },
      ]}
      onRowClick={onSelect}
      empty="No security alerts"
    />
  )
}

function ChainCard({ chain, onSelect }: { chain: AttackChain; onSelect: (chain: AttackChain) => void }) {
  const stages = chain.stages?.length ? chain.stages : inferredStages(chain)
  return (
    <button className="rounded border border-white/10 bg-white/[0.025] p-4 text-left hover:border-cyan-500/40" onClick={() => onSelect(chain)}>
      <div className="mb-3 flex items-start justify-between gap-3">
        <div>
          <div className="font-semibold text-zinc-100">{chain.title}</div>
          <div className="mt-1 text-xs text-zinc-500">{short(chain.id)} · {short(chain.source_entity_fingerprint)}</div>
        </div>
        <RiskBadge value={chain.risk_score} />
      </div>
      <div className="mb-3 flex flex-wrap gap-2">
        <Badge tone={severityTone(chain.severity)}>{chain.severity}</Badge>
        <Badge tone={chain.status === 'active' ? 'warn' : 'good'}>{chain.status}</Badge>
        <Badge tone="info">{Math.round(chain.confidence * 100)}% confidence</Badge>
      </div>
      <div className="space-y-2">
        {stages.slice(0, 6).map((stage, index) => (
          <div key={`${stage.stage}-${index}`} className="flex items-center gap-2 text-sm text-zinc-300">
            <span className="h-2 w-2 rounded-full bg-cyan-400" />
            <span>{stage.stage}</span>
          </div>
        ))}
      </div>
      <div className="mt-3 flex justify-between text-xs text-zinc-500">
        <span>First {formatTime(chain.first_seen)}</span>
        <span>Last {formatTime(chain.last_seen)}</span>
      </div>
    </button>
  )
}

function ChainDetail({ chain }: { chain: AttackChain }) {
  const stages = chain.stages?.length ? chain.stages : inferredStages(chain)
  return (
    <div className="space-y-4">
      <DetailGrid data={{ 'Chain ID': chain.id, 'Session/source': chain.source_entity_fingerprint, Status: chain.status, 'Total risk': chain.risk_score, 'First seen': formatTime(chain.first_seen), 'Last seen': formatTime(chain.last_seen) }} />
      <Section title="Timeline">
        <div className="space-y-3">
          {stages.map((stage, index) => (
            <div key={`${stage.stage}-${index}`} className="border-l-2 border-cyan-700 pl-3">
              <div className="font-medium">{stage.stage}</div>
              <div className="text-sm text-zinc-500">evidence {stage.evidence_count} · confidence {Math.round(stage.confidence * 100)}%</div>
            </div>
          ))}
        </div>
      </Section>
    </div>
  )
}

function ModelTable({ rows, onSelect }: { rows: ModelArtifact[]; onSelect: (row: ModelArtifact) => void }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'model', header: 'Model', render: (row) => row.model_name },
        { key: 'version', header: 'Version', render: (row) => row.version },
        { key: 'type', header: 'Type', render: (row) => row.model_type },
        { key: 'date', header: 'Training date', render: (row) => formatTime(row.created_at) },
        { key: 'status', header: 'Status', render: (row) => <Badge tone={row.is_active ? 'good' : 'neutral'}>{row.status}</Badge> },
        { key: 'active', header: 'Active', render: (row) => row.is_active ? 'yes' : 'no' },
      ]}
      onRowClick={onSelect}
      empty="No model artifacts"
    />
  )
}

function MetricTable({ rows }: { rows: ModelMetric[] }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'name', header: 'Metric', render: (row) => row.metric_name },
        { key: 'value', header: 'Value', render: (row) => row.metric_value.toFixed(4) },
        { key: 'type', header: 'Type', render: (row) => row.metric_type },
        { key: 'dataset', header: 'Dataset', render: (row) => row.dataset_size },
        { key: 'recorded', header: 'Recorded', render: (row) => formatTime(row.recorded_at) },
      ]}
      empty="No model metrics"
    />
  )
}

function ActionTable({ rows, query }: { rows: ResponseAction[]; query: { isLoading: boolean; error: unknown } }) {
  return (
    <>
      <QueryState query={query} />
      {!query.isLoading && !query.error ? (
        <DataTable
          rows={rows}
          columns={[
            { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
            { key: 'action', header: 'Action type', render: (row) => row.action_type },
            { key: 'entity', header: 'Entity', render: (row) => short(row.entity_fingerprint) },
            { key: 'reason', header: 'Reason', render: (row) => row.reason },
            { key: 'status', header: 'Status', render: (row) => <Badge tone={row.status === 'completed' ? 'good' : 'warn'}>{row.status}</Badge> },
            { key: 'expiry', header: 'Expiry', render: (row) => String(row.details?.expires_at ?? 'none') },
          ]}
          empty="No response actions"
        />
      ) : null}
    </>
  )
}

function BlockedTable({ rows, query }: { rows: BlockedEntity[]; query: { isLoading: boolean; error: unknown } }) {
  const client = useQueryClient()
  const unblock = useMutation({ mutationFn: api.unblock, onSuccess: () => void client.invalidateQueries({ queryKey: ['blocked-entities'] }) })
  return (
    <>
      <QueryState query={query} />
      {!query.isLoading && !query.error ? (
        <DataTable
          rows={rows}
          columns={[
            { key: 'entity', header: 'Entity fingerprint', render: (row) => short(row.entity_fingerprint) },
            { key: 'type', header: 'Entity type', render: (row) => row.entity_type },
            { key: 'reason', header: 'Reason', render: (row) => row.reason },
            { key: 'blocked', header: 'Blocked at', render: (row) => formatTime(row.blocked_at) },
            { key: 'expires', header: 'Expires at', render: (row) => row.expires_at ? formatTime(row.expires_at) : 'manual' },
            { key: 'status', header: 'Status', render: (row) => <Badge tone={row.is_active ? 'bad' : 'good'}>{row.is_active ? 'active' : 'expired'}</Badge> },
            { key: 'action', header: 'Action', render: (row) => <button className="btn" disabled={!row.is_active || unblock.isPending} onClick={() => unblock.mutate(row.entity_fingerprint)}>{unblock.isPending ? <Spinner /> : null}Unblock</button> },
          ]}
          empty="No blocked entities"
        />
      ) : null}
    </>
  )
}

function AuditTable({ rows, query }: { rows: AuditLog[]; query: { isLoading: boolean; error: unknown } }) {
  return (
    <>
      <QueryState query={query} />
      {!query.isLoading && !query.error ? (
        <DataTable
          rows={rows}
          columns={[
            { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
            { key: 'actor', header: 'Actor', render: (row) => row.actor },
            { key: 'action', header: 'Action', render: (row) => row.action_type },
            { key: 'resource', header: 'Resource', render: (row) => `${row.resource_type}:${short(row.resource_id)}` },
            { key: 'status', header: 'Status', render: (row) => <Badge tone={row.status === 'success' ? 'good' : 'warn'}>{row.status}</Badge> },
            { key: 'details', header: 'Details', render: (row) => JSON.stringify(row.details ?? {}).slice(0, 80) },
          ]}
          empty="No audit logs"
        />
      ) : null}
    </>
  )
}

function SettingsGroup({
  title,
  keys,
  rows,
  drafts,
  setDrafts,
  onSave,
  busy,
}: {
  title: string
  keys: string[]
  rows: SystemSetting[]
  drafts: Record<string, string>
  setDrafts: (updater: (current: Record<string, string>) => Record<string, string>) => void
  onSave: (key: string, value: string) => void
  busy: boolean
}) {
  const selected = keys.map((key) => rows.find((row) => row.key === key) ?? ({ id: key, key, value: '', description: 'Backend setting unavailable' } as SystemSetting))
  return (
    <section className="rounded border border-white/10 bg-white/[0.025] p-4">
      <h2 className="mb-3 text-sm font-semibold uppercase text-zinc-400">{title}</h2>
      <div className="space-y-3">
        {selected.map((row) => (
          <div key={row.key}>
            <label className="mb-1 block text-xs text-zinc-500">{row.key}</label>
            <div className="flex gap-2">
              <SettingInput setting={row} value={drafts[row.key] ?? row.value} onChange={(value) => setDrafts((current) => ({ ...current, [row.key]: value }))} />
              <button className="btn shrink-0" disabled={busy || !row.id} onClick={() => onSave(row.key, drafts[row.key] ?? row.value)}>Save</button>
            </div>
            <p className="mt-1 text-xs text-zinc-600">{row.description}</p>
          </div>
        ))}
      </div>
    </section>
  )
}

function SettingInput({ setting, value, onChange }: { setting: SystemSetting; value: string; onChange: (value: string) => void }) {
  if (setting.key === 'response_mode') return <Select compact label="" value={value} onChange={onChange} options={['monitor_only', 'alert_only', 'temporary_block', 'strict']} />
  if (setting.key === 'dashboard_theme') return <Select compact label="" value={value} onChange={onChange} options={['dark', 'system']} />
  if (['ml_enabled', 'block_enabled', 'critical_override', 'dashboard_show_low_risk'].includes(setting.key)) return <Select compact label="" value={value} onChange={onChange} options={['true', 'false']} />
  return <input className="h-9 min-w-0 flex-1 rounded border border-white/10 bg-[#0b1118] px-3 text-sm text-zinc-100 outline-none focus:border-cyan-600" value={value} onChange={(event) => onChange(event.target.value)} />
}

function Metric({ label, value, icon: Icon, tone = 'neutral' }: { label: string; value: string | number; icon: typeof Activity; tone?: 'neutral' | 'good' | 'warn' | 'bad' | 'info' }) {
  return (
    <div className="rounded border border-white/10 bg-white/[0.025] p-4">
      <div className="flex items-center justify-between">
        <span className="text-sm text-zinc-500">{label}</span>
        <Badge tone={tone}><Icon className="h-3 w-3" /></Badge>
      </div>
      <div className="mt-3 truncate text-2xl font-semibold text-zinc-100">{value}</div>
    </div>
  )
}

function PageFrame({ title, subtitle, children, action }: { title: string; subtitle?: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div>
      <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">{title}</h1>
          {subtitle ? <p className="mt-1 text-sm text-zinc-500">{subtitle}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </div>
  )
}

function Input({ label, value, onChange, placeholder, type = 'text' }: { label: string; value: string; onChange: (value: string) => void; placeholder?: string; type?: string }) {
  return (
    <label className="block">
      {label ? <span className="mb-1 block text-xs text-zinc-500">{label}</span> : null}
      <div className="relative">
        {type === 'text' ? <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-600" /> : null}
        <input className={`h-9 w-full rounded border border-white/10 bg-[#0b1118] px-3 text-sm text-zinc-100 outline-none focus:border-cyan-600 ${type === 'text' ? 'pl-9' : ''}`} type={type} value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} />
      </div>
    </label>
  )
}

function Select({ label, value, onChange, options, compact = false }: { label: string; value: string; onChange: (value: string) => void; options: string[]; compact?: boolean }) {
  return (
    <label className={compact ? 'min-w-0 flex-1' : 'block'}>
      {label ? <span className="mb-1 block text-xs text-zinc-500">{label}</span> : null}
      <select className="h-9 w-full rounded border border-white/10 bg-[#0b1118] px-3 text-sm text-zinc-100 outline-none focus:border-cyan-600" value={value} onChange={(event) => onChange(event.target.value)}>
        {options.map((option) => <option key={option} value={option}>{option || 'Any'}</option>)}
      </select>
    </label>
  )
}

function Tabs<T extends string>({ value, onChange, items }: { value: T; onChange: (value: T) => void; items: Array<[T, string]> }) {
  return (
    <div className="mb-4 inline-flex rounded border border-white/10 bg-white/[0.025] p-1">
      {items.map(([id, label]) => <button key={id} className={`rounded px-3 py-1.5 text-sm ${value === id ? 'bg-cyan-500/15 text-cyan-100' : 'text-zinc-400'}`} onClick={() => onChange(id)}>{label}</button>)}
    </div>
  )
}

function PaginationControls({ filters, onChange, total }: { filters: HistoryFilters; onChange: (value: HistoryFilters) => void; total: number }) {
  return (
    <div className="mb-3 flex items-center justify-between text-sm text-zinc-500">
      <span>{total} records</span>
      <div className="flex gap-2">
        <button className="btn" disabled={filters.offset === 0} onClick={() => onChange({ ...filters, offset: Math.max(0, filters.offset - filters.pageSize) })}>Previous</button>
        <button className="btn" disabled={filters.offset + filters.pageSize >= total} onClick={() => onChange({ ...filters, offset: filters.offset + filters.pageSize })}>Next</button>
      </div>
    </div>
  )
}

function QueryState({ query }: { query: { isLoading: boolean; error: unknown } }) {
  if (query.isLoading) return <LoadingSkeleton rows={6} />
  if (query.error) return <ErrorState error={query.error} />
  return null
}

function RealtimeStrip({ events }: { events: WebSocketEvent[] }) {
  if (!events.length) return null
  return (
    <div className="mb-3 flex flex-wrap gap-2">
      {events.slice(0, 5).map((event, index) => <Badge key={`${event.timestamp}-${index}`} tone="info"><Bell className="h-3 w-3" />{event.type}</Badge>)}
    </div>
  )
}

function ChartPanel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="h-80 rounded border border-white/10 bg-white/[0.025] p-4">
      <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold uppercase text-zinc-400"><SlidersHorizontal className="h-3 w-3" />{title}</h2>
      {children}
    </section>
  )
}

function LineChartView({ data }: { data: Array<{ name: string; value: number }> }) {
  if (data.length === 0) return <EmptyState title="No chart data" />
  return (
    <ResponsiveContainer width="100%" height="85%">
      <LineChart data={data}>
        <CartesianGrid stroke="#25303a" />
        <XAxis dataKey="name" stroke="#a1a1aa" />
        <YAxis stroke="#a1a1aa" allowDecimals={false} />
        <Tooltip contentStyle={{ background: '#0b1118', border: '1px solid #25303a' }} />
        <Line type="monotone" dataKey="value" stroke="#22d3ee" strokeWidth={2} dot={false} />
      </LineChart>
    </ResponsiveContainer>
  )
}

function BarChartView({ data }: { data: Array<{ name: string; value: number }> }) {
  if (data.length === 0) return <EmptyState title="No chart data" />
  return (
    <ResponsiveContainer width="100%" height="85%">
      <BarChart data={data.slice(0, 8)}>
        <CartesianGrid stroke="#25303a" />
        <XAxis dataKey="name" stroke="#a1a1aa" />
        <YAxis stroke="#a1a1aa" allowDecimals={false} />
        <Tooltip contentStyle={{ background: '#0b1118', border: '1px solid #25303a' }} />
        <Bar dataKey="value" fill="#34d399" radius={[3, 3, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
}

function PieChartView({ data }: { data: Array<{ name: string; value: number }> }) {
  if (data.length === 0) return <EmptyState title="No chart data" />
  const colors = ['#22d3ee', '#34d399', '#f59e0b', '#ef4444', '#a78bfa', '#fb7185']
  return (
    <ResponsiveContainer width="100%" height="85%">
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" outerRadius={92} label>
          {data.map((entry, index) => <Cell key={entry.name} fill={colors[index % colors.length]} />)}
        </Pie>
        <Tooltip contentStyle={{ background: '#0b1118', border: '1px solid #25303a' }} />
      </PieChart>
    </ResponsiveContainer>
  )
}

function DetailGrid({ data }: { data: Record<string, unknown> }) {
  return (
    <div className="grid gap-2 md:grid-cols-2">
      {Object.entries(data).map(([key, value]) => (
        <div key={key} className="rounded border border-white/10 bg-white/[0.025] p-3">
          <div className="text-xs uppercase text-zinc-500">{key}</div>
          <div className="mt-1 break-all text-sm text-zinc-100">{String(value ?? 'none')}</div>
        </div>
      ))}
    </div>
  )
}

function DetailObject({ data }: { data: unknown }) {
  return <pre className="overflow-auto rounded border border-white/10 bg-[#0b1118] p-3 text-xs text-zinc-300">{safeJson(data)}</pre>
}

function applyTrafficFilters<T extends LiveFilters | HistoryFilters>(rows: TrafficRequest[], filters: T, todayOnly: boolean) {
  const today = ymd(new Date())
  return rows.filter((row) => {
    const date = parseUtcTimestamp(row.timestamp)
    const rowDate = ymd(date)
    if (todayOnly && rowDate !== today) return false
    if (!todayOnly && rowDate >= today && !(filters as HistoryFilters).fromDate) return false
    if (todayOnly) {
      const hm = date.toTimeString().slice(0, 5)
      if (filters.startTime && hm < filters.startTime) return false
      if (filters.endTime && hm > filters.endTime) return false
    }
    if (filters.search && !contains(`${row.path} ${row.url}`, filters.search)) return false
    if (filters.method && row.method !== filters.method) return false
    if (filters.status && !String(trafficStatus(row)).startsWith(filters.status)) return false
    if (filters.decision && decision(row) !== filters.decision) return false
    if (filters.severity && severityForRisk(risk(row)) !== filters.severity) return false
    if (filters.category && category(row) !== filters.category) return false
    if (filters.source && !contains(`${row.source_ip_fingerprint} ${row.session_id}`, filters.source)) return false
    if (filters.quick === 'High risk' && risk(row) < 60) return false
    if (filters.quick === 'Blocked' && decision(row) !== 'blocked') return false
    if (filters.quick === 'Attacks' && category(row) === 'normal') return false
    if (filters.quick === 'Login failures' && !(contains(row.path, 'login') && String(trafficStatus(row)).startsWith('4'))) return false
    if (filters.quick === 'Admin probing' && !contains(row.path, 'admin')) return false
    return true
  })
}

function applyAlertFilters(rows: Alert[], filters: AlertFilters) {
  return rows.filter((row) => {
    if (filters.category && !contains(row.alert_type, filters.category)) return false
    if (filters.source && !contains(String(row.details?.source_ip_fingerprint ?? row.request_id), filters.source)) return false
    if (filters.search && !contains(`${row.summary} ${row.alert_type} ${row.severity} ${row.status}`, filters.search)) return false
    if (!dateInRange(row.timestamp, filters.fromDate, filters.toDate)) return false
    return true
  })
}

function applyChainFilters(rows: AttackChain[], filters: ChainFilters) {
  return rows.filter((row) => {
    if (filters.severity && row.severity !== filters.severity) return false
    if (filters.source && !contains(row.source_entity_fingerprint, filters.source)) return false
    if (!dateInRange(row.last_seen, filters.fromDate, filters.toDate)) return false
    return true
  })
}

function applyActionFilters(rows: ResponseAction[], filters: ResponseFilters) {
  return rows.filter((row) => basicResponseMatch(`${row.action_type} ${row.reason}`, row.entity_fingerprint, row.status, row.timestamp, filters))
}

function applyBlockFilters(rows: BlockedEntity[], filters: ResponseFilters) {
  return rows.filter((row) => basicResponseMatch(`${row.reason} ${row.entity_type}`, row.entity_fingerprint, row.is_active ? 'active' : 'expired', row.blocked_at, filters))
}

function applyAuditFilters(rows: AuditLog[], filters: ResponseFilters) {
  return rows.filter((row) => basicResponseMatch(`${row.action_type} ${row.resource_type} ${row.actor}`, row.resource_id, row.status, row.timestamp, filters))
}

function basicResponseMatch(text: string, entity: string, status: string, timestamp: string, filters: ResponseFilters) {
  if (filters.actionType && !contains(text, filters.actionType)) return false
  if (filters.status && !contains(status, filters.status)) return false
  if (filters.entity && !contains(entity, filters.entity)) return false
  if (filters.search && !contains(`${text} ${entity} ${status}`, filters.search)) return false
  if (!dateInRange(timestamp, filters.fromDate, filters.toDate)) return false
  return true
}

function risk(row: TrafficRequest) {
  return Number(row.request_risk_score ?? row.risk_score ?? 0)
}

function decision(row: TrafficRequest) {
  return row.decision ?? (row.is_blocked ? 'blocked' : 'allowed')
}

function category(row: TrafficRequest) {
  const metadata = row.metadata ?? {}
  const direct = metadata.category ?? metadata.attack_category ?? metadata.primary_category
  if (typeof direct === 'string') return normalizeCategory(direct)
  const detections = metadata.detection_categories
  if (Array.isArray(detections) && detections.length) return normalizeCategory(String(detections[0]))
  return risk(row) >= 30 ? 'recon' : 'normal'
}

function modelPrediction(row: TrafficRequest) {
  const ml = isRecord(row.metadata?.ml_prediction) ? row.metadata?.ml_prediction : null
  const prediction = ml?.predicted_class ?? ml?.label ?? ml?.class
  return prediction ? <Badge tone={String(prediction).toLowerCase().includes('normal') ? 'good' : 'warn'}>{String(prediction)}</Badge> : <Badge tone="neutral">unavailable</Badge>
}

function trafficStatus(row: TrafficRequest): string | number {
  const metadataStatus = row.metadata?.response_status
  if (typeof row.status_label === 'string' || typeof row.status_label === 'number') return row.status_label
  if (typeof row.response_status === 'number') return row.response_status
  if (typeof metadataStatus === 'string' || typeof metadataStatus === 'number') return metadataStatus
  return 'connection error'
}

function riskTrend(rows: TrafficRequest[]) {
  const buckets = new Map<string, number[]>()
  rows.forEach((row) => {
    const key = parseUtcTimestamp(row.timestamp).toLocaleDateString()
    buckets.set(key, [...(buckets.get(key) ?? []), risk(row)])
  })
  return Array.from(buckets.entries()).map(([name, values]) => ({ name, value: Math.round(values.reduce((sum, value) => sum + value, 0) / values.length) })).reverse()
}

function topRiskyEndpoints(rows: TrafficRequest[]) {
  const scores = new Map<string, number>()
  rows.forEach((row) => scores.set(row.path, Math.max(scores.get(row.path) ?? 0, risk(row))))
  return Array.from(scores.entries()).map(([name, value]) => ({ name: truncate(name, 18), value: Math.round(value) })).sort((a, b) => b.value - a.value)
}

function normalVsSuspicious(rows: TrafficRequest[]) {
  return [
    { name: 'normal', value: rows.filter((row) => risk(row) < 30).length },
    { name: 'suspicious', value: rows.filter((row) => risk(row) >= 30).length },
  ]
}

function modelVsRule(rows: TrafficRequest[]) {
  const model = rows.filter((row) => isRecord(row.metadata?.ml_prediction)).length
  const rule = rows.filter((row) => Array.isArray(row.metadata?.detection_categories) && row.metadata?.detection_categories.length).length
  return [{ name: 'model', value: model }, { name: 'rules', value: rule }]
}

function groupCount<T extends Record<string, unknown>>(rows: T[], key: keyof T) {
  const counts = new Map<string, number>()
  rows.forEach((row) => {
    const value = String(row[key] ?? 'unknown')
    counts.set(value, (counts.get(value) ?? 0) + 1)
  })
  return Array.from(counts.entries()).map(([name, value]) => ({ name: truncate(name, 18), value })).sort((a, b) => b.value - a.value)
}

function useModelMetricMap(model?: ModelArtifact) {
  const metrics = useQuery({ queryKey: ['model-metrics', model?.id, 'active'], queryFn: () => api.modelMetrics(model?.id ?? ''), enabled: Boolean(model?.id) })
  return Object.fromEntries((metrics.data?.items ?? []).map((item) => [item.metric_name, item.metric_value]))
}

function inferredStages(chain: AttackChain) {
  const fallback = ['reconnaissance', 'failed login/brute force', 'injection attempt', 'XSS', 'SQLi', 'blocking action']
  const metadataStages = Array.isArray(chain.metadata?.stages) ? chain.metadata?.stages : fallback
  return metadataStages.map((stage, index) => ({ stage: String(stage), evidence_count: index + 1, confidence: chain.confidence }))
}

function safeSettings(rows: SystemSetting[]) {
  const allowed = new Set(['ml_enabled', 'rule_weight', 'behavior_weight', 'ml_weight', 'normal_request_risk_cap', 'ml_attack_probability_threshold', 'response_mode', 'block_enabled', 'block_threshold', 'temporary_block_minutes', 'critical_override', 'dashboard_refresh_seconds', 'dashboard_page_size', 'dashboard_show_low_risk', 'dashboard_theme'])
  return rows.filter((row) => allowed.has(row.key) && !isSecretSetting(row))
}

function settingValue(rows: SystemSetting[] | undefined, key: string) {
  return rows?.find((row) => row.key === key)?.value
}

function severityForRisk(value: number) {
  if (value >= 80) return 'critical'
  if (value >= 60) return 'high'
  if (value >= 30) return 'medium'
  return 'low'
}

function severityTone(value: string): 'neutral' | 'good' | 'warn' | 'bad' | 'info' {
  const normalized = value.toLowerCase()
  if (normalized.includes('critical') || normalized.includes('high')) return 'bad'
  if (normalized.includes('medium')) return 'warn'
  if (normalized.includes('low')) return 'info'
  return 'neutral'
}

function normalizeCategory(value: string) {
  const normalized = value.toLowerCase().replace(/[\s-]+/g, '_')
  if (normalized.includes('sql')) return 'sql_injection'
  if (normalized.includes('xss')) return 'xss'
  if (normalized.includes('brute') || normalized.includes('login')) return 'brute_force'
  if (normalized.includes('path') || normalized.includes('traversal')) return 'path_traversal'
  if (normalized.includes('command')) return 'command_injection'
  if (normalized.includes('ssrf')) return 'ssrf'
  if (normalized.includes('recon')) return 'recon'
  return categories.includes(normalized) ? normalized : 'normal'
}

function dateInRange(value: string, fromDate: string, toDate: string) {
  const date = ymd(parseUtcTimestamp(value))
  if (fromDate && date < fromDate) return false
  if (toDate && date > toDate) return false
  return true
}

function contains(value: string, search: string) {
  return value.toLowerCase().includes(search.toLowerCase())
}

function ymd(date: Date) {
  return localDateInputValue(date)
}

function short(value: string) {
  return value.length > 14 ? `${value.slice(0, 12)}...` : value
}

function truncate(value: string, length: number) {
  return value.length > length ? `${value.slice(0, length)}...` : value
}

function formatTime(value: string) {
  return formatDateTimeLocal(value)
}

function formatMetric(value: unknown) {
  return typeof value === 'number' ? value.toFixed(3) : 'unavailable'
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isSecretSetting(row: SystemSetting) {
  const key = row.key.toLowerCase()
  return ['password', 'token', 'secret', 'cookie', 'jwt', 'url'].some((part) => key.includes(part))
}

function safeJson(data: unknown) {
  return JSON.stringify(
    data,
    (key, value) => {
      const lowered = key.toLowerCase()
      if (['password', 'token', 'cookie', 'authorization', 'api_key', 'jwt', 'card', 'secret', 'request_body', 'response_body'].some((part) => lowered.includes(part))) return '[REDACTED]'
      return value
    },
    2,
  )
}

export default App
