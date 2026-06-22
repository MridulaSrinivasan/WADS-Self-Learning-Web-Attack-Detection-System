import { QueryClient, QueryClientProvider, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AlertTriangle,
  Bell,
  Blocks,
  Brain,
  ChevronLeft,
  ChevronRight,
  Filter,
  Gauge,
  GitBranch,
  HeartPulse,
  ListChecks,
  Lock,
  Menu,
  Pause,
  Play,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Users,
  Wifi,
  WifiOff,
} from 'lucide-react'
import { useEffect, useState } from 'react'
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
import { useDashboardData } from './hooks/useApi'
import { useDashboardSocket } from './hooks/useWebSocket'
import { api } from './services/api'
import { requestRiskDisplay } from './riskDisplay.js'
import type {
  Alert,
  AttackChain,
  AuditLog,
  DetectionRule,
  EntityRisk,
  ModelArtifact,
  ResponseAction,
  SessionProfile,
  SystemSetting,
  TrafficRequest,
  WebSocketEvent,
} from './types/api'

const queryClient = new QueryClient()

type PageId =
  | 'overview'
  | 'traffic'
  | 'alerts'
  | 'chains'
  | 'risk'
  | 'rules'
  | 'models'
  | 'actions'
  | 'health'
  | 'settings'

const navItems: Array<{ id: PageId; label: string; icon: typeof Activity }> = [
  { id: 'overview', label: 'Overview', icon: Gauge },
  { id: 'traffic', label: 'Live Traffic', icon: Activity },
  { id: 'alerts', label: 'Alerts', icon: ShieldAlert },
  { id: 'chains', label: 'Attack Chains', icon: GitBranch },
  { id: 'risk', label: 'Sessions & Risk', icon: Users },
  { id: 'rules', label: 'Detection Rules', icon: ListChecks },
  { id: 'models', label: 'Models', icon: Brain },
  { id: 'actions', label: 'Response & Audit', icon: Blocks },
  { id: 'health', label: 'System Health', icon: HeartPulse },
  { id: 'settings', label: 'Settings', icon: Settings },
]

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <DashboardApp />
    </QueryClientProvider>
  )
}

function DashboardApp() {
  const [activePage, setActivePage] = useState<PageId>('overview')
  const [collapsed, setCollapsed] = useState(false)
  const [query, setQuery] = useState('')
  const [dateRange, setDateRange] = useState('24h')
  const [savedFilter, setSavedFilter] = useState('All')
  const [paused, setPaused] = useState(false)
  const socket = useDashboardSocket(paused)
  const client = useQueryClient()

  useEffect(() => {
    const latest = socket.events[0]
    if (!latest) return
    const affected: Record<string, string[][]> = {
      traffic_created: [['summary'], ['requests']],
      alert_created: [['summary'], ['alerts']],
      risk_updated: [['summary'], ['sessions'], ['entity-risks'], ['requests']],
      attack_chain_updated: [['summary'], ['chains']],
      response_action_created: [['summary'], ['response-actions'], ['actions'], ['audits']],
      block_created: [['summary'], ['entity-risks'], ['sessions'], ['actions'], ['audits']],
      block_updated: [['summary'], ['entity-risks'], ['sessions'], ['actions'], ['audits']],
      settings_updated: [['settings'], ['actions'], ['audits']],
      notification_read: [['settings']],
    }
    affected[latest.type]?.forEach((queryKey) => {
      void client.invalidateQueries({ queryKey })
    })
  }, [client, socket.events])

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      <div className="flex min-h-screen">
        <Sidebar activePage={activePage} collapsed={collapsed} onCollapse={() => setCollapsed((value) => !value)} onNavigate={setActivePage} />
        <div className="min-w-0 flex-1">
          <TopBar
            query={query}
            setQuery={setQuery}
            dateRange={dateRange}
            setDateRange={setDateRange}
            savedFilter={savedFilter}
            setSavedFilter={setSavedFilter}
            socketStatus={socket.status}
            events={socket.events}
          />
          <main className="mx-auto max-w-[1600px] px-4 py-4 md:px-6">
            <DemoNotice />
            {activePage === 'overview' && <Overview query={query} />}
            {activePage === 'traffic' && <LiveTraffic query={query} paused={paused} setPaused={setPaused} events={socket.events} />}
            {activePage === 'alerts' && <AlertsPage query={query} />}
            {activePage === 'chains' && <ChainsPage query={query} />}
            {activePage === 'risk' && <RiskPage query={query} />}
            {activePage === 'rules' && <RulesPage query={query} />}
            {activePage === 'models' && <ModelsPage query={query} />}
            {activePage === 'actions' && <ActionsPage query={query} />}
            {activePage === 'health' && <HealthPage events={socket.events} />}
            {activePage === 'settings' && <SettingsPage query={query} />}
          </main>
        </div>
      </div>
    </div>
  )
}

function Sidebar({
  activePage,
  collapsed,
  onCollapse,
  onNavigate,
}: {
  activePage: PageId
  collapsed: boolean
  onCollapse: () => void
  onNavigate: (page: PageId) => void
}) {
  return (
    <aside className={`${collapsed ? 'w-16' : 'w-64'} hidden border-r border-zinc-800 bg-zinc-950 transition-all md:block`}>
      <div className="flex h-14 items-center justify-between border-b border-zinc-800 px-3">
        <div className="flex items-center gap-2">
          <Shield className="h-6 w-6 text-cyan-400" />
          {!collapsed ? <span className="font-semibold">WADS SOC</span> : null}
        </div>
        <button className="rounded p-1 text-zinc-400 hover:bg-zinc-900" onClick={onCollapse} aria-label="Collapse sidebar">
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </button>
      </div>
      <nav className="space-y-1 p-2" aria-label="Primary">
        {navItems.map((item) => {
          const Icon = item.icon
          const active = item.id === activePage
          return (
            <button
              key={item.id}
              className={`flex w-full items-center gap-3 rounded px-3 py-2 text-left text-sm ${active ? 'bg-cyan-950 text-cyan-200' : 'text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100'}`}
              onClick={() => onNavigate(item.id)}
              title={collapsed ? item.label : undefined}
            >
              <Icon className="h-4 w-4 shrink-0" />
              {!collapsed ? <span>{item.label}</span> : null}
            </button>
          )
        })}
      </nav>
    </aside>
  )
}

function TopBar({
  query,
  setQuery,
  dateRange,
  setDateRange,
  savedFilter,
  setSavedFilter,
  socketStatus,
  events,
}: {
  query: string
  setQuery: (value: string) => void
  dateRange: string
  setDateRange: (value: string) => void
  savedFilter: string
  setSavedFilter: (value: string) => void
  socketStatus: string
  events: WebSocketEvent[]
}) {
  return (
    <header className="sticky top-0 z-30 border-b border-zinc-800 bg-zinc-950/95 px-4 py-3 backdrop-blur md:px-6">
      <div className="flex flex-wrap items-center gap-3">
        <button className="rounded p-2 text-zinc-400 hover:bg-zinc-900 md:hidden" aria-label="Open navigation">
          <Menu className="h-5 w-5" />
        </button>
        <div className="relative min-w-56 flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
          <input
            className="h-9 w-full rounded border border-zinc-800 bg-zinc-900 pl-9 pr-3 text-sm outline-none focus:border-cyan-700"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search sessions, paths, sources, alerts"
            aria-label="Global search"
          />
        </div>
        <select className="h-9 rounded border border-zinc-800 bg-zinc-900 px-3 text-sm" value={dateRange} onChange={(event) => setDateRange(event.target.value)} aria-label="Date range">
          <option value="1h">Last hour</option>
          <option value="24h">Last 24 hours</option>
          <option value="7d">Last 7 days</option>
          <option value="30d">Last 30 days</option>
        </select>
        <select className="h-9 rounded border border-zinc-800 bg-zinc-900 px-3 text-sm" value={savedFilter} onChange={(event) => setSavedFilter(event.target.value)} aria-label="Saved filter">
          <option>All</option>
          <option>High risk</option>
          <option>Open alerts</option>
          <option>Blocked</option>
        </select>
        <ConnectionIndicator status={socketStatus} />
        <NotificationCenter events={events} />
      </div>
    </header>
  )
}

function ConnectionIndicator({ status }: { status: string }) {
  const connected = status === 'connected'
  return (
    <Badge tone={connected ? 'good' : status === 'connecting' ? 'warn' : 'bad'}>
      {connected ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
      {status}
    </Badge>
  )
}

function NotificationCenter({ events }: { events: WebSocketEvent[] }) {
  const [open, setOpen] = useState(false)
  const [readAt, setReadAt] = useState<string | null>(null)
  const unread = readAt ? events.filter((event) => event.timestamp > readAt) : events
  return (
    <div className="relative">
      <button className="relative rounded border border-zinc-800 bg-zinc-900 p-2 text-zinc-300 hover:bg-zinc-800" onClick={() => setOpen((value) => !value)} aria-label="Notifications">
        <Bell className="h-4 w-4" />
        {unread.length ? <span className="absolute -right-1 -top-1 h-4 min-w-4 rounded-full bg-red-600 px-1 text-[10px] text-white">{unread.length}</span> : null}
      </button>
      {open ? (
        <div className="absolute right-0 mt-2 w-80 border border-zinc-800 bg-zinc-950 p-3 shadow-xl">
          <div className="mb-2 flex items-center justify-between">
            <p className="text-sm font-semibold">Notifications</p>
            <button className="btn" onClick={() => setReadAt(new Date().toISOString())}>Mark read</button>
          </div>
          {events.length === 0 ? <EmptyState title="No events received" /> : null}
          <div className="max-h-96 space-y-2 overflow-y-auto">
            {events.slice(0, 10).map((event, index) => (
              <div key={`${event.timestamp}-${index}`} className="border border-zinc-800 bg-zinc-900 p-2 text-xs">
                <div className="flex items-center justify-between">
                  <Badge tone="info">{event.type}</Badge>
                  <span className="text-zinc-500">{formatTime(event.timestamp)}</span>
                </div>
                <pre className="mt-2 overflow-hidden text-zinc-400">{JSON.stringify(event.data, null, 2).slice(0, 160)}</pre>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  )
}

function DemoNotice() {
  const demo = useQuery({ queryKey: ['requests', 'demo-banner'], queryFn: () => api.requests({ limit: 1, origin: 'demo_seed' }), refetchInterval: 30000 })
  if (!demo.data?.total) return null
  return (
    <div className="mb-4 border border-amber-900 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">
      Demo seed data is present and clearly marked. Live proxy records are labeled separately.
    </div>
  )
}

function Overview({ query }: { query: string }) {
  const data = useDashboardData()
  const requests = filterRows(data.requests.data?.items ?? [], query, ['id', 'path', 'session_id', 'source_ip_fingerprint'])
  const alerts = filterRows(data.alerts.data?.items ?? [], query, ['alert_type', 'summary', 'severity', 'status'])
  const chains = data.chains.data?.items ?? []
  const actions = data.actions.data?.items ?? []
  const activeModel = data.models.data?.items[0]
  const meanRisk = requests.length ? requests.reduce((sum, row) => sum + row.risk_score, 0) / requests.length : 0

  if (data.summary.isLoading) return <LoadingSkeleton rows={8} />
  if (data.summary.error) return <ErrorState error={data.summary.error} />

  return (
    <div className="space-y-4">
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <Metric label="Requests" value={data.summary.data?.requests ?? 0} icon={Activity} />
        <Metric label="Open alerts" value={data.summary.data?.alerts_open ?? 0} icon={ShieldAlert} tone="warn" />
        <Metric label="Active chains" value={data.summary.data?.attack_chains_active ?? 0} icon={GitBranch} tone="info" />
        <Metric label="Blocked entities" value={data.summary.data?.blocked_entities ?? 0} icon={Lock} tone="bad" />
        <Metric label="High-risk sessions" value={data.summary.data?.high_risk_sessions ?? 0} icon={Users} tone="warn" />
        <Metric label="Mean risk" value={Math.round(meanRisk)} icon={Gauge} tone={meanRisk >= 70 ? 'bad' : 'good'} />
        <Metric label="Active model" value={activeModel?.model_name ?? 'None'} icon={Brain} tone="info" />
        <Metric label="Service health" value={data.ready.data?.ready ? 'Ready' : 'Check'} icon={Server} tone={data.ready.data?.ready ? 'good' : 'warn'} />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <ChartPanel title="Attacks over time">
          <LineChartView data={timeSeries(alerts)} />
        </ChartPanel>
        <ChartPanel title="Alerts by severity">
          <PieChartView data={groupCount(alerts, 'severity')} />
        </ChartPanel>
        <ChartPanel title="Categories">
          <BarChartView data={groupCount(alerts, 'alert_type')} />
        </ChartPanel>
        <ChartPanel title="Top endpoints">
          <BarChartView data={topCount(requests.map((row) => row.path))} />
        </ChartPanel>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Section title="Recent alerts">
          <AlertTable rows={alerts.slice(0, 8)} />
        </Section>
        <Section title="Response actions">
          <ActionTable rows={actions.slice(0, 8)} />
        </Section>
      </div>
      <Section title="Top sources">
        <BarChartView data={topCount(requests.map((row) => row.source_ip_fingerprint.slice(0, 12)))} />
      </Section>
      <Section title="Active chains">
        <ChainTable rows={chains.slice(0, 8)} />
      </Section>
    </div>
  )
}

function Metric({ label, value, icon: Icon, tone = 'neutral' }: { label: string; value: string | number; icon: typeof Activity; tone?: 'neutral' | 'good' | 'warn' | 'bad' | 'info' }) {
  return (
    <div className="border border-zinc-800 bg-zinc-950 p-4">
      <div className="flex items-center justify-between">
        <span className="text-sm text-zinc-500">{label}</span>
        <Badge tone={tone}>
          <Icon className="h-3 w-3" />
        </Badge>
      </div>
      <div className="mt-3 truncate text-2xl font-semibold text-zinc-100">{value}</div>
    </div>
  )
}

function LiveTraffic({ query, paused, setPaused, events }: { query: string; paused: boolean; setPaused: (value: boolean) => void; events: WebSocketEvent[] }) {
  const [selected, setSelected] = useState<TrafficRequest | null>(null)
  const requests = useQuery({ queryKey: ['requests', query], queryFn: () => api.requests({ limit: 100, sort: '-timestamp' }), refetchInterval: paused ? false : 10000 })
  const rows = filterRows(requests.data?.items ?? [], query, ['id', 'path', 'session_id', 'source_ip_fingerprint'])
  const columns: Column<TrafficRequest>[] = [
    { key: 'id', header: 'Request ID', render: (row) => short(row.id) },
    { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
    { key: 'method', header: 'Method', render: (row) => <MethodBadge method={row.method} /> },
    { key: 'path', header: 'Path', render: (row) => row.path },
    { key: 'status', header: 'Status', render: (row) => <StatusBadge status={trafficStatus(row)} /> },
    { key: 'duration', header: 'Duration', render: (row) => `${Number(row.metadata?.processing_duration_ms ?? 0).toFixed(1)} ms` },
    { key: 'size', header: 'Size', render: (row) => `${row.metadata?.body_size ?? 0}` },
    { key: 'session', header: 'Session', render: (row) => short(row.session_id) },
    { key: 'source', header: 'Source', render: (row) => short(row.source_ip_fingerprint) },
    { key: 'risk', header: 'Request risk', render: (row) => <RequestRiskCell row={row} /> },
    { key: 'decision', header: 'Decision', render: (row) => <Badge tone={(row.decision ?? (row.is_blocked ? 'blocked' : 'allowed')) === 'blocked' ? 'bad' : 'good'}>{row.decision ?? (row.is_blocked ? 'blocked' : 'allowed')}</Badge> },
  ]
  return (
    <PageFrame title="Live Traffic" action={<button className="btn" onClick={() => setPaused(!paused)}>{paused ? <Play className="h-4 w-4" /> : <Pause className="h-4 w-4" />}{paused ? 'Resume' : 'Pause'}</button>}>
      <FilterBar />
      <RealtimeStrip events={events} />
      {requests.isLoading ? <LoadingSkeleton rows={8} /> : null}
      {requests.error ? <ErrorState error={requests.error} /> : null}
      {!requests.isLoading && !requests.error ? <DataTable rows={rows} columns={columns} onRowClick={setSelected} empty="No traffic records" /> : null}
      {selected ? <RequestDetailsDrawer data={selected} onClose={() => setSelected(null)} /> : null}
    </PageFrame>
  )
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
      <Section title="Risk overview">
        <DetailObject data={{
          'Request risk': data.request_risk_score,
          'Session risk': data.session_risk_score,
          'Source risk': data.entity_risk_score,
        }} />
      </Section>
      <Section title="Request risk explanation">
        <DetailObject data={{
          rule_detections: metadata.detection_categories ?? [],
          behavior_detections: metadata.behavior_detections ?? [],
          risk_components: metadata.risk_components ?? {},
        }} />
      </Section>
      <Section title="ML inference">
        {ml?.available === true ? (
          <DetailObject data={{
            predicted_class: ml.predicted_class,
            attack_probability: ml.attack_probability,
            anomaly_score: ml.anomaly_score,
            model_version: ml.model_version,
            inference_duration_ms: ml.inference_duration_ms,
          }} />
        ) : <div className="text-sm text-zinc-400">ML unavailable</div>}
      </Section>
      <Section title="Safe request telemetry"><DetailObject data={data} /></Section>
    </Drawer>
  )
}

function AlertsPage({ query }: { query: string }) {
  const [selected, setSelected] = useState<Alert | null>(null)
  const client = useQueryClient()
  const alerts = useQuery({ queryKey: ['alerts', query], queryFn: () => api.alerts({ limit: 100, sort: '-timestamp' }), refetchInterval: 15000 })
  const action = useMutation({
    mutationFn: ({ id, name }: { id: string; name: string }) => api.alertAction(id, name, { notes: `Updated from SOC dashboard at ${new Date().toISOString()}` }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['alerts'] }),
  })
  const rows = filterRows(alerts.data?.items ?? [], query, ['summary', 'alert_type', 'severity', 'status'])
  return (
    <PageFrame title="Alerts">
      {alerts.isLoading ? <LoadingSkeleton rows={8} /> : null}
      {alerts.error ? <ErrorState error={alerts.error} /> : null}
      {!alerts.isLoading && !alerts.error ? <AlertTable rows={rows} onSelect={setSelected} /> : null}
      {selected ? (
        <Drawer title="Alert details" onClose={() => setSelected(null)}>
          <DetailObject data={selected} />
          <div className="mt-4 flex flex-wrap gap-2">
            {['acknowledge', 'assign', 'investigate', 'resolve', 'false-positive'].map((name) => (
              <button key={name} className="btn" onClick={() => action.mutate({ id: selected.id, name })} disabled={action.isPending}>
                {action.isPending ? <Spinner /> : null}
                {name}
              </button>
            ))}
          </div>
        </Drawer>
      ) : null}
    </PageFrame>
  )
}

function ChainsPage({ query }: { query: string }) {
  const [selected, setSelected] = useState<AttackChain | null>(null)
  const client = useQueryClient()
  const chains = useQuery({ queryKey: ['chains', query], queryFn: () => api.chains({ limit: 100, sort: '-last_seen' }), refetchInterval: 15000 })
  const detail = useQuery({ queryKey: ['chain-detail', selected?.id], queryFn: () => api.chain(selected?.id || ''), enabled: Boolean(selected?.id) })
  const update = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) => api.updateChain(id, { status, notes: `Updated from dashboard at ${new Date().toISOString()}` }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['chains'] })
      void client.invalidateQueries({ queryKey: ['chain-detail'] })
    },
  })
  const rows = filterRows(chains.data?.items ?? [], query, ['title', 'source_entity_fingerprint', 'severity', 'status'])
  return (
    <PageFrame title="Attack Chains">
      {chains.isLoading ? <LoadingSkeleton rows={8} /> : null}
      {chains.error ? <ErrorState error={chains.error} /> : null}
      {!chains.isLoading && !chains.error ? <ChainTable rows={rows} onSelect={setSelected} /> : null}
      {selected ? (
        <Drawer title="Attack chain details" onClose={() => setSelected(null)}>
          {detail.isLoading ? <LoadingSkeleton rows={4} /> : <ChainDetail chain={detail.data || selected} />}
          <div className="mt-4 flex flex-wrap gap-2">
            {['active', 'investigating', 'closed'].map((status) => (
              <button key={status} className="btn" onClick={() => update.mutate({ id: selected.id, status })} disabled={update.isPending}>
                {update.isPending ? <Spinner /> : null}
                {status}
              </button>
            ))}
          </div>
        </Drawer>
      ) : null}
    </PageFrame>
  )
}

function RiskPage({ query }: { query: string }) {
  const client = useQueryClient()
  const sessions = useQuery({ queryKey: ['sessions'], queryFn: () => api.sessions({ limit: 100, sort: '-risk_score' }), refetchInterval: 15000 })
  const entities = useQuery({ queryKey: ['entity-risks'], queryFn: () => api.entityRisks({ limit: 100, sort: '-risk_score' }), refetchInterval: 15000 })
  const refreshRisk = () => {
    void client.invalidateQueries({ queryKey: ['entity-risks'] })
    void client.invalidateQueries({ queryKey: ['sessions'] })
    void client.invalidateQueries({ queryKey: ['actions'] })
  }
  const block = useMutation({ mutationFn: (entity: string) => api.block({ entity_fingerprint: entity, reason: 'dashboard block', minutes: 30 }), onSuccess: refreshRisk })
  const unblock = useMutation({ mutationFn: (entity: string) => api.unblock(entity), onSuccess: refreshRisk })
  const allow = useMutation({ mutationFn: (entity: string) => api.allowListEntity(entity), onSuccess: refreshRisk })
  const removeAllow = useMutation({ mutationFn: (entity: string) => api.removeAllowListEntity(entity), onSuccess: refreshRisk })
  const sessionRows = filterRows(sessions.data?.items ?? [], query, ['session_id_fingerprint'])
  const entityRows = filterRows(entities.data?.items ?? [], query, ['entity_fingerprint', 'entity_type'])
  return (
    <PageFrame title="Sessions and Entity Risk">
      <div className="grid gap-4 xl:grid-cols-2">
        <Section title="Sessions">
          {sessions.isLoading ? <LoadingSkeleton /> : <SessionTable rows={sessionRows} />}
        </Section>
        <Section title="Entities">
          {entities.isLoading ? <LoadingSkeleton /> : <EntityTable rows={entityRows} onBlock={(entity) => block.mutate(entity)} onUnblock={(entity) => unblock.mutate(entity)} onAllow={(entity) => allow.mutate(entity)} onRemoveAllow={(entity) => removeAllow.mutate(entity)} />}
        </Section>
      </div>
    </PageFrame>
  )
}

function RulesPage({ query }: { query: string }) {
  const client = useQueryClient()
  const rules = useQuery({ queryKey: ['rules'], queryFn: api.rules })
  const mutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => api.setRule(id, enabled),
    onSuccess: () => client.invalidateQueries({ queryKey: ['rules'] }),
  })
  const rows = filterRows(rules.data ?? [], query, ['rule_id', 'category', 'severity'])
  const columns: Column<DetectionRule>[] = [
    { key: 'rule', header: 'Rule', render: (row) => row.rule_id },
    { key: 'category', header: 'Category', render: (row) => row.category },
    { key: 'severity', header: 'Severity', render: (row) => <Badge tone={severityTone(row.severity)}>{row.severity}</Badge> },
    { key: 'confidence', header: 'Confidence', render: (row) => `${Math.round(row.confidence * 100)}%` },
    { key: 'mapping', header: 'Mapping', render: (row) => row.mitre || row.owasp || 'None' },
    { key: 'counts', header: 'Counts', render: () => 'Requires backend aggregate' },
    { key: 'enabled', header: 'Enabled', render: (row) => <button className="btn" onClick={() => mutation.mutate({ id: row.rule_id, enabled: !row.enabled })}>{row.enabled ? 'Disable' : 'Enable'}</button> },
  ]
  return <PageFrame title="Detection Rules">{rules.isLoading ? <LoadingSkeleton /> : <DataTable rows={rows} columns={columns} />}</PageFrame>
}

function ModelsPage({ query }: { query: string }) {
  const [selected, setSelected] = useState<ModelArtifact | null>(null)
  const client = useQueryClient()
  const [message, setMessage] = useState<string | null>(null)
  const models = useQuery({ queryKey: ['models'], queryFn: () => api.models({ limit: 100 }) })
  const metrics = useQuery({ queryKey: ['model-metrics', selected?.id], queryFn: () => api.modelMetrics(selected?.id || ''), enabled: Boolean(selected) })
  const runs = useQuery({ queryKey: ['training-runs'], queryFn: () => api.trainingRuns({ limit: 100 }) })
  const predictions = useQuery({ queryKey: ['model-predictions'], queryFn: () => api.requests({ limit: 500, sort: '-timestamp' }) })
  const refreshModels = () => void client.invalidateQueries({ queryKey: ['models'] })
  const activate = useMutation({
    mutationFn: (id: string) => api.activateModel(id),
    onSuccess: () => {
      setMessage('Model activated')
      refreshModels()
    },
    onError: (error) => setMessage(error instanceof Error ? error.message : 'Activation failed'),
  })
  const rollback = useMutation({
    mutationFn: (id: string) => api.rollbackModel(id),
    onSuccess: () => {
      setMessage('Model rolled back')
      refreshModels()
    },
    onError: (error) => setMessage(error instanceof Error ? error.message : 'Rollback failed'),
  })
  const rows = filterRows(models.data?.items ?? [], query, ['model_name', 'version', 'model_type', 'status'])
  const active = (models.data?.items ?? []).find((model) => model.is_active)
  const activePredictions = (predictions.data?.items ?? []).filter((request) => {
    const prediction = isRecord(request.metadata?.ml_prediction) ? request.metadata?.ml_prediction : null
    return prediction?.model_version === active?.version
  })
  const inferenceFailures = (predictions.data?.items ?? []).filter((request) => {
    const prediction = isRecord(request.metadata?.ml_prediction) ? request.metadata?.ml_prediction : null
    return prediction?.available === false
  }).length
  const columns: Column<ModelArtifact>[] = [
    { key: 'name', header: 'Model', render: (row) => row.model_name },
    { key: 'version', header: 'Version', render: (row) => row.version },
    { key: 'type', header: 'Type', render: (row) => row.model_type },
    { key: 'status', header: 'Status', render: (row) => <Badge tone={row.is_active ? 'good' : 'neutral'}>{row.status}</Badge> },
    { key: 'features', header: 'Feature count', render: () => 'Metadata file' },
    { key: 'created', header: 'Created', render: (row) => formatTime(row.created_at) },
  ]
  return (
    <PageFrame title="Models">
      {message ? <div className="mb-3 border border-cyan-800 bg-cyan-950/40 px-3 py-2 text-sm text-cyan-200">{message}</div> : null}
      {active ? (
        <div className="mb-4 grid gap-3 md:grid-cols-4">
          <Metric label="Active model" value={active.model_name} icon={Brain} tone="good" />
          <Metric label="Version" value={active.version} icon={GitBranch} tone="info" />
          <Metric label="Predictions" value={activePredictions.length} icon={Activity} />
          <Metric label="Inference failures" value={inferenceFailures} icon={AlertTriangle} tone={inferenceFailures ? 'warn' : 'good'} />
        </div>
      ) : <div className="mb-4 border border-amber-900 bg-amber-950/30 px-3 py-2 text-sm text-amber-200">ML unavailable</div>}
      <DataTable rows={rows} columns={columns} onRowClick={setSelected} empty="No model registry rows" />
      <Section title="Training history">
        <TrainingRunTable rows={runs.data?.items ?? []} />
      </Section>
      {selected ? (
        <Drawer title="Model metrics" onClose={() => setSelected(null)}>
          <DetailObject data={selected} />
          <Section title="Real metrics">
            {metrics.isLoading ? <LoadingSkeleton /> : <MetricTable rows={metrics.data?.items ?? []} />}
          </Section>
          <div className="mt-4 flex flex-wrap gap-2">
            <button className="btn" onClick={() => activate.mutate(selected.id)} disabled={activate.isPending || selected.is_active}>
              {activate.isPending ? <Spinner /> : null}
              Activate
            </button>
            <button className="btn" onClick={() => rollback.mutate(selected.id)} disabled={rollback.isPending || !selected.is_active}>
              {rollback.isPending ? <Spinner /> : null}
              Rollback
            </button>
          </div>
        </Drawer>
      ) : null}
    </PageFrame>
  )
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function ActionsPage({ query }: { query: string }) {
  const actions = useQuery({ queryKey: ['actions'], queryFn: () => api.responseActions({ limit: 100 }), refetchInterval: 15000 })
  const audits = useQuery({ queryKey: ['audits'], queryFn: () => api.auditLogs({ limit: 100 }), refetchInterval: 15000 })
  return (
    <PageFrame title="Response Actions and Audit Logs">
      <div className="grid gap-4 xl:grid-cols-2">
        <Section title="Response actions">
          <ActionTable rows={filterRows(actions.data?.items ?? [], query, ['action_type', 'entity_fingerprint', 'reason'])} />
        </Section>
        <Section title="Audit logs">
          <AuditTable rows={filterRows(audits.data?.items ?? [], query, ['action_type', 'resource_type', 'actor'])} />
        </Section>
      </div>
    </PageFrame>
  )
}

function HealthPage({ events }: { events: WebSocketEvent[] }) {
  const health = useQuery({ queryKey: ['health-page'], queryFn: api.health, refetchInterval: 10000 })
  const ready = useQuery({ queryKey: ['ready-page'], queryFn: api.ready, refetchInterval: 10000 })
  return (
    <PageFrame title="System Health">
      <div className="grid gap-4 md:grid-cols-3">
        <Metric label="Health" value={health.data?.status || 'unknown'} icon={HeartPulse} tone={health.data?.status === 'healthy' ? 'good' : 'warn'} />
        <Metric label="Readiness" value={ready.data?.ready ? 'ready' : 'not ready'} icon={Server} tone={ready.data?.ready ? 'good' : 'warn'} />
        <Metric label="WebSocket events" value={events.length} icon={Wifi} tone="info" />
      </div>
      <Section title="Recent system events">
        <DataTable
          rows={events}
          columns={[
            { key: 'type', header: 'Type', render: (row) => <Badge tone="info">{row.type}</Badge> },
            { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
            { key: 'data', header: 'Data', render: (row) => JSON.stringify(row.data).slice(0, 120) },
          ]}
          empty="No WebSocket events"
        />
      </Section>
    </PageFrame>
  )
}

function SettingsPage({ query }: { query: string }) {
  const client = useQueryClient()
  const [drafts, setDrafts] = useState<Record<string, string>>({})
  const [message, setMessage] = useState<string | null>(null)
  const settings = useQuery({ queryKey: ['settings'], queryFn: api.settings })
  const save = useMutation({
    mutationFn: ({ key, value }: { key: string; value: string }) => api.updateSetting(key, value),
    onSuccess: () => {
      setMessage('Setting saved')
      void client.invalidateQueries({ queryKey: ['settings'] })
    },
    onError: (error) => setMessage(error instanceof Error ? error.message : 'Setting save failed'),
  })
  const reset = useMutation({
    mutationFn: api.resetSettings,
    onSuccess: () => {
      setDrafts({})
      setMessage('Defaults restored')
      void client.invalidateQueries({ queryKey: ['settings'] })
    },
    onError: (error) => setMessage(error instanceof Error ? error.message : 'Reset failed'),
  })
  const rows = filterRows(settings.data?.items ?? [], query, ['key', 'description'])
  return (
    <PageFrame title="Settings" action={<button className="btn" onClick={() => reset.mutate()} disabled={reset.isPending}>{reset.isPending ? <Spinner /> : null}Reset defaults</button>}>
      {message ? <div className="mb-3 border border-cyan-800 bg-cyan-950/40 px-3 py-2 text-sm text-cyan-200">{message}</div> : null}
      <DataTable
        rows={rows}
        columns={[
          { key: 'key', header: 'Key', render: (row) => row.key },
          {
            key: 'value',
            header: 'Value',
            render: (row) =>
              isSecretSetting(row) ? (
                maskSetting(row)
              ) : (
                <input
                  className="h-8 w-full min-w-40 rounded border border-zinc-800 bg-zinc-900 px-2 text-sm"
                  value={drafts[row.key] ?? row.value}
                  onChange={(event) => setDrafts((current) => ({ ...current, [row.key]: event.target.value }))}
                />
              ),
          },
          { key: 'description', header: 'Description', render: (row) => row.description || '' },
          {
            key: 'save',
            header: 'Save',
            render: (row) => (
              <button className="btn" onClick={() => save.mutate({ key: row.key, value: drafts[row.key] ?? row.value })} disabled={save.isPending || isSecretSetting(row)}>
                {save.isPending ? <Spinner /> : null}
                Save
              </button>
            ),
          },
        ]}
        empty="No settings"
      />
    </PageFrame>
  )
}

function PageFrame({ title, children, action }: { title: string; children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold text-zinc-100">{title}</h1>
        {action}
      </div>
      {children}
    </div>
  )
}

function FilterBar() {
  return (
    <div className="mb-3 flex flex-wrap gap-2 border border-zinc-800 bg-zinc-950 p-3">
      <Badge tone="info"><Filter className="h-3 w-3" />Backend filters active</Badge>
      <Badge tone="neutral"><SlidersHorizontal className="h-3 w-3" />Sort newest first</Badge>
    </div>
  )
}

function RealtimeStrip({ events }: { events: WebSocketEvent[] }) {
  return (
    <div className="mb-3 flex flex-wrap gap-2">
      {events.slice(0, 5).map((event, index) => (
        <Badge key={`${event.timestamp}-${index}`} tone="info">{event.type}</Badge>
      ))}
    </div>
  )
}

function AlertTable({ rows, onSelect }: { rows: Alert[]; onSelect?: (row: Alert) => void }) {
  const columns: Column<Alert>[] = [
    { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
    { key: 'severity', header: 'Severity', render: (row) => <Badge tone={severityTone(row.severity)}>{row.severity}</Badge> },
    { key: 'status', header: 'Status', render: (row) => <Badge tone={row.status === 'OPEN' ? 'warn' : 'good'}>{row.status}</Badge> },
    { key: 'type', header: 'Type', render: (row) => row.alert_type },
    { key: 'summary', header: 'Summary', render: (row) => row.summary },
    { key: 'risk', header: 'Risk', render: (row) => <RiskBadge value={row.risk_score} /> },
  ]
  return <DataTable rows={rows} columns={columns} onRowClick={onSelect} empty="No alerts" />
}

function ChainTable({ rows, onSelect }: { rows: AttackChain[]; onSelect?: (row: AttackChain) => void }) {
  const columns: Column<AttackChain>[] = [
    { key: 'title', header: 'Chain', render: (row) => row.title },
    { key: 'severity', header: 'Severity', render: (row) => <Badge tone={severityTone(row.severity)}>{row.severity}</Badge> },
    { key: 'risk', header: 'Risk', render: (row) => <RiskBadge value={row.risk_score} /> },
    { key: 'status', header: 'Status', render: (row) => row.status },
    { key: 'source', header: 'Source', render: (row) => short(row.source_entity_fingerprint) },
    { key: 'last', header: 'Last seen', render: (row) => formatTime(row.last_seen) },
  ]
  return <DataTable rows={rows} columns={columns} onRowClick={onSelect} empty="No attack chains" />
}

function SessionTable({ rows }: { rows: SessionProfile[] }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'session', header: 'Session', render: (row) => short(row.session_id_fingerprint) },
        { key: 'requests', header: 'Requests', render: (row) => row.request_count },
        { key: 'errors', header: 'Errors', render: (row) => row.error_count },
        { key: 'anomaly', header: 'Anomaly', render: (row) => row.anomaly_score.toFixed(1) },
        { key: 'risk', header: 'Risk', render: (row) => <RiskBadge value={row.risk_score} /> },
        { key: 'blocked', header: 'Blocked', render: (row) => <Badge tone={row.is_blocked ? 'bad' : 'good'}>{row.is_blocked ? 'yes' : 'no'}</Badge> },
      ]}
      empty="No sessions"
    />
  )
}

function EntityTable({
  rows,
  onBlock,
  onUnblock,
  onAllow,
  onRemoveAllow,
}: {
  rows: EntityRisk[]
  onBlock?: (entity: string) => void
  onUnblock?: (entity: string) => void
  onAllow?: (entity: string) => void
  onRemoveAllow?: (entity: string) => void
}) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'entity', header: 'Entity', render: (row) => short(row.entity_fingerprint) },
        { key: 'type', header: 'Type', render: (row) => row.entity_type },
        { key: 'risk', header: 'Risk', render: (row) => <RiskBadge value={row.risk_score} /> },
        { key: 'allow', header: 'Allow-list', render: (row) => <Badge tone={row.is_whitelisted ? 'good' : 'neutral'}>{row.is_whitelisted ? 'yes' : 'no'}</Badge> },
        { key: 'block', header: 'Blocked', render: (row) => <Badge tone={row.is_blacklisted ? 'bad' : 'neutral'}>{row.is_blacklisted ? 'yes' : 'no'}</Badge> },
        {
          key: 'actions',
          header: 'Actions',
          render: (row) => (
            <div className="flex flex-wrap gap-1">
              <button className="btn" onClick={() => onBlock?.(row.entity_fingerprint)}>Block</button>
              <button className="btn" onClick={() => onUnblock?.(row.entity_fingerprint)}>Unblock</button>
              <button className="btn" onClick={() => (row.is_whitelisted ? onRemoveAllow?.(row.entity_fingerprint) : onAllow?.(row.entity_fingerprint))}>
                {row.is_whitelisted ? 'Remove allow' : 'Allow-list'}
              </button>
            </div>
          ),
        },
      ]}
      empty="No entity risk rows"
    />
  )
}

function ActionTable({ rows }: { rows: ResponseAction[] }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
        { key: 'action', header: 'Action', render: (row) => row.action_type },
        { key: 'entity', header: 'Entity', render: (row) => short(row.entity_fingerprint) },
        { key: 'status', header: 'Status', render: (row) => <Badge tone={row.status === 'completed' ? 'good' : 'warn'}>{row.status}</Badge> },
        { key: 'reason', header: 'Reason', render: (row) => row.reason },
      ]}
      empty="No response actions"
    />
  )
}

function AuditTable({ rows }: { rows: AuditLog[] }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'time', header: 'Time', render: (row) => formatTime(row.timestamp) },
        { key: 'action', header: 'Action', render: (row) => row.action_type },
        { key: 'resource', header: 'Resource', render: (row) => `${row.resource_type}:${short(row.resource_id)}` },
        { key: 'actor', header: 'Actor', render: (row) => row.actor },
        { key: 'status', header: 'Status', render: (row) => row.status },
      ]}
      empty="No audit logs"
    />
  )
}

function TrainingRunTable({ rows }: { rows: Array<{ run_name: string; status: string; dataset_size: number; training_duration_seconds: number; created_at: string }> }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'run', header: 'Run', render: (row) => row.run_name },
        { key: 'status', header: 'Status', render: (row) => row.status },
        { key: 'size', header: 'Dataset', render: (row) => row.dataset_size },
        { key: 'duration', header: 'Duration', render: (row) => `${row.training_duration_seconds}s` },
        { key: 'created', header: 'Created', render: (row) => formatTime(row.created_at) },
      ]}
      empty="No training runs"
    />
  )
}

function MetricTable({ rows }: { rows: Array<{ metric_name: string; metric_value: number; metric_type: string; dataset_size: number; recorded_at: string }> }) {
  return (
    <DataTable
      rows={rows}
      columns={[
        { key: 'name', header: 'Metric', render: (row) => row.metric_name },
        { key: 'value', header: 'Value', render: (row) => row.metric_value.toFixed(4) },
        { key: 'type', header: 'Type', render: (row) => row.metric_type },
        { key: 'size', header: 'Dataset', render: (row) => row.dataset_size },
        { key: 'time', header: 'Recorded', render: (row) => formatTime(row.recorded_at) },
      ]}
      empty="No model metrics"
    />
  )
}

function ChartPanel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="h-72 border border-zinc-800 bg-zinc-950 p-4">
      <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-zinc-400">{title}</h2>
      {children}
    </section>
  )
}

function LineChartView({ data }: { data: Array<{ name: string; value: number }> }) {
  if (data.length === 0) return <EmptyState title="No chart data" />
  return (
    <ResponsiveContainer width="100%" height="85%">
      <LineChart data={data}>
        <CartesianGrid stroke="#27272a" />
        <XAxis dataKey="name" stroke="#a1a1aa" />
        <YAxis stroke="#a1a1aa" allowDecimals={false} />
        <Tooltip contentStyle={{ background: '#09090b', border: '1px solid #27272a' }} />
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
        <CartesianGrid stroke="#27272a" />
        <XAxis dataKey="name" stroke="#a1a1aa" />
        <YAxis stroke="#a1a1aa" allowDecimals={false} />
        <Tooltip contentStyle={{ background: '#09090b', border: '1px solid #27272a' }} />
        <Bar dataKey="value" fill="#34d399" />
      </BarChart>
    </ResponsiveContainer>
  )
}

function PieChartView({ data }: { data: Array<{ name: string; value: number }> }) {
  if (data.length === 0) return <EmptyState title="No chart data" />
  const colors = ['#22d3ee', '#34d399', '#f59e0b', '#ef4444', '#a78bfa']
  return (
    <ResponsiveContainer width="100%" height="85%">
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" outerRadius={82} label>
          {data.map((entry, index) => (
            <Cell key={entry.name} fill={colors[index % colors.length]} />
          ))}
        </Pie>
        <Tooltip contentStyle={{ background: '#09090b', border: '1px solid #27272a' }} />
      </PieChart>
    </ResponsiveContainer>
  )
}

function ChainDetail({ chain }: { chain: AttackChain }) {
  return (
    <div className="space-y-4">
      <DetailObject data={chain} />
      <Section title="Timeline">
        <div className="space-y-3">
          {(chain.stages ?? []).map((stage) => (
            <div key={stage.id} className="border-l-2 border-cyan-700 pl-3">
              <div className="font-medium">{stage.stage}</div>
              <div className="text-sm text-zinc-500">
                {formatTime(stage.first_detected)} · evidence {stage.evidence_count} · confidence {Math.round(stage.confidence * 100)}%
              </div>
            </div>
          ))}
        </div>
      </Section>
    </div>
  )
}

function DetailObject({ data }: { data: unknown }) {
  return <pre className="overflow-auto border border-zinc-800 bg-zinc-900 p-3 text-xs text-zinc-300">{safeJson(data)}</pre>
}

function groupCount<T extends Record<string, unknown>>(rows: T[], key: keyof T) {
  return topCount(rows.map((row) => String(row[key] ?? 'unknown')))
}

function topCount(values: string[]) {
  const counts = new Map<string, number>()
  values.forEach((value) => counts.set(value || 'unknown', (counts.get(value || 'unknown') ?? 0) + 1))
  return Array.from(counts.entries())
    .map(([name, value]) => ({ name: name.length > 18 ? `${name.slice(0, 18)}…` : name, value }))
    .sort((a, b) => b.value - a.value)
}

function timeSeries(alerts: Alert[]) {
  const counts = new Map<string, number>()
  alerts.forEach((alert) => {
    const key = new Date(alert.timestamp).toLocaleDateString()
    counts.set(key, (counts.get(key) ?? 0) + 1)
  })
  return Array.from(counts.entries()).map(([name, value]) => ({ name, value }))
}

function filterRows<T extends Record<string, unknown>>(rows: T[], query: string, keys: Array<keyof T>) {
  if (!query.trim()) return rows
  const needle = query.toLowerCase()
  return rows.filter((row) => keys.some((key) => String(row[key] ?? '').toLowerCase().includes(needle)))
}

function short(value: string) {
  return value.length > 14 ? `${value.slice(0, 12)}…` : value
}

function formatTime(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function trafficStatus(row: TrafficRequest): string | number {
  const metadataStatus = row.metadata?.response_status
  if (typeof row.status_label === 'string' || typeof row.status_label === 'number') {
    return row.status_label
  }
  if (typeof row.response_status === 'number') return row.response_status
  if (typeof metadataStatus === 'string' || typeof metadataStatus === 'number') return metadataStatus
  return 'connection error'
}

function severityTone(value: string): 'neutral' | 'good' | 'warn' | 'bad' | 'info' {
  const normalized = value.toLowerCase()
  if (normalized.includes('critical') || normalized.includes('high')) return 'bad'
  if (normalized.includes('medium')) return 'warn'
  if (normalized.includes('low')) return 'info'
  return 'neutral'
}

function safeJson(data: unknown) {
  return JSON.stringify(
    data,
    (key, value) => {
      const lowered = key.toLowerCase()
      if (['password', 'token', 'cookie', 'authorization', 'api_key', 'jwt', 'card', 'secret', 'request_body', 'response_body'].some((part) => lowered.includes(part))) {
        return '[REDACTED]'
      }
      return value
    },
    2,
  )
}

function maskSetting(row: SystemSetting) {
  if (isSecretSetting(row)) return '[REDACTED]'
  return row.value
}

function isSecretSetting(row: SystemSetting) {
  const key = row.key.toLowerCase()
  return ['password', 'token', 'secret', 'cookie', 'jwt'].some((part) => key.includes(part))
}

export default App
