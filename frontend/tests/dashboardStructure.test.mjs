import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8')

const requiredPages = [
  'Live Monitor',
  'History',
  'Alerts',
  'Attack Chains',
  'Models',
  'Response & Audit',
  'Analytics',
  'Settings',
]

for (const page of requiredPages) {
  assert.match(app, new RegExp(page.replace('&', '&')), `${page} should be present in the dashboard navigation`)
}

for (const removedPage of ['Overview', 'Sessions & Risk', 'Detection Rules', 'System Health']) {
  assert.doesNotMatch(app, new RegExp(`label: '${removedPage}'`), `${removedPage} should not be a sidebar page`)
}

assert.match(app, /localDayUtcRange/, 'Live Monitor should request current-day traffic only')
assert.match(app, /formatDateTimeLocal/, 'Dashboard timestamps should use the shared local time formatter')
assert.match(app, /function HistoryPage/, 'History page should exist separately from Live Monitor')
assert.match(app, /Path\/query/, 'Live Monitor filters should include path search')
assert.match(app, /function SettingsPage/, 'Settings page should load and save backend values')
assert.match(app, /Apply Strict Demo Mode/, 'Settings should expose strict demo mode')
assert.match(app, /Apply Monitor Demo Mode/, 'Settings should expose monitor demo mode')
assert.match(app, /Ack/, 'Alert actions should render acknowledge')
assert.match(app, /Investigate/, 'Alert actions should render investigate')
assert.match(app, /Resolve/, 'Alert actions should render resolve')
assert.match(app, /Anomaly model unavailable because no artifact passed the quality gate/, 'Models page should show anomaly quality-gate message')
assert.match(app, /Response Actions/, 'Response & Audit should include response action tab')
assert.match(app, /Blocked Entities/, 'Response & Audit should include blocked entities tab')
assert.match(app, /Audit Logs/, 'Response & Audit should include audit logs tab')
assert.match(app, /Risk trend/, 'Analytics should render chart panels')

console.log('dashboardStructure tests passed')
