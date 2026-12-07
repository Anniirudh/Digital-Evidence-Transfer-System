import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity, ArrowDownLeft, ArrowUpRight, Check, CheckCircle2, ChevronRight,
  CircleAlert, Clock3, Database, FileCheck2, FileKey2, Files,
  Fingerprint, HardDrive, LayoutDashboard, Link2, ListFilter, LockKeyhole,
  Network, Radio, RefreshCw, Search, Server, ShieldCheck, Signal, Terminal,
  Wifi, XCircle,
} from 'lucide-react'
import {
  Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'

const API = import.meta.env.VITE_API_BASE || 'http://127.0.0.1:8000'
const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'evidence', label: 'Evidence', icon: Files },
  { id: 'integrity', label: 'Integrity', icon: ShieldCheck },
  { id: 'audit', label: 'Audit trail', icon: ListFilter },
]

async function getJson(path) {
  const response = await fetch(`${API}${path}`)
  if (!response.ok) throw new Error(`API returned ${response.status}`)
  return response.json()
}

function formatBytes(value = 0) {
  const bytes = Number(value) || 0
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`
}

function formatTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.valueOf()) ? value : date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
}

function shortHash(value = '') {
  return value ? `${value.slice(0, 12)}…${value.slice(-8)}` : 'Not available'
}

function eventTitle(event) {
  return ({
    transfer_initiated: 'Transfer initiated',
    evidence_received: 'Encrypted payload received',
    decryption_completed: 'Decryption completed',
    integrity_verification_completed: 'Integrity check completed',
    evidence_accepted: 'Evidence accepted',
    evidence_rejected: 'Evidence rejected',
    acknowledgment_transmitted: 'Acknowledgment transmitted',
  })[event] || event?.replaceAll('_', ' ') || 'Backend event'
}

function eventTone(event) {
  if (event === 'evidence_accepted') return 'good'
  if (event === 'evidence_rejected' || event === 'integrity_verification_completed') return event === 'evidence_rejected' ? 'bad' : 'check'
  if (event === 'acknowledgment_transmitted') return 'ack'
  return 'neutral'
}

function App() {
  const [page, setPage] = useState('overview')
  const [overview, setOverview] = useState(null)
  const [evidence, setEvidence] = useState([])
  const [outgoing, setOutgoing] = useState([])
  const [events, setEvents] = useState([])
  const [selectedId, setSelectedId] = useState(null)
  const [apiOnline, setApiOnline] = useState(false)
  const [socketOnline, setSocketOnline] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [lastUpdated, setLastUpdated] = useState(null)
  const [transferJob, setTransferJob] = useState(null)

  const refresh = useCallback(async () => {
    try {
      const [summary, files, log, readyFiles] = await Promise.all([
        getJson('/api/overview'), getJson('/api/evidence'), getJson('/api/audit?limit=100'), getJson('/api/outgoing'),
      ])
      setOverview(summary)
      setEvidence(files)
      setEvents(log)
      setOutgoing(readyFiles)
      setSelectedId((current) => current || files[0]?.evidence_id || log.find((item) => item.event === 'integrity_verification_completed' && item.details?.integrity === 'FAILED')?.evidence_id || null)
      setApiOnline(true)
      setLoadError('')
      setLastUpdated(new Date())
    } catch (error) {
      setApiOnline(false)
      setLoadError(error.message || 'Dashboard API is unavailable')
    }
  }, [])

  const startTransfer = useCallback(async (filename, investigatorId) => {
    const response = await fetch(`${API}/api/transfers`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename, investigator_id: investigatorId, display_hold_seconds: 3 }),
    })
    const body = await response.json()
    if (!response.ok) throw new Error(body.detail || `Could not start transfer (${response.status})`)
    setTransferJob(body)
    for (let attempt = 0; attempt < 90; attempt += 1) {
      await new Promise((resolve) => window.setTimeout(resolve, 700))
      const current = await getJson(`/api/transfers/${body.job_id}`)
      setTransferJob(current)
      if (['COMPLETED', 'FAILED'].includes(current.status)) break
    }
    refresh()
  }, [refresh])

  useEffect(() => {
    refresh()
    const poll = window.setInterval(refresh, 5000)
    let ws
    let retryTimer
    let stopped = false
    const connect = () => {
      if (stopped) return
      const url = `${API.replace(/^http/, 'ws')}/ws/events`
      ws = new WebSocket(url)
      ws.onopen = () => setSocketOnline(true)
      ws.onmessage = (message) => {
        try {
          const record = JSON.parse(message.data)
          setEvents((current) => {
            const next = [record, ...current.filter((item) => item.sequence !== record.sequence)]
            return next.slice(0, 100)
          })
          refresh()
        } catch {
          // Ignore malformed non-event frames; the backend emits JSON records.
        }
      }
      ws.onclose = () => {
        setSocketOnline(false)
        if (!stopped) retryTimer = window.setTimeout(connect, 2000)
      }
      ws.onerror = () => ws.close()
    }
    connect()
    return () => {
      stopped = true
      window.clearInterval(poll)
      window.clearTimeout(retryTimer)
      ws?.close()
    }
  }, [refresh])

  const selected = evidence.find((item) => item.evidence_id === selectedId) || evidence[0] || null
  const timeline = useMemo(
    () => events.filter((record) => record.evidence_id === selectedId).sort((a, b) => a.sequence - b.sequence),
    [events, selectedId],
  )

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-row">
          <div className="brand-mark"><Link2 size={19} strokeWidth={2.1} /></div>
          <div><div className="brand-name">Evidence Desk</div><div className="brand-caption">TRANSFER MONITOR</div></div>
        </div>

        <div className="side-section-label">Workspace</div>
        <nav className="side-nav" aria-label="Dashboard sections">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button key={id} className={`nav-item ${page === id ? 'selected' : ''}`} onClick={() => setPage(id)}>
              <Icon size={17} strokeWidth={1.8} /><span>{label}</span>
              {id === 'audit' && <span className="nav-count">{events.length}</span>}
            </button>
          ))}
        </nav>

        <div className="side-divider" />
        <div className="side-section-label">System</div>
        <div className="side-status-card">
          <div className="status-heading"><span className={`status-dot ${overview?.server_online ? 'online' : ''}`} />TCP listener</div>
          <div className="status-detail">{overview?.server_online ? 'Listening on port 5050' : 'Listener is offline'}</div>
          <div className="status-foot"><span>Dashboard API</span><span className={apiOnline ? 'text-green' : 'text-muted'}>{apiOnline ? 'Connected' : 'Unavailable'}</span></div>
        </div>

        <div className="sidebar-bottom">
          <div className="mini-avatar">DF</div>
          <div className="sidebar-user"><strong>Forensics lab</strong><span>Investigator workspace</span></div>
          <button className="icon-button sidebar-refresh" aria-label="Refresh data" onClick={refresh}><RefreshCw size={15} /></button>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb"><span>Evidence operations</span><ChevronRight size={14} /><strong>{NAV_ITEMS.find((item) => item.id === page)?.label || 'Overview'}</strong></div>
          <div className="topbar-right">
            <div className="live-state"><span className={`live-dot ${socketOnline ? 'on' : ''}`} />{socketOnline ? 'Live event stream' : 'Reconnecting'}</div>
            <div className="topbar-divider" />
            <div className="refresh-label"><Clock3 size={14} />{lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : 'Waiting for API'}</div>
          </div>
        </header>

        {loadError && <div className="api-notice"><CircleAlert size={16} /><span>Dashboard API unavailable: {loadError}. Start <code>python -m backend.run_system</code> to connect.</span><button onClick={refresh} className="notice-action">Retry</button></div>}

        <div className="page-content">
          {page === 'overview' && <OverviewPage overview={overview} evidence={evidence} events={events} outgoing={outgoing} transferJob={transferJob} onStartTransfer={startTransfer} onSelect={(id) => { setSelectedId(id); setPage('integrity') }} onViewEvidence={() => setPage('evidence')} />}
          {page === 'evidence' && <EvidencePage evidence={evidence} onSelect={(id) => { setSelectedId(id); setPage('integrity') }} />}
          {page === 'integrity' && <IntegrityPage evidence={evidence} selected={selected} selectedId={selectedId} setSelectedId={setSelectedId} timeline={timeline} events={events} />}
          {page === 'audit' && <AuditPage events={events} />}
          <footer className="page-footer"><span>Secure Digital Evidence Transfer System</span><span>Evidence payloads travel over TCP · dashboard uses read-only API</span></footer>
        </div>
      </main>
    </div>
  )
}

function PageHeading({ eyebrow, title, description, action }) {
  return <div className="page-heading"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action}</div>
}

function StatCard({ icon: Icon, label, value, detail, accent = 'forest' }) {
  return <article className="stat-card"><div className={`stat-icon ${accent}`}><Icon size={17} strokeWidth={1.9} /></div><div className="stat-label">{label}</div><div className="stat-value">{value}</div><div className="stat-detail">{detail}</div></article>
}

function OverviewPage({ overview, evidence, events, outgoing, transferJob, onStartTransfer, onSelect, onViewEvidence }) {
  const chartData = useMemo(() => {
    const days = new Map()
    for (const event of events) {
      const date = new Date(event.timestamp)
      if (Number.isNaN(date.valueOf())) continue
      const key = date.toLocaleDateString([], { month: 'short', day: 'numeric' })
      const dateKey = date.toISOString().slice(0, 10)
      if (!days.has(dateKey)) days.set(dateKey, { day: key, accepted: 0, rejected: 0 })
      if (event.event === 'evidence_accepted') days.get(dateKey).accepted += 1
      if (event.event === 'evidence_rejected') days.get(dateKey).rejected += 1
    }
    return [...days.entries()].sort(([left], [right]) => left.localeCompare(right)).slice(-8).map(([, value]) => value)
  }, [events])

  return <>
    <PageHeading eyebrow="OPERATIONS / LIVE" title="Evidence operations" description="TCP intake, verification, and custody activity from the evidence server." action={<div className="tcp-badge"><Radio size={15} /> TCP · 5050</div>} />

    <section className="stats-grid" aria-label="Transfer overview">
      <StatCard icon={Server} label="Evidence server" value={overview?.server_online ? 'Online' : 'Offline'} detail={overview?.server_online ? 'TCP listener active' : 'Start the combined backend'} accent={overview?.server_online ? 'green' : 'neutral'} />
      <StatCard icon={Network} label="Connected investigators" value={overview?.connected_count ?? '—'} detail={`${overview?.active_transfers?.length || 0} active transfer${overview?.active_transfers?.length === 1 ? '' : 's'}`} accent="blue" />
      <StatCard icon={FileCheck2} label="Verified evidence" value={overview?.successful_transfers ?? '—'} detail={`${overview?.total_evidence_files ?? 0} files stored`} accent="forest" />
      <StatCard icon={HardDrive} label="Data received" value={formatBytes(overview?.total_data_bytes)} detail="Verified files only" accent="ochre" />
      <StatCard icon={CircleAlert} label="Failed integrity checks" value={overview?.failed_integrity_checks ?? 0} detail="Rejected and not stored" accent="red" />
    </section>

    <section className="overview-grid">
      <TopologyPanel overview={overview} />
      <article className="panel activity-panel">
        <div className="panel-heading"><div><h2>Transfer outcomes</h2><p>Accepted and rejected evidence from audit events</p></div><Activity size={17} className="panel-heading-icon" /></div>
        {chartData.length ? <div className="chart-wrap"><ResponsiveContainer width="100%" height="100%"><BarChart data={chartData} margin={{ top: 8, right: 8, bottom: 0, left: -22 }} barGap={6}>
          <CartesianGrid stroke="#e8e9e3" vertical={false} />
          <XAxis dataKey="day" tickLine={false} axisLine={false} tick={{ fill: '#7a827e', fontSize: 11 }} dy={8} />
          <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: '#7a827e', fontSize: 11 }} />
          <Tooltip cursor={{ fill: '#f4f5f1' }} contentStyle={{ border: '1px solid #e2e5df', borderRadius: 8, boxShadow: 'none', fontSize: 12 }} />
          <Bar dataKey="accepted" name="Accepted" fill="#3e7568" radius={[3, 3, 0, 0]} maxBarSize={20} />
          <Bar dataKey="rejected" name="Rejected" fill="#b76a4e" radius={[3, 3, 0, 0]} maxBarSize={20} />
        </BarChart></ResponsiveContainer></div> : <EmptyChart message="No transfer outcomes recorded yet" />}
        <div className="chart-legend"><span><i className="legend-swatch accepted" />Accepted</span><span><i className="legend-swatch rejected" />Rejected</span><span className="legend-caption">From server audit log</span></div>
      </article>
    </section>

    <section className="lower-grid">
      <article className="panel active-panel">
        <div className="panel-heading"><div><h2>Active connections</h2><p>Connected TCP clients and current server work</p></div><Wifi size={17} className="panel-heading-icon" /></div>
        <ActiveConnections overview={overview} />
      </article>
      <article className="panel recent-panel">
        <div className="panel-heading"><div><h2>Recent evidence</h2><p>Latest accepted records</p></div><button className="text-button" onClick={onViewEvidence}>View all <ChevronRight size={14} /></button></div>
        {evidence.length ? <div className="recent-list">{evidence.slice(0, 4).map((item) => <button key={item.evidence_id} className="recent-row" onClick={() => onSelect(item.evidence_id)}><div className="file-mark"><FileCheck2 size={16} /></div><div className="recent-main"><strong>{item.filename}</strong><span>{item.evidence_id} · {item.investigator_id}</span></div><span className="verified-pill"><Check size={12} />Verified</span></button>)}</div> : <EmptyInline message="Verified evidence will appear here" />}
      </article>
    </section>

    <section className="panel transfer-helper">
      <div className="transfer-copy"><div className="terminal-mark"><Terminal size={17} /></div><div><h2>Start an investigator transfer</h2><p>Evidence is sent by the Python TCP client. Build a command here, then run it from the project folder.</p></div></div>
      <TransferCommand outgoing={outgoing} job={transferJob} onStart={onStartTransfer} />
    </section>
  </>
}

function TopologyPanel({ overview }) {
  const clients = overview?.connected_investigators || []
  const active = overview?.active_transfers || []
  const rows = clients.slice(0, 4)
  const serverY = 136
  return <article className="panel topology-panel">
    <div className="panel-heading"><div><h2>TCP network topology</h2><p>Live connections reported by the evidence server</p></div><span className="diagram-status"><span className={`status-dot ${overview?.server_online ? 'online' : ''}`} />{overview?.server_online ? 'Listening' : 'Offline'}</span></div>
    <div className="topology-canvas">
      {rows.length ? <svg className="topology-lines" viewBox="0 0 600 270" preserveAspectRatio="none" aria-hidden="true">
        <defs><marker id="arrowhead" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#91a69f" /></marker><marker id="arrowreturn" markerWidth="8" markerHeight="8" refX="1" refY="3" orient="auto"><path d="M7,0 L7,6 L0,3 z" fill="#b18952" /></marker></defs>
        {rows.map((client, index) => { const y = 70 + index * 57; return <g key={client.remote_address}><path d={`M 190 ${y} C 270 ${y}, 315 ${serverY}, 390 ${serverY}`} fill="none" stroke="#a9b9b2" strokeWidth="1.5" markerEnd="url(#arrowhead)" /><path d={`M 390 ${serverY + 9} C 315 ${serverY + 22}, 270 ${y + 14}, 190 ${y + 14}`} fill="none" stroke="#c5a978" strokeWidth="1.2" strokeDasharray="4 5" markerEnd="url(#arrowreturn)" /></g> })}
      </svg> : <div className="topology-empty-line"><span /></div>}
      <div className="client-nodes">
        {rows.length ? rows.map((client) => {
          const transfer = active.find((item) => item.remote_address === client.remote_address)
          return <div className={`client-node ${transfer ? 'working' : ''}`} key={client.remote_address}><div className="node-icon"><Network size={15} /></div><div className="node-label"><strong>{client.investigator_id || 'Investigator client'}</strong><span>{transfer ? transfer.filename : client.remote_address}</span></div><span className="node-dot" /></div>
        }) : <div className="topology-waiting"><div className="waiting-icon"><Radio size={18} /></div><span>No investigator clients connected</span></div>}
      </div>
      <div className={`server-node ${overview?.server_online ? 'online' : ''}`} style={{ top: `${serverY - 37}px` }}><div className="server-icon"><Server size={19} /></div><strong>Evidence server</strong><span>TCP · port 5050</span></div>
      {rows.length > 0 && <div className="return-label"><ArrowDownLeft size={12} />Encrypted ACK</div>}
    </div>
    <div className="topology-foot"><span><i className="topology-key client-key" />Investigator client</span><span><i className="topology-key route-key" />Encrypted TCP payload</span><span><i className="topology-key ack-key" />Encrypted acknowledgment</span><span className="topology-active">{active.length} active transfer{active.length === 1 ? '' : 's'}</span></div>
  </article>
}

function ActiveConnections({ overview }) {
  const clients = overview?.connected_investigators || []
  const active = overview?.active_transfers || []
  if (!clients.length) return <EmptyInline message="No connected investigator clients" detail="The server updates this panel when a TCP client connects." />
  return <div className="connection-list">{clients.map((client) => {
    const transfer = active.find((item) => item.remote_address === client.remote_address)
    return <div className="connection-row" key={client.remote_address}><div className="connection-symbol"><Signal size={15} /></div><div className="connection-info"><strong>{client.investigator_id || 'Unidentified client'}</strong><span>{client.remote_address} · connected {formatTime(client.connected_at)}</span></div><span className={`connection-state ${transfer ? 'busy' : ''}`}>{transfer ? transfer.status.toLowerCase() : 'connected'}</span></div>
  })}</div>
}

function EmptyChart({ message }) { return <div className="empty-chart"><BarChart size={21} /><span>{message}</span></div> }
function EmptyInline({ message, detail }) { return <div className="empty-inline"><div className="empty-icon"><Database size={16} /></div><div><strong>{message}</strong>{detail && <span>{detail}</span>}</div></div> }

function TransferCommand({ outgoing, job, onStart }) {
  const [filename, setFilename] = useState('')
  const [investigator, setInvestigator] = useState('INV-042')
  const [error, setError] = useState('')
  const [starting, setStarting] = useState(false)
  const start = async () => {
    if (!filename) { setError('Add a file to the outgoing folder first.'); return }
    setError('')
    setStarting(true)
    try {
      await onStart(filename, investigator.trim())
    } catch (requestError) {
      setError(requestError.message || 'Transfer could not start')
    } finally {
      setStarting(false)
    }
  }
  const statusLabels = { QUEUED: 'Queued', CONNECTING: 'Connecting to TCP listener', CONNECTED: 'TCP connection established', HOLDING: 'Holding live TCP connection for topology view', SENDING: 'Sending encrypted file', WAITING_ACK: 'Waiting for encrypted acknowledgment', ACK_RECEIVED: 'Acknowledgment received', COMPLETED: 'Transfer verified and stored', FAILED: 'Transfer failed' }
  return <div className="transfer-form">
    <label className="field"><span>Evidence file in outgoing/</span><select value={filename} onChange={(event) => setFilename(event.target.value)}><option value="">Select a prepared file</option>{outgoing.map((file) => <option key={file.filename} value={file.filename}>{file.filename} · {formatBytes(file.file_size)}</option>)}</select></label>
    <label className="field investigator-field"><span>Investigator ID</span><input value={investigator} onChange={(event) => setInvestigator(event.target.value)} maxLength={80} /></label>
    <div className="transfer-button-wrap"><button className="copy-command" onClick={start} disabled={starting || !outgoing.length}><ArrowUpRight size={15} />{starting ? 'Transfer running' : 'Start TCP transfer'}</button></div>
    <div className="transfer-note">A 3-second hold keeps the real TCP client visible before sending. HTTP carries only control details; file bytes travel over TCP.</div>
    {job && <div className={`job-status ${job.status === 'FAILED' ? 'failed' : job.status === 'COMPLETED' ? 'complete' : ''}`}><span className="job-status-dot" />{statusLabels[job.status] || job.status}{job.response?.evidence_id && <strong>{job.response.evidence_id}</strong>}{job.error && <span>{job.error}</span>}</div>}
    {error && <div className="transfer-error"><CircleAlert size={13} />{error}</div>}
  </div>
}

function EvidencePage({ evidence, onSelect }) {
  const [query, setQuery] = useState('')
  const shown = evidence.filter((item) => `${item.evidence_id} ${item.filename} ${item.investigator_id}`.toLowerCase().includes(query.toLowerCase()))
  return <>
    <PageHeading eyebrow="RECORDS / VERIFIED" title="Evidence register" description="Accepted files and their server-side verification metadata." action={<span className="count-badge">{evidence.length} records</span>} />
    <section className="panel evidence-table-panel">
      <div className="table-toolbar"><div className="table-title"><Files size={17} /><strong>Stored evidence</strong></div><label className="search-field"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search evidence" /></label></div>
      <div className="table-scroll"><table><thead><tr><th>Evidence</th><th>Investigator</th><th>Received</th><th>Size</th><th>SHA-256</th><th>Status</th><th></th></tr></thead><tbody>
        {shown.map((item) => <tr key={item.evidence_id} onClick={() => onSelect(item.evidence_id)}><td><div className="table-file"><span className="table-file-icon"><FileCheck2 size={15} /></span><span><strong>{item.filename}</strong><small>{item.evidence_id}</small></span></div></td><td>{item.investigator_id || '—'}</td><td>{formatTime(item.received_at || item.timestamp)}</td><td>{formatBytes(item.file_size)}</td><td><code className="hash-short">{shortHash(item.received_sha256)}</code></td><td><span className="verified-pill"><Check size={12} />Verified</span></td><td><ChevronRight size={15} className="row-chevron" /></td></tr>)}
        {!shown.length && <tr><td colSpan="7"><EmptyInline message={query ? 'No matching evidence' : 'No verified evidence stored yet'} /></td></tr>}
      </tbody></table></div>
    </section>
  </>
}

function IntegrityPage({ evidence, selected, selectedId, setSelectedId, timeline, events }) {
  const [timelineEvents, setTimelineEvents] = useState([])
  useEffect(() => {
    if (!selectedId) { setTimelineEvents([]); return }
    getJson(`/api/evidence/${encodeURIComponent(selectedId)}/events`).then(setTimelineEvents).catch(() => setTimelineEvents(timeline))
  }, [selectedId, timeline])
  const selectedEvents = timelineEvents.length ? timelineEvents : timeline
  const receivedEvent = events.find((record) => record.evidence_id === selectedId && record.event === 'evidence_received')
  const sample = receivedEvent?.details?.encrypted_sample_hex
  const failed = events.find((record) => record.evidence_id === selectedId && record.event === 'integrity_verification_completed' && record.details?.integrity === 'FAILED')
  const integrityIds = [...new Set(events.filter((record) => record.event === 'integrity_verification_completed' && record.details?.integrity === 'FAILED').map((record) => record.evidence_id).filter(Boolean))]
  const knownIds = new Set(evidence.map((item) => item.evidence_id))
  const failedOnlyIds = integrityIds.filter((id) => !knownIds.has(id))
  return <>
    <PageHeading eyebrow="VERIFICATION / CUSTODY" title="Integrity inspector" description="Compare submitted and received digests, inspect the encrypted payload sample, and review custody events." action={(evidence.length > 0 || failedOnlyIds.length > 0) && <select className="evidence-select" value={selectedId || ''} onChange={(event) => setSelectedId(event.target.value)}>{evidence.map((item) => <option key={item.evidence_id} value={item.evidence_id}>{item.evidence_id} · {item.filename}</option>)}{failedOnlyIds.map((id) => <option key={id} value={id}>{id} · rejected integrity check</option>)}</select>} />
    {!selected && !failed ? <section className="panel no-selection"><Fingerprint size={24} /><h2>No evidence record selected</h2><p>Verified evidence and failed integrity checks appear here when recorded by the server.</p></section> : <>
      <div className="integrity-summary"><div className={`integrity-seal ${failed ? 'failed' : 'verified'}`}>{failed ? <XCircle size={21} /> : <ShieldCheck size={22} />}<span>{failed ? 'FAILED' : 'VERIFIED'}</span></div><div className="integrity-summary-copy"><span>Integrity result</span><strong>{selected?.filename || failed?.evidence_id || selectedId}</strong><small>{selected?.evidence_id || failed?.evidence_id} · {selected?.investigator_id || 'Transfer record'}</small></div><div className="integrity-summary-meta"><span>Encryption</span><strong>AES-256-GCM</strong></div><div className="integrity-summary-meta"><span>Received</span><strong>{formatTime(selected?.received_at || selected?.timestamp || failed?.timestamp)}</strong></div></div>
      <div className="integrity-grid">
        <section className="panel hash-panel"><div className="panel-heading"><div><h2>SHA-256 comparison</h2><p>The server hashes the decrypted bytes before acceptance.</p></div><Fingerprint size={17} className="panel-heading-icon" /></div>
          <HashRow label="Original file hash" value={selected?.original_sha256 || failed?.details?.original_sha256} />
          <div className="hash-connector"><span /></div>
          <HashRow label="Server received hash" value={selected?.received_sha256 || failed?.details?.received_sha256} />
          <div className={`hash-result ${failed ? 'failed' : ''}`}><span className="result-icon">{failed ? <XCircle size={16} /> : <CheckCircle2 size={16} />}</span><span>{failed ? 'Digests differ — evidence was rejected' : 'Digests match — evidence accepted'}</span></div>
        </section>
        <section className="panel crypto-panel"><div className="panel-heading"><div><h2>Encryption inspector</h2><p>Authenticated ciphertext from the TCP payload</p></div><LockKeyhole size={17} className="panel-heading-icon" /></div>
          <div className="crypto-meta"><div><span>Algorithm</span><strong>AES-256-GCM</strong></div><div><span>Nonce</span><strong>96-bit random</strong></div><div><span>Authentication tag</span><strong>128-bit</strong></div></div>
          <div className="payload-label"><span>Payload sample</span><span>Hex · first {sample ? Math.min(sample.length / 2, 32) : 0} bytes</span></div>
          <pre className="payload-sample">{sample ? sample.match(/.{1,2}/g).join(' ') : 'No retained ciphertext sample for this record'}</pre>
          <div className="crypto-foot"><FileKey2 size={14} />Key material is never exposed to the dashboard</div>
        </section>
      </div>
      <section className="panel timeline-panel"><div className="panel-heading"><div><h2>Chain-of-custody timeline</h2><p>Ordered backend audit events for this evidence ID</p></div><Link2 size={17} className="panel-heading-icon" /></div>
        {selectedEvents.length ? <div className="timeline-list">{[...selectedEvents].sort((a, b) => a.sequence - b.sequence).map((event) => <AuditRow key={`${event.sequence}-${event.event}`} record={event} compact />)}</div> : <EmptyInline message="No audit events found for this evidence ID" />}
      </section>
    </>}
  </>
}

function HashRow({ label, value }) {
  return <div className="hash-row"><div className="hash-row-label"><Fingerprint size={14} />{label}</div><code>{value || 'Waiting for hash data'}</code></div>
}

function AuditPage({ events }) {
  const [filter, setFilter] = useState('all')
  const filtered = filter === 'all' ? events : events.filter((event) => event.event.includes(filter))
  return <>
    <PageHeading eyebrow="AUDIT / HASH-LINKED" title="Chain-of-custody log" description="Chronological server events with previous-record and record hashes." action={<a className="verify-link" href={`${API}/api/audit/verify`} target="_blank" rel="noreferrer"><ShieldCheck size={15} />Verify hash chain</a>} />
    <section className="audit-chain-summary"><div className="chain-icon"><Link2 size={18} /></div><div><strong>Append-only event sequence</strong><span>Records are written to the JSONL audit file and linked by SHA-256.</span></div><div className="chain-count">{events.length} loaded records</div></section>
    <section className="panel audit-panel"><div className="audit-toolbar"><div><h2>Event stream</h2><p>Newest events appear first · live feed updates automatically</p></div><select value={filter} onChange={(event) => setFilter(event.target.value)}><option value="all">All event types</option><option value="evidence_accepted">Accepted</option><option value="evidence_rejected">Rejected</option><option value="integrity">Integrity checks</option><option value="acknowledgment">Acknowledgments</option></select></div>
      {filtered.length ? <div className="audit-list">{filtered.map((record) => <AuditRow key={`${record.sequence}-${record.record_hash}`} record={record} />)}</div> : <EmptyInline message="No audit events recorded yet" detail="Transfer activity will appear here from the backend event feed." />}
    </section>
  </>
}

function AuditRow({ record, compact = false }) {
  const tone = eventTone(record.event)
  const Icon = record.event === 'evidence_accepted' ? CheckCircle2 : record.event === 'evidence_rejected' ? XCircle : record.event === 'acknowledgment_transmitted' ? ArrowDownLeft : record.event === 'integrity_verification_completed' ? Fingerprint : Activity
  const detail = record.details || {}
  return <article className={`audit-row ${compact ? 'compact' : ''}`}>
    <div className={`audit-event-icon ${tone}`}><Icon size={15} /></div>
    <div className="audit-row-main"><div className="audit-row-title"><strong>{eventTitle(record.event)}</strong>{record.evidence_id && <span className="audit-evidence-id">{record.evidence_id}</span>}</div>
      <div className="audit-row-description">{detail.filename ? `${detail.filename} · ` : ''}{detail.investigator_id ? `${detail.investigator_id} · ` : ''}{detail.integrity ? `Integrity ${detail.integrity.toLowerCase()}` : ''}{detail.reason ? `Rejected: ${detail.reason}` : ''}{detail.stored_file ? `Stored as ${detail.stored_file}` : ''}{detail.encrypted_bytes ? `${formatBytes(detail.encrypted_bytes)} encrypted payload` : ''}</div>
      <div className="audit-hashes"><span><Link2 size={12} />prev {shortHash(record.previous_hash)}</span><span>hash {shortHash(record.record_hash)}</span></div>
    </div>
    <time className="audit-time">{formatTime(record.timestamp)}</time>
  </article>
}

export default App
