import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  Briefcase,
  Download,
  FileSearch,
  Globe,
  Grid,
  Plus,
  Search,
  Settings,
  ShieldCheck,
  Sliders,
  Square,
  Trash2,
  X
} from 'lucide-react';
import type { DetectionConfig, Severity, SiemStateSnapshot } from '../shared/types';
import { TimelineChart } from './components/TimelineChart';
import { AlertCard } from './components/AlertCard';
import { IpIntelTable } from './components/IpIntelTable';
import { IngestionModal } from './components/IngestionModal';
import { CasesPanel } from './components/CasesPanel';
import { AiCopilotPanel } from './components/AiCopilotPanel';
import { MitreAndIocPanel } from './components/MitreAndIocPanel';

type ActiveTab = 'cases' | 'copilot' | 'alerts' | 'ips' | 'mitre' | 'events' | 'rules';

export default function App() {
  const [snapshot, setSnapshot] = useState<SiemStateSnapshot | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [activeTab, setActiveTab] = useState<ActiveTab>('cases');
  const [aiTarget, setAiTarget] = useState<{
    targetType: 'case' | 'alert' | 'global';
    targetId: string;
  } | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [ipFilter, setIpFilter] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [config, setConfig] = useState<DetectionConfig>({
    bruteForceThreshold: 5,
    bruteForceWindowMs: 300_000,
    passwordSprayUserThreshold: 4,
    recon404Threshold: 8,
    reconWindowMs: 120_000,
    highRequestRateThreshold: 40,
    highRequestRateWindowMs: 60_000
  });
  const [savingConfig, setSavingConfig] = useState(false);

  useEffect(() => {
    fetch('/api/dashboard')
      .then((r) => r.json())
      .then((data: SiemStateSnapshot) => setSnapshot(data))
      .catch(() => {});

    fetch('/api/config')
      .then((r) => r.json())
      .then((cfg: DetectionConfig) => setConfig(cfg))
      .catch(() => {});

    const es = new EventSource('/api/stream');
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);
    es.addEventListener('snapshot', (ev) => {
      try {
        const data = JSON.parse((ev as MessageEvent).data) as SiemStateSnapshot;
        setSnapshot(data);
        setSseConnected(true);
      } catch {
        // ignore malformed frame
      }
    });

    return () => {
      es.close();
    };
  }, []);

  const filteredAlerts = useMemo(() => {
    if (!snapshot) return [];
    const q = searchQuery.trim().toLowerCase();
    return snapshot.alerts.filter((a) => {
      if (severityFilter !== 'ALL' && a.severity !== severityFilter) return false;
      if (ipFilter && a.sourceIp !== ipFilter) return false;
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.ruleId.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q) ||
        a.mitre.techniqueId.toLowerCase().includes(q) ||
        (a.sourceIp ?? '').toLowerCase().includes(q) ||
        (a.username ?? '').toLowerCase().includes(q)
      );
    });
  }, [snapshot, severityFilter, searchQuery, ipFilter]);

  const filteredEvents = useMemo(() => {
    if (!snapshot) return [];
    const q = searchQuery.trim().toLowerCase();
    return snapshot.recentEvents.filter((ev) => {
      if (ipFilter && ev.sourceIp !== ipFilter) return false;
      if (!q) return true;
      return (
        ev.raw.toLowerCase().includes(q) ||
        ev.action.toLowerCase().includes(q) ||
        (ev.sourceIp ?? '').toLowerCase().includes(q) ||
        (ev.username ?? '').toLowerCase().includes(q) ||
        (ev.path ?? '').toLowerCase().includes(q)
      );
    });
  }, [snapshot, searchQuery, ipFilter]);

  const handleClear = async () => {
    const res = await fetch('/api/clear', { method: 'POST' });
    const data = await res.json();
    setSnapshot(data);
    setIpFilter(null);
  };

  const handleStopWatch = async () => {
    const res = await fetch('/api/watch/stop', { method: 'POST' });
    const data = await res.json();
    setSnapshot(data);
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingConfig(true);
    try {
      const res = await fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config)
      });
      const data = await res.json();
      setSnapshot(data);
    } finally {
      setSavingConfig(false);
    }
  };

  const summary = snapshot?.summary;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={22} />
          </div>
          <div>
            <div className="brand-title">
              SignalTrace AI
              <span className={`status-pill ${sseConnected ? 'live' : ''}`}>
                <span className="dot" />
                {sseConnected ? 'Engine Live' : 'Connecting'}
              </span>
              {snapshot?.watchStatus.active && (
                <span className="status-pill watching">
                  <span className="dot" />
                  Tailing: {snapshot.watchStatus.path?.split(/[\\/]/).pop()}
                </span>
              )}
            </div>
            <div className="brand-sub">
              AI-Powered SOC Investigation &amp; Threat Detection Platform
            </div>
          </div>
        </div>

        <div className="topbar-actions">
          {snapshot?.watchStatus.active && (
            <button type="button" className="btn btn-danger btn-sm" onClick={handleStopWatch}>
              <Square size={12} /> Stop Watch
            </button>
          )}
          <button type="button" className="btn btn-primary" onClick={() => setModalOpen(true)}>
            <Plus size={15} /> Ingest Logs
          </button>
          <a className="btn" href="/api/export/json" download>
            <Download size={14} /> JSON
          </a>
          <a className="btn" href="/api/export/csv" download>
            <Download size={14} /> CSV
          </a>
          <a className="btn" href="/api/export/md" download>
            <Download size={14} /> Report
          </a>
          <button type="button" className="btn" onClick={handleClear} title="Clear current session">
            <Trash2 size={14} /> Clear
          </button>
        </div>
      </header>

      <main className="main-content">
        {/* KPI Strip */}
        <section className="kpi-grid">
          <div className="card kpi-card">
            <div className="kpi-head">
              <span>Events Analyzed</span>
              <Activity size={16} color="var(--accent)" />
            </div>
            <div className="kpi-value">{summary?.totalEvents.toLocaleString() ?? 0}</div>
            <div className="kpi-meta">
              {summary?.sources.length
                ? summary.sources.map((s) => `${s.name} (${s.eventCount})`).join(' • ')
                : 'No log sources loaded'}
            </div>
          </div>

          <div className="card kpi-card">
            <div className="kpi-head">
              <span>Threat Alerts</span>
              <AlertTriangle size={16} color="var(--sev-high)" />
            </div>
            <div className="kpi-value">{summary?.totalAlerts ?? 0}</div>
            <div className="kpi-meta">
              <span style={{ color: '#fca5a5' }}>{summary?.criticalAlerts ?? 0} Critical</span>
              <span>•</span>
              <span style={{ color: '#fdba74' }}>{summary?.highAlerts ?? 0} High</span>
              <span>•</span>
              <span style={{ color: '#fde047' }}>{summary?.mediumAlerts ?? 0} Med</span>
            </div>
          </div>

          <div className="card kpi-card">
            <div className="kpi-head">
              <span>Flagged Source IPs</span>
              <Globe size={16} color="var(--sev-medium)" />
            </div>
            <div className="kpi-value">
              {summary?.maliciousIps ?? 0}{' '}
              <span style={{ fontSize: 15, color: 'var(--text-secondary)', fontWeight: 500 }}>
                / {summary?.uniqueIps ?? 0}
              </span>
            </div>
            <div className="kpi-meta">Distinct IPs with risk score ≥ 25</div>
          </div>

          <div className="card kpi-card">
            <div className="kpi-head">
              <span>Peak IP Risk Score</span>
              <Sliders size={16} color="var(--sev-critical)" />
            </div>
            <div className="kpi-value">
              {summary?.peakRiskScore ?? 0}
              <span style={{ fontSize: 15, color: 'var(--text-secondary)', fontWeight: 500 }}>
                /100
              </span>
            </div>
            <div className="risk-bar-bg" style={{ width: '100%', height: 8 }}>
              <div
                className="risk-bar-fill"
                style={{
                  width: `${summary?.peakRiskScore ?? 0}%`,
                  background:
                    (summary?.peakRiskScore ?? 0) >= 80
                      ? 'var(--sev-critical)'
                      : (summary?.peakRiskScore ?? 0) >= 50
                      ? 'var(--sev-high)'
                      : 'var(--accent)'
                }}
              />
            </div>
          </div>
        </section>

        {/* Timeline */}
        <TimelineChart buckets={snapshot?.timeline ?? []} />

        {/* Navigation Tabs */}
        <div className="tabs-bar">
          <div className="tab-group">
            <button
              type="button"
              className={`tab-btn ${activeTab === 'cases' ? 'active' : ''}`}
              onClick={() => setActiveTab('cases')}
            >
              <Briefcase size={15} />
              Incident Cases ({snapshot?.cases.length ?? 0})
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'copilot' ? 'active' : ''}`}
              onClick={() => setActiveTab('copilot')}
            >
              <Bot size={15} />
              AI SOC Copilot
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'alerts' ? 'active' : ''}`}
              onClick={() => setActiveTab('alerts')}
            >
              <AlertTriangle size={15} />
              Threat Alerts ({filteredAlerts.length})
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'ips' ? 'active' : ''}`}
              onClick={() => setActiveTab('ips')}
            >
              <Globe size={15} />
              IP Intelligence ({snapshot?.ipProfiles.length ?? 0})
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'mitre' ? 'active' : ''}`}
              onClick={() => setActiveTab('mitre')}
            >
              <Grid size={15} />
              ATT&amp;CK &amp; IOCs
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'events' ? 'active' : ''}`}
              onClick={() => setActiveTab('events')}
            >
              <FileSearch size={15} />
              Events ({filteredEvents.length})
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === 'rules' ? 'active' : ''}`}
              onClick={() => setActiveTab('rules')}
            >
              <Settings size={15} />
              Thresholds
            </button>
          </div>

          {ipFilter && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setIpFilter(null)}
              style={{ borderColor: 'var(--accent)', color: 'var(--accent)' }}
            >
              Filtered IP: <span className="mono">{ipFilter}</span> <X size={13} />
            </button>
          )}
        </div>

        {/* Incident Cases Tab */}
        {activeTab === 'cases' && (
          <CasesPanel
            cases={snapshot?.cases ?? []}
            onSnapshot={(snap) => setSnapshot(snap)}
            onInvestigateCase={(caseId) => {
              setAiTarget({ targetType: 'case', targetId: caseId });
              setActiveTab('copilot');
            }}
          />
        )}

        {/* AI SOC Copilot Tab */}
        {activeTab === 'copilot' && (
          <AiCopilotPanel
            snapshot={snapshot}
            selectedTarget={aiTarget}
            onSnapshot={(snap) => setSnapshot(snap)}
          />
        )}

        {/* Alerts Tab */}
        {activeTab === 'alerts' && (
          <section style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="filters-row">
              <div className="search-box">
                <Search size={15} className="search-icon" />
                <input
                  type="text"
                  placeholder="Search alerts by IP, username, rule ID, MITRE technique, or description..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
              </div>
              <div className="tab-group">
                {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    className={`btn btn-sm ${severityFilter === sev ? 'btn-primary' : ''}`}
                    onClick={() => setSeverityFilter(sev)}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            </div>

            {filteredAlerts.length === 0 ? (
              <div className="card empty-state">
                {summary?.totalEvents === 0
                  ? 'No logs loaded yet. Click "Ingest Logs" to scan a local file, live-tail a log, or load a sample incident.'
                  : 'No threat alerts match the current filter criteria.'}
              </div>
            ) : (
              <div className="alert-list">
                {filteredAlerts.map((alert) => (
                  <AlertCard
                    key={alert.id}
                    alert={alert}
                    onFilterIp={(ip) => setIpFilter(ip)}
                    onInvestigateAlert={(alertId) => {
                      setAiTarget({ targetType: 'alert', targetId: alertId });
                      setActiveTab('copilot');
                    }}
                  />
                ))}
              </div>
            )}
          </section>
        )}

        {/* IP Intelligence Tab */}
        {activeTab === 'ips' && (
          <IpIntelTable
            profiles={snapshot?.ipProfiles ?? []}
            onSelectIp={(ip) => {
              setIpFilter(ip);
              setActiveTab('alerts');
            }}
          />
        )}

        {/* MITRE ATT&CK & IOC Watchlist Tab */}
        {activeTab === 'mitre' && (
          <MitreAndIocPanel
            alerts={snapshot?.alerts ?? []}
            iocRules={snapshot?.iocRules ?? []}
            onSnapshot={(snap) => setSnapshot(snap)}
          />
        )}

        {/* Events Explorer Tab */}
        {activeTab === 'events' && (
          <section style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="search-box">
              <Search size={15} className="search-icon" />
              <input
                type="text"
                placeholder="Search normalized events (IP, path, username, raw log line)..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Format</th>
                    <th>Severity</th>
                    <th>Source IP</th>
                    <th>User</th>
                    <th>Category</th>
                    <th>Action / Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-secondary)' }}>
                        No events match your search.
                      </td>
                    </tr>
                  ) : (
                    filteredEvents.map((ev) => (
                      <tr key={ev.id}>
                        <td className="mono" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                          {ev.timestamp.replace('T', ' ').slice(0, 19)}
                        </td>
                        <td>
                          <span className="badge sev-INFO">{ev.sourceFormat}</span>
                        </td>
                        <td>
                          <span className={`badge sev-${ev.severity}`}>{ev.severity}</span>
                        </td>
                        <td className="mono">{ev.sourceIp ?? '—'}</td>
                        <td className="mono">{ev.username ?? '—'}</td>
                        <td style={{ fontSize: 12 }}>{ev.category}</td>
                        <td style={{ maxWidth: 460 }}>
                          <div style={{ fontWeight: 500 }}>{ev.action}</div>
                          <div
                            className="mono"
                            style={{
                              fontSize: 11,
                              color: 'var(--text-muted)',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap'
                            }}
                            title={ev.raw}
                          >
                            {ev.raw}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* Rules & Tuning Tab */}
        {activeTab === 'rules' && (
          <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
            <form className="card" onSubmit={handleSaveConfig} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <h3 style={{ margin: 0, fontSize: 16 }}>Correlation Thresholds</h3>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Adjust sliding-window detection sensitivity. Changes immediately re-evaluate all ingested logs.
              </div>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 13 }}>
                <span>Brute-Force Threshold (failed logins per IP in 5 min)</span>
                <input
                  type="number"
                  min={2}
                  max={100}
                  value={config.bruteForceThreshold}
                  onChange={(e) =>
                    setConfig({ ...config, bruteForceThreshold: Number(e.target.value) || 5 })
                  }
                />
              </label>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 13 }}>
                <span>Password Spray Threshold (distinct users per IP in 10 min)</span>
                <input
                  type="number"
                  min={2}
                  max={50}
                  value={config.passwordSprayUserThreshold}
                  onChange={(e) =>
                    setConfig({
                      ...config,
                      passwordSprayUserThreshold: Number(e.target.value) || 4
                    })
                  }
                />
              </label>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 13 }}>
                <span>Directory Scan Threshold (HTTP 4xx responses per IP in 2 min)</span>
                <input
                  type="number"
                  min={3}
                  max={200}
                  value={config.recon404Threshold}
                  onChange={(e) =>
                    setConfig({ ...config, recon404Threshold: Number(e.target.value) || 8 })
                  }
                />
              </label>

              <div>
                <button type="submit" className="btn btn-primary" disabled={savingConfig}>
                  {savingConfig ? 'Re-evaluating...' : 'Apply & Re-evaluate'}
                </button>
              </div>
            </form>

            <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <h3 style={{ margin: 0, fontSize: 16 }}>Active Detection Ruleset</h3>
              {[
                ['RULE-BF-001', 'Authentication Brute-Force Burst', 'T1110.001'],
                ['RULE-BF-002', 'Password Spraying / User Enumeration', 'T1110.003'],
                ['RULE-COMP-001', 'Successful Login After Brute Force', 'T1078'],
                ['RULE-PRIV-001', 'External Root SSH Authentication', 'T1078.003'],
                ['RULE-WEB-SQLI', 'SQL Injection Probe', 'T1190'],
                ['RULE-WEB-XSS', 'Cross-Site Scripting (XSS) Probe', 'T1190'],
                ['RULE-WEB-LFI', 'Path Traversal & Sensitive File Probe', 'T1083'],
                ['RULE-WEB-CMDI', 'OS Command Injection / RCE Probe', 'T1059'],
                ['RULE-RECON-001', 'Automated Security Scanner Detected', 'T1595'],
                ['RULE-RECON-002', 'Directory / Endpoint Enumeration Burst', 'T1595.003'],
                ['RULE-FW-001', 'Network Port Scan Detected', 'T1046']
              ].map(([id, name, mitre]) => (
                <div
                  key={id}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                    padding: '6px 0',
                    borderBottom: '1px solid var(--border)'
                  }}
                >
                  <div>
                    <span className="mono" style={{ fontSize: 11, color: 'var(--accent)', marginRight: 8 }}>
                      {id}
                    </span>
                    <span style={{ fontSize: 13 }}>{name}</span>
                  </div>
                  <span className="badge sev-INFO mono">{mitre}</span>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>

      <IngestionModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        onUpdated={(snap) => setSnapshot(snap)}
      />
    </div>
  );
}
