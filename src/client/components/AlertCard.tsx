import React, { useState } from 'react';
import { Bot, ChevronDown, ChevronRight, Copy, Check, ShieldAlert, Terminal } from 'lucide-react';
import type { ThreatAlert } from '../../shared/types';

interface Props {
  alert: ThreatAlert;
  onFilterIp?: (ip: string) => void;
  onInvestigateAlert?: (alertId: string) => void;
}

export const AlertCard: React.FC<Props> = ({ alert, onFilterIp, onInvestigateAlert }) => {
  const [expanded, setExpanded] = useState(alert.severity === 'CRITICAL');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  return (
    <div className={`alert-card ${expanded ? 'expanded' : ''}`}>
      <div className="alert-header" onClick={() => setExpanded(!expanded)}>
        <div className="alert-header-main">
          <div className="alert-title-row">
            <span className={`badge sev-${alert.severity}`}>{alert.severity}</span>
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              {alert.ruleId}
            </span>
            <span className="alert-title">{alert.title}</span>
          </div>
          <div className="alert-meta-row">
            <span>Category: <strong>{alert.category}</strong></span>
            <span>
              MITRE:{' '}
              <span className="mono" style={{ color: 'var(--accent)' }}>
                {alert.mitre.techniqueId}
              </span>{' '}
              ({alert.mitre.techniqueName})
            </span>
            <span>Events: <strong>{alert.eventCount}</strong></span>
            {alert.sourceIp && (
              <span>
                IP:{' '}
                <button
                  type="button"
                  className="copy-cmd"
                  style={{ padding: '1px 6px' }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onFilterIp?.(alert.sourceIp!);
                  }}
                  title="Filter dashboard by this IP"
                >
                  {alert.sourceIp}
                </button>
              </span>
            )}
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--text-muted)' }}>
          {onInvestigateAlert && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={(e) => {
                e.stopPropagation();
                onInvestigateAlert(alert.id);
              }}
            >
              <Bot size={13} /> AI Investigate
            </button>
          )}
          {expanded ? <ChevronDown size={18} /> : <ChevronRight size={18} />}
        </div>
      </div>

      {expanded && (
        <div className="alert-body">
          <div>
            <div className="section-label">Analysis</div>
            <div style={{ color: '#e2e8f0' }}>{alert.description}</div>
            <div style={{ marginTop: 6, fontSize: 12, color: 'var(--text-secondary)' }}>
              First seen: <span className="mono">{alert.firstSeen}</span> &nbsp;|&nbsp; Last seen:{' '}
              <span className="mono">{alert.lastSeen}</span>
            </div>
          </div>

          <div>
            <div className="section-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <ShieldAlert size={13} /> Recommended Remediation
            </div>
            <ul className="remediation-list">
              {alert.remediation.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
            {alert.sourceIp && (
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 10 }}>
                {[
                  { label: 'Linux UFW', cmd: `sudo ufw deny from ${alert.sourceIp} to any` },
                  {
                    label: 'Windows Firewall',
                    cmd: `netsh advfirewall firewall add rule name="Block ${alert.sourceIp}" dir=in action=block remoteip=${alert.sourceIp}`
                  },
                  { label: 'Nginx', cmd: `deny ${alert.sourceIp};` }
                ].map((b) => (
                  <button
                    key={b.label}
                    type="button"
                    className="copy-cmd"
                    onClick={() => copyText(b.cmd, b.label)}
                    title={b.cmd}
                  >
                    <Terminal size={12} />
                    <span>{b.label}:</span>
                    <span>{b.cmd}</span>
                    {copiedKey === b.label ? <Check size={12} color="#22c55e" /> : <Copy size={12} />}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div>
            <div className="section-label">Matching Raw Log Evidence ({alert.evidence.length} shown)</div>
            <div className="code-block">
              {alert.evidence
                .map((ev) => `[${ev.sourceName}:${ev.lineNumber}] ${ev.raw}`)
                .join('\n')}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
