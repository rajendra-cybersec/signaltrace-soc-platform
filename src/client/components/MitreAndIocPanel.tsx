import React, { useState } from 'react';
import { Plus, ShieldAlert, Trash2 } from 'lucide-react';
import type { CustomIocRule, Severity, SiemStateSnapshot, ThreatAlert } from '../../shared/types';

interface Props {
  alerts: ThreatAlert[];
  iocRules: CustomIocRule[];
  onSnapshot: (snap: SiemStateSnapshot) => void;
}

const MITRE_TACTICS = [
  'Reconnaissance',
  'Initial Access',
  'Execution',
  'Credential Access',
  'Privilege Escalation',
  'Discovery',
  'Threat Intelligence'
];

export const MitreAndIocPanel: React.FC<Props> = ({ alerts, iocRules, onSnapshot }) => {
  const [iocType, setIocType] = useState<CustomIocRule['type']>('ip');
  const [iocValue, setIocValue] = useState('');
  const [iocLabel, setIocLabel] = useState('');
  const [iocSeverity, setIocSeverity] = useState<Severity>('HIGH');

  const alertsByTactic = new Map<string, ThreatAlert[]>();
  for (const al of alerts) {
    const list = alertsByTactic.get(al.mitre.tactic) ?? [];
    list.push(al);
    alertsByTactic.set(al.mitre.tactic, list);
  }

  const addIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!iocValue.trim()) return;
    const res = await fetch('/api/iocs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        type: iocType,
        value: iocValue,
        label: iocLabel || iocValue,
        severity: iocSeverity
      })
    });
    if (res.ok) {
      onSnapshot(await res.json());
      setIocValue('');
      setIocLabel('');
    }
  };

  const removeIoc = async (id: string) => {
    const res = await fetch(`/api/iocs/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res.ok) onSnapshot(await res.json());
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* MITRE ATT&CK Coverage Matrix */}
      <div className="card">
        <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 10 }}>
          MITRE ATT&amp;CK Observed Coverage Matrix
        </div>
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: 10
          }}
        >
          {MITRE_TACTICS.map((tactic) => {
            const matched = alertsByTactic.get(tactic) ?? [];
            const techniques = Array.from(
              new Map(matched.map((a) => [a.mitre.techniqueId, a])).values()
            );
            return (
              <div
                key={tactic}
                style={{
                  background: 'var(--bg-root)',
                  border: `1px solid ${matched.length > 0 ? 'rgba(249,115,22,0.45)' : 'var(--border)'}`,
                  borderRadius: 10,
                  padding: 10,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6
                }}
              >
                <div style={{ fontSize: 12, fontWeight: 700, color: matched.length ? '#fdba74' : 'var(--text-muted)' }}>
                  {tactic}
                </div>
                {techniques.length === 0 ? (
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>No detections</div>
                ) : (
                  techniques.map((a) => (
                    <div
                      key={a.mitre.techniqueId}
                      style={{
                        padding: '5px 7px',
                        borderRadius: 6,
                        background: 'var(--bg-elevated)',
                        fontSize: 11
                      }}
                    >
                      <div className="mono" style={{ color: 'var(--accent)', fontWeight: 700 }}>
                        {a.mitre.techniqueId}
                      </div>
                      <div style={{ color: 'var(--text-secondary)' }}>{a.mitre.techniqueName}</div>
                    </div>
                  ))
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Custom IOC Watchlist */}
      <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ fontWeight: 700, fontSize: 15, display: 'flex', alignItems: 'center', gap: 8 }}>
          <ShieldAlert size={16} color="var(--accent)" /> Custom Threat Intel IOC Watchlist
        </div>
        <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
          Add malicious IPs, flagged usernames, or payload substrings to immediately hunt across all ingested logs.
        </div>

        <form
          onSubmit={addIoc}
          style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}
        >
          <select
            value={iocType}
            onChange={(e) => setIocType(e.target.value as CustomIocRule['type'])}
          >
            <option value="ip">IP Address</option>
            <option value="username">Username</option>
            <option value="pattern">Payload / Text Pattern</option>
          </select>
          <input
            type="text"
            placeholder="Indicator value (e.g. 185.220.101.44 or /actuator/heapdump)"
            value={iocValue}
            onChange={(e) => setIocValue(e.target.value)}
            style={{ flex: 2, minWidth: 200 }}
            required
          />
          <input
            type="text"
            placeholder="Label (e.g. Known Tor Exit)"
            value={iocLabel}
            onChange={(e) => setIocLabel(e.target.value)}
            style={{ flex: 1, minWidth: 150 }}
          />
          <select
            value={iocSeverity}
            onChange={(e) => setIocSeverity(e.target.value as Severity)}
          >
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <button type="submit" className="btn btn-primary btn-sm">
            <Plus size={14} /> Add IOC
          </button>
        </form>

        {iocRules.length === 0 ? (
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            No custom IOC watchlist rules configured yet.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Indicator</th>
                  <th>Label</th>
                  <th>Severity</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {iocRules.map((r) => (
                  <tr key={r.id}>
                    <td><span className="badge sev-INFO">{r.type}</span></td>
                    <td className="mono">{r.value}</td>
                    <td>{r.label}</td>
                    <td><span className={`badge sev-${r.severity}`}>{r.severity}</span></td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => removeIoc(r.id)}
                      >
                        <Trash2 size={12} /> Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
