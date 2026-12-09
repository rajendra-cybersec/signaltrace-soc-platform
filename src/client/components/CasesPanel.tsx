import React, { useState } from 'react';
import {
  Bot,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  MessageSquarePlus,
  Square
} from 'lucide-react';
import type { CaseStatus, IncidentCase, SiemStateSnapshot } from '../../shared/types';

interface Props {
  cases: IncidentCase[];
  onSnapshot: (snap: SiemStateSnapshot) => void;
  onInvestigateCase: (caseId: string) => void;
}

export const CasesPanel: React.FC<Props> = ({ cases, onSnapshot, onInvestigateCase }) => {
  const [expandedId, setExpandedId] = useState<string | null>(cases[0]?.id ?? null);
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [copiedSigma, setCopiedSigma] = useState<string | null>(null);

  if (cases.length === 0) {
    return (
      <div className="card empty-state">
        No correlated incident cases yet. Ingest logs with suspicious activity to auto-generate cases.
      </div>
    );
  }

  const updateStatus = async (caseId: string, status: CaseStatus) => {
    const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status })
    });
    if (res.ok) onSnapshot(await res.json());
  };

  const toggleStep = async (caseId: string, stepId: string) => {
    const res = await fetch(
      `/api/cases/${encodeURIComponent(caseId)}/playbook/${encodeURIComponent(stepId)}`,
      { method: 'PATCH' }
    );
    if (res.ok) onSnapshot(await res.json());
  };

  const submitNote = async (e: React.FormEvent, caseId: string) => {
    e.preventDefault();
    const text = (noteDrafts[caseId] ?? '').trim();
    if (!text) return;
    const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text })
    });
    if (res.ok) {
      onSnapshot(await res.json());
      setNoteDrafts((prev) => ({ ...prev, [caseId]: '' }));
    }
  };

  const copySigma = (caseId: string, yaml: string) => {
    navigator.clipboard.writeText(yaml);
    setCopiedSigma(caseId);
    setTimeout(() => setCopiedSigma(null), 1500);
  };

  return (
    <div className="alert-list">
      {cases.map((c) => {
        const isOpen = expandedId === c.id;
        const doneCount = c.playbook.filter((s) => s.completed).length;

        return (
          <div key={c.id} className={`alert-card ${isOpen ? 'expanded' : ''}`}>
            <div
              className="alert-header"
              onClick={() => setExpandedId(isOpen ? null : c.id)}
            >
              <div className="alert-header-main">
                <div className="alert-title-row">
                  <span className={`badge sev-${c.severity}`}>{c.severity}</span>
                  <span className="mono" style={{ fontSize: 12, color: 'var(--accent)', fontWeight: 700 }}>
                    {c.id}
                  </span>
                  <span className="badge sev-INFO">{c.status}</span>
                  <span className="alert-title">{c.title}</span>
                </div>
                <div className="alert-meta-row">
                  <span>Confidence: <strong>{c.confidence}%</strong></span>
                  <span>Kill Chain: <strong>{c.killChainStages.join(' → ')}</strong></span>
                  <span>Playbook: <strong>{doneCount}/{c.playbook.length}</strong></span>
                  <span>Events: <strong>{c.totalEvents}</strong></span>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={(e) => {
                    e.stopPropagation();
                    onInvestigateCase(c.id);
                  }}
                >
                  <Bot size={14} /> AI Investigate
                </button>
                {isOpen ? <ChevronDown size={18} /> : <ChevronRight size={18} />}
              </div>
            </div>

            {isOpen && (
              <div className="alert-body">
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                    flexWrap: 'wrap'
                  }}
                >
                  <div style={{ color: '#e2e8f0', flex: 1 }}>{c.summary}</div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Case Status:</span>
                    <select
                      value={c.status}
                      onChange={(e) => updateStatus(c.id, e.target.value as CaseStatus)}
                    >
                      <option value="OPEN">OPEN</option>
                      <option value="INVESTIGATING">INVESTIGATING</option>
                      <option value="CONTAINED">CONTAINED</option>
                      <option value="RESOLVED">RESOLVED</option>
                      <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                    </select>
                  </div>
                </div>

                <div>
                  <div className="section-label">Containment Playbook</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {c.playbook.map((step) => (
                      <button
                        key={step.id}
                        type="button"
                        onClick={() => toggleStep(c.id, step.id)}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 8,
                          textAlign: 'left',
                          background: 'var(--bg-surface)',
                          border: '1px solid var(--border)',
                          borderRadius: 8,
                          padding: '8px 10px',
                          color: step.completed ? 'var(--text-muted)' : 'var(--text-primary)',
                          textDecoration: step.completed ? 'line-through' : 'none'
                        }}
                      >
                        {step.completed ? (
                          <CheckSquare size={16} color="var(--ok)" />
                        ) : (
                          <Square size={16} color="var(--text-muted)" />
                        )}
                        <span style={{ fontSize: 13 }}>{step.label}</span>
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      marginBottom: 6
                    }}
                  >
                    <div className="section-label" style={{ margin: 0 }}>
                      Auto-Generated Sigma Detection Rule
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => copySigma(c.id, c.generatedSigmaRule)}
                    >
                      {copiedSigma === c.id ? (
                        <>
                          <Check size={12} color="#22c55e" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy size={12} /> Copy Sigma YAML
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="code-block" style={{ margin: 0 }}>{c.generatedSigmaRule}</pre>
                </div>

                <div>
                  <div className="section-label">Analyst Investigation Notes ({c.notes.length})</div>
                  {c.notes.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 8 }}>
                      {c.notes.map((n) => (
                        <div
                          key={n.id}
                          style={{
                            padding: '8px 10px',
                            background: 'var(--bg-surface)',
                            border: '1px solid var(--border)',
                            borderRadius: 8
                          }}
                        >
                          <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                            <strong>{n.author}</strong> • {n.timestamp.replace('T', ' ').slice(0, 19)}
                          </div>
                          <div style={{ marginTop: 2 }}>{n.text}</div>
                        </div>
                      ))}
                    </div>
                  )}
                  <form
                    onSubmit={(e) => submitNote(e, c.id)}
                    style={{ display: 'flex', gap: 8 }}
                  >
                    <input
                      type="text"
                      placeholder="Add investigation findings or remediation note..."
                      value={noteDrafts[c.id] ?? ''}
                      onChange={(e) =>
                        setNoteDrafts((prev) => ({ ...prev, [c.id]: e.target.value }))
                      }
                      style={{ flex: 1 }}
                    />
                    <button type="submit" className="btn btn-sm">
                      <MessageSquarePlus size={14} /> Add Note
                    </button>
                  </form>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};
