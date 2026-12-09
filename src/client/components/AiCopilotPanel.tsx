import React, { useEffect, useState } from 'react';
import { Bot, Send, Settings2, Sparkles, Copy, Check } from 'lucide-react';
import type {
  AiChatMessage,
  AiInvestigationReport,
  AiProviderType,
  SiemStateSnapshot
} from '../../shared/types';

interface Props {
  snapshot: SiemStateSnapshot | null;
  selectedTarget: { targetType: 'case' | 'alert' | 'global'; targetId: string } | null;
  onSnapshot: (snap: SiemStateSnapshot) => void;
}

const SUGGESTED_QUESTIONS = [
  'Did any attacker successfully compromise an account?',
  'Which IPs should I block first and how?',
  'Give an executive summary of this incident',
  'Generate a Sigma rule for the top threat'
];

export const AiCopilotPanel: React.FC<Props> = ({ snapshot, selectedTarget, onSnapshot }) => {
  const [targetType, setTargetType] = useState<'case' | 'alert' | 'global'>(
    selectedTarget?.targetType ?? 'global'
  );
  const [targetId, setTargetId] = useState<string>(selectedTarget?.targetId ?? 'global');
  const [report, setReport] = useState<AiInvestigationReport | null>(null);
  const [investigating, setInvestigating] = useState(false);

  const [messages, setMessages] = useState<AiChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      content:
        'SignalTrace AI SOC Copilot ready. Ask me about attacker behavior, compromised accounts, prioritized firewall blocks, or Sigma rules — or run an automated investigation briefing on the left.',
      timestamp: new Date().toISOString(),
      providerUsed: 'local-copilot'
    }
  ]);
  const [question, setQuestion] = useState('');
  const [asking, setAsking] = useState(false);

  const [showProviderCfg, setShowProviderCfg] = useState(false);
  const [provider, setProvider] = useState<AiProviderType>(
    snapshot?.aiStatus.provider ?? 'local-copilot'
  );
  const [model, setModel] = useState(snapshot?.aiStatus.model ?? 'SignalTrace-SOC-Reasoner-v1');
  const [apiKey, setApiKey] = useState('');
  const [baseUrl, setBaseUrl] = useState(snapshot?.aiStatus.baseUrl ?? 'https://api.openai.com/v1');
  const [copiedSigma, setCopiedSigma] = useState(false);

  const runInvestigation = async (
    tType: 'case' | 'alert' | 'global' = targetType,
    tId: string = targetId
  ) => {
    setInvestigating(true);
    try {
      const res = await fetch('/api/ai/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetType: tType, targetId: tId })
      });
      if (res.ok) {
        setReport(await res.json());
      }
    } finally {
      setInvestigating(false);
    }
  };

  useEffect(() => {
    if (selectedTarget) {
      setTargetType(selectedTarget.targetType);
      setTargetId(selectedTarget.targetId);
      runInvestigation(selectedTarget.targetType, selectedTarget.targetId);
    } else if (!report && snapshot) {
      runInvestigation('global', 'global');
    }
  }, [selectedTarget]);

  const sendQuestion = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed) return;
    const userMsg: AiChatMessage = {
      id: String(Date.now()),
      role: 'user',
      content: trimmed,
      timestamp: new Date().toISOString()
    };
    setMessages((prev) => [...prev, userMsg]);
    setQuestion('');
    setAsking(true);
    try {
      const res = await fetch('/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: trimmed })
      });
      if (res.ok) {
        const reply = (await res.json()) as AiChatMessage;
        setMessages((prev) => [...prev, reply]);
      }
    } finally {
      setAsking(false);
    }
  };

  const saveProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch('/api/ai/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ provider, model, apiKey, baseUrl })
    });
    if (res.ok) {
      onSnapshot(await res.json());
      setShowProviderCfg(false);
    }
  };

  const aiStatus = snapshot?.aiStatus;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {/* AI Engine Bar */}
      <div
        className="card"
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          flexWrap: 'wrap'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <Bot size={20} color="var(--accent)" />
          <div>
            <div style={{ fontWeight: 700 }}>AI SOC Investigation Engine</div>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              Active Provider:{' '}
              <span className="mono" style={{ color: 'var(--accent)' }}>
                {aiStatus?.provider ?? 'local-copilot'}
              </span>{' '}
              ({aiStatus?.model ?? 'SignalTrace-SOC-Reasoner-v1'})
              {aiStatus?.provider !== 'local-copilot' && !aiStatus?.apiKeyConfigured
                ? ' — No API key set; auto-falling back to Local SOC Reasoner'
                : ''}
            </div>
          </div>
        </div>

        <button
          type="button"
          className="btn btn-sm"
          onClick={() => setShowProviderCfg(!showProviderCfg)}
        >
          <Settings2 size={14} /> Configure AI Provider
        </button>
      </div>

      {showProviderCfg && (
        <form
          className="card"
          onSubmit={saveProvider}
          style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12 }}
        >
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
            <span>Provider</span>
            <select
              value={provider}
              onChange={(e) => {
                const p = e.target.value as AiProviderType;
                setProvider(p);
                if (p === 'local-copilot') setModel('SignalTrace-SOC-Reasoner-v1');
                else if (p === 'gemini') setModel('gemini-2.5-flash');
                else setModel('gpt-4o-mini');
              }}
            >
              <option value="local-copilot">Built-in Local SOC Reasoner (Offline, Zero Key)</option>
              <option value="gemini">Google Gemini API</option>
              <option value="openai">OpenAI / Compatible API</option>
            </select>
          </label>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
            <span>Model Name</span>
            <input value={model} onChange={(e) => setModel(e.target.value)} />
          </label>
          {provider !== 'local-copilot' && (
            <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
              <span>API Key (kept in memory only)</span>
              <input
                type="password"
                placeholder="Paste API key..."
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
              />
            </label>
          )}
          {provider === 'openai' && (
            <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
              <span>Base URL</span>
              <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
            </label>
          )}
          <div style={{ display: 'flex', alignItems: 'flex-end' }}>
            <button type="submit" className="btn btn-primary btn-sm">
              Save AI Settings
            </button>
          </div>
        </form>
      )}

      {/* Main Split Workspace */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))',
          gap: 16,
          alignItems: 'start'
        }}
      >
        {/* Left: Automated Investigation Report */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap'
            }}
          >
            <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
              <Sparkles size={16} color="var(--accent)" /> Automated Investigation Briefing
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <select
                value={`${targetType}:${targetId}`}
                onChange={(e) => {
                  const [t, ...rest] = e.target.value.split(':');
                  const id = rest.join(':');
                  setTargetType(t as 'case' | 'alert' | 'global');
                  setTargetId(id);
                }}
              >
                <option value="global:global">Global Incident Briefing</option>
                {(snapshot?.cases ?? []).map((c) => (
                  <option key={c.id} value={`case:${c.id}`}>
                    Case {c.id} ({c.severity})
                  </option>
                ))}
                {(snapshot?.alerts ?? []).slice(0, 10).map((a) => (
                  <option key={a.id} value={`alert:${a.id}`}>
                    Alert {a.ruleId} ({a.sourceIp ?? 'N/A'})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={investigating}
                onClick={() => runInvestigation(targetType, targetId)}
              >
                {investigating ? 'Analyzing...' : 'Investigate'}
              </button>
            </div>
          </div>

          {report ? (
            <>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <span className="badge sev-LOW">
                  Confidence: {report.confidenceScore}%
                </span>
                <span
                  className={`badge ${
                    report.falsePositiveRisk === 'LOW'
                      ? 'sev-INFO'
                      : report.falsePositiveRisk === 'MEDIUM'
                      ? 'sev-MEDIUM'
                      : 'sev-HIGH'
                  }`}
                >
                  False Positive Risk: {report.falsePositiveRisk}
                </span>
                <span className="badge sev-INFO mono">{report.providerUsed}</span>
              </div>

              <div>
                <div className="section-label">Executive Summary</div>
                <div style={{ color: '#e2e8f0' }}>{report.executiveSummary}</div>
              </div>

              <div>
                <div className="section-label">Reconstructed Attack Storyline</div>
                <div className="code-block" style={{ whiteSpace: 'pre-wrap' }}>
                  {report.attackStoryline.join('\n')}
                </div>
              </div>

              <div>
                <div className="section-label">Impact Assessment</div>
                <div style={{ color: '#fde68a', fontSize: 13 }}>{report.impactAssessment}</div>
              </div>

              <div>
                <div className="section-label">Containment &amp; Eradication Steps</div>
                <ul className="remediation-list">
                  {report.containmentSteps.map((s, idx) => (
                    <li key={idx}>{s}</li>
                  ))}
                </ul>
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
                    Generated Sigma Rule
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      navigator.clipboard.writeText(report.sigmaRule);
                      setCopiedSigma(true);
                      setTimeout(() => setCopiedSigma(false), 1500);
                    }}
                  >
                    {copiedSigma ? <Check size={12} color="#22c55e" /> : <Copy size={12} />}
                    {copiedSigma ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="code-block" style={{ margin: 0 }}>{report.sigmaRule}</pre>
              </div>
            </>
          ) : (
            <div className="empty-state">Click &ldquo;Investigate&rdquo; to generate an AI briefing.</div>
          )}
        </div>

        {/* Right: Interactive AI SOC Analyst Chat */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
            <Bot size={16} color="var(--accent)" /> Ask the AI SOC Analyst
          </div>

          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {SUGGESTED_QUESTIONS.map((q) => (
              <button
                key={q}
                type="button"
                className="btn btn-sm"
                style={{ fontSize: 11 }}
                onClick={() => sendQuestion(q)}
              >
                {q}
              </button>
            ))}
          </div>

          <div
            style={{
              background: 'var(--bg-root)',
              border: '1px solid var(--border)',
              borderRadius: 10,
              padding: 12,
              minHeight: 340,
              maxHeight: 460,
              overflowY: 'auto',
              display: 'flex',
              flexDirection: 'column',
              gap: 10
            }}
          >
            {messages.map((m) => (
              <div
                key={m.id}
                style={{
                  alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start',
                  maxWidth: '90%',
                  padding: '9px 12px',
                  borderRadius: 10,
                  background: m.role === 'user' ? 'rgba(37, 99, 235, 0.25)' : 'var(--bg-elevated)',
                  border: '1px solid var(--border)'
                }}
              >
                <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 3 }}>
                  {m.role === 'user' ? 'You' : `AI Analyst (${m.providerUsed ?? 'copilot'})`}
                </div>
                <div style={{ whiteSpace: 'pre-wrap', fontSize: 13 }}>{m.content}</div>
              </div>
            ))}
            {asking && (
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Correlating telemetry and formulating response...
              </div>
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendQuestion(question);
            }}
            style={{ display: 'flex', gap: 8 }}
          >
            <input
              type="text"
              placeholder="Ask about attacks, compromised users, IPs to block, or Sigma rules..."
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              style={{ flex: 1 }}
            />
            <button type="submit" className="btn btn-primary" disabled={asking}>
              <Send size={14} /> Ask
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
