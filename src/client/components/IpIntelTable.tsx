import React, { useState } from 'react';
import { Copy, Check, Shield } from 'lucide-react';
import type { IpIntelligence } from '../../shared/types';

interface Props {
  profiles: IpIntelligence[];
  onSelectIp?: (ip: string) => void;
}

export const IpIntelTable: React.FC<Props> = ({ profiles, onSelectIp }) => {
  const [copiedIp, setCopiedIp] = useState<string | null>(null);

  if (profiles.length === 0) {
    return (
      <div className="card empty-state">
        No source IP addresses extracted from current logs yet.
      </div>
    );
  }

  const copyBlock = (ip: string, cmd: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedIp(ip);
    setTimeout(() => setCopiedIp(null), 1500);
  };

  const scoreColor = (score: number) => {
    if (score >= 80) return 'var(--sev-critical)';
    if (score >= 50) return 'var(--sev-high)';
    if (score >= 25) return 'var(--sev-medium)';
    return 'var(--accent)';
  };

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Source IP</th>
            <th>Risk Score</th>
            <th>Severity</th>
            <th>Events</th>
            <th>Auth Fail</th>
            <th>Web Attacks</th>
            <th>Attack Types / Targets</th>
            <th>Quick Block</th>
          </tr>
        </thead>
        <tbody>
          {profiles.map((p) => (
            <tr key={p.ip}>
              <td>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <button
                    type="button"
                    className="copy-cmd"
                    onClick={() => onSelectIp?.(p.ip)}
                    title="Filter alerts & events by this IP"
                  >
                    {p.ip}
                  </button>
                  {p.isPrivate && (
                    <span className="badge sev-INFO" style={{ fontSize: 10 }}>
                      LAN
                    </span>
                  )}
                </div>
              </td>
              <td>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <div className="risk-bar-bg">
                    <div
                      className="risk-bar-fill"
                      style={{
                        width: `${p.riskScore}%`,
                        background: scoreColor(p.riskScore)
                      }}
                    />
                  </div>
                  <strong className="mono">{p.riskScore}</strong>
                </div>
              </td>
              <td>
                <span className={`badge sev-${p.severity}`}>{p.severity}</span>
              </td>
              <td className="mono">{p.eventCount}</td>
              <td className="mono" style={{ color: p.failedAuthCount > 0 ? 'var(--sev-high)' : undefined }}>
                {p.failedAuthCount}
              </td>
              <td className="mono" style={{ color: p.webAttackCount > 0 ? 'var(--sev-critical)' : undefined }}>
                {p.webAttackCount}
              </td>
              <td>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                  <div style={{ fontSize: 12 }}>
                    {p.attackTypes.length > 0 ? p.attackTypes.join(', ') : 'Normal / Low-risk traffic'}
                  </div>
                  {p.targetedUsers.length > 0 && (
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      Users: <span className="mono">{p.targetedUsers.slice(0, 4).join(', ')}</span>
                    </div>
                  )}
                  {p.targetedPaths.length > 0 && (
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      Paths: <span className="mono">{p.targetedPaths.slice(0, 3).join(', ')}</span>
                    </div>
                  )}
                </div>
              </td>
              <td>
                {p.riskScore >= 25 ? (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => copyBlock(p.ip, p.recommendedBlocks.ufw)}
                    title={p.recommendedBlocks.ufw}
                  >
                    <Shield size={12} />
                    {copiedIp === p.ip ? (
                      <>
                        <Check size={12} color="#22c55e" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy size={12} /> Copy UFW
                      </>
                    )}
                  </button>
                ) : (
                  <span style={{ color: 'var(--text-muted)', fontSize: 12 }}>—</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
