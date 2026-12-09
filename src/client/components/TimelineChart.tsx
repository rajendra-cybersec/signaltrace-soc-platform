import React, { useState } from 'react';
import type { TimelineBucket } from '../../shared/types';

interface Props {
  buckets: TimelineBucket[];
}

export const TimelineChart: React.FC<Props> = ({ buckets }) => {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  if (buckets.length === 0) {
    return (
      <div className="card">
        <div className="kpi-head" style={{ marginBottom: 8 }}>
          <span>Event &amp; Anomaly Timeline</span>
        </div>
        <div className="empty-state" style={{ padding: '28px 12px' }}>
          Ingest logs to visualize event volume and threat spikes over time.
        </div>
      </div>
    );
  }

  const width = 960;
  const height = 210;
  const padLeft = 40;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 32;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxTotal = Math.max(
    1,
    ...buckets.map((b) => b.totalEvents)
  );
  const slotW = plotW / buckets.length;
  const barW = Math.max(4, Math.min(28, slotW * 0.65));

  const hovered = hoveredIdx !== null ? buckets[hoveredIdx] : null;

  return (
    <div className="card">
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          flexWrap: 'wrap',
          marginBottom: 10
        }}
      >
        <div className="kpi-head" style={{ margin: 0 }}>
          <span>Event &amp; Threat Timeline</span>
        </div>
        <div style={{ display: 'flex', gap: 14, fontSize: 12, color: 'var(--text-secondary)' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 10, height: 10, borderRadius: 2, background: '#38bdf8' }} />
            Total Events
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 10, height: 10, borderRadius: 2, background: '#f97316' }} />
            Auth Failures
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span style={{ width: 10, height: 10, borderRadius: 2, background: '#ef4444' }} />
            Alerts Triggered
          </span>
        </div>
      </div>

      <div style={{ position: 'relative', width: '100%' }}>
        <svg
          viewBox={`0 0 ${width} ${height}`}
          style={{ width: '100%', height: 'auto', display: 'block' }}
        >
          {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
            const y = padTop + plotH * (1 - frac);
            const val = Math.round(maxTotal * frac);
            return (
              <g key={frac}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="#1e293b"
                  strokeDasharray="3 3"
                />
                <text
                  x={padLeft - 6}
                  y={y + 4}
                  textAnchor="end"
                  fill="#64748b"
                  fontSize="10"
                >
                  {val}
                </text>
              </g>
            );
          })}

          {buckets.map((b, i) => {
            const cx = padLeft + i * slotW + slotW / 2;
            const totalH = (b.totalEvents / maxTotal) * plotH;
            const failH = (b.authFailures / maxTotal) * plotH;
            const x = cx - barW / 2;
            const isHovered = hoveredIdx === i;

            return (
              <g
                key={b.bucketStart}
                onMouseEnter={() => setHoveredIdx(i)}
                onMouseLeave={() => setHoveredIdx(null)}
                style={{ cursor: 'pointer' }}
              >
                <rect
                  x={padLeft + i * slotW}
                  y={padTop}
                  width={slotW}
                  height={plotH}
                  fill={isHovered ? 'rgba(56, 189, 248, 0.08)' : 'transparent'}
                />
                <rect
                  x={x}
                  y={padTop + plotH - totalH}
                  width={barW}
                  height={Math.max(2, totalH)}
                  rx={3}
                  fill="#0ea5e9"
                  opacity={isHovered ? 1 : 0.75}
                />
                {b.authFailures > 0 && (
                  <rect
                    x={x}
                    y={padTop + plotH - failH}
                    width={barW}
                    height={Math.max(2, failH)}
                    rx={2}
                    fill="#f97316"
                  />
                )}
                {b.alertsTriggered > 0 && (
                  <circle
                    cx={cx}
                    cy={Math.max(padTop + 6, padTop + plotH - totalH - 6)}
                    r={4.5}
                    fill="#ef4444"
                    stroke="#090d14"
                    strokeWidth={1.5}
                  />
                )}
                {(buckets.length <= 14 || i % Math.ceil(buckets.length / 10) === 0) && (
                  <text
                    x={cx}
                    y={height - 10}
                    textAnchor="middle"
                    fill="#64748b"
                    fontSize="10"
                  >
                    {b.label}
                  </text>
                )}
              </g>
            );
          })}
        </svg>

        {hovered && (
          <div
            style={{
              marginTop: 6,
              padding: '6px 12px',
              borderRadius: 8,
              background: 'var(--bg-root)',
              border: '1px solid var(--border)',
              display: 'flex',
              gap: 16,
              fontSize: 12,
              flexWrap: 'wrap'
            }}
          >
            <span className="mono" style={{ color: 'var(--accent)' }}>
              {hovered.label} UTC
            </span>
            <span>Events: <strong>{hovered.totalEvents}</strong></span>
            <span>Auth Failures: <strong style={{ color: 'var(--sev-high)' }}>{hovered.authFailures}</strong></span>
            <span>HTTP 4xx/5xx: <strong>{hovered.webAnomalies}</strong></span>
            <span>Alerts: <strong style={{ color: 'var(--sev-critical)' }}>{hovered.alertsTriggered}</strong></span>
          </div>
        )}
      </div>
    </div>
  );
};
