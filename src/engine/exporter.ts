import type { SiemStateSnapshot } from '../shared/types.js';

function csvEscape(val: unknown): string {
  const str = String(val ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function exportAsJson(snapshot: SiemStateSnapshot): string {
  return JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      summary: snapshot.summary,
      alerts: snapshot.alerts,
      ipProfiles: snapshot.ipProfiles
    },
    null,
    2
  );
}

export function exportAsCsv(snapshot: SiemStateSnapshot): string {
  const headers = [
    'AlertID',
    'RuleID',
    'Severity',
    'Category',
    'SourceIP',
    'Username',
    'EventCount',
    'FirstSeen',
    'LastSeen',
    'MITRE_Technique',
    'Title',
    'TopRemediation'
  ];

  const rows = snapshot.alerts.map((a) => [
    a.id,
    a.ruleId,
    a.severity,
    a.category,
    a.sourceIp ?? '',
    a.username ?? '',
    a.eventCount,
    a.firstSeen,
    a.lastSeen,
    `${a.mitre.techniqueId} (${a.mitre.techniqueName})`,
    a.title,
    a.remediation[0] ?? ''
  ]);

  return [headers.join(','), ...rows.map((r) => r.map(csvEscape).join(','))].join('\n');
}

export function exportAsMarkdown(snapshot: SiemStateSnapshot): string {
  const { summary, alerts, ipProfiles } = snapshot;
  const lines: string[] = [
    '# SignalTrace SIEM Security Incident Report',
    '',
    `Generated: ${new Date().toISOString()}`,
    '',
    '## Executive Summary',
    '',
    `- **Total Events Analyzed:** ${summary.totalEvents}`,
    `- **Total Alerts Triggered:** ${summary.totalAlerts} (Critical: ${summary.criticalAlerts}, High: ${summary.highAlerts}, Medium: ${summary.mediumAlerts}, Low: ${summary.lowAlerts})`,
    `- **Unique Source IPs:** ${summary.uniqueIps} (${summary.maliciousIps} flagged)`,
    `- **Peak IP Risk Score:** ${summary.peakRiskScore}/100`,
    ''
  ];

  if (ipProfiles.length > 0) {
    lines.push('## Top Flagged Source IPs', '');
    lines.push('| IP Address | Risk Score | Severity | Failed Auth | Web Attacks | Attack Types |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const ip of ipProfiles.filter((p) => p.riskScore > 0).slice(0, 15)) {
      lines.push(
        `| \`${ip.ip}\` | ${ip.riskScore}/100 | ${ip.severity} | ${ip.failedAuthCount} | ${ip.webAttackCount} | ${ip.attackTypes.join(', ') || 'Suspicious activity'} |`
      );
    }
    lines.push('');
  }

  lines.push('## Detected Threat Alerts', '');
  if (alerts.length === 0) {
    lines.push('No threat alerts triggered for the analyzed logs.');
  } else {
    for (const a of alerts) {
      lines.push(`### [${a.severity}] ${a.title}`);
      lines.push(`- **Rule:** \`${a.ruleId}\` — ${a.ruleName}`);
      lines.push(`- **MITRE ATT&CK:** ${a.mitre.tactic} / ${a.mitre.techniqueId} (${a.mitre.techniqueName})`);
      lines.push(`- **Window:** ${a.firstSeen} -> ${a.lastSeen} (${a.eventCount} events)`);
      if (a.sourceIp) lines.push(`- **Source IP:** \`${a.sourceIp}\``);
      lines.push(`- **Description:** ${a.description}`);
      lines.push('- **Recommended Remediation:**');
      for (const rem of a.remediation) {
        lines.push(`  - ${rem}`);
      }
      lines.push('');
    }
  }

  return lines.join('\n');
}
