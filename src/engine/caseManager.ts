import crypto from 'node:crypto';
import type {
  AnalystNote,
  CaseStatus,
  IncidentCase,
  MitreMapping,
  PlaybookStep,
  Severity,
  ThreatAlert
} from '../shared/types.js';

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1
};

export interface CaseOverrides {
  status?: CaseStatus;
  completedStepIds?: Set<string>;
  notes?: AnalystNote[];
}

function mapKillChainStage(alert: ThreatAlert): string {
  const tactic = alert.mitre.tactic.toLowerCase();
  if (tactic.includes('recon') || tactic.includes('discovery')) return 'Reconnaissance & Discovery';
  if (tactic.includes('credential')) return 'Credential Access';
  if (tactic.includes('initial')) return 'Initial Access / Exploitation';
  if (tactic.includes('execution')) return 'Execution';
  if (tactic.includes('privilege')) return 'Privilege Escalation';
  return alert.category;
}

function generateSigmaRule(
  caseId: string,
  title: string,
  alerts: ThreatAlert[],
  sourceIps: string[]
): string {
  const ruleIds = alerts.map((a) => a.ruleId);
  const techniques = Array.from(new Set(alerts.map((a) => a.mitre.techniqueId.toLowerCase())));
  const isWeb = ruleIds.some((r) => r.startsWith('RULE-WEB-'));
  const isSsh = ruleIds.some((r) => r.startsWith('RULE-BF-') || r === 'RULE-COMP-001' || r === 'RULE-PRIV-001');

  const logsource = isWeb
    ? '  category: webserver\n  product: nginx'
    : isSsh
    ? '  product: linux\n  service: sshd'
    : '  category: security';

  const keywords = isWeb
    ? ["'UNION SELECT'", "'<script'", "'/.env'", "'/etc/passwd'", "'sqlmap'", "'nuclei'"]
    : isSsh
    ? ["'Failed password'", "'Invalid user'", "'Accepted password'"]
    : sourceIps.slice(0, 5).map((ip) => `'${ip}'`);

  const sev = alerts[0]?.severity.toLowerCase() ?? 'high';

  return [
    `title: SignalTrace Auto-Generated Rule - ${title}`,
    `id: ${crypto.createHash('md5').update(caseId).digest('hex')}`,
    `status: experimental`,
    `description: Detects correlated activity observed in ${caseId} (${ruleIds.join(', ')})`,
    `author: SignalTrace AI SOC`,
    `logsource:`,
    logsource,
    `detection:`,
    `  selection:`,
    `    keywords:`,
    ...keywords.map((k) => `      - ${k}`),
    ...(sourceIps.length > 0
      ? [`  filter_ip:`, `    src_ip:`, ...sourceIps.slice(0, 5).map((ip) => `      - '${ip}'`)]
      : []),
    `  condition: selection`,
    `level: ${sev}`,
    `tags:`,
    ...techniques.map((t) => `  - attack.${t}`)
  ].join('\n');
}

function buildPlaybook(alerts: ThreatAlert[], sourceIps: string[], users: string[]): PlaybookStep[] {
  const steps: Array<{ id: string; label: string }> = [];
  const hasCompromise = alerts.some((a) => a.ruleId === 'RULE-COMP-001');
  const hasWeb = alerts.some((a) => a.ruleId.startsWith('RULE-WEB-'));
  const hasLfi200 = alerts.some((a) => a.ruleId === 'RULE-WEB-LFI' && a.severity === 'CRITICAL');

  if (sourceIps.length > 0) {
    steps.push({
      id: 'contain-ip',
      label: `Block malicious source IP(s) ${sourceIps.join(', ')} at edge firewall / WAF`
    });
  }
  if (hasCompromise && users.length > 0) {
    steps.push({
      id: 'revoke-creds',
      label: `Terminate active sessions and rotate passwords/keys for compromised account(s): ${users.join(', ')}`
    });
    steps.push({
      id: 'audit-persistence',
      label: 'Inspect host ~/.ssh/authorized_keys, cron jobs, and recent sudo commands for persistence'
    });
  }
  if (hasLfi200) {
    steps.push({
      id: 'rotate-secrets',
      label: 'Rotate API keys, DB credentials, and .env secrets (HTTP 200 observed on sensitive path)'
    });
  }
  if (hasWeb) {
    steps.push({
      id: 'waf-harden',
      label: 'Verify WAF signatures (SQLi/XSS/LFI/RCE) and inspect backend application error logs'
    });
  }
  steps.push({
    id: 'document-close',
    label: 'Document root cause in analyst notes and export incident report'
  });

  return steps.map((s) => ({ ...s, completed: false }));
}

export function buildIncidentCases(
  alerts: ThreatAlert[],
  overridesMap: Map<string, CaseOverrides> = new Map()
): IncidentCase[] {
  if (alerts.length === 0) return [];

  // Group alerts primarily by sourceIp; alerts without IP group by ruleId
  const groups = new Map<string, ThreatAlert[]>();
  for (const alert of alerts) {
    const key = alert.sourceIp ? `ip:${alert.sourceIp}` : `rule:${alert.ruleId}`;
    const list = groups.get(key) ?? [];
    list.push(alert);
    groups.set(key, list);
  }

  const cases: IncidentCase[] = [];

  for (const [groupKey, groupAlerts] of groups.entries()) {
    const sorted = [...groupAlerts].sort(
      (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
    );
    const highestSeverity = sorted[0].severity;
    const sourceIps = Array.from(
      new Set(groupAlerts.map((a) => a.sourceIp).filter(Boolean))
    ) as string[];
    const targetUsers = Array.from(
      new Set(groupAlerts.map((a) => a.username).filter(Boolean))
    ) as string[];

    const mitreMap = new Map<string, MitreMapping>();
    for (const a of groupAlerts) {
      mitreMap.set(a.mitre.techniqueId, a.mitre);
    }

    const stages = Array.from(new Set(groupAlerts.map(mapKillChainStage)));
    const firstSeen = groupAlerts.reduce(
      (min, a) => (a.firstSeen < min ? a.firstSeen : min),
      groupAlerts[0].firstSeen
    );
    const lastSeen = groupAlerts.reduce(
      (max, a) => (a.lastSeen > max ? a.lastSeen : max),
      groupAlerts[0].lastSeen
    );
    const totalEvents = groupAlerts.reduce((acc, a) => acc + a.eventCount, 0);

    const caseHash = crypto
      .createHash('sha1')
      .update(groupKey)
      .digest('hex')
      .slice(0, 6)
      .toUpperCase();
    const caseId = `CASE-${caseHash}`;

    const multiVector = groupAlerts.length > 1;
    const primaryActor = sourceIps[0] ?? 'Unknown Source';
    const title = multiVector
      ? `Multi-Stage Threat Activity from ${primaryActor} (${groupAlerts.length} correlated rules)`
      : sorted[0].title;

    const confidence = Math.min(
      99,
      55 +
        groupAlerts.length * 10 +
        (highestSeverity === 'CRITICAL' ? 20 : highestSeverity === 'HIGH' ? 12 : 5)
    );

    const summary = `Correlated ${groupAlerts.length} detection rule(s) covering ${totalEvents} event(s) across ${stages.join(
      ' → '
    )}.${targetUsers.length ? ` Targeted accounts: ${targetUsers.join(', ')}.` : ''}`;

    const override = overridesMap.get(caseId);
    const playbook = buildPlaybook(groupAlerts, sourceIps, targetUsers).map((step) => ({
      ...step,
      completed: override?.completedStepIds?.has(step.id) ?? false
    }));

    cases.push({
      id: caseId,
      title,
      severity: highestSeverity,
      status: override?.status ?? 'OPEN',
      confidence,
      sourceIps,
      targetUsers,
      alertIds: groupAlerts.map((a) => a.id),
      killChainStages: stages,
      mitreTechniques: Array.from(mitreMap.values()),
      firstSeen,
      lastSeen,
      totalEvents,
      summary,
      playbook,
      notes: override?.notes ?? [],
      generatedSigmaRule: generateSigmaRule(caseId, title, groupAlerts, sourceIps)
    });
  }

  cases.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.confidence - a.confidence;
  });

  return cases;
}
