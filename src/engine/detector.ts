import crypto from 'node:crypto';
import type {
  AiProviderConfig,
  AlertEvidence,
  AnalysisSummary,
  CustomIocRule,
  DetectionConfig,
  IngestionSourceInfo,
  IpIntelligence,
  MitreMapping,
  NormalizedEvent,
  Severity,
  SiemStateSnapshot,
  ThreatAlert,
  TimelineBucket,
  WatchStatus
} from '../shared/types.js';
import { isPrivateIp } from './parser.js';
import { buildIncidentCases, type CaseOverrides } from './caseManager.js';

export const DEFAULT_CONFIG: DetectionConfig = {
  bruteForceThreshold: 5,
  bruteForceWindowMs: 5 * 60 * 1000,
  passwordSprayUserThreshold: 4,
  recon404Threshold: 8,
  reconWindowMs: 2 * 60 * 1000,
  highRequestRateThreshold: 40,
  highRequestRateWindowMs: 60 * 1000
};

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1
};

function safeDecode(input: string): string {
  try {
    return decodeURIComponent(input.replace(/\+/g, ' '));
  } catch {
    return input;
  }
}

function makeAlertId(ruleId: string, key: string): string {
  return crypto.createHash('sha1').update(`${ruleId}:${key}`).digest('hex').slice(0, 12);
}

function toEvidence(events: NormalizedEvent[], limit = 8): AlertEvidence[] {
  return events.slice(0, limit).map((e) => ({
    eventId: e.id,
    timestamp: e.timestamp,
    lineNumber: e.lineNumber,
    sourceName: e.sourceName,
    raw: e.raw
  }));
}

function buildBlockCommands(ip: string) {
  return {
    ufw: `sudo ufw deny from ${ip} to any`,
    iptables: `sudo iptables -A INPUT -s ${ip} -j DROP`,
    netsh: `netsh advfirewall firewall add rule name="Block ${ip}" dir=in action=block remoteip=${ip}`,
    nginx: `deny ${ip};`
  };
}

interface WebSignatureRule {
  ruleId: string;
  ruleName: string;
  category: string;
  severity: Severity;
  riskContribution: number;
  mitre: MitreMapping;
  patterns: RegExp[];
  remediation: (ip?: string) => string[];
}

const WEB_SIGNATURE_RULES: WebSignatureRule[] = [
  {
    ruleId: 'RULE-WEB-SQLI',
    ruleName: 'SQL Injection Probe',
    category: 'Web Exploitation',
    severity: 'HIGH',
    riskContribution: 35,
    mitre: {
      tactic: 'Initial Access',
      techniqueId: 'T1190',
      techniqueName: 'Exploit Public-Facing Application'
    },
    patterns: [
      /(\bunion\b\s+(all\s+)?\bselect\b)/i,
      /(['"`]\s*or\s+['"`]?\d+['"`]?\s*=\s*['"`]?\d+)/i,
      /(['"`]\s*or\s+['"`]?[a-z]+['"`]?\s*=\s*['"`]?[a-z]+)/i,
      /(\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b)/i,
      /(\binformation_schema\b|\bxp_cmdshell\b|\bpg_sleep\b)/i,
      /(\bselect\b.+\bfrom\b.+\bwhere\b)/i
    ],
    remediation: (ip) => [
      'Use parameterized queries / prepared statements across all database layers.',
      'Enable WAF SQLi ruleset (e.g., OWASP ModSecurity CRS).',
      ip ? `Block offending IP ${ip} at firewall/reverse proxy if unauthorized.` : 'Review application query logs for data exfiltration.'
    ]
  },
  {
    ruleId: 'RULE-WEB-XSS',
    ruleName: 'Cross-Site Scripting (XSS) Probe',
    category: 'Web Exploitation',
    severity: 'HIGH',
    riskContribution: 25,
    mitre: {
      tactic: 'Initial Access',
      techniqueId: 'T1190',
      techniqueName: 'Exploit Public-Facing Application'
    },
    patterns: [
      /<\s*script\b/i,
      /javascript\s*:/i,
      /\bon(?:error|load|mouseover|focus|click)\s*=/i,
      /<\s*svg\b[^>]*on\w+\s*=/i,
      /document\.cookie|alert\s*\(/i
    ],
    remediation: (ip) => [
      'Enforce strict contextual output encoding and Content-Security-Policy (CSP) headers.',
      'Sanitize user-supplied HTML/query parameters on the server.',
      ip ? `Rate-limit or block IP ${ip} on public web endpoints.` : 'Audit reflected parameters for stored/reflected XSS.'
    ]
  },
  {
    ruleId: 'RULE-WEB-LFI',
    ruleName: 'Path Traversal & Sensitive File Probe',
    category: 'Discovery & Data Access',
    severity: 'HIGH',
    riskContribution: 30,
    mitre: {
      tactic: 'Discovery',
      techniqueId: 'T1083',
      techniqueName: 'File and Directory Discovery'
    },
    patterns: [
      /(?:\.\.[/\\]){2,}/,
      /\/etc\/(?:passwd|shadow|hosts|issue)/i,
      /\/\.env(?:\b|$|\?)/i,
      /\/\.git\/(?:config|HEAD)/i,
      /(?:win\.ini|boot\.ini|web\.config|wp-config\.php)/i,
      /\/proc\/self\/environ/i
    ],
    remediation: (ip) => [
      'Deny public access to dotfiles (.env, .git) at web server configuration level.',
      'Canonicalize and restrict file paths to an allowlisted base directory.',
      ip ? `Inspect any HTTP 200 responses sent to ${ip} and rotate exposed secrets immediately.` : 'Rotate credentials if any sensitive file returned HTTP 200.'
    ]
  },
  {
    ruleId: 'RULE-WEB-CMDI',
    ruleName: 'OS Command Injection / RCE Probe',
    category: 'Execution',
    severity: 'CRITICAL',
    riskContribution: 45,
    mitre: {
      tactic: 'Execution',
      techniqueId: 'T1059',
      techniqueName: 'Command and Scripting Interpreter'
    },
    patterns: [
      /(?:;|\||&&|\$\(|`)\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|python|perl)\b/i,
      /\/bin\/(?:ba)?sh\b/i,
      /\b(?:cmd\.exe|powershell(?:\.exe)?)\b/i
    ],
    remediation: (ip) => [
      'Eliminate shell invocation with user-controlled input; use safe library APIs with argument arrays.',
      'Isolate web worker processes with least-privilege OS permissions.',
      ip ? `Immediately block ${ip} and inspect host processes/cron jobs for persistence.` : 'Audit host for signs of post-exploitation activity.'
    ]
  }
];

const SCANNER_UA_REGEX =
  /\b(sqlmap|nikto|nmap|nuclei|gobuster|dirbuster|wfuzz|ffuf|masscan|hydra|acunetix|nessus|zgrab|wpscan|feroxbuster)\b/i;

function slidingWindowClusters(
  events: NormalizedEvent[],
  windowMs: number,
  minCount: number
): NormalizedEvent[][] {
  if (events.length < minCount) return [];
  const sorted = [...events].sort((a, b) => a.timestampMs - b.timestampMs);
  const clusters: NormalizedEvent[][] = [];
  let start = 0;

  for (let end = 0; end < sorted.length; end++) {
    while (sorted[end].timestampMs - sorted[start].timestampMs > windowMs) {
      start++;
    }
    if (end - start + 1 >= minCount) {
      const slice = sorted.slice(start, end + 1);
      // Merge overlapping cluster if previous ends inside current
      const prev = clusters[clusters.length - 1];
      if (prev && prev[prev.length - 1].timestampMs >= slice[0].timestampMs) {
        const merged = new Map<string, NormalizedEvent>();
        for (const e of prev) merged.set(e.id, e);
        for (const e of slice) merged.set(e.id, e);
        clusters[clusters.length - 1] = Array.from(merged.values());
      } else {
        clusters.push(slice);
      }
    }
  }
  return clusters;
}

export function runDetection(
  events: NormalizedEvent[],
  config: DetectionConfig = DEFAULT_CONFIG,
  iocRules: CustomIocRule[] = []
): ThreatAlert[] {
  const alerts: ThreatAlert[] = [];
  const sortedEvents = [...events].sort((a, b) => a.timestampMs - b.timestampMs);

  // Group events by source IP
  const byIp = new Map<string, NormalizedEvent[]>();
  for (const ev of sortedEvents) {
    if (!ev.sourceIp) continue;
    const list = byIp.get(ev.sourceIp) ?? [];
    list.push(ev);
    byIp.set(ev.sourceIp, list);
  }

  // 1. Per-IP Authentication Correlation Rules
  for (const [ip, ipEvents] of byIp.entries()) {
    const authFailures = ipEvents.filter((e) => e.category === 'auth_failure');
    const authSuccesses = ipEvents.filter((e) => e.category === 'auth_success');

    // RULE-BF-001: Brute Force
    const bfClusters = slidingWindowClusters(
      authFailures,
      config.bruteForceWindowMs,
      config.bruteForceThreshold
    );
    for (const cluster of bfClusters) {
      const users = Array.from(new Set(cluster.map((e) => e.username).filter(Boolean))) as string[];
      const isSevere = cluster.length >= config.bruteForceThreshold * 3;
      alerts.push({
        id: makeAlertId('RULE-BF-001', `${ip}:${cluster[0].timestampMs}`),
        ruleId: 'RULE-BF-001',
        ruleName: 'Authentication Brute-Force Burst',
        title: `Brute-force attack from ${ip} (${cluster.length} failed attempts)`,
        description: `Source IP ${ip} triggered ${cluster.length} failed authentication events within ${Math.round(
          config.bruteForceWindowMs / 60000
        )} minutes${users.length ? ` targeting user(s): ${users.slice(0, 5).join(', ')}` : ''}.`,
        severity: isSevere ? 'CRITICAL' : 'HIGH',
        category: 'Credential Access',
        sourceIp: ip,
        username: users[0],
        eventCount: cluster.length,
        firstSeen: cluster[0].timestamp,
        lastSeen: cluster[cluster.length - 1].timestamp,
        riskContribution: isSevere ? 45 : 30,
        mitre: {
          tactic: 'Credential Access',
          techniqueId: 'T1110.001',
          techniqueName: 'Brute Force: Password Guessing'
        },
        remediation: [
          `Block ${ip} using firewall: ${buildBlockCommands(ip).ufw}`,
          'Enforce SSH key-based authentication and disable password auth.',
          'Deploy Fail2ban or account lockout policies for repeated auth failures.'
        ],
        evidence: toEvidence(cluster)
      });
    }

    // RULE-BF-002: Password Spraying / Username Enumeration
    const sprayClusters = slidingWindowClusters(
      authFailures,
      config.bruteForceWindowMs * 2,
      config.passwordSprayUserThreshold
    );
    for (const cluster of sprayClusters) {
      const distinctUsers = Array.from(
        new Set(cluster.map((e) => e.username).filter(Boolean))
      ) as string[];
      if (distinctUsers.length >= config.passwordSprayUserThreshold) {
        alerts.push({
          id: makeAlertId('RULE-BF-002', `${ip}:${cluster[0].timestampMs}`),
          ruleId: 'RULE-BF-002',
          ruleName: 'Password Spraying / User Enumeration',
          title: `Account enumeration from ${ip} across ${distinctUsers.length} usernames`,
          description: `Source IP ${ip} probed ${distinctUsers.length} distinct usernames (${distinctUsers
            .slice(0, 6)
            .join(', ')}${distinctUsers.length > 6 ? ', ...' : ''}) with failed logins.`,
          severity: 'HIGH',
          category: 'Credential Access',
          sourceIp: ip,
          eventCount: cluster.length,
          firstSeen: cluster[0].timestamp,
          lastSeen: cluster[cluster.length - 1].timestamp,
          riskContribution: 25,
          mitre: {
            tactic: 'Credential Access',
            techniqueId: 'T1110.003',
            techniqueName: 'Brute Force: Password Spraying'
          },
          remediation: [
            `Block ${ip} at edge firewall and inspect targeted accounts.`,
            'Disable unused default usernames (admin, test, guest, postgres) from SSH/login.',
            'Enable MFA across all externally accessible accounts.'
          ],
          evidence: toEvidence(cluster)
        });
      }
    }

    // RULE-COMP-001: Brute-Force Compromise (Success after >= 3 failures)
    for (const ok of authSuccesses) {
      const priorFailures = authFailures.filter(
        (f) => f.timestampMs <= ok.timestampMs && ok.timestampMs - f.timestampMs <= 15 * 60 * 1000
      );
      if (priorFailures.length >= 3) {
        const combined = [...priorFailures.slice(-5), ok];
        alerts.push({
          id: makeAlertId('RULE-COMP-001', `${ip}:${ok.id}`),
          ruleId: 'RULE-COMP-001',
          ruleName: 'Successful Login After Brute Force',
          title: `CRITICAL: ${ip} authenticated as "${ok.username ?? 'unknown'}" after ${priorFailures.length} failures`,
          description: `Source IP ${ip} succeeded in authenticating (${ok.action}) within 15 minutes of ${priorFailures.length} failed login attempts. High likelihood of credential compromise.`,
          severity: 'CRITICAL',
          category: 'Initial Access',
          sourceIp: ip,
          username: ok.username,
          eventCount: combined.length,
          firstSeen: priorFailures[0].timestamp,
          lastSeen: ok.timestamp,
          riskContribution: 55,
          mitre: {
            tactic: 'Initial Access',
            techniqueId: 'T1078',
            techniqueName: 'Valid Accounts'
          },
          remediation: [
            `Immediately terminate active sessions for "${ok.username ?? 'user'}" and rotate credentials.`,
            `Isolate or block source IP ${ip}: ${buildBlockCommands(ip).ufw}`,
            'Audit bash history, authorized_keys, new users, and scheduled tasks on the host.'
          ],
          evidence: toEvidence(combined)
        });
      }
    }

    // RULE-PRIV-001: External Root Login
    const externalRootLogins = authSuccesses.filter(
      (e) => e.username === 'root' && e.sourceFormat === 'ssh-auth' && !isPrivateIp(ip)
    );
    if (externalRootLogins.length > 0) {
      alerts.push({
        id: makeAlertId('RULE-PRIV-001', ip),
        ruleId: 'RULE-PRIV-001',
        ruleName: 'External Root SSH Authentication',
        title: `Direct root SSH login from external IP ${ip}`,
        description: `Direct SSH authentication as root succeeded from non-private IP ${ip}. Direct root SSH login increases blast radius if keys or passwords leak.`,
        severity: 'HIGH',
        category: 'Privilege Escalation',
        sourceIp: ip,
        username: 'root',
        eventCount: externalRootLogins.length,
        firstSeen: externalRootLogins[0].timestamp,
        lastSeen: externalRootLogins[externalRootLogins.length - 1].timestamp,
        riskContribution: 25,
        mitre: {
          tactic: 'Privilege Escalation',
          techniqueId: 'T1078.003',
          techniqueName: 'Valid Accounts: Local Accounts'
        },
        remediation: [
          'Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload sshd.',
          'Require non-root administrative accounts with audited sudo privileges.'
        ],
        evidence: toEvidence(externalRootLogins)
      });
    }

    // RULE-FW-001: Firewall Drop / Port Scan Burst
    const fwBlocks = ipEvents.filter((e) => e.category === 'firewall_block');
    const fwClusters = slidingWindowClusters(fwBlocks, config.bruteForceWindowMs, 5);
    for (const cluster of fwClusters) {
      const ports = Array.from(new Set(cluster.map((e) => e.port).filter(Boolean)));
      if (ports.length >= 3 || cluster.length >= 10) {
        alerts.push({
          id: makeAlertId('RULE-FW-001', `${ip}:${cluster[0].timestampMs}`),
          ruleId: 'RULE-FW-001',
          ruleName: 'Network Port Scan Detected',
          title: `Port scan / firewall drop burst from ${ip} (${ports.length || cluster.length} ports/hits)`,
          description: `Firewall blocked ${cluster.length} packets from ${ip}${
            ports.length ? ` probing ${ports.length} distinct ports (${ports.slice(0, 8).join(', ')})` : ''
          }.`,
          severity: ports.length >= 8 ? 'HIGH' : 'MEDIUM',
          category: 'Discovery',
          sourceIp: ip,
          eventCount: cluster.length,
          firstSeen: cluster[0].timestamp,
          lastSeen: cluster[cluster.length - 1].timestamp,
          riskContribution: 20,
          mitre: {
            tactic: 'Discovery',
            techniqueId: 'T1046',
            techniqueName: 'Network Service Discovery'
          },
          remediation: [
            `Add persistent deny rule for ${ip} if external scanning continues.`,
            'Verify only required services are exposed on public interfaces.'
          ],
          evidence: toEvidence(cluster)
        });
      }
    }
  }

  // 2. Web Signature Rules (Grouped by Rule + Source IP)
  const webEvents = sortedEvents.filter(
    (e) => e.path || e.userAgent || e.category === 'web_request' || e.category === 'auth_failure'
  );

  for (const rule of WEB_SIGNATURE_RULES) {
    const matchesByIp = new Map<string, NormalizedEvent[]>();
    for (const ev of webEvents) {
      const targetText = safeDecode(`${ev.path ?? ''} ${ev.raw}`);
      if (rule.patterns.some((re) => re.test(targetText))) {
        const key = ev.sourceIp ?? 'unknown';
        const arr = matchesByIp.get(key) ?? [];
        arr.push(ev);
        matchesByIp.set(key, arr);
      }
    }

    for (const [ipKey, matches] of matchesByIp.entries()) {
      const ip = ipKey === 'unknown' ? undefined : ipKey;
      const had200 = matches.some((m) => m.statusCode === 200);
      const effectiveSeverity: Severity =
        had200 && rule.ruleId === 'RULE-WEB-LFI' ? 'CRITICAL' : rule.severity;
      const paths = Array.from(new Set(matches.map((m) => m.path).filter(Boolean))) as string[];

      alerts.push({
        id: makeAlertId(rule.ruleId, `${ipKey}:${matches[0].timestampMs}`),
        ruleId: rule.ruleId,
        ruleName: rule.ruleName,
        title: `${rule.ruleName} from ${ip ?? 'unknown source'} (${matches.length} request${
          matches.length > 1 ? 's' : ''
        })${had200 ? ' [HTTP 200]' : ''}`,
        description: `Detected ${matches.length} request(s) matching ${rule.ruleName} signatures${
          paths.length ? ` targeting ${paths.slice(0, 3).join(', ')}` : ''
        }.${had200 ? ' At least one probe returned HTTP 200 OK — verify whether exploitation succeeded!' : ''}`,
        severity: effectiveSeverity,
        category: rule.category,
        sourceIp: ip,
        target: paths[0],
        eventCount: matches.length,
        firstSeen: matches[0].timestamp,
        lastSeen: matches[matches.length - 1].timestamp,
        riskContribution: had200 ? rule.riskContribution + 20 : rule.riskContribution,
        mitre: rule.mitre,
        remediation: rule.remediation(ip),
        evidence: toEvidence(matches)
      });
    }
  }

  // 3. Scanner User-Agent Rule
  const scannerByIp = new Map<string, { tools: Set<string>; events: NormalizedEvent[] }>();
  for (const ev of webEvents) {
    if (!ev.userAgent) continue;
    const match = ev.userAgent.match(SCANNER_UA_REGEX);
    if (match) {
      const ipKey = ev.sourceIp ?? 'unknown';
      const entry = scannerByIp.get(ipKey) ?? { tools: new Set(), events: [] };
      entry.tools.add(match[1].toLowerCase());
      entry.events.push(ev);
      scannerByIp.set(ipKey, entry);
    }
  }
  for (const [ipKey, data] of scannerByIp.entries()) {
    const ip = ipKey === 'unknown' ? undefined : ipKey;
    const tools = Array.from(data.tools);
    const highRiskTool = tools.some((t) => ['sqlmap', 'nuclei', 'hydra'].includes(t));
    alerts.push({
      id: makeAlertId('RULE-RECON-001', ipKey),
      ruleId: 'RULE-RECON-001',
      ruleName: 'Automated Security Scanner Detected',
      title: `Automated scanner (${tools.join(', ')}) activity from ${ip ?? 'unknown'}`,
      description: `Detected ${data.events.length} HTTP request(s) carrying known offensive security scanner User-Agent string(s): ${tools.join(
        ', '
      )}.`,
      severity: highRiskTool ? 'HIGH' : 'MEDIUM',
      category: 'Reconnaissance',
      sourceIp: ip,
      eventCount: data.events.length,
      firstSeen: data.events[0].timestamp,
      lastSeen: data.events[data.events.length - 1].timestamp,
      riskContribution: highRiskTool ? 30 : 20,
      mitre: {
        tactic: 'Reconnaissance',
        techniqueId: 'T1595',
        techniqueName: 'Active Scanning'
      },
      remediation: [
        ip ? `Block scanner IP ${ip} at reverse proxy / WAF.` : 'Add User-Agent and behavioral rate-limiting in Nginx/WAF.',
        'Note that attackers easily spoof User-Agents — pair UA rules with 404/rate anomaly detection.'
      ],
      evidence: toEvidence(data.events)
    });
  }

  // 4. 404 / 403 Endpoint Enumeration Burst
  for (const [ip, ipEvents] of byIp.entries()) {
    const errorWeb = ipEvents.filter(
      (e) => e.statusCode !== undefined && [400, 403, 404].includes(e.statusCode)
    );
    const clusters = slidingWindowClusters(
      errorWeb,
      config.reconWindowMs,
      config.recon404Threshold
    );
    for (const cluster of clusters) {
      const uniquePaths = new Set(cluster.map((e) => e.path).filter(Boolean));
      if (uniquePaths.size >= Math.min(config.recon404Threshold, 5)) {
        alerts.push({
          id: makeAlertId('RULE-RECON-002', `${ip}:${cluster[0].timestampMs}`),
          ruleId: 'RULE-RECON-002',
          ruleName: 'Directory / Endpoint Enumeration Burst',
          title: `Directory brute-force / 404 scan from ${ip} (${uniquePaths.size} paths)`,
          description: `Source IP ${ip} hit ${cluster.length} 4xx responses across ${uniquePaths.size} unique paths within ${Math.round(
            config.reconWindowMs / 60000
          )} minutes.`,
          severity: 'MEDIUM',
          category: 'Reconnaissance',
          sourceIp: ip,
          eventCount: cluster.length,
          firstSeen: cluster[0].timestamp,
          lastSeen: cluster[cluster.length - 1].timestamp,
          riskContribution: 18,
          mitre: {
            tactic: 'Reconnaissance',
            techniqueId: 'T1595.003',
            techniqueName: 'Active Scanning: Wordlist Scanning'
          },
          remediation: [
            `Configure rate limiting (e.g., Nginx limit_req) and Fail2ban nginx-botsearch for ${ip}.`,
            'Remove unused admin panels, backup archives, and debug endpoints from web root.'
          ],
          evidence: toEvidence(cluster)
        });
      }
    }
  }

  // 5. Custom IOC Watchlist Rules
  for (const ioc of iocRules) {
    const valLower = ioc.value.trim().toLowerCase();
    if (!valLower) continue;
    const matched = sortedEvents.filter((ev) => {
      if (ioc.type === 'ip') return ev.sourceIp === ioc.value.trim() || ev.destIp === ioc.value.trim();
      if (ioc.type === 'username') return ev.username?.toLowerCase() === valLower;
      return ev.raw.toLowerCase().includes(valLower) || (ev.path ?? '').toLowerCase().includes(valLower);
    });
    if (matched.length > 0) {
      const ip = matched.find((m) => m.sourceIp)?.sourceIp;
      alerts.push({
        id: makeAlertId(`IOC-${ioc.id}`, ioc.value),
        ruleId: `RULE-IOC-${ioc.id.slice(0, 6).toUpperCase()}`,
        ruleName: `Custom IOC Match: ${ioc.label}`,
        title: `Watchlist IOC "${ioc.label}" (${ioc.value}) matched ${matched.length} event(s)`,
        description: `Custom ${ioc.type} indicator "${ioc.value}" matched ${matched.length} ingested log event(s).`,
        severity: ioc.severity,
        category: 'Threat Intelligence IOC',
        sourceIp: ip,
        username: matched.find((m) => m.username)?.username,
        eventCount: matched.length,
        firstSeen: matched[0].timestamp,
        lastSeen: matched[matched.length - 1].timestamp,
        riskContribution: ioc.severity === 'CRITICAL' ? 45 : ioc.severity === 'HIGH' ? 30 : 20,
        mitre: {
          tactic: 'Threat Intelligence',
          techniqueId: 'T1583',
          techniqueName: 'Acquire Infrastructure / Watchlist IOC'
        },
        remediation: [
          ip ? `Block matched IP ${ip} and investigate associated sessions.` : `Investigate all events matching indicator "${ioc.value}".`
        ],
        evidence: toEvidence(matched)
      });
    }
  }

  // Sort alerts: Severity desc, then lastSeen desc
  alerts.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return Date.parse(b.lastSeen) - Date.parse(a.lastSeen);
  });

  return alerts;
}

export function buildIpProfiles(
  events: NormalizedEvent[],
  alerts: ThreatAlert[]
): IpIntelligence[] {
  const byIp = new Map<string, NormalizedEvent[]>();
  for (const ev of events) {
    if (!ev.sourceIp) continue;
    const arr = byIp.get(ev.sourceIp) ?? [];
    arr.push(ev);
    byIp.set(ev.sourceIp, arr);
  }

  const alertsByIp = new Map<string, ThreatAlert[]>();
  for (const al of alerts) {
    if (!al.sourceIp) continue;
    const arr = alertsByIp.get(al.sourceIp) ?? [];
    arr.push(al);
    alertsByIp.set(al.sourceIp, arr);
  }

  const profiles: IpIntelligence[] = [];

  for (const [ip, ipEvents] of byIp.entries()) {
    const ipAlerts = alertsByIp.get(ip) ?? [];
    const sorted = [...ipEvents].sort((a, b) => a.timestampMs - b.timestampMs);

    const failedAuthCount = ipEvents.filter((e) => e.category === 'auth_failure').length;
    const webAttackCount = ipAlerts
      .filter((a) => a.ruleId.startsWith('RULE-WEB-'))
      .reduce((acc, a) => acc + a.eventCount, 0);
    const reconCount = ipAlerts
      .filter((a) => a.ruleId.startsWith('RULE-RECON-') || a.ruleId === 'RULE-FW-001')
      .reduce((acc, a) => acc + a.eventCount, 0);

    let rawScore = ipAlerts.reduce((acc, a) => acc + a.riskContribution, 0);
    if (rawScore === 0 && failedAuthCount > 0) {
      rawScore = Math.min(25, failedAuthCount * 5);
    }
    const riskScore = Math.min(100, rawScore);

    let severity: Severity = 'INFO';
    if (riskScore >= 80) severity = 'CRITICAL';
    else if (riskScore >= 50) severity = 'HIGH';
    else if (riskScore >= 25) severity = 'MEDIUM';
    else if (riskScore > 0) severity = 'LOW';

    const targetedUsers = Array.from(
      new Set(ipEvents.map((e) => e.username).filter(Boolean))
    ) as string[];
    const targetedPaths = Array.from(
      new Set(ipEvents.map((e) => e.path).filter(Boolean))
    ) as string[];
    const attackTypes = Array.from(new Set(ipAlerts.map((a) => a.ruleName)));

    profiles.push({
      ip,
      riskScore,
      severity,
      eventCount: ipEvents.length,
      alertCount: ipAlerts.length,
      failedAuthCount,
      webAttackCount,
      reconCount,
      targetedUsers: targetedUsers.slice(0, 10),
      targetedPaths: targetedPaths.slice(0, 10),
      attackTypes,
      firstSeen: sorted[0].timestamp,
      lastSeen: sorted[sorted.length - 1].timestamp,
      isPrivate: isPrivateIp(ip),
      recommendedBlocks: buildBlockCommands(ip)
    });
  }

  profiles.sort((a, b) => b.riskScore - a.riskScore || b.eventCount - a.eventCount);
  return profiles;
}

export function buildTimeline(
  events: NormalizedEvent[],
  alerts: ThreatAlert[]
): TimelineBucket[] {
  if (events.length === 0) return [];

  const minMs = Math.min(...events.map((e) => e.timestampMs));
  const maxMs = Math.max(...events.map((e) => e.timestampMs));
  const span = Math.max(maxMs - minMs, 60_000);

  let bucketMs = 60_000; // 1 min
  if (span > 7 * 24 * 3600_000) bucketMs = 24 * 3600_000; // 1 day
  else if (span > 12 * 3600_000) bucketMs = 3600_000; // 1 hour
  else if (span > 2 * 3600_000) bucketMs = 15 * 60_000; // 15 min
  else if (span > 30 * 60_000) bucketMs = 5 * 60_000; // 5 min

  const startBucket = Math.floor(minMs / bucketMs) * bucketMs;
  const endBucket = Math.floor(maxMs / bucketMs) * bucketMs;

  const map = new Map<number, TimelineBucket>();
  // Limit total buckets to at most 40 to keep SVG crisp
  const stepMs = Math.ceil((endBucket - startBucket + bucketMs) / bucketMs) > 40
    ? Math.ceil((endBucket - startBucket) / 36)
    : bucketMs;

  const formatLabel = (ms: number) => {
    const d = new Date(ms);
    if (stepMs >= 24 * 3600_000) {
      return d.toISOString().slice(5, 10);
    }
    return d.toISOString().slice(11, 16);
  };

  for (let t = startBucket; t <= endBucket; t += stepMs) {
    map.set(t, {
      bucketStart: new Date(t).toISOString(),
      label: formatLabel(t),
      totalEvents: 0,
      authFailures: 0,
      webAnomalies: 0,
      alertsTriggered: 0
    });
  }

  const getBucket = (ms: number) => {
    const idx = startBucket + Math.floor((ms - startBucket) / stepMs) * stepMs;
    let b = map.get(idx);
    if (!b) {
      b = {
        bucketStart: new Date(idx).toISOString(),
        label: formatLabel(idx),
        totalEvents: 0,
        authFailures: 0,
        webAnomalies: 0,
        alertsTriggered: 0
      };
      map.set(idx, b);
    }
    return b;
  };

  for (const ev of events) {
    const b = getBucket(ev.timestampMs);
    b.totalEvents += 1;
    if (ev.category === 'auth_failure') b.authFailures += 1;
    if (ev.statusCode && ev.statusCode >= 400) b.webAnomalies += 1;
  }

  for (const al of alerts) {
    const ms = Date.parse(al.lastSeen);
    if (!Number.isNaN(ms)) {
      const b = getBucket(ms);
      b.alertsTriggered += 1;
    }
  }

  return Array.from(map.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([, v]) => v);
}

export function buildSiemSnapshot(
  events: NormalizedEvent[],
  sources: IngestionSourceInfo[],
  watchStatus: WatchStatus,
  config: DetectionConfig = DEFAULT_CONFIG,
  options?: {
    iocRules?: CustomIocRule[];
    caseOverrides?: Map<string, CaseOverrides>;
    aiStatus?: AiProviderConfig;
  }
): SiemStateSnapshot {
  const iocRules = options?.iocRules ?? [];
  const alerts = runDetection(events, config, iocRules);
  const cases = buildIncidentCases(alerts, options?.caseOverrides);
  const ipProfiles = buildIpProfiles(events, alerts);
  const timeline = buildTimeline(events, alerts);

  const formatBreakdown: Record<string, number> = {};
  const categoryBreakdown: Record<string, number> = {};

  for (const ev of events) {
    formatBreakdown[ev.sourceFormat] = (formatBreakdown[ev.sourceFormat] ?? 0) + 1;
    categoryBreakdown[ev.category] = (categoryBreakdown[ev.category] ?? 0) + 1;
  }

  const summary: AnalysisSummary = {
    totalEvents: events.length,
    totalAlerts: alerts.length,
    criticalAlerts: alerts.filter((a) => a.severity === 'CRITICAL').length,
    highAlerts: alerts.filter((a) => a.severity === 'HIGH').length,
    mediumAlerts: alerts.filter((a) => a.severity === 'MEDIUM').length,
    lowAlerts: alerts.filter((a) => a.severity === 'LOW').length,
    uniqueIps: ipProfiles.length,
    maliciousIps: ipProfiles.filter((p) => p.riskScore >= 25).length,
    peakRiskScore: ipProfiles.length > 0 ? ipProfiles[0].riskScore : 0,
    formatBreakdown,
    categoryBreakdown,
    sources
  };

  const recentEvents = [...events]
    .sort((a, b) => b.timestampMs - a.timestampMs)
    .slice(0, 250);

  return {
    summary,
    alerts,
    cases,
    ipProfiles,
    timeline,
    recentEvents,
    watchStatus,
    iocRules,
    aiStatus: options?.aiStatus ?? {
      provider: 'local-copilot',
      model: 'SignalTrace-SOC-Reasoner-v1',
      apiKeyConfigured: false
    }
  };
}
