import crypto from 'node:crypto';
import type {
  AiChatMessage,
  AiInvestigationReport,
  AiProviderConfig,
  AiProviderType,
  IncidentCase,
  SiemStateSnapshot,
  ThreatAlert
} from '../shared/types.js';

export interface AiRuntimeCredentials {
  provider: AiProviderType;
  model: string;
  apiKey?: string;
  baseUrl?: string;
}

export function getDefaultAiConfig(): AiRuntimeCredentials {
  if (process.env.GEMINI_API_KEY) {
    return {
      provider: 'gemini',
      model: process.env.GEMINI_MODEL || 'gemini-2.5-flash',
      apiKey: process.env.GEMINI_API_KEY
    };
  }
  if (process.env.OPENAI_API_KEY) {
    return {
      provider: 'openai',
      model: process.env.OPENAI_MODEL || 'gpt-4o-mini',
      apiKey: process.env.OPENAI_API_KEY,
      baseUrl: process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1'
    };
  }
  return {
    provider: 'local-copilot',
    model: 'SignalTrace-SOC-Reasoner-v1'
  };
}

export function toPublicAiStatus(creds: AiRuntimeCredentials): AiProviderConfig {
  return {
    provider: creds.provider,
    model: creds.model,
    apiKeyConfigured: Boolean(creds.apiKey && creds.apiKey.trim().length > 0),
    baseUrl: creds.baseUrl
  };
}

function buildContextSummary(
  snapshot: SiemStateSnapshot,
  targetCase?: IncidentCase,
  targetAlert?: ThreatAlert
): string {
  const lines: string[] = [
    `Summary: ${snapshot.summary.totalEvents} events, ${snapshot.summary.totalAlerts} alerts (Critical=${snapshot.summary.criticalAlerts}, High=${snapshot.summary.highAlerts}, Medium=${snapshot.summary.mediumAlerts}), ${snapshot.summary.maliciousIps} malicious IPs.`,
    `Top Flagged IPs: ${snapshot.ipProfiles
      .slice(0, 6)
      .map((p) => `${p.ip} (risk=${p.riskScore}, authFail=${p.failedAuthCount}, webAtk=${p.webAttackCount})`)
      .join('; ')}`
  ];

  if (targetCase) {
    lines.push(
      `Target Case ${targetCase.id}: ${targetCase.title}`,
      `Severity=${targetCase.severity}, Status=${targetCase.status}, Stages=${targetCase.killChainStages.join(' -> ')}`,
      `IPs=${targetCase.sourceIps.join(', ')}, Users=${targetCase.targetUsers.join(', ') || 'none'}`,
      `Summary: ${targetCase.summary}`
    );
    const matchingAlerts = snapshot.alerts.filter((a) => targetCase.alertIds.includes(a.id));
    for (const a of matchingAlerts.slice(0, 6)) {
      lines.push(
        `- Alert [${a.severity}] ${a.ruleId}: ${a.title} | MITRE ${a.mitre.techniqueId} | Evidence: ${a.evidence[0]?.raw ?? ''}`
      );
    }
  } else if (targetAlert) {
    lines.push(
      `Target Alert [${targetAlert.severity}] ${targetAlert.ruleId}: ${targetAlert.title}`,
      `Description: ${targetAlert.description}`,
      `MITRE: ${targetAlert.mitre.tactic} / ${targetAlert.mitre.techniqueId} (${targetAlert.mitre.techniqueName})`,
      `Evidence:\n${targetAlert.evidence.slice(0, 5).map((e) => e.raw).join('\n')}`
    );
  } else {
    for (const a of snapshot.alerts.slice(0, 8)) {
      lines.push(
        `- [${a.severity}] ${a.ruleId} (${a.sourceIp ?? 'unknown'}): ${a.title}`
      );
    }
  }

  return lines.join('\n');
}

async function callGemini(
  creds: AiRuntimeCredentials,
  systemPrompt: string,
  userPrompt: string
): Promise<string> {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
    creds.model || 'gemini-2.5-flash'
  )}:generateContent?key=${encodeURIComponent(creds.apiKey ?? '')}`;

  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: systemPrompt }] },
      contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
      generationConfig: { temperature: 0.2 }
    })
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Gemini API error (${res.status}): ${errText.slice(0, 200)}`);
  }

  const json = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
  };
  const text = json.candidates?.[0]?.content?.parts?.[0]?.text;
  if (!text) throw new Error('Empty response from Gemini API');
  return text;
}

async function callOpenAi(
  creds: AiRuntimeCredentials,
  systemPrompt: string,
  userPrompt: string
): Promise<string> {
  const baseUrl = (creds.baseUrl || 'https://api.openai.com/v1').replace(/\/$/, '');
  const res = await fetch(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${creds.apiKey ?? ''}`
    },
    body: JSON.stringify({
      model: creds.model || 'gpt-4o-mini',
      temperature: 0.2,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt }
      ]
    })
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`OpenAI-compatible API error (${res.status}): ${errText.slice(0, 200)}`);
  }

  const json = (await res.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const text = json.choices?.[0]?.message?.content;
  if (!text) throw new Error('Empty response from OpenAI API');
  return text;
}

function buildLocalInvestigationReport(
  snapshot: SiemStateSnapshot,
  targetType: 'case' | 'alert' | 'global',
  targetId: string,
  targetCase?: IncidentCase,
  targetAlert?: ThreatAlert
): AiInvestigationReport {
  const relatedAlerts = targetCase
    ? snapshot.alerts.filter((a) => targetCase.alertIds.includes(a.id))
    : targetAlert
    ? [targetAlert]
    : snapshot.alerts;

  const ips = Array.from(
    new Set(relatedAlerts.map((a) => a.sourceIp).filter(Boolean))
  ) as string[];
  const users = Array.from(
    new Set(relatedAlerts.map((a) => a.username).filter(Boolean))
  ) as string[];

  const hasCompromise = relatedAlerts.some((a) => a.ruleId === 'RULE-COMP-001');
  const hasLfi200 = relatedAlerts.some(
    (a) => a.ruleId === 'RULE-WEB-LFI' && a.severity === 'CRITICAL'
  );
  const hasSqli200 = relatedAlerts.some(
    (a) => a.ruleId === 'RULE-WEB-SQLI' && a.title.includes('[HTTP 200]')
  );
  const hasRce = relatedAlerts.some((a) => a.ruleId === 'RULE-WEB-CMDI');
  const topSev = relatedAlerts[0]?.severity ?? 'INFO';

  const falsePositiveRisk: 'LOW' | 'MEDIUM' | 'HIGH' =
    hasCompromise || hasLfi200 || hasRce || relatedAlerts.length >= 2
      ? 'LOW'
      : topSev === 'HIGH'
      ? 'LOW'
      : 'MEDIUM';

  const confidenceScore = targetCase
    ? targetCase.confidence
    : Math.min(97, 65 + relatedAlerts.length * 8 + (topSev === 'CRITICAL' ? 18 : 8));

  let executiveSummary = '';
  if (relatedAlerts.length === 0) {
    executiveSummary = `Analyzed ${snapshot.summary.totalEvents} log events with zero active threat alerts. Environment appears nominal under current thresholds.`;
  } else if (targetCase) {
    executiveSummary = `Case ${targetCase.id} exhibits ${targetCase.killChainStages.join(
      ' followed by '
    )} originating from ${ips.join(', ') || 'an external actor'}. ${
      hasCompromise
        ? `CRITICAL: Authentication succeeded for "${users[0] ?? 'account'}" immediately after brute-force attempts, indicating active credential compromise.`
        : hasLfi200 || hasSqli200
        ? `CRITICAL: Web exploitation probes returned HTTP 200 OK responses, suggesting potential sensitive data exposure.`
        : `Automated correlation confirms ${relatedAlerts.length} distinct malicious rule triggers across ${targetCase.totalEvents} events.`
    }`;
  } else if (targetAlert) {
    executiveSummary = `Alert ${targetAlert.ruleId} (${targetAlert.ruleName}) flagged ${targetAlert.eventCount} suspicious event(s) from ${
      targetAlert.sourceIp ?? 'unknown source'
    }. Mapped to MITRE ATT&CK ${targetAlert.mitre.techniqueId} (${targetAlert.mitre.techniqueName}).`;
  } else {
    executiveSummary = `Global SOC triage across ${snapshot.summary.totalEvents} events surfaced ${snapshot.summary.totalAlerts} alert(s) and ${snapshot.summary.maliciousIps} high-risk IP(s). Highest exposure comes from ${
      ips.slice(0, 3).join(', ') || 'observed anomalies'
    }.`;
  }

  const sortedByTime = [...relatedAlerts].sort(
    (a, b) => Date.parse(a.firstSeen) - Date.parse(b.firstSeen)
  );
  const attackStoryline = sortedByTime.map(
    (a, i) =>
      `${i + 1}. [${a.firstSeen.slice(11, 19)} UTC] ${a.mitre.tactic} (${a.mitre.techniqueId}): ${a.title}`
  );

  const impactAssessment = hasCompromise
    ? `HIGH IMPACT: Valid login achieved after brute force for ${users.join(', ') || 'target user'}. Assume credential exposure and check for lateral movement or persistence.`
    : hasLfi200 || hasSqli200
    ? `HIGH IMPACT: Target endpoint returned HTTP 200 to an exploitation payload. Application secrets or database records may have been disclosed.`
    : hasRce
    ? `SEVERE RISK: OS command injection payload attempted. Verify process execution and outbound connections on web hosts.`
    : `CONTAINED / PROBE STAGE: Activity appears confined to scanning, brute-force attempts, or blocked exploitation probes without confirmed post-auth impact.`;

  const containmentSteps = Array.from(
    new Set(relatedAlerts.flatMap((a) => a.remediation))
  ).slice(0, 6);

  const sigmaRule =
    targetCase?.generatedSigmaRule ??
    [
      `title: SignalTrace Detection - ${targetAlert?.ruleName ?? 'Correlated Threat'}`,
      `status: experimental`,
      `description: Generated from ${targetId}`,
      `detection:`,
      `  selection:`,
      `    src_ip: [${ips.slice(0, 5).map((i) => `'${i}'`).join(', ')}]`,
      `  condition: selection`,
      `level: ${topSev.toLowerCase()}`
    ].join('\n');

  const wafSnippet = ips.length
    ? ips.map((ip) => `deny ${ip};`).join('\n')
    : undefined;

  return {
    id: crypto.randomUUID().slice(0, 12),
    targetType,
    targetId,
    providerUsed: 'local-copilot',
    generatedAt: new Date().toISOString(),
    confidenceScore,
    falsePositiveRisk,
    executiveSummary,
    attackStoryline:
      attackStoryline.length > 0
        ? attackStoryline
        : ['No attack stages observed in the current dataset.'],
    impactAssessment,
    containmentSteps:
      containmentSteps.length > 0
        ? containmentSteps
        : ['Continue monitoring incoming log streams.'],
    sigmaRule,
    wafSnippet
  };
}

export async function runAiInvestigation(
  snapshot: SiemStateSnapshot,
  creds: AiRuntimeCredentials,
  targetType: 'case' | 'alert' | 'global',
  targetId: string
): Promise<AiInvestigationReport> {
  const targetCase =
    targetType === 'case' ? snapshot.cases.find((c) => c.id === targetId) : undefined;
  const targetAlert =
    targetType === 'alert' ? snapshot.alerts.find((a) => a.id === targetId) : undefined;

  const fallback = buildLocalInvestigationReport(
    snapshot,
    targetType,
    targetId,
    targetCase,
    targetAlert
  );

  if (creds.provider === 'local-copilot' || !creds.apiKey) {
    return fallback;
  }

  const contextText = buildContextSummary(snapshot, targetCase, targetAlert);
  const systemPrompt =
    'You are a Senior Tier-3 SOC Analyst AI. Return ONLY valid JSON with keys: executiveSummary (string), attackStoryline (string[]), impactAssessment (string), containmentSteps (string[]), falsePositiveRisk ("LOW"|"MEDIUM"|"HIGH"), confidenceScore (number 0-100). Be concise, technical, and strictly grounded in the provided log evidence.';

  try {
    const rawText =
      creds.provider === 'gemini'
        ? await callGemini(creds, systemPrompt, contextText)
        : await callOpenAi(creds, systemPrompt, contextText);

    const jsonMatch = rawText.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
      const parsed = JSON.parse(jsonMatch[0]) as Partial<AiInvestigationReport>;
      return {
        ...fallback,
        providerUsed: creds.provider,
        executiveSummary: parsed.executiveSummary || fallback.executiveSummary,
        attackStoryline: Array.isArray(parsed.attackStoryline) && parsed.attackStoryline.length > 0
          ? parsed.attackStoryline
          : fallback.attackStoryline,
        impactAssessment: parsed.impactAssessment || fallback.impactAssessment,
        containmentSteps: Array.isArray(parsed.containmentSteps) && parsed.containmentSteps.length > 0
          ? parsed.containmentSteps
          : fallback.containmentSteps,
        falsePositiveRisk: parsed.falsePositiveRisk ?? fallback.falsePositiveRisk,
        confidenceScore:
          typeof parsed.confidenceScore === 'number'
            ? parsed.confidenceScore
            : fallback.confidenceScore
      };
    }
  } catch {
    // Graceful fallback to local deterministic SOC investigator
  }

  return fallback;
}

function answerLocally(question: string, snapshot: SiemStateSnapshot): AiChatMessage {
  const q = question.toLowerCase();
  const ips = snapshot.ipProfiles.filter((p) => p.riskScore >= 25);
  const criticals = snapshot.alerts.filter((a) => a.severity === 'CRITICAL');
  const compromise = snapshot.alerts.find((a) => a.ruleId === 'RULE-COMP-001');

  let content = '';
  const referencedIps: string[] = [];
  const referencedRules: string[] = [];

  if (snapshot.summary.totalEvents === 0) {
    content =
      'No log events are currently loaded. Ingest a local log file, start Live Watch, or load a sample incident so I can investigate.';
  } else if (q.includes('compromise') || q.includes('breach') || q.includes('succeed')) {
    if (compromise || criticals.some((a) => a.title.includes('[HTTP 200]'))) {
      const parts: string[] = [];
      if (compromise) {
        parts.push(
          `Yes — **${compromise.sourceIp}** successfully authenticated as \`${compromise.username}\` after prior failed login attempts (\`RULE-COMP-001\`).`
        );
        if (compromise.sourceIp) referencedIps.push(compromise.sourceIp);
        referencedRules.push('RULE-COMP-001');
      }
      for (const c of criticals.filter((a) => a.title.includes('[HTTP 200]'))) {
        parts.push(
          `Web exploitation alert **${c.ruleId}** from \`${c.sourceIp}\` received an **HTTP 200 OK** response on \`${c.target ?? 'target endpoint'}\`.`
        );
        if (c.sourceIp) referencedIps.push(c.sourceIp);
        referencedRules.push(c.ruleId);
      }
      content = `${parts.join(' ')} Immediate session revocation and credential rotation are recommended.`;
    } else {
      content =
        'No confirmed post-authentication compromise or HTTP 200 sensitive file exposure was detected in the current logs. Observed activity appears limited to failed probes and blocked requests.';
    }
  } else if (q.includes('block') || q.includes('ip') || q.includes('attacker')) {
    if (ips.length === 0) {
      content = 'No IPs currently exceed the risk threshold (risk score ≥ 25).';
    } else {
      const top = ips.slice(0, 5);
      referencedIps.push(...top.map((p) => p.ip));
      content = [
        `Prioritize blocking these ${top.length} highest-risk IP(s):`,
        ...top.map(
          (p) =>
            `- **${p.ip}** (Risk ${p.riskScore}/100, ${p.severity}) — ${p.attackTypes.join(', ') || 'Suspicious activity'}\n  \`${p.recommendedBlocks.ufw}\``
        )
      ].join('\n');
    }
  } else if (q.includes('sigma') || q.includes('rule')) {
    const topCase = snapshot.cases[0];
    content = topCase
      ? `Here is an auto-generated Sigma detection rule for **${topCase.id}**:\n\`\`\`yaml\n${topCase.generatedSigmaRule}\n\`\`\``
      : 'No active incident cases to generate a Sigma rule from yet.';
  } else if (q.includes('summary') || q.includes('executive') || q.includes('report') || q.includes('status')) {
    content = [
      `**SOC Executive Briefing:** Analyzed **${snapshot.summary.totalEvents}** events across ${snapshot.summary.sources.length} source(s).`,
      `- **Alerts:** ${snapshot.summary.totalAlerts} total (${snapshot.summary.criticalAlerts} Critical, ${snapshot.summary.highAlerts} High, ${snapshot.summary.mediumAlerts} Medium).`,
      `- **Active Cases:** ${snapshot.cases.length} correlated incident case(s); **${snapshot.summary.maliciousIps}** IP(s) flagged.`,
      criticals.length > 0
        ? `- **Top Priority:** ${criticals[0].title}`
        : '- **Top Priority:** Review High/Medium alerts in the Cases tab.'
    ].join('\n');
  } else {
    // Keyword search across alerts and events
    const tokens = q.split(/\s+/).filter((t) => t.length > 2);
    const matchedAlerts = snapshot.alerts.filter((a) =>
      tokens.some(
        (t) =>
          a.title.toLowerCase().includes(t) ||
          a.description.toLowerCase().includes(t) ||
          (a.sourceIp ?? '').includes(t) ||
          (a.username ?? '').toLowerCase().includes(t)
      )
    );
    if (matchedAlerts.length > 0) {
      referencedRules.push(...matchedAlerts.slice(0, 4).map((a) => a.ruleId));
      content = [
        `Found ${matchedAlerts.length} matching alert(s):`,
        ...matchedAlerts
          .slice(0, 4)
          .map((a) => `- **[${a.severity}] ${a.ruleId}**: ${a.title} (${a.eventCount} events)`)
      ].join('\n');
    } else {
      content = `Currently tracking ${snapshot.summary.totalEvents} events, ${snapshot.summary.totalAlerts} alerts, and ${snapshot.cases.length} correlated cases. Try asking: "Did any attacker compromise an account?", "Which IPs should I block first?", "Give an executive summary", or "Generate a Sigma rule".`;
    }
  }

  return {
    id: crypto.randomUUID().slice(0, 12),
    role: 'assistant',
    content,
    timestamp: new Date().toISOString(),
    providerUsed: 'local-copilot',
    referencedIps: Array.from(new Set(referencedIps)),
    referencedRules: Array.from(new Set(referencedRules))
  };
}

export async function askAiCopilot(
  question: string,
  snapshot: SiemStateSnapshot,
  creds: AiRuntimeCredentials
): Promise<AiChatMessage> {
  if (creds.provider === 'local-copilot' || !creds.apiKey) {
    return answerLocally(question, snapshot);
  }

  const contextText = buildContextSummary(snapshot);
  const systemPrompt =
    'You are SignalTrace AI SOC Copilot. Answer the analyst question concisely using ONLY the telemetry provided below. Include specific IPs, MITRE ATT&CK IDs, and exact remediation commands when relevant.';
  const prompt = `Telemetry Context:\n${contextText}\n\nAnalyst Question: ${question}`;

  try {
    const reply =
      creds.provider === 'gemini'
        ? await callGemini(creds, systemPrompt, prompt)
        : await callOpenAi(creds, systemPrompt, prompt);

    return {
      id: crypto.randomUUID().slice(0, 12),
      role: 'assistant',
      content: reply,
      timestamp: new Date().toISOString(),
      providerUsed: creds.provider
    };
  } catch {
    return answerLocally(question, snapshot);
  }
}
