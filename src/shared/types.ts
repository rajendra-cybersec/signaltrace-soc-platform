export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type LogFormat =
  | 'ssh-auth'
  | 'nginx-access'
  | 'apache-access'
  | 'json-lines'
  | 'windows-event'
  | 'syslog'
  | 'generic';

export type EventCategory =
  | 'auth_failure'
  | 'auth_success'
  | 'privilege_escalation'
  | 'web_request'
  | 'firewall_block'
  | 'system_error'
  | 'unknown';

export interface NormalizedEvent {
  id: string;
  timestamp: string;
  timestampMs: number;
  sourceFormat: LogFormat;
  sourceName: string;
  sourceIp?: string;
  destIp?: string;
  port?: number;
  username?: string;
  method?: string;
  path?: string;
  statusCode?: number;
  userAgent?: string;
  action: string;
  category: EventCategory;
  severity: Severity;
  raw: string;
  lineNumber: number;
  metadata?: Record<string, string | number | boolean>;
}

export interface MitreMapping {
  tactic: string;
  techniqueId: string;
  techniqueName: string;
}

export interface AlertEvidence {
  eventId: string;
  timestamp: string;
  lineNumber: number;
  sourceName: string;
  raw: string;
}

export interface ThreatAlert {
  id: string;
  ruleId: string;
  ruleName: string;
  title: string;
  description: string;
  severity: Severity;
  category: string;
  sourceIp?: string;
  username?: string;
  target?: string;
  eventCount: number;
  firstSeen: string;
  lastSeen: string;
  riskContribution: number;
  mitre: MitreMapping;
  remediation: string[];
  evidence: AlertEvidence[];
}

export interface IpIntelligence {
  ip: string;
  riskScore: number;
  severity: Severity;
  eventCount: number;
  alertCount: number;
  failedAuthCount: number;
  webAttackCount: number;
  reconCount: number;
  targetedUsers: string[];
  targetedPaths: string[];
  attackTypes: string[];
  firstSeen: string;
  lastSeen: string;
  isPrivate: boolean;
  recommendedBlocks: {
    ufw: string;
    iptables: string;
    netsh: string;
    nginx: string;
  };
}

export interface TimelineBucket {
  bucketStart: string;
  label: string;
  totalEvents: number;
  authFailures: number;
  webAnomalies: number;
  alertsTriggered: number;
}

export interface IngestionSourceInfo {
  name: string;
  format: string;
  eventCount: number;
  ingestedAt: string;
}

export interface AnalysisSummary {
  totalEvents: number;
  totalAlerts: number;
  criticalAlerts: number;
  highAlerts: number;
  mediumAlerts: number;
  lowAlerts: number;
  uniqueIps: number;
  maliciousIps: number;
  peakRiskScore: number;
  formatBreakdown: Record<string, number>;
  categoryBreakdown: Record<string, number>;
  sources: IngestionSourceInfo[];
}

export interface WatchStatus {
  active: boolean;
  path?: string;
  startedAt?: string;
  bytesRead?: number;
  lastUpdate?: string;
}

export type CaseStatus = 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED' | 'FALSE_POSITIVE';

export interface PlaybookStep {
  id: string;
  label: string;
  completed: boolean;
}

export interface AnalystNote {
  id: string;
  author: string;
  timestamp: string;
  text: string;
}

export interface IncidentCase {
  id: string;
  title: string;
  severity: Severity;
  status: CaseStatus;
  confidence: number;
  sourceIps: string[];
  targetUsers: string[];
  alertIds: string[];
  killChainStages: string[];
  mitreTechniques: MitreMapping[];
  firstSeen: string;
  lastSeen: string;
  totalEvents: number;
  summary: string;
  playbook: PlaybookStep[];
  notes: AnalystNote[];
  generatedSigmaRule: string;
}

export type AiProviderType = 'local-copilot' | 'gemini' | 'openai';

export interface AiProviderConfig {
  provider: AiProviderType;
  model: string;
  apiKeyConfigured: boolean;
  baseUrl?: string;
}

export interface AiInvestigationReport {
  id: string;
  targetType: 'case' | 'alert' | 'global';
  targetId: string;
  providerUsed: AiProviderType;
  generatedAt: string;
  confidenceScore: number;
  falsePositiveRisk: 'LOW' | 'MEDIUM' | 'HIGH';
  executiveSummary: string;
  attackStoryline: string[];
  impactAssessment: string;
  containmentSteps: string[];
  sigmaRule: string;
  wafSnippet?: string;
}

export interface AiChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  providerUsed?: AiProviderType;
  referencedIps?: string[];
  referencedRules?: string[];
}

export interface CustomIocRule {
  id: string;
  type: 'ip' | 'username' | 'pattern';
  value: string;
  label: string;
  severity: Severity;
  createdAt: string;
}

export interface SiemStateSnapshot {
  summary: AnalysisSummary;
  alerts: ThreatAlert[];
  cases: IncidentCase[];
  ipProfiles: IpIntelligence[];
  timeline: TimelineBucket[];
  recentEvents: NormalizedEvent[];
  watchStatus: WatchStatus;
  iocRules: CustomIocRule[];
  aiStatus: AiProviderConfig;
}

export interface DetectionConfig {
  bruteForceThreshold: number;
  bruteForceWindowMs: number;
  passwordSprayUserThreshold: number;
  recon404Threshold: number;
  reconWindowMs: number;
  highRequestRateThreshold: number;
  highRequestRateWindowMs: number;
}
