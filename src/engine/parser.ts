import crypto from 'node:crypto';
import type {
  EventCategory,
  LogFormat,
  NormalizedEvent,
  Severity
} from '../shared/types.js';

const MONTHS: Record<string, number> = {
  Jan: 0,
  Feb: 1,
  Mar: 2,
  Apr: 3,
  May: 4,
  Jun: 5,
  Jul: 6,
  Aug: 7,
  Sep: 8,
  Oct: 9,
  Nov: 10,
  Dec: 11
};

const IPV4_REGEX = /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/;

const CLF_REGEX =
  /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s+HTTP\/[^"]+"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?/;

const SSH_FAILED_REGEX =
  /sshd(?:\[\d+\])?:\s+Failed\s+(?:password|none)\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i;

const SSH_INVALID_USER_REGEX =
  /sshd(?:\[\d+\])?:\s+Invalid\s+user\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?/i;

const SSH_ACCEPTED_REGEX =
  /sshd(?:\[\d+\])?:\s+Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i;

const SSH_PREAUTH_REGEX =
  /sshd(?:\[\d+\])?:\s+(?:Connection\s+closed|Disconnected)\s+by\s+(?:authenticating|invalid)\s+user\s+(\S+)\s+(\S+)\s+port\s+(\d+)/i;

const SUDO_REGEX =
  /sudo(?:\[\d+\])?:\s*(\S+)\s*:.*?(?:COMMAND=(.+)$|authentication\s+failure|incorrect\s+password)/i;

const FIREWALL_REGEX =
  /(?:UFW\s+BLOCK|IPTABLES|KERNEL.*BLOCK).*?SRC=(\S+).*?DST=(\S+)/i;

const SYSLOG_PREFIX_REGEX =
  /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$/;

export function isPrivateIp(ip: string): boolean {
  if (!ip) return false;
  if (ip === '::1' || ip === 'localhost') return true;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

export function parseTimestamp(rawTs?: string, fallbackMs = Date.now()): number {
  if (!rawTs) return fallbackMs;
  const trimmed = rawTs.trim();

  // CLF: 09/Dec/2026:12:15:30 +0000
  const clfMatch = trimmed.match(
    /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-]\d{4}))?$/
  );
  if (clfMatch) {
    const [, dayStr, monStr, yearStr, hh, mm, ss, tz] = clfMatch;
    const month = MONTHS[monStr];
    if (month !== undefined) {
      const isoTz = tz ? `${tz.slice(0, 3)}:${tz.slice(3)}` : 'Z';
      const iso = `${yearStr}-${String(month + 1).padStart(2, '0')}-${dayStr}T${hh}:${mm}:${ss}${isoTz}`;
      const parsed = Date.parse(iso);
      if (!Number.isNaN(parsed)) return parsed;
    }
  }

  // Syslog: Dec  9 12:15:30
  const sysMatch = trimmed.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/);
  if (sysMatch) {
    const [, monStr, dayStr, hh, mm, ss] = sysMatch;
    const month = MONTHS[monStr];
    if (month !== undefined) {
      const year = new Date(fallbackMs).getUTCFullYear();
      const parsed = Date.UTC(
        year,
        month,
        Number(dayStr),
        Number(hh),
        Number(mm),
        Number(ss)
      );
      if (!Number.isNaN(parsed)) return parsed;
    }
  }

  // Replace space between date and time if needed: 2026-12-09 12:15:30,123
  const normalizedIso = trimmed.replace(',', '.').replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})/, '$1T$2');
  const direct = Date.parse(normalizedIso);
  if (!Number.isNaN(direct)) return direct;

  return fallbackMs;
}

function makeEventId(sourceName: string, lineNumber: number, raw: string): string {
  return crypto
    .createHash('sha1')
    .update(`${sourceName}:${lineNumber}:${raw}`)
    .digest('hex')
    .slice(0, 14);
}

function inferJsonEvent(
  obj: Record<string, unknown>,
  raw: string,
  sourceName: string,
  lineNumber: number,
  fallbackMs: number
): NormalizedEvent {
  const tsVal =
    obj.timestamp ?? obj.time ?? obj.ts ?? obj['@timestamp'] ?? obj.TimeCreated ?? obj.date;
  const timestampMs =
    typeof tsVal === 'number'
      ? tsVal > 1e12
        ? tsVal
        : tsVal * 1000
      : parseTimestamp(typeof tsVal === 'string' ? tsVal : undefined, fallbackMs);

  const str = (...keys: string[]): string | undefined => {
    for (const k of keys) {
      const v = obj[k];
      if (typeof v === 'string' && v.trim() && v !== '-') return v.trim();
    }
    return undefined;
  };

  const num = (...keys: string[]): number | undefined => {
    for (const k of keys) {
      const v = obj[k];
      if (typeof v === 'number' && !Number.isNaN(v)) return v;
      if (typeof v === 'string' && /^\d+$/.test(v.trim())) return Number(v.trim());
    }
    return undefined;
  };

  const eventId = num('EventID', 'eventId', 'event_id');
  const sourceIp =
    str('sourceIp', 'src_ip', 'srcIp', 'ip', 'remote_addr', 'clientIp', 'IpAddress', 'source_ip') ??
    raw.match(IPV4_REGEX)?.[1];
  const destIp = str('destIp', 'dst_ip', 'dest_ip', 'TargetIp');
  const username = str('username', 'user', 'TargetUserName', 'actor', 'user_name', 'account');
  const method = str('method', 'httpMethod', 'requestMethod');
  const path = str('path', 'url', 'uri', 'requestPath', 'request_uri');
  const statusCode = num('statusCode', 'status', 'httpStatus');
  const userAgent = str('userAgent', 'user_agent', 'ua');
  const port = num('port', 'destPort', 'dst_port', 'IpPort');
  const rawAction = str('action', 'event', 'eventName', 'message', 'msg', 'TaskDisplayName') ?? 'json_event';
  const rawLevel = (str('severity', 'level', 'LevelDisplayName') ?? '').toUpperCase();

  let format: LogFormat = eventId !== undefined ? 'windows-event' : 'json-lines';
  let category: EventCategory = 'unknown';
  let severity: Severity = 'INFO';
  const actionLower = rawAction.toLowerCase();

  if (
    eventId === 4625 ||
    actionLower.includes('failed') ||
    actionLower.includes('auth_fail') ||
    actionLower.includes('invalid password')
  ) {
    category = 'auth_failure';
    severity = 'MEDIUM';
  } else if (eventId === 4624 || actionLower.includes('login_success') || actionLower.includes('accepted')) {
    category = 'auth_success';
    severity = 'INFO';
  } else if (
    eventId === 4672 ||
    eventId === 4648 ||
    actionLower.includes('privilege') ||
    actionLower.includes('sudo') ||
    actionLower.includes('admin_grant')
  ) {
    category = 'privilege_escalation';
    severity = 'MEDIUM';
  } else if (eventId === 5156 || eventId === 5157 || actionLower.includes('block') || actionLower.includes('deny')) {
    category = 'firewall_block';
    severity = 'LOW';
  } else if (method || path || statusCode !== undefined) {
    category = 'web_request';
    severity = statusCode && statusCode >= 500 ? 'MEDIUM' : 'INFO';
  } else if (rawLevel === 'ERROR' || rawLevel === 'CRITICAL' || actionLower.includes('error')) {
    category = 'system_error';
    severity = rawLevel === 'CRITICAL' ? 'HIGH' : 'LOW';
  }

  if (rawLevel === 'CRITICAL') severity = 'CRITICAL';
  else if (rawLevel === 'HIGH') severity = 'HIGH';
  else if (rawLevel === 'WARN' || rawLevel === 'WARNING' || rawLevel === 'MEDIUM') {
    if (severity === 'INFO') severity = 'MEDIUM';
  }

  return {
    id: makeEventId(sourceName, lineNumber, raw),
    timestamp: new Date(timestampMs).toISOString(),
    timestampMs,
    sourceFormat: format,
    sourceName,
    sourceIp,
    destIp,
    port,
    username,
    method,
    path,
    statusCode,
    userAgent,
    action: eventId !== undefined ? `EventID:${eventId} ${rawAction}` : rawAction,
    category,
    severity,
    raw,
    lineNumber,
    metadata: eventId !== undefined ? { windowsEventId: eventId } : undefined
  };
}

export function parseLogLine(
  line: string,
  sourceName = 'manual-input',
  lineNumber = 1,
  fallbackMs = Date.now()
): NormalizedEvent | null {
  const raw = line.trim();
  if (!raw || raw.startsWith('#')) return null;

  // 1. JSON Lines / Windows JSON export
  if (raw.startsWith('{') && raw.endsWith('}')) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return inferJsonEvent(parsed, raw, sourceName, lineNumber, fallbackMs);
      }
    } catch {
      // Fall through to text parsers
    }
  }

  // 2. Nginx / Apache Access Logs (CLF / Combined)
  const clf = raw.match(CLF_REGEX);
  if (clf) {
    const [, ip, authUser, tsRaw, method, reqPath, statusStr, , , ua] = clf;
    const statusCode = Number(statusStr);
    const timestampMs = parseTimestamp(tsRaw, fallbackMs);
    const lowerPath = reqPath.toLowerCase();
    const isAuthEndpoint =
      lowerPath.includes('/login') ||
      lowerPath.includes('/signin') ||
      lowerPath.includes('/auth') ||
      lowerPath.includes('/wp-login') ||
      lowerPath.includes('/api/token');

    let category: EventCategory = 'web_request';
    let severity: Severity = 'INFO';
    let action = `${method} ${reqPath} -> ${statusCode}`;

    if ((statusCode === 401 || statusCode === 403) && isAuthEndpoint) {
      category = 'auth_failure';
      severity = 'MEDIUM';
      action = `HTTP auth failure (${statusCode}) on ${reqPath}`;
    } else if (statusCode >= 500) {
      severity = 'LOW';
    }

    return {
      id: makeEventId(sourceName, lineNumber, raw),
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
      sourceFormat: ua ? 'nginx-access' : 'apache-access',
      sourceName,
      sourceIp: ip,
      username: authUser && authUser !== '-' ? authUser : undefined,
      method,
      path: reqPath,
      statusCode,
      userAgent: ua && ua !== '-' ? ua : undefined,
      action,
      category,
      severity,
      raw,
      lineNumber
    };
  }

  // 3. Extract syslog timestamp prefix if present
  let body = raw;
  let timestampMs = fallbackMs;
  const sysPrefix = raw.match(SYSLOG_PREFIX_REGEX);
  if (sysPrefix) {
    timestampMs = parseTimestamp(sysPrefix[1], fallbackMs);
    body = `${sysPrefix[3]}: ${sysPrefix[4]}`;
  } else {
    const isoLeading = raw.match(/^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$/);
    if (isoLeading) {
      timestampMs = parseTimestamp(isoLeading[1], fallbackMs);
      body = isoLeading[2];
    }
  }

  // 4. SSH Failed Password
  const sshFail = body.match(SSH_FAILED_REGEX);
  if (sshFail) {
    const [, username, ip, portStr] = sshFail;
    return {
      id: makeEventId(sourceName, lineNumber, raw),
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
      sourceFormat: 'ssh-auth',
      sourceName,
      sourceIp: ip,
      port: Number(portStr),
      username,
      action: `SSH failed login for ${username}`,
      category: 'auth_failure',
      severity: 'MEDIUM',
      raw,
      lineNumber
    };
  }

  // 5. SSH Invalid User
  const sshInvalid = body.match(SSH_INVALID_USER_REGEX);
  if (sshInvalid) {
    const [, username, ip, portStr] = sshInvalid;
    return {
      id: makeEventId(sourceName, lineNumber, raw),
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
      sourceFormat: 'ssh-auth',
      sourceName,
      sourceIp: ip,
      port: portStr ? Number(portStr) : undefined,
      username,
      action: `SSH invalid user probe: ${username}`,
      category: 'auth_failure',
      severity: 'MEDIUM',
      raw,
      lineNumber
    };
  }

  // 6. SSH Preauth disconnect
  const sshPreauth = body.match(SSH_PREAUTH_REGEX);
  if (sshPreauth) {
    const [, username, ip, portStr] = sshPreauth;
    return {
      id: makeEventId(sourceName, lineNumber, raw),
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
      sourceFormat: 'ssh-auth',
      sourceName,
      sourceIp: ip,
      port: Number(portStr),
      username,
      action: `SSH preauth disconnect for ${username}`,
      category: 'auth_failure',
      severity: 'LOW',
      raw,
      lineNumber
    };
  }

  // 7. SSH Accepted
  const sshOk = body.match(SSH_ACCEPTED_REGEX);
  if (sshOk) {
    const [, method, username, ip, portStr] = sshOk;
    return {
      id: makeEventId(sourceName, lineNumber, raw),
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
      sourceFormat: 'ssh-auth',
      sourceName,
      sourceIp: ip,
      port: Number(portStr),
      username,
      action: `SSH accepted (${method}) for ${username}`,
      category: 'auth_success',
      severity: username === 'root' ? 'MEDIUM' : 'INFO',
      raw,
      lineNumber,
      metadata: { authMethod: method }
    };
  }

  // 8. Sudo usage / failures
  const sudoMatch = body.match(SUDO_REGEX);
  if (sudoMatch) {
    const [, username, command] = sudoMatch;
    const isFail = /failure|incorrect/i.test(body);
    return {
      id: makeEventId(sourceName, lineNumber, raw),
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
      sourceFormat: 'ssh-auth',
      sourceName,
      sourceIp: raw.match(IPV4_REGEX)?.[1],
      username,
      action: isFail
        ? `sudo authentication failure by ${username}`
        : `sudo command executed by ${username}: ${(command ?? '').trim()}`,
      category: isFail ? 'auth_failure' : 'privilege_escalation',
      severity: isFail ? 'MEDIUM' : 'LOW',
      raw,
      lineNumber
    };
  }

  // 9. Firewall block (UFW / iptables)
  const fwMatch = raw.match(FIREWALL_REGEX);
  if (fwMatch) {
    const [, srcIp, dstIp] = fwMatch;
    const dpt = raw.match(/\bDPT=(\d+)/i)?.[1];
    return {
      id: makeEventId(sourceName, lineNumber, raw),
      timestamp: new Date(timestampMs).toISOString(),
      timestampMs,
      sourceFormat: 'syslog',
      sourceName,
      sourceIp: srcIp,
      destIp: dstIp,
      port: dpt ? Number(dpt) : undefined,
      action: `Firewall blocked connection to port ${dpt ?? 'unknown'}`,
      category: 'firewall_block',
      severity: 'LOW',
      raw,
      lineNumber
    };
  }

  // 10. Generic fallback parser (extract IP, user, error/auth keywords)
  const ipMatch = raw.match(IPV4_REGEX)?.[1];
  const userMatch = raw.match(/(?:user(?:name)?=|for\s+user\s+|account=)["']?([a-zA-Z0-9._@-]+)["']?/i)?.[1];
  const lower = raw.toLowerCase();

  let category: EventCategory = 'unknown';
  let severity: Severity = 'INFO';
  if (lower.includes('failed') || lower.includes('invalid password') || lower.includes('unauthorized')) {
    category = 'auth_failure';
    severity = 'MEDIUM';
  } else if (lower.includes('blocked') || lower.includes('denied') || lower.includes('drop')) {
    category = 'firewall_block';
    severity = 'LOW';
  } else if (lower.includes('error') || lower.includes('exception') || lower.includes('critical')) {
    category = 'system_error';
    severity = lower.includes('critical') ? 'HIGH' : 'LOW';
  }

  return {
    id: makeEventId(sourceName, lineNumber, raw),
    timestamp: new Date(timestampMs).toISOString(),
    timestampMs,
    sourceFormat: sysPrefix ? 'syslog' : 'generic',
    sourceName,
    sourceIp: ipMatch,
    username: userMatch,
    action: body.slice(0, 140),
    category,
    severity,
    raw,
    lineNumber
  };
}

export function parseLogContent(
  content: string,
  sourceName = 'manual-input',
  startLine = 1
): NormalizedEvent[] {
  const lines = content.split(/\r?\n/);
  const events: NormalizedEvent[] = [];
  const baseMs = Date.now();

  for (let i = 0; i < lines.length; i++) {
    const parsed = parseLogLine(lines[i], sourceName, startLine + i, baseMs);
    if (parsed) {
      events.push(parsed);
    }
  }

  return events;
}
