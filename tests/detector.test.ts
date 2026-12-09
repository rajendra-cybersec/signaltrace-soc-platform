import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseLogContent } from '../src/engine/parser.js';
import { buildSiemSnapshot, runDetection } from '../src/engine/detector.js';
import { exportAsCsv, exportAsJson, exportAsMarkdown } from '../src/engine/exporter.js';

describe('Threat Detection & Correlation Engine', () => {
  it('detects brute-force, password spray, and post-brute-force compromise', () => {
    const logs = [
      '2026-12-09T10:02:10Z host sshd[1]: Failed password for invalid user admin from 185.220.101.44 port 41001 ssh2',
      '2026-12-09T10:02:12Z host sshd[2]: Failed password for root from 185.220.101.44 port 41002 ssh2',
      '2026-12-09T10:02:14Z host sshd[3]: Failed password for postgres from 185.220.101.44 port 41003 ssh2',
      '2026-12-09T10:02:16Z host sshd[4]: Failed password for ubuntu from 185.220.101.44 port 41004 ssh2',
      '2026-12-09T10:02:18Z host sshd[5]: Failed password for deploy from 185.220.101.44 port 41005 ssh2',
      '2026-12-09T10:02:25Z host sshd[6]: Accepted password for deploy from 185.220.101.44 port 41006 ssh2'
    ].join('\n');

    const events = parseLogContent(logs, 'auth.log');
    const alerts = runDetection(events);
    const ruleIds = new Set(alerts.map((a) => a.ruleId));

    assert.ok(ruleIds.has('RULE-BF-001'), 'Expected brute force alert');
    assert.ok(ruleIds.has('RULE-BF-002'), 'Expected password spray alert');
    assert.ok(ruleIds.has('RULE-COMP-001'), 'Expected compromise alert');
  });

  it('detects SQLi, XSS, LFI (CRITICAL on HTTP 200), RCE, and scanner User-Agents', () => {
    const logs = [
      '103.145.22.19 - - [09/Dec/2026:10:08:00 +0000] "GET /items?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 500 512 "-" "sqlmap/1.8"',
      '198.51.100.77 - - [09/Dec/2026:10:09:10 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 400 220 "-" "Mozilla/5.0"',
      '198.51.100.77 - - [09/Dec/2026:10:09:15 +0000] "GET /ping?host=127.0.0.1;cat%20/etc/passwd HTTP/1.1" 500 200 "-" "curl/8.4.0"',
      '179.43.168.11 - - [09/Dec/2026:10:10:00 +0000] "GET /.env HTTP/1.1" 200 940 "-" "nuclei/3.2"'
    ].join('\n');

    const events = parseLogContent(logs, 'access.log');
    const alerts = runDetection(events);
    const ruleIds = new Set(alerts.map((a) => a.ruleId));

    assert.ok(ruleIds.has('RULE-WEB-SQLI'));
    assert.ok(ruleIds.has('RULE-WEB-XSS'));
    assert.ok(ruleIds.has('RULE-WEB-CMDI'));
    assert.ok(ruleIds.has('RULE-WEB-LFI'));
    assert.ok(ruleIds.has('RULE-RECON-001'));

    const lfiAlert = alerts.find((a) => a.ruleId === 'RULE-WEB-LFI');
    assert.equal(lfiAlert?.severity, 'CRITICAL');
  });

  it('builds IP profiles, timeline, and export formats cleanly', () => {
    const logs = [
      '45.155.205.91 - - [09/Dec/2026:10:00:01 +0000] "GET /a HTTP/1.1" 404 10 "-" "gobuster/3.6"',
      '45.155.205.91 - - [09/Dec/2026:10:00:02 +0000] "GET /b HTTP/1.1" 404 10 "-" "gobuster/3.6"',
      '45.155.205.91 - - [09/Dec/2026:10:00:03 +0000] "GET /c HTTP/1.1" 404 10 "-" "gobuster/3.6"',
      '45.155.205.91 - - [09/Dec/2026:10:00:04 +0000] "GET /d HTTP/1.1" 404 10 "-" "gobuster/3.6"',
      '45.155.205.91 - - [09/Dec/2026:10:00:05 +0000] "GET /e HTTP/1.1" 404 10 "-" "gobuster/3.6"',
      '45.155.205.91 - - [09/Dec/2026:10:00:06 +0000] "GET /f HTTP/1.1" 404 10 "-" "gobuster/3.6"',
      '45.155.205.91 - - [09/Dec/2026:10:00:07 +0000] "GET /g HTTP/1.1" 404 10 "-" "gobuster/3.6"',
      '45.155.205.91 - - [09/Dec/2026:10:00:08 +0000] "GET /h HTTP/1.1" 404 10 "-" "gobuster/3.6"'
    ].join('\n');

    const events = parseLogContent(logs, 'scan.log');
    const snap = buildSiemSnapshot(
      events,
      [{ name: 'scan.log', format: 'nginx-access', eventCount: events.length, ingestedAt: new Date().toISOString() }],
      { active: false }
    );

    assert.equal(snap.summary.totalEvents, 8);
    assert.ok(snap.summary.totalAlerts >= 2);
    assert.ok(snap.ipProfiles[0].riskScore >= 25);
    assert.ok(snap.timeline.length >= 1);

    const json = exportAsJson(snap);
    assert.ok(JSON.parse(json).alerts.length >= 2);

    const csv = exportAsCsv(snap);
    assert.ok(csv.includes('RULE-RECON-002'));

    const md = exportAsMarkdown(snap);
    assert.ok(md.includes('# SignalTrace SIEM Security Incident Report'));
  });
});
