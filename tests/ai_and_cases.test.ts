import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseLogContent } from '../src/engine/parser.js';
import { buildSiemSnapshot } from '../src/engine/detector.js';
import { askAiCopilot, runAiInvestigation } from '../src/engine/aiInvestigator.js';

describe('Case Correlation, IOC Watchlist & AI Investigator', () => {
  const sampleLogs = [
    '2026-12-09T10:02:10Z prod sshd[1]: Failed password for invalid user admin from 185.220.101.44 port 41001 ssh2',
    '2026-12-09T10:02:12Z prod sshd[2]: Failed password for root from 185.220.101.44 port 41002 ssh2',
    '2026-12-09T10:02:14Z prod sshd[3]: Failed password for postgres from 185.220.101.44 port 41003 ssh2',
    '2026-12-09T10:02:16Z prod sshd[4]: Failed password for ubuntu from 185.220.101.44 port 41004 ssh2',
    '2026-12-09T10:02:18Z prod sshd[5]: Failed password for deploy from 185.220.101.44 port 41005 ssh2',
    '2026-12-09T10:02:25Z prod sshd[6]: Accepted password for deploy from 185.220.101.44 port 41006 ssh2',
    '179.43.168.11 - - [09/Dec/2026:10:10:00 +0000] "GET /.env HTTP/1.1" 200 940 "-" "nuclei/3.2"'
  ].join('\n');

  it('correlates multi-alert threats into Incident Cases with Sigma rules and playbooks', () => {
    const events = parseLogContent(sampleLogs, 'incident.log');
    const snap = buildSiemSnapshot(
      events,
      [{ name: 'incident.log', format: 'ssh-auth', eventCount: events.length, ingestedAt: new Date().toISOString() }],
      { active: false }
    );

    assert.ok(snap.cases.length >= 2);
    const sshCase = snap.cases.find((c) => c.sourceIps.includes('185.220.101.44'));
    assert.ok(sshCase);
    assert.equal(sshCase.severity, 'CRITICAL');
    assert.ok(sshCase.alertIds.length >= 3);
    assert.ok(sshCase.playbook.length >= 3);
    assert.ok(sshCase.generatedSigmaRule.includes('title: SignalTrace Auto-Generated Rule'));
  });

  it('evaluates custom IOC watchlist rules against ingested events', () => {
    const events = parseLogContent(sampleLogs, 'incident.log');
    const snap = buildSiemSnapshot(
      events,
      [{ name: 'incident.log', format: 'ssh-auth', eventCount: events.length, ingestedAt: new Date().toISOString() }],
      { active: false },
      undefined,
      {
        iocRules: [
          {
            id: 'ioc1',
            type: 'pattern',
            value: '/.env',
            label: 'Dotenv Secret Access',
            severity: 'CRITICAL',
            createdAt: new Date().toISOString()
          }
        ]
      }
    );

    const iocAlert = snap.alerts.find((a) => a.ruleId.startsWith('RULE-IOC-'));
    assert.ok(iocAlert);
    assert.equal(iocAlert.severity, 'CRITICAL');
  });

  it('generates structured AI investigation reports and answers copilot questions offline', async () => {
    const events = parseLogContent(sampleLogs, 'incident.log');
    const snap = buildSiemSnapshot(
      events,
      [{ name: 'incident.log', format: 'ssh-auth', eventCount: events.length, ingestedAt: new Date().toISOString() }],
      { active: false }
    );

    const targetCase = snap.cases[0];
    const report = await runAiInvestigation(
      snap,
      { provider: 'local-copilot', model: 'SignalTrace-SOC-Reasoner-v1' },
      'case',
      targetCase.id
    );

    assert.equal(report.providerUsed, 'local-copilot');
    assert.ok(report.executiveSummary.length > 20);
    assert.ok(report.attackStoryline.length >= 1);
    assert.ok(report.containmentSteps.length >= 1);
    assert.ok(report.sigmaRule.includes('detection:'));

    const reply = await askAiCopilot(
      'Did any attacker successfully compromise an account?',
      snap,
      { provider: 'local-copilot', model: 'SignalTrace-SOC-Reasoner-v1' }
    );
    assert.ok(reply.content.includes('185.220.101.44') || reply.content.includes('HTTP 200'));
  });
});
