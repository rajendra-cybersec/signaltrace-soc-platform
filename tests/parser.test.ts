import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateIp, parseLogContent, parseLogLine } from '../src/engine/parser.js';

describe('Log Parser', () => {
  it('parses SSH failed password log lines', () => {
    const line =
      '2026-12-09T10:02:14Z prod-web sshd[1121]: Failed password for invalid user admin from 185.220.101.44 port 41002 ssh2';
    const ev = parseLogLine(line, 'auth.log', 10);
    assert.ok(ev);
    assert.equal(ev.sourceFormat, 'ssh-auth');
    assert.equal(ev.category, 'auth_failure');
    assert.equal(ev.sourceIp, '185.220.101.44');
    assert.equal(ev.username, 'admin');
    assert.equal(ev.port, 41002);
    assert.equal(ev.lineNumber, 10);
  });

  it('parses SSH accepted login log lines', () => {
    const line =
      'Dec  9 10:05:00 prod-web sshd[1201]: Accepted publickey for opsadmin from 192.168.1.15 port 54012 ssh2';
    const ev = parseLogLine(line, 'auth.log', 1);
    assert.ok(ev);
    assert.equal(ev.category, 'auth_success');
    assert.equal(ev.username, 'opsadmin');
    assert.equal(ev.sourceIp, '192.168.1.15');
  });

  it('parses Nginx Combined Log Format lines', () => {
    const line =
      '103.145.22.19 - - [09/Dec/2026:10:08:04 +0000] "GET /api/products?id=1 HTTP/1.1" 200 1824 "-" "sqlmap/1.8"';
    const ev = parseLogLine(line, 'access.log', 5);
    assert.ok(ev);
    assert.equal(ev.sourceFormat, 'nginx-access');
    assert.equal(ev.sourceIp, '103.145.22.19');
    assert.equal(ev.method, 'GET');
    assert.equal(ev.path, '/api/products?id=1');
    assert.equal(ev.statusCode, 200);
    assert.equal(ev.userAgent, 'sqlmap/1.8');
  });

  it('parses Windows Security Event JSON lines', () => {
    const line = JSON.stringify({
      timestamp: '2026-12-09T10:12:01Z',
      EventID: 4625,
      IpAddress: '45.95.147.200',
      TargetUserName: 'Administrator',
      action: 'Failed logon attempt'
    });
    const ev = parseLogLine(line, 'win.jsonl', 1);
    assert.ok(ev);
    assert.equal(ev.sourceFormat, 'windows-event');
    assert.equal(ev.category, 'auth_failure');
    assert.equal(ev.sourceIp, '45.95.147.200');
    assert.equal(ev.username, 'Administrator');
  });

  it('parses UFW firewall block lines', () => {
    const line =
      '2026-12-09T10:06:01Z prod-web kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP SPT=51234 DPT=3389';
    const ev = parseLogLine(line, 'ufw.log', 1);
    assert.ok(ev);
    assert.equal(ev.category, 'firewall_block');
    assert.equal(ev.sourceIp, '45.155.205.91');
    assert.equal(ev.destIp, '10.0.1.10');
    assert.equal(ev.port, 3389);
  });

  it('ignores blank lines and comments', () => {
    const events = parseLogContent('\n# comment line\n   \n10.0.0.1 - - [09/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "curl/8.0"\n');
    assert.equal(events.length, 1);
  });

  it('classifies private vs public IPv4 addresses accurately', () => {
    assert.equal(isPrivateIp('192.168.1.10'), true);
    assert.equal(isPrivateIp('10.20.30.40'), true);
    assert.equal(isPrivateIp('172.16.0.1'), true);
    assert.equal(isPrivateIp('172.32.0.1'), false);
    assert.equal(isPrivateIp('185.220.101.44'), false);
  });
});
