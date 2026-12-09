import fs from 'node:fs';
import path from 'node:path';
import { parseLogContent } from './engine/parser.js';
import { buildSiemSnapshot } from './engine/detector.js';
import { exportAsCsv, exportAsJson, exportAsMarkdown } from './engine/exporter.js';
import type { NormalizedEvent } from './shared/types.js';

function printUsage() {
  console.log(`
SignalTrace CLI - Local Log Threat Analyzer

Usage:
  npm run scan -- <file-or-directory> [--format table|json|csv|md] [--out <output-file>]

Examples:
  npm run scan -- ./samples/incident.log
  npm run scan -- C:\\logs\\nginx\\access.log --format md --out report.md
`);
}

function collectFiles(targetPath: string): string[] {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Path not found: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) return [resolved];
  if (stat.isDirectory()) {
    return fs
      .readdirSync(resolved, { withFileTypes: true })
      .filter((e) => e.isFile() && /\.(log|txt|jsonl|ndjson|json|syslog)$/i.test(e.name))
      .map((e) => path.join(resolved, e.name));
  }
  return [];
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    printUsage();
    process.exit(0);
  }

  let target = '';
  let format = 'table';
  let outFile = '';

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--format' && args[i + 1]) {
      format = args[++i].toLowerCase();
    } else if (args[i] === '--out' && args[i + 1]) {
      outFile = args[++i];
    } else if (!args[i].startsWith('-')) {
      target = args[i];
    }
  }

  if (!target) {
    console.error('Error: Please provide a log file or directory path.');
    process.exit(1);
  }

  const files = collectFiles(target);
  if (files.length === 0) {
    console.error(`No supported log files found in: ${target}`);
    process.exit(1);
  }

  const allEvents: NormalizedEvent[] = [];
  const sources = [];

  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    const name = path.basename(file);
    const parsed = parseLogContent(content, name);
    allEvents.push(...parsed);
    sources.push({
      name,
      format: parsed[0]?.sourceFormat ?? 'generic',
      eventCount: parsed.length,
      ingestedAt: new Date().toISOString()
    });
  }

  const snapshot = buildSiemSnapshot(allEvents, sources, { active: false });

  let output = '';
  if (format === 'json') {
    output = exportAsJson(snapshot);
  } else if (format === 'csv') {
    output = exportAsCsv(snapshot);
  } else if (format === 'md' || format === 'markdown') {
    output = exportAsMarkdown(snapshot);
  } else {
    const lines: string[] = [];
    lines.push('=== SignalTrace SIEM Scan Summary ===');
    lines.push(`Sources:       ${sources.map((s) => `${s.name} (${s.eventCount})`).join(', ')}`);
    lines.push(`Total Events:  ${snapshot.summary.totalEvents}`);
    lines.push(
      `Total Alerts:  ${snapshot.summary.totalAlerts} (CRITICAL: ${snapshot.summary.criticalAlerts}, HIGH: ${snapshot.summary.highAlerts}, MEDIUM: ${snapshot.summary.mediumAlerts}, LOW: ${snapshot.summary.lowAlerts})`
    );
    lines.push(`Unique IPs:    ${snapshot.summary.uniqueIps} (${snapshot.summary.maliciousIps} flagged)`);
    lines.push('');

    if (snapshot.alerts.length === 0) {
      lines.push('No threats detected.');
    } else {
      lines.push('--- Detected Alerts ---');
      for (const a of snapshot.alerts) {
        lines.push(`[${a.severity}] ${a.ruleId} | ${a.title}`);
        lines.push(`  MITRE: ${a.mitre.techniqueId} (${a.mitre.techniqueName}) | Events: ${a.eventCount}`);
        lines.push(`  Fix:   ${a.remediation[0] ?? 'Investigate logs.'}`);
      }
    }
    output = lines.join('\n');
  }

  if (outFile) {
    fs.writeFileSync(path.resolve(outFile), output, 'utf-8');
    console.log(`Report written to ${path.resolve(outFile)}`);
  } else {
    console.log(output);
  }
}

main();
