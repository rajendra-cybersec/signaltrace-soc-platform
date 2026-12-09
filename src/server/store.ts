import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import type {
  CaseStatus,
  CustomIocRule,
  DetectionConfig,
  IngestionSourceInfo,
  NormalizedEvent,
  Severity,
  SiemStateSnapshot,
  WatchStatus
} from '../shared/types.js';
import { DEFAULT_CONFIG, buildSiemSnapshot } from '../engine/detector.js';
import { parseLogContent } from '../engine/parser.js';
import type { CaseOverrides } from '../engine/caseManager.js';
import {
  getDefaultAiConfig,
  toPublicAiStatus,
  type AiRuntimeCredentials
} from '../engine/aiInvestigator.js';

const MAX_EVENTS_IN_MEMORY = 50_000;

export class SiemStore extends EventEmitter {
  private events: NormalizedEvent[] = [];
  private sources: IngestionSourceInfo[] = [];
  private config: DetectionConfig = { ...DEFAULT_CONFIG };
  private iocRules: CustomIocRule[] = [];
  private caseOverrides = new Map<string, CaseOverrides>();
  private aiCreds: AiRuntimeCredentials = getDefaultAiConfig();
  private watchStatus: WatchStatus = { active: false };
  private watcher: fs.FSWatcher | null = null;
  private pollTimer: NodeJS.Timeout | null = null;
  private watchedBytes = 0;
  private watchedLines = 0;
  private snapshotCache: SiemStateSnapshot | null = null;

  public getSnapshot(): SiemStateSnapshot {
    if (!this.snapshotCache) {
      this.snapshotCache = buildSiemSnapshot(
        this.events,
        this.sources,
        this.watchStatus,
        this.config,
        {
          iocRules: this.iocRules,
          caseOverrides: this.caseOverrides,
          aiStatus: toPublicAiStatus(this.aiCreds)
        }
      );
    }
    return this.snapshotCache;
  }

  public getAiCredentials(): AiRuntimeCredentials {
    return this.aiCreds;
  }

  public updateAiCredentials(partial: Partial<AiRuntimeCredentials>): SiemStateSnapshot {
    this.aiCreds = {
      ...this.aiCreds,
      ...partial
    };
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public setCaseStatus(caseId: string, status: CaseStatus): SiemStateSnapshot {
    const existing = this.caseOverrides.get(caseId) ?? {};
    this.caseOverrides.set(caseId, { ...existing, status });
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public togglePlaybookStep(caseId: string, stepId: string): SiemStateSnapshot {
    const existing = this.caseOverrides.get(caseId) ?? {};
    const set = new Set(existing.completedStepIds ?? []);
    if (set.has(stepId)) set.delete(stepId);
    else set.add(stepId);
    this.caseOverrides.set(caseId, { ...existing, completedStepIds: set });
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public addCaseNote(caseId: string, text: string, author = 'SOC Analyst'): SiemStateSnapshot {
    const existing = this.caseOverrides.get(caseId) ?? {};
    const notes = [
      ...(existing.notes ?? []),
      {
        id: crypto.randomUUID().slice(0, 8),
        author,
        timestamp: new Date().toISOString(),
        text: text.trim()
      }
    ];
    this.caseOverrides.set(caseId, { ...existing, notes });
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public addIocRule(input: {
    type: CustomIocRule['type'];
    value: string;
    label: string;
    severity: Severity;
  }): SiemStateSnapshot {
    this.iocRules.push({
      id: crypto.randomUUID().slice(0, 8),
      type: input.type,
      value: input.value.trim(),
      label: input.label.trim() || input.value.trim(),
      severity: input.severity,
      createdAt: new Date().toISOString()
    });
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public deleteIocRule(id: string): SiemStateSnapshot {
    this.iocRules = this.iocRules.filter((r) => r.id !== id);
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public getConfig(): DetectionConfig {
    return { ...this.config };
  }

  public updateConfig(partial: Partial<DetectionConfig>): SiemStateSnapshot {
    this.config = { ...this.config, ...partial };
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public ingestContent(
    content: string,
    sourceName: string,
    replaceExisting = false
  ): { added: number; snapshot: SiemStateSnapshot } {
    if (replaceExisting) {
      this.events = [];
      this.sources = [];
    }

    const parsed = parseLogContent(content, sourceName);
    if (parsed.length > 0) {
      this.events.push(...parsed);
      if (this.events.length > MAX_EVENTS_IN_MEMORY) {
        this.events = this.events.slice(this.events.length - MAX_EVENTS_IN_MEMORY);
      }

      const formatCounts = new Map<string, number>();
      for (const e of parsed) {
        formatCounts.set(e.sourceFormat, (formatCounts.get(e.sourceFormat) ?? 0) + 1);
      }
      const dominantFormat =
        Array.from(formatCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'generic';

      const existing = this.sources.find((s) => s.name === sourceName);
      if (existing) {
        existing.eventCount += parsed.length;
        existing.ingestedAt = new Date().toISOString();
      } else {
        this.sources.push({
          name: sourceName,
          format: dominantFormat,
          eventCount: parsed.length,
          ingestedAt: new Date().toISOString()
        });
      }
    }

    this.invalidateAndNotify();
    return { added: parsed.length, snapshot: this.getSnapshot() };
  }

  public ingestLocalPath(targetPath: string, replaceExisting = false): {
    added: number;
    filesProcessed: string[];
    snapshot: SiemStateSnapshot;
  } {
    const resolved = path.resolve(targetPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Path does not exist: ${resolved}`);
    }

    const stat = fs.statSync(resolved);
    const files: string[] = [];

    if (stat.isFile()) {
      files.push(resolved);
    } else if (stat.isDirectory()) {
      const entries = fs.readdirSync(resolved, { withFileTypes: true });
      for (const entry of entries) {
        if (
          entry.isFile() &&
          /\.(log|txt|jsonl|ndjson|json|out|syslog)$/i.test(entry.name)
        ) {
          files.push(path.join(resolved, entry.name));
        }
      }
      if (files.length === 0) {
        throw new Error(
          `No log files (.log, .txt, .jsonl, .ndjson, .json, .syslog) found in ${resolved}`
        );
      }
    } else {
      throw new Error(`Unsupported file type at ${resolved}`);
    }

    if (replaceExisting) {
      this.events = [];
      this.sources = [];
    }

    let totalAdded = 0;
    const filesProcessed: string[] = [];
    for (const file of files.slice(0, 25)) {
      const fstat = fs.statSync(file);
      if (fstat.size > 25 * 1024 * 1024) {
        throw new Error(`File exceeds 25 MB limit: ${file}`);
      }
      const content = fs.readFileSync(file, 'utf-8');
      const res = this.ingestContent(content, path.basename(file), false);
      totalAdded += res.added;
      filesProcessed.push(file);
    }

    return { added: totalAdded, filesProcessed, snapshot: this.getSnapshot() };
  }

  public startWatching(filePath: string, fromBeginning = true): SiemStateSnapshot {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`File does not exist: ${resolved}`);
    }
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) {
      throw new Error(`Watch mode requires a file path, not a directory: ${resolved}`);
    }

    this.stopWatching(false);

    const fileName = path.basename(resolved);
    if (fromBeginning) {
      const initialContent = fs.readFileSync(resolved, 'utf-8');
      const lines = initialContent.split(/\r?\n/);
      this.watchedLines = lines.length;
      this.watchedBytes = Buffer.byteLength(initialContent, 'utf-8');
      this.ingestContent(initialContent, fileName, false);
    } else {
      this.watchedBytes = stat.size;
      this.watchedLines = 0;
    }

    this.watchStatus = {
      active: true,
      path: resolved,
      startedAt: new Date().toISOString(),
      bytesRead: this.watchedBytes,
      lastUpdate: new Date().toISOString()
    };

    const readAppended = () => {
      try {
        if (!fs.existsSync(resolved)) return;
        const curStat = fs.statSync(resolved);
        if (curStat.size < this.watchedBytes) {
          // File was truncated/rotated
          this.watchedBytes = 0;
          this.watchedLines = 0;
        }
        if (curStat.size === this.watchedBytes) return;

        const deltaSize = curStat.size - this.watchedBytes;
        const fd = fs.openSync(resolved, 'r');
        try {
          const buf = Buffer.alloc(deltaSize);
          fs.readSync(fd, buf, 0, deltaSize, this.watchedBytes);
          const chunk = buf.toString('utf-8');
          this.watchedBytes = curStat.size;
          const parsed = parseLogContent(chunk, fileName, this.watchedLines + 1);
          this.watchedLines += chunk.split(/\r?\n/).length;

          if (parsed.length > 0) {
            this.events.push(...parsed);
            if (this.events.length > MAX_EVENTS_IN_MEMORY) {
              this.events = this.events.slice(this.events.length - MAX_EVENTS_IN_MEMORY);
            }
            const existing = this.sources.find((s) => s.name === fileName);
            if (existing) {
              existing.eventCount += parsed.length;
              existing.ingestedAt = new Date().toISOString();
            } else {
              this.sources.push({
                name: fileName,
                format: parsed[0].sourceFormat,
                eventCount: parsed.length,
                ingestedAt: new Date().toISOString()
              });
            }
          }

          this.watchStatus = {
            ...this.watchStatus,
            bytesRead: this.watchedBytes,
            lastUpdate: new Date().toISOString()
          };
          this.invalidateAndNotify();
        } finally {
          fs.closeSync(fd);
        }
      } catch {
        // Ignore transient lock errors on Windows
      }
    };

    this.watcher = fs.watch(resolved, () => readAppended());
    this.pollTimer = setInterval(readAppended, 1500);
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  public stopWatching(notify = true): SiemStateSnapshot {
    if (this.watcher) {
      this.watcher.close();
      this.watcher = null;
    }
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    this.watchStatus = { active: false };
    if (notify) {
      this.invalidateAndNotify();
    }
    return this.getSnapshot();
  }

  public clear(): SiemStateSnapshot {
    this.stopWatching(false);
    this.events = [];
    this.sources = [];
    this.caseOverrides.clear();
    this.invalidateAndNotify();
    return this.getSnapshot();
  }

  private invalidateAndNotify() {
    this.snapshotCache = null;
    const snap = this.getSnapshot();
    this.emit('update', snap);
  }
}
