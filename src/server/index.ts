import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import multer from 'multer';
import { SiemStore } from './store.js';
import { getSampleDatasets } from '../engine/samples.js';
import { exportAsCsv, exportAsJson, exportAsMarkdown } from '../engine/exporter.js';
import { askAiCopilot, runAiInvestigation, toPublicAiStatus } from '../engine/aiInvestigator.js';
import type { AiProviderType, CaseStatus, CustomIocRule, Severity } from '../shared/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const store = new SiemStore();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 }
});

// The dashboard and API share an origin. Reject cross-site browser requests.
app.use('/api', (req, res, next) => {
  const origin = req.get('Origin');
  if (req.get('Sec-Fetch-Site') === 'cross-site' ||
      (origin && origin !== `http://${req.get('Host')}`)) {
    res.status(403).json({ error: 'Cross-origin API requests are disabled.' });
    return;
  }
  next();
});
app.use(express.json({ limit: '15mb' }));

// Load combined sample dataset on startup only if empty? Start clean or pre-load?
// Starting with the combined sample dataset makes first launch immediately informative,
// and users can click "Clear" or ingest real local files at any time.
const defaultSample = getSampleDatasets()[0];
if (defaultSample) {
  store.ingestContent(defaultSample.content, defaultSample.sourceName, true);
}

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', uptimeSeconds: Math.round(process.uptime()) });
});

app.get('/api/dashboard', (_req, res) => {
  res.json(store.getSnapshot());
});

app.get('/api/config', (_req, res) => {
  res.json(store.getConfig());
});

app.post('/api/config', (req, res) => {
  const thresholds = ['bruteForceThreshold', 'passwordSprayUserThreshold', 'recon404Threshold'] as const;
  const update: Partial<ReturnType<SiemStore['getConfig']>> = {};
  for (const key of thresholds) {
    const value = req.body?.[key];
    if (value === undefined) continue;
    if (!Number.isSafeInteger(value) || value < 1 || value > 50_000) {
      res.status(400).json({ error: `${key} must be an integer from 1 to 50,000.` });
      return;
    }
    update[key] = value;
  }
  const snapshot = store.updateConfig(update);
  res.json(snapshot);
});

app.get('/api/samples', (_req, res) => {
  res.json(
    getSampleDatasets().map(({ id, name, description, sourceName }) => ({
      id,
      name,
      description,
      sourceName
    }))
  );
});

app.post('/api/sample', (req, res) => {
  const sampleId = req.body?.sampleId as string | undefined;
  const replace = req.body?.replace !== false;
  const samples = getSampleDatasets();
  const chosen = samples.find((s) => s.id === sampleId) ?? samples[0];
  const result = store.ingestContent(chosen.content, chosen.sourceName, replace);
  res.json(result);
});

app.post('/api/analyze/text', (req, res) => {
  const content = req.body?.content;
  const sourceName = (typeof req.body?.sourceName === 'string' ? req.body.sourceName.trim() : '') || 'pasted-logs.log';
  const replace = Boolean(req.body?.replace);

  if (typeof content !== 'string' || !content.trim()) {
    res.status(400).json({ error: 'Log content must be a non-empty string.' });
    return;
  }

  const result = store.ingestContent(content, sourceName, replace);
  res.json(result);
});

app.post('/api/analyze/upload', upload.array('files', 10), (req, res) => {
  const files = req.files as Express.Multer.File[] | undefined;
  if (!files || files.length === 0) {
    res.status(400).json({ error: 'No log files uploaded.' });
    return;
  }

  const replace = req.body?.replace === 'true';
  if (replace) {
    store.clear();
  }

  let totalAdded = 0;
  for (const f of files) {
    const text = f.buffer.toString('utf-8');
    const result = store.ingestContent(text, f.originalname, false);
    totalAdded += result.added;
  }

  res.json({ added: totalAdded, snapshot: store.getSnapshot() });
});

app.post('/api/analyze/local-path', (req, res) => {
  const targetPath = req.body?.path as string | undefined;
  const replace = Boolean(req.body?.replace);

  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    res.status(400).json({ error: 'Local file or directory path is required.' });
    return;
  }

  try {
    const result = store.ingestLocalPath(targetPath.trim(), replace);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to read path.' });
  }
});

app.post('/api/watch/start', (req, res) => {
  const targetPath = req.body?.path as string | undefined;
  const fromBeginning = req.body?.fromBeginning !== false;

  if (typeof targetPath !== 'string' || !targetPath.trim()) {
    res.status(400).json({ error: 'File path is required to start live tailing.' });
    return;
  }

  try {
    const snapshot = store.startWatching(targetPath.trim(), fromBeginning);
    res.json(snapshot);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to watch file.' });
  }
});

app.post('/api/watch/stop', (_req, res) => {
  const snapshot = store.stopWatching();
  res.json(snapshot);
});

app.post('/api/clear', (_req, res) => {
  res.json(store.clear());
});

// Case Management Endpoints
app.patch('/api/cases/:id/status', (req, res) => {
  const status = req.body?.status as CaseStatus | undefined;
  const valid: CaseStatus[] = ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE'];
  if (!status || !valid.includes(status)) {
    res.status(400).json({ error: 'Invalid case status.' });
    return;
  }
  res.json(store.setCaseStatus(req.params.id, status));
});

app.patch('/api/cases/:id/playbook/:stepId', (req, res) => {
  res.json(store.togglePlaybookStep(req.params.id, req.params.stepId));
});

app.post('/api/cases/:id/notes', (req, res) => {
  const text = req.body?.text as string | undefined;
  const author = (req.body?.author as string | undefined) || 'SOC Analyst';
  if (typeof text !== 'string' || !text.trim()) {
    res.status(400).json({ error: 'Note text is required.' });
    return;
  }
  res.json(store.addCaseNote(req.params.id, text, author));
});

// Custom IOC Watchlist Endpoints
app.post('/api/iocs', (req, res) => {
  const type = req.body?.type as CustomIocRule['type'] | undefined;
  const value = req.body?.value as string | undefined;
  const label = (req.body?.label as string | undefined) || value || '';
  const severity = (req.body?.severity as Severity | undefined) || 'HIGH';

  if (!type || !['ip', 'username', 'pattern'].includes(type) || !value?.trim()) {
    res.status(400).json({ error: 'Valid IOC type (ip|username|pattern) and value are required.' });
    return;
  }
  res.json(store.addIocRule({ type, value, label, severity }));
});

app.delete('/api/iocs/:id', (req, res) => {
  res.json(store.deleteIocRule(req.params.id));
});

// AI Provider Config, Investigation & Copilot Chat Endpoints
app.get('/api/ai/config', (_req, res) => {
  res.json(toPublicAiStatus(store.getAiCredentials()));
});

app.post('/api/ai/config', (req, res) => {
  const provider = req.body?.provider as AiProviderType | undefined;
  const model = req.body?.model as string | undefined;
  const apiKey = req.body?.apiKey as string | undefined;
  const baseUrl = req.body?.baseUrl as string | undefined;

  const snap = store.updateAiCredentials({
    provider: provider ?? store.getAiCredentials().provider,
    model: model?.trim() || store.getAiCredentials().model,
    apiKey: apiKey !== undefined ? apiKey.trim() : store.getAiCredentials().apiKey,
    baseUrl: baseUrl !== undefined ? baseUrl.trim() : store.getAiCredentials().baseUrl
  });
  res.json(snap);
});

app.post('/api/ai/investigate', async (req, res) => {
  const targetType = (req.body?.targetType as 'case' | 'alert' | 'global' | undefined) ?? 'global';
  const targetId = (req.body?.targetId as string | undefined) ?? 'global';
  try {
    const report = await runAiInvestigation(
      store.getSnapshot(),
      store.getAiCredentials(),
      targetType,
      targetId
    );
    res.json(report);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Investigation failed' });
  }
});

app.post('/api/ai/chat', async (req, res) => {
  const question = req.body?.question as string | undefined;
  if (typeof question !== 'string' || !question.trim()) {
    res.status(400).json({ error: 'Question is required.' });
    return;
  }
  try {
    const reply = await askAiCopilot(question.trim(), store.getSnapshot(), store.getAiCredentials());
    res.json(reply);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'AI Copilot failed' });
  }
});

app.get('/api/export/:format', (req, res) => {
  const format = req.params.format.toLowerCase();
  const snapshot = store.getSnapshot();

  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="signaltrace-report.json"');
    res.send(exportAsJson(snapshot));
    return;
  }
  if (format === 'csv') {
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="signaltrace-alerts.csv"');
    res.send(exportAsCsv(snapshot));
    return;
  }
  if (format === 'md' || format === 'markdown') {
    res.setHeader('Content-Type', 'text/markdown');
    res.setHeader('Content-Disposition', 'attachment; filename="signaltrace-report.md"');
    res.send(exportAsMarkdown(snapshot));
    return;
  }

  res.status(400).json({ error: `Unsupported export format: ${format}` });
});

app.get('/api/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const sendSnapshot = (snap: ReturnType<SiemStore['getSnapshot']>) => {
    res.write(`event: snapshot\ndata: ${JSON.stringify(snap)}\n\n`);
  };

  sendSnapshot(store.getSnapshot());
  store.on('update', sendSnapshot);

  const keepAlive = setInterval(() => {
    res.write(': ping\n\n');
  }, 20_000);

  req.on('close', () => {
    clearInterval(keepAlive);
    store.off('update', sendSnapshot);
  });
});

app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API route not found.' });
});

// Serve built client in production
const clientDist = path.resolve(__dirname, '../../dist/client');
if (fs.existsSync(clientDist)) {
  app.use(express.static(clientDist));
  app.get('/{*splat}', (_req, res) => {
    res.sendFile(path.join(clientDist, 'index.html'));
  });
}

const PORT = Number(process.env.PORT ?? 4000);
app.listen(PORT, '127.0.0.1', () => {
  console.log(`SignalTrace SIEM API listening on http://127.0.0.1:${PORT}`);
});
