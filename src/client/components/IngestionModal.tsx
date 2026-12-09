import React, { useRef, useState } from 'react';
import { FolderOpen, Radio, Upload, FileText, Sparkles, X } from 'lucide-react';
import type { SiemStateSnapshot } from '../../shared/types';

interface Props {
  open: boolean;
  onClose: () => void;
  onUpdated: (snapshot: SiemStateSnapshot) => void;
}

type Mode = 'local' | 'watch' | 'upload' | 'paste' | 'samples';

export const IngestionModal: React.FC<Props> = ({ open, onClose, onUpdated }) => {
  const [mode, setMode] = useState<Mode>('local');
  const [localPath, setLocalPath] = useState('');
  const [replaceExisting, setReplaceExisting] = useState(true);
  const [fromBeginning, setFromBeginning] = useState(true);
  const [pastedText, setPastedText] = useState('');
  const [pasteName, setPasteName] = useState('pasted-logs.log');
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  if (!open) return null;

  const handleLocalPath = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch('/api/analyze/local-path', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: localPath, replace: replaceExisting })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to analyze local path');
      onUpdated(data.snapshot);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze path');
    } finally {
      setLoading(false);
    }
  };

  const handleStartWatch = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch('/api/watch/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: localPath, fromBeginning })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to start file watch');
      onUpdated(data);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to watch file');
    } finally {
      setLoading(false);
    }
  };

  const uploadFiles = async (files: FileList | File[]) => {
    if (!files || files.length === 0) return;
    setError(null);
    setLoading(true);
    try {
      const form = new FormData();
      form.append('replace', String(replaceExisting));
      Array.from(files).forEach((f) => form.append('files', f));
      const res = await fetch('/api/analyze/upload', {
        method: 'POST',
        body: form
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Upload failed');
      onUpdated(data.snapshot);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setLoading(false);
    }
  };

  const handlePaste = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch('/api/analyze/text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: pastedText,
          sourceName: pasteName,
          replace: replaceExisting
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to analyze text');
      onUpdated(data.snapshot);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to analyze text');
    } finally {
      setLoading(false);
    }
  };

  const loadSample = async (sampleId: string) => {
    setError(null);
    setLoading(true);
    try {
      const res = await fetch('/api/sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sampleId, replace: true })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load sample');
      onUpdated(data.snapshot);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sample');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2 style={{ margin: 0, fontSize: 18 }}>Ingest &amp; Analyze Logs</h2>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
              Supports SSH/auth.log, Nginx/Apache access logs, Windows/JSONL, UFW, and generic syslog.
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div className="tab-group">
          <button
            type="button"
            className={`tab-btn ${mode === 'local' ? 'active' : ''}`}
            onClick={() => { setMode('local'); setError(null); }}
          >
            <FolderOpen size={14} /> Local Path
          </button>
          <button
            type="button"
            className={`tab-btn ${mode === 'watch' ? 'active' : ''}`}
            onClick={() => { setMode('watch'); setError(null); }}
          >
            <Radio size={14} /> Live Watch
          </button>
          <button
            type="button"
            className={`tab-btn ${mode === 'upload' ? 'active' : ''}`}
            onClick={() => { setMode('upload'); setError(null); }}
          >
            <Upload size={14} /> Upload
          </button>
          <button
            type="button"
            className={`tab-btn ${mode === 'paste' ? 'active' : ''}`}
            onClick={() => { setMode('paste'); setError(null); }}
          >
            <FileText size={14} /> Paste
          </button>
          <button
            type="button"
            className={`tab-btn ${mode === 'samples' ? 'active' : ''}`}
            onClick={() => { setMode('samples'); setError(null); }}
          >
            <Sparkles size={14} /> Samples
          </button>
        </div>

        {error && <div className="error-banner">{error}</div>}

        {mode === 'local' && (
          <form onSubmit={handleLocalPath} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <label style={{ fontSize: 13, fontWeight: 600 }}>
              Local Log File or Directory Path
            </label>
            <input
              type="text"
              placeholder="e.g. C:\logs\nginx\access.log or /var/log/auth.log"
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              required
            />
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={replaceExisting}
                onChange={(e) => setReplaceExisting(e.target.checked)}
              />
              Replace currently loaded events before ingesting
            </label>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button type="submit" className="btn btn-primary" disabled={loading}>
                {loading ? 'Analyzing...' : 'Scan Local Path'}
              </button>
            </div>
          </form>
        )}

        {mode === 'watch' && (
          <form onSubmit={handleStartWatch} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <label style={{ fontSize: 13, fontWeight: 600 }}>
              Log File Path to Live-Tail
            </label>
            <input
              type="text"
              placeholder="e.g. C:\nginx\logs\access.log"
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              required
            />
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={fromBeginning}
                onChange={(e) => setFromBeginning(e.target.checked)}
              />
              Parse existing lines first, then stream newly appended lines in real time
            </label>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button type="submit" className="btn btn-primary" disabled={loading}>
                {loading ? 'Starting...' : 'Start Live Tail'}
              </button>
            </div>
          </form>
        )}

        {mode === 'upload' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div
              className={`dropzone ${dragging ? 'dragging' : ''}`}
              onClick={() => fileInputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                uploadFiles(e.dataTransfer.files);
              }}
            >
              <Upload size={26} style={{ color: 'var(--accent)', marginBottom: 8 }} />
              <div style={{ fontWeight: 600 }}>Drop log files here or click to browse</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                Supports .log, .txt, .jsonl, .ndjson, .json (up to 25 MB each)
              </div>
              <input
                ref={fileInputRef}
                type="file"
                multiple
                style={{ display: 'none' }}
                onChange={(e) => e.target.files && uploadFiles(e.target.files)}
              />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={replaceExisting}
                onChange={(e) => setReplaceExisting(e.target.checked)}
              />
              Replace currently loaded events before ingesting
            </label>
          </div>
        )}

        {mode === 'paste' && (
          <form onSubmit={handlePaste} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
              <label style={{ fontSize: 13, fontWeight: 600, minWidth: 90 }}>Source Label</label>
              <input
                type="text"
                value={pasteName}
                onChange={(e) => setPasteName(e.target.value)}
                style={{ flex: 1 }}
              />
            </div>
            <textarea
              rows={9}
              className="mono"
              placeholder="Paste raw SSH auth.log, Nginx access.log, firewall logs, or JSON lines..."
              value={pastedText}
              onChange={(e) => setPastedText(e.target.value)}
              required
            />
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
              <input
                type="checkbox"
                checked={replaceExisting}
                onChange={(e) => setReplaceExisting(e.target.checked)}
              />
              Replace currently loaded events
            </label>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button type="submit" className="btn btn-primary" disabled={loading}>
                {loading ? 'Analyzing...' : 'Analyze Pasted Logs'}
              </button>
            </div>
          </form>
        )}

        {mode === 'samples' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {[
              {
                id: 'combined-incident',
                title: 'Full Multi-Vector Incident (SSH + Nginx + Windows JSON)',
                desc: 'Simulates SSH brute-force compromise, UFW port scan, SQLi/XSS/LFI/RCE, Gobuster recon, and Windows EventID 4625.'
              },
              {
                id: 'ssh-bruteforce',
                title: 'Linux SSH Auth & Firewall Logs',
                desc: 'Focused auth.log & UFW dataset with password spraying and post-brute-force compromise.'
              },
              {
                id: 'web-attacks',
                title: 'Nginx Access Logs (OWASP Top 10 Probes)',
                desc: 'HTTP logs containing SQLi, XSS, /.env exposure (HTTP 200), RCE, and directory busting.'
              }
            ].map((s) => (
              <div
                key={s.id}
                className="card"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12
                }}
              >
                <div>
                  <div style={{ fontWeight: 600 }}>{s.title}</div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>
                    {s.desc}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={loading}
                  onClick={() => loadSample(s.id)}
                >
                  Load
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
