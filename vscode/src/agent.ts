import * as vscode from 'vscode';
import { AthenaApi, ScanJob, Finding, SarifResult } from './api';

export type AgentStatus = 'idle' | 'scanning' | 'stopping' | 'error';

export interface ScanCandidate {
  target: string;
  source: string; // file:line or 'manual'
  mode: string;
}

export class AthenaAgent {
  private api: AthenaApi;
  private status: AgentStatus = 'idle';
  private currentJob: ScanJob | null = null;
  private pollInterval: NodeJS.Timer | null = null;
  private autoScanEnabled = false;
  private problemPanelEnabled = true;
  private diagnosticCollection: vscode.DiagnosticCollection;
  private statusBarItem: vscode.StatusBarItem;
  private onStatusChange?: (status: AgentStatus) => void;

  constructor(api: AthenaApi) {
    this.api = api;
    this.diagnosticCollection = vscode.languages.createDiagnosticCollection('athena');
    this.statusBarItem = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Right,
      100
    );
    this.statusBarItem.text = '$(circle-slash) Athena: idle';
    this.statusBarItem.tooltip = 'Athena Pentest Agent';
    this.statusBarItem.hide();
  }

  setOnStatusChange(cb: (status: AgentStatus) => void): void {
    this.onStatusChange = cb;
  }

  getStatus(): AgentStatus {
    return this.status;
  }

  getCurrentJob(): ScanJob | null {
    return this.currentJob;
  }

  setConfig(apiUrl: string, apiKey: string, problemPanel: boolean, autoScan: boolean): void {
    this.api.updateConfig(apiUrl, apiKey);
    this.problemPanelEnabled = problemPanel;
    this.autoScanEnabled = autoScan;
  }

  async startApiServer(): Promise<void> {
    const pythonPath = vscode.workspace.getConfiguration('athena').get<string>('pythonPath', 'python');
    let athenaPath = vscode.workspace.getConfiguration('athena').get<string>('athenaPath', '');
    if (!athenaPath) {
      const ws = vscode.workspace.workspaceFolders;
      if (ws && ws.length) {
        athenaPath = vscode.Uri.joinPath(ws[0].uri, 'athena.py').fsPath;
      }
    }
    if (!athenaPath || !(await this.fileExists(athenaPath))) {
      void vscode.window.showErrorMessage(
        'Athena: athena.py not found. Set athena.athenaPath in settings.'
      );
      return;
    }

    const proc = require('child_process').spawn(pythonPath, [athenaPath, '--api'], {
      detached: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    proc.stdout.on('data', (data: Buffer) => {
      const line = data.toString().trim();
      if (line) console.log('[athena-api]', line);
    });
    proc.stderr.on('data', (data: Buffer) => {
      const line = data.toString().trim();
      if (line) console.error('[athena-api]', line);
    });
    proc.on('exit', () => {
      this.setStatus('idle');
      this.currentJob = null;
      this.stopProgressStream();
      this.updateStatusBar();
      void vscode.window.showInformationMessage('Athena API server stopped.');
    });

    void vscode.window.showInformationMessage(`Athena: starting API server (${athenaPath}) ...`);

    setTimeout(async () => {
      const online = await this.waitForHealth(10);
      if (online) {
        this.setStatus('idle');
        this.updateStatusBar();
        void vscode.window.showInformationMessage('Athena API server is online.');
        void vscode.commands.executeCommand('setContext', 'athena:apiOnline', true);
      } else {
        this.setStatus('idle');
        this.updateStatusBar();
        void vscode.window.showWarningMessage(
          'Athena API server did not respond. Check the terminal output.'
        );
      }
    }, 2000);
  }

  private async waitForHealth(retries: number): Promise<boolean> {
    for (let i = 0; i < retries; i++) {
      try {
        await this.api.health();
        return true;
      } catch {
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    return false;
  }

  private fileExists(path: string): Promise<boolean> {
    const fs = require('fs');
    return new Promise((resolve) => {
      fs.exists(path, (exists: boolean) => resolve(exists));
    });
  }

  setStatus(status: AgentStatus): void {
    this.status = status;
    this.updateStatusBar();
    this.onStatusChange?.(status);
  }

  updateStatusBar(): void {
    const icons = {
      idle: '$(circle-slash)',
      scanning: '$(sync~spin)',
      stopping: '$(sync~spin)',
      error: '$(error)',
    };
    const labels = {
      idle: 'Athena: idle',
      scanning: `Athena: scanning${this.currentJob ? ` (${this.currentJob.targets.join(', ')})` : ''}`,
      stopping: 'Athena: stopping...',
      error: 'Athena: error',
    };
    this.statusBarItem.text = `${icons[this.status]} ${labels[this.status]}`;
    if (this.status === 'idle' || this.status === 'error') {
      this.statusBarItem.command = 'athena.startApiServer';
    } else {
      this.statusBarItem.command = 'athena.stopScan';
    }
    if (this.status === 'idle') {
      this.statusBarItem.hide();
    } else {
      this.statusBarItem.show();
    }
  }

  private eventSource: EventSource | null = null;
  private sseJobId: string | null = null;

  private startProgressStream(jobId: string): void {
    this.stopProgressStream();
    const cfg = vscode.workspace.getConfiguration('athena');
    const apiUrl = cfg.get<string>('apiUrl', 'http://127.0.0.1:5000');
    const apiKey = cfg.get<string>('apiKey', '');
    const url = `${apiUrl}/scan/progress/${jobId}`;
    const es = new (EventSource as any)(url);
    es.onopen = () => {
      this.sseJobId = jobId;
      console.log('[athena-sse] connected', jobId);
    };
    es.onmessage = (ev: any) => {
      try {
        const data = JSON.parse(String(ev.data)) as {
          job_id?: string; status?: string; detail?: string;
        };
        if (data.job_id && data.job_id !== jobId) return;
        this.currentJob = data.status
          ? ({ id: jobId, status: data.status, targets: [], mode: '',
               started_at: '', finished_at: null } as ScanJob)
          : this.currentJob;
        if (data.detail) {
          console.log(`[athena-sse] ${data.status}: ${data.detail}`);
        }
        if (data.status === 'COMPLETE') {
          this.stopProgressStream();
          this.setStatus('idle');
          this.updateStatusBar();
          void vscode.commands.executeCommand('setContext', 'athena:apiOnline', true);
          void vscode.window.showInformationMessage(
            `Athena: scan complete for ${jobId}.`
          );
          void vscode.commands.executeCommand('athena.openResults');
        } else if (data.status === 'FAILED') {
          this.stopProgressStream();
          this.setStatus('idle');
          this.updateStatusBar();
          void vscode.commands.executeCommand('setContext', 'athena:apiOnline', true);
          void vscode.window.showErrorMessage(
            `Athena: scan failed — ${data.detail || 'unknown error'}`
          );
        } else if (data.status === 'CANCELLED') {
          this.stopProgressStream();
          this.setStatus('idle');
          this.currentJob = null;
          this.updateStatusBar();
          void vscode.window.showInformationMessage('Athena: scan cancelled.');
        }
      } catch {
        // ignore malformed SSE frames
      }
    };
    es.onerror = () => {
      // SSE may close when the job reaches a terminal state; that's expected.
      if (this.sseJobId === jobId) {
        this.stopProgressStream();
      }
    };
    this.eventSource = es;
  }

  private stopProgressStream(): void {
    if (this.eventSource) {
      try { this.eventSource.close(); } catch { /* ignore */ }
      this.eventSource = null;
    }
    this.sseJobId = null;
  }

  async scanTarget(target: string, mode?: string): Promise<void> {
    const cfg = vscode.workspace.getConfiguration('athena');
    const scanMode = mode || cfg.get<string>('mode', 'full');
    const online = await this.api.isOnline();
    if (!online) {
      const start = await vscode.window.showWarningMessage(
        'Athena API is not running. Start it now?',
        { modal: true },
        'Start API'
      );
      if (start === 'Start API') {
        await this.startApiServer();
      }
      return;
    }

    this.setStatus('scanning');
    this.currentJob = null;
    this.diagnosticCollection.clear();

    try {
      const res = await this.api.scan(target, scanMode);
      if (res.job_id) {
        void vscode.window.showInformationMessage(
          `Athena: scan queued for ${target} (${res.job_id}). Streaming progress...`
        );
        this.startProgressStream(res.job_id);
      } else {
        this.setStatus('idle');
        this.updateStatusBar();
        void vscode.window.showErrorMessage(
          `Athena: start failed — ${JSON.stringify(res)}`
        );
      }
    } catch (err: any) {
      this.setStatus('error');
      this.updateStatusBar();
      void vscode.window.showErrorMessage(`Athena scan error: ${err.message}`);
    }
  }

  async scanSelection(): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      void vscode.window.showWarningMessage('Athena: no active editor.');
      return;
    }
    const sel = editor.selection;
    const text = editor.document.getText(sel).trim();
    if (!text) {
      void vscode.window.showWarningMessage(
        'Athena: select a target (URL/IP/hostname) first.'
      );
      return;
    }
    await this.scanTarget(text);
  }

  async scanUrlSarif(url: string): Promise<any> {
    const online = await this.api.isOnline();
    if (!online) {
      throw new Error('Athena API is not running. Start it first.');
    }
    const sarif = await this.api.scanUrlSarif(url);
    return typeof sarif === 'string' ? JSON.parse(sarif) : sarif;
  }

  async scanWorkspace(): Promise<void> {
    const candidates = this.discoverWorkspaceTargets();
    if (candidates.length === 0) {
      void vscode.window.showWarningMessage(
        'Athena: no scan targets found in workspace. Use "Athena: Scan Target" to enter one manually.'
      );
      return;
    }
    const picked = await vscode.window.showQuickPick(
      candidates.map((c) => ({
        label: c.target,
        description: c.source,
        detail: `Mode: ${c.mode}`,
      })),
      {
        title: 'Athena: choose a workspace target to scan',
        canPickMany: true,
      }
    );
    if (!picked || picked.length === 0) return;
    for (const item of picked) {
      await this.scanTarget(item.label, item.detail?.replace('Mode: ', '').trim());
    }
  }

  discoverWorkspaceTargets(): ScanCandidate[] {
    const candidates: ScanCandidate[] = [];
    const seen = new Set<string>();
    const urlRegex = /https?:\/\/[^\s"'<>]+/gi;
    const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    const hostRegex = /\b([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b/g;

    const add = (target: string, source: string, mode: string) => {
      const key = `${target}:${mode}`;
      if (!seen.has(key)) {
        seen.add(key);
        candidates.push({ target, source, mode });
      }
    };

    for (const doc of vscode.workspace.textDocuments) {
      const text = doc.getText();
      let m;
      while ((m = urlRegex.exec(text)) !== null) {
        add(m[0], `${vscode.workspace.asRelativePath(doc.uri)}:${doc.positionAt(m.index).line + 1}`, 'full');
      }
      while ((m = ipRegex.exec(text)) !== null) {
        add(m[0], `${vscode.workspace.asRelativePath(doc.uri)}:${doc.positionAt(m.index).line + 1}`, 'discovery');
      }
      while ((m = hostRegex.exec(text)) !== null) {
        const h = m[0];
        if (!ipRegex.test(h) && !h.startsWith('http')) {
          add(`https://${h}`, `${vscode.workspace.asRelativePath(doc.uri)}:${doc.positionAt(m.index).line + 1}`, 'discovery');
        }
      }
    }
    return candidates;
  }

  async stopScan(): Promise<void> {
    this.setStatus('stopping');
    this.stopProgressStream();
    if (this.currentJob) {
      try {
        await fetch(`${this.api.getBaseUrl()}/scan/cancel/${this.currentJob.id}`, {
          method: 'POST',
          headers: this.api.getHeaders(),
        });
        void vscode.window.showInformationMessage(
          `Athena: cancel requested for job ${this.currentJob.id}.`
        );
      } catch {
        // ignore; local state already stopped
      }
      this.currentJob = null;
    }
    this.setStatus('idle');
    this.updateStatusBar();
  }

  async openResults(): Promise<void> {
    if (!this.currentJob || this.currentJob.status !== 'COMPLETE') {
      void vscode.window.showWarningMessage('Athena: no completed scan results yet. Run a scan first.');
      return;
    }
    void vscode.commands.executeCommand('athena.viewResults', this.currentJob);
  }

  async openScanHistory(): Promise<void> {
    try {
      const { scans } = await this.api.scans(50);
      if (scans.length === 0) {
        void vscode.window.showInformationMessage('Athena: no scan history found.');
        return;
      }
      const items = scans.map((s) => ({
        label: s.target,
        description: `${s.mode} · ${s.status} · ${s.findings_count} findings`,
        detail: s.created_at,
        scan: s,
      }));
      const picked = await vscode.window.showQuickPick(items, {
        title: 'Athena: scan history',
        canPickMany: false,
      });
      if (picked) {
        this.currentJob = {
          id: String(picked.scan.id),
          status: picked.scan.status,
          targets: [picked.scan.target],
          mode: picked.scan.mode,
          started_at: picked.scan.created_at,
          finished_at: picked.scan.created_at,
          results: picked.scan.summary,
        } as ScanJob;
        if (this.problemPanelEnabled && picked.scan.summary) {
          this.pushFindingsToProblems(picked.scan.summary);
        }
        void vscode.commands.executeCommand('athena.viewResults', this.currentJob);
      }
    } catch (err: any) {
      void vscode.window.showErrorMessage(`Athena: failed to load history — ${err.message}`);
    }
  }

  async exportSarif(): Promise<void> {
    if (!this.currentJob || this.currentJob.status !== 'COMPLETE') {
      void vscode.window.showWarningMessage('Athena: no completed scan results to export.');
      return;
    }
    const format = await vscode.window.showQuickPick(
      ['sarif', 'json', 'csv'].map((f) => ({ label: f.toUpperCase(), description: f })),
      { title: 'Athena: export format' }
    );
    if (!format) return;
    try {
      const content = await this.api.exportScan(Number(this.currentJob.id), format.label.toLowerCase() as any);
      const uri = await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(`${this.currentJob.targets.join('_')}_athena.${format.label.toLowerCase()}`),
        saveLabel: 'Export',
        filters: { [format.label]: [`*.${format.label.toLowerCase()}`] },
      });
      if (uri) {
        const fs = require('fs');
        fs.writeFileSync(uri.fsPath, content);
        void vscode.window.showInformationMessage(`Athena: exported to ${uri.fsPath}`);
      }
    } catch (err: any) {
      void vscode.window.showErrorMessage(`Athena: export failed — ${err.message}`);
    }
  }

  pushFindingsToProblems(results: any): void {
    if (!this.problemPanelEnabled) return;
    this.diagnosticCollection.clear();

    const findings: Finding[] = Array.isArray(results.findings) ? results.findings : [];
    const byFile = new Map<string, vscode.Diagnostic[]>();

    for (const f of findings) {
      const levelMap: Record<string, vscode.DiagnosticSeverity> = {
        CRITICAL: vscode.DiagnosticSeverity.Error,
        HIGH: vscode.DiagnosticSeverity.Error,
        MEDIUM: vscode.DiagnosticSeverity.Warning,
        LOW: vscode.DiagnosticSeverity.Information,
        INFO: vscode.DiagnosticSeverity.Information,
      };
      const severity = levelMap[f.severity?.toUpperCase()] || vscode.DiagnosticSeverity.Information;
      const message = `[Athena ${f.severity}] ${f.type}: ${f.description}`;
      const uri = vscode.Uri.parse(f.url.startsWith('http') ? f.url : `https://${f.url}`);
      const range = new vscode.Range(0, 0, 0, 0);
      const diag = new vscode.Diagnostic(range, message, severity);
      diag.source = 'athena';
      diag.code = f.type;
      diag.tags = [vscode.DiagnosticTag.Unnecessary];
      diag.relatedInformation = [
        new vscode.DiagnosticRelatedInformation(
          new vscode.Location(uri, new vscode.Range(0, 0, 0, 0)),
          `Evidence: ${JSON.stringify(f.evidence || {})}\nVerification: ${f.verification?.status || 'n/a'}\nConfidence: ${f.confidence || 'n/a'}`
        ),
      ];
      const key = uri.toString();
      if (!byFile.has(key)) byFile.set(key, []);
      byFile.get(key)!.push(diag);
    }

    for (const [key, diags] of byFile) {
      this.diagnosticCollection.set(vscode.Uri.parse(key), diags);
    }
  }

  clearProblems(): void {
    this.diagnosticCollection.clear();
  }

  toggleAutoScan(): void {
    this.autoScanEnabled = !this.autoScanEnabled;
    const cfg = vscode.workspace.getConfiguration('athena');
    void cfg.update('autoScan', this.autoScanEnabled, true);
    void vscode.window.showInformationMessage(
      `Athena: auto-scan on file save ${this.autoScanEnabled ? 'enabled' : 'disabled'}.`
    );
  }

  isAutoScanEnabled(): boolean {
    return this.autoScanEnabled;
  }

  dispose(): void {
    this.stopProgressStream();
    this.diagnosticCollection.dispose();
    this.statusBarItem.dispose();
  }
}
