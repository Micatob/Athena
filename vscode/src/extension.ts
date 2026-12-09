import * as vscode from 'vscode';
import { AthenaApi } from './api';
import { AthenaAgent } from './agent';
import { ScanHistoryTreeProvider } from './scanTree';
import { SarifProblemPanel } from './sarif';
import { ResultsPanel } from './resultsPanel';

export function activate(context: vscode.ExtensionContext): void {
  const cfg = vscode.workspace.getConfiguration('athena');
  const apiUrl = cfg.get<string>('apiUrl', 'http://127.0.0.1:5000');
  const apiKey = cfg.get<string>('apiKey', '');
  const problemPanel = cfg.get<boolean>('problemPanel', true);
  const autoScan = cfg.get<boolean>('autoScan', false);

  const api = new AthenaApi(apiUrl, apiKey);
  const agent = new AthenaAgent(api);
  const sarifPanel = new SarifProblemPanel();
  const scanTree = new ScanHistoryTreeProvider(api);

  // Register tree view
  const treeView = vscode.window.createTreeView('athenaScanHistory', {
    treeDataProvider: scanTree,
  });
  context.subscriptions.push(treeView);

  // Config change listener
  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('athena.apiUrl')) {
        api.updateConfig(cfg.get<string>('apiUrl', 'http://127.0.0.1:5000'), apiKey);
      }
      if (e.affectsConfiguration('athena.apiKey')) {
        api.updateConfig(apiUrl, cfg.get<string>('apiKey', ''));
      }
      if (e.affectsConfiguration('athena.problemPanel')) {
        // handled at push time
      }
      if (e.affectsConfiguration('athena.autoScan')) {
        // handled at toggle time
      }
    })
  );

  // Auto-scan on file save (when enabled)
  if (autoScan) {
    context.subscriptions.push(
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (!agent.isAutoScanEnabled()) return;
        const targets = agent.discoverWorkspaceTargets();
        if (targets.length > 0) {
          const latest = targets[0];
          void agent.scanTarget(latest.target, latest.mode);
        }
      })
    );
  }

  // --- Commands ---

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.startApiServer', async () => {
      await agent.startApiServer();
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.scanTarget', async () => {
      const target = await vscode.window.showInputBox({
        placeHolder: 'https://example.com or 192.168.1.1 or example.com',
        prompt: 'Enter the target to scan with Athena',
        value: '',
      });
      if (!target) return;
      await agent.scanTarget(target);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.scanSelection', async () => {
      await agent.scanSelection();
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.scanUrlSarif', async () => {
      const url = await vscode.window.showInputBox({
        placeHolder: 'https://example.com/page?id=1',
        prompt: 'Enter a single URL to probe and push as SARIF',
        value: '',
      });
      if (!url) return;
      try {
        const sarif = await agent.scanUrlSarif(url);
        const results = sarif.runs?.[0]?.results || [];
        const mapped: { ruleId: string; ruleName: string; level: 'error' | 'warning' | 'note'; message: string; uri: string; verification?: { status: string; confidence?: string }; evidence?: any; proof_kind?: string }[] = results.map((r: any) => ({
          ruleId: r.ruleId,
          ruleName: r.ruleName,
          level: r.level,
          message: typeof r.message === 'object' ? r.message.text : String(r.message),
          uri: r.locations?.[0]?.physicalLocation?.artifactLocation?.uri || url,
          verification: r.properties?.athenaVerification ? { status: r.properties.athenaVerification, confidence: r.properties.confidence } : undefined,
          evidence: r.properties?.evidence,
          proof_kind: r.properties?.proof_kind,
        }));
        ResultsPanel.show(context.extensionUri, url, mapped.map((m) => ({
          type: m.ruleName,
          severity: m.level === 'error' ? 'CRITICAL' : m.level === 'warning' ? 'HIGH' : 'MEDIUM',
          url: m.uri,
          description: m.message,
          verified: m.verification?.status === 'confirmed',
          confidence: m.verification?.confidence,
          evidence: m.evidence,
          proof_kind: m.proof_kind,
        })), 'complete');
        sarifPanel.push(mapped);
        void vscode.window.showInformationMessage(`Athena: ${mapped.length} finding(s) pushed to Problems panel as SARIF.`);
      } catch (err: any) {
        void vscode.window.showErrorMessage(`Athena: URL SARIF scan failed — ${err.message}`);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.scanWorkspace', async () => {
      await agent.scanWorkspace();
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.stopScan', async () => {
      await agent.stopScan();
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.openResults', async () => {
      const job = agent.getCurrentJob();
      if (!job || job.status !== 'COMPLETE') {
        void vscode.window.showWarningMessage('Athena: no completed scan results yet. Run a scan first.');
        return;
      }
      const findings = Array.isArray(job.results?.findings) ? job.results.findings : [];
      ResultsPanel.show(context.extensionUri, job.targets.join(', '), findings, job.status || 'complete');
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.openScanHistory', async () => {
      await agent.openScanHistory();
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.exportSarif', async () => {
      await agent.exportSarif();
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.toggleAutoScan', async () => {
      agent.toggleAutoScan();
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.openScanDetail', async (scan: any) => {
      try {
        const detail = await api.scanDetail(scan.id);
        const findings = Array.isArray(detail.summary?.findings) ? detail.summary.findings : [];
        ResultsPanel.show(context.extensionUri, detail.target, findings, detail.status || 'complete');
        if (problemPanel) {
          const sarifResults = convertFindingsToSarifResults(findings);
          sarifPanel.push(sarifResults);
        }
      } catch (err: any) {
        void vscode.window.showErrorMessage(`Athena: failed to open scan detail — ${err.message}`);
      }
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.viewResults', async (job: any) => {
      const findings = Array.isArray(job.results?.findings) ? job.results.findings : [];
      ResultsPanel.show(context.extensionUri, job.targets.join(', '), findings, job.status || 'complete');
      if (problemPanel) {
        const sarifResults = convertFindingsToSarifResults(findings);
        sarifPanel.push(sarifResults);
      }
    })
  );

  // Wire status change to tree view refresh
  agent.setOnStatusChange((status) => {
    if (status === 'idle' && agent.getCurrentJob()?.status === 'COMPLETE') {
      scanTree.refresh();
    }
  });

  // Initial API online check
  (async () => {
    const online = await api.isOnline();
    await vscode.commands.executeCommand('setContext', 'athena:apiOnline', online);
    if (online) {
      agent.setStatus('idle');
      agent.updateStatusBar();
    }
  })();

  // Status bar item from agent
  context.subscriptions.push(agent as any); // agent has no dispose yet; handle below

  context.subscriptions.push({
    dispose: () => {
      agent.dispose();
      sarifPanel.dispose();
    },
  });

  void vscode.window.showInformationMessage(
    'Athena Pentest Agent activated. Run "Athena: Start API Server" first.'
  );
}

function convertFindingsToSarifResults(findings: any[]): { ruleId: string; ruleName: string; level: 'error' | 'warning' | 'note'; message: string; uri: string; verification?: { status: string; confidence?: string }; evidence?: any; proof_kind?: string }[] {
  const sevLevel: Record<string, 'error' | 'warning' | 'note'> = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note',
    INFO: 'note',
  };
  return findings.map((f) => ({
    ruleId: `athena/${slugify(f.type)}`,
    ruleName: f.type,
    level: sevLevel[f.severity?.toUpperCase()] || 'note',
    message: `${f.type}: ${f.description}`,
    uri: f.url,
    verification: { status: f.verification?.status || 'inconclusive', confidence: f.confidence },
    evidence: f.evidence,
    proof_kind: f.proof_kind,
  }));
}

function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'unknown';
}

export function deactivate(): void {
  // No-op; cleanup handled in activate's dispose registration.
}
