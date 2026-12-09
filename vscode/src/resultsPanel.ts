import * as vscode from 'vscode';
import { Finding } from './api';

const SEVERITY_CLASS: Record<string, string> = {
  CRITICAL: 'sev-critical',
  HIGH: 'sev-high',
  MEDIUM: 'sev-medium',
  LOW: 'sev-low',
  INFO: 'sev-info',
};

export class ResultsPanel {
  private static currentPanel: ResultsPanel | undefined;
  private readonly panel: vscode.WebviewPanel;
  private readonly extensionUri: vscode.Uri;
  private disposables: vscode.Disposable[] = [];

  private constructor(
    extensionUri: vscode.Uri,
    target: string,
    findings: Finding[],
    status: string,
    onDispose: () => void
  ) {
    this.extensionUri = extensionUri;
    this.panel = vscode.window.createWebviewPanel(
      'athenaResults',
      `Athena — ${target}`,
      vscode.ViewColumn.Two,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [extensionUri],
      }
    );

    this.panel.webview.html = this.getHtml(target, findings, status);
    this.panel.onDidDispose(() => {
      this.dispose();
      onDispose();
    }, null, this.disposables);
  }

  static show(
    extensionUri: vscode.Uri,
    target: string,
    findings: Finding[],
    status: string,
    onDispose?: () => void
  ): ResultsPanel {
    if (ResultsPanel.currentPanel) {
      ResultsPanel.currentPanel.panel.reveal(vscode.ViewColumn.Two);
      ResultsPanel.currentPanel.update(target, findings, status);
      return ResultsPanel.currentPanel;
    }
    const panel = new ResultsPanel(extensionUri, target, findings, status, onDispose ?? (() => {}));
    ResultsPanel.currentPanel = panel;
    return panel;
  }

  static get current(): ResultsPanel | undefined {
    return ResultsPanel.currentPanel;
  }

  update(target: string, findings: Finding[], status: string): void {
    this.panel.title = `Athena — ${target}`;
    this.panel.webview.html = this.getHtml(target, findings, status);
  }

  dispose(): void {
    ResultsPanel.currentPanel = undefined;
    this.panel.dispose();
    this.disposables.forEach((d) => d.dispose());
  }

  private getHtml(target: string, findings: Finding[], status: string): string {
    const esc = (s: string) =>
      String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] ?? c));

    const sev = (s: string | undefined) => esc(s || 'info');
    const rows = findings.map((f) => {
      const severity = sev(f.severity);
      const sevClass = SEVERITY_CLASS[f.severity?.toUpperCase()] || 'sev-info';
      const verified = f.verified ? '<span class="badge verified">verified</span>' : '<span class="badge unverified">unverified</span>';
      const conf = f.confidence ? `<span class="meta">confidence: ${esc(f.confidence)}</span>` : '';
      const proof = f.proof_kind ? `<span class="meta">proof: ${esc(f.proof_kind)}</span>` : '';
      return `<tr>
        <td><span class="badge ${sevClass}">${severity}</span></td>
        <td>${esc(f.type)} ${verified}</td>
        <td>${esc(f.url)}</td>
        <td>${esc(f.description)} ${conf} ${proof}</td>
      </tr>`;
    }).join('');

    return `<!DOCTYPE html><html><head><meta charset="UTF-8"><style>
      body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;padding:16px;background:#0b0c10;color:#c5c6c7;}
      h1{font-size:18px;color:#66fcf1;margin:0 0 12px;}
      table{width:100%;border-collapse:collapse;background:#1f2833;border:1px solid #45a29e;border-radius:6px;overflow:hidden;}
      th,td{padding:8px 10px;text-align:left;border-bottom:1px solid #2b2e38;font-size:12px;}
      th{background:#2b2e38;color:#45a29e;}
      tr:hover{background:#242e3a;}
      .badge{display:inline-block;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:bold; margin-right:4px;}
      .verified{background:#2ecc71;color:#0b0c10;}
      .unverified{background:#6c757d;color:#fff;}
      .sev-critical{background:#b51717;color:#fff;}
      .sev-high{background:#e67e22;color:#fff;}
      .sev-medium{background:#f1c40f;color:#0b0c10;}
      .sev-low{background:#2ecc71;color:#0b0c10;}
      .sev-info{background:#3498db;color:#fff;}
      .meta{font-size:10px;color:#888;}
      .header{margin:12px 0;font-size:12px;color:#888; display:flex; gap:16px; align-items:center;}
      .raw{margin-top:16px;background:#1f2833;border:1px solid #45a29e;border-radius:6px;padding:10px;font-size:11px;overflow:auto;max-height:400px;white-space:pre-wrap;}
      .empty{padding:24px;text-align:center;color:#888;}
    </style></head><body>
      <h1>Athena Scan Results — ${esc(target)}</h1>
      <div class="header">
        <span>Status: ${esc(status)}</span>
        <span>Findings: ${findings.length}</span>
      </div>
      ${findings.length === 0
        ? '<div class="empty">No findings returned.</div>'
        : `<table>
          <thead><tr><th>Severity</th><th>Type</th><th>Target</th><th>Description</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>`}
      <div class="raw">${esc(JSON.stringify({ target, status, findings }, null, 2))}</div>
    </body></html>`;
  }
}
