const vscode = require('vscode');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const { AthenaApi } = require('./api');

let apiProcess = null;
let apiUrl = 'http://127.0.0.1:5000';
let apiKey = '';
let lastResults = null;
let resultsPanel = null;

/** Resolve config values. */
function cfg(name) {
  return vscode.workspace.getConfiguration('athena').get(name);
}

/** Spawn `python athena.py --api` as a background process. */
function startApiServer() {
  const pythonPath = cfg('pythonPath') || 'python';
  let athenaPath = cfg('athenaPath') || '';
  if (!athenaPath) {
    const ws = vscode.workspace.workspaceFolders;
    if (ws && ws.length) {
      athenaPath = path.join(ws[0].uri.fsPath, 'athena.py');
    }
  }
  if (!athenaPath || !fs.existsSync(athenaPath)) {
    vscode.window.showErrorMessage('Athena: athena.py not found. Set athena.athenaPath in settings.');
    return;
  }

  if (apiProcess) {
    vscode.window.showInformationMessage('Athena API server already running.');
    return;
  }

  vscode.window.showInformationMessage(`Athena: starting API server (${athenaPath}) ...`);
  apiProcess = spawn(pythonPath, [athenaPath, '--api'], {
    detached: false,
    stdio: ['ignore', 'pipe', 'pipe']
  });

  apiProcess.stdout.on('data', (data) => {
    const line = data.toString().trim();
    if (line) console.log('[athena-api]', line);
  });
  apiProcess.stderr.on('data', (data) => {
    const line = data.toString().trim();
    if (line) console.error('[athena-api]', line);
  });
  apiProcess.on('exit', () => {
    apiProcess = null;
    vscode.window.showInformationMessage('Athena API server stopped.');
  });

  // Give it a moment then poll health.
  setTimeout(() => {
    checkHealth();
  }, 2000);
}

/** Poll /health until API answers. */
async function checkHealth() {
  const api = new AthenaApi(apiUrl, apiKey);
  for (let i = 0; i < 10; i++) {
    try {
      await api.health();
      vscode.window.showInformationMessage('Athena API server is online.');
      return true;
    } catch (e) {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  vscode.window.showWarningMessage('Athena API server did not respond. Check the terminal output.');
  return false;
}

/** Create / reuse a webview panel to show scan results. */
function showResults(title, html) {
  if (resultsPanel) {
    resultsPanel.webview.html = html;
    resultsPanel.reveal();
    return;
  }
  const panel = vscode.window.createWebviewPanel(
    'athenaResults',
    title,
    vscode.ViewColumn.Two,
    { enableScripts: true }
  );
  panel.webview.html = html;
  resultsPanel = panel;
  panel.onDidDispose(() => { resultsPanel = null; });
}

/** Build a simple HTML report view from JSON. */
function resultsHtml(data) {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const target = esc(data.target || 'unknown');
  const status = esc(data.status || 'complete');
  const findings = Array.isArray(data.findings) ? data.findings : [];
  const rows = findings.map((f) => {
    const sev = esc(f.severity || f.sev || 'info');
    const sevClass = sev.toLowerCase().includes('critical') ? 'sev-critical'
      : sev.toLowerCase().includes('high') ? 'sev-high'
      : sev.toLowerCase().includes('medium') ? 'sev-medium'
      : sev.toLowerCase().includes('low') ? 'sev-low' : 'sev-info';
    return `<tr>
      <td><span class="badge ${sevClass}">${esc(sev)}</span></td>
      <td>${esc(f.type || '')}</td>
      <td>${esc(f.url || f.target || '')}</td>
      <td>${esc(f.description || f.message || '')}</td>
    </tr>`;
  }).join('');

  return `<!DOCTYPE html><html><head><meta charset="UTF-8"><style>
    body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;padding:16px;background:#0b0c10;color:#c5c6c7;}
    h1{font-size:18px;color:#66fcf1;margin:0 0 12px;}
    table{width:100%;border-collapse:collapse;background:#1f2833;border:1px solid #45a29e;border-radius:6px;overflow:hidden;}
    th,td{padding:8px 10px;text-align:left;border-bottom:1px solid #2b2e38;font-size:12px;}
    th{background:#2b2e38;color:#45a29e;}
    tr:hover{background:#242e3a;}
    .badge{display:inline-block;padding:2px 6px;border-radius:3px;font-size:10px;font-weight:bold;}
    .sev-critical{background:#b51717;color:#fff;}
    .sev-high{background:#e67e22;color:#fff;}
    .sev-medium{background:#f1c40f;color:#0b0c10;}
    .sev-low{background:#2ecc71;color:#0b0c10;}
    .sev-info{background:#3498db;color:#fff;}
    .meta{margin:12px 0;font-size:12px;color:#888;}
    .raw{margin-top:16px;background:#1f2833;border:1px solid #45a29e;border-radius:6px;padding:10px;font-size:11px;overflow:auto;max-height:400px;white-space:pre-wrap;}
  </style></head><body>
    <h1>Athena Scan Results — ${target}</h1>
    <div class="meta">Status: ${status} &nbsp;|&nbsp; Findings: ${findings.length}</div>
    <table>
      <thead><tr><th>Severity</th><th>Type</th><th>Target</th><th>Description</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4">No findings returned.</td></tr>'}</tbody>
    </table>
    <div class="raw">${esc(JSON.stringify(data, null, 2))}</div>
  </body></html>`;
}

async function runScan(target, mode, output) {
  if (!target) {
    vscode.window.showErrorMessage('Athena: no target provided.');
    return;
  }
  const api = new AthenaApi(apiUrl, apiKey);
  try {
    // Ensure API is online before scanning.
    try { await api.health(); } catch (e) {
      const start = await vscode.window.showWarningMessage(
        'Athena API is not running. Start it now?', { modal: true }, 'Start API'
      );
      if (start === 'Start API') { startApiServer(); return; }
      return;
    }

    vscode.window.showInformationMessage(`Athena: scanning ${target} (${mode})...`);
    const res = await api.scan(target, mode, output);
    if (res.job_id) {
      vscode.window.showInformationMessage(`Athena: scan queued (${res.job_id}). Polling...`);
      await pollAndShow(res.job_id, api);
    } else {
      vscode.window.showErrorMessage(`Athena: start failed — ${JSON.stringify(res)}`);
    }
  } catch (e) {
    vscode.window.showErrorMessage(`Athena scan error: ${e.message}`);
  }
}

async function pollAndShow(jobId, api) {
  for (let i = 0; i < 120; i++) { // up to ~6 minutes
    await new Promise((r) => setTimeout(r, 3000));
    const st = await api.status(jobId);
    if (st.status === 'COMPLETE') {
      lastResults = st;
      showResults(`Athena — ${st.target || 'target'}`, resultsHtml(st));
      vscode.window.showInformationMessage('Athena: scan complete. Results shown in panel.');
      return;
    }
    if (st.status === 'FAILED') {
      vscode.window.showErrorMessage(`Athena: scan failed — ${st.error || 'unknown'}`);
      return;
    }
    // still running
  }
  vscode.window.showWarningMessage('Athena: scan still running after timeout. Check /scan/status manually.');
}

async function scanSelection() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showWarningMessage('Athena: no active editor.');
    return;
  }
  const sel = editor.selection;
  const text = editor.document.getText(sel).trim();
  if (!text) {
    vscode.window.showWarningMessage('Athena: select a target (URL/IP/hostname) first.');
    return;
  }
  const mode = cfg('mode');
  const output = cfg('output');
  runScan(text, mode, output);
}

async function scanInput() {
  const target = await vscode.window.showInputBox({
    placeHolder: 'https://example.com or 192.168.1.1 or example.com',
    prompt: 'Enter the target to scan with Athena',
    value: ''
  });
  if (!target) return;
  const mode = cfg('mode');
  const output = cfg('output');
  runScan(target, mode, output);
}

async function openResults() {
  if (!lastResults) {
    vscode.window.showWarningMessage('Athena: no scan results yet. Run a scan first.');
    return;
  }
  showResults(`Athena — ${lastResults.target || 'target'}`, resultsHtml(lastResults));
}

function activate(context) {
  apiUrl = cfg('apiUrl');
  apiKey = cfg('apiKey');

  context.subscriptions.push(
    vscode.commands.registerCommand('athena.startApiServer', startApiServer),
    vscode.commands.registerCommand('athena.scanSelection', scanSelection),
    vscode.commands.registerCommand('athena.scanInput', scanInput),
    vscode.commands.registerCommand('athena.openResults', openResults)
  );

  // Re-read config when it changes.
  vscode.workspace.onDidChangeConfiguration((e) => {
    if (e.affectsConfiguration('athena.apiUrl')) apiUrl = cfg('apiUrl');
    if (e.affectsConfiguration('athena.apiKey')) apiKey = cfg('apiKey');
    if (e.affectsConfiguration('athena.mode')) {} // read at scan time
    if (e.affectsConfiguration('athena.output')) {} // read at scan time
  });

  vscode.window.showInformationMessage('Athena Pentest Agent activated. Run "Athena: Start API Server" first.');
}

function deactivate() {
  if (apiProcess) {
    try { apiProcess.kill(); } catch (e) {}
    apiProcess = null;
  }
}

module.exports = { activate, deactivate };
