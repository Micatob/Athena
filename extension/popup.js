const BASE = 'http://127.0.0.1:5000';
const API_KEY = localStorage.getItem('ATHENA_API_KEY') || '';

const $ = id => document.getElementById(id);
const status = $('status');
const apiStatus = $('api-status');
const scanBtn = $('scanBtn');
const exportBtn = $('exportBtn');
const results = $('results');
const resTitle = $('resTitle');
const resBody = $('resBody');

let jobId = null;
let pollTimer = null;

function log(msg, cls = '') {
  const div = document.createElement('div');
  div.textContent = msg;
  if (cls) div.className = cls;
  status.appendChild(div);
  status.scrollTop = status.scrollHeight;
}

function badge(ok, text) {
  return `<span class="badge ${ok ? 'ok' : 'err'}">${text}</span>`;
}

async function checkApi() {
  try {
    const r = await fetch(`${BASE}/health`, { signal: AbortSignal.timeout(3000) });
    const j = await r.json();
    apiStatus.innerHTML = badge(true, 'API online') + ` ${j.safe_mode ? 'safe-mode' : ''}`;
    apiStatus.style.color = '#2d6a4f';
    return true;
  } catch (e) {
    apiStatus.innerHTML = badge(false, 'API offline');
    apiStatus.style.color = '#b51717';
    log('Athena API not reachable at ' + BASE + '. Run: python athena.py --api', 'err');
    return false;
  }
}

function startPoll(id) {
  jobId = id;
  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning...';
  exportBtn.disabled = true;
  results.style.display = 'none';
  pollTimer = setInterval(poll, 3000);
  poll();
}

async function poll() {
  try {
    const r = await fetch(`${BASE}/scan/status/${jobId}`, {
      headers: { 'X-API-KEY': API_KEY }
    });
    if (r.status === 401) { log('Invalid API key. Set it in extension storage.', 'err'); stop(); return; }
    const j = await r.json();
    log(`status: ${j.status}`);
    if (j.status === 'COMPLETE' || j.status === 'FAILED') {
      stop();
      scanBtn.disabled = false;
      scanBtn.textContent = 'Start Scan';
      exportBtn.disabled = false;
      if (j.status === 'COMPLETE') {
        resTitle.textContent = `Results for ${j.target || 'target'}`;
        resBody.textContent = JSON.stringify(j, null, 2);
        results.style.display = 'block';
        log('Scan complete.', 'ok');
      } else {
        log('Scan failed: ' + (j.error || 'unknown'), 'err');
      }
    }
  } catch (e) {
    log('poll error: ' + e.message, 'err');
  }
}

function stop() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
  jobId = null;
}

async function runScan() {
  const target = $('target').value.trim();
  if (!target) { log('Enter a target.', 'err'); return; }
  const ok = await checkApi();
  if (!ok) return;

  status.innerHTML = '';
  const mode = $('mode').value;
  const output = $('output').value;

  try {
    const r = await fetch(`${BASE}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-KEY': API_KEY },
      body: JSON.stringify({ target, mode, output })
    });
    if (r.status === 401) { log('Invalid API key.', 'err'); return; }
    const j = await r.json();
    if (j.job_id) {
      log(`scan queued: ${j.job_id}`);
      startPoll(j.job_id);
    } else {
      log('start failed: ' + JSON.stringify(j), 'err');
    }
  } catch (e) {
    log('scan error: ' + e.message, 'err');
  }
}

async function exportResults() {
  if (!jobId) return;
  const fmt = $('output').value;
  try {
    const r = await fetch(`${BASE}/scans/${jobId}/export?format=${fmt}`, {
      headers: { 'X-API-KEY': API_KEY }
    });
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `athena_${jobId}.${fmt === 'sarif' ? 'sarif' : fmt}`;
    a.click();
    URL.revokeObjectURL(url);
    log(`exported ${fmt.toUpperCase()}`, 'ok');
  } catch (e) {
    log('export error: ' + e.message, 'err');
  }
}

scanBtn.addEventListener('click', runScan);
exportBtn.addEventListener('click', exportResults);

checkApi();
