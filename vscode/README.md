# Athena Pentest Agent — VS Code Extension

Run Athena Security Suite scans **inside VS Code**. Highlight a target in your code, right-click → **Athena: Scan Selected Target**, and see the results in a panel beside your editor.

## What it does

Athena runs as a local API server (`python athena.py --api`). This VS Code extension is the frontend: it queues scans, polls progress, and renders findings (severity, type, target, description) in a webview panel next to your code.

No target data leaves your machine — everything talks to `http://127.0.0.1:5000` on localhost.

## Prerequisites

- Athena repo at `C:\Users\Hermes\Desktop\athena` (or wherever `athena.py` lives)
- Python 3.10+ with `pip install -r requirements.txt`
- Node.js (to package/run the extension)
- A `.env` in the Athena repo with `REQUIRE_API_KEY=true` and `ATHENA_API_KEY=<your key>` (see `.env.example`)

## Install

1. Open the Athena repo in VS Code: `code C:\Users\Hermes\Desktop\athena`
2. Install extension dependencies (if you plan to package/publish):

   ```powershell
   cd vscode
   npm install
   ```

3. Start the Athena API server (from VS Code or a terminal):

   ```powershell
   python athena.py --api
   ```

   Or run **Athena: Start API Server** from the Command Palette (`Ctrl+Shift+P`) inside VS Code.

4. Set your API key in VS Code settings (`File → Preferences → Settings`, search "Athena"):
   - `athena.apiUrl` → `http://127.0.0.1:5000`
   - `athena.apiKey` → your `ATHENA_API_KEY` value
   - `athena.pythonPath` → `python`
   - `athena.athenaPath` → full path to `athena.py` (auto-detected as workspace root if empty)

## Usage

### From the editor (recommended)
1. Highlight a URL, IP, hostname, or CIDR in any file.
2. Right-click → **Athena: Scan Selected Target**.
3. Results open in a side panel.

### From the Command Palette
- `Ctrl+Shift+P` → **Athena: Scan Target (enter URL/IP)**
- `Ctrl+Shift+P` → **Athena: Start API Server**
- `Ctrl+Shift+P` → **Athena: Open Last Results**

### Scan modes
`full`, `discovery`, `vuln`, `bruteforce`, `recon`, `all` — set default in `athena.mode` setting.

### Output formats
`json` (default), `html`, `csv`, `sarif`, `all` — set in `athena.output`. SARIF feeds the VS Code Problems panel if you integrate further.

## Safety

Only scan targets you own or are authorized to test. Athena has safe-mode and fail-closed scope gates, but you are responsible for what you point it at.

## Files

- `package.json` — extension manifest + commands + settings
- `src/extension.js` — main extension, commands, polling, webview
- `src/api.js` — Athena REST API client

## Packaging (optional)

```powershell
cd vscode
npm install -g @vscode/vsce
vsce package
```

This produces `athena-pentest-1.0.0.vsix` — install it in any VS Code with `Extensions → ... → Install from VSIX`.
