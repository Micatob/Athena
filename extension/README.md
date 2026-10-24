# Athena Browser Extension

A Chrome/Edge/Firefox extension that drives the Athena Security Suite API from your browser.

## What it is

A thin frontend for `python athena.py --api`. It does **not** bundle Athena or Python — it talks to a locally running Athena API server over HTTP (`http://127.0.0.1:5000`). No target data leaves your machine.

Total size: a few KB (well under 50 MB).

## Prerequisites

1. Athena cloned at `C:\Users\Hermes\Desktop\athena` (or wherever)
2. Python 3.10+ with `pip install -r requirements.txt`
3. A `.env` with `REQUIRE_API_KEY=true` and `ATHENA_API_KEY=<your key>` (see `.env.example`)

## Start the API server

```powershell
python athena.py --api
# or
python athena.py -m 4
```

The server binds to `http://127.0.0.1:5000` by default.

## Load the extension

### Chrome / Edge / Brave

1. Open `chrome://extensions` (or `edge://extensions`)
2. Enable **Developer mode** (toggle top-right)
3. Click **Load unpacked**
4. Select the `extension/` folder inside the Athena repo

### Firefox

1. Open `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on**
3. Select `extension/manifest.json`

## Set your API key

Open the extension popup, then set the key in storage (or edit `popup.js` `API_KEY` default). With `REQUIRE_API_KEY=true`, every request needs the `X-API-KEY` header.

## Usage

1. Click the Athena icon in your toolbar
2. Enter a target (URL, IP, hostname, CIDR)
3. Pick scan mode and output format
4. Click **Start Scan** — it polls `/scan/status/<id>` until complete
5. Click **Export Results** to download JSON/CSV/SARIF

## API endpoints used

| Endpoint | Purpose |
|---|---|
| `GET /health` | Is Athena online? |
| `POST /scan` | Queue a scan (returns `job_id`) |
| `GET /scan/status/<id>` | Poll job status |
| `GET /scans/<id>/export?format=` | Download results |

## Files

- `manifest.json` — extension manifest (MV3)
- `popup.html` — extension UI
- `popup.js` — API calls + polling
- `icons/` — place 16/48/128 png icons here (optional; manifest references them)

## Size

Extension assets: < 50 KB. Athena itself (Python + deps) runs separately and is not bundled here.
