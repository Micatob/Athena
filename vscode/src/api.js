class AthenaApi {
  constructor(apiUrl, apiKey) {
    this.apiUrl = apiUrl.replace(/\/$/, '');
    this.apiKey = apiKey || '';
  }

  headers() {
    const h = { 'Content-Type': 'application/json' };
    if (this.apiKey) h['X-API-KEY'] = this.apiKey;
    return h;
  }

  async health() {
    const r = await fetch(`${this.apiUrl}/health`, { headers: this.headers() });
    return r.json();
  }

  async scan(target, mode, output) {
    const r = await fetch(`${this.apiUrl}/scan`, {
      method: 'POST',
      headers: this.headers(),
      body: JSON.stringify({ target, mode, output })
    });
    return r.json();
  }

  async status(jobId) {
    const r = await fetch(`${this.apiUrl}/scan/status/${jobId}`, {
      headers: this.headers()
    });
    return r.json();
  }

  async export(jobId, format) {
    const r = await fetch(`${this.apiUrl}/scans/${jobId}/export?format=${format}`, {
      headers: this.headers()
    });
    return r;
  }
}

module.exports = { AthenaApi };
