import * as vscode from 'vscode';

export interface ScanJob {
  id: string;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETE' | 'FAILED';
  targets: string[];
  mode: string;
  started_at: string;
  finished_at?: string | null;
  error?: string | null;
  results?: any;
  target_count?: number;
}

export interface ScanHistory {
  id: number;
  target: string;
  mode: string;
  status: string;
  summary: any;
  findings_count: number;
  created_at: string;
  report_path?: string | null;
}

export interface ScanDetail extends ScanHistory {
  severity_counts: Record<string, number>;
}

export interface Finding {
  id?: number;
  type: string;
  severity: string;
  url: string;
  description: string;
  verified: boolean;
  verification?: { status: string };
  confidence?: string;
  evidence?: any;
  source?: string;
  proof_kind?: string;
  verification_recipe?: string;
  verification_by?: string;
}

export interface SarifResult {
  ruleId: string;
  ruleName: string;
  level: 'error' | 'warning' | 'note';
  message: string;
  uri: string;
  line?: number;
  column?: number;
  verification?: { status: string; confidence?: string };
  evidence?: any;
  proof_kind?: string;
}

export interface HealthResponse {
  status: string;
  version: string;
  safe_mode: boolean;
  active_scans: number;
  timestamp: string;
}

export class AthenaApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = 'AthenaApiError';
  }
}

export class AthenaApi {
  private baseUrl: string;
  private apiKey: string;

  constructor(apiUrl: string, apiKey: string = '') {
    this.baseUrl = apiUrl.replace(/\/$/, '');
    this.apiKey = apiKey;
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    if (this.apiKey) {
      h['X-API-KEY'] = this.apiKey;
    }
    return { ...h, ...(extra || {}) };
  }

  private async request(path: string, init: RequestInit = {}): Promise<any> {
    const url = `${this.baseUrl}${path}`;
    const res = await fetch(url, {
      ...init,
      headers: this.headers(init.headers as Record<string, string>),
    });
    const contentType = res.headers.get('content-type') || '';
    if (!res.ok) {
      let detail = '';
      try {
        if (contentType.includes('application/json')) {
          const body = (await res.json()) as Record<string, unknown>;
          detail = (body.detail as string) || (body.error as string) || JSON.stringify(body);
        } else {
          detail = await res.text();
        }
      } catch {
        detail = `HTTP ${res.status}`;
      }
      throw new AthenaApiError(res.status, detail);
    }
    if (contentType.includes('application/json')) {
      return res.json();
    }
    if (contentType.includes('text/csv') || contentType.includes('application/sarif')) {
      return res.text();
    }
    return res.text();
  }

  async health(): Promise<HealthResponse> {
    return this.request('/health');
  }

  async isOnline(): Promise<boolean> {
    try {
      await this.health();
      return true;
    } catch {
      return false;
    }
  }

  async scan(target: string | string[], mode: string = 'full'): Promise<{ job_id: string; status: string; message: string }> {
    const body = { target: Array.isArray(target) ? target : [target], mode };
    return this.request('/scan', { method: 'POST', body: JSON.stringify(body) });
  }

  async scanUrl(url: string): Promise<{ url: string; findings: Finding[]; count: number }> {
    return this.request('/scan/url', {
      method: 'POST',
      body: JSON.stringify({ url }),
    });
  }

  async scanUrlSarif(url: string): Promise<string> {
    return this.request('/scan/url?sarif=1', {
      method: 'POST',
      body: JSON.stringify({ url }),
    });
  }

  async status(jobId: string): Promise<ScanJob> {
    return this.request(`/scan/status/${jobId}`);
  }

  async jobs(): Promise<{ jobs: ScanJob[]; total: number }> {
    return this.request('/jobs');
  }

  async scans(limit: number = 20): Promise<{ scans: ScanHistory[]; total: number }> {
    return this.request(`/scans?limit=${limit}`);
  }

  async scanDetail(scanId: number): Promise<ScanDetail> {
    return this.request(`/scans/${scanId}`);
  }

  async exportScan(scanId: number, format: 'json' | 'csv' | 'sarif' = 'json'): Promise<string> {
    return this.request(`/scans/${scanId}/export?format=${format}`);
  }

  async engagements(): Promise<{ engagements: any[]; total: number }> {
    return this.request('/engagements');
  }

  async sessions(): Promise<{ sessions: any[]; total: number }> {
    return this.request('/sessions');
  }

  async findings(engagementId?: string): Promise<{ findings: Finding[]; total: number }> {
    const qs = engagementId ? `?engagement_id=${encodeURIComponent(engagementId)}` : '';
    return this.request(`/findings${qs}`);
  }

  async attackPath(): Promise<any> {
    return this.request('/attack-path');
  }

  getConfig(): { apiUrl: string; apiKey: string } {
    return { apiUrl: this.baseUrl, apiKey: this.apiKey };
  }

  updateConfig(apiUrl: string, apiKey: string): void {
    this.baseUrl = apiUrl.replace(/\/$/, '');
    this.apiKey = apiKey;
  }

  getHeaders(): Record<string, string> {
    return this.headers();
  }

  getBaseUrl(): string {
    return this.baseUrl;
  }
}
