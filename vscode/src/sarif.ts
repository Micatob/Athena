import * as vscode from 'vscode';
import { Finding, SarifResult } from './api';

const SEVERITY_SARIF_LEVEL: Record<string, 'error' | 'warning' | 'note'> = {
  CRITICAL: 'error',
  HIGH: 'error',
  MEDIUM: 'warning',
  LOW: 'note',
  INFO: 'note',
};

const SARIF_LEVEL_SEVERITY: Record<string, string> = {
  error: 'CRITICAL',
  warning: 'MEDIUM',
  note: 'INFO',
};

export class SarifConverter {
  static findingsToSarifResults(findings: Finding[]): SarifResult[] {
    return findings.map((f) => ({
      ruleId: `athena/${this.slugify(f.type)}`,
      ruleName: f.type,
      level: SEVERITY_SARIF_LEVEL[f.severity?.toUpperCase()] || 'note',
      message: `${f.type}: ${f.description}`,
      uri: f.url,
      verification: {
        status: f.verification?.status || 'inconclusive',
        confidence: f.confidence,
      },
      evidence: f.evidence,
      proof_kind: f.proof_kind,
    }));
  }

  static resultsToSarif(results: SarifResult[], target: string): any {
    const runs = [
      {
        tool: {
          driver: {
            name: 'Athena Security Suite',
            version: '2.2.0',
            informationUri: 'https://github.com/Micatob/Athena',
            rules: results.map((r) => ({
              id: r.ruleId,
              name: r.ruleName,
              shortDescription: { text: r.message },
              fullDescription: { text: `${r.ruleName} — ${r.message}` },
              defaultConfiguration: { level: r.level },
              properties: {
                verification: r.verification,
                proof_kind: r.proof_kind,
                severity: SARIF_LEVEL_SEVERITY[r.level] || 'INFO',
              },
            })),
          },
        },
        results: results.map((r) => ({
          ruleId: r.ruleId,
          ruleIndex: results.findIndex((x) => x.ruleId === r.ruleId),
          level: r.level,
          message: { text: r.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: r.uri },
                ...(r.line !== undefined && {
                  region: { startLine: r.line, startColumn: r.column || 1 },
                }),
              },
            },
          ],
          properties: {
            verification: r.verification,
            evidence: r.evidence,
            proof_kind: r.proof_kind,
            target,
          },
        })),
      },
    ];
    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0-rtm.4',
      version: '2.1.0',
      runs,
    };
  }

  static sarifToProblems(results: SarifResult[]): vscode.Diagnostic[] {
    const diagnostics: vscode.Diagnostic[] = [];
    for (const r of results) {
      const severityMap: Record<string, vscode.DiagnosticSeverity> = {
        error: vscode.DiagnosticSeverity.Error,
        warning: vscode.DiagnosticSeverity.Warning,
        note: vscode.DiagnosticSeverity.Information,
      };
      const uri = vscode.Uri.parse(r.uri.startsWith('http') ? r.uri : `https://${r.uri}`);
      const range = new vscode.Range(0, 0, 0, 0);
      const diag = new vscode.Diagnostic(
        range,
        `[${r.level.toUpperCase()}] ${r.message}`,
        severityMap[r.level] || vscode.DiagnosticSeverity.Information
      );
      diag.source = 'athena';
      diag.code = r.ruleId;
      diag.tags = [vscode.DiagnosticTag.Unnecessary];
      diagnostics.push(diag);
    }
    return diagnostics;
  }

  private static slugify(text: string): string {
    return text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      || 'unknown';
  }
}

export class SarifProblemPanel {
  private diagnosticCollection: vscode.DiagnosticCollection;

  constructor() {
    this.diagnosticCollection = vscode.languages.createDiagnosticCollection('athena-sarif');
  }

  push(results: SarifResult[]): void {
    this.diagnosticCollection.clear();
    const byFile = new Map<string, vscode.Diagnostic[]>();
    for (const r of results) {
      const severityMap: Record<string, vscode.DiagnosticSeverity> = {
        error: vscode.DiagnosticSeverity.Error,
        warning: vscode.DiagnosticSeverity.Warning,
        note: vscode.DiagnosticSeverity.Information,
      };
      const uri = vscode.Uri.parse(r.uri.startsWith('http') ? r.uri : `https://${r.uri}`);
      const range = new vscode.Range(0, 0, 0, 0);
      const diag = new vscode.Diagnostic(
        range,
        `[${r.level.toUpperCase()}] ${r.message}`,
        severityMap[r.level] || vscode.DiagnosticSeverity.Information
      );
      diag.source = 'athena';
      diag.code = r.ruleId;
      const key = uri.toString();
      if (!byFile.has(key)) byFile.set(key, []);
      byFile.get(key)!.push(diag);
    }
    for (const [key, diags] of byFile) {
      this.diagnosticCollection.set(vscode.Uri.parse(key), diags);
    }
  }

  clear(): void {
    this.diagnosticCollection.clear();
  }

  dispose(): void {
    this.diagnosticCollection.dispose();
  }
}
