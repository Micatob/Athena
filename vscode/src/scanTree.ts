import * as vscode from 'vscode';
import { AthenaApi, ScanHistory } from './api';

const SEVERITY_ICON: Record<string, string> = {
  CRITICAL: '$(error)',
  HIGH: '$(error)',
  MEDIUM: '$(warning)',
  LOW: '$(info)',
  INFO: '$(info)',
};

const STATUS_ICON: Record<string, string> = {
  COMPLETE: '$(check)',
  FAILED: '$(error)',
  RUNNING: '$(sync~spin)',
  QUEUED: '$(hourglass)',
};

export class ScanHistoryItem extends vscode.TreeItem {
  constructor(
    public readonly scan: ScanHistory,
    public readonly onSelect: (scan: ScanHistory) => void
  ) {
    super(scan.target, vscode.TreeItemCollapsibleState.None);
    this.label = scan.target;
    this.description = `${scan.mode} · ${scan.status} · ${scan.findings_count} findings`;
    this.tooltip = `Mode: ${scan.mode}\nStatus: ${scan.status}\nFindings: ${scan.findings_count}\nCreated: ${scan.created_at}`;
    this.iconPath = new vscode.ThemeIcon(STATUS_ICON[scan.status] || '$(circle-slash)');
    this.contextValue = scan.status === 'COMPLETE' ? 'athenaScanComplete' : 'athenaScanPending';
    this.command = {
      command: 'athena.openScanDetail',
      title: 'Open Scan Detail',
      arguments: [scan],
    };
  }
}

export class ScanHistoryTreeProvider implements vscode.TreeDataProvider<ScanHistoryItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<ScanHistoryItem | undefined | null | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  constructor(private api: AthenaApi) {}

  refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  async getChildren(element?: ScanHistoryItem): Promise<ScanHistoryItem[]> {
    if (element) {
      return [];
    }
    try {
      const { scans } = await this.api.scans(100);
      return scans.map(
        (s) => new ScanHistoryItem(s, (scan) => this.onSelect(scan))
      );
    } catch {
      return [];
    }
  }

  getTreeItem(element: ScanHistoryItem): vscode.TreeItem {
    return element;
  }

  private onSelect(scan: ScanHistory): void {
    void vscode.commands.executeCommand('athena.openScanDetail', scan);
  }
}

export class ScanDetailItem extends vscode.TreeItem {
  constructor(label: string, detail?: string, icon?: string) {
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = detail;
    this.iconPath = new vscode.ThemeIcon(icon || '$(circle-slash)');
  }
}

export class ScanFindingsTreeProvider implements vscode.TreeDataProvider<ScanDetailItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<ScanDetailItem | undefined | null | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private findings: { type: string; severity: string; url: string; description: string }[] = [];

  refresh(findings: { type: string; severity: string; url: string; description: string }[]): void {
    this.findings = findings;
    this._onDidChangeTreeData.fire();
  }

  async getChildren(element?: ScanDetailItem): Promise<ScanDetailItem[]> {
    if (element) {
      return [];
    }
    return this.findings.map(
      (f) =>
        new ScanDetailItem(
          `${f.type}`,
          `${f.severity} · ${f.url}`,
          SEVERITY_ICON[f.severity.toUpperCase()] || '$(circle-slash)'
        )
    );
  }

  getTreeItem(element: ScanDetailItem): vscode.TreeItem {
    return element;
  }
}
