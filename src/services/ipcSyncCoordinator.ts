export interface DnsRollbackSnapshot {
  dnsProtocol?: 'doh' | 'dot';
  dnsAdBlock?: boolean;
  dnsCache?: boolean;
  proxySocks5?: string;
  healthCheckTargets?: string[];
}

export interface BypassRollbackSnapshot {
  bypassMode?: 'all' | 'whitelist' | 'blacklist';
  domainList?: string;
  whitelistDomains?: string[];
  blacklistDomains?: string[];
  killSwitch?: boolean;
  proxySocks5?: string;
}

function mergeEarliest<T extends object>(
  target: T,
  source: T,
): void {
  const targetRecord = target as Record<string, unknown>;
  const sourceRecord = source as Record<string, unknown>;
  for (const key of Object.keys(sourceRecord)) {
    if (!(key in targetRecord)) {
      targetRecord[key] = sourceRecord[key];
    }
  }
}

export class IpcSyncCoordinator {
  private logCounter = 0;
  private lifecycleToken = 0;
  private refreshPresetsToken = 0;
  private refreshDnsToken = 0;
  private watchdogRevision = 0;

  private bypassTimeout: ReturnType<typeof setTimeout> | null = null;
  private bypassPendingRun: (() => void) | null = null;
  private bypassRevision = 0;
  private bypassDraftRollback: BypassRollbackSnapshot = {};
  private bypassInFlightRollbacks = new Map<number, BypassRollbackSnapshot>();

  private dnsTimeout: ReturnType<typeof setTimeout> | null = null;
  private dnsPendingRun: (() => void) | null = null;
  private dnsRevision = 0;
  private dnsDraftRollback: DnsRollbackSnapshot = {};
  private dnsInFlightRollbacks = new Map<number, DnsRollbackSnapshot>();

  nextLogId(): string {
    this.logCounter += 1;
    return String(this.logCounter);
  }

  nextLifecycleToken(): number {
    this.lifecycleToken += 1;
    return this.lifecycleToken;
  }

  isCurrentLifecycle(token: number): boolean {
    return token === this.lifecycleToken;
  }

  nextRefreshPresetsToken(): number {
    this.refreshPresetsToken += 1;
    return this.refreshPresetsToken;
  }

  isCurrentRefreshPresetsToken(token: number): boolean {
    return token === this.refreshPresetsToken;
  }

  nextRefreshDnsToken(): number {
    this.refreshDnsToken += 1;
    return this.refreshDnsToken;
  }

  isCurrentRefreshDnsToken(token: number): boolean {
    return token === this.refreshDnsToken;
  }

  nextWatchdogRevision(): number {
    this.watchdogRevision += 1;
    return this.watchdogRevision;
  }

  isCurrentWatchdogRevision(revision: number): boolean {
    return revision === this.watchdogRevision;
  }

  // ─── Bypass Sync & Rollback Coordination ──────────────────────────────────

  rememberBypassRollback<K extends keyof BypassRollbackSnapshot>(
    key: K,
    previousValue: BypassRollbackSnapshot[K],
  ): void {
    if (!(key in this.bypassDraftRollback)) {
      this.bypassDraftRollback[key] = previousValue;
    }
  }

  scheduleBypassSync(delayMs: number, task: (revision: number) => void): number {
    this.bypassRevision += 1;
    const revision = this.bypassRevision;
    if (this.bypassTimeout) {
      clearTimeout(this.bypassTimeout);
    }
    const run = () => {
      this.bypassTimeout = null;
      this.bypassPendingRun = null;
      task(revision);
    };
    this.bypassPendingRun = run;
    this.bypassTimeout = setTimeout(run, delayMs);
    return revision;
  }

  dispatchBypassRevision(revision: number): void {
    const snapshot = { ...this.bypassDraftRollback };
    this.bypassDraftRollback = {};
    if (Object.keys(snapshot).length > 0) {
      this.bypassInFlightRollbacks.set(revision, snapshot);
    }
  }

  claimImmediateBypassRevision(): number {
    if (this.bypassTimeout) {
      clearTimeout(this.bypassTimeout);
      this.bypassTimeout = null;
      this.bypassPendingRun = null;
    }
    this.bypassRevision += 1;
    const revision = this.bypassRevision;
    this.dispatchBypassRevision(revision);
    return revision;
  }

  isCurrentBypassRevision(revision: number): boolean {
    return revision === this.bypassRevision;
  }

  commitBypassRevision(revision: number): void {
    if (revision === this.bypassRevision) {
      for (const rev of [...this.bypassInFlightRollbacks.keys()]) {
        if (rev <= revision) {
          this.bypassInFlightRollbacks.delete(rev);
        }
      }
      return;
    }
    // Earlier revision succeeded while a newer revision is pending/in-flight:
    // clear ONLY this revision so a later failure cannot revert already-committed fields.
    this.bypassInFlightRollbacks.delete(revision);
  }

  rollbackBypassRevision(revision: number): BypassRollbackSnapshot | null {
    if (revision !== this.bypassRevision) {
      this.bypassInFlightRollbacks.delete(revision);
      return null;
    }
    const merged: BypassRollbackSnapshot = {};
    const entry = this.bypassInFlightRollbacks.get(revision);
    if (entry) {
      mergeEarliest(merged, entry);
      this.bypassInFlightRollbacks.delete(revision);
    }
    mergeEarliest(merged, this.bypassDraftRollback);
    this.bypassDraftRollback = {};
    return Object.keys(merged).length > 0 ? merged : null;
  }

  // ─── DNS Sync & Rollback Coordination ─────────────────────────────────────

  rememberDnsRollback<K extends keyof DnsRollbackSnapshot>(
    key: K,
    previousValue: DnsRollbackSnapshot[K],
  ): void {
    if (!(key in this.dnsDraftRollback)) {
      this.dnsDraftRollback[key] = previousValue;
    }
  }

  scheduleDnsSync(delayMs: number, task: (revision: number) => void): number {
    this.dnsRevision += 1;
    const revision = this.dnsRevision;
    if (this.dnsTimeout) {
      clearTimeout(this.dnsTimeout);
    }
    const run = () => {
      this.dnsTimeout = null;
      this.dnsPendingRun = null;
      task(revision);
    };
    this.dnsPendingRun = run;
    this.dnsTimeout = setTimeout(run, delayMs);
    return revision;
  }

  dispatchDnsRevision(revision: number): void {
    const snapshot = { ...this.dnsDraftRollback };
    this.dnsDraftRollback = {};
    if (Object.keys(snapshot).length > 0) {
      this.dnsInFlightRollbacks.set(revision, snapshot);
    }
  }

  claimImmediateDnsRevision(): number {
    if (this.dnsTimeout) {
      clearTimeout(this.dnsTimeout);
      this.dnsTimeout = null;
      this.dnsPendingRun = null;
    }
    this.dnsRevision += 1;
    const revision = this.dnsRevision;
    this.dispatchDnsRevision(revision);
    return revision;
  }

  isCurrentDnsRevision(revision: number): boolean {
    return revision === this.dnsRevision;
  }

  commitDnsRevision(revision: number): void {
    if (revision === this.dnsRevision) {
      for (const rev of [...this.dnsInFlightRollbacks.keys()]) {
        if (rev <= revision) {
          this.dnsInFlightRollbacks.delete(rev);
        }
      }
      return;
    }
    // Earlier revision succeeded while a newer revision is pending/in-flight:
    // clear ONLY this revision so a later failure cannot revert already-committed fields.
    this.dnsInFlightRollbacks.delete(revision);
  }

  rollbackDnsRevision(revision: number): DnsRollbackSnapshot | null {
    if (revision !== this.dnsRevision) {
      this.dnsInFlightRollbacks.delete(revision);
      return null;
    }
    const merged: DnsRollbackSnapshot = {};
    const entry = this.dnsInFlightRollbacks.get(revision);
    if (entry) {
      mergeEarliest(merged, entry);
      this.dnsInFlightRollbacks.delete(revision);
    }
    mergeEarliest(merged, this.dnsDraftRollback);
    this.dnsDraftRollback = {};
    return Object.keys(merged).length > 0 ? merged : null;
  }

  flushPendingSyncs(): void {
    if (this.bypassTimeout && this.bypassPendingRun) {
      clearTimeout(this.bypassTimeout);
      const run = this.bypassPendingRun;
      this.bypassTimeout = null;
      this.bypassPendingRun = null;
      run();
    }
    if (this.dnsTimeout && this.dnsPendingRun) {
      clearTimeout(this.dnsTimeout);
      const run = this.dnsPendingRun;
      this.dnsTimeout = null;
      this.dnsPendingRun = null;
      run();
    }
  }

  hasPendingDnsTimer(): boolean {
    return this.dnsTimeout !== null;
  }

  clearDnsTimerIfClean(): void {
    if (this.dnsTimeout && Object.keys(this.dnsDraftRollback).length === 0) {
      clearTimeout(this.dnsTimeout);
      this.dnsTimeout = null;
      this.dnsPendingRun = null;
    }
  }

  reset(): void {
    if (this.bypassTimeout) {
      clearTimeout(this.bypassTimeout);
      this.bypassTimeout = null;
    }
    this.bypassPendingRun = null;
    if (this.dnsTimeout) {
      clearTimeout(this.dnsTimeout);
      this.dnsTimeout = null;
    }
    this.dnsPendingRun = null;
    this.logCounter = 0;
    this.lifecycleToken = 0;
    this.refreshPresetsToken = 0;
    this.refreshDnsToken = 0;
    this.watchdogRevision = 0;
    this.bypassRevision = 0;
    this.bypassDraftRollback = {};
    this.bypassInFlightRollbacks.clear();
    this.dnsRevision = 0;
    this.dnsDraftRollback = {};
    this.dnsInFlightRollbacks.clear();
  }
}

export const ipcSyncCoordinator = new IpcSyncCoordinator();
