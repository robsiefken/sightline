import type { WebsiteAlert } from '../../shared/types';

// A manual "Check now" shows its own toast. Silence the matching Website alerts toast until the next poll.
const manualChecks = new Set<string>();
const suppressedAlertIds = new Set<string>();
const handledAlertIds = new Set<string>();

export function beginManualWebsiteCheck(monitorId: string): void {
  manualChecks.add(monitorId);
}

export function endManualWebsiteCheck(monitorId: string, alertId?: string | null): void {
  manualChecks.delete(monitorId);
  if (!alertId) return;
  if (handledAlertIds.delete(alertId)) return;
  suppressedAlertIds.add(alertId);
}

export function shouldSuppressWebsiteAlertToast(alert: Pick<WebsiteAlert, 'id' | 'monitorId'>): boolean {
  if (suppressedAlertIds.delete(alert.id)) return true;
  if (manualChecks.has(alert.monitorId)) {
    handledAlertIds.add(alert.id);
    return true;
  }
  return false;
}

export function resetWebsiteAlertNotices(): void {
  manualChecks.clear();
  suppressedAlertIds.clear();
  handledAlertIds.clear();
}
