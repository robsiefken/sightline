import type { WebsiteAlert, WebsiteMonitor } from '../shared/types';
import { checkWebsiteUrl } from './collectors/uptime';
import {
  addActivity,
  addWebsiteAlert,
  addWebsiteCertificateRecovery,
  getWebsiteMonitor,
  listDueWebsiteMonitorIds,
  recordWebsiteCheck,
} from './db';

export interface WebsiteCheckOutcome {
  monitor: WebsiteMonitor;
  alert: WebsiteAlert | null;
}

const activeChecks = new Map<string, Promise<WebsiteCheckOutcome | null>>();
let monitorTimer: NodeJS.Timeout | null = null;
let monitorTickBusy = false;

export function runWebsiteCheck(monitorId: string): Promise<WebsiteCheckOutcome | null> {
  const active = activeChecks.get(monitorId);
  if (active) return active;
  const task = (async () => {
    const monitor = getWebsiteMonitor(monitorId);
    if (!monitor) return null;
    const result = await checkWebsiteUrl(monitor.url, 10000);
    const previousStatus = monitor.status;
    const updated = recordWebsiteCheck(monitorId, result);
    let alert: WebsiteAlert | null = null;
    if (updated) alert = addWebsiteCertificateRecovery(monitor, updated);
    if (updated && previousStatus !== updated.status) {
      if (updated.status === 'down') {
        const reason = result.error ?? (result.httpStatus ? `HTTP ${result.httpStatus}` : 'No response');
        addActivity('system', `Website down: ${updated.name}`, `${updated.url} · ${reason}`);
        alert = addWebsiteAlert(updated.id, 'down', updated.name, updated.url, reason);
      } else if (previousStatus !== 'pending') {
        const detail = `HTTP ${result.httpStatus ?? 'OK'} · ${result.responseMs ?? 0} ms`;
        addActivity('system', `Website up: ${updated.name}`, `${updated.url} · ${detail}`);
        alert = addWebsiteAlert(updated.id, 'recovered', updated.name, updated.url, detail);
      }
    }
    return updated ? { monitor: updated, alert } : null;
  })().finally(() => { activeChecks.delete(monitorId); });
  activeChecks.set(monitorId, task);
  return task;
}

export function startWebsiteMonitorRunner(): void {
  if (monitorTimer) return;
  const tick = async () => {
    if (monitorTickBusy) return;
    monitorTickBusy = true;
    try {
      const due = listDueWebsiteMonitorIds();
      await Promise.all(due.map((id) => runWebsiteCheck(id).catch((err) => {
        console.error(`[monitors] check failed for ${id}:`, err);
      })));
    } catch (err) {
      console.error('[monitors] tick failed:', err);
    } finally {
      monitorTickBusy = false;
    }
  };
  monitorTimer = setInterval(() => { void tick(); }, 10000);
  monitorTimer.unref?.();
  void tick();
}
