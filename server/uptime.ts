import type { WebsiteMonitor } from '../shared/types';
import { checkWebsiteUrl } from './collectors/uptime';
import {
  addActivity,
  addWebsiteAlert,
  getWebsiteMonitor,
  listDueWebsiteMonitorIds,
  recordWebsiteCheck,
} from './db';

const activeChecks = new Map<string, Promise<WebsiteMonitor | null>>();
let monitorTimer: NodeJS.Timeout | null = null;
let monitorTickBusy = false;

export function runWebsiteCheck(monitorId: string): Promise<WebsiteMonitor | null> {
  const active = activeChecks.get(monitorId);
  if (active) return active;
  const task = (async () => {
    const monitor = getWebsiteMonitor(monitorId);
    if (!monitor) return null;
    const result = await checkWebsiteUrl(monitor.url, 10000);
    const previousStatus = monitor.status;
    const updated = recordWebsiteCheck(monitorId, result);
    if (updated && previousStatus !== updated.status) {
      if (updated.status === 'down') {
        const reason = result.error ?? (result.httpStatus ? `HTTP ${result.httpStatus}` : 'No response');
        addActivity('system', `Website down: ${updated.name}`, `${updated.url} · ${reason}`);
        addWebsiteAlert(updated.id, 'down', updated.name, updated.url, reason);
      } else if (previousStatus !== 'pending') {
        const detail = `HTTP ${result.httpStatus ?? 'OK'} · ${result.responseMs ?? 0} ms`;
        addActivity('system', `Website up: ${updated.name}`, `${updated.url} · ${detail}`);
        addWebsiteAlert(updated.id, 'recovered', updated.name, updated.url, detail);
      }
    }
    return updated;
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
