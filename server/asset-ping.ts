import type { Asset } from '../shared/types';
import { runPool } from './collectors/network';
import { listPingTargets, setAssetLiveStatus } from './db';
import { quickPing, quickTcpReachable, type QuickPingResult, type QuickTcpResult } from './network-tools';

/** Quick ping interval for inventoried assets: 82 minutes. */
export const ASSET_PING_INTERVAL_MS = 82 * 60 * 1000;
const ASSET_PING_CONCURRENCY = 16;

/** Background sweep interval. Set SIGHTLINE_ASSET_PING_INTERVAL_MS to override it in tests. */
export function assetPingIntervalMs(): number {
  const override = Number(process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS);
  return Number.isFinite(override) && override > 0 ? override : ASSET_PING_INTERVAL_MS;
}

let statusPingTimer: NodeJS.Timeout | null = null;
let statusPingBusy = false;

export interface AssetPingOutcome {
  /** null when the asset was skipped or ping could not run. */
  asset: Asset | null;
  checked: boolean;
  reachable: boolean | null;
  replyMs: number | null;
  reason?: 'demo' | 'no-ip';
  error?: string;
}

export type AssetPingFn = (host: string) => Promise<QuickPingResult>;
export type TcpFallbackFn = (host: string) => Promise<QuickTcpResult>;

/** Run one quick ping for an asset and store the resulting online status. */
export async function pingAssetStatus(
  target: { id: string; ip: string | null; isDemo: boolean },
  pingFn: AssetPingFn = quickPing,
  tcpFallbackFn: TcpFallbackFn = quickTcpReachable,
): Promise<AssetPingOutcome> {
  if (target.isDemo) return { asset: null, checked: false, reachable: null, replyMs: null, reason: 'demo' };
  if (!target.ip) return { asset: null, checked: false, reachable: null, replyMs: null, reason: 'no-ip' };
  const ping = await pingFn(target.ip);
  let reachable = ping.reachable;
  let replyMs = ping.replyMs;
  let error = ping.error;
  if (reachable === false) {
    // ICMP can be blocked while the host is up. Try TCP before marking the asset Offline.
    let tcp: QuickTcpResult = { reachable: null };
    try {
      tcp = await tcpFallbackFn(target.ip);
    } catch { /* treat as unknown */ }
    if (tcp.reachable === true) {
      reachable = true;
      replyMs = null;
      error = undefined;
    } else if (tcp.reachable === false) {
      reachable = false;
    } else {
      return {
        asset: null,
        checked: false,
        reachable: null,
        replyMs: null,
        error: 'No ICMP reply and no TCP answer. The host may block probes, so the status is unchanged.',
      };
    }
  }
  let asset: Asset | null = null;
  if (reachable === true) asset = setAssetLiveStatus(target.id, 'online');
  else if (reachable === false) asset = setAssetLiveStatus(target.id, 'offline');
  return {
    asset,
    checked: reachable !== null,
    reachable,
    replyMs,
    ...(error ? { error } : {}),
  };
}

/** Ping every inventoried asset that has an IP address and update its status. */
export async function runAssetPingSweep(
  pingFn: AssetPingFn = quickPing,
  tcpFallbackFn: TcpFallbackFn = quickTcpReachable,
): Promise<{ checked: number; online: number; offline: number }> {
  const targets = listPingTargets();
  const outcomes = await runPool(targets, ASSET_PING_CONCURRENCY, (target) => pingAssetStatus({ id: target.id, ip: target.ip, isDemo: false }, pingFn, tcpFallbackFn));
  const checked = outcomes.filter((outcome) => outcome.checked).length;
  const online = outcomes.filter((outcome) => outcome.reachable === true).length;
  const offline = outcomes.filter((outcome) => outcome.reachable === false).length;
  if (checked) console.log(`[asset-ping] checked ${checked} asset${checked === 1 ? '' : 's'} · ${online} online · ${offline} offline`);
  return { checked, online, offline };
}

export function startAssetPingRunner(
  intervalMs = assetPingIntervalMs(),
  sweep: () => Promise<unknown> = runAssetPingSweep,
): void {
  if (statusPingTimer) return;
  const tick = async () => {
    if (statusPingBusy) return;
    statusPingBusy = true;
    try {
      await sweep();
    } catch (err) {
      console.error('[asset-ping] sweep failed:', err);
    } finally {
      statusPingBusy = false;
    }
  };
  statusPingTimer = setInterval(() => { void tick(); }, intervalMs);
  statusPingTimer.unref?.();
  // Run one sweep at startup so statuses are fresh after a restart.
  void tick();
}

/** Stop the background sweep timer. Used by tests and shutdown. */
export function stopAssetPingRunner(): void {
  if (!statusPingTimer) return;
  clearInterval(statusPingTimer);
  statusPingTimer = null;
}
