import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import type { Asset } from '../shared/types';

let tempDir = '';
let dbApi: typeof import('../server/db');
let assetPing: typeof import('../server/asset-ping');

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-asset-ping-test-'));
  process.env.SIGHTLINE_DATA_DIR = tempDir;
  process.env.SIGHTLINE_ENCRYPTION_KEY = 'a'.repeat(64);
  dbApi = await import('../server/db');
  assetPing = await import('../server/asset-ping');
  dbApi.initSchema();
});

after(() => {
  dbApi?.db.close();
  if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
});

function createAsset(input: { hostname: string; ip?: string | null; status?: Asset['status'] }): Asset {
  return dbApi.createManualAsset({
    hostname: input.hostname,
    ...(input.ip !== undefined ? { ip: input.ip } : {}),
    type: 'server',
    status: input.status ?? 'unknown',
  });
}

test('asset ping sets Online when the ping gets a reply', async () => {
  const asset = createAsset({ hostname: 'PING-REPLY-HOST', ip: '192.0.2.10', status: 'offline' });
  try {
    const pingedHosts: string[] = [];
    const outcome = await assetPing.pingAssetStatus(asset, async (host) => {
      pingedHosts.push(host);
      return { reachable: true, replyMs: 12.5 };
    });
    assert.deepEqual(pingedHosts, ['192.0.2.10']);
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, true);
    assert.equal(outcome.replyMs, 12.5);
    assert.equal(outcome.asset?.status, 'online');
    assert.equal(dbApi.getAsset(asset.id)?.status, 'online');
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('asset ping sets Offline when the ping gets no reply', async () => {
  const asset = createAsset({ hostname: 'PING-NO-REPLY-HOST', ip: '192.0.2.20', status: 'online' });
  try {
    const outcome = await assetPing.pingAssetStatus(asset, async () => ({ reachable: false, replyMs: null }));
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, false);
    assert.equal(outcome.replyMs, null);
    assert.equal(outcome.asset?.status, 'offline');
    assert.equal(dbApi.getAsset(asset.id)?.status, 'offline');
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('82-minute sweep checks only inventoried assets with an IP', async () => {
  assert.equal(assetPing.ASSET_PING_INTERVAL_MS, 82 * 60 * 1000);

  const replyAsset = createAsset({ hostname: 'SWEEP-REPLY-HOST', ip: '192.0.2.31', status: 'unknown' });
  const offlineAsset = createAsset({ hostname: 'SWEEP-OFFLINE-HOST', ip: '192.0.2.32', status: 'unknown' });
  const noIpAsset = createAsset({ hostname: 'SWEEP-NO-IP-HOST', status: 'unknown' });
  const blankIpAsset = createAsset({ hostname: 'SWEEP-BLANK-IP-HOST', ip: '   ', status: 'unknown' });
  const demo = dbApi.upsertDiscoveredAsset(
    { hostname: 'SWEEP-DEMO-HOST', ip: '192.0.2.33', type: 'server', status: 'online' },
    'snmp',
    null,
    { isDemo: true },
  ).asset;
  try {
    const pingedHosts: string[] = [];
    const result = await assetPing.runAssetPingSweep(async (host) => {
      pingedHosts.push(host);
      if (host === '192.0.2.31') return { reachable: true, replyMs: 3.5 };
      if (host === '192.0.2.32') return { reachable: false, replyMs: null };
      throw new Error(`Unexpected ping target: ${host}`);
    });
    assert.deepEqual([...pingedHosts].sort(), ['192.0.2.31', '192.0.2.32']);
    assert.deepEqual(result, { checked: 2, online: 1, offline: 1 });
    assert.equal(dbApi.getAsset(replyAsset.id)?.status, 'online');
    assert.equal(dbApi.getAsset(offlineAsset.id)?.status, 'offline');
    assert.equal(dbApi.getAsset(noIpAsset.id)?.status, 'unknown');
    assert.equal(dbApi.getAsset(blankIpAsset.id)?.status, 'unknown');
    assert.equal(dbApi.getAsset(demo.id)?.status, 'online');
  } finally {
    for (const id of [replyAsset.id, offlineAsset.id, noIpAsset.id, blankIpAsset.id, demo.id]) dbApi.deleteAsset(id);
  }
});

test('the asset ping runner schedules the default sweep every 82 minutes', async () => {
  const realSetInterval = globalThis.setInterval;
  const scheduled: { ms: number | null; tick: (() => void) | null } = { ms: null, tick: null };
  let sweepCalls = 0;
  globalThis.setInterval = ((handler: () => void, timeout?: number) => {
    scheduled.ms = timeout ?? null;
    scheduled.tick = () => handler();
    return { unref() {} } as unknown as NodeJS.Timeout;
  }) as typeof setInterval;
  try {
    assetPing.startAssetPingRunner(undefined, async () => { sweepCalls += 1; });
    assert.equal(scheduled.ms, 82 * 60 * 1000);
    assert.equal(sweepCalls, 0);
    scheduled.tick?.();
    assert.equal(sweepCalls, 1);
    await new Promise((resolve) => setImmediate(resolve));
  } finally {
    globalThis.setInterval = realSetInterval;
  }
});

test('manual status stays protected when a ping returns a different result', async () => {
  const asset = createAsset({ hostname: 'MANUAL-STATUS-HOST', ip: '192.0.2.40', status: 'unknown' });
  try {
    const edited = dbApi.updateAssetDetails(asset.id, { status: 'offline' });
    assert.equal(edited?.status, 'offline');
    assert.ok(dbApi.getAssetManualState(asset.id).manualFields.includes('status'));

    const pingedHosts: string[] = [];
    const outcome = await assetPing.pingAssetStatus(asset, async (host) => {
      pingedHosts.push(host);
      return { reachable: true, replyMs: 4 };
    });
    assert.deepEqual(pingedHosts, ['192.0.2.40']);
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, true);
    assert.equal(outcome.asset?.status, 'offline');
    assert.equal(dbApi.getAsset(asset.id)?.status, 'offline');

    const pending = dbApi.getAssetManualState(asset.id).pendingChanges.find((change) => change.field === 'status');
    assert.ok(pending);
    assert.equal(pending.currentValue, 'offline');
    assert.equal(pending.scannedValue, 'online');
    assert.equal(pending.source, 'network');

    // When the ping agrees with the manual value, no pending change is left behind.
    const same = await assetPing.pingAssetStatus(asset, async () => ({ reachable: false, replyMs: null }));
    assert.equal(same.asset?.status, 'offline');
    assert.equal(dbApi.getAssetManualState(asset.id).pendingChanges.some((change) => change.field === 'status'), false);
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});
