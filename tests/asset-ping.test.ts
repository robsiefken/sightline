import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import type { Asset } from '../shared/types';

let tempDir = '';
let dbApi: typeof import('../server/db');
let assetPing: typeof import('../server/asset-ping');
let networkTools: typeof import('../server/network-tools');

before(async () => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-asset-ping-test-'));
  process.env.SIGHTLINE_DATA_DIR = tempDir;
  process.env.SIGHTLINE_ENCRYPTION_KEY = 'a'.repeat(64);
  dbApi = await import('../server/db');
  assetPing = await import('../server/asset-ping');
  networkTools = await import('../server/network-tools');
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

test('asset ping does not run the TCP fallback when the ping gets a reply', async () => {
  const asset = createAsset({ hostname: 'PING-NO-FALLBACK-HOST', ip: '192.0.2.11', status: 'unknown' });
  let fallbackCalls = 0;
  try {
    const outcome = await assetPing.pingAssetStatus(
      asset,
      async () => ({ reachable: true, replyMs: 2 }),
      async () => { fallbackCalls += 1; return { reachable: true }; },
    );
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, true);
    assert.equal(outcome.asset?.status, 'online');
    assert.equal(fallbackCalls, 0);
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('asset ping sets Offline when the ping gets no reply and TCP reports the host unreachable', async () => {
  const asset = createAsset({ hostname: 'PING-NO-REPLY-HOST', ip: '192.0.2.20', status: 'online' });
  try {
    const outcome = await assetPing.pingAssetStatus(
      asset,
      async () => ({ reachable: false, replyMs: null }),
      async () => ({ reachable: false }),
    );
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, false);
    assert.equal(outcome.replyMs, null);
    assert.equal(outcome.asset?.status, 'offline');
    assert.equal(dbApi.getAsset(asset.id)?.status, 'offline');
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('asset ping uses the TCP fallback when the ping command is missing and sets Online', async () => {
  const asset = createAsset({ hostname: 'PING-MISSING-COMMAND-HOST', ip: '192.0.2.23', status: 'offline' });
  try {
    const fallbackHosts: string[] = [];
    const outcome = await assetPing.pingAssetStatus(
      asset,
      async () => ({ reachable: null, replyMs: null, error: 'The ping command is not available on the Sightline server.' }),
      async (host) => { fallbackHosts.push(host); return { reachable: true }; },
    );
    assert.deepEqual(fallbackHosts, ['192.0.2.23']);
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, true);
    assert.equal(outcome.replyMs, null);
    assert.equal(outcome.asset?.status, 'online');
    assert.equal(dbApi.getAsset(asset.id)?.status, 'online');
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('asset ping uses the TCP fallback when raw ping is not permitted and sets Offline', async () => {
  const asset = createAsset({ hostname: 'PING-NOT-PERMITTED-HOST', ip: '192.0.2.24', status: 'online' });
  try {
    const fallbackHosts: string[] = [];
    const outcome = await assetPing.pingAssetStatus(
      asset,
      async () => ({ reachable: null, replyMs: null, error: 'The ping command is not permitted on the Sightline server.' }),
      async (host) => { fallbackHosts.push(host); return { reachable: false }; },
    );
    assert.deepEqual(fallbackHosts, ['192.0.2.24']);
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, false);
    assert.equal(outcome.asset?.status, 'offline');
    assert.equal(dbApi.getAsset(asset.id)?.status, 'offline');
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('asset ping keeps the ping error and status when the ping command cannot run and TCP cannot tell', async () => {
  const asset = createAsset({ hostname: 'PING-NO-COMMAND-NO-TCP-HOST', ip: '192.0.2.25', status: 'online' });
  const oldUpdatedAt = '2020-01-01T00:00:00.000Z';
  dbApi.db.prepare('UPDATE assets SET updated_at = ? WHERE id = ?').run(oldUpdatedAt, asset.id);
  try {
    let fallbackCalls = 0;
    const outcome = await assetPing.pingAssetStatus(
      asset,
      async () => ({ reachable: null, replyMs: null, error: 'The ping command is not permitted on the Sightline server.' }),
      async () => { fallbackCalls += 1; return { reachable: null }; },
    );
    assert.equal(fallbackCalls, 1);
    assert.equal(outcome.checked, false);
    assert.equal(outcome.reachable, null);
    assert.equal(outcome.asset, null);
    assert.match(outcome.error ?? '', /not permitted/i);
    assert.equal(dbApi.getAsset(asset.id)?.status, 'online');
    assert.equal(dbApi.getAsset(asset.id)?.updatedAt, oldUpdatedAt);
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('asset ping sets Online when ICMP gets no reply but a TCP fallback connects', async () => {
  const asset = createAsset({ hostname: 'PING-BLOCKED-ICMP-HOST', ip: '192.0.2.21', status: 'offline' });
  try {
    const pingedHosts: string[] = [];
    const outcome = await assetPing.pingAssetStatus(
      asset,
      async (host) => { pingedHosts.push(host); return { reachable: false, replyMs: null }; },
      async (host) => { pingedHosts.push(host); return { reachable: true }; },
    );
    assert.deepEqual(pingedHosts, ['192.0.2.21', '192.0.2.21']);
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, true);
    assert.equal(outcome.replyMs, null);
    assert.equal(outcome.asset?.status, 'online');
    assert.equal(dbApi.getAsset(asset.id)?.status, 'online');
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('asset ping leaves the status unchanged when ICMP and TCP cannot confirm either state', async () => {
  const asset = createAsset({ hostname: 'PING-UNKNOWN-PROBE-HOST', ip: '192.0.2.22', status: 'online' });
  const oldUpdatedAt = '2020-01-01T00:00:00.000Z';
  dbApi.db.prepare('UPDATE assets SET updated_at = ? WHERE id = ?').run(oldUpdatedAt, asset.id);
  try {
    const outcome = await assetPing.pingAssetStatus(
      asset,
      async () => ({ reachable: false, replyMs: null }),
      async () => ({ reachable: null }),
    );
    assert.equal(outcome.checked, false);
    assert.equal(outcome.reachable, null);
    assert.equal(outcome.asset, null);
    assert.match(outcome.error ?? '', /status is unchanged/i);
    assert.equal(dbApi.getAsset(asset.id)?.status, 'online');
    assert.equal(dbApi.getAsset(asset.id)?.updatedAt, oldUpdatedAt);
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});

test('TCP fallback treats an open port and a refused connection as a reachable host', async () => {
  const server = net.createServer((socket) => socket.end());
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as net.AddressInfo).port;
  try {
    assert.deepEqual(await networkTools.quickTcpReachable('127.0.0.1', [port], 500), { reachable: true });
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  assert.deepEqual(await networkTools.quickTcpReachable('127.0.0.1', [port], 500), { reachable: true });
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
    const result = await assetPing.runAssetPingSweep(
      async (host) => {
        pingedHosts.push(host);
        if (host === '192.0.2.31') return { reachable: true, replyMs: 3.5 };
        if (host === '192.0.2.32') return { reachable: false, replyMs: null };
        throw new Error(`Unexpected ping target: ${host}`);
      },
      async (host) => {
        if (host === '192.0.2.32') return { reachable: false };
        throw new Error(`Unexpected TCP fallback target: ${host}`);
      },
    );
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

test('the asset ping interval defaults to 82 minutes and can be overridden for tests', () => {
  const previous = process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS;
  try {
    delete process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS;
    assert.equal(assetPing.assetPingIntervalMs(), 82 * 60 * 1000);
    process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS = '25';
    assert.equal(assetPing.assetPingIntervalMs(), 25);
    process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS = '0';
    assert.equal(assetPing.assetPingIntervalMs(), 82 * 60 * 1000);
    process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS = 'not-a-number';
    assert.equal(assetPing.assetPingIntervalMs(), 82 * 60 * 1000);
  } finally {
    if (previous === undefined) delete process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS;
    else process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS = previous;
  }
});

test('the asset ping runner sweeps at startup, then updates statuses and skips demo and no-IP assets', async () => {
  const previousInterval = process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS;
  // A long interval proves the sweep comes from startup, not from the timer.
  process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS = '60000';
  const replyAsset = createAsset({ hostname: 'RUNNER-REPLY-HOST', ip: '192.0.2.51', status: 'unknown' });
  const offlineAsset = createAsset({ hostname: 'RUNNER-OFFLINE-HOST', ip: '192.0.2.52', status: 'unknown' });
  const noIpAsset = createAsset({ hostname: 'RUNNER-NO-IP-HOST', status: 'unknown' });
  const demo = dbApi.upsertDiscoveredAsset(
    { hostname: 'RUNNER-DEMO-HOST', ip: '192.0.2.53', type: 'server', status: 'online' },
    'snmp',
    null,
    { isDemo: true },
  ).asset;
  const pingedHosts: string[] = [];
  let timeout: NodeJS.Timeout | null = null;
  try {
    const mockPing = async (host: string) => {
      pingedHosts.push(host);
      if (host === '192.0.2.51') return { reachable: true, replyMs: 5 };
      if (host === '192.0.2.52') return { reachable: false, replyMs: null };
      throw new Error(`Unexpected ping target: ${host}`);
    };
    const mockTcp = async (host: string) => {
      if (host === '192.0.2.52') return { reachable: false };
      throw new Error(`Unexpected TCP fallback target: ${host}`);
    };
    await new Promise<void>((resolve, reject) => {
      timeout = setTimeout(() => reject(new Error('The asset ping runner did not run a sweep in time.')), 2000);
      assetPing.startAssetPingRunner(undefined, async () => {
        try {
          await assetPing.runAssetPingSweep(mockPing, mockTcp);
          assetPing.stopAssetPingRunner();
          if (timeout) clearTimeout(timeout);
          resolve();
        } catch (err) {
          assetPing.stopAssetPingRunner();
          if (timeout) clearTimeout(timeout);
          reject(err);
        }
      });
    });
    assert.deepEqual([...pingedHosts].sort(), ['192.0.2.51', '192.0.2.52']);
    assert.equal(dbApi.getAsset(replyAsset.id)?.status, 'online');
    assert.equal(dbApi.getAsset(offlineAsset.id)?.status, 'offline');
    assert.equal(dbApi.getAsset(noIpAsset.id)?.status, 'unknown');
    assert.equal(dbApi.getAsset(demo.id)?.status, 'online');
  } finally {
    assetPing.stopAssetPingRunner();
    if (timeout) clearTimeout(timeout);
    if (previousInterval === undefined) delete process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS;
    else process.env.SIGHTLINE_ASSET_PING_INTERVAL_MS = previousInterval;
    for (const id of [replyAsset.id, offlineAsset.id, noIpAsset.id, demo.id]) dbApi.deleteAsset(id);
  }
});

test('asset ping leaves Updated unchanged when the current status already matches', async () => {
  const asset = createAsset({ hostname: 'PING-SAME-STATUS-HOST', ip: '192.0.2.60', status: 'online' });
  const oldUpdatedAt = '2020-01-01T00:00:00.000Z';
  dbApi.db.prepare('UPDATE assets SET updated_at = ? WHERE id = ?').run(oldUpdatedAt, asset.id);
  try {
    const outcome = await assetPing.pingAssetStatus(asset, async () => ({ reachable: true, replyMs: 3 }));
    assert.equal(outcome.checked, true);
    assert.equal(outcome.reachable, true);
    assert.equal(outcome.asset?.status, 'online');
    assert.equal(outcome.asset?.updatedAt, oldUpdatedAt);
    assert.equal(dbApi.getAsset(asset.id)?.updatedAt, oldUpdatedAt);
  } finally {
    dbApi.deleteAsset(asset.id);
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
    const same = await assetPing.pingAssetStatus(
      asset,
      async () => ({ reachable: false, replyMs: null }),
      async () => ({ reachable: false }),
    );
    assert.equal(same.asset?.status, 'offline');
    assert.equal(dbApi.getAssetManualState(asset.id).pendingChanges.some((change) => change.field === 'status'), false);
  } finally {
    dbApi.deleteAsset(asset.id);
  }
});
