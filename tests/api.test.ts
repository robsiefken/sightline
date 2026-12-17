import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');

let server: ChildProcess | null = null;
let serverLog = '';
let dataDir = '';
let baseUrl = '';

type ApiResponse = {
  status: number;
  headers: Headers;
  text: string;
  json: any;
};

async function api(method: string, route: string, body?: unknown): Promise<ApiResponse> {
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // Use the raw buffer so the CSV byte-order mark is preserved for checks.
  const text = Buffer.from(await res.arrayBuffer()).toString('utf8');
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    // Some routes return CSV.
  }
  return { status: res.status, headers: res.headers, text, json };
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      probe.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHealth(timeoutMs = 20000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (server && server.exitCode !== null) {
      throw new Error(`Test server exited early with code ${server.exitCode}.\n${serverLog}`);
    }
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) return;
    } catch {
      // Server is still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Test server did not become ready in ${timeoutMs} ms.\n${serverLog}`);
}

function readStoredSecret(table: 'credentials' | 'cloud_accounts', id: string): string {
  const column = table === 'credentials' ? 'secret_encrypted' : 'credential_encrypted';
  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    const row = db.prepare(`SELECT ${column} AS value FROM ${table} WHERE id = ?`).get(id) as { value: string } | undefined;
    assert.ok(row);
    return row.value;
  } finally {
    db.close();
  }
}

function parseCsv(input: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch !== '\r') {
      field += ch;
    }
  }
  if (field.length || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-api-test-'));
  const port = await freePort();
  baseUrl = `http://127.0.0.1:${port}`;
  server = spawn(process.execPath, ['--import', 'tsx', 'server/index.ts'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      SIGHTLINE_DATA_DIR: dataDir,
      SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  server.stdout?.on('data', (chunk) => { serverLog += chunk.toString(); });
  server.stderr?.on('data', (chunk) => { serverLog += chunk.toString(); });
  await waitForHealth();
});

after(async () => {
  if (server && server.exitCode === null) {
    server.kill('SIGTERM');
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        server?.kill('SIGKILL');
        resolve();
      }, 3000);
      server?.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
  if (dataDir) fs.rmSync(dataDir, { recursive: true, force: true });
});

// Tests share one seeded server. Keep the scan test last because it adds assets.

test('health returns the seeded workspace and protocol status', async () => {
  const res = await api('GET', '/api/health');
  assert.equal(res.status, 200);
  assert.equal(res.json.ok, true);
  assert.ok(res.json.counts.assets >= 50);
  const wmi = res.json.protocolHealth.find((item: any) => item.key === 'wmi');
  assert.ok(wmi);
  assert.ok(['operational', 'needs_setup'].includes(wmi.status));
});

test('credential secrets are encrypted at rest and never returned', async () => {
  const community = 'api-test-community-9f3b7c';
  const created = await api('POST', '/api/credentials', {
    name: 'API test SNMP profile',
    kind: 'snmp_v2c',
    hostHint: '10.250.10.0/24',
    username: 'api-test',
    fields: { port: '161' },
    secret: { community },
  });
  assert.equal(created.status, 201);
  const credential = created.json.credential;
  assert.equal(credential.isDemo, false);
  assert.equal('secret' in credential, false);
  assert.equal(created.text.includes(community), false);

  const list = await api('GET', '/api/credentials');
  assert.equal(list.status, 200);
  assert.equal(list.text.includes(community), false);
  assert.ok(list.json.items.some((item: any) => item.id === credential.id));

  const stored = readStoredSecret('credentials', credential.id);
  assert.ok(stored.startsWith('v1:'));
  assert.equal(stored.includes(community), false);

  const missingSecret = await api('POST', '/api/credentials', {
    name: 'API test missing community',
    kind: 'snmp_v2c',
    fields: { port: '161' },
    secret: {},
  });
  assert.equal(missingSecret.status, 400);
  assert.match(missingSecret.json.error, /Community string is required/);

  const badKind = await api('POST', '/api/credentials', { name: 'Bad kind', kind: 'telnet' });
  assert.equal(badKind.status, 400);
  assert.match(badKind.json.error, /valid credential type/);

  const removed = await api('DELETE', `/api/credentials/${credential.id}`);
  assert.equal(removed.status, 200);
  assert.equal(removed.json.ok, true);
});

test('cloud secrets are encrypted at rest and cloud input is validated', async () => {
  const accessKeyId = 'AKIAAPITEST123456789';
  const secretAccessKey = 'api-test-secret-access-key-8d2c';
  const created = await api('POST', '/api/cloud', {
    provider: 'aws',
    name: 'API test AWS account',
    accountId: '123456789012',
    regions: ['us-east-1', 'eu-west-1'],
    fields: { accessKeyId, secretAccessKey },
  });
  assert.equal(created.status, 201);
  const account = created.json.account;
  assert.equal(account.isDemo, false);
  assert.equal('secret' in account, false);
  assert.equal(created.text.includes(secretAccessKey), false);
  assert.equal(created.text.includes(accessKeyId), false);

  const list = await api('GET', '/api/cloud');
  assert.equal(list.status, 200);
  assert.equal(list.text.includes(secretAccessKey), false);
  assert.equal(list.text.includes(accessKeyId), false);

  const stored = readStoredSecret('cloud_accounts', account.id);
  assert.ok(stored.startsWith('v1:'));
  assert.equal(stored.includes(secretAccessKey), false);

  const badProvider = await api('POST', '/api/cloud', { provider: 'digitalocean', name: 'Nope' });
  assert.equal(badProvider.status, 400);
  assert.match(badProvider.json.error, /Choose AWS, Azure or Google Cloud/);

  const missingFields = await api('POST', '/api/cloud', {
    provider: 'aws',
    name: 'API test missing keys',
    fields: { accessKeyId },
  });
  assert.equal(missingFields.status, 400);
  assert.match(missingFields.json.error, /Secret access key is required/);

  const removed = await api('DELETE', `/api/cloud/${account.id}`);
  assert.equal(removed.status, 200);
  assert.equal(removed.json.ok, true);
});

test('sample credential tests and sample cloud syncs return clear 400 errors', async () => {
  const credentials = await api('GET', '/api/credentials');
  const sampleCredential = credentials.json.items.find((item: any) => item.isDemo);
  assert.ok(sampleCredential);
  const testRes = await api('POST', `/api/credentials/${sampleCredential.id}/test`, { host: '10.10.10.10' });
  assert.equal(testRes.status, 400);
  assert.match(testRes.json.error, /sample profile/i);

  const clouds = await api('GET', '/api/cloud');
  const sampleCloud = clouds.json.items.find((item: any) => item.isDemo);
  assert.ok(sampleCloud);
  const syncRes = await api('POST', `/api/cloud/${sampleCloud.id}/sync`, {});
  assert.equal(syncRes.status, 400);
  assert.match(syncRes.json.error, /sample cloud account/i);

  const health = await api('GET', '/api/health');
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);
});

test('schedules validate targets, block sample changes and support pause, resume and delete', async () => {
  const listed = await api('GET', '/api/schedules');
  assert.equal(listed.status, 200);
  const sample = listed.json.items.find((item: any) => item.isDemo);
  assert.ok(sample);

  const sampleToggle = await api('PATCH', `/api/schedules/${sample.id}`, { enabled: true });
  assert.equal(sampleToggle.status, 400);
  assert.match(sampleToggle.json.error, /sample schedule/i);

  const publicTarget = await api('POST', '/api/schedules', {
    name: 'API test public target',
    target: '8.8.8.8',
    mode: 'live',
    profile: 'quick',
    protocols: ['snmp'],
    cadence: 'daily',
  });
  assert.equal(publicTarget.status, 400);
  assert.match(publicTarget.json.error, /private networks/i);

  const created = await api('POST', '/api/schedules', {
    name: 'API test schedule',
    target: '10.250.20.0/24',
    mode: 'live',
    profile: 'quick',
    protocols: ['snmp'],
    cadence: 'daily',
  });
  assert.equal(created.status, 201);
  const schedule = created.json.schedule;
  assert.equal(schedule.target, '10.250.20.0/24');
  assert.equal(schedule.enabled, true);
  assert.ok(schedule.nextRun);

  const paused = await api('PATCH', `/api/schedules/${schedule.id}`, { enabled: false });
  assert.equal(paused.status, 200);
  assert.equal(paused.json.schedule.enabled, false);

  const resumed = await api('PATCH', `/api/schedules/${schedule.id}`, { enabled: true });
  assert.equal(resumed.status, 200);
  assert.equal(resumed.json.schedule.enabled, true);

  const invalidToggle = await api('PATCH', `/api/schedules/${schedule.id}`, { enabled: 'yes' });
  assert.equal(invalidToggle.status, 400);
  assert.match(invalidToggle.json.error, /enabled must be true or false/);

  const removed = await api('DELETE', `/api/schedules/${schedule.id}`);
  assert.equal(removed.status, 200);
  assert.equal(removed.json.ok, true);

  const removedAgain = await api('DELETE', `/api/schedules/${schedule.id}`);
  assert.equal(removedAgain.status, 404);

  const finalList = await api('GET', '/api/schedules');
  assert.equal(finalList.json.items.some((item: any) => item.id === schedule.id), false);
});

test('findings resolve and reopen, update summary counts and validate input', async () => {
  const initial = await api('GET', '/api/findings');
  assert.equal(initial.status, 200);
  const openFinding = initial.json.items.find((item: any) => item.status === 'open');
  assert.ok(openFinding);
  const baseline = initial.json.summary;
  assert.ok(baseline.open >= 1);

  const resolved = await api('PATCH', `/api/findings/${openFinding.id}`, { status: 'resolved' });
  assert.equal(resolved.status, 200);
  assert.equal(resolved.json.finding.status, 'resolved');

  const afterResolve = await api('GET', '/api/findings');
  assert.equal(afterResolve.json.summary.open, baseline.open - 1);
  assert.equal(afterResolve.json.summary.resolved, baseline.resolved + 1);

  const reopened = await api('PATCH', `/api/findings/${openFinding.id}`, { status: 'open' });
  assert.equal(reopened.status, 200);
  assert.equal(reopened.json.finding.status, 'open');

  const afterReopen = await api('GET', '/api/findings');
  assert.equal(afterReopen.json.summary.open, baseline.open);
  assert.equal(afterReopen.json.summary.resolved, baseline.resolved);

  const invalidStatus = await api('PATCH', `/api/findings/${openFinding.id}`, { status: 'closed' });
  assert.equal(invalidStatus.status, 400);
  assert.match(invalidStatus.json.error, /Status must be "open" or "resolved"/);

  const missingFinding = await api('PATCH', '/api/findings/fnd_does_not_exist', { status: 'resolved' });
  assert.equal(missingFinding.status, 404);
});

test('CSV and JSON exports match inventory totals and do not include secrets', async () => {
  const inventory = await api('GET', '/api/assets?pageSize=500');
  assert.equal(inventory.status, 200);
  const total = inventory.json.total;
  assert.ok(total >= 50);

  const exportedJson = await api('GET', '/api/export/assets.json');
  assert.equal(exportedJson.status, 200);
  assert.match(exportedJson.headers.get('content-disposition') ?? '', /attachment; filename="sightline-inventory-\d{4}-\d{2}-\d{2}\.json"/);
  assert.equal(exportedJson.json.count, total);
  assert.equal(exportedJson.json.assets.length, total);
  assert.equal(typeof exportedJson.json.exportedAt, 'string');
  assert.match(exportedJson.json.generator, /Sightline/i);
  assert.equal(exportedJson.text.includes('sightline-ro-demo'), false);

  const exportedCsv = await api('GET', '/api/export/assets.csv');
  assert.equal(exportedCsv.status, 200);
  assert.match(exportedCsv.headers.get('content-type') ?? '', /text\/csv/);
  assert.equal(Number(exportedCsv.headers.get('x-total-count')), total);
  assert.ok(exportedCsv.text.startsWith('\uFEFF'));
  const csvRows = parseCsv(exportedCsv.text.replace(/^\uFEFF/, ''));
  assert.equal(csvRows[0][0], 'Asset ID');
  assert.ok(csvRows[0].includes('Hostname'));
  assert.equal(csvRows.length - 1, total);
  assert.equal(exportedCsv.text.includes('sightline-ro-demo'), false);

  const printerInventory = await api('GET', '/api/assets?type=printer&pageSize=500');
  assert.equal(printerInventory.status, 200);
  const printers = printerInventory.json.total;
  assert.ok(printers >= 1);

  const filteredJson = await api('GET', '/api/export/assets.json?type=printer');
  assert.equal(filteredJson.status, 200);
  assert.equal(filteredJson.json.count, printers);
  assert.equal(filteredJson.json.assets.length, printers);
  assert.ok(filteredJson.json.assets.every((asset: any) => asset.type === 'printer'));

  const filteredCsv = await api('GET', '/api/export/assets.csv?type=printer');
  assert.equal(filteredCsv.status, 200);
  assert.equal(Number(filteredCsv.headers.get('x-total-count')), printers);
  const filteredRows = parseCsv(filteredCsv.text.replace(/^\uFEFF/, ''));
  assert.equal(filteredRows.length - 1, printers);
});

test('scan endpoint rejects unsafe or invalid requests and completes a demo scan', async () => {
  const invalidCases: { body: Record<string, unknown>; pattern: RegExp }[] = [
    { body: { mode: 'live' }, pattern: /Target is required/ },
    { body: { target: '8.8.8.8', mode: 'live', profile: 'quick', protocols: ['snmp'] }, pattern: /private networks/i },
    { body: { target: '10.0.0.0/16', mode: 'live', profile: 'quick', protocols: ['snmp'] }, pattern: /limited to 256 addresses/i },
    { body: { target: 'server.example.local', mode: 'live', profile: 'quick', protocols: ['snmp'] }, pattern: /Hostnames are not supported/i },
    { body: { target: '10.250.1.0/24', mode: 'live', profile: 'custom', protocols: ['ftp'] }, pattern: /at least one collection protocol/i },
  ];

  for (const { body, pattern } of invalidCases) {
    const res = await api('POST', '/api/scans', body);
    assert.equal(res.status, 400, `Expected 400 for ${JSON.stringify(body)}`);
    assert.match(res.json.error, pattern);
  }

  const created = await api('POST', '/api/scans', {
    name: 'API test demo sweep',
    target: '10.250.30.0/24',
    mode: 'demo',
    profile: 'quick',
    protocols: ['snmp'],
  });
  assert.equal(created.status, 201);
  const scan = created.json.scan;
  assert.equal(scan.mode, 'demo');
  assert.equal(scan.target, '10.250.30.0/24');
  assert.deepEqual(scan.protocols, ['snmp']);

  let finished = scan;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const polled = await api('GET', `/api/scans/${scan.id}`);
    assert.equal(polled.status, 200);
    finished = polled.json;
    if (finished.status === 'completed' || finished.status === 'failed') break;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }

  assert.equal(finished.status, 'completed');
  assert.ok(finished.discovered > 0);
  assert.ok(finished.logs.some((entry: any) => JSON.stringify(entry).includes('Demo lab mode')));
});
