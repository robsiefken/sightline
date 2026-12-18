import assert from 'node:assert/strict';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { hostCountHint, scanTargetHint, scheduleTargetHint } from '../src/lib/api';
import { isPrivateIp, isValidHostname } from '../shared/network';
import { resolveTargets } from '../server/collectors/network';
import { formatMissingCloudResourceNote } from '../server/collectors/cloud';
import { collectWindowsWithFallback, getWindowsScannerPayload, handleWindowsScannerResult, renderWindowsScannerBootstrap, renderWindowsScannerScript, windowsScannerCollect, windowsScannerFactFromData } from '../server/collectors/windows-scanner';

const ROOT = path.resolve(import.meta.dirname, '..');

let server: ChildProcess | null = null;
let serverLog = '';
let dataDir = '';
let baseUrl = '';
let sessionCookie = '';

type ApiResponse = {
  status: number;
  headers: Headers;
  text: string;
  json: any;
};

function sessionCookieFrom(headers: Headers): string | null {
  const setCookies = typeof headers.getSetCookie === 'function'
    ? headers.getSetCookie()
    : [headers.get('set-cookie')].filter((value): value is string => !!value);
  for (const raw of setCookies) {
    const match = /^sightline_session=([^;]*)/.exec(raw);
    if (match) return match[1] ? `sightline_session=${match[1]}` : '';
  }
  return null;
}

async function request(method: string, route: string, body?: unknown, cookie = sessionCookie, extraHeaders: Record<string, string> = {}): Promise<ApiResponse & { nextCookie: string | null }> {
  const headers: Record<string, string> = { ...extraHeaders };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (cookie) headers.Cookie = cookie;
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers,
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
  return { status: res.status, headers: res.headers, text, json, nextCookie: sessionCookieFrom(res.headers) };
}

async function api(method: string, route: string, body?: unknown): Promise<ApiResponse> {
  const res = await request(method, route, body);
  if (res.nextCookie !== null) sessionCookie = res.nextCookie;
  return res;
}

async function loginCookie(username: string, password: string, extraHeaders: Record<string, string> = {}): Promise<string> {
  const res = await request('POST', '/api/auth/login', { username, password }, '', extraHeaders);
  assert.equal(res.status, 200);
  assert.ok(res.nextCookie);
  return res.nextCookie!;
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
      const res = await fetch(`${baseUrl}/api/auth/status`);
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

function markDemo(table: 'credentials' | 'cloud_accounts' | 'schedules', id: string): void {
  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    db.prepare(`UPDATE ${table} SET is_demo = 1 WHERE id = ?`).run(id);
  } finally {
    db.close();
  }
}

async function startCloudSyncServer(stateFile: string, dataDir: string): Promise<{
  call: (method: string, route: string, body?: unknown) => Promise<{ status: number; json: any; text: string }>;
  stop: () => Promise<void>;
}> {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ['--import', 'tsx', '--import', './tests/cloud-fetch-mock.mjs', 'server/index.ts'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      SIGHTLINE_DATA_DIR: dataDir,
      SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64),
      CLOUD_MOCK_STATE_FILE: stateFile,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  child.stdout?.on('data', (chunk) => { log += chunk.toString(); });
  child.stderr?.on('data', (chunk) => { log += chunk.toString(); });
  const stop = async () => {
    if (child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          child.kill('SIGKILL');
          resolve();
        }, 3000);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  };
  try {
    const deadline = Date.now() + 20000;
    let ready = false;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) throw new Error(`Cloud sync test server exited early with code ${child.exitCode}.\n${log}`);
      try {
        const res = await fetch(`${url}/api/auth/status`);
        if (res.ok) {
          ready = true;
          break;
        }
      } catch {
        // Server is still starting.
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    if (!ready) throw new Error(`Cloud sync test server did not become ready in 20000 ms.\n${log}`);
    const setup = await fetch(`${url}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'cloud-admin@example.com', displayName: 'Cloud Admin', password: 'Cloud-Test-Password-1!' }),
    });
    if (setup.status !== 201) throw new Error(`Cloud sync test setup failed with status ${setup.status}: ${await setup.text()}`);
    const cookie = sessionCookieFrom(setup.headers);
    assert.ok(cookie);
    const call = async (method: string, route: string, body?: unknown) => {
      const res = await fetch(`${url}${route}`, {
        method,
        headers: {
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
          Cookie: cookie!,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      const text = await res.text();
      let json: any = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        // Leave json null for non-JSON responses.
      }
      return { status: res.status, json, text };
    };
    return { call, stop };
  } catch (err) {
    await stop();
    throw err;
  }
}

function createTestFinding(assetId: string): void {
  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    db.prepare(`
      INSERT INTO findings (id, asset_id, title, description, severity, category, remediation, status, detected_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run('fnd_api_test_open', assetId, 'API test finding', 'Finding created for API tests.', 'high', 'Configuration', 'Review the device.', 'open', new Date().toISOString());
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
  server = spawn(process.execPath, ['--import', 'tsx', '--import', './tests/dns-mock.mjs', 'server/index.ts'], {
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
  const firstStatus = await fetch(`${baseUrl}/api/auth/status`).then((res) => res.json());
  assert.equal(firstStatus.needsSetup, true);
  const weakSetup = await fetch(`${baseUrl}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin@example.com', displayName: 'API Admin', password: 'weak-password' }),
  });
  assert.equal(weakSetup.status, 400);
  const setup = await fetch(`${baseUrl}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin@example.com', displayName: 'API Admin', password: 'Api-Test-Password-1!' }),
  });
  assert.equal(setup.status, 201);
  sessionCookie = sessionCookieFrom(setup.headers) ?? '';
  assert.ok(sessionCookie);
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

// Tests share one server. The scan test creates demo assets and a finding for later tests.

test('health returns an empty workspace and protocol status', async () => {
  // The Windows updater calls this endpoint without signing in.
  const anon = await request('GET', '/api/health', undefined, '');
  assert.equal(anon.status, 200);
  assert.equal(anon.json.ok, true);
  assert.equal(anon.json.name, 'Sightline');
  assert.equal('counts' in anon.json, false);
  assert.equal('protocolHealth' in anon.json, false);

  const res = await api('GET', '/api/health');
  assert.equal(res.status, 200);
  assert.equal(res.json.ok, true);
  for (const key of ['assets', 'scans', 'credentials', 'cloudAccounts', 'schedules', 'findings', 'activity']) {
    assert.equal(res.json.counts[key], 0, `Expected ${key} to be empty`);
  }
  assert.deepEqual(res.json.protocolHealth.map((item: any) => item.key), ['snmp', 'wmi', 'ssh', 'cloud']);
  const wmi = res.json.protocolHealth.find((item: any) => item.key === 'wmi');
  assert.equal(wmi.status, 'needs_setup');
  assert.match(wmi.detail, /WMI transport/);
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
  const createdCredential = await api('POST', '/api/credentials', {
    name: 'API test sample profile',
    kind: 'snmp_v2c',
    hostHint: '10.10.10.0/24',
    fields: { port: '161' },
    secret: { community: 'api-test-sample-community' },
  });
  assert.equal(createdCredential.status, 201);
  const sampleCredential = createdCredential.json.credential;
  markDemo('credentials', sampleCredential.id);
  const testRes = await api('POST', `/api/credentials/${sampleCredential.id}/test`, { host: '10.10.10.10' });
  assert.equal(testRes.status, 400);
  assert.match(testRes.json.error, /sample profile/i);
  assert.equal((await api('DELETE', `/api/credentials/${sampleCredential.id}`)).status, 200);

  const hostCredentialRes = await api('POST', '/api/credentials', {
    name: 'API test hostname profile',
    kind: 'ssh_password',
    hostHint: 'localhost',
    username: 'api-test',
    fields: { port: '65534' },
    secret: { password: 'api-test-password' },
  });
  assert.equal(hostCredentialRes.status, 201);
  const hostCredential = hostCredentialRes.json.credential;
  const hostTest = await api('POST', `/api/credentials/${hostCredential.id}/test`, {});
  assert.equal(hostTest.status, 200);
  assert.equal(hostTest.json.ok, false);
  assert.match(hostTest.json.message, /127\.0\.0\.1:65534/);
  const fqdnTest = await api('POST', `/api/credentials/${hostCredential.id}/test`, { host: '  LOCALHOST. ' });
  assert.equal(fqdnTest.status, 200);
  assert.match(fqdnTest.json.message, /127\.0\.0\.1:65534/);
  for (const [body, pattern] of [
    [{ host: '8.8.8.8' }, /private networks/i],
    [{ host: 'bad host!' }, /valid hostname/i],
    [{ host: '10.250.1.0/24' }, /single target/i],
    [{ host: 'missing-host.invalid' }, /Could not resolve/i],
  ] as [{ host: string }, RegExp][]) {
    const invalidTest = await api('POST', `/api/credentials/${hostCredential.id}/test`, body);
    assert.equal(invalidTest.status, 400, JSON.stringify(body));
    assert.match(invalidTest.json.error, pattern);
  }
  assert.equal((await api('DELETE', `/api/credentials/${hostCredential.id}`)).status, 200);

  const createdCloud = await api('POST', '/api/cloud', {
    provider: 'aws',
    name: 'API test sample cloud',
    fields: { accessKeyId: 'AKIAAPITEST123456789', secretAccessKey: 'api-test-sample-secret' },
  });
  assert.equal(createdCloud.status, 201);
  const sampleCloud = createdCloud.json.account;
  markDemo('cloud_accounts', sampleCloud.id);
  const syncRes = await api('POST', `/api/cloud/${sampleCloud.id}/sync`, {});
  assert.equal(syncRes.status, 400);
  assert.match(syncRes.json.error, /sample cloud account/i);
  assert.equal((await api('DELETE', `/api/cloud/${sampleCloud.id}`)).status, 200);

  const health = await api('GET', '/api/health');
  assert.equal(health.status, 200);
  assert.equal(health.json.ok, true);
});

test('schedules validate targets, block sample changes and support pause, resume and delete', async () => {
  const listed = await api('GET', '/api/schedules');
  assert.equal(listed.status, 200);
  assert.equal(listed.json.items.length, 0);

  const sampleCreated = await api('POST', '/api/schedules', {
    name: 'API test sample schedule',
    target: '10.250.20.0/24',
    mode: 'live',
    profile: 'quick',
    protocols: ['snmp'],
    cadence: 'daily',
  });
  assert.equal(sampleCreated.status, 201);
  const sample = sampleCreated.json.schedule;
  markDemo('schedules', sample.id);

  const sampleToggle = await api('PATCH', `/api/schedules/${sample.id}`, { enabled: true });
  assert.equal(sampleToggle.status, 400);
  assert.match(sampleToggle.json.error, /sample schedule/i);
  assert.equal((await api('DELETE', `/api/schedules/${sample.id}`)).status, 200);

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

  const badHostname = await api('POST', '/api/schedules', {
    name: 'API test bad hostname', target: 'not a host', mode: 'live', profile: 'quick', protocols: ['snmp'], cadence: 'daily',
  });
  assert.equal(badHostname.status, 400);
  assert.match(badHostname.json.error, /valid hostname/);

  const hostSchedule = await api('POST', '/api/schedules', {
    name: 'API test hostname schedule', target: 'localhost', mode: 'live', profile: 'quick', protocols: ['snmp'], cadence: 'daily',
  });
  assert.equal(hostSchedule.status, 201);
  assert.equal(hostSchedule.json.schedule.target, 'localhost');
  assert.equal((await api('DELETE', `/api/schedules/${hostSchedule.json.schedule.id}`)).status, 200);

  const largeSchedule = await api('POST', '/api/schedules', {
    name: 'API test large subnet schedule', target: '10.250.20.0/23', mode: 'live', profile: 'quick', protocols: ['snmp'], cadence: 'daily',
  });
  assert.equal(largeSchedule.status, 201);
  assert.equal(largeSchedule.json.schedule.target, '10.250.20.0/23');
  assert.equal((await api('DELETE', `/api/schedules/${largeSchedule.json.schedule.id}`)).status, 200);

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
  assert.equal(finalList.json.items.length, 0);
});

test('hostname validation, DNS lookup and private address edges are handled', async () => {
  for (const name of ['localhost', 'server.example.local', 'Server-01.Example.COM.', 'xn--bcher-kva.example', '123.example.com']) {
    assert.equal(isValidHostname(name), true, name);
  }
  for (const name of [
    '', '   ', 'not a host', '-bad.example', 'bad-.example', 'bad..example', 'bad_host', '127.0.0.1', 'localhost..',
    `${'a'.repeat(64)}.example`,
    `${'a'.repeat(61)}.${'b'.repeat(61)}.${'c'.repeat(61)}.${'d'.repeat(61)}.example`,
  ]) {
    assert.equal(isValidHostname(name), false, name);
  }

  for (const ip of ['10.0.0.1', '10.255.255.255', '127.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.0.1', '169.254.1.1', '100.64.0.1', '100.127.255.255']) {
    assert.equal(isPrivateIp(ip), true, ip);
  }
  for (const ip of [
    '8.8.8.8', '9.255.255.255', '11.0.0.1', '172.15.255.255', '172.32.0.1', '192.169.1.1', '169.253.1.1',
    '100.63.255.255', '100.128.0.1', '0.0.0.0', '255.255.255.255', '127..0.1', '127.0.0.1 ', ' 127.0.0.1',
    '127.0.0', '127.0.0.256', '127.0.0.1.1', 'abc.def.ghi.jkl', '127.0.0.-1',
  ]) {
    assert.equal(isPrivateIp(ip), false, ip);
  }

  const originalLookup = dns.lookup;
  dns.lookup = (async (hostname: string) => {
    if (hostname === 'public.example') return [{ address: '93.184.216.34', family: 4 }];
    if (hostname === 'mixed.example') return [{ address: '10.0.0.5', family: 4 }, { address: '8.8.8.8', family: 4 }];
    if (hostname === 'multi.example') return [{ address: '10.0.0.5', family: 4 }, { address: '10.0.0.5', family: 4 }];
    if (hostname === 'too-many.example') {
      return Array.from({ length: 257 }, (_, index) => ({ address: `10.0.${Math.floor(index / 250)}.${index % 250}`, family: 4 }));
    }
    throw new Error('getaddrinfo ENOTFOUND');
  }) as unknown as typeof dns.lookup;
  try {
    await assert.rejects(() => resolveTargets('public.example', { privateOnly: true }), /private networks/);
    await assert.rejects(() => resolveTargets('mixed.example', { privateOnly: true }), /private networks/);
    await assert.rejects(() => resolveTargets('missing.example', { privateOnly: true }), /Could not resolve/);
    const multi = await resolveTargets('multi.example', { privateOnly: true });
    assert.equal(multi.kind, 'hostname');
    assert.deepEqual(multi.targets, ['10.0.0.5']);
    const many = await resolveTargets('too-many.example');
    assert.equal(many.targets.length, 257);
    const demoPublic = await resolveTargets('public.example');
    assert.deepEqual(demoPublic.targets, ['93.184.216.34']);
  } finally {
    dns.lookup = originalLookup;
  }

  const local = await resolveTargets('LOCALHOST.', { privateOnly: true });
  assert.equal(local.kind, 'hostname');
  assert.deepEqual(local.targets, ['127.0.0.1']);
  await assert.rejects(() => resolveTargets('not a host', { privateOnly: true }), /valid hostname/);
  await assert.rejects(() => resolveTargets('8.8.8.8', { privateOnly: true }), /private networks/);
  const largeBlock = await resolveTargets('10.0.0.0/23', { privateOnly: true });
  assert.equal(largeBlock.kind, 'cidr');
  assert.equal(largeBlock.targets.length, 510);
  const largeRange = await resolveTargets('10.0.0.1-10.0.1.254', { privateOnly: true });
  assert.equal(largeRange.kind, 'range');
  assert.equal(largeRange.targets.length, 510);

  assert.deepEqual(hostCountHint('localhost'), { count: 1, hostname: true });
  assert.deepEqual(hostCountHint(' LOCALHOST. '), { count: 1, hostname: true });
  for (const bad of ['bad host!', '-bad.example', 'bad-.example', 'localhost..', '10.0.0.0/24abc']) {
    assert.deepEqual(hostCountHint(bad), { count: 0, error: 'Enter a valid hostname or FQDN, for example server.example.local.' }, bad);
  }
  assert.deepEqual(hostCountHint('10.0.0.0/24'), { count: 254 });
  assert.deepEqual(hostCountHint('10.0.0.0/23'), { count: 510 });
  assert.deepEqual(hostCountHint('10.0.0.0/16'), { count: 65534 });
  assert.deepEqual(hostCountHint('10.0.0.1-10.0.1.254'), { count: 510 });
  assert.equal(hostCountHint('10.0.0.20-10.0.0.10').error, 'Invalid IP range. Example: 192.168.10.20-192.168.10.60.');
  assert.equal(hostCountHint('10.0.0.256').error, 'Invalid IPv4 address. Example: 192.168.10.25.');

  const scanHostHint = 'Hostname or FQDN will be resolved on the server. Live scans must resolve to private IPv4 addresses.';
  const scheduleHostHint = 'Hostname or FQDN will be resolved at the start of each run. Live runs must resolve to private IPv4 addresses.';
  for (const name of ['localhost', ' LOCALHOST. ', 'public-host.test', 'server.example.local']) {
    assert.equal(scanTargetHint(name), scanHostHint, `scan hint for ${name}`);
    assert.equal(scheduleTargetHint(name), scheduleHostHint, `schedule hint for ${name}`);
  }
  assert.equal(scanTargetHint(''), 'IPv4 address, hostname or FQDN, range (192.168.10.20-60) or CIDR block.');
  assert.equal(scheduleTargetHint(''), 'IPv4 address, hostname or FQDN, range or CIDR block.');
  assert.equal(scanTargetHint('bad host!'), undefined);
  assert.equal(scheduleTargetHint('bad host!'), undefined);
  assert.equal(scanTargetHint('8.8.8.8'), '1 address will be probed · TCP sweep covers 29 common service ports.');
  assert.equal(scheduleTargetHint('10.0.0.0/24'), '254 addresses per run');
});

test('scan endpoint rejects unsafe or invalid requests and completes a demo scan', async () => {
  const invalidCases: { body: Record<string, unknown>; pattern: RegExp }[] = [
    { body: { mode: 'live' }, pattern: /Target is required/ },
    { body: { target: '8.8.8.8', mode: 'live', profile: 'quick', protocols: ['snmp'] }, pattern: /private networks/i },
    { body: { target: 'bad host!', mode: 'live', profile: 'quick', protocols: ['snmp'] }, pattern: /valid hostname/i },
    { body: { target: 'missing-host.invalid', mode: 'live', profile: 'quick', protocols: ['snmp'] }, pattern: /Could not resolve/ },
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

  // A live scan can target a hostname. The server resolves it to a private IPv4 address.
  const hostCreated = await api('POST', '/api/scans', {
    name: 'API test localhost live scan', target: 'localhost', mode: 'live', profile: 'quick', protocols: ['snmp'],
  });
  assert.equal(hostCreated.status, 201);
  const hostScan = hostCreated.json.scan;
  assert.equal(hostScan.target, 'localhost');
  let hostFinished = hostScan;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const polled = await api('GET', `/api/scans/${hostScan.id}`);
    assert.equal(polled.status, 200);
    hostFinished = polled.json;
    if (hostFinished.status === 'completed' || hostFinished.status === 'failed') break;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  assert.equal(hostFinished.status, 'completed');
  assert.ok(hostFinished.logs.some((entry: any) => JSON.stringify(entry).includes('resolved to 127.0.0.1')));
});

test('hostname targets resolve safely in live scans and schedules', async () => {
  const scanBody = (target: string) => ({
    name: `API test hostname scan ${target}`, target, mode: 'live', profile: 'quick', protocols: ['snmp'],
  });
  const scheduleBody = (target: string) => ({
    name: `API test hostname schedule ${target}`, target, mode: 'live', profile: 'quick', protocols: ['snmp'], cadence: 'daily',
  });

  const privateScan = await api('POST', '/api/scans', scanBody('private-host.test'));
  assert.equal(privateScan.status, 201);
  const scan = privateScan.json.scan;
  assert.equal(scan.target, 'private-host.test');
  let finished = scan;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const polled = await api('GET', `/api/scans/${scan.id}`);
    assert.equal(polled.status, 200);
    finished = polled.json;
    if (finished.status === 'completed' || finished.status === 'failed') break;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  assert.equal(finished.status, 'completed');
  assert.ok(finished.logs.some((entry: any) => JSON.stringify(entry).includes('private-host.test resolved to 10.0.0.42')));

  for (const target of ['public-host.test', 'mixed-host.test']) {
    const rejectedScan = await api('POST', '/api/scans', scanBody(target));
    assert.equal(rejectedScan.status, 400, target);
    assert.match(rejectedScan.json.error, /Hostnames must resolve to private IPv4 addresses/i);
    const rejectedSchedule = await api('POST', '/api/schedules', scheduleBody(target));
    assert.equal(rejectedSchedule.status, 400, target);
    assert.match(rejectedSchedule.json.error, /Hostnames must resolve to private IPv4 addresses/i);
  }

  const failedScan = await api('POST', '/api/scans', scanBody('missing-host.test'));
  assert.equal(failedScan.status, 400);
  assert.match(failedScan.json.error, /Could not resolve missing-host.test/);
  const failedSchedule = await api('POST', '/api/schedules', scheduleBody('missing-host.test'));
  assert.equal(failedSchedule.status, 400);
  assert.match(failedSchedule.json.error, /Could not resolve missing-host.test/);

  const privateSchedule = await api('POST', '/api/schedules', scheduleBody('private-host.test'));
  assert.equal(privateSchedule.status, 201);
  assert.equal(privateSchedule.json.schedule.target, 'private-host.test');
  assert.equal((await api('DELETE', `/api/schedules/${privateSchedule.json.schedule.id}`)).status, 200);
});

test('a due schedule with a private hostname resolves it and logs the address', async () => {
  const scheduleName = 'Due private hostname schedule';
  const created = await api('POST', '/api/schedules', {
    name: scheduleName, target: 'private-host.test', mode: 'live', profile: 'quick', protocols: ['snmp'], cadence: 'hourly',
  });
  assert.equal(created.status, 201);
  const scheduleId = created.json.schedule.id;
  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    db.prepare('UPDATE schedules SET next_run = ? WHERE id = ?').run(new Date(Date.now() - 60000).toISOString(), scheduleId);
  } finally {
    db.close();
  }

  let scheduledScan: any = null;
  const deadline = Date.now() + 45000;
  while (Date.now() < deadline) {
    const list = await api('GET', '/api/scans');
    assert.equal(list.status, 200);
    const found = list.json.items.find((scan: any) => scan.name === scheduleName);
    if (found) {
      const polled = await api('GET', `/api/scans/${found.id}`);
      assert.equal(polled.status, 200);
      scheduledScan = polled.json;
      if (scheduledScan.status === 'completed' || scheduledScan.status === 'failed') break;
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  assert.ok(scheduledScan, 'The scheduler did not start the due schedule.');
  assert.equal(scheduledScan.target, 'private-host.test');
  assert.equal(scheduledScan.status, 'completed');
  assert.ok(scheduledScan.logs.some((entry: any) => JSON.stringify(entry).includes('private-host.test resolved to 10.0.0.42')));
  assert.equal((await api('DELETE', `/api/schedules/${scheduleId}`)).status, 200);
});

test('findings resolve and reopen, update summary counts and validate input', async () => {
  const inventory = await api('GET', '/api/assets?pageSize=1');
  assert.equal(inventory.status, 200);
  assert.ok(inventory.json.items.length > 0);
  createTestFinding(inventory.json.items[0].id);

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
  const community = 'export-test-community-7c1d';
  const secretProfile = await api('POST', '/api/credentials', {
    name: 'Export check SNMP profile',
    kind: 'snmp_v2c',
    hostHint: '10.250.40.0/24',
    fields: { port: '161' },
    secret: { community },
  });
  assert.equal(secretProfile.status, 201);
  const secretProfileId = secretProfile.json.credential.id;

  const inventory = await api('GET', '/api/assets?pageSize=500');
  assert.equal(inventory.status, 200);
  const total = inventory.json.total;
  assert.ok(total >= 4);

  const exportedJson = await api('GET', '/api/export/assets.json');
  assert.equal(exportedJson.status, 200);
  assert.match(exportedJson.headers.get('content-disposition') ?? '', /attachment; filename="sightline-inventory-\d{4}-\d{2}-\d{2}\.json"/);
  assert.equal(exportedJson.json.count, total);
  assert.equal(exportedJson.json.assets.length, total);
  assert.equal(typeof exportedJson.json.exportedAt, 'string');
  assert.match(exportedJson.json.generator, /Sightline/i);
  assert.equal(exportedJson.text.includes(community), false);

  const exportedCsv = await api('GET', '/api/export/assets.csv');
  assert.equal(exportedCsv.status, 200);
  assert.match(exportedCsv.headers.get('content-type') ?? '', /text\/csv/);
  assert.equal(Number(exportedCsv.headers.get('x-total-count')), total);
  assert.ok(exportedCsv.text.startsWith('\uFEFF'));
  const csvRows = parseCsv(exportedCsv.text.replace(/^\uFEFF/, ''));
  assert.equal(csvRows[0][0], 'Asset ID');
  assert.ok(csvRows[0].includes('Hostname'));
  assert.ok(csvRows[0].includes('Assigned to'));
  assert.equal(csvRows[0].includes('Owner'), false);
  assert.equal(csvRows.length - 1, total);
  assert.equal(exportedCsv.text.includes(community), false);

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

  const removed = await api('DELETE', `/api/credentials/${secretProfileId}`);
  assert.equal(removed.status, 200);
});

test('auth setup is guarded, APIs require sign-in and sessions can end', async () => {
  const statusAnon = await request('GET', '/api/auth/status', undefined, '');
  assert.equal(statusAnon.status, 200);
  assert.equal(statusAnon.json.needsSetup, false);
  assert.equal(statusAnon.json.authenticated, false);

  const statusAdmin = await api('GET', '/api/auth/status');
  assert.equal(statusAdmin.status, 200);
  assert.equal(statusAdmin.json.authenticated, true);
  assert.equal(statusAdmin.json.user.username, 'admin@example.com');
  assert.ok(statusAdmin.json.user.permissions.includes('users.manage'));

  const unauthAssets = await request('GET', '/api/assets', undefined, '');
  assert.equal(unauthAssets.status, 401);
  const unauthHealth = await request('GET', '/api/health', undefined, '');
  assert.equal(unauthHealth.status, 200);
  assert.equal(unauthHealth.json.ok, true);
  assert.equal('counts' in unauthHealth.json, false);

  const secondSetup = await request('POST', '/api/auth/setup', { username: 'other@example.com', displayName: 'Other Admin', password: 'Another-Password-1!' }, '');
  assert.equal(secondSetup.status, 400);
  assert.match(secondSetup.json.error, /Setup is already complete/);

  const badLogin = await request('POST', '/api/auth/login', { username: 'admin@example.com', password: 'wrong-password' }, '');
  assert.equal(badLogin.status, 401);
  assert.match(badLogin.json.error, /Invalid email or password/);

  // Repeated sign-in failures are throttled per username and address.
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const failed = await request('POST', '/api/auth/login', { username: 'ratelimit1@example.com', password: 'Wrong-Password-1!' }, '');
    assert.equal(failed.status, 401);
  }
  const throttled = await request('POST', '/api/auth/login', { username: 'ratelimit1@example.com', password: 'Wrong-Password-1!' }, '');
  assert.equal(throttled.status, 429);
  assert.match(throttled.json.error, /Too many sign-in attempts/);
  assert.equal((await request('POST', '/api/auth/login', { username: 'admin@example.com', password: 'Api-Test-Password-1!' }, '')).status, 200);

  const login = await request('POST', '/api/auth/login', { username: 'admin@example.com', password: 'Api-Test-Password-1!' }, '');
  assert.equal(login.status, 200);
  assert.ok(login.nextCookie);
  const loggedInStatus = await request('GET', '/api/auth/status', undefined, login.nextCookie ?? '');
  assert.equal(loggedInStatus.json.authenticated, true);
  const logout = await request('POST', '/api/auth/logout', undefined, login.nextCookie ?? '');
  assert.equal(logout.status, 200);
  const afterLogout = await request('GET', '/api/assets', undefined, login.nextCookie ?? '');
  assert.equal(afterLogout.status, 401);
});

test('users, custom roles and permissions are enforced across the API', async () => {
  const roles = await api('GET', '/api/roles');
  assert.equal(roles.status, 200);
  const adminRole = roles.json.items.find((role: any) => role.id === 'role_admin');
  const viewerRole = roles.json.items.find((role: any) => role.id === 'role_viewer');
  assert.ok(adminRole?.isBuiltIn);
  assert.ok(viewerRole?.isBuiltIn);
  assert.equal(adminRole.permissions.length, 8);

  const builtinPatch = await api('PATCH', '/api/roles/role_viewer', { permissions: ['inventory.view', 'users.manage'] });
  assert.equal(builtinPatch.status, 400);
  assert.match(builtinPatch.json.error, /Built-in roles cannot be changed/);
  const builtinDelete = await api('DELETE', '/api/roles/role_viewer');
  assert.equal(builtinDelete.status, 400);

  const invalidPerms = await api('POST', '/api/roles', { name: 'Bad role', permissions: ['root.everything'] });
  assert.equal(invalidPerms.status, 400);
  const emptyPerms = await api('POST', '/api/roles', { name: 'Empty role', permissions: [] });
  assert.equal(emptyPerms.status, 400);
  const manageWithoutView = await api('POST', '/api/roles', { name: 'Editors only', permissions: ['inventory.manage'] });
  assert.equal(manageWithoutView.status, 400);
  assert.match(manageWithoutView.json.error, /Edit assets also needs View inventory/);

  const roleCreated = await api('POST', '/api/roles', {
    name: 'Service Desk',
    description: 'Can view inventory and manage findings.',
    permissions: ['inventory.view', 'findings.manage'],
  });
  assert.equal(roleCreated.status, 201);
  const customRole = roleCreated.json.role;
  assert.equal(customRole.isBuiltIn, false);
  assert.deepEqual(customRole.permissions, ['inventory.view', 'findings.manage']);

  const dupRole = await api('POST', '/api/roles', { name: 'service desk', permissions: ['inventory.view'] });
  assert.equal(dupRole.status, 409);

  const tempRole = await api('POST', '/api/roles', { name: 'Temp Role', permissions: ['discovery.view'] });
  assert.equal(tempRole.status, 201);
  assert.equal((await api('DELETE', `/api/roles/${tempRole.json.role.id}`)).status, 200);

  const viewerCreated = await api('POST', '/api/users', {
    username: 'viewer1@example.com',
    displayName: 'Viewer One',
    roleId: 'role_viewer',
    password: 'Viewer-Password-1!',
  });
  assert.equal(viewerCreated.status, 201);
  const viewer = viewerCreated.json.user;
  assert.equal(viewer.username, 'viewer1@example.com');
  assert.equal(viewer.roleName, 'Viewer');
  assert.equal('password_hash' in viewer, false);

  const dupUser = await api('POST', '/api/users', {
    username: 'viewer1@example.com', displayName: 'Other Viewer', roleId: 'role_viewer', password: 'Viewer-Password-2!',
  });
  assert.equal(dupUser.status, 409);
  const nonEmail = await api('POST', '/api/users', {
    username: 'viewer2', displayName: 'No Email', roleId: 'role_viewer', password: 'Viewer-Password-3!',
  });
  assert.equal(nonEmail.status, 400);
  assert.match(nonEmail.json.error, /valid email address/);
  const dupCase = await api('POST', '/api/users', {
    username: '  VIEWER1@EXAMPLE.COM ', displayName: 'Other Viewer', roleId: 'role_viewer', password: 'Viewer-Password-2!',
  });
  assert.equal(dupCase.status, 409);
  for (const badEmail of ['', 'no-at.example.com', 'a@b', 'a@.com', 'a@b.', 'a b@example.com', 'a@@example.com', `${'a'.repeat(250)}@example.com`]) {
    const bad = await api('POST', '/api/users', {
      username: badEmail, displayName: 'Bad Email', roleId: 'role_viewer', password: 'Bad-Email-Password-1!',
    });
    assert.equal(bad.status, 400, `Expected ${badEmail || 'empty email'} to fail`);
    assert.match(bad.json.error, /valid email address/);
  }
  const badUser = await api('POST', '/api/users', { username: 'x', displayName: '', roleId: 'missing', password: 'short' });
  assert.equal(badUser.status, 400);
  const weakPasswords = ['Ab1!xyz', 'lowercase-pass-1!', 'UPPERCASE-PASS-1!', 'NoNumber-Pass!', 'NoSymbolPass1'];
  for (const [index, password] of weakPasswords.entries()) {
    const weak = await api('POST', '/api/users', {
      username: `weakpass${index}@example.com`, displayName: 'Weak Password', roleId: 'role_viewer', password,
    });
    assert.equal(weak.status, 400);
    assert.match(weak.json.error, /must be at least 8 characters and include 1 uppercase letter, 1 lowercase letter, 1 number and 1 symbol/);
  }
  const tooLong = await api('POST', '/api/users', {
    username: 'longpass@example.com', displayName: 'Long Password', roleId: 'role_viewer', password: `Aa1!${'a'.repeat(200)}`,
  });
  assert.equal(tooLong.status, 400);
  assert.match(tooLong.json.error, /200 characters or fewer/);

  const deskCreated = await api('POST', '/api/users', {
    username: 'desk1@example.com', displayName: 'Desk One', roleId: customRole.id, password: 'Desk-Password-1!',
  });
  assert.equal(deskCreated.status, 201);

  const roleInUse = await api('DELETE', `/api/roles/${customRole.id}`);
  assert.equal(roleInUse.status, 400);
  assert.match(roleInUse.json.error, /Move users to another role/);

  const weakUpdate = await api('PATCH', `/api/users/${viewer.id}`, { password: 'weak-password-1!' });
  assert.equal(weakUpdate.status, 400);
  assert.match(weakUpdate.json.error, /New password must be at least 8 characters/);

  const viewerCookie = await loginCookie('  Viewer1@Example.com  ', 'Viewer-Password-1!');
  assert.equal((await request('GET', '/api/overview', undefined, viewerCookie)).status, 200);
  assert.equal((await request('GET', '/api/assets', undefined, viewerCookie)).status, 200);
  assert.equal((await request('GET', '/api/findings', undefined, viewerCookie)).status, 200);
  assert.equal((await request('GET', '/api/users', undefined, viewerCookie)).status, 403);
  assert.equal((await request('GET', '/api/scans', undefined, viewerCookie)).status, 403);
  assert.equal((await request('GET', '/api/credentials', undefined, viewerCookie)).status, 403);
  assert.equal((await request('POST', '/api/credentials', { name: 'Denied', kind: 'snmp_v2c', secret: { community: 'x' } }, viewerCookie)).status, 403);
  assert.equal((await request('POST', '/api/scans', { target: '10.250.50.0/24', mode: 'demo' }, viewerCookie)).status, 403);
  assert.equal((await request('PATCH', '/api/findings/fnd_api_test_open', { status: 'resolved' }, viewerCookie)).status, 403);
  assert.equal((await request('PATCH', `/api/users/${viewer.id}`, { displayName: 'Hacked' }, viewerCookie)).status, 403);

  const deskCookie = await loginCookie('desk1@example.com', 'Desk-Password-1!');
  assert.equal((await request('GET', '/api/findings', undefined, deskCookie)).status, 200);
  assert.equal((await request('GET', '/api/scans', undefined, deskCookie)).status, 403);
  assert.equal((await request('PATCH', `/api/users/${viewer.id}`, { displayName: 'Denied' }, deskCookie)).status, 403);
  assert.equal((await request('PATCH', '/api/assets/ast_denied', { owner: 'Hacked' }, deskCookie)).status, 403);
  const resolveByDesk = await request('PATCH', '/api/findings/fnd_api_test_open', { status: 'resolved' }, deskCookie);
  assert.equal(resolveByDesk.status, 200);
  assert.equal((await api('PATCH', '/api/findings/fnd_api_test_open', { status: 'open' })).status, 200);

  // Role changes apply to existing sessions on their next request.
  const roleUpdated = await api('PATCH', `/api/roles/${customRole.id}`, {
    name: 'Service Desk',
    description: 'Views inventory and discovery.',
    permissions: ['inventory.view', 'discovery.view'],
  });
  assert.equal(roleUpdated.status, 200);
  assert.deepEqual(roleUpdated.json.role.permissions, ['inventory.view', 'discovery.view']);
  assert.equal((await request('GET', '/api/scans', undefined, deskCookie)).status, 200);
  assert.equal((await request('PATCH', '/api/findings/fnd_api_test_open', { status: 'resolved' }, deskCookie)).status, 403);

  // Disabling a user ends their sessions and blocks new sign-ins.
  const disableViewer = await api('PATCH', `/api/users/${viewer.id}`, { enabled: false });
  assert.equal(disableViewer.status, 200);
  assert.equal(disableViewer.json.user.enabled, false);
  assert.equal((await request('GET', '/api/assets', undefined, viewerCookie)).status, 401);
  const disabledLogin = await request('POST', '/api/auth/login', { username: 'viewer1@example.com', password: 'Viewer-Password-1!' }, '');
  assert.equal(disabledLogin.status, 403);

  const adminUser = (await api('GET', '/api/users')).json.items.find((item: any) => item.username === 'admin@example.com');
  assert.ok(adminUser);
  assert.equal((await api('DELETE', `/api/users/${adminUser.id}`)).status, 400);
  assert.equal((await api('PATCH', `/api/users/${adminUser.id}`, { enabled: false })).status, 400);
  assert.equal((await api('PATCH', `/api/users/${adminUser.id}`, { roleId: 'role_viewer' })).status, 400);

  const admin2 = await api('POST', '/api/users', {
    username: 'admin2@example.com', displayName: 'Second Admin', roleId: 'role_admin', password: 'Second-Admin-Password-1!',
  });
  assert.equal(admin2.status, 201);
  const admin2Cookie = await loginCookie('admin2@example.com', 'Second-Admin-Password-1!');
  assert.equal((await request('GET', '/api/users', undefined, admin2Cookie)).status, 200);
  const demoteAdmin2 = await api('PATCH', `/api/users/${admin2.json.user.id}`, { roleId: 'role_viewer' });
  assert.equal(demoteAdmin2.status, 200);
  assert.equal(demoteAdmin2.json.user.roleName, 'Viewer');
  // The demoted account keeps its session, but sees the new role permissions at once.
  assert.equal((await request('GET', '/api/users', undefined, admin2Cookie)).status, 403);
  assert.equal((await request('GET', '/api/assets', undefined, admin2Cookie)).status, 200);
});

test('administrators can view and end active sessions for any user', async () => {
  const created = await api('POST', '/api/users', {
    username: 'sessions1@example.com', displayName: 'Sessions User', roleId: 'role_viewer', password: 'Sessions-Password-1!',
  });
  assert.equal(created.status, 201);
  const userId = created.json.user.id;
  const chromeUa = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const firefoxUa = 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0';
  const cookieA = await loginCookie('sessions1@example.com', 'Sessions-Password-1!', { 'User-Agent': chromeUa });
  const cookieB = await loginCookie('sessions1@example.com', 'Sessions-Password-1!', { 'User-Agent': firefoxUa });

  const list = await api('GET', `/api/users/${userId}/sessions`);
  assert.equal(list.status, 200);
  assert.equal(list.json.items.length, 2);
  for (const session of list.json.items) {
    assert.ok(session.id);
    assert.ok(session.createdAt);
    assert.ok(session.expiresAt);
    assert.equal(session.ipAddress, '127.0.0.1');
    assert.equal(session.current, false);
    assert.equal('tokenHash' in session, false);
    assert.equal('userAgent' in session, false);
  }
  assert.deepEqual(new Set(list.json.items.map((session: any) => session.browser)), new Set(['Chrome 131', 'Firefox 132']));
  assert.deepEqual(
    new Set(list.json.items.map((session: any) => `${session.browser}|${session.os}|${session.deviceType}`)),
    new Set(['Chrome 131|Windows|Desktop', 'Firefox 132|Linux|Desktop']),
  );
  assert.equal((await request('GET', `/api/users/${userId}/sessions`, undefined, cookieA)).status, 403);
  assert.equal((await request('DELETE', `/api/users/${userId}/sessions`, undefined, cookieA)).status, 403);

  const adminUser = (await api('GET', '/api/users')).json.items.find((item: any) => item.username === 'admin@example.com');
  const adminSessions = await api('GET', `/api/users/${adminUser.id}/sessions`);
  assert.equal(adminSessions.status, 200);
  assert.equal(adminSessions.json.items.filter((session: any) => session.current).length, 1);

  const endOne = await api('DELETE', `/api/users/${userId}/sessions/${list.json.items[0].id}`);
  assert.equal(endOne.status, 200);
  assert.equal(endOne.json.endedCurrent, false);
  assert.equal((await api('GET', `/api/users/${userId}/sessions`)).json.items.length, 1);
  const statusA = (await request('GET', '/api/assets', undefined, cookieA)).status;
  const statusB = (await request('GET', '/api/assets', undefined, cookieB)).status;
  assert.ok((statusA === 200 && statusB === 401) || (statusA === 401 && statusB === 200));
  const liveCookie = statusA === 200 ? cookieA : cookieB;

  const endAll = await api('DELETE', `/api/users/${userId}/sessions`);
  assert.equal(endAll.status, 200);
  assert.equal(endAll.json.ended, 1);
  assert.equal(endAll.json.endedCurrent, false);
  assert.equal((await request('GET', '/api/assets', undefined, liveCookie)).status, 401);
  assert.deepEqual((await api('GET', `/api/users/${userId}/sessions`)).json.items, []);

  assert.equal((await api('DELETE', `/api/users/${userId}/sessions/not-a-session`)).status, 404);
  assert.equal((await api('GET', '/api/users/missing-user/sessions')).status, 404);

  // Ending your own current session clears your cookie but keeps your other sessions.
  const selfCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  const selfList = await request('GET', `/api/users/${adminUser.id}/sessions`, undefined, selfCookie);
  assert.equal(selfList.status, 200);
  const current = selfList.json.items.find((session: any) => session.current);
  assert.ok(current);
  const selfEnd = await request('DELETE', `/api/users/${adminUser.id}/sessions/${current.id}`, undefined, selfCookie);
  assert.equal(selfEnd.status, 200);
  assert.equal(selfEnd.json.endedCurrent, true);
  assert.equal(selfEnd.nextCookie, '');
  assert.equal((await request('GET', '/api/assets', undefined, selfCookie)).status, 401);
  assert.equal((await api('GET', '/api/auth/status')).json.authenticated, true);
});

test('active sessions show the correct OS and device type for phones and tablets', async () => {
  const created = await api('POST', '/api/users', {
    username: 'mobile-sessions@example.com', displayName: 'Mobile Sessions', roleId: 'role_viewer', password: 'Mobile-Sessions-Password-1!',
  });
  assert.equal(created.status, 201);
  const userId = created.json.user.id;
  const agents = [
    {
      ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
      expected: 'Safari 17|iOS|Mobile',
    },
    {
      ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
      expected: 'Chrome 131|Android|Mobile',
    },
    {
      ua: 'Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
      expected: 'Safari 17|iOS|Tablet',
    },
    {
      ua: 'Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      expected: 'Chrome 131|Android|Tablet',
    },
  ];
  for (const agent of agents) {
    await loginCookie('mobile-sessions@example.com', 'Mobile-Sessions-Password-1!', { 'User-Agent': agent.ua });
  }

  const list = await api('GET', `/api/users/${userId}/sessions`);
  assert.equal(list.status, 200);
  assert.equal(list.json.items.length, agents.length);
  assert.deepEqual(
    new Set(list.json.items.map((session: any) => `${session.browser}|${session.os}|${session.deviceType}`)),
    new Set(agents.map((agent) => agent.expected)),
  );
  assert.equal((await api('DELETE', `/api/users/${userId}`)).status, 200);
});

test('signed-in users can change their own password without users.manage', async () => {
  const created = await api('POST', '/api/users', {
    username: 'selfpass1@example.com', displayName: 'Self Password', roleId: 'role_viewer', password: 'Self-Start-Password-1!',
  });
  assert.equal(created.status, 201);
  const userId = created.json.user.id;

  const anon = await request('PATCH', '/api/account/password', { password: 'Self-New-Password-1!' }, '');
  assert.equal(anon.status, 401);

  const cookie = await loginCookie('selfpass1@example.com', 'Self-Start-Password-1!');
  assert.equal((await request('GET', '/api/users', undefined, cookie)).status, 403);

  const missing = await request('PATCH', '/api/account/password', {}, cookie);
  assert.equal(missing.status, 400);
  assert.match(missing.json.error, /Enter your current password/);
  const missingNew = await request('PATCH', '/api/account/password', { currentPassword: 'Self-Start-Password-1!' }, cookie);
  assert.equal(missingNew.status, 400);
  assert.match(missingNew.json.error, /New password must be at least 8 characters/);
  const wrongCurrent = await request('PATCH', '/api/account/password', {
    currentPassword: 'Wrong-Password-1!', password: 'Self-New-Password-1!',
  }, cookie);
  assert.equal(wrongCurrent.status, 400);
  assert.match(wrongCurrent.json.error, /Current password is not correct/);
  const weak = await request('PATCH', '/api/account/password', {
    currentPassword: 'Self-Start-Password-1!', password: 'weak-password-1!',
  }, cookie);
  assert.equal(weak.status, 400);
  assert.match(weak.json.error, /New password must be at least 8 characters/);

  // Extra body fields are ignored: this endpoint only changes the password.
  const changed = await request('PATCH', '/api/account/password', {
    currentPassword: 'Self-Start-Password-1!', password: 'Self-New-Password-1!', roleId: 'role_admin', enabled: false,
  }, cookie);
  assert.equal(changed.status, 200);
  assert.ok(changed.nextCookie);

  // The old session ends, the current browser gets a new session, and permissions stay the same.
  assert.equal((await request('GET', '/api/assets', undefined, cookie)).status, 401);
  assert.equal((await request('GET', '/api/assets', undefined, changed.nextCookie ?? '')).status, 200);
  assert.equal((await request('GET', '/api/users', undefined, changed.nextCookie ?? '')).status, 403);
  assert.equal((await request('POST', '/api/auth/login', { username: 'selfpass1@example.com', password: 'Self-Start-Password-1!' }, '')).status, 401);
  assert.equal((await request('POST', '/api/auth/login', { username: 'selfpass1@example.com', password: 'Self-New-Password-1!' }, '')).status, 200);

  const users = await api('GET', '/api/users');
  const row = users.json.items.find((item: any) => item.id === userId);
  assert.equal(row.roleId, 'role_viewer');
  assert.equal(row.enabled, true);
});

test('sign-in normalizes email case and keeps legacy usernames working', async () => {
  const created = await api('POST', '/api/users', {
    username: '  Case.User@Example.COM  ', displayName: 'Case User', roleId: 'role_viewer', password: 'Case-Password-1!',
  });
  assert.equal(created.status, 201);
  assert.equal(created.json.user.username, 'case.user@example.com');
  const cookie = await loginCookie('  CASE.USER@example.com ', 'Case-Password-1!');
  assert.equal((await request('GET', '/api/auth/status', undefined, cookie)).json.user.username, 'case.user@example.com');

  // Older data can contain a username that is not an email address.
  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    db.prepare('UPDATE users SET username = ? WHERE id = ?').run('Legacy.Operator', created.json.user.id);
  } finally {
    db.close();
  }
  const legacyCookie = await loginCookie('  legacy.operator  ', 'Case-Password-1!');
  const status = await request('GET', '/api/auth/status', undefined, legacyCookie);
  assert.equal(status.json.authenticated, true);
  assert.equal(status.json.user.username, 'Legacy.Operator');
});

test('administrators can edit all device fields while technicians keep basic editing', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  const inventory = await request('GET', '/api/assets?pageSize=5', undefined, adminCookie);
  assert.equal(inventory.status, 200);
  const target = inventory.json.items[0];
  assert.ok(target);

  const patch = {
    hostname: 'edited-device.example.local',
    externalId: 'EXT-EDIT-1',
    type: 'storage',
    status: 'offline',
    criticality: 'low',
    ip: '10.250.99.99',
    mac: 'AA:BB:CC:DD:EE:FF',
    manufacturer: 'Edited Maker',
    model: 'Edited Model',
    serial: 'EDITED-SERIAL',
    os: 'EditedOS',
    osVersion: '9.9',
    loggedOnUser: 'CORP\\alice',
    firmware: '1.2.3',
    location: 'Lab B',
    department: 'QA',
    owner: 'Alex',
    subnet: '10.250.99.0/24',
    vlan: '42',
    gateway: '10.250.99.1',
    uptimeHours: 123,
    cpuModel: 'Edited CPU',
    cpuCores: 8,
    memoryGb: 16.5,
    diskGb: 512,
    cloudProvider: 'aws',
    cloudRegion: 'us-east-1',
    cloudAccountId: 'acct-123',
    instanceType: 't3.large',
    tags: ['Edited', 'QA'],
    notes: 'Edited notes',
  };
  const saved = await request('PATCH', `/api/assets/${target.id}`, patch, adminCookie);
  assert.equal(saved.status, 200);
  for (const [key, value] of Object.entries(patch)) {
    if (key === 'tags') assert.deepEqual(saved.json.asset.tags, ['edited', 'qa']);
    else assert.equal(saved.json.asset[key], value);
  }
  const reread = await request('GET', `/api/assets/${target.id}`, undefined, adminCookie);
  assert.equal(reread.status, 200);
  assert.equal(reread.json.asset.hostname, patch.hostname);
  assert.equal(reread.json.asset.loggedOnUser, patch.loggedOnUser);
  assert.equal(reread.json.asset.serial, patch.serial);
  const editEntry = reread.json.activity.find((entry: any) => entry.title === `${target.hostname} updated`);
  assert.ok(editEntry);
  assert.match(editEntry.detail, /Serial: .* → .*EDITED-SERIAL/);
  assert.match(editEntry.detail, /Hostname: .* → .*edited-device\.example\.local/);
  assert.match(editEntry.detail, / · Edited by API Admin$/);

  const followUp = await request('PATCH', `/api/assets/${target.id}`, { serial: 'SECOND-SERIAL', location: 'Lab C' }, adminCookie);
  assert.equal(followUp.status, 200);
  const followUpReread = await request('GET', `/api/assets/${target.id}`, undefined, adminCookie);
  const followUpEntry = followUpReread.json.activity.find((entry: any) => entry.detail.includes('SECOND-SERIAL'));
  assert.ok(followUpEntry);
  assert.match(followUpEntry.detail, /Serial: "EDITED-SERIAL" → "SECOND-SERIAL"/);
  assert.match(followUpEntry.detail, /Location: "Lab B" → "Lab C"/);
  assert.match(followUpEntry.detail, / · Edited by API Admin$/);

  assert.equal((await request('PATCH', `/api/assets/${target.id}`, { hostname: '   ' }, adminCookie)).status, 400);
  assert.equal((await request('PATCH', `/api/assets/${target.id}`, { type: 'toaster' }, adminCookie)).status, 400);
  assert.equal((await request('PATCH', `/api/assets/${target.id}`, { uptimeHours: -1 }, adminCookie)).status, 400);

  const tech = await request('POST', '/api/users', {
    username: 'device-tech@example.com', displayName: 'Device Tech', roleId: 'role_technician', password: 'Device-Tech-Password-1!',
  }, adminCookie);
  assert.equal(tech.status, 201);
  const techCookie = await loginCookie('device-tech@example.com', 'Device-Tech-Password-1!');
  const basic = await request('PATCH', `/api/assets/${target.id}`, { owner: 'Tech Owner' }, techCookie);
  assert.equal(basic.status, 200);
  assert.equal(basic.json.asset.owner, 'Tech Owner');
  const basicReread = await request('GET', `/api/assets/${target.id}`, undefined, adminCookie);
  const basicEntry = basicReread.json.activity.find((entry: any) => entry.title === `${patch.hostname} updated` && entry.detail.includes('Tech Owner'));
  assert.ok(basicEntry);
  assert.match(basicEntry.detail, /Assigned to: "Alex" → "Tech Owner" · Edited by Device Tech$/);
  const forbiddenSerial = await request('PATCH', `/api/assets/${target.id}`, { serial: 'DENIED' }, techCookie);
  assert.equal(forbiddenSerial.status, 403);
  assert.match(forbiddenSerial.json.error, /Only administrators/);
  const forbiddenMixed = await request('PATCH', `/api/assets/${target.id}`, { owner: 'Denied', hostname: 'hacked' }, techCookie);
  assert.equal(forbiddenMixed.status, 403);
  const unchanged = await request('GET', `/api/assets/${target.id}`, undefined, adminCookie);
  assert.equal(unchanged.json.asset.owner, 'Tech Owner');
  assert.equal(unchanged.json.asset.serial, 'SECOND-SERIAL');
  assert.equal((await request('DELETE', `/api/users/${tech.json.user.id}`, undefined, adminCookie)).status, 200);
});

test('Windows scanner payloads render deployment settings and map local scanner facts', async () => {
  const config = {
    token: '0123456789abcdef0123456789abcdef0123',
    callbackBaseUrl: 'http://10.0.0.5:3000',
    serviceName: 'SightlineScanner_0123456789ab',
    workDir: 'C:\\ProgramData\\Sightline\\Scanner\\0123456789abcdef0123456789abcdef0123',
  };
  const script = renderWindowsScannerScript(config);
  assert.match(script, /\$CallbackBase = 'http:\/\/10\.0\.0\.5:3000'/);
  assert.match(script, /\$Token = '0123456789abcdef0123456789abcdef0123'/);
  assert.match(script, /\$ResultUrl = "\$CallbackBase\/api\/windows-scanner\/\$Token\/result"/);
  assert.equal(script.includes('__SIGHTLINE_'), false);
  assert.match(script, /sc\.exe delete/);
  assert.match(script, /Remove-Item/);
  const bootstrap = renderWindowsScannerBootstrap(config);
  assert.match(bootstrap, /\$ServiceName = 'SightlineScanner_0123456789ab'/);
  assert.match(bootstrap, /New-Service -Name \$ServiceName/);
  assert.match(bootstrap, /\$BaseUrl = 'http:\/\/10\.0\.0\.5:3000'/);
  assert.match(bootstrap, /\/api\/windows-scanner\/\$Token\/service\.cs/);
  assert.equal(bootstrap.includes('__SIGHTLINE_'), false);

  const fact = windowsScannerFactFromData({
    hostname: 'WIN-SCANNER-01',
    manufacturer: 'Dell Inc.',
    model: 'OptiPlex 7010',
    serial: 'SCAN1234',
    os: 'Microsoft Windows 11 Pro',
    osVersion: '10.0.22631',
    loggedOnUser: 'CORP\\alice',
    lastBoot: '2026-12-16T10:00:00Z',
    cpu: 'Intel Core i7',
    cores: 8,
    memoryBytes: 16 * 1024 ** 3,
    diskBytes: 512 * 1024 ** 3,
    mac: 'AA:BB:CC:DD:EE:FF',
  }, '10.0.0.42');
  assert.equal(fact.hostname, 'WIN-SCANNER-01');
  assert.equal(fact.manufacturer, 'Dell');
  assert.equal(fact.loggedOnUser, 'CORP\\alice');
  assert.equal(fact.memoryGb, 16);
  assert.equal(fact.diskGb, 512);
  assert.deepEqual(fact.tags, ['wmi-verified', 'local-scanner']);
  assert.deepEqual(fact.sources, ['wmi']);

  const missingPayload = await request('GET', '/api/windows-scanner/not-a-token/scanner.ps1', undefined, '');
  assert.equal(missingPayload.status, 404);
  const missingResult = await request('POST', '/api/windows-scanner/not-a-token/result', { ok: true, data: {} }, '');
  assert.equal(missingResult.status, 404);
});

test('Windows scanner deployment handles callbacks, cleans up on failure and falls back to direct WMI', async () => {
  const scannerData = {
    hostname: 'WIN-SCANNER-02', manufacturer: 'Dell Inc.', model: 'OptiPlex 7010', serial: 'SCAN5678',
    os: 'Microsoft Windows 11 Pro', osVersion: '10.0.22631', loggedOnUser: 'CORP\\alice',
    lastBoot: '2026-12-16T10:00:00Z', cpu: 'Intel Core i7', cores: 8,
    memoryBytes: 16 * 1024 ** 3, diskBytes: 512 * 1024 ** 3, mac: 'AA:BB:CC:DD:EE:FF',
  };
  const successLaunches: string[] = [];
  const successLaunch: typeof import('../server/collectors/wmi').launchWmiPowerShell = async (_host, _cfg, script) => {
    successLaunches.push(script);
    const token = /\$Token = '([^']+)'/.exec(script)?.[1];
    assert.ok(token);
    assert.ok(getWindowsScannerPayload(token, 'scanner.ps1'));
    assert.ok(getWindowsScannerPayload(token, 'service.cs'));
    const outcome = handleWindowsScannerResult(token, { ok: true, data: scannerData });
    assert.equal(outcome.status, 200);
    assert.equal(getWindowsScannerPayload(token, 'scanner.ps1'), null);
    return { backend: 'impacket', stdout: '', stderr: '' };
  };
  const fact = await windowsScannerCollect('10.0.0.42', { username: 'administrator', password: 'secret' }, {
    callbackBaseUrl: 'http://127.0.0.1:3000', timeoutMs: 1000, launch: successLaunch,
  });
  assert.equal(successLaunches.length, 1);
  assert.match(successLaunches[0], /\$ServiceName = 'SightlineScanner_[0-9a-f]+'/);
  assert.match(successLaunches[0], /New-Service -Name \$ServiceName/);
  assert.equal(fact.hostname, 'WIN-SCANNER-02');
  assert.equal(fact.manufacturer, 'Dell');
  assert.equal(fact.loggedOnUser, 'CORP\\alice');
  assert.equal(fact.memoryGb, 16);
  assert.deepEqual(fact.tags, ['wmi-verified', 'local-scanner']);

  const fallbackLaunches: string[] = [];
  const scannerErrors: string[] = [];
  const directHosts: string[] = [];
  const fallbackLaunch: typeof import('../server/collectors/wmi').launchWmiPowerShell = async (_host, _cfg, script) => {
    fallbackLaunches.push(script);
    const token = /\$Token = '([^']+)'/.exec(script)?.[1];
    assert.ok(token);
    assert.equal(handleWindowsScannerResult(token, { ok: false, error: 'scanner service failed' }).status, 200);
    return { backend: 'impacket', stdout: '', stderr: '' };
  };
  const fallback = await collectWindowsWithFallback('10.0.0.43', { username: 'administrator', password: 'secret' }, {
    callbackBaseUrl: 'http://127.0.0.1:3000',
    timeoutMs: 1000,
    launch: fallbackLaunch,
    onScannerError: (message) => { scannerErrors.push(message); },
    directCollector: async (host) => {
      directHosts.push(host);
      return { hostname: 'WIN-DIRECT-01', ip: host, type: 'workstation', serial: 'DIRECT-SERIAL', tags: ['wmi-verified'] };
    },
  });
  assert.equal(fallback.used, 'direct');
  assert.equal(fallback.fact.hostname, 'WIN-DIRECT-01');
  assert.deepEqual(directHosts, ['10.0.0.43']);
  assert.deepEqual(scannerErrors, ['scanner service failed']);
  assert.equal(fallbackLaunches.length, 2);
  const serviceName = /\$ServiceName = '([^']+)'/.exec(fallbackLaunches[0])?.[1];
  const workDir = /\$WorkDir = '([^']+)'/.exec(fallbackLaunches[0])?.[1];
  assert.ok(serviceName);
  assert.ok(workDir);
  assert.match(fallbackLaunches[1], new RegExp(`sc\\.exe stop '${serviceName}'`));
  assert.match(fallbackLaunches[1], new RegExp(`sc\\.exe delete '${serviceName}'`));
  assert.ok(fallbackLaunches[1].includes(`Remove-Item -LiteralPath '${workDir}'`));
});

test('Windows scanner deployment timeout removes the token and starts cleanup', async () => {
  const launches: string[] = [];
  let token = '';
  const launch: typeof import('../server/collectors/wmi').launchWmiPowerShell = async (_host, _cfg, script) => {
    launches.push(script);
    if (!token) {
      token = /\$Token = '([^']+)'/.exec(script)?.[1] ?? '';
      assert.ok(token);
      assert.ok(getWindowsScannerPayload(token, 'scanner.ps1'));
    } else {
      assert.equal(getWindowsScannerPayload(token, 'scanner.ps1'), null);
      assert.equal(getWindowsScannerPayload(token, 'service.cs'), null);
    }
    return { backend: 'impacket', stdout: '', stderr: '' };
  };
  await assert.rejects(
    () => windowsScannerCollect('10.0.0.44', { username: 'administrator', password: 'secret' }, {
      callbackBaseUrl: 'http://127.0.0.1:3000', timeoutMs: 30, launch,
    }),
    /did not return data within/,
  );
  assert.ok(token);
  assert.equal(getWindowsScannerPayload(token, 'scanner.ps1'), null);
  assert.equal(getWindowsScannerPayload(token, 'service.cs'), null);
  assert.equal(handleWindowsScannerResult(token, { ok: true, data: {} }).status, 404);
  assert.equal(launches.length, 2);
  const serviceName = /\$ServiceName = '([^']+)'/.exec(launches[0])?.[1];
  const workDir = /\$WorkDir = '([^']+)'/.exec(launches[0])?.[1];
  assert.ok(serviceName);
  assert.ok(workDir);
  assert.match(launches[1], new RegExp(`sc\\.exe stop '${serviceName}'`));
  assert.match(launches[1], new RegExp(`sc\\.exe delete '${serviceName}'`));
  assert.ok(launches[1].includes(`Remove-Item -LiteralPath '${workDir}'`));
});

test('Windows scanner timeout cleans up the service and falls back to direct WMI', async () => {
  const launches: string[] = [];
  const launchHosts: string[] = [];
  const events: string[] = [];
  let token = '';
  const launch: typeof import('../server/collectors/wmi').launchWmiPowerShell = async (host, _cfg, script) => {
    launches.push(script);
    launchHosts.push(host);
    if (!token) {
      events.push('bootstrap');
      token = /\$Token = '([^']+)'/.exec(script)?.[1] ?? '';
      assert.ok(token);
      assert.ok(getWindowsScannerPayload(token, 'scanner.ps1'));
    } else {
      events.push('cleanup');
      assert.equal(getWindowsScannerPayload(token, 'scanner.ps1'), null);
      assert.equal(getWindowsScannerPayload(token, 'service.cs'), null);
    }
    return { backend: 'impacket', stdout: '', stderr: '' };
  };
  const scannerErrors: string[] = [];
  const directHosts: string[] = [];
  const result = await collectWindowsWithFallback('10.0.0.45', { username: 'administrator', password: 'secret' }, {
    callbackBaseUrl: 'http://127.0.0.1:3000',
    timeoutMs: 30,
    launch,
    onScannerError: (message) => { scannerErrors.push(message); },
    directCollector: async (host) => {
      events.push('direct');
      directHosts.push(host);
      return { hostname: 'WIN-DIRECT-TIMEOUT', ip: host, type: 'workstation', serial: 'DIRECT-TIMEOUT-SERIAL', tags: ['wmi-verified'] };
    },
  });
  assert.equal(result.used, 'direct');
  assert.equal(result.fact.hostname, 'WIN-DIRECT-TIMEOUT');
  assert.deepEqual(directHosts, ['10.0.0.45']);
  assert.deepEqual(events, ['bootstrap', 'cleanup', 'direct']);
  assert.equal(scannerErrors.length, 1);
  assert.match(scannerErrors[0], /did not return data within/);
  assert.equal(launches.length, 2);
  assert.deepEqual(launchHosts, ['10.0.0.45', '10.0.0.45']);
  assert.ok(token);
  assert.equal(getWindowsScannerPayload(token, 'scanner.ps1'), null);
  assert.equal(getWindowsScannerPayload(token, 'service.cs'), null);
  const serviceName = /\$ServiceName = '([^']+)'/.exec(launches[0])?.[1];
  const workDir = /\$WorkDir = '([^']+)'/.exec(launches[0])?.[1];
  assert.ok(serviceName);
  assert.ok(workDir);
  assert.match(launches[1], new RegExp(`sc\\.exe stop '${serviceName}'`));
  assert.match(launches[1], new RegExp(`sc\\.exe delete '${serviceName}'`));
  assert.ok(launches[1].includes(`Remove-Item -LiteralPath '${workDir}'`));
});

test('later scans keep manual device edits and wait for approval before replacing them', async () => {
  const target = '10.250.77.6';
  async function runDemoScan(name: string) {
    const created = await api('POST', '/api/scans', { name, target, mode: 'demo', profile: 'quick', protocols: ['snmp'] });
    assert.equal(created.status, 201);
    let finished = created.json.scan;
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const polled = await api('GET', `/api/scans/${created.json.scan.id}`);
      assert.equal(polled.status, 200);
      finished = polled.json;
      if (finished.status === 'completed' || finished.status === 'failed') break;
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    assert.equal(finished.status, 'completed');
  }

  await runDemoScan('Manual edit protection seed scan');
  const inventory = await api('GET', '/api/assets?search=ws-ops-6&pageSize=50');
  assert.equal(inventory.status, 200);
  const asset = inventory.json.items.find((item: any) => item.ip === target);
  assert.ok(asset);

  const edited = await api('PATCH', `/api/assets/${asset.id}`, {
    criticality: 'critical', status: 'offline', tags: ['manual-tag'],
  });
  assert.equal(edited.status, 200);
  assert.equal(edited.json.asset.criticality, 'critical');
  assert.equal(edited.json.asset.status, 'offline');
  assert.deepEqual(edited.json.asset.tags, ['manual-tag']);
  assert.ok(edited.json.manualFields.includes('criticality'));
  assert.ok(edited.json.manualFields.includes('status'));
  assert.ok(edited.json.manualFields.includes('tags'));
  assert.deepEqual(edited.json.pendingChanges, []);

  await runDemoScan('Manual edit protection rescan');
  const detail = await api('GET', `/api/assets/${asset.id}`);
  assert.equal(detail.status, 200);
  assert.equal(detail.json.asset.criticality, 'critical');
  assert.equal(detail.json.asset.status, 'offline');
  assert.deepEqual(detail.json.asset.tags, ['manual-tag']);
  assert.equal(detail.json.pendingChanges.length, 3);
  const byField = Object.fromEntries(detail.json.pendingChanges.map((change: any) => [change.field, change]));
  assert.equal(byField.criticality.currentValue, 'critical');
  assert.equal(byField.criticality.scannedValue, 'high');
  assert.equal(byField.status.currentValue, 'offline');
  assert.equal(byField.status.scannedValue, 'online');
  assert.deepEqual(byField.tags.currentValue, ['manual-tag']);
  assert.deepEqual(byField.tags.scannedValue, ['manual-tag', 'demo-lab']);

  const accepted = await api('POST', `/api/assets/${asset.id}/pending-changes/criticality/accept`, {});
  assert.equal(accepted.status, 200);
  assert.equal(accepted.json.asset.criticality, 'high');
  assert.equal(accepted.json.manualFields.includes('criticality'), false);
  assert.equal(accepted.json.pendingChanges.some((change: any) => change.field === 'criticality'), false);
  const acceptedDetail = await api('GET', `/api/assets/${asset.id}`);
  assert.equal(acceptedDetail.status, 200);
  const acceptedLog = acceptedDetail.json.activity.find((entry: any) => entry.title === `${asset.hostname} scan change applied`);
  assert.ok(acceptedLog);
  assert.equal(acceptedLog.detail, 'Criticality: "critical" → "high" · Edited by API Admin');

  const dismissed = await api('POST', `/api/assets/${asset.id}/pending-changes/status/dismiss`, {});
  assert.equal(dismissed.status, 200);
  assert.equal(dismissed.json.asset.status, 'offline');
  assert.ok(dismissed.json.manualFields.includes('status'));
  assert.equal(dismissed.json.pendingChanges.some((change: any) => change.field === 'status'), false);

  const acceptedTags = await api('POST', `/api/assets/${asset.id}/pending-changes/tags/accept`, {});
  assert.equal(acceptedTags.status, 200);
  assert.deepEqual(acceptedTags.json.asset.tags, ['manual-tag', 'demo-lab']);
  assert.equal(acceptedTags.json.manualFields.includes('tags'), false);
  assert.deepEqual(acceptedTags.json.pendingChanges, []);
  assert.equal((await api('POST', `/api/assets/${asset.id}/pending-changes/status/dismiss`, {})).status, 404);

  const removed = await api('DELETE', `/api/assets/${asset.id}`);
  assert.equal(removed.status, 200);
  const overview = await api('GET', '/api/overview');
  assert.equal(overview.status, 200);
  const removalEntry = overview.json.recentActivity.find((entry: any) => entry.title === `${asset.hostname} removed`);
  assert.ok(removalEntry);
  assert.match(removalEntry.detail, /Asset record deleted from inventory.* · Removed by API Admin$/);
});

test('administrator edits to scan-collected fields stay after a later discovery scan', async () => {
  const scanInput = {
    hostname: 'scan-win-41', ip: '10.250.88.41', type: 'workstation', manufacturer: 'ScanMaker', model: 'ScanModel',
    serial: 'SCAN-SERIAL', os: 'Windows 11 Pro', osVersion: '23H2', loggedOnUser: 'CORP\\scanuser', firmware: '1.0.0',
    cpuModel: 'Scan CPU', cpuCores: 8, memoryGb: 16, diskGb: 512, tags: ['scan-tag'],
  };
  const adminPatch = {
    hostname: 'admin-win-41', manufacturer: 'AdminMaker', model: 'AdminModel', serial: 'ADMIN-SERIAL',
    os: 'Windows 10 Pro', osVersion: '22H2', loggedOnUser: 'CORP\\adminuser', firmware: '9.9.9',
    cpuModel: 'Admin CPU', cpuCores: 16, memoryGb: 32, diskGb: 1024, tags: ['admin-tag'],
  };
  const laterScan = {
    ...scanInput, hostname: 'scan-win-41-new', manufacturer: 'LaterScanMaker', model: 'LaterScanModel',
    serial: 'LATER-SERIAL', os: 'Windows 12 Pro', osVersion: '24H2', loggedOnUser: 'CORP\\lateruser', firmware: '2.0.0',
    cpuModel: 'Later CPU', cpuCores: 4, memoryGb: 8, diskGb: 256, tags: ['later-scan-tag'],
  };
  const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
  const script = `
import { initSchema, upsertDiscoveredAsset, updateAssetDetails, getAssetManualState } from ${JSON.stringify(dbUrl)};
initSchema();
const scanInput = ${JSON.stringify(scanInput)};
const adminPatch = ${JSON.stringify(adminPatch)};
const laterScan = ${JSON.stringify(laterScan)};
const first = upsertDiscoveredAsset(scanInput, 'wmi', 'scan-manual-1');
const edited = updateAssetDetails(first.asset.id, adminPatch);
if (!edited) throw new Error('Could not apply the administrator edit.');
const afterScan = upsertDiscoveredAsset(laterScan, 'wmi', 'scan-manual-2').asset;
const state = getAssetManualState(first.asset.id);
const manualFields = Object.keys(adminPatch);
for (const field of manualFields) {
  if (JSON.stringify(afterScan[field]) !== JSON.stringify(edited[field])) {
    throw new Error('Manual field changed after scan: ' + field + ' was ' + JSON.stringify(edited[field]) + ', now ' + JSON.stringify(afterScan[field]));
  }
  if (!state.manualFields.includes(field)) throw new Error('Missing manual field marker: ' + field);
  if (!state.pendingChanges.some((change) => change.field === field)) throw new Error('Missing pending scan change: ' + field);
}
const hostnameChange = state.pendingChanges.find((change) => change.field === 'hostname');
if (!hostnameChange || hostnameChange.currentValue !== 'admin-win-41' || hostnameChange.scannedValue !== 'scan-win-41-new') {
  throw new Error('Hostname pending change does not show both values.');
}
const tagsChange = state.pendingChanges.find((change) => change.field === 'tags');
if (!tagsChange || JSON.stringify(tagsChange.currentValue) !== JSON.stringify(['admin-tag']) || JSON.stringify(tagsChange.scannedValue) !== JSON.stringify(['admin-tag', 'later-scan-tag'])) {
  throw new Error('Tag pending change does not show both values.');
}
console.log('ADMIN_SCAN_FIELDS_PROTECTED');
`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-db-check-'));
  const scriptFile = path.join(tempDir, 'check.mjs');
  fs.writeFileSync(scriptFile, script);
  try {
    const output = await new Promise<string>((resolve, reject) => {
      execFile(
        process.execPath,
        ['--import', 'tsx', scriptFile],
        {
          cwd: ROOT,
          env: { ...process.env, SIGHTLINE_DATA_DIR: tempDir, SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64) },
          timeout: 20000,
        },
        (error, stdout, stderr) => {
          if (error) reject(new Error(`${error.message}\n${stderr}\n${stdout}`));
          else resolve(String(stdout));
        },
      );
    });
    assert.match(output, /ADMIN_SCAN_FIELDS_PROTECTED/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('cloud sync missing resource notes cover marked, pending, mixed and dismissed statuses', () => {
  assert.equal(
    formatMissingCloudResourceNote({ total: 2, keptManual: 0, pendingOffline: 0 }),
    '2 resources no longer returned · marked offline',
  );
  assert.equal(
    formatMissingCloudResourceNote({ total: 1, keptManual: 1, pendingOffline: 1 }),
    '1 resource no longer returned · offline change pending',
  );
  assert.equal(
    formatMissingCloudResourceNote({ total: 3, keptManual: 2, pendingOffline: 1 }),
    '3 resources no longer returned · 1 marked offline · 1 offline change pending · 1 manual status kept, not marked offline',
  );
  assert.equal(
    formatMissingCloudResourceNote({ total: 1, keptManual: 1, pendingOffline: 0 }),
    '1 resource no longer returned · manual status kept, not marked offline',
  );
});

test('cloud sync keeps a manually edited status and records the offline pending change', async () => {
  const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
  const script = `
import { initSchema, upsertDiscoveredAsset, updateAssetDetails, getAsset, getAssetManualState, markMissingCloudAssetOffline } from ${JSON.stringify(dbUrl)};
initSchema();
const manualAsset = upsertDiscoveredAsset({
  hostname: 'cloud-manual-status', ip: '10.250.99.10', type: 'server', externalId: 'aws:i-manual-status',
  status: 'online', cloudProvider: 'aws', cloudRegion: 'us-east-1', cloudAccountId: 'acct-missing-status',
  tags: ['aws'], sources: ['cloud'],
}, 'cloud', null).asset;
const edited = updateAssetDetails(manualAsset.id, { status: 'warning' });
if (!edited || edited.status !== 'warning') throw new Error('Could not set the manual status.');
const before = getAssetManualState(manualAsset.id);
if (!before.manualFields.includes('status')) throw new Error('Status was not marked as manual.');
const detectedAt = '2026-12-17T00:00:00.000Z';
const afterMissing = markMissingCloudAssetOffline(manualAsset.id, detectedAt);
if (!afterMissing || afterMissing.status !== 'warning') throw new Error('Cloud sync did not keep the manual status.');
if (afterMissing.updatedAt !== detectedAt) throw new Error('Cloud sync did not update the asset timestamp.');
const after = getAsset(manualAsset.id);
if (!after || after.status !== 'warning') throw new Error('Manual status changed after cloud sync.');
const state = getAssetManualState(manualAsset.id);
if (!state.manualFields.includes('status')) throw new Error('Manual status marker was removed.');
const pending = state.pendingChanges.find((change) => change.field === 'status');
if (!pending) throw new Error('Missing pending offline status change.');
if (pending.currentValue !== 'warning') throw new Error('Pending change has the wrong current value: ' + JSON.stringify(pending.currentValue));
if (pending.scannedValue !== 'offline') throw new Error('Pending change has the wrong scanned value: ' + JSON.stringify(pending.scannedValue));
if (pending.source !== 'cloud') throw new Error('Pending change has the wrong source: ' + pending.source);
if (pending.scanId !== null) throw new Error('Pending change should not have a scan ID.');
if (pending.detectedAt !== detectedAt) throw new Error('Pending change has the wrong detected time.');
const autoAsset = upsertDiscoveredAsset({
  hostname: 'cloud-auto-status', ip: '10.250.99.11', type: 'server', externalId: 'aws:i-auto-status',
  status: 'online', cloudProvider: 'aws', cloudRegion: 'us-east-1', cloudAccountId: 'acct-missing-status',
  tags: ['aws'], sources: ['cloud'],
}, 'cloud', null).asset;
const autoMissing = markMissingCloudAssetOffline(autoAsset.id, detectedAt);
if (!autoMissing || autoMissing.status !== 'offline') throw new Error('Cloud sync did not mark the unedited resource offline.');
const autoState = getAssetManualState(autoAsset.id);
if (autoState.pendingChanges.some((change) => change.field === 'status')) throw new Error('Unedited status should not have a pending change.');
console.log('CLOUD_MISSING_MANUAL_STATUS_KEPT');
`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-db-check-'));
  const scriptFile = path.join(tempDir, 'check.mjs');
  fs.writeFileSync(scriptFile, script);
  try {
    const output = await new Promise<string>((resolve, reject) => {
      execFile(
        process.execPath,
        ['--import', 'tsx', scriptFile],
        {
          cwd: ROOT,
          env: { ...process.env, SIGHTLINE_DATA_DIR: tempDir, SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64) },
          timeout: 20000,
        },
        (error, stdout, stderr) => {
          if (error) reject(new Error(`${error.message}\n${stderr}\n${stdout}`));
          else resolve(String(stdout));
        },
      );
    });
    assert.match(output, /CLOUD_MISSING_MANUAL_STATUS_KEPT/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('cloud sync keeps a dismissed manual status and reports it was not marked offline', async () => {
  const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
  const cloudUrl = pathToFileURL(path.join(ROOT, 'server', 'collectors', 'cloud.ts')).href;
  const script = `
import { initSchema, upsertDiscoveredAsset, updateAssetDetails, getAsset, getAssetManualState, markMissingCloudAssetOffline, resolveAssetPendingChange } from ${JSON.stringify(dbUrl)};
import { formatMissingCloudResourceNote } from ${JSON.stringify(cloudUrl)};
initSchema();
const asset = upsertDiscoveredAsset({
  hostname: 'cloud-dismissed-status', ip: '10.250.99.12', type: 'server', externalId: 'aws:i-dismissed-status',
  status: 'online', cloudProvider: 'aws', cloudRegion: 'us-east-1', cloudAccountId: 'acct-dismissed-status',
  tags: ['aws'], sources: ['cloud'],
}, 'cloud', null).asset;
const edited = updateAssetDetails(asset.id, { status: 'warning' });
if (!edited || edited.status !== 'warning') throw new Error('Could not set the manual status.');
const proposal = markMissingCloudAssetOffline(asset.id, '2026-12-17T00:00:00.000Z');
if (!proposal || proposal.status !== 'warning') throw new Error('Missing-resource sync changed the manual status.');
if (!getAssetManualState(asset.id).pendingChanges.some((change) => change.field === 'status' && change.scannedValue === 'offline')) {
  throw new Error('Missing-resource sync did not create an offline proposal.');
}
const dismissed = resolveAssetPendingChange(asset.id, 'status', 'dismiss');
if (!dismissed || dismissed.pendingChanges.some((change) => change.field === 'status')) {
  throw new Error('Offline proposal was not dismissed.');
}
const detectedAt = '2026-12-18T00:00:00.000Z';
const synced = markMissingCloudAssetOffline(asset.id, detectedAt);
if (!synced || synced.status !== 'warning') throw new Error('Dismissed proposal did not keep the manual status.');
if (synced.updatedAt !== detectedAt) throw new Error('Missing-resource sync did not update the asset timestamp.');
const after = getAsset(asset.id);
if (!after || after.status !== 'warning') throw new Error('Manual status changed after missing-resource sync.');
const state = getAssetManualState(asset.id);
if (!state.manualFields.includes('status')) throw new Error('Manual status marker was removed.');
if (state.pendingChanges.some((change) => change.field === 'status')) {
  throw new Error('Dismissed offline proposal reappeared after missing-resource sync.');
}
const gone = 1;
const keptManual = after.status !== 'offline' ? 1 : 0;
const pendingOffline = state.pendingChanges.some((change) => change.field === 'status' && change.scannedValue === 'offline') ? 1 : 0;
const note = formatMissingCloudResourceNote({ total: gone, keptManual, pendingOffline });
if (note !== '1 resource no longer returned · manual status kept, not marked offline') {
  throw new Error('Unexpected missing-resource note: ' + note);
}
console.log('CLOUD_DISMISSED_MANUAL_STATUS_KEPT');
`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-db-check-'));
  const scriptFile = path.join(tempDir, 'check.mjs');
  fs.writeFileSync(scriptFile, script);
  try {
    const output = await new Promise<string>((resolve, reject) => {
      execFile(
        process.execPath,
        ['--import', 'tsx', scriptFile],
        {
          cwd: ROOT,
          env: { ...process.env, SIGHTLINE_DATA_DIR: tempDir, SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64) },
          timeout: 20000,
        },
        (error, stdout, stderr) => {
          if (error) reject(new Error(`${error.message}\n${stderr}\n${stdout}`));
          else resolve(String(stdout));
        },
      );
    });
    assert.match(output, /CLOUD_DISMISSED_MANUAL_STATUS_KEPT/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('dismissed cloud offline status change keeps manual status and reports manual status kept', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-cloud-sync-test-'));
  const stateFile = path.join(tempDir, 'cloud-mode.txt');
  fs.writeFileSync(stateFile, 'present');
  const cloudServer = await startCloudSyncServer(stateFile, tempDir);
  const call = cloudServer.call;
  try {
    const created = await call('POST', '/api/cloud', {
      provider: 'azure',
      name: 'Cloud dismiss sync test',
      fields: { tenantId: 'tenant-test', clientId: 'client-test', clientSecret: 'client-secret-test', subscriptionId: 'sub-test' },
    });
    assert.equal(created.status, 201);
    const account = created.json.account;

    const firstSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(firstSync.status, 200);
    assert.equal(firstSync.json.discovered, 1);
    const list = await call('GET', '/api/assets?search=cloud-dismiss-vm&pageSize=50');
    assert.equal(list.status, 200);
    const asset = list.json.items.find((item: any) => item.hostname === 'cloud-dismiss-vm');
    assert.ok(asset);
    assert.equal(asset.status, 'online');

    const edited = await call('PATCH', `/api/assets/${asset.id}`, { status: 'warning' });
    assert.equal(edited.status, 200);
    assert.ok(edited.json.manualFields.includes('status'));

    fs.writeFileSync(stateFile, 'missing');
    const pendingSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(pendingSync.status, 200);
    assert.ok(pendingSync.json.notes.includes('1 resource no longer returned · offline change pending'));
    const beforeDismiss = await call('GET', `/api/assets/${asset.id}`);
    assert.equal(beforeDismiss.status, 200);
    assert.equal(beforeDismiss.json.asset.status, 'warning');
    const pendingStatus = beforeDismiss.json.pendingChanges.find((change: any) => change.field === 'status');
    assert.ok(pendingStatus);
    assert.equal(pendingStatus.scannedValue, 'offline');

    const dismissed = await call('POST', `/api/assets/${asset.id}/pending-changes/status/dismiss`, {});
    assert.equal(dismissed.status, 200);
    assert.equal(dismissed.json.asset.status, 'warning');
    assert.equal(dismissed.json.pendingChanges.some((change: any) => change.field === 'status'), false);

    const keptSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(keptSync.status, 200);
    assert.ok(keptSync.json.notes.includes('1 resource no longer returned · manual status kept, not marked offline'));
    const after = await call('GET', `/api/assets/${asset.id}`);
    assert.equal(after.status, 200);
    assert.equal(after.json.asset.status, 'warning');
    assert.ok(after.json.manualFields.includes('status'));
    assert.equal(after.json.pendingChanges.some((change: any) => change.field === 'status'), false);

    const manualOffline = await call('PATCH', `/api/assets/${asset.id}`, { status: 'offline' });
    assert.equal(manualOffline.status, 200);
    assert.equal(manualOffline.json.asset.status, 'offline');
    assert.ok(manualOffline.json.manualFields.includes('status'));
    const keptOfflineSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(keptOfflineSync.status, 200);
    assert.ok(keptOfflineSync.json.notes.includes('1 resource no longer returned · manual status kept, not marked offline'));
    assert.equal(keptOfflineSync.json.notes.includes('1 resource no longer returned · marked offline'), false);
    const offlineAfter = await call('GET', `/api/assets/${asset.id}`);
    assert.equal(offlineAfter.status, 200);
    assert.equal(offlineAfter.json.asset.status, 'offline');
    assert.ok(offlineAfter.json.manualFields.includes('status'));
  } finally {
    await cloudServer.stop();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('cloud sync missing resource note reports kept manual and dismissed statuses end to end', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-cloud-sync-note-'));
  const stateFile = path.join(tempDir, 'cloud-mode.txt');
  const allResources = ['cloud-pending-vm', 'cloud-dismissed-vm', 'cloud-auto-vm'];
  fs.writeFileSync(stateFile, JSON.stringify(allResources));
  const cloudServer = await startCloudSyncServer(stateFile, tempDir);
  const call = cloudServer.call;
  try {
    const created = await call('POST', '/api/cloud', {
      provider: 'azure',
      name: 'Cloud sync note test',
      fields: { tenantId: 'tenant-test', clientId: 'client-test', clientSecret: 'client-secret-test', subscriptionId: 'sub-test' },
    });
    assert.equal(created.status, 201);
    const account = created.json.account;

    const firstSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(firstSync.status, 200);
    assert.equal(firstSync.json.discovered, 3);
    const list = await call('GET', '/api/assets?pageSize=100');
    assert.equal(list.status, 200);
    const byHostname = new Map(list.json.items.map((item: any) => [item.hostname, item]));
    const pendingAsset: any = byHostname.get('cloud-pending-vm');
    const dismissedAsset: any = byHostname.get('cloud-dismissed-vm');
    const autoAsset: any = byHostname.get('cloud-auto-vm');
    assert.ok(pendingAsset);
    assert.ok(dismissedAsset);
    assert.ok(autoAsset);
    for (const item of [pendingAsset, dismissedAsset]) {
      const edited = await call('PATCH', `/api/assets/${item.id}`, { status: 'warning' });
      assert.equal(edited.status, 200);
      assert.ok(edited.json.manualFields.includes('status'));
    }

    fs.writeFileSync(stateFile, JSON.stringify([]));
    const pendingSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(pendingSync.status, 200);
    const pendingNote = pendingSync.json.notes.find((note: string) => note.includes('no longer returned'));
    assert.equal(pendingNote, '3 resources no longer returned · 1 marked offline · 2 offline changes pending');
    const pendingDetail = await call('GET', `/api/assets/${pendingAsset.id}`);
    assert.equal(pendingDetail.json.asset.status, 'warning');
    assert.ok(pendingDetail.json.pendingChanges.some((change: any) => change.field === 'status' && change.scannedValue === 'offline'));

    const dismissed = await call('POST', `/api/assets/${dismissedAsset.id}/pending-changes/status/dismiss`, {});
    assert.equal(dismissed.status, 200);
    assert.equal(dismissed.json.asset.status, 'warning');
    assert.equal(dismissed.json.pendingChanges.some((change: any) => change.field === 'status'), false);

    const mixedSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(mixedSync.status, 200);
    const mixedNote = mixedSync.json.notes.find((note: string) => note.includes('no longer returned'));
    assert.equal(mixedNote, '3 resources no longer returned · 1 marked offline · 1 offline change pending · 1 manual status kept, not marked offline');
    const pendingAfter = await call('GET', `/api/assets/${pendingAsset.id}`);
    assert.equal(pendingAfter.json.asset.status, 'warning');
    assert.ok(pendingAfter.json.pendingChanges.some((change: any) => change.field === 'status' && change.scannedValue === 'offline'));
    const dismissedAfter = await call('GET', `/api/assets/${dismissedAsset.id}`);
    assert.equal(dismissedAfter.json.asset.status, 'warning');
    assert.ok(dismissedAfter.json.manualFields.includes('status'));
    assert.equal(dismissedAfter.json.pendingChanges.some((change: any) => change.field === 'status'), false);
    const autoAfter = await call('GET', `/api/assets/${autoAsset.id}`);
    assert.equal(autoAfter.json.asset.status, 'offline');

    const dismissedPending = await call('POST', `/api/assets/${pendingAsset.id}/pending-changes/status/dismiss`, {});
    assert.equal(dismissedPending.status, 200);
    const keptSync = await call('POST', `/api/cloud/${account.id}/sync`, {});
    assert.equal(keptSync.status, 200);
    const keptNote = keptSync.json.notes.find((note: string) => note.includes('no longer returned'));
    assert.equal(keptNote, '3 resources no longer returned · 1 marked offline · 2 manual statuses kept, not marked offline');
    const pendingKept = await call('GET', `/api/assets/${pendingAsset.id}`);
    assert.equal(pendingKept.json.asset.status, 'warning');
    assert.equal(pendingKept.json.pendingChanges.some((change: any) => change.field === 'status'), false);
  } finally {
    await cloudServer.stop();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('cloud sync account note keeps a manual status after a dismissed offline proposal', async () => {
  const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
  const scannerUrl = pathToFileURL(path.join(ROOT, 'server', 'scanner.ts')).href;
  const script = `
import http from 'node:http';
const fakeEc2 = http.createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    res.setHeader('Content-Type', 'text/xml');
    res.end('<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>test</requestId><reservationSet/></DescribeInstancesResponse>');
  });
});
await new Promise((resolve, reject) => {
  fakeEc2.once('error', reject);
  fakeEc2.listen(0, '127.0.0.1', resolve);
});
try {
  const address = fakeEc2.address();
  if (!address || typeof address === 'string') throw new Error('Fake EC2 server has no port.');
  const endpoint = 'http://127.0.0.1:' + address.port;
  process.env.AWS_ENDPOINT_URL = endpoint;
  process.env.AWS_ENDPOINT_URL_EC2 = endpoint;
  const { initSchema, createCloudAccount, upsertDiscoveredAsset, updateAssetDetails, resolveAssetPendingChange, getAsset, getAssetManualState } = await import(${JSON.stringify(dbUrl)});
  const { syncCloudAccount } = await import(${JSON.stringify(scannerUrl)});
  initSchema();
  const account = createCloudAccount({
    provider: 'aws',
    name: 'Dismissed status note account',
    accountId: '123456789012',
    regions: ['us-east-1'],
    secret: { accessKeyId: 'AKIADISMISSEDNOTE1234', secretAccessKey: 'test-secret-key' },
  });
  const asset = upsertDiscoveredAsset({
    hostname: 'cloud-dismissed-note', ip: '10.250.99.13', type: 'server', externalId: 'aws:i-dismissed-note',
    status: 'online', cloudProvider: 'aws', cloudRegion: 'us-east-1', cloudAccountId: account.id,
    tags: ['aws'], sources: ['cloud'],
  }, 'cloud', null).asset;
  const edited = updateAssetDetails(asset.id, { status: 'warning' });
  if (!edited || edited.status !== 'warning') throw new Error('Could not set the manual status.');
  const first = await syncCloudAccount(account.id);
  if (!first.notes.includes('1 resource no longer returned · offline change pending')) {
    throw new Error('Missing pending offline note: ' + JSON.stringify(first.notes));
  }
  if (getAsset(asset.id)?.status !== 'warning') throw new Error('First missing-resource sync changed the manual status.');
  const dismissed = resolveAssetPendingChange(asset.id, 'status', 'dismiss');
  if (!dismissed || dismissed.pendingChanges.some((change) => change.field === 'status')) {
    throw new Error('Offline proposal was not dismissed.');
  }
  const second = await syncCloudAccount(account.id);
  const expectedNote = '1 resource no longer returned · manual status kept, not marked offline';
  if (!second.notes.includes(expectedNote)) {
    throw new Error('Missing kept manual status note: ' + JSON.stringify(second.notes));
  }
  if (second.notes.includes('1 resource no longer returned · marked offline')) {
    throw new Error('Cloud sync note regressed to marked offline: ' + JSON.stringify(second.notes));
  }
  const after = getAsset(asset.id);
  if (!after || after.status !== 'warning') throw new Error('Dismissed proposal did not keep the manual status.');
  const state = getAssetManualState(asset.id);
  if (!state.manualFields.includes('status')) throw new Error('Manual status marker was removed.');
  if (state.pendingChanges.some((change) => change.field === 'status')) {
    throw new Error('Dismissed offline proposal reappeared after cloud sync.');
  }
  console.log('CLOUD_SYNC_DISMISSED_NOTE_KEPT');
} finally {
  await new Promise((resolve, reject) => fakeEc2.close((error) => (error ? reject(error) : resolve())));
}
`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-db-check-'));
  const scriptFile = path.join(tempDir, 'check.mjs');
  fs.writeFileSync(scriptFile, script);
  try {
    const output = await new Promise<string>((resolve, reject) => {
      execFile(
        process.execPath,
        ['--import', 'tsx', scriptFile],
        {
          cwd: ROOT,
          env: { ...process.env, SIGHTLINE_DATA_DIR: tempDir, SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64) },
          timeout: 30000,
        },
        (error, stdout, stderr) => {
          if (error) reject(new Error(`${error.message}\n${stderr}\n${stdout}`));
          else resolve(String(stdout));
        },
      );
    });
    assert.match(output, /CLOUD_SYNC_DISMISSED_NOTE_KEPT/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

// This test runs last because it disables the first administrator.
test('the last active manager cannot lose the ability to manage users', async () => {
  const roleRes = await api('POST', '/api/roles', { name: 'Access managers', permissions: ['users.manage'] });
  assert.equal(roleRes.status, 201);
  const managerRole = roleRes.json.role;
  const managerRes = await api('POST', '/api/users', {
    username: 'manager1@example.com', displayName: 'Manager One', roleId: managerRole.id, password: 'Manager-Password-1!',
  });
  assert.equal(managerRes.status, 201);
  const managerCookie = await loginCookie('manager1@example.com', 'Manager-Password-1!');

  const users = await request('GET', '/api/users', undefined, managerCookie);
  assert.equal(users.status, 200);
  const adminUser = users.json.items.find((item: any) => item.username === 'admin@example.com');
  assert.ok(adminUser);
  assert.equal((await request('PATCH', `/api/users/${adminUser.id}`, { enabled: false }, managerCookie)).status, 200);

  const strip = await request('PATCH', `/api/roles/${managerRole.id}`, { permissions: ['inventory.view'] }, managerCookie);
  assert.equal(strip.status, 400);
  assert.match(strip.json.error, /at least one active user who can manage users and roles/);
  const deleteRole = await request('DELETE', `/api/roles/${managerRole.id}`, undefined, managerCookie);
  assert.equal(deleteRole.status, 400);
  assert.match(deleteRole.json.error, /Move users to another role/);
  assert.equal((await request('DELETE', `/api/users/${managerRes.json.user.id}`, undefined, managerCookie)).status, 400);
});
