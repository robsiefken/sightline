import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import tls from 'node:tls';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import snmp from 'net-snmp';
import ssh2 from 'ssh2';
import WebSocket from 'ws';
import { assetWebUrl, certificateStatus, hostCountHint, scanTargetHint, scheduleTargetHint } from '../src/lib/api';
import { DEFAULT_SCAN_PROFILE, DEFAULT_SCAN_PROTOCOLS, initialScanProfile, lastUsedWmiCredentialId, mergeCredentialSelection, prefillCredentialSelection, profileAfterProtocolToggle, rescanScanDefaults, toggleCollectorProtocol } from '../src/lib/scan-modal-defaults';
import { rescanTargetForAsset } from '../src/lib/rescan-target';
import { assetConnectionTarget, assetConnectionTargets } from '../shared/asset-target';
import { buildManualAssetPayload, EMPTY_MANUAL_ASSET } from '../src/lib/manual-asset-form';
import { beginManualWebsiteCheck, endManualWebsiteCheck, resetWebsiteAlertNotices, shouldSuppressWebsiteAlertToast } from '../src/lib/website-alert-notices';
import { shouldShowDesktopNotification, websiteAlertNotification, websiteCertificateNotification } from '../src/lib/website-alert-notifications';
import { isPrivateIp, isValidHostname } from '../shared/network';
import { resolveTargets } from '../server/collectors/network';
import { formatMissingCloudResourceNote } from '../server/collectors/cloud';
import { collectWindowsWithFallback, getWindowsScannerPayload, handleWindowsScannerResult, renderWindowsScannerBootstrap, renderWindowsScannerScript, windowsScannerCollect, windowsScannerFactFromData } from '../server/collectors/windows-scanner';
import { getWindowsCommandPayload, handleWindowsCommandResult, renderWindowsCommandAgentScript, renderWindowsCommandBootstrap, runWindowsCommand } from '../server/collectors/windows-command';
import { classifyWindowsAssetType, isLocalHost, localWindowsScript, normalizeChassisTypes, wmiErrorHint } from '../server/collectors/wmi';
import { classifySnmp, formatSnmpMibLog, snmpCollect, snmpTest } from '../server/collectors/snmp';
import { decodeLldpCapabilities, lldpNeighborInfo, parseLldpCollection } from '../server/collectors/lldp';
import { cleanSnmpMibValue, selectSnmpVendorMibs } from '../server/collectors/snmp-mibs';
import { buildPrinterFindings, buildPrinterHealth, decodeDetectedErrorState, decodePrinterAlertCode, formatPrinterHealthLog, normalizePrinterHealth } from '../server/collectors/printer-info';
import { checkWebsiteUrl, getCertificateExpiry, normalizeWebsiteUrl } from '../server/collectors/uptime';
import { clearGeoCache, lookupIpGeo, parseGeoResponse, parsePingOutput, parseRdapRecord, parseTracerouteOutput } from '../server/network-tools';
import sharedContactsWorker from '../server/shared-contacts/index';
import { migrateDatabase, openLocalDatabase } from '../server/shared-contacts/sqlite';
import { clearDeviceImageFailureCache, deviceImageKey, findDeviceImage, forgetDeviceImageFailure, hasRecentDeviceImageFailure, rememberDeviceImageFailure, selectDeviceImage } from '../server/device-image';

const ROOT = path.resolve(import.meta.dirname, '..');

let server: ChildProcess | null = null;
let serverLog = '';
let dataDir = '';
let baseUrl = '';
let sessionCookie = '';
let rdapMockServer: http.Server | null = null;
const rdapMockRequests: { method: string; url: string; accept: string }[] = [];
let deviceImageMockServer: http.Server | null = null;
const deviceImageRequests: string[] = [];
let googleMockServer: http.Server | null = null;
let googleMockBase = '';
const googleMockRequests: { method: string; url: string; body: string }[] = [];
let googleMockNextId = 1;
let googleMockTokenFailureStatus: number | null = null;
const googleMockRejectCreateEmails = new Set<string>();

type GoogleMockContact = { id: string; firstName: string; lastName: string; email: string; department: string };
const googleMockImportedContacts: GoogleMockContact[] = [
  { id: 'import-1', firstName: 'Ivy', lastName: 'Import', email: 'ivy.import@example.com', department: 'Finance' },
  { id: 'import-2', firstName: 'Owen', lastName: 'Import', email: 'owen.import@example.com', department: 'Legal' },
  { id: 'import-3', firstName: 'Maya', lastName: 'Import', email: 'maya.import@example.com', department: 'Research' },
];

function googleEntryXml(contact: GoogleMockContact): string {
  const self = `${googleMockBase}/m8/feeds/contacts/example.com/full/${contact.id}`;
  const edit = `${self}/1`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<entry xmlns="http://www.w3.org/2005/Atom" xmlns:gd="http://schemas.google.com/g/2005">
  <id>${self}</id>
  <title type="text">${contact.firstName} ${contact.lastName}</title>
  <link rel="self" href="${self}" />
  <link rel="edit" href="${edit}" />
  <gd:name>
    <gd:givenName>${contact.firstName}</gd:givenName>
    <gd:familyName>${contact.lastName}</gd:familyName>
    <gd:fullName>${contact.firstName} ${contact.lastName}</gd:fullName>
  </gd:name>
  <gd:email rel="http://schemas.google.com/g/2005#work" address="${contact.email}" primary="true" />
  <gd:organization rel="http://schemas.google.com/g/2005#work">
    <gd:orgName>${contact.department}</gd:orgName>
    <gd:orgDepartment>${contact.department}</gd:orgDepartment>
  </gd:organization>
</entry>`;
}

function googleFeedXml(contacts: GoogleMockContact[], nextUrl: string | null): string {
  const nextLink = nextUrl ? `<link rel="next" href="${nextUrl}" />` : '';
  return `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:gd="http://schemas.google.com/g/2005">
  <title>Shared Contacts</title>
  ${nextLink}
  ${contacts.map(googleEntryXml).join('\n')}
</feed>`;
}

function sendRdapJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/rdap+json', Connection: 'close' });
  res.end(JSON.stringify(body));
}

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

async function startScannerFlowServer(options: { tempDir: string; stateFile: string; logFile: string }): Promise<{
  call: (method: string, route: string, body?: unknown) => Promise<{ status: number; json: any; text: string }>;
  stop: () => Promise<void>;
  url: string;
}> {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ['--import', 'tsx', '--import', './tests/windows-scanner-transport-mock.mjs', 'server/index.ts'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      SIGHTLINE_DATA_DIR: options.tempDir,
      SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64),
      SIGHTLINE_SCANNER_CALLBACK_URL: url,
      SIGHTLINE_SCANNER_TIMEOUT_MS: '1500',
      WINDOWS_SCANNER_MOCK_STATE_FILE: options.stateFile,
      WINDOWS_SCANNER_MOCK_LOG: options.logFile,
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
      if (child.exitCode !== null) throw new Error(`Scanner flow test server exited early with code ${child.exitCode}.\n${log}`);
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
    if (!ready) throw new Error(`Scanner flow test server did not become ready in 20000 ms.\n${log}`);
    const setup = await fetch(`${url}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'scanner-admin@example.com', displayName: 'Scanner Admin', password: 'Scanner-Test-Password-1!' }),
    });
    if (setup.status !== 201) throw new Error(`Scanner flow test setup failed with status ${setup.status}: ${await setup.text()}`);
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
    return { call, stop, url };
  } catch (err) {
    await stop();
    throw err;
  }
}

async function startWindowsFingerprintServer(): Promise<{ port: number; stop: () => Promise<void> }> {
  for (const port of [8000, 8001, 8080, 9090, 3000]) {
    const fingerprint = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html', Server: 'Microsoft-Windows/10.0' });
      res.end('<html><head><title>Windows workstation</title></head><body>Windows host</body></html>');
    });
    try {
      await new Promise<void>((resolve, reject) => {
        fingerprint.once('error', reject);
        fingerprint.listen(port, '127.0.0.1', () => resolve());
      });
      return { port, stop: () => new Promise<void>((resolve) => fingerprint.close(() => resolve())) };
    } catch {
      fingerprint.close();
    }
  }
  throw new Error('No common web port is free for the Windows fingerprint mock.');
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
  googleMockServer = http.createServer(async (req, res) => {
    const url = req.url ?? '';
    const method = req.method ?? '';
    let body = '';
    for await (const chunk of req) body += Buffer.from(chunk).toString('utf8');
    googleMockRequests.push({ method, url, body });

    const basePath = new URL(url, 'http://localhost').pathname;
    if (basePath === '/token') {
      if (googleMockTokenFailureStatus !== null) {
        res.writeHead(googleMockTokenFailureStatus, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'Token has been expired or revoked.' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const grantType = new URLSearchParams(body).get('grant_type');
      res.end(JSON.stringify(grantType === 'authorization_code'
        ? { access_token: 'mock-google-token', refresh_token: 'mock-issued-refresh-token' }
        : { access_token: 'mock-google-token' }));
      return;
    }

    const feedPath = '/m8/feeds/contacts/example.com/full';
    if (method === 'GET' && basePath === feedPath) {
      const page = new URL(url, 'http://localhost').searchParams.get('page');
      const xml = page === '2'
        ? googleFeedXml([googleMockImportedContacts[2]], null)
        : googleFeedXml(googleMockImportedContacts.slice(0, 2), `${googleMockBase}${feedPath}?page=2`);
      res.writeHead(200, { 'Content-Type': 'application/atom+xml; charset=utf-8' });
      res.end(xml);
      return;
    }
    if (method === 'POST' && basePath === feedPath) {
      const rejectedEmail = Array.from(googleMockRejectCreateEmails).find((email) => body.includes(email));
      if (rejectedEmail) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: `Mock create rejected for ${rejectedEmail}` } }));
        return;
      }
      const contact: GoogleMockContact = {
        id: `created-${googleMockNextId}`, firstName: 'Mock', lastName: `Created ${googleMockNextId}`,
        email: `created-${googleMockNextId}@example.com`, department: 'Operations',
      };
      googleMockNextId += 1;
      res.writeHead(201, { 'Content-Type': 'application/atom+xml; charset=utf-8' });
      res.end(googleEntryXml(contact));
      return;
    }

    const editMatch = new RegExp(`^${feedPath}/([^/]+)/1$`).exec(basePath);
    if (editMatch && method === 'PUT') {
      const contact = googleMockImportedContacts.find((item) => item.id === editMatch[1]) ?? {
        id: editMatch[1], firstName: 'Mock', lastName: 'Updated', email: 'updated@example.com', department: 'Operations',
      };
      res.writeHead(200, { 'Content-Type': 'application/atom+xml; charset=utf-8' });
      res.end(googleEntryXml(contact));
      return;
    }
    if (editMatch && method === 'DELETE') {
      res.writeHead(204);
      res.end();
      return;
    }

    const entryMatch = new RegExp(`^${feedPath}/([^/]+)$`).exec(basePath);
    if (entryMatch && method === 'GET') {
      const contact = googleMockImportedContacts.find((item) => item.id === entryMatch[1]);
      if (!contact) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'Contact not found' } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/atom+xml; charset=utf-8' });
      res.end(googleEntryXml(contact));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'Mock route not found' } }));
  });
  await new Promise<void>((resolve) => { googleMockServer!.listen(0, '127.0.0.1', () => resolve()); });
  const googleAddress = googleMockServer.address();
  const googlePort = typeof googleAddress === 'object' && googleAddress ? googleAddress.port : 0;
  googleMockBase = `http://127.0.0.1:${googlePort}`;

  rdapMockServer = http.createServer((req, res) => {
    const url = req.url ?? '';
    rdapMockRequests.push({ method: req.method ?? '', url, accept: String(req.headers.accept ?? '') });
    if (url === '/domain/example.test') {
      sendRdapJson(res, 200, {
        objectClassName: 'domain',
        ldhName: 'EXAMPLE.TEST',
        status: ['client transfer prohibited', 'active'],
        events: [
          { eventAction: 'registration', eventDate: '2020-01-02T00:00:00Z' },
          { eventAction: 'last changed', eventDate: '2024-02-03T04:05:06Z' },
          { eventAction: 'expiration', eventDate: '2027-01-02T00:00:00Z' },
        ],
        nameservers: [{ ldhName: 'NS1.EXAMPLE.TEST' }, { ldhName: 'ns2.example.test' }],
        entities: [
          {
            roles: ['registrar'],
            vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Mock Registrar, Inc.']]],
          },
        ],
      });
      return;
    }
    if (url === '/ip/203.0.113.10') {
      sendRdapJson(res, 200, {
        objectClassName: 'ip network',
        handle: 'NET-203-0-113-0-24',
        startAddress: '203.0.113.0',
        endAddress: '203.0.113.255',
        country: 'NL',
        status: ['active'],
        events: [
          { eventAction: 'registration', eventDate: '2010-07-01T00:00:00Z' },
          { eventAction: 'last changed', eventDate: '2025-01-02T03:04:05Z' },
        ],
      });
      return;
    }
    if (url === '/domain/missing.test') {
      sendRdapJson(res, 404, { errorCode: 404, title: 'Not Found' });
      return;
    }
    if (url === '/domain/busy.test') {
      sendRdapJson(res, 429, { errorCode: 429, title: 'Too Many Requests' });
      return;
    }
    sendRdapJson(res, 404, { errorCode: 404, title: 'Not Found' });
  });
  await new Promise<void>((resolve) => { rdapMockServer!.listen(0, '127.0.0.1', () => resolve()); });
  const rdapAddress = rdapMockServer.address();
  const rdapPort = typeof rdapAddress === 'object' && rdapAddress ? rdapAddress.port : 0;

  deviceImageMockServer = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const query = url.searchParams.get('q') ?? url.searchParams.get('gsrsearch') ?? '';
    deviceImageRequests.push(query);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (query === 'dell optiplex 7010') {
      res.end(JSON.stringify({
        results: [
          { title: 'Dell Latitude 3540 laptop', url: 'https://images.example.test/latitude.jpg', foreign_landing_url: 'https://example.test/latitude', creator: 'Someone', license: 'by', license_version: '4.0', width: 900, height: 600 },
          { title: 'Dell OptiPlex 7010 DT (Front)', url: 'https://images.example.test/optiplex-7010.jpg', foreign_landing_url: 'https://commons.example.test/optiplex-7010', creator: 'Bindydad123', license: 'by-sa', license_version: '4.0', width: 1600, height: 1200 },
        ],
      }));
      return;
    }
    res.end(JSON.stringify({ results: [] }));
  });
  await new Promise<void>((resolve) => { deviceImageMockServer!.listen(0, '127.0.0.1', () => resolve()); });
  const deviceImageAddress = deviceImageMockServer.address();
  const deviceImagePort = typeof deviceImageAddress === 'object' && deviceImageAddress ? deviceImageAddress.port : 0;
  const port = await freePort();
  baseUrl = `http://127.0.0.1:${port}`;
  server = spawn(process.execPath, ['--import', 'tsx', '--import', './tests/dns-mock.mjs', 'server/index.ts'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      SIGHTLINE_DATA_DIR: dataDir,
      SIGHTLINE_ENCRYPTION_KEY: 'a'.repeat(64),
      SIGHTLINE_SSH_TERMINAL_IDLE_TIMEOUT_MS: '1500',
      SIGHTLINE_SSH_HOSTNAME_LOOKUP_TIMEOUT_MS: '200',
      SIGHTLINE_RDAP_BASE_URL: `http://127.0.0.1:${rdapPort}`,
      SIGHTLINE_DEVICE_IMAGE_SEARCH_URL: `http://127.0.0.1:${deviceImagePort}/v1/images/`,
      SIGHTLINE_COMMONS_IMAGE_SEARCH_URL: `http://127.0.0.1:${deviceImagePort}/w/api.php`,
      SIGHTLINE_DEVICE_IMAGE_FAILURE_TTL_MS: '1500',
      GOOGLE_DOMAIN: 'example.com',
      GOOGLE_CLIENT_ID: 'mock-client-id',
      GOOGLE_CLIENT_SECRET: 'mock-client-secret',
      GOOGLE_REFRESH_TOKEN: 'mock-refresh-token',
      GOOGLE_API_BASE_URL: googleMockBase,
      GOOGLE_TOKEN_URL: `${googleMockBase}/token`,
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
  if (rdapMockServer) {
    const mock = rdapMockServer;
    rdapMockServer = null;
    await new Promise<void>((resolve) => { mock.close(() => resolve()); });
  }
  if (googleMockServer) {
    const mock = googleMockServer;
    googleMockServer = null;
    await new Promise<void>((resolve) => { mock.close(() => resolve()); });
  }
  if (deviceImageMockServer) {
    const mock = deviceImageMockServer;
    deviceImageMockServer = null;
    await new Promise<void>((resolve) => { mock.close(() => resolve()); });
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
  assert.deepEqual(res.json.protocolHealth.map((item: any) => item.key), ['snmp', 'lldp', 'wmi', 'ssh', 'cloud']);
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

test('SSH terminal requires manage permission and connects with saved discovery credentials', async () => {
  const sshPort = await freePort();
  const password = 'ssh-terminal-test-pass-7c1';
  const keyPassphrase = 'ssh-terminal-key-passphrase-5e2';
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const { privateKey: keyPrivateKey, publicKey: keyPublicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: keyPassphrase },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const parsedKeyPublic = ssh2.utils.parseKey(keyPrivateKey, keyPassphrase);
  assert.equal(parsedKeyPublic instanceof Error, false);
  if (parsedKeyPublic instanceof Error) throw parsedKeyPublic;
  assert.equal(keyPublicKey.includes('BEGIN PUBLIC KEY'), true);
  const SshServer = ssh2.Server;
  const sshServer = new SshServer({ hostKeys: [privateKey] }, (client: any) => {
    client.on('authentication', (ctx: any) => {
      if (ctx.method === 'password') {
        if (ctx.username === 'discover-user' && ctx.password === password) ctx.accept();
        else ctx.reject();
        return;
      }
      if (ctx.method === 'publickey' && ctx.username === 'key-user') {
        const keyMatches = Buffer.isBuffer(ctx.key?.data) && ctx.key.data.equals(parsedKeyPublic.getPublicSSH());
        if (!keyMatches) {
          ctx.reject();
          return;
        }
        if (!ctx.signature) {
          ctx.accept();
          return;
        }
        const signatureValid = parsedKeyPublic.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true;
        if (signatureValid) ctx.accept();
        else ctx.reject();
        return;
      }
      ctx.reject();
    });
    client.on('ready', () => {
      client.on('session', (accept: any) => {
        const session = accept();
        session.on('pty', (acceptPty: any) => acceptPty?.());
        session.on('shell', (acceptShell: any) => {
          const stream = acceptShell();
          stream.write('mock-ssh> ');
          stream.on('data', (chunk: Buffer) => {
            const text = chunk.toString('utf8');
            stream.write(`echo:${text}`);
            if (text.includes('\r') || text.includes('\n')) stream.write('\r\nmock-ssh> ');
          });
        });
      });
    });
    client.on('error', () => { /* ignore client disconnects */ });
  });
  await new Promise<void>((resolve, reject) => {
    sshServer.once('error', reject);
    sshServer.listen(sshPort, '127.0.0.1', () => resolve());
  });

  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let credentialId: string | null = null;
  let keyCredentialId: string | null = null;
  let wrongKeyCredentialId: string | null = null;
  let viewerId: string | null = null;
  const assetIds = ['ast_ssh_terminal_test', 'ast_ssh_terminal_fallback_test', 'ast_ssh_terminal_timeout_test', 'ast_network_terminal_test', 'ast_ssh_key_terminal_test', 'ast_ssh_key_bad_terminal_test'];
  const cleanupDb = () => {
    const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      for (const id of assetIds) db.prepare('DELETE FROM assets WHERE id = ?').run(id);
    } finally {
      db.close();
    }
  };
  const waitForTerminalActivity = async (predicate: (entry: any) => boolean, description: string) => {
    const deadline = Date.now() + 4000;
    let detail: any = null;
    while (Date.now() < deadline) {
      detail = await api('GET', '/api/assets/ast_ssh_terminal_test');
      const found = detail.json.activity?.find(predicate);
      if (found) return found;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.fail(`Missing SSH terminal activity: ${description}. Last activity: ${JSON.stringify(detail?.json?.activity ?? [])}`);
  };
  try {
    const credentialRes = await api('POST', '/api/credentials', {
      name: 'SSH terminal test profile',
      kind: 'ssh_password',
      hostHint: '127.0.0.1',
      username: 'discover-user',
      fields: { port: String(sshPort) },
      secret: { password },
    });
    assert.equal(credentialRes.status, 201);
    credentialId = credentialRes.json.credential.id;
    assert.equal(credentialRes.text.includes(password), false);

    const now = new Date().toISOString();
    const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      const insert = db.prepare(`
        INSERT INTO assets (id, hostname, ip, type, status, criticality, sources, tags, notes, open_ports, first_seen, last_seen, is_demo, created_at, updated_at, ssh_credential_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      insert.run('ast_ssh_terminal_test', 'localhost', '10.0.0.98', 'server', 'online', 'high', JSON.stringify(['ssh']), '[]', '', JSON.stringify([{ port: sshPort, protocol: 'tcp', service: 'ssh' }]), now, now, 0, now, now, credentialId);
      insert.run('ast_ssh_terminal_fallback_test', 'offline-pc.invalid', '127.0.0.1', 'server', 'online', 'high', JSON.stringify(['ssh']), '[]', '', JSON.stringify([{ port: sshPort, protocol: 'tcp', service: 'ssh' }]), now, now, 0, now, now, credentialId);
      insert.run('ast_ssh_terminal_timeout_test', 'hanging-host.test', '127.0.0.1', 'server', 'online', 'high', JSON.stringify(['ssh']), '[]', '', JSON.stringify([{ port: sshPort, protocol: 'tcp', service: 'ssh' }]), now, now, 0, now, now, credentialId);
      insert.run('ast_network_terminal_test', 'network-mock-host', '127.0.0.2', 'unknown', 'online', 'medium', JSON.stringify(['network']), '[]', '', '[]', now, now, 0, now, now, null);
    } finally {
      db.close();
    }

    const detail = await api('GET', '/api/assets/ast_ssh_terminal_test');
    assert.equal(detail.status, 200);
    assert.equal(detail.json.sshTerminalAvailable, true);
    assert.equal(detail.json.sshTerminalIdleTimeoutMs, 1500);
    assert.equal(detail.text.includes(password), false);
    const networkDetail = await api('GET', '/api/assets/ast_network_terminal_test');
    assert.equal(networkDetail.status, 200);
    assert.equal(networkDetail.json.sshTerminalAvailable, false);

    const viewerRes = await api('POST', '/api/users', {
      username: 'ssh-terminal-viewer@example.com', displayName: 'SSH Viewer', roleId: 'role_viewer', password: 'Ssh-Viewer-Password-1!',
    });
    assert.equal(viewerRes.status, 201);
    viewerId = viewerRes.json.user.id;
    const viewerCookie = await loginCookie('ssh-terminal-viewer@example.com', 'Ssh-Viewer-Password-1!');
    const denied = await request('POST', '/api/assets/ast_ssh_terminal_test/ssh-terminal', {}, viewerCookie);
    assert.equal(denied.status, 403);
    const deniedNetwork = await request('POST', '/api/assets/ast_network_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(deniedNetwork.status, 400);
    assert.match(deniedNetwork.json.error, /not discovered via SSH/i);

    const ticketRes = await request('POST', '/api/assets/ast_ssh_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(ticketRes.status, 201);
    assert.equal(ticketRes.json.host, 'localhost');
    assert.equal(ticketRes.json.port, sshPort);
    assert.equal(ticketRes.json.username, 'discover-user');
    assert.equal(ticketRes.json.credentialName, 'SSH terminal test profile');
    assert.equal(ticketRes.text.includes(password), false);
    assert.ok(ticketRes.json.ticket);

    const fallbackTicketRes = await request('POST', '/api/assets/ast_ssh_terminal_fallback_test/ssh-terminal', {}, adminCookie);
    assert.equal(fallbackTicketRes.status, 201);
    assert.equal(fallbackTicketRes.json.host, '127.0.0.1');
    assert.equal(fallbackTicketRes.json.port, sshPort);

    const timeoutStartedAt = Date.now();
    const timeoutTicketRes = await request('POST', '/api/assets/ast_ssh_terminal_timeout_test/ssh-terminal', {}, adminCookie);
    const timeoutElapsedMs = Date.now() - timeoutStartedAt;
    assert.equal(timeoutTicketRes.status, 201);
    assert.equal(timeoutTicketRes.json.host, '127.0.0.1');
    assert.equal(timeoutTicketRes.json.port, sshPort);
    assert.ok(timeoutElapsedMs < 1500, `SSH hostname lookup did not time out fast enough (${timeoutElapsedMs} ms)`);

    const fallbackReady = await new Promise<any>((resolve, reject) => {
      const ws = new WebSocket(`${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(fallbackTicketRes.json.ticket)}`);
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('SSH fallback WebSocket timed out')); }, 8000);
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        if (message.type === 'ready') { clearTimeout(timer); ws.close(); resolve(message); }
        if (message.type === 'error') { clearTimeout(timer); ws.close(); reject(new Error(message.message)); }
      });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
    assert.equal(fallbackReady.host, '127.0.0.1');
    assert.equal(fallbackReady.username, 'discover-user');

    const wsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(ticketRes.json.ticket)}`;
    const session = await new Promise<{ messages: any[]; data: string }>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      let buffer = '';
      let sent = false;
      const messages: any[] = [];
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('SSH terminal WebSocket timed out')); }, 8000);
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        messages.push(message);
        if (message.type === 'data') buffer += message.data;
        if (message.type === 'ready' && !sent) {
          sent = true;
          ws.send(JSON.stringify({ type: 'input', data: 'whoami\r' }));
        }
        if (message.type === 'error') {
          clearTimeout(timer);
          ws.close();
          reject(new Error(message.message));
        } else if (buffer.includes('echo:whoami')) {
          clearTimeout(timer);
          ws.close();
          resolve({ messages, data: buffer });
        }
      });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
    const ready = session.messages.find((message) => message.type === 'ready');
    assert.ok(ready);
    assert.equal(ready.credentialName, 'SSH terminal test profile');
    assert.equal(ready.username, 'discover-user');
    assert.equal(ready.port, sshPort);
    assert.match(session.data, /mock-ssh>/);
    assert.match(session.data, /echo:whoami/);

    const connectActivity = await waitForTerminalActivity(
      (entry: any) => entry.type === 'asset' && entry.title === 'SSH terminal connected to localhost',
      'connect event',
    );
    assert.match(connectActivity.detail, /discover-user@localhost:/);
    assert.match(connectActivity.detail, /discovery SSH profile: SSH terminal test profile/);
    assert.match(connectActivity.detail, /Opened by API Admin/);
    const disconnectActivity = await waitForTerminalActivity(
      (entry: any) => entry.type === 'asset' && entry.title === 'SSH terminal disconnected from localhost',
      'disconnect event',
    );
    assert.match(disconnectActivity.detail, /Terminal closed/);
    assert.match(disconnectActivity.detail, /Opened by API Admin/);

    const replayError = await new Promise<any>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Replay check timed out')); }, 5000);
      ws.on('message', (raw) => {
        const message = JSON.parse(raw.toString());
        if (message.type === 'error') { clearTimeout(timer); ws.close(); resolve(message); }
      });
      ws.on('error', reject);
    });
    assert.match(replayError.message, /expired or is not valid/i);

    const toolDenied = await request('POST', '/api/tools/ssh-terminal', { host: '127.0.0.1' }, viewerCookie);
    assert.equal(toolDenied.status, 403);
    assert.equal((await request('GET', '/api/tools/ssh-credentials', undefined, viewerCookie)).status, 403);
    const profileList = await request('GET', '/api/tools/ssh-credentials', undefined, adminCookie);
    assert.equal(profileList.status, 200);
    const listedProfile = profileList.json.items.find((item: any) => item.id === credentialId);
    assert.ok(listedProfile);
    assert.equal(listedProfile.name, 'SSH terminal test profile');
    assert.deepEqual(Object.keys(listedProfile).sort(), ['hostHint', 'id', 'name']);
    assert.equal(profileList.text.includes(password), false);
    const chosenTicket = await request('POST', '/api/tools/ssh-terminal', { host: '127.0.0.1', credentialId }, adminCookie);
    assert.equal(chosenTicket.status, 201);
    assert.equal(chosenTicket.json.credentialName, 'SSH terminal test profile');
    const badCredential = await request('POST', '/api/tools/ssh-terminal', { host: '127.0.0.1', credentialId: 'crd_missing' }, adminCookie);
    assert.equal(badCredential.status, 400);
    assert.match(badCredential.json.error, /valid SSH credential profile/i);
    const toolBadHost = await request('POST', '/api/tools/ssh-terminal', { host: 'bad host!' }, adminCookie);
    assert.equal(toolBadHost.status, 400);
    const toolTicketRes = await request('POST', '/api/tools/ssh-terminal', { host: '127.0.0.1' }, adminCookie);
    assert.equal(toolTicketRes.status, 201);
    assert.equal(toolTicketRes.json.host, '127.0.0.1');
    assert.equal(toolTicketRes.json.port, sshPort);
    assert.equal(toolTicketRes.json.username, 'discover-user');
    assert.equal(toolTicketRes.json.credentialName, 'SSH terminal test profile');
    assert.equal(toolTicketRes.json.idleTimeoutMs, 1500);
    assert.equal(toolTicketRes.text.includes(password), false);
    const toolReady = await new Promise<any>((resolve, reject) => {
      const ws = new WebSocket(`${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(toolTicketRes.json.ticket)}`);
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Tool SSH terminal WebSocket timed out')); }, 8000);
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        if (message.type === 'ready') { clearTimeout(timer); ws.close(); resolve(message); }
        if (message.type === 'error') { clearTimeout(timer); ws.close(); reject(new Error(message.message)); }
      });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
    assert.equal(toolReady.host, '127.0.0.1');
    assert.equal(toolReady.username, 'discover-user');
    assert.equal(toolReady.credentialName, 'SSH terminal test profile');

    const idleTicketRes = await request('POST', '/api/assets/ast_ssh_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(idleTicketRes.status, 201);
    const idleWsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(idleTicketRes.json.ticket)}`;
    const idleSession = await new Promise<{ messages: any[]; readyAt: number; closedAt: number }>((resolve, reject) => {
      const ws = new WebSocket(idleWsUrl);
      const messages: any[] = [];
      let readyAt = 0;
      let closedAt = 0;
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Idle timeout check timed out')); }, 6000);
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        messages.push(message);
        if (message.type === 'ready') readyAt = Date.now();
        if (message.type === 'error') {
          clearTimeout(timer);
          ws.close();
          reject(new Error(message.message));
        }
      });
      ws.on('close', () => {
        closedAt = Date.now();
        clearTimeout(timer);
        resolve({ messages, readyAt, closedAt });
      });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
    assert.ok(idleSession.readyAt > 0, 'Idle timeout session did not become ready.');
    assert.ok(idleSession.closedAt - idleSession.readyAt >= 1000, 'Idle timeout closed the session too early.');
    const idleStatuses = idleSession.messages.filter((message) => message.type === 'status').map((message) => String(message.message));
    assert.ok(idleStatuses.some((message) => /closed after 1\.5 seconds of inactivity\./i.test(message)), `Missing idle timeout status: ${JSON.stringify(idleStatuses)}`);
    const idleDisconnect = await waitForTerminalActivity(
      (entry: any) => entry.type === 'asset' && entry.title === 'SSH terminal disconnected from localhost' && /inactivity/i.test(entry.detail),
      'idle timeout disconnect event',
    );
    assert.match(idleDisconnect.detail, /Closed after 1\.5 seconds of inactivity/);
    assert.match(idleDisconnect.detail, /Opened by API Admin/);

    const activeTicketRes = await request('POST', '/api/assets/ast_ssh_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(activeTicketRes.status, 201);
    const activeWsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(activeTicketRes.json.ticket)}`;
    const activeIdleSession = await new Promise<{ messages: any[]; readyAt: number; closedAt: number; inputTimes: number[] }>((resolve, reject) => {
      const ws = new WebSocket(activeWsUrl);
      const messages: any[] = [];
      const inputTimes: number[] = [];
      const keepAliveTimers: ReturnType<typeof setTimeout>[] = [];
      let readyAt = 0;
      let closedAt = 0;
      let closed = false;
      const clearKeepAliveTimers = () => {
        for (const keepAlive of keepAliveTimers) clearTimeout(keepAlive);
      };
      const timer = setTimeout(() => {
        clearKeepAliveTimers();
        ws.terminate();
        reject(new Error('Active idle timeout check timed out'));
      }, 9000);
      const sendInput = () => {
        if (closed) return;
        inputTimes.push(Date.now());
        ws.send(JSON.stringify({ type: 'input', data: 'x' }));
      };
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        messages.push(message);
        if (message.type === 'ready') {
          readyAt = Date.now();
          for (const delay of [400, 800, 1200, 1600, 2000]) {
            keepAliveTimers.push(setTimeout(sendInput, delay));
          }
        }
        if (message.type === 'error') {
          clearTimeout(timer);
          clearKeepAliveTimers();
          ws.close();
          reject(new Error(message.message));
        }
      });
      ws.on('close', () => {
        closed = true;
        closedAt = Date.now();
        clearTimeout(timer);
        clearKeepAliveTimers();
        resolve({ messages, readyAt, closedAt, inputTimes });
      });
      ws.on('error', (err) => {
        clearTimeout(timer);
        clearKeepAliveTimers();
        reject(err);
      });
    });
    assert.ok(activeIdleSession.readyAt > 0, 'Active idle timeout session did not become ready.');
    assert.equal(activeIdleSession.inputTimes.length, 5, 'The active idle timeout session did not accept all keep-alive inputs.');
    const lastInputAt = activeIdleSession.inputTimes[activeIdleSession.inputTimes.length - 1];
    assert.ok(lastInputAt - activeIdleSession.readyAt >= 1800, 'The keep-alive inputs did not continue past the first idle period.');
    assert.ok(activeIdleSession.closedAt > lastInputAt, 'The session closed before the last keep-alive input.');
    assert.ok(activeIdleSession.closedAt - lastInputAt >= 1000, 'The session closed too early after the final keyboard input.');
    assert.ok(activeIdleSession.closedAt - activeIdleSession.readyAt > 2500, 'The session did not stay open past the first idle timeout.');
    const activeIdleStatuses = activeIdleSession.messages.filter((message) => message.type === 'status').map((message) => String(message.message));
    assert.ok(activeIdleStatuses.some((message) => /closed after 1\.5 seconds of inactivity\./i.test(message)), `Missing active idle timeout status: ${JSON.stringify(activeIdleStatuses)}`);

    const emptyTicketRes = await request('POST', '/api/assets/ast_ssh_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(emptyTicketRes.status, 201);
    const emptyWsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(emptyTicketRes.json.ticket)}`;
    const emptyInputSession = await new Promise<{ messages: any[]; readyAt: number; closedAt: number; emptyInputAt: number }>((resolve, reject) => {
      const ws = new WebSocket(emptyWsUrl);
      const messages: any[] = [];
      let readyAt = 0;
      let closedAt = 0;
      let emptyInputAt = 0;
      let closed = false;
      let emptyInputTimer: ReturnType<typeof setTimeout> | null = null;
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Empty input idle timeout check timed out')); }, 6000);
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        messages.push(message);
        if (message.type === 'ready') {
          readyAt = Date.now();
          const sendEmptyInput = () => {
            if (closed) return;
            emptyInputAt = Date.now();
            ws.send(JSON.stringify({ type: 'input', data: '' }));
          };
          emptyInputTimer = setTimeout(() => {
            sendEmptyInput();
            emptyInputTimer = setInterval(sendEmptyInput, 150);
          }, 150);
        }
        if (message.type === 'error') {
          clearTimeout(timer);
          if (emptyInputTimer) clearTimeout(emptyInputTimer);
          ws.close();
          reject(new Error(message.message));
        }
      });
      ws.on('close', () => {
        closed = true;
        closedAt = Date.now();
        clearTimeout(timer);
        if (emptyInputTimer) clearTimeout(emptyInputTimer);
        resolve({ messages, readyAt, closedAt, emptyInputAt });
      });
      ws.on('error', (err) => {
        clearTimeout(timer);
        if (emptyInputTimer) clearTimeout(emptyInputTimer);
        reject(err);
      });
    });
    assert.ok(emptyInputSession.readyAt > 0, 'Empty input idle timeout session did not become ready.');
    assert.ok(emptyInputSession.emptyInputAt > 0, 'The empty input message was not sent.');
    assert.ok(emptyInputSession.closedAt > emptyInputSession.emptyInputAt, 'The session closed before the empty input was sent.');
    assert.ok(emptyInputSession.closedAt - emptyInputSession.readyAt >= 1000, 'Empty input idle timeout closed the session too early.');
    assert.ok(emptyInputSession.closedAt - emptyInputSession.readyAt < 5000, `Empty input idle session stayed open too long: session lasted ${emptyInputSession.closedAt - emptyInputSession.readyAt} ms.`);
    // Empty inputs keep arriving until close. If any one reset the 1.5 s timer, the session would stay open or close at least 1.5 s after the last empty input.
    assert.ok(emptyInputSession.closedAt - emptyInputSession.emptyInputAt < 1500, 'Empty input reset the idle timer.');
    const emptyInputStatuses = emptyInputSession.messages.filter((message) => message.type === 'status').map((message) => String(message.message));
    assert.ok(emptyInputStatuses.some((message) => /closed after 1\.5 seconds of inactivity\./i.test(message)), `Missing empty input idle timeout status: ${JSON.stringify(emptyInputStatuses)}`);

    const keyCredentialRes = await api('POST', '/api/credentials', {
      name: 'SSH terminal key test profile',
      kind: 'ssh_key',
      hostHint: '127.0.0.1',
      username: 'key-user',
      fields: { port: String(sshPort) },
      secret: { privateKey: keyPrivateKey, passphrase: keyPassphrase },
    });
    assert.equal(keyCredentialRes.status, 201);
    keyCredentialId = keyCredentialRes.json.credential.id;
    assert.match(keyCredentialRes.json.credential.summary, /with passphrase/);
    assert.equal(keyCredentialRes.text.includes(keyPassphrase), false);
    assert.equal(keyCredentialRes.text.includes('BEGIN RSA PRIVATE KEY'), false);
    assert.equal(readStoredSecret('credentials', keyCredentialId!).includes(keyPassphrase), false);
    assert.equal(readStoredSecret('credentials', keyCredentialId!).includes('BEGIN RSA PRIVATE KEY'), false);

    const wrongKeyCredentialRes = await api('POST', '/api/credentials', {
      name: 'SSH terminal wrong key passphrase profile',
      kind: 'ssh_key',
      hostHint: '127.0.0.1',
      username: 'key-user',
      fields: { port: String(sshPort) },
      secret: { privateKey: keyPrivateKey, passphrase: 'wrong-key-passphrase' },
    });
    assert.equal(wrongKeyCredentialRes.status, 201);
    wrongKeyCredentialId = wrongKeyCredentialRes.json.credential.id;

    const keyNow = new Date().toISOString();
    const keyDb = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      const insertKey = keyDb.prepare(`
        INSERT INTO assets (id, hostname, ip, type, status, criticality, sources, tags, notes, open_ports, first_seen, last_seen, is_demo, created_at, updated_at, ssh_credential_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      insertKey.run('ast_ssh_key_terminal_test', 'localhost', '127.0.0.1', 'server', 'online', 'high', JSON.stringify(['ssh']), '[]', '', JSON.stringify([{ port: sshPort, protocol: 'tcp', service: 'ssh' }]), keyNow, keyNow, 0, keyNow, keyNow, keyCredentialId);
      insertKey.run('ast_ssh_key_bad_terminal_test', 'localhost', '127.0.0.1', 'server', 'online', 'high', JSON.stringify(['ssh']), '[]', '', JSON.stringify([{ port: sshPort, protocol: 'tcp', service: 'ssh' }]), keyNow, keyNow, 0, keyNow, keyNow, wrongKeyCredentialId);
    } finally {
      keyDb.close();
    }

    const keyDetail = await api('GET', '/api/assets/ast_ssh_key_terminal_test');
    assert.equal(keyDetail.status, 200);
    assert.equal(keyDetail.json.sshTerminalAvailable, true);
    assert.equal(keyDetail.text.includes(keyPassphrase), false);
    const keyTicketRes = await request('POST', '/api/assets/ast_ssh_key_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(keyTicketRes.status, 201);
    assert.equal(keyTicketRes.json.username, 'key-user');
    assert.equal(keyTicketRes.json.credentialName, 'SSH terminal key test profile');
    assert.equal(keyTicketRes.text.includes(keyPassphrase), false);
    assert.equal(keyTicketRes.text.includes('BEGIN RSA PRIVATE KEY'), false);

    const keyWsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(keyTicketRes.json.ticket)}`;
    const keySession = await new Promise<{ messages: any[]; data: string }>((resolve, reject) => {
      const ws = new WebSocket(keyWsUrl);
      let buffer = '';
      let sent = false;
      const messages: any[] = [];
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('SSH key terminal WebSocket timed out')); }, 8000);
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        messages.push(message);
        if (message.type === 'data') buffer += message.data;
        if (message.type === 'ready' && !sent) {
          sent = true;
          ws.send(JSON.stringify({ type: 'input', data: 'key-check\r' }));
        }
        if (message.type === 'error') {
          clearTimeout(timer);
          ws.close();
          reject(new Error(message.message));
        } else if (buffer.includes('echo:key-check')) {
          clearTimeout(timer);
          ws.close();
          resolve({ messages, data: buffer });
        }
      });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
    const keyReady = keySession.messages.find((message) => message.type === 'ready');
    assert.ok(keyReady);
    assert.equal(keyReady.credentialName, 'SSH terminal key test profile');
    assert.equal(keyReady.username, 'key-user');
    assert.match(keySession.data, /echo:key-check/);

    const badKeyTicketRes = await request('POST', '/api/assets/ast_ssh_key_bad_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(badKeyTicketRes.status, 201);
    const badKeyWsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/ssh-terminal?ticket=${encodeURIComponent(badKeyTicketRes.json.ticket)}`;
    const badKeyError = await new Promise<any>((resolve, reject) => {
      const ws = new WebSocket(badKeyWsUrl);
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Wrong-passphrase check timed out')); }, 5000);
      ws.on('message', (raw) => {
        const message = JSON.parse(raw.toString());
        if (message.type === 'ready') { clearTimeout(timer); ws.close(); reject(new Error('Wrong passphrase was accepted')); }
        if (message.type === 'error') { clearTimeout(timer); ws.close(); resolve(message); }
      });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
    assert.match(badKeyError.message, /private key could not be opened/i);
    assert.equal((await api('GET', '/api/health')).status, 200);

    assert.equal((await api('DELETE', `/api/credentials/${credentialId}`)).status, 200);
    credentialId = null;
    const afterDelete = await api('GET', '/api/assets/ast_ssh_terminal_test');
    assert.equal(afterDelete.status, 200);
    assert.equal(afterDelete.json.sshTerminalAvailable, false);
    const noCredential = await request('POST', '/api/assets/ast_ssh_terminal_test/ssh-terminal', {}, adminCookie);
    assert.equal(noCredential.status, 400);
    assert.match(noCredential.json.error, /No saved SSH discovery credential/i);
  } finally {
    if (viewerId) await api('DELETE', `/api/users/${viewerId}`);
    if (credentialId) await api('DELETE', `/api/credentials/${credentialId}`);
    if (keyCredentialId) await api('DELETE', `/api/credentials/${keyCredentialId}`);
    if (wrongKeyCredentialId) await api('DELETE', `/api/credentials/${wrongKeyCredentialId}`);
    cleanupDb();
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 1000);
      sshServer.close(() => { clearTimeout(timer); resolve(); });
    });
  }
});

test('tool SSH terminal uses the chosen profile or matches the host hint automatically', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  const firstRes = await api('POST', '/api/credentials', {
    name: 'SSH hint profile one',
    kind: 'ssh_password',
    hostHint: 'terminal-one.example.test',
    username: 'profile-one',
    fields: { port: '2201' },
    secret: { password: 'hint-pass-one' },
  });
  assert.equal(firstRes.status, 201);
  const firstId = firstRes.json.credential.id;
  const secondRes = await api('POST', '/api/credentials', {
    name: 'SSH hint profile two',
    kind: 'ssh_password',
    hostHint: 'terminal-two.example.test',
    username: 'profile-two',
    fields: { port: '2202' },
    secret: { password: 'hint-pass-two' },
  });
  assert.equal(secondRes.status, 201);
  const secondId = secondRes.json.credential.id;
  try {
    const chosen = await request('POST', '/api/tools/ssh-terminal', { host: 'terminal-one.example.test', credentialId: secondId }, adminCookie);
    assert.equal(chosen.status, 201);
    assert.equal(chosen.json.credentialName, 'SSH hint profile two');
    assert.equal(chosen.json.username, 'profile-two');
    assert.equal(chosen.json.port, 2202);
    assert.ok(chosen.json.ticket);

    const autoOne = await request('POST', '/api/tools/ssh-terminal', { host: 'terminal-one.example.test' }, adminCookie);
    assert.equal(autoOne.status, 201);
    assert.equal(autoOne.json.credentialName, 'SSH hint profile one');
    assert.equal(autoOne.json.username, 'profile-one');
    assert.equal(autoOne.json.port, 2201);
    assert.ok(autoOne.json.ticket);

    const autoTwo = await request('POST', '/api/tools/ssh-terminal', { host: '  TERMINAL-TWO.EXAMPLE.TEST ' }, adminCookie);
    assert.equal(autoTwo.status, 201);
    assert.equal(autoTwo.json.credentialName, 'SSH hint profile two');
    assert.equal(autoTwo.json.username, 'profile-two');
    assert.equal(autoTwo.json.port, 2202);
  } finally {
    await api('DELETE', `/api/credentials/${firstId}`);
    await api('DELETE', `/api/credentials/${secondId}`);
  }
});

test('telnet terminal opens a ticket for a host and streams data', async () => {
  const telnetPort = await freePort();
  const received: Buffer[] = [];
  const telnetServer = net.createServer((socket) => {
    socket.write(Buffer.concat([Buffer.from([255, 253, 1]), Buffer.from([255, 251, 1]), Buffer.from('login: ')]));
    socket.on('data', (chunk) => {
      received.push(chunk);
      if (chunk.toString('utf8').includes('whoami')) socket.write('echo:whoami\r\n');
    });
    socket.on('error', () => { /* ignore client disconnects */ });
  });
  await new Promise<void>((resolve, reject) => {
    telnetServer.once('error', reject);
    telnetServer.listen(telnetPort, '127.0.0.1', () => resolve());
  });
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let viewerId: string | null = null;
  try {
    const viewerRes = await api('POST', '/api/users', {
      username: 'telnet-viewer@example.com', displayName: 'Telnet Viewer', roleId: 'role_viewer', password: 'Telnet-Viewer-Password-1!',
    });
    assert.equal(viewerRes.status, 201);
    viewerId = viewerRes.json.user.id;
    const viewerCookie = await loginCookie('telnet-viewer@example.com', 'Telnet-Viewer-Password-1!');
    assert.equal((await request('POST', '/api/tools/telnet-terminal', { host: '127.0.0.1', port: telnetPort }, viewerCookie)).status, 403);
    assert.equal((await request('POST', '/api/tools/telnet-terminal', { host: 'bad host!', port: telnetPort }, adminCookie)).status, 400);
    assert.equal((await request('POST', '/api/tools/telnet-terminal', { host: '', port: telnetPort }, adminCookie)).status, 400);
    assert.equal((await request('POST', '/api/tools/telnet-terminal', { host: '127.0.0.1', port: 70000 }, adminCookie)).status, 400);
    const ticketRes = await request('POST', '/api/tools/telnet-terminal', { host: '127.0.0.1', port: telnetPort }, adminCookie);
    assert.equal(ticketRes.status, 201);
    assert.equal(ticketRes.json.host, '127.0.0.1');
    assert.equal(ticketRes.json.port, telnetPort);
    assert.ok(ticketRes.json.ticket);
    assert.ok(ticketRes.json.idleTimeoutMs);
    const wsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/telnet-terminal?ticket=${encodeURIComponent(ticketRes.json.ticket)}`;
    const session = await new Promise<{ messages: any[]; data: string }>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      let buffer = '';
      let sent = false;
      const messages: any[] = [];
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Telnet terminal WebSocket timed out')); }, 8000);
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        messages.push(message);
        if (message.type === 'data') {
          buffer += message.data;
          if (!sent && buffer.includes('login: ')) {
            sent = true;
            ws.send(JSON.stringify({ type: 'input', data: 'whoami\r' }));
          }
        }
        if (message.type === 'error') {
          clearTimeout(timer);
          ws.close();
          reject(new Error(message.message));
        } else if (buffer.includes('echo:whoami')) {
          clearTimeout(timer);
          ws.close();
          resolve({ messages, data: buffer });
        }
      });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
    assert.match(session.data, /login: /);
    assert.match(session.data, /echo:whoami/);
    assert.equal(session.data.includes('\ufffd'), false);
    assert.equal(session.data.includes('\u00ff'), false);
    const ready = session.messages.find((message) => message.type === 'ready');
    assert.ok(ready);
    assert.equal(ready.host, '127.0.0.1');
    assert.equal(ready.port, telnetPort);
    const negotiation = Buffer.concat(received);
    assert.deepEqual([...negotiation.subarray(0, 6)], [255, 252, 1, 255, 254, 1]);
  } finally {
    if (viewerId) await api('DELETE', `/api/users/${viewerId}`);
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 1000);
      telnetServer.close(() => { clearTimeout(timer); resolve(); });
    });
  }
});

test('telnet terminal rejects invalid or reused tickets and closes after the idle timeout', async () => {
  const telnetPort = await freePort();
  const sockets = new Set<net.Socket>();
  const telnetServer = net.createServer((socket) => {
    sockets.add(socket);
    socket.write('login: ');
    socket.on('data', (chunk) => socket.write(`echo:${chunk.toString('utf8')}`));
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => { /* ignore client disconnects */ });
  });
  await new Promise<void>((resolve, reject) => {
    telnetServer.once('error', reject);
    telnetServer.listen(telnetPort, '127.0.0.1', () => resolve());
  });
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  const waitForTelnetActivity = async (predicate: (entry: any) => boolean, description: string) => {
    const deadline = Date.now() + 4000;
    let rows: any[] = [];
    while (Date.now() < deadline) {
      const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
      try {
        rows = db.prepare("SELECT title, detail FROM activity WHERE title LIKE 'Telnet terminal %' ORDER BY created_at DESC LIMIT 20").all();
        const found = rows.find(predicate);
        if (found) return found as { title: string; detail: string };
      } finally {
        db.close();
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.fail(`Missing Telnet terminal activity: ${description}. Last rows: ${JSON.stringify(rows)}`);
  };
  async function rejectedTelnetTicket(ticket: string) {
    const wsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/telnet-terminal?ticket=${encodeURIComponent(ticket)}`;
    return new Promise<{ message: string; code: number }>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      let message = '';
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Telnet invalid ticket check timed out')); }, 5000);
      ws.on('message', (raw) => {
        let parsed: any;
        try { parsed = JSON.parse(raw.toString()); } catch { return; }
        if (parsed.type === 'error') message = String(parsed.message);
      });
      ws.on('close', (code) => { clearTimeout(timer); resolve({ message, code }); });
      ws.on('error', (err) => { clearTimeout(timer); reject(err); });
    });
  }
  async function runTelnetSession({ emptyInputAtMs = 0, keepAlive = false }: { emptyInputAtMs?: number; keepAlive?: boolean }) {
    const ticketRes = await request('POST', '/api/tools/telnet-terminal', { host: '127.0.0.1', port: telnetPort }, adminCookie);
    assert.equal(ticketRes.status, 201);
    assert.equal(ticketRes.json.idleTimeoutMs, 1500);
    const wsUrl = `${baseUrl.replace(/^http/, 'ws')}/api/telnet-terminal?ticket=${encodeURIComponent(ticketRes.json.ticket)}`;
    return new Promise<{ ticket: string; messages: any[]; readyAt: number; closedAt: number; emptyInputAt: number; inputTimes: number[]; code: number; reason: string }>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      const messages: any[] = [];
      const inputTimes: number[] = [];
      const keepAliveTimers: ReturnType<typeof setTimeout>[] = [];
      let readyAt = 0;
      let closedAt = 0;
      let emptyInputAt = 0;
      let closed = false;
      let emptyInputTimer: ReturnType<typeof setTimeout> | null = null;
      const timer = setTimeout(() => { ws.terminate(); reject(new Error('Telnet idle timeout check timed out')); }, 9000);
      const clearTimers = () => {
        clearTimeout(timer);
        if (emptyInputTimer) clearTimeout(emptyInputTimer);
        for (const keepAliveTimer of keepAliveTimers) clearTimeout(keepAliveTimer);
      };
      ws.on('message', (raw) => {
        let message: any;
        try { message = JSON.parse(raw.toString()); } catch { return; }
        messages.push(message);
        if (message.type === 'ready') {
          readyAt = Date.now();
          if (emptyInputAtMs > 0) {
            const sendEmptyInput = () => {
              if (closed) return;
              emptyInputAt = Date.now();
              ws.send(JSON.stringify({ type: 'input', data: '' }));
            };
            emptyInputTimer = setTimeout(() => {
              sendEmptyInput();
              emptyInputTimer = setInterval(sendEmptyInput, 150);
            }, emptyInputAtMs);
          }
          if (keepAlive) {
            for (const delay of [400, 800, 1200, 1600, 2000]) {
              keepAliveTimers.push(setTimeout(() => {
                if (closed) return;
                inputTimes.push(Date.now());
                ws.send(JSON.stringify({ type: 'input', data: 'x' }));
              }, delay));
            }
          }
        }
        if (message.type === 'error') {
          clearTimers();
          ws.close();
          reject(new Error(message.message));
        }
      });
      ws.on('close', (code, reason) => {
        closed = true;
        closedAt = Date.now();
        clearTimers();
        resolve({ ticket: ticketRes.json.ticket, messages, readyAt, closedAt, emptyInputAt, inputTimes, code, reason: reason.toString() });
      });
      ws.on('error', (err) => { clearTimers(); reject(err); });
    });
  }
  try {
    const invalidTicket = await rejectedTelnetTicket('not-a-real-ticket');
    assert.match(invalidTicket.message, /expired or is not valid/i);
    assert.equal(invalidTicket.code, 1008);

    const idleSession = await runTelnetSession({});
    assert.ok(idleSession.readyAt > 0, 'Idle timeout session did not become ready.');
    assert.equal(idleSession.code, 1000);
    assert.equal(idleSession.reason, 'Idle timeout');
    assert.ok(idleSession.closedAt - idleSession.readyAt >= 1000, 'Idle timeout closed the session too early.');
    assert.ok(idleSession.closedAt - idleSession.readyAt < 5000, `Idle timeout closed the session too late: ${idleSession.closedAt - idleSession.readyAt} ms.`);
    const idleStatuses = idleSession.messages.filter((message) => message.type === 'status').map((message) => String(message.message));
    assert.ok(idleStatuses.some((message) => /closed after 1\.5 seconds of inactivity\./i.test(message)), `Missing idle timeout status: ${JSON.stringify(idleStatuses)}`);
    const idleDisconnect = await waitForTelnetActivity(
      (entry) => entry.title === 'Telnet terminal disconnected from 127.0.0.1' && /inactivity/i.test(entry.detail),
      'idle timeout disconnect event',
    );
    assert.match(idleDisconnect.detail, /Closed after 1\.5 seconds of inactivity/);
    assert.match(idleDisconnect.detail, /Opened by API Admin/);

    const reusedTicket = await rejectedTelnetTicket(idleSession.ticket);
    assert.match(reusedTicket.message, /expired or is not valid/i);
    assert.equal(reusedTicket.code, 1008);

    const activeSession = await runTelnetSession({ keepAlive: true });
    assert.ok(activeSession.readyAt > 0, 'Active idle timeout session did not become ready.');
    assert.equal(activeSession.inputTimes.length, 5, 'The active idle timeout session did not accept all keep-alive inputs.');
    const lastInputAt = activeSession.inputTimes[activeSession.inputTimes.length - 1];
    assert.ok(lastInputAt - activeSession.readyAt >= 1800, 'The keep-alive inputs did not continue past the first idle period.');
    assert.ok(activeSession.closedAt > lastInputAt, 'The session closed before the last keep-alive input.');
    assert.ok(activeSession.closedAt - lastInputAt >= 1000, 'The session closed too early after the final keyboard input.');
    assert.ok(activeSession.closedAt - activeSession.readyAt > 2500, 'The session did not stay open past the first idle timeout.');
    assert.equal(activeSession.code, 1000);
    assert.equal(activeSession.reason, 'Idle timeout');
    const activeStatuses = activeSession.messages.filter((message) => message.type === 'status').map((message) => String(message.message));
    assert.ok(activeStatuses.some((message) => /closed after 1\.5 seconds of inactivity\./i.test(message)), `Missing active idle timeout status: ${JSON.stringify(activeStatuses)}`);

    const emptyInputSession = await runTelnetSession({ emptyInputAtMs: 150 });
    assert.ok(emptyInputSession.readyAt > 0, 'Empty input idle timeout session did not become ready.');
    assert.ok(emptyInputSession.emptyInputAt > 0, 'The empty input message was not sent.');
    assert.equal(emptyInputSession.code, 1000);
    assert.equal(emptyInputSession.reason, 'Idle timeout');
    assert.ok(emptyInputSession.closedAt > emptyInputSession.emptyInputAt, 'The session closed before the empty input was sent.');
    assert.ok(emptyInputSession.closedAt - emptyInputSession.readyAt >= 1000, 'Empty input idle timeout closed the session too early.');
    assert.ok(emptyInputSession.closedAt - emptyInputSession.readyAt < 5000, `Empty input idle session stayed open too long: session lasted ${emptyInputSession.closedAt - emptyInputSession.readyAt} ms.`);
    // Empty inputs keep arriving until close. If any one reset the 1.5 s timer, the session would stay open or close at least 1.5 s after the last empty input.
    assert.ok(emptyInputSession.closedAt - emptyInputSession.emptyInputAt < 1500, 'Empty input reset the idle timer.');
    const emptyInputStatuses = emptyInputSession.messages.filter((message) => message.type === 'status').map((message) => String(message.message));
    assert.ok(emptyInputStatuses.some((message) => /closed after 1\.5 seconds of inactivity\./i.test(message)), `Missing empty input idle timeout status: ${JSON.stringify(emptyInputStatuses)}`);
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 1000);
      telnetServer.close(() => { clearTimeout(timer); resolve(); });
    });
  }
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

test('asset web links prefer HTTPS and use the detected web port', () => {
  const asset = (ip: string | null, hostname: string, openPorts: { port: number; protocol: 'tcp' | 'udp'; service: string }[]) => ({ ip, hostname, openPorts });
  assert.equal(assetWebUrl(asset('10.0.0.5', 'printer', [
    { port: 80, protocol: 'tcp', service: 'http' }, { port: 443, protocol: 'tcp', service: 'https' },
  ])), 'https://10.0.0.5/');
  assert.equal(assetWebUrl(asset('10.0.0.5', 'printer', [{ port: 80, protocol: 'tcp', service: 'http' }])), 'http://10.0.0.5/');
  assert.equal(assetWebUrl(asset('10.0.0.5', 'printer', [{ port: 8080, protocol: 'tcp', service: 'http-alt' }])), 'http://10.0.0.5:8080/');
  assert.equal(assetWebUrl(asset('10.0.0.5', 'printer', [{ port: 8443, protocol: 'tcp', service: 'https-alt' }])), 'https://10.0.0.5:8443/');
  assert.equal(assetWebUrl(asset('10.0.0.5', 'printer', [{ port: 9443, protocol: 'tcp', service: 'https' }])), 'https://10.0.0.5:9443/');
  assert.equal(assetWebUrl(asset(null, 'printer.local', [{ port: 80, protocol: 'tcp', service: 'http' }])), 'http://printer.local/');
  assert.equal(assetWebUrl(asset('10.0.0.5', 'printer', [{ port: 80, protocol: 'udp', service: 'http' }])), null);
  assert.equal(assetWebUrl(asset('10.0.0.5', 'printer', [{ port: 22, protocol: 'tcp', service: 'ssh' }])), null);
  assert.equal(assetWebUrl(asset('bad host', 'printer', [{ port: 80, protocol: 'tcp', service: 'http' }])), null);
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

  const demoPrinters = await api('GET', '/api/assets?type=printer&search=prn-hq-lab&pageSize=50');
  assert.equal(demoPrinters.status, 200);
  const demoPrinter = demoPrinters.json.items[0];
  assert.ok(demoPrinter);
  assert.equal(demoPrinter.printerHealth.state, 'error');
  assert.equal(demoPrinter.printerHealth.pageCount, 48213);
  assert.equal(demoPrinter.printerHealth.supplies.length, 5);
  assert.equal(demoPrinter.printerHealth.supplies.find((supply: any) => supply.color === 'Cyan').status, 'low');
  assert.equal(demoPrinter.printerHealth.alerts.length, 3);
  assert.equal(demoPrinter.printerHealth.alerts[0].label, 'Paper jam');
  assert.equal(demoPrinter.printerHealth.alerts[2].label, 'Part life over — replace part');
  assert.equal(demoPrinter.printerHealth.trays.find((tray: any) => tray.name === 'Tray 2').status, 'empty');
  assert.deepEqual(demoPrinter.printerHealth.errorStates, ['Paper jam', 'Out of paper']);

  const printerFindings = await api('GET', `/api/findings?status=open&assetId=${demoPrinter.id}`);
  assert.equal(printerFindings.status, 200);
  const printerFindingTitles = printerFindings.json.items.map((finding: any) => finding.title);
  for (const title of ['Printer error', 'Printer part needs replacement', 'Printer paper jam', 'Printer out of paper', 'Printer toner low']) {
    assert.ok(printerFindingTitles.includes(title), `missing printer finding: ${title}`);
  }
  const partFinding = printerFindings.json.items.find((finding: any) => finding.title === 'Printer part needs replacement');
  assert.match(partFinding.description, /Fuser maintenance kit needs replacement/);
  assert.equal(partFinding.severity, 'high');
  assert.ok(partFinding.remediation.length > 0);
  assert.equal(printerFindingTitles.includes('Printer toner empty'), false);
  assert.ok(printerFindings.json.items.every((finding: any) => finding.category === 'Printer health' && finding.assetId === demoPrinter.id && finding.assetHostname === demoPrinter.hostname));
  const lowTonerFinding = printerFindings.json.items.find((finding: any) => finding.title === 'Printer toner low');
  assert.match(lowTonerFinding.description, /Cyan Toner Cartridge \(7%\)/);
  assert.equal(lowTonerFinding.severity, 'medium');
  assert.ok(lowTonerFinding.remediation.length > 0);
  const healthFindings = await api('GET', '/api/findings?status=open&category=Printer%20health');
  assert.ok(healthFindings.json.categories.includes('Printer health'));
  assert.ok(healthFindings.json.items.some((finding: any) => finding.assetId === demoPrinter.id));
  const overviewWithPrinter = await api('GET', '/api/overview');
  assert.ok(overviewWithPrinter.json.stats.openFindings >= printerFindings.json.items.length);
  assert.ok(overviewWithPrinter.json.attention.some((item: any) => item.assetId === demoPrinter.id && item.title === 'Printer part needs replacement'));
  assert.ok(overviewWithPrinter.json.printerHealthFindings.length >= printerFindings.json.items.length);
  assert.ok(overviewWithPrinter.json.printerHealthFindings.every((finding: any) => finding.category === 'Printer health' && finding.status === 'open' && finding.description.length > 0 && finding.remediation.length > 0));
  const overviewPartFinding = overviewWithPrinter.json.printerHealthFindings.find((finding: any) => finding.assetId === demoPrinter.id && finding.title === 'Printer part needs replacement');
  assert.ok(overviewPartFinding);
  assert.match(overviewPartFinding.description, /Fuser maintenance kit needs replacement/);
  assert.ok(overviewPartFinding.remediation.length > 0);

  const printerRescan = await api('POST', '/api/scans', {
    name: 'API test demo printer refresh', target: demoPrinter.ip, mode: 'demo', profile: 'quick', protocols: ['snmp'],
  });
  assert.equal(printerRescan.status, 201);
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const polled = await api('GET', `/api/scans/${printerRescan.json.scan.id}`);
    if (polled.json.status === 'completed' || polled.json.status === 'failed') {
      assert.equal(polled.json.status, 'completed');
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  const refreshedPrinter = await api('GET', `/api/assets/${demoPrinter.id}`);
  assert.equal(refreshedPrinter.status, 200);
  assert.equal(refreshedPrinter.json.asset.printerHealth.supplies.length, 5);
  assert.equal(refreshedPrinter.json.asset.printerHealth.alerts[0].label, 'Paper jam');
  assert.ok(refreshedPrinter.json.findings.some((finding: any) => finding.title === 'Printer paper jam' && finding.status === 'open'));
  assert.ok(refreshedPrinter.json.findings.some((finding: any) => finding.title === 'Printer out of paper' && finding.status === 'open'));
  const findingsAfterRescan = await api('GET', `/api/findings?status=open&assetId=${demoPrinter.id}`);
  assert.equal(findingsAfterRescan.json.items.length, printerFindings.json.items.length);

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

test('later scans resolve open printer health findings when the condition clears', async () => {
  const printers = await api('GET', '/api/assets?type=printer&search=prn-hq-lab&pageSize=50');
  assert.equal(printers.status, 200);
  const printer = printers.json.items.find((item: any) => item.printerHealth?.state === 'error');
  assert.ok(printer);
  const originalHealth = printer.printerHealth;
  const originalOpen = await api('GET', `/api/findings?status=open&assetId=${printer.id}`);
  assert.equal(originalOpen.status, 200);
  const originalTitles = originalOpen.json.items
    .filter((finding: any) => finding.category === 'Printer health')
    .map((finding: any) => finding.title);
  assert.ok(originalTitles.length > 0);

  async function runPrinterDemoScan(name: string) {
    const created = await api('POST', '/api/scans', {
      name, target: printer.ip, mode: 'demo', profile: 'quick', protocols: ['snmp'],
    });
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

  const healthyHealth = {
    state: 'ready', deviceStatus: 'Idle', pageCount: originalHealth.pageCount ?? 48213,
    supplies: [], alerts: [], trays: [], errorStates: [], panelMessage: ['Ready'], collectedAt: new Date().toISOString(),
  };
  const healthyDb = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    healthyDb.prepare('UPDATE assets SET printer_health = ? WHERE id = ?').run(JSON.stringify(healthyHealth), printer.id);
  } finally {
    healthyDb.close();
  }

  await runPrinterDemoScan('API test healthy printer rescan');
  const healthyDetail = await api('GET', `/api/assets/${printer.id}`);
  assert.equal(healthyDetail.status, 200);
  assert.equal(healthyDetail.json.asset.printerHealth.state, 'ready');
  assert.equal(healthyDetail.json.findings.filter((finding: any) => finding.category === 'Printer health' && finding.status === 'open').length, 0);
  const resolvedAfterFix = healthyDetail.json.findings.filter((finding: any) => finding.category === 'Printer health' && finding.status === 'resolved');
  for (const title of originalTitles) {
    assert.ok(resolvedAfterFix.some((finding: any) => finding.title === title && finding.resolvedAt), `finding was not resolved: ${title}`);
  }
  assert.ok(healthyDetail.json.activity.some((activity: any) => activity.type === 'finding' && activity.title === `Resolved: ${originalTitles[0]}`));
  const openAfterFix = await api('GET', `/api/findings?status=open&category=Printer%20health&assetId=${printer.id}`);
  assert.equal(openAfterFix.status, 200);
  assert.equal(openAfterFix.json.items.length, 0);
  const overviewAfterFix = await api('GET', '/api/overview');
  assert.equal(overviewAfterFix.status, 200);
  assert.equal(overviewAfterFix.json.printerHealthFindings.some((finding: any) => finding.assetId === printer.id), false);

  // Restore the original health data and scan again so later tests keep the demo findings.
  const restoreDb = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    restoreDb.prepare('UPDATE assets SET printer_health = ? WHERE id = ?').run(JSON.stringify(originalHealth), printer.id);
  } finally {
    restoreDb.close();
  }
  await runPrinterDemoScan('API test printer health restore scan');
  const restoredOpen = await api('GET', `/api/findings?status=open&category=Printer%20health&assetId=${printer.id}`);
  assert.equal(restoredOpen.status, 200);
  for (const title of originalTitles) {
    assert.ok(restoredOpen.json.items.some((finding: any) => finding.title === title), `finding did not reopen: ${title}`);
  }
});

test('paper jam, toner and replacement part findings resolve when each condition clears on a later scan', async () => {
  const printers = await api('GET', '/api/assets?type=printer&search=prn-hq-lab&pageSize=50');
  assert.equal(printers.status, 200);
  const printer = printers.json.items.find((item: any) => item.printerHealth?.state === 'error');
  assert.ok(printer);
  const originalHealth = printer.printerHealth;
  const baseline = await api('GET', `/api/findings?status=open&assetId=${printer.id}`);
  assert.equal(baseline.status, 200);
  const baselineTitles: string[] = baseline.json.items
    .filter((finding: any) => finding.category === 'Printer health')
    .map((finding: any) => finding.title);
  for (const title of ['Printer paper jam', 'Printer toner low', 'Printer part needs replacement']) {
    assert.ok(baselineTitles.includes(title), `missing baseline printer finding: ${title}`);
  }

  const cloneHealth = () => JSON.parse(JSON.stringify(originalHealth));
  function setPrinterHealth(health: any): void {
    const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      db.prepare('UPDATE assets SET printer_health = ? WHERE id = ?').run(JSON.stringify(health), printer.id);
    } finally {
      db.close();
    }
  }
  async function runPrinterDemoScan(name: string): Promise<void> {
    const created = await api('POST', '/api/scans', {
      name, target: printer.ip, mode: 'demo', profile: 'quick', protocols: ['snmp'],
    });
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
  async function openPrinterTitles(): Promise<string[]> {
    const detail = await api('GET', `/api/assets/${printer.id}`);
    assert.equal(detail.status, 200);
    return detail.json.findings
      .filter((finding: any) => finding.category === 'Printer health' && finding.status === 'open')
      .map((finding: any) => finding.title);
  }
  async function assertFindingResolved(title: string): Promise<void> {
    const detail = await api('GET', `/api/assets/${printer.id}`);
    assert.equal(detail.status, 200);
    const resolved = detail.json.findings.find((finding: any) =>
      finding.category === 'Printer health' && finding.title === title && finding.status === 'resolved');
    assert.ok(resolved?.resolvedAt, `finding was not resolved: ${title}`);
    assert.equal((await openPrinterTitles()).includes(title), false, `resolved finding is still open: ${title}`);
    assert.ok(detail.json.activity.some((activity: any) =>
      activity.type === 'finding' && activity.title === `Resolved: ${title}` && String(activity.detail).includes('condition cleared on rescan')), `missing auto-resolve activity: ${title}`);
  }

  const withoutJam = cloneHealth();
  withoutJam.alerts = withoutJam.alerts.filter((alert: any) => !/paper\s*jam/i.test(`${alert.label} ${alert.description ?? ''}`));
  withoutJam.errorStates = withoutJam.errorStates.filter((state: string) => !/paper\s*jam/i.test(state));
  withoutJam.panelMessage = withoutJam.panelMessage.filter((message: string) => !/jam/i.test(message));

  const withoutToner = cloneHealth();
  for (const supply of withoutToner.supplies) {
    if (supply.status === 'low' && /toner|ink/i.test(`${supply.type ?? ''} ${supply.name}`)) {
      supply.status = 'ok';
      supply.level = 42;
      supply.percent = 42;
    }
  }
  withoutToner.alerts = withoutToner.alerts.filter((alert: any) => !/toner|ink/i.test(`${alert.label} ${alert.description ?? ''}`));
  withoutToner.errorStates = withoutToner.errorStates.filter((state: string) => !/toner|ink/i.test(state));
  withoutToner.panelMessage = withoutToner.panelMessage.filter((message: string) => !/toner|ink/i.test(message));

  const withoutPart = cloneHealth();
  withoutPart.alerts = withoutPart.alerts.filter((alert: any) => !/replace(?:ment)?\s+(?:part|parts)|part life|fuser|maintenance kit/i.test(`${alert.label} ${alert.description ?? ''}`));
  withoutPart.errorStates = withoutPart.errorStates.filter((state: string) => !/replace(?:ment)?\s+(?:part|parts)|part life|fuser|maintenance kit/i.test(state));
  withoutPart.panelMessage = withoutPart.panelMessage.filter((message: string) => !/replace(?:ment)?\s+(?:part|parts)|part life|fuser|maintenance kit/i.test(message));

  const cases = [
    { name: 'paper jam', title: 'Printer paper jam', health: withoutJam },
    { name: 'low toner', title: 'Printer toner low', health: withoutToner },
    { name: 'replacement part', title: 'Printer part needs replacement', health: withoutPart },
  ];
  for (const testCase of cases) {
    setPrinterHealth(testCase.health);
    await runPrinterDemoScan(`API test ${testCase.name} cleared on rescan`);
    await assertFindingResolved(testCase.title);
    const expectedOpen = baselineTitles.filter((title: string) => title !== testCase.title).sort();
    assert.deepEqual((await openPrinterTitles()).sort(), expectedOpen, `open printer findings after clearing ${testCase.name}`);
  }

  // Restore the full health state so later tests still see the demo printer findings.
  setPrinterHealth(originalHealth);
  await runPrinterDemoScan('API test restore printer health after focused checks');
  const restoredOpen = await api('GET', `/api/findings?status=open&category=Printer%20health&assetId=${printer.id}`);
  assert.equal(restoredOpen.status, 200);
  for (const title of baselineTitles) {
    assert.ok(restoredOpen.json.items.some((finding: any) => finding.title === title), `finding did not reopen: ${title}`);
  }

  // Manual resolution still works on printer findings and can reopen a finding.
  const manualFinding = restoredOpen.json.items.find((finding: any) => finding.title === 'Printer paper jam');
  assert.ok(manualFinding);
  const manuallyResolved = await api('PATCH', `/api/findings/${manualFinding.id}`, { status: 'resolved' });
  assert.equal(manuallyResolved.status, 200);
  assert.equal(manuallyResolved.json.finding.status, 'resolved');
  assert.ok(manuallyResolved.json.finding.resolvedAt);
  const manuallyReopened = await api('PATCH', `/api/findings/${manualFinding.id}`, { status: 'open' });
  assert.equal(manuallyReopened.status, 200);
  assert.equal(manuallyReopened.json.finding.status, 'open');
  assert.equal(manuallyReopened.json.finding.resolvedAt, null);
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
  assert.ok(csvRows[0].includes('Site'));
  assert.ok(csvRows[0].includes('Assigned to'));
  assert.equal(csvRows[0].includes('Owner'), false);
  assert.equal(csvRows.length - 1, total);
  assert.equal(exportedCsv.text.includes(community), false);

  const printerInventory = await api('GET', '/api/assets?type=printer&pageSize=500');
  assert.equal(printerInventory.status, 200);
  const printers = printerInventory.json.total;
  assert.ok(printers >= 1);

  const categoryPrinters = await api('GET', '/api/assets?category=printers&pageSize=500');
  assert.equal(categoryPrinters.status, 200);
  assert.equal(categoryPrinters.json.total, printers);
  assert.ok(categoryPrinters.json.items.every((asset: any) => asset.type === 'printer'));
  const categoryPrinterType = await api('GET', '/api/assets?category=printer&pageSize=500');
  assert.equal(categoryPrinterType.status, 200);
  assert.equal(categoryPrinterType.json.total, printers);
  const categoryNetwork = await api('GET', '/api/assets?category=network&pageSize=500');
  assert.equal(categoryNetwork.status, 200);
  assert.ok(categoryNetwork.json.items.every((asset: any) => ['switch', 'router', 'access_point'].includes(asset.type)));
  const categoryPrintersJson = await api('GET', '/api/export/assets.json?category=printers');
  assert.equal(categoryPrintersJson.status, 200);
  assert.equal(categoryPrintersJson.json.count, printers);
  const categoryPrintersCsv = await api('GET', '/api/export/assets.csv?category=printers');
  assert.equal(categoryPrintersCsv.status, 200);
  assert.equal(Number(categoryPrintersCsv.headers.get('x-total-count')), printers);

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

test('asset API filters by pending restart and export uses the same filter', async () => {
  const target = '10.250.30.12';
  const created = await api('POST', '/api/scans', {
    name: 'API test pending restart filter seed', target, mode: 'demo', profile: 'quick', protocols: ['wmi'],
  });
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

  const seeded = await api('GET', '/api/assets?search=ws-ops-12&pageSize=50');
  assert.equal(seeded.status, 200);
  const asset = seeded.json.items.find((item: any) => item.ip === target);
  assert.ok(asset);
  assert.equal(asset.pendingRestart.pending, true);
  assert.equal(asset.pendingRestart.level, 'required');

  const required = await api('GET', '/api/assets?restart=required&pageSize=100');
  assert.equal(required.status, 200);
  assert.ok(required.json.items.some((item: any) => item.id === asset.id));
  assert.ok(required.json.items.every((item: any) => item.pendingRestart?.pending === true && item.pendingRestart.level === 'required'));

  const pending = await api('GET', '/api/assets?restart=pending&pageSize=100');
  assert.equal(pending.status, 200);
  assert.ok(pending.json.items.some((item: any) => item.id === asset.id));
  assert.ok(pending.json.items.every((item: any) => item.pendingRestart?.pending === true));

  const optionalBefore = await api('GET', '/api/assets?restart=optional&pageSize=100');
  assert.equal(optionalBefore.status, 200);
  assert.equal(optionalBefore.json.items.some((item: any) => item.id === asset.id), false);
  assert.ok(optionalBefore.json.items.every((item: any) => item.pendingRestart?.pending === true && item.pendingRestart.level === 'optional'));

  const none = await api('GET', '/api/assets?restart=none&pageSize=100');
  assert.equal(none.status, 200);
  assert.equal(none.json.items.some((item: any) => item.id === asset.id), false);
  assert.ok(none.json.items.every((item: any) => item.pendingRestart?.pending !== true));
  assert.ok(none.json.total >= 1);

  const requiredCsv = await api('GET', '/api/export/assets.csv?restart=required');
  assert.equal(requiredCsv.status, 200);
  assert.equal(Number(requiredCsv.headers.get('x-total-count')), required.json.total);
  const requiredJson = await api('GET', '/api/export/assets.json?restart=required');
  assert.equal(requiredJson.status, 200);
  assert.equal(requiredJson.json.count, required.json.total);
  assert.ok(requiredJson.json.assets.every((item: any) => item.pendingRestart?.pending === true && item.pendingRestart.level === 'required'));

  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    const optionalState = {
      pending: true, level: 'optional', reasons: ['File changes are waiting for a restart'],
      requiredReasons: [], optionalReasons: ['File changes are waiting for a restart'], collectedAt: new Date().toISOString(),
    };
    db.prepare('UPDATE assets SET pending_restart = ? WHERE id = ?').run(JSON.stringify(optionalState), asset.id);
    const optionalAfter = await api('GET', '/api/assets?restart=optional&pageSize=100');
    assert.equal(optionalAfter.status, 200);
    assert.ok(optionalAfter.json.items.some((item: any) => item.id === asset.id));
    assert.ok(optionalAfter.json.items.every((item: any) => item.pendingRestart?.pending === true && item.pendingRestart.level === 'optional'));
    const pendingAfter = await api('GET', '/api/assets?restart=pending&pageSize=100');
    assert.ok(pendingAfter.json.items.some((item: any) => item.id === asset.id));
    const requiredAfter = await api('GET', '/api/assets?restart=required&pageSize=100');
    assert.equal(requiredAfter.json.items.some((item: any) => item.id === asset.id), false);
  } finally {
    const requiredState = {
      pending: true, level: 'required', reasons: ['Windows Update needs a restart'],
      requiredReasons: ['Windows Update needs a restart'], optionalReasons: [], collectedAt: new Date().toISOString(),
    };
    db.prepare('UPDATE assets SET pending_restart = ? WHERE id = ?').run(JSON.stringify(requiredState), asset.id);
    db.close();
  }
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

  const builtinPatch = await api('PATCH', '/api/roles/role_viewer', {
    name: 'Viewer',
    description: 'Read-only access plus discovery visibility.',
    permissions: ['inventory.view', 'discovery.view'],
  });
  assert.equal(builtinPatch.status, 200);
  assert.equal(builtinPatch.json.role.isBuiltIn, true);
  assert.deepEqual(builtinPatch.json.role.permissions, ['inventory.view', 'discovery.view']);
  const builtinRename = await api('PATCH', '/api/roles/role_viewer', {
    name: 'Auditor',
    description: 'Changed viewer role.',
    permissions: ['inventory.view', 'discovery.view'],
  });
  assert.equal(builtinRename.status, 200);
  assert.equal(builtinRename.json.role.name, 'Auditor');
  const builtinReset = await api('POST', '/api/roles/role_viewer/reset', {});
  assert.equal(builtinReset.status, 200);
  assert.equal(builtinReset.json.role.id, 'role_viewer');
  assert.equal(builtinReset.json.role.name, 'Viewer');
  assert.equal(builtinReset.json.role.description, 'Read-only access to the overview, assets, findings and reports.');
  assert.deepEqual(builtinReset.json.role.permissions, ['inventory.view']);
  assert.equal(builtinReset.json.role.isBuiltIn, true);
  const builtinRestore = await api('PATCH', '/api/roles/role_viewer', {
    name: 'Viewer',
    description: 'Read-only access to the overview, assets, findings and reports.',
    permissions: ['inventory.view'],
  });
  assert.equal(builtinRestore.status, 200);
  assert.deepEqual(builtinRestore.json.role.permissions, ['inventory.view']);
  const lastManagerStrip = await api('PATCH', '/api/roles/role_admin', {
    permissions: ['inventory.view', 'inventory.manage', 'findings.manage', 'discovery.view', 'discovery.run', 'integrations.view', 'integrations.manage'],
  });
  assert.equal(lastManagerStrip.status, 400);
  assert.match(lastManagerStrip.json.error, /at least one active user who can manage users and roles/);
  const builtinDelete = await api('DELETE', '/api/roles/role_viewer');
  assert.equal(builtinDelete.status, 400);
  assert.match(builtinDelete.json.error, /Built-in roles cannot be deleted/);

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
  const customReset = await api('POST', `/api/roles/${customRole.id}/reset`, {});
  assert.equal(customReset.status, 400);
  assert.match(customReset.json.error, /Only built-in roles can be reset/);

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

test('users can switch their own theme and keep separate theme settings', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  const first = await api('POST', '/api/users', {
    username: 'theme.alpha@example.com', displayName: 'Theme Alpha', roleId: 'role_viewer', password: 'Theme-Alpha-Password-1!',
  });
  assert.equal(first.status, 201);
  const second = await api('POST', '/api/users', {
    username: 'theme.beta@example.com', displayName: 'Theme Beta', roleId: 'role_viewer', password: 'Theme-Beta-Password-1!',
  });
  assert.equal(second.status, 201);
  const firstId = first.json.user.id;
  const secondId = second.json.user.id;
  const firstCookie = await loginCookie('theme.alpha@example.com', 'Theme-Alpha-Password-1!');
  const secondCookie = await loginCookie('theme.beta@example.com', 'Theme-Beta-Password-1!');

  try {
    const anon = await request('PATCH', '/api/account/theme', { theme: 'light' }, '');
    assert.equal(anon.status, 401);
    assert.match(anon.json.error, /Sign in to continue/);

    // New users start on Dark Mode.
    assert.equal((await request('GET', '/api/auth/status', undefined, firstCookie)).json.user.theme, 'dark');
    assert.equal((await request('GET', '/api/auth/status', undefined, secondCookie)).json.user.theme, 'dark');

    for (const body of [{}, { theme: 'sepia' }, { theme: 'Dark' }, { theme: '' }, { theme: 'light ' }, { theme: 1 }]) {
      const invalid = await request('PATCH', '/api/account/theme', body, firstCookie);
      assert.equal(invalid.status, 400);
      assert.match(invalid.json.error, /Choose a valid theme/);
    }
    assert.equal((await request('GET', '/api/auth/status', undefined, firstCookie)).json.user.theme, 'dark');

    // First user switches to Light mode. Extra body fields cannot change the second user.
    const light = await request('PATCH', '/api/account/theme', { theme: 'light', userId: secondId }, firstCookie);
    assert.equal(light.status, 200);
    assert.deepEqual(light.json, { ok: true, theme: 'light' });
    assert.equal((await request('GET', '/api/auth/status', undefined, firstCookie)).json.user.theme, 'light');
    assert.equal((await request('GET', '/api/auth/status', undefined, secondCookie)).json.user.theme, 'dark');

    // Second user switches independently; the first user stays on Light mode.
    const secondLight = await request('PATCH', '/api/account/theme', { theme: 'light' }, secondCookie);
    assert.equal(secondLight.status, 200);
    assert.deepEqual(secondLight.json, { ok: true, theme: 'light' });
    const firstDark = await request('PATCH', '/api/account/theme', { theme: 'dark' }, firstCookie);
    assert.equal(firstDark.status, 200);
    assert.deepEqual(firstDark.json, { ok: true, theme: 'dark' });
    assert.equal((await request('GET', '/api/auth/status', undefined, firstCookie)).json.user.theme, 'dark');
    assert.equal((await request('GET', '/api/auth/status', undefined, secondCookie)).json.user.theme, 'light');

    // The saved theme remains after a new sign-in.
    const firstAgain = await loginCookie('theme.alpha@example.com', 'Theme-Alpha-Password-1!');
    const secondAgain = await loginCookie('theme.beta@example.com', 'Theme-Beta-Password-1!');
    assert.equal((await request('GET', '/api/auth/status', undefined, firstAgain)).json.user.theme, 'dark');
    assert.equal((await request('GET', '/api/auth/status', undefined, secondAgain)).json.user.theme, 'light');
  } finally {
    assert.equal((await request('DELETE', `/api/users/${firstId}`, undefined, adminCookie)).status, 200);
    assert.equal((await request('DELETE', `/api/users/${secondId}`, undefined, adminCookie)).status, 200);
  }
});

test('sites can be managed and assigned to assets', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  const anon = await request('GET', '/api/sites', undefined, '');
  assert.equal(anon.status, 401);

  const created = await request('POST', '/api/sites', { name: '  Test Site Alpha  ' }, adminCookie);
  assert.equal(created.status, 201);
  const site = created.json.site;
  assert.equal(site.name, 'Test Site Alpha');
  assert.equal(site.assetCount, 0);
  const second = await request('POST', '/api/sites', { name: 'Test Site Beta' }, adminCookie);
  assert.equal(second.status, 201);
  assert.ok(second.json.site?.id);

  try {
    const duplicate = await request('POST', '/api/sites', { name: 'test site alpha' }, adminCookie);
    assert.equal(duplicate.status, 400);
    assert.match(duplicate.json.error, /already exists/);
    const blank = await request('POST', '/api/sites', { name: '   ' }, adminCookie);
    assert.equal(blank.status, 400);
    assert.match(blank.json.error, /Site name is required/);

    const renamed = await request('PATCH', `/api/sites/${site.id}`, { name: 'Test Site Alpha Renamed' }, adminCookie);
    assert.equal(renamed.status, 200);
    assert.equal(renamed.json.site.name, 'Test Site Alpha Renamed');
    const listedBefore = await request('GET', '/api/sites', undefined, adminCookie);
    assert.equal(listedBefore.status, 200);
    assert.equal(listedBefore.json.items.find((item: any) => item.id === site.id)?.name, 'Test Site Alpha Renamed');
    const overviewBefore = await request('GET', '/api/overview', undefined, adminCookie);
    assert.equal(overviewBefore.status, 200);
    assert.equal(overviewBefore.json.siteDistribution.find((item: any) => item.id === site.id)?.count, 0);
    assert.ok(overviewBefore.json.siteDistribution.some((item: any) => item.id === null && item.name === 'Unassigned' && item.count > 0));

    const assets = await request('GET', '/api/assets?pageSize=1', undefined, adminCookie);
    const asset = assets.json.items[0];
    assert.ok(asset);
    const originalSiteId = asset.siteId ?? null;
    try {
      const invalid = await request('PATCH', `/api/assets/${asset.id}`, { siteId: 'site_missing' }, adminCookie);
      assert.equal(invalid.status, 400);
      assert.match(invalid.json.error, /Choose a valid site/);
      const assigned = await request('PATCH', `/api/assets/${asset.id}`, { siteId: site.id }, adminCookie);
      assert.equal(assigned.status, 200);
      assert.equal(assigned.json.asset.siteId, site.id);
      assert.equal(assigned.json.asset.siteName, 'Test Site Alpha Renamed');
      assert.equal(assigned.json.asset.location, asset.location);

      const detail = await request('GET', `/api/assets/${asset.id}`, undefined, adminCookie);
      assert.equal(detail.json.asset.siteId, site.id);
      assert.equal(detail.json.asset.siteName, 'Test Site Alpha Renamed');
      assert.ok(detail.json.activity.some((entry: any) => entry.detail.includes('Site:') && entry.detail.includes('Test Site Alpha Renamed')));

      const listed = await request('GET', '/api/sites', undefined, adminCookie);
      assert.equal(listed.json.items.find((item: any) => item.id === site.id)?.assetCount, 1);
      const overviewAssigned = await request('GET', '/api/overview', undefined, adminCookie);
      assert.equal(overviewAssigned.status, 200);
      const assignedSiteBreakdown = overviewAssigned.json.siteDistribution.find((item: any) => item.id === site.id);
      assert.ok(assignedSiteBreakdown);
      assert.equal(assignedSiteBreakdown.name, 'Test Site Alpha Renamed');
      assert.equal(assignedSiteBreakdown.count, 1);
      assert.equal(assignedSiteBreakdown.online, asset.status === 'online' ? 1 : 0);
      assert.ok(overviewAssigned.json.siteDistribution.some((item: any) => item.id === null && item.name === 'Unassigned'));

      const meta = await request('GET', '/api/assets/meta', undefined, adminCookie);
      assert.equal(meta.status, 200);
      assert.ok(meta.json.sites.some((entry: any) => entry.id === site.id && entry.name === 'Test Site Alpha Renamed'));
      const filtered = await request('GET', `/api/assets?site=${site.id}&pageSize=100`, undefined, adminCookie);
      assert.equal(filtered.status, 200);
      assert.ok(filtered.json.items.length > 0);
      assert.ok(filtered.json.items.every((entry: any) => entry.siteId === site.id));
      assert.ok(filtered.json.items.some((entry: any) => entry.id === asset.id));
      const unassigned = await request('GET', '/api/assets?site=unassigned&pageSize=100', undefined, adminCookie);
      assert.equal(unassigned.status, 200);
      assert.ok(unassigned.json.items.every((entry: any) => entry.siteId === null));
      assert.ok(!unassigned.json.items.some((entry: any) => entry.id === asset.id));
      const searchedBySite = await request('GET', `/api/assets?search=${encodeURIComponent('site alpha renamed')}&pageSize=100`, undefined, adminCookie);
      assert.equal(searchedBySite.status, 200);
      assert.ok(searchedBySite.json.items.some((entry: any) => entry.id === asset.id));
      assert.ok(searchedBySite.json.items.every((entry: any) => entry.siteId === site.id));
      const filteredCsv = await fetch(`${baseUrl}/api/export/assets.csv?site=${site.id}`, { headers: { Cookie: adminCookie } });
      assert.equal(filteredCsv.status, 200);
      assert.equal(filteredCsv.headers.get('x-total-count'), String(filtered.json.total));
      const filteredCsvText = await filteredCsv.text();
      const filteredCsvRows = parseCsv(filteredCsvText.replace(/^\uFEFF/, ''));
      const siteColumn = filteredCsvRows[0].indexOf('Site');
      assert.ok(siteColumn >= 0);
      assert.equal(filteredCsvRows.length - 1, filtered.json.total);
      assert.ok(filteredCsvRows.slice(1).every((row) => row[siteColumn] === 'Test Site Alpha Renamed'));
      const filteredJson = await request('GET', `/api/export/assets.json?site=${site.id}`, undefined, adminCookie);
      assert.equal(filteredJson.status, 200);
      assert.equal(filteredJson.json.count, filtered.json.total);
      assert.ok(filteredJson.json.assets.length > 0);
      assert.ok(filteredJson.json.assets.every((entry: any) => entry.siteName === 'Test Site Alpha Renamed'));
      assert.equal(filteredJson.json.assets.find((entry: any) => entry.id === asset.id)?.siteName, 'Test Site Alpha Renamed');
      const unassignedJson = await request('GET', '/api/export/assets.json?site=unassigned', undefined, adminCookie);
      assert.equal(unassignedJson.status, 200);
      assert.ok(unassignedJson.json.assets.length > 0);
      assert.ok(unassignedJson.json.assets.every((entry: any) => entry.siteName === ''));
      assert.ok(!unassignedJson.json.assets.some((entry: any) => entry.id === asset.id));
      const unassignedCsvRes = await fetch(`${baseUrl}/api/export/assets.csv?site=unassigned`, { headers: { Cookie: adminCookie } });
      assert.equal(unassignedCsvRes.status, 200);
      const unassignedCsvRows = parseCsv((await unassignedCsvRes.text()).replace(/^\uFEFF/, ''));
      const unassignedSiteColumn = unassignedCsvRows[0].indexOf('Site');
      assert.ok(unassignedSiteColumn >= 0);
      assert.ok(unassignedCsvRows.length > 1);
      assert.ok(unassignedCsvRows.slice(1).every((row) => row[unassignedSiteColumn] === ''));
      const riskSorted = await request('GET', `/api/assets?site=${site.id}&sort=risk&order=desc`, undefined, adminCookie);
      assert.equal(riskSorted.status, 200);
      assert.equal(riskSorted.json.items[0]?.id, asset.id);
      const siteSorted = await request('GET', '/api/assets?sort=site&order=asc&pageSize=100', undefined, adminCookie);
      assert.equal(siteSorted.status, 200);
      const siteSortedItems = siteSorted.json.items;
      const assetIndex = siteSortedItems.findIndex((entry: any) => entry.id === asset.id);
      const firstUnassignedIndex = siteSortedItems.findIndex((entry: any) => !entry.siteId);
      assert.ok(assetIndex >= 0);
      assert.ok(firstUnassignedIndex === -1 || assetIndex < firstUnassignedIndex);
      const assignedSiteNames = siteSortedItems.map((entry: any) => entry.siteName).filter(Boolean);
      assert.ok(assignedSiteNames.includes('Test Site Alpha Renamed'));
      assert.deepEqual(assignedSiteNames, [...assignedSiteNames].sort((a: string, b: string) => a.localeCompare(b)));
      const blocked = await request('DELETE', `/api/sites/${site.id}`, undefined, adminCookie);
      assert.equal(blocked.status, 409);
      assert.match(blocked.json.error, /assigned to 1 asset/);

      const cleared = await request('PATCH', `/api/assets/${asset.id}`, { siteId: originalSiteId }, adminCookie);
      assert.equal(cleared.status, 200);
      assert.equal(cleared.json.asset.siteId, originalSiteId);
    } finally {
      await request('PATCH', `/api/assets/${asset.id}`, { siteId: originalSiteId }, adminCookie);
    }

    assert.equal((await request('DELETE', `/api/sites/${site.id}`, undefined, adminCookie)).status, 200);
    assert.equal((await request('DELETE', `/api/sites/${second.json.site.id}`, undefined, adminCookie)).status, 200);
  } finally {
    await request('DELETE', `/api/sites/${site.id}`, undefined, adminCookie);
    await request('DELETE', `/api/sites/${second.json.site.id}`, undefined, adminCookie);
  }
});

test('users without users.manage cannot add, rename or delete sites', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let siteId: string | null = null;
  let userId: string | null = null;
  try {
    const created = await request('POST', '/api/sites', { name: 'Guard Test Site' }, adminCookie);
    assert.equal(created.status, 201);
    siteId = created.json.site.id;

    const userCreated = await request('POST', '/api/users', {
      username: 'site-guard@example.com',
      displayName: 'Site Guard',
      roleId: 'role_viewer',
      password: 'Site-Guard-Password-1!',
    }, adminCookie);
    assert.equal(userCreated.status, 201);
    userId = userCreated.json.user.id;
    const userCookie = await loginCookie('site-guard@example.com', 'Site-Guard-Password-1!');
    const status = await request('GET', '/api/auth/status', undefined, userCookie);
    assert.equal(status.status, 200);
    assert.equal(status.json.user.permissions.includes('users.manage'), false);

    const add = await request('POST', '/api/sites', { name: 'Forbidden Site' }, userCookie);
    assert.equal(add.status, 403);
    assert.match(add.json.error, /permission/);
    const rename = await request('PATCH', `/api/sites/${siteId}`, { name: 'Forbidden Rename' }, userCookie);
    assert.equal(rename.status, 403);
    assert.match(rename.json.error, /permission/);
    const remove = await request('DELETE', `/api/sites/${siteId}`, undefined, userCookie);
    assert.equal(remove.status, 403);
    assert.match(remove.json.error, /permission/);

    const listed = await request('GET', '/api/sites', undefined, adminCookie);
    assert.equal(listed.status, 200);
    assert.equal(listed.json.items.some((item: any) => item.name === 'Forbidden Site'), false);
    assert.equal(listed.json.items.find((item: any) => item.id === siteId)?.name, 'Guard Test Site');
  } finally {
    if (siteId) {
      assert.equal((await request('DELETE', `/api/sites/${siteId}`, undefined, adminCookie)).status, 200);
    }
    if (userId) {
      assert.equal((await request('DELETE', `/api/users/${userId}`, undefined, adminCookie)).status, 200);
    }
  }
});

test('assets can be assigned to a site in bulk', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let siteId: string | null = null;
  let viewerId: string | null = null;
  const originals: { id: string; siteId: string | null }[] = [];
  try {
    const siteRes = await request('POST', '/api/sites', { name: 'Bulk Site Assignment' }, adminCookie);
    assert.equal(siteRes.status, 201);
    siteId = siteRes.json.site.id;
    const assetsRes = await request('GET', '/api/assets?pageSize=2', undefined, adminCookie);
    assert.equal(assetsRes.status, 200);
    const assets = assetsRes.json.items.slice(0, 2);
    assert.equal(assets.length, 2);
    for (const asset of assets) originals.push({ id: asset.id, siteId: asset.siteId ?? null });
    const assetIds = assets.map((asset: any) => asset.id);

    const viewerRes = await request('POST', '/api/users', {
      username: 'bulk-viewer@example.com',
      displayName: 'Bulk Viewer',
      roleId: 'role_viewer',
      password: 'Bulk-Viewer-Password-1!',
    }, adminCookie);
    assert.equal(viewerRes.status, 201);
    viewerId = viewerRes.json.user.id;
    const viewerCookie = await loginCookie('bulk-viewer@example.com', 'Bulk-Viewer-Password-1!');
    const forbidden = await request('PATCH', '/api/assets/bulk', { assetIds, siteId }, viewerCookie);
    assert.equal(forbidden.status, 403);

    const badSite = await request('PATCH', '/api/assets/bulk', { assetIds: [assetIds[0]], siteId: 'site_missing' }, adminCookie);
    assert.equal(badSite.status, 400);
    assert.match(badSite.json.error, /Choose a valid site/);
    const missingSite = await request('PATCH', '/api/assets/bulk', { assetIds: [assetIds[0]] }, adminCookie);
    assert.equal(missingSite.status, 400);
    assert.match(missingSite.json.error, /Choose a valid site/);
    const blankSite = await request('PATCH', '/api/assets/bulk', { assetIds: [assetIds[0]], siteId: '   ' }, adminCookie);
    assert.equal(blankSite.status, 400);
    assert.match(blankSite.json.error, /Choose a valid site/);
    const wrongSiteType = await request('PATCH', '/api/assets/bulk', { assetIds: [assetIds[0]], siteId: 42 }, adminCookie);
    assert.equal(wrongSiteType.status, 400);
    assert.match(wrongSiteType.json.error, /Choose a valid site/);
    const empty = await request('PATCH', '/api/assets/bulk', { assetIds: [], siteId }, adminCookie);
    assert.equal(empty.status, 400);
    const missing = await request('PATCH', '/api/assets/bulk', { assetIds: [assetIds[0], 'ast_missing'], siteId }, adminCookie);
    assert.equal(missing.status, 404);
    const unchanged = await request('GET', `/api/assets/${assetIds[0]}`, undefined, adminCookie);
    assert.equal(unchanged.json.asset.siteId, originals[0].siteId);

    const assigned = await request('PATCH', '/api/assets/bulk', { assetIds, siteId }, adminCookie);
    assert.equal(assigned.status, 200);
    assert.equal(assigned.json.ok, true);
    assert.equal(assigned.json.updated, 2);
    assert.equal(assigned.json.site.name, 'Bulk Site Assignment');
    for (const original of originals) {
      const detail = await request('GET', `/api/assets/${original.id}`, undefined, adminCookie);
      assert.equal(detail.json.asset.siteId, siteId);
      assert.equal(detail.json.asset.siteName, 'Bulk Site Assignment');
    }
    const again = await request('PATCH', '/api/assets/bulk', { assetIds, siteId }, adminCookie);
    assert.equal(again.status, 200);
    assert.equal(again.json.updated, 0);

    const unassigned = await request('PATCH', '/api/assets/bulk', { assetIds, siteId: null }, adminCookie);
    assert.equal(unassigned.status, 200);
    assert.equal(unassigned.json.ok, true);
    assert.equal(unassigned.json.updated, 2);
    assert.equal(unassigned.json.site, null);
    for (const original of originals) {
      const detail = await request('GET', `/api/assets/${original.id}`, undefined, adminCookie);
      assert.equal(detail.json.asset.siteId, null);
      assert.equal(detail.json.asset.siteName, null);
      assert.ok(detail.json.activity.some((entry: any) => entry.title === `${detail.json.asset.hostname} updated` && entry.detail.includes('Site:')));
    }
    const alreadyUnassigned = await request('PATCH', '/api/assets/bulk', { assetIds, siteId: null }, adminCookie);
    assert.equal(alreadyUnassigned.status, 200);
    assert.equal(alreadyUnassigned.json.updated, 0);
  } finally {
    for (const original of originals) {
      await request('PATCH', `/api/assets/${original.id}`, { siteId: original.siteId }, adminCookie);
    }
    if (siteId) assert.equal((await request('DELETE', `/api/sites/${siteId}`, undefined, adminCookie)).status, 200);
    if (viewerId) assert.equal((await request('DELETE', `/api/users/${viewerId}`, undefined, adminCookie)).status, 200);
  }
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
    memoryModules: [
      { slot: 'DIMM_A1', capacityGb: 16, inUse: true },
      { slot: 'Slot 2', capacityGb: null, inUse: false },
    ],
    diskGb: 512,
    cloudProvider: 'aws',
    cloudRegion: 'us-east-1',
    cloudAccountId: 'acct-123',
    instanceType: 't3.large',
    openPorts: [
      { port: 443, protocol: 'udp', service: 'quic', product: 'Test HTTP/3', exposed: true },
      { port: 22, protocol: 'tcp', service: 'ssh' },
    ],
    tags: ['Edited', 'QA'],
    notes: 'Edited notes',
  };
  const saved = await request('PATCH', `/api/assets/${target.id}`, patch, adminCookie);
  assert.equal(saved.status, 200);
  for (const [key, value] of Object.entries(patch)) {
    if (key === 'tags') assert.deepEqual(saved.json.asset.tags, ['edited', 'qa']);
    else if (key === 'openPorts') {
      assert.deepEqual(saved.json.asset.openPorts, [
        { port: 22, protocol: 'tcp', service: 'ssh' },
        { port: 443, protocol: 'udp', service: 'quic', product: 'Test HTTP/3', exposed: true },
      ]);
    } else if (key === 'memoryModules') {
      assert.deepEqual(saved.json.asset.memoryModules, patch.memoryModules);
    } else assert.equal(saved.json.asset[key], value);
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
  assert.equal((await request('PATCH', `/api/assets/${target.id}`, { openPorts: 'none' }, adminCookie)).status, 400);
  assert.equal((await request('PATCH', `/api/assets/${target.id}`, { openPorts: [{ port: 70000, protocol: 'tcp', service: 'bad' }] }, adminCookie)).status, 400);
  assert.equal((await request('PATCH', `/api/assets/${target.id}`, { openPorts: [{ port: 80, protocol: 'icmp', service: 'bad' }] }, adminCookie)).status, 400);
  assert.equal((await request('PATCH', `/api/assets/${target.id}`, { openPorts: [{ port: 80, protocol: 'tcp', service: '   ' }] }, adminCookie)).status, 400);

  const tech = await request('POST', '/api/users', {
    username: 'device-tech@example.com', displayName: 'Device Tech', roleId: 'role_technician', password: 'Device-Tech-Password-1!',
  }, adminCookie);
  assert.equal(tech.status, 201);
  const techCookie = await loginCookie('device-tech@example.com', 'Device-Tech-Password-1!');
  const basic = await request('PATCH', `/api/assets/${target.id}`, { owner: 'Tech Owner' }, techCookie);
  assert.equal(basic.status, 200);
  assert.equal(basic.json.asset.owner, 'Tech Owner');
  const basicType = await request('PATCH', `/api/assets/${target.id}`, { type: 'workstation' }, techCookie);
  assert.equal(basicType.status, 200);
  assert.equal(basicType.json.asset.type, 'workstation');
  const basicReread = await request('GET', `/api/assets/${target.id}`, undefined, adminCookie);
  const basicEntry = basicReread.json.activity.find((entry: any) => entry.title === `${patch.hostname} updated` && entry.detail.includes('Tech Owner'));
  assert.ok(basicEntry);
  assert.match(basicEntry.detail, /Assigned to: "Alex" → "Tech Owner" · Edited by Device Tech$/);
  const forbiddenSerial = await request('PATCH', `/api/assets/${target.id}`, { serial: 'DENIED' }, techCookie);
  assert.equal(forbiddenSerial.status, 403);
  assert.match(forbiddenSerial.json.error, /Only administrators/);
  const forbiddenMixed = await request('PATCH', `/api/assets/${target.id}`, { owner: 'Denied', hostname: 'hacked' }, techCookie);
  assert.equal(forbiddenMixed.status, 403);
  const forbiddenServices = await request('PATCH', `/api/assets/${target.id}`, { openPorts: [] }, techCookie);
  assert.equal(forbiddenServices.status, 403);
  assert.match(forbiddenServices.json.error, /Only administrators/);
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
  assert.match(script, /Win32_Share/);
  assert.match(script, /Get-WindowsShares/);
  assert.match(script, /Win32_Printer/);
  assert.match(script, /Get-InstalledPrinters/);
  assert.match(script, /Get-PendingRestart/);
  assert.match(script, /Win32_SystemEnclosure/);
  assert.match(script, /chassisTypes = @\(\$enclosure\.ChassisTypes\)/);
  assert.match(script, /WindowsUpdate\\Auto Update\\RebootRequired/);
  assert.match(script, /Component Based Servicing\\RebootPending/);
  assert.match(script, /PendingFileRenameOperations/);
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
    pendingRestart: {
      pending: true,
      level: 'required',
      reasons: ['Windows Update needs a restart', 'File changes are waiting for a restart'],
      requiredReasons: ['Windows Update needs a restart'],
      optionalReasons: ['File changes are waiting for a restart'],
      collectedAt: '2026-12-19T10:00:00.000Z',
    },
    installedApps: [
      { name: 'Zebra Print Studio', version: '2.0', publisher: 'Zebra', installDate: null },
      { name: 'Google Chrome', version: '131.0', publisher: 'Google LLC', installDate: '20260102' },
      { name: 'Google Chrome', version: '131.0', publisher: 'Google LLC', installDate: '20260102' },
      { name: '   ' },
    ],
    lastBoot: '2026-12-16T10:00:00Z',
    cpu: 'Intel Core i7',
    cores: 8,
    memoryBytes: 16 * 1024 ** 3,
    diskBytes: 512 * 1024 ** 3,
    mac: 'AA:BB:CC:DD:EE:FF',
    memoryModules: [
      { slot: 'DIMM_A1', capacityGb: 8, inUse: true },
      { slot: 'Slot 2', capacityGb: null, inUse: false },
      { slot: 'dimm_a1', capacityGb: 8, inUse: true },
      { slot: '  ', capacityGb: 16, inUse: true },
    ],
    shares: [
      { name: 'Projects', path: 'D:\\Projects', description: 'Team projects', type: 0 },
      { name: 'projects', path: 'X:\\Other', description: 'Duplicate', type: 1 },
      { name: 'Printer', path: '', description: '', type: 1 },
      { name: '', path: 'C:\\' },
    ],
    printers: [
      { name: 'Front Desk', kind: 'local', port: 'USB001', driver: 'HP LaserJet', shared: true, shareName: 'FrontDesk', default: true, status: 3 },
      { name: 'front desk', kind: 'network', port: 'X:\\Duplicate', shared: false, default: false, status: 7 },
      { name: 'Office MFP', network: true, local: false, port: '\\\\print01\\Office', driver: 'Ricoh IM C300', shared: false, status: 7 },
      { name: '', port: 'USB002' },
    ],
    ipConfigurations: [
      { ip: '192.168.50.12', subnet: '255.255.255.0', gateway: '192.168.50.1', mac: 'AA:BB:CC:DD:EE:FF', interface: 'Ethernet' },
      { ip: '10.20.0.12', subnet: '255.255.0.0', gateway: null, mac: null, interface: 'Wi-Fi' },
      { ip: '192.168.50.12', subnet: null, gateway: null, mac: null, interface: 'Ethernet' },
      { ip: 'not-an-ip' },
    ],
  }, '10.0.0.42');
  assert.equal(fact.hostname, 'WIN-SCANNER-01');
  assert.equal(fact.manufacturer, 'Dell');
  assert.equal(fact.loggedOnUser, 'CORP\\alice');
  assert.deepEqual(fact.pendingRestart, {
    pending: true,
    level: 'required',
    reasons: ['Windows Update needs a restart', 'File changes are waiting for a restart'],
    requiredReasons: ['Windows Update needs a restart'],
    optionalReasons: ['File changes are waiting for a restart'],
    collectedAt: '2026-12-19T10:00:00.000Z',
  });
  const { normalizePendingRestart } = await import('../server/collectors/wmi');
  const optionalRestart = normalizePendingRestart({
    pending: true, level: 'optional', reasons: ['File changes are waiting for a restart'], collectedAt: '2026-12-19T10:05:00.000Z',
  });
  assert.equal(optionalRestart?.level, 'optional');
  assert.deepEqual(optionalRestart?.optionalReasons, ['File changes are waiting for a restart']);
  assert.deepEqual(optionalRestart?.requiredReasons, []);
  const clearedRestart = normalizePendingRestart({ pending: false, level: 'required', reasons: ['Stale flag'], collectedAt: 'bad-date' });
  assert.equal(clearedRestart?.pending, false);
  assert.equal(clearedRestart?.level, null);
  assert.deepEqual(clearedRestart?.reasons, []);
  assert.equal(normalizePendingRestart(null), null);
  assert.deepEqual(fact.installedApps, [
    { name: 'Google Chrome', version: '131.0', publisher: 'Google LLC', installDate: '20260102' },
    { name: 'Zebra Print Studio', version: '2.0', publisher: 'Zebra', installDate: null },
  ]);
  assert.equal(fact.memoryGb, 16);
  assert.deepEqual(fact.memoryModules, [
    { slot: 'DIMM_A1', capacityGb: 8, inUse: true },
    { slot: 'Slot 2', capacityGb: null, inUse: false },
  ]);
  assert.deepEqual(fact.shares, [
    { name: 'Printer', path: null, description: null, type: 'Print queue' },
    { name: 'Projects', path: 'D:\\Projects', description: 'Team projects', type: 'Disk drive' },
  ]);
  assert.deepEqual(fact.printers, [
    { name: 'Front Desk', kind: 'local', port: 'USB001', driver: 'HP LaserJet', shared: true, shareName: 'FrontDesk', default: true, status: 'Idle' },
    { name: 'Office MFP', kind: 'network', port: '\\\\print01\\Office', driver: 'Ricoh IM C300', shared: false, shareName: null, default: false, status: 'Offline' },
  ]);
  assert.equal(fact.diskGb, 512);
  assert.deepEqual(fact.tags, ['wmi-verified', 'local-scanner']);
  assert.deepEqual(fact.sources, ['wmi']);
  assert.equal(fact.type, 'workstation');
  assert.deepEqual(normalizeChassisTypes([10, 10, '3', 99, 'x']), [10, 3]);
  assert.equal(classifyWindowsAssetType([10], 'Windows 11 Pro', 'Dell Latitude 3540'), 'laptop');
  assert.equal(classifyWindowsAssetType([31], 'Windows 11 Pro', 'Lenovo ThinkPad'), 'laptop');
  assert.equal(classifyWindowsAssetType([3], 'Windows 11 Pro', 'Dell OptiPlex 7010'), 'workstation');
  assert.equal(classifyWindowsAssetType([23], 'Windows 11 Pro', 'Dell PowerEdge'), 'server');
  assert.equal(classifyWindowsAssetType([3], 'Windows Server 2022', 'Custom'), 'server');
  assert.equal(classifyWindowsAssetType(undefined, 'Windows 11 Pro', 'Dell OptiPlex 7010'), 'workstation');
  const laptopFact = windowsScannerFactFromData({ hostname: 'WIN-LAPTOP-01', os: 'Microsoft Windows 11 Pro', model: 'Latitude 5440', chassisTypes: [10] }, '10.0.0.44');
  assert.equal(laptopFact.type, 'laptop');
  assert.deepEqual(fact.ipConfigurations, [
    { ip: '10.20.0.12', subnet: '255.255.0.0', gateway: null, mac: null, interface: 'Wi-Fi' },
    { ip: '192.168.50.12', subnet: '255.255.255.0', gateway: '192.168.50.1', mac: 'AA:BB:CC:DD:EE:FF', interface: 'Ethernet' },
  ]);

  const directScript = localWindowsScript('10.0.0.42');
  assert.equal(directScript.includes('Win32_Product'), false);
  assert.match(directScript, /Get-RemoteInstalledAppList -Session \$s/);
  assert.match(directScript, /Win32_PhysicalMemoryArray/);
  assert.match(directScript, /Win32_PhysicalMemory/);
  assert.match(directScript, /Get-MemoryModules -Session \$s/);
  assert.match(directScript, /Win32_Share/);
  assert.match(directScript, /Get-WindowsShares -Session \$s/);
  assert.match(directScript, /Win32_Printer/);
  assert.match(directScript, /Get-InstalledPrinters -Session \$s/);
  assert.match(directScript, /Win32_SystemEnclosure/);
  assert.match(directScript, /chassisTypes = @\(\$enclosure\.ChassisTypes\)/);
  assert.match(directScript, /Get-PendingRestart -Session \$s/);
  assert.match(directScript, /Namespace 'root\/default' -ClassName StdRegProv/);
  assert.match(directScript, /MethodName EnumKey/);
  assert.match(directScript, /MethodName GetStringValue/);
  assert.match(directScript, /Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall/);
  assert.match(directScript, /Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall/);
  assert.equal(isLocalHost('127.0.0.1'), true);
  assert.equal(isLocalHost('localhost'), true);
  assert.equal(isLocalHost('203.0.113.200'), false);
  assert.match(wmiErrorHint('HRESULT 0x80070005,NewCimSessionCommand'), /Access to WMI was denied/);
  assert.match(wmiErrorHint('HRESULT 0x80070005,NewCimSessionCommand'), /TARGETPC\\user/);
  assert.match(wmiErrorHint('The RPC server is unavailable'), /TCP 135/);
  assert.equal(wmiErrorHint('The local scanner did not return data within 60 seconds.'), '');

  const missingPayload = await request('GET', '/api/windows-scanner/not-a-token/scanner.ps1', undefined, '');
  assert.equal(missingPayload.status, 404);
  const missingResult = await request('POST', '/api/windows-scanner/not-a-token/result', { ok: true, data: {} }, '');
  assert.equal(missingResult.status, 404);
});

test('SNMP vendor MIBs select Cisco, HP, Sophos, Linksys, TP-Link, Ricoh and Xerox identity objects', () => {
  const selectedIds = (oid: string, descr = '') => selectSnmpVendorMibs(oid, descr).map((mib) => mib.id);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.9.1.1208'), ['cisco']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.11.2.14.11.5.1'), ['hp']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.2604.5'), ['sophos']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.3955.1'), ['linksys']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.11863.6'), ['tp-link']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.367.3.2.1.1.1.1.0'), ['ricoh']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.253.8.62.1.20.7.34'), ['xerox']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.8072.3.2.10', 'RICOH Aficio SP C830DN'), ['ricoh']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.8072.3.2.10', 'Xerox VersaLink C405'), ['xerox']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.8072.3.2.10', 'HP LaserJet MFP M480f'), ['hp']);
  assert.deepEqual(selectedIds('1.3.6.1.4.1.8072.3.2.10', 'Linux router'), []);

  const cisco = selectSnmpVendorMibs('1.3.6.1.4.1.9.1.1208', '')[0];
  assert.ok(cisco.reads.some((read) => read.field === 'serial' && read.oid === '1.3.6.1.4.1.9.3.6.3.0'));
  const hp = selectSnmpVendorMibs('1.3.6.1.4.1.11.2.14.11.5.1', '')[0];
  assert.ok(hp.reads.some((read) => read.field === 'serial' && read.oid === '1.3.6.1.4.1.11.2.36.1.1.2.9.0'));
  const sophosMib = selectSnmpVendorMibs('1.3.6.1.4.1.2604.5', '')[0];
  assert.ok(sophosMib.reads.some((read) => read.field === 'firmware' && read.oid === '1.3.6.1.4.1.2604.5.1.1.3.0'));
  const linksysMib = selectSnmpVendorMibs('1.3.6.1.4.1.3955.1', '')[0];
  assert.ok(linksysMib.reads.some((read) => read.field === 'model' && read.oid === '1.3.6.1.4.1.3955.1.1.0'));
  const tplinkMib = selectSnmpVendorMibs('1.3.6.1.4.1.11863.6', '')[0];
  assert.ok(tplinkMib.reads.some((read) => read.field === 'serial' && read.oid === '1.3.6.1.4.1.11863.6.1.1.8.0'));
  const ricohMib = selectSnmpVendorMibs('1.3.6.1.4.1.367.3.2.1.1.1.1.0', '')[0];
  assert.ok(ricohMib.reads.some((read) => read.field === 'model' && read.oid === '1.3.6.1.4.1.367.3.2.1.1.1.1.0'));
  assert.ok(ricohMib.reads.some((read) => read.field === 'serial' && read.oid === '1.3.6.1.4.1.367.3.2.1.2.1.4.0'));
  assert.ok(ricohMib.reads.some((read) => read.field === 'firmware' && read.oid === '1.3.6.1.4.1.367.3.2.1.1.1.2.0'));
  const xeroxMib = selectSnmpVendorMibs('1.3.6.1.4.1.253.8.62.1.20.7.34', '')[0];
  assert.ok(xeroxMib.reads.some((read) => read.field === 'serial' && read.oid === '1.3.6.1.4.1.253.8.53.3.2.1.3.1'));
  assert.ok(xeroxMib.reads.some((read) => read.field === 'model' && read.oid === '1.3.6.1.2.1.25.3.2.1.3.1'));
  assert.ok(xeroxMib.reads.some((read) => read.field === 'firmware' && read.oid === '1.3.6.1.2.1.47.1.1.1.1.10.1'));

  assert.equal(cleanSnmpMibValue('  ABC123\u0000 ', 'serial'), 'ABC123');
  assert.equal(cleanSnmpMibValue('Not Available', 'firmware'), null);
  assert.equal(cleanSnmpMibValue('0', 'serial'), null);
  assert.equal(cleanSnmpMibValue('To be filled by O.E.M.', 'serial'), null);

  const ciscoMibLog = formatSnmpMibLog('10.1.5.20', '1.3.6.1.4.1.9.1.1208', {
    matchedMibs: ['Cisco'],
    queryFailed: false,
    fields: {
      model: { field: 'model', value: 'Catalyst 9300-48P', oid: '1.3.6.1.2.1.47.1.1.1.1.13.1', oidsTried: 2 },
      serial: { field: 'serial', value: null, oid: null, oidsTried: 5 },
      firmware: { field: 'firmware', value: null, oid: null, oidsTried: 2 },
    },
  }, { model: 'Catalyst 9300-48P', serial: null, firmware: '17.9.4a' });
  assert.match(ciscoMibLog, /^SNMP MIB fields for 10\.1\.5\.20 · Cisco vendor MIB · sysObjectID 1\.3\.6\.1\.4\.1\.9\.1\.1208/);
  assert.match(ciscoMibLog, /model READ "Catalyst 9300-48P" via 1\.3\.6\.1\.2\.1\.47\.1\.1\.1\.1\.13\.1/);
  assert.match(ciscoMibLog, /serial MISSING \(no usable value from 5 OIDs; final value is empty\)/);
  assert.match(ciscoMibLog, /firmware MISSING \(no usable value from 2 OIDs; using fallback "17\.9\.4a"\)/);

  const noMibLog = formatSnmpMibLog('10.1.5.50', '1.3.6.1.4.1.8072.3.2.10', {
    matchedMibs: [],
    queryFailed: false,
    fields: {
      model: { field: 'model', value: null, oid: null, oidsTried: 0 },
      serial: { field: 'serial', value: null, oid: null, oidsTried: 0 },
      firmware: { field: 'firmware', value: null, oid: null, oidsTried: 0 },
    },
  }, { model: 'Linux router', serial: null, firmware: null });
  assert.match(noMibLog, /no vendor MIB matched · sysObjectID 1\.3\.6\.1\.4\.1\.8072\.3\.2\.10/);
  assert.match(noMibLog, /model MISSING \(no vendor MIB matched; using fallback "Linux router"\)/);
  assert.match(noMibLog, /serial MISSING \(no vendor MIB matched; final value is empty\)/);

  const ciscoFact = classifySnmp('Cisco IOS XE Software, Version 17.09.04a, RELEASE SOFTWARE (fc1) Catalyst 9300-48P');
  assert.equal(ciscoFact.type, 'switch');
  assert.equal(ciscoFact.manufacturer, 'Cisco');
  assert.equal(ciscoFact.model, 'Catalyst 9300-48P');
  assert.equal(ciscoFact.os, 'Cisco IOS XE');
  assert.equal(ciscoFact.osVersion, '17.09.04a');

  const hpSwitch = classifySnmp('ProCurve J9021A Switch 2810-24G, revision N.11.74, ROM N.10.01 (/sw/code/build/bass)');
  assert.equal(hpSwitch.type, 'switch');
  assert.equal(hpSwitch.manufacturer, 'HP');
  assert.equal(hpSwitch.model, 'ProCurve J9021A Switch 2810-24G');
  assert.equal(hpSwitch.os, 'HP ProCurve');
  assert.equal(hpSwitch.firmware, 'N.11.74');
  assert.equal(hpSwitch.osVersion, 'N.11.74');

  const hpPrinter = classifySnmp('HP Color LaserJet MFP M280nw');
  assert.equal(hpPrinter.type, 'printer');
  assert.equal(hpPrinter.manufacturer, 'HP');
  assert.equal(hpPrinter.model, 'Color LaserJet MFP M280nw');

  const sophosFact = classifySnmp('Sophos XGS 4300 (SFOS 22.0.0)');
  assert.equal(sophosFact.type, 'router');
  assert.equal(sophosFact.manufacturer, 'Sophos');
  assert.equal(sophosFact.model, 'XGS 4300');
  assert.equal(sophosFact.os, 'Sophos Firewall OS');
  assert.equal(sophosFact.firmware, '22.0.0');

  const linksysFact = classifySnmp('Linksys LGS326 24-Port Gigabit Switch');
  assert.equal(linksysFact.type, 'switch');
  assert.equal(linksysFact.manufacturer, 'Linksys');
  assert.equal(linksysFact.model, 'Linksys LGS326');

  const tplinkFact = classifySnmp('TP-Link TL-SG3428 28-Port Gigabit L2 Managed Switch');
  assert.equal(tplinkFact.type, 'switch');
  assert.equal(tplinkFact.manufacturer, 'TP-Link');
  assert.equal(tplinkFact.model, 'TP-Link TL-SG3428');
});

interface MockSnmpScalar {
  oid: string;
  value: string | number | Buffer;
  type?: 'string' | 'oid' | 'integer' | 'octet';
  hang?: boolean;
}

interface MockSnmpTable {
  name: string;
  oid: string;
  indexColumn?: string;
  indexColumns?: string[];
  columns: { number: number; name: string; type?: 'string' | 'integer' | 'octet' }[];
  rows: (string | number | Buffer)[][];
}

async function startMockSnmpAgent(port: number, scalars: MockSnmpScalar[], tables: MockSnmpTable[] = [], address = '127.0.0.1'): Promise<{ close: () => Promise<void> }> {
  const agent = snmp.createAgent(
    { port, address, transport: 'udp4', disableAuthorization: true },
    () => undefined,
  );
  const mib = agent.getMib();
  scalars.forEach((scalar, index) => {
    const baseOid = scalar.oid.endsWith('.0') ? scalar.oid.slice(0, -2) : scalar.oid;
    const name = `mock_${index}`;
    const scalarType = scalar.type === 'oid'
      ? snmp.ObjectType.OID
      : scalar.type === 'integer'
        ? snmp.ObjectType.Integer
        : snmp.ObjectType.OctetString;
    mib.registerProvider({
      name,
      type: snmp.MibProviderType.Scalar,
      oid: baseOid,
      scalarType,
      maxAccess: snmp.MaxAccess['read-only'],
      ...(scalar.hang ? { handler: () => { /* Never call done(): the vendor MIB GET must time out. */ } } : {}),
    });
    mib.setScalarValue(name, scalar.value);
  });
  tables.forEach((table) => {
    mib.registerProvider({
      name: table.name,
      type: snmp.MibProviderType.Table,
      oid: table.oid,
      maxAccess: snmp.MaxAccess['not-accessible'],
      tableColumns: table.columns.map((column) => ({
        number: column.number,
        name: column.name,
        type: column.type === 'integer' ? snmp.ObjectType.Integer : snmp.ObjectType.OctetString,
        maxAccess: snmp.MaxAccess['read-only'],
      })),
      tableIndex: (table.indexColumns ?? [table.indexColumn ?? '']).map((columnName) => ({ columnName })),
    });
    for (const row of table.rows) mib.addTableRow(table.name, row);
  });
  const socket = Object.values(agent.listener.sockets)[0];
  await new Promise<void>((resolve, reject) => {
    let bound = false;
    try { bound = Boolean(socket.address()); } catch { bound = false; }
    if (bound) { resolve(); return; }
    socket.once('listening', () => resolve());
    socket.once('error', (err: unknown) => reject(err));
  });
  return {
    close: () => new Promise<void>((resolve) => {
      agent.close(() => resolve());
    }),
  };
}

test('SNMP MIB fields line reports READ, MISSING, fallback and timeout from mock agents', async () => {
  const readPort = await freePort();
  const readAgent = await startMockSnmpAgent(readPort, [
    { oid: '1.3.6.1.2.1.1.1.0', type: 'string', value: 'Sophos XGS 4300 (SFOS 22.0.0)' },
    { oid: '1.3.6.1.2.1.1.2.0', type: 'oid', value: '1.3.6.1.4.1.2604.5' },
    { oid: '1.3.6.1.2.1.1.5.0', type: 'string', value: 'mock-sophos' },
    { oid: '1.3.6.1.4.1.2604.5.1.1.2.0', type: 'string', value: 'XG 330' },
  ]);
  const timeoutPort = await freePort();
  const timeoutAgent = await startMockSnmpAgent(timeoutPort, [
    { oid: '1.3.6.1.2.1.1.1.0', type: 'string', value: 'Sophos XGS 4300 (SFOS 22.0.0)' },
    { oid: '1.3.6.1.2.1.1.2.0', type: 'oid', value: '1.3.6.1.4.1.2604.5' },
    { oid: '1.3.6.1.2.1.1.5.0', type: 'string', value: 'mock-sophos-timeout' },
    { oid: '1.3.6.1.4.1.2604.5.1.1.2.0', type: 'string', value: 'XG 330', hang: true },
  ]);
  try {
    const readResult = await snmpCollect('127.0.0.1', {
      version: 'v2c', community: 'public', port: readPort, timeoutMs: 500, retries: 0,
    });
    assert.ok(readResult);
    assert.equal(readResult.fact.manufacturer, 'Sophos');
    assert.equal(readResult.fact.model, 'XG 330');
    assert.equal(readResult.fact.serial, null);
    assert.equal(readResult.fact.firmware, '22.0.0');
    assert.match(readResult.mibLog, /^SNMP MIB fields for 127\.0\.0\.1 · Sophos vendor MIB · sysObjectID 1\.3\.6\.1\.4\.1\.2604\.5/);
    assert.match(readResult.mibLog, /model READ "XG 330" via 1\.3\.6\.1\.4\.1\.2604\.5\.1\.1\.2\.0/);
    assert.match(readResult.mibLog, /serial MISSING \(no usable value from 2 OIDs; final value is empty\)/);
    assert.match(readResult.mibLog, /firmware MISSING \(no usable value from 2 OIDs; using fallback "22\.0\.0"\)/);
    assert.doesNotMatch(readResult.mibLog, /query failed or timed out/);

    const testLine = await snmpTest('127.0.0.1', {
      version: 'v2c', community: 'public', port: readPort, timeoutMs: 500, retries: 0,
    });
    assert.match(testLine, /^SNMP agent "mock-sophos" replied · Sophos XGS 4300 \(SFOS 22\.0\.0\) · SNMP MIB fields for 127\.0\.0\.1 · Sophos vendor MIB/);
    assert.match(testLine, /model READ "XG 330" via 1\.3\.6\.1\.4\.1\.2604\.5\.1\.1\.2\.0/);
    assert.match(testLine, /firmware MISSING \(no usable value from 2 OIDs; using fallback "22\.0\.0"\)/);

    const timeoutResult = await snmpCollect('127.0.0.1', {
      version: 'v2c', community: 'public', port: timeoutPort, timeoutMs: 300, retries: 0,
    });
    assert.ok(timeoutResult);
    assert.equal(timeoutResult.fact.manufacturer, 'Sophos');
    assert.equal(timeoutResult.fact.model, 'XGS 4300');
    assert.equal(timeoutResult.fact.serial, null);
    assert.equal(timeoutResult.fact.firmware, '22.0.0');
    assert.match(timeoutResult.mibLog, /^SNMP MIB fields for 127\.0\.0\.1 · Sophos vendor MIB · sysObjectID 1\.3\.6\.1\.4\.1\.2604\.5/);
    assert.match(timeoutResult.mibLog, /model MISSING \(vendor MIB query failed or timed out; using fallback "XGS 4300"\)/);
    assert.match(timeoutResult.mibLog, /serial MISSING \(vendor MIB query failed or timed out; final value is empty\)/);
    assert.match(timeoutResult.mibLog, /firmware MISSING \(vendor MIB query failed or timed out; using fallback "22\.0\.0"\)/);
  } finally {
    await readAgent.close();
    await timeoutAgent.close();
  }
});

test('LLDP tables map EAP neighbours, ports, capabilities and management addresses', () => {
  const portRows = [
    { oid: '1.0.8802.1.1.2.1.3.7.1.2.5', value: 5 },
    { oid: '1.0.8802.1.1.2.1.3.7.1.3.5', value: Buffer.from('GigabitEthernet 1/0/5') },
    { oid: '1.0.8802.1.1.2.1.3.7.1.4.5', value: Buffer.from('GE1/0/5') },
  ];
  const remRows = [
    { oid: '1.0.8802.1.1.2.1.4.1.1.4.7.5.1', value: 4 },
    { oid: '1.0.8802.1.1.2.1.4.1.1.5.7.5.1', value: Buffer.from([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]) },
    { oid: '1.0.8802.1.1.2.1.4.1.1.6.7.5.1', value: 5 },
    { oid: '1.0.8802.1.1.2.1.4.1.1.7.7.5.1', value: Buffer.from('eth0') },
    { oid: '1.0.8802.1.1.2.1.4.1.1.9.7.5.1', value: Buffer.from('EAP670-Lobby') },
    { oid: '1.0.8802.1.1.2.1.4.1.1.10.7.5.1', value: Buffer.from('EAP670(EU) v1.0.3') },
    { oid: '1.0.8802.1.1.2.1.4.1.1.11.7.5.1', value: Buffer.from([0x30]) },
  ];
  const manAddrRows = [
    { oid: '1.0.8802.1.1.2.1.4.2.1.1.7.5.1.1.192.168.10.42', value: 2 },
  ];
  const collection = parseLldpCollection(portRows, remRows, manAddrRows);
  assert.equal(collection.ports.length, 1);
  assert.equal(collection.ports[0].label, 'GE1/0/5');
  assert.equal(collection.neighbors.length, 1);
  const neighbor = collection.neighbors[0];
  assert.equal(neighbor.localPort, 'GE1/0/5');
  assert.equal(neighbor.chassisId, 'AA:BB:CC:11:22:33');
  assert.equal(neighbor.portId, 'eth0');
  assert.equal(neighbor.systemName, 'EAP670-Lobby');
  assert.deepEqual(neighbor.managementAddresses, ['192.168.10.42']);
  assert.deepEqual(neighbor.capabilities, ['bridge', 'WLAN access point']);
  assert.deepEqual(decodeLldpCapabilities(Buffer.from([0x30])), ['bridge', 'WLAN access point']);
  const info = lldpNeighborInfo(neighbor);
  assert.equal(info.type, 'access_point');
  assert.equal(info.manufacturer, 'TP-Link');
  assert.equal(info.model, 'EAP670');
});

test('LLDP scan adds TP-Link EAP and switch hardware facts from SNMP neighbour tables', async () => {
  const port = await freePort();
  const agent = await startMockSnmpAgent(port, [
    { oid: '1.3.6.1.2.1.1.1.0', type: 'string', value: 'TP-Link TL-SG3428 28-Port Gigabit L2 Managed Switch' },
    { oid: '1.3.6.1.2.1.1.2.0', type: 'oid', value: '1.3.6.1.4.1.11863.6' },
    { oid: '1.3.6.1.2.1.1.3.0', type: 'integer', value: 720000 },
    { oid: '1.3.6.1.2.1.1.5.0', type: 'string', value: 'mock-lldp-switch' },
    { oid: '1.3.6.1.2.1.1.6.0', type: 'string', value: 'Comms room 1' },
    { oid: '1.3.6.1.2.1.1.7.0', type: 'integer', value: 2 },
  ], [
    {
      name: 'mockLldpPort', oid: '1.0.8802.1.1.2.1.3.7.1', indexColumn: 'lldpLocPortNum',
      columns: [
        { number: 1, name: 'lldpLocPortNum', type: 'integer' },
        { number: 2, name: 'lldpLocPortIdSubtype', type: 'integer' },
        { number: 3, name: 'lldpLocPortId', type: 'string' },
        { number: 4, name: 'lldpLocPortDesc', type: 'string' },
      ],
      rows: [[5, 5, 'GigabitEthernet 1/0/5', 'GE1/0/5']],
    },
    {
      name: 'mockLldpRem', oid: '1.0.8802.1.1.2.1.4.1.1',
      indexColumns: ['lldpRemTimeMark', 'lldpRemLocalPortNum', 'lldpRemIndex'],
      columns: [
        { number: 1, name: 'lldpRemTimeMark', type: 'integer' },
        { number: 2, name: 'lldpRemLocalPortNum', type: 'integer' },
        { number: 3, name: 'lldpRemIndex', type: 'integer' },
        { number: 4, name: 'lldpRemChassisIdSubtype', type: 'integer' },
        { number: 5, name: 'lldpRemChassisId', type: 'octet' },
        { number: 6, name: 'lldpRemPortIdSubtype', type: 'integer' },
        { number: 7, name: 'lldpRemPortId', type: 'string' },
        { number: 8, name: 'lldpRemPortDesc', type: 'string' },
        { number: 9, name: 'lldpRemSysName', type: 'string' },
        { number: 10, name: 'lldpRemSysDesc', type: 'string' },
        { number: 11, name: 'lldpRemSysCapSupported', type: 'octet' },
        { number: 12, name: 'lldpRemSysCapEnabled', type: 'octet' },
      ],
      rows: [[1, 5, 1, 4, Buffer.from([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]), 5, 'eth0', 'eth0', 'EAP670-Lobby', 'EAP670(EU) v1.0.3', Buffer.from([0x30]), Buffer.from([0x30])]],
    },
  ], '127.0.0.3');
  const credRes = await api('POST', '/api/credentials', {
    name: 'LLDP mock switch SNMP profile', kind: 'snmp_v2c', hostHint: '127.0.0.3',
    fields: { port: String(port) }, secret: { community: 'public' },
  });
  assert.equal(credRes.status, 201);
  const credId = credRes.json.credential.id;
  try {
    const created = await api('POST', '/api/scans', {
      name: 'LLDP EAP inventory scan', target: '127.0.0.3', mode: 'live', profile: 'lldp',
      protocols: ['lldp'], credentialIds: [credId],
    });
    assert.equal(created.status, 201);
    assert.deepEqual(created.json.scan.protocols, ['snmp', 'lldp']);
    let finished = created.json.scan;
    for (let attempt = 0; attempt < 150; attempt += 1) {
      const polled = await api('GET', `/api/scans/${finished.id}`);
      finished = polled.json;
      if (finished.status === 'completed' || finished.status === 'failed') break;
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    assert.equal(finished.status, 'completed', finished.error ?? '');
    assert.ok(finished.logs.some((entry: any) => String(entry.message).includes('LLDP: 1 neighbor link')));

    const eapRes = await api('GET', '/api/assets?search=EAP670-Lobby&pageSize=20');
    assert.equal(eapRes.status, 200);
    const eap = eapRes.json.items.find((item: any) => item.hostname === 'EAP670-Lobby');
    assert.ok(eap, 'LLDP neighbour EAP should be added to the inventory');
    assert.equal(eap.type, 'access_point');
    assert.equal(eap.manufacturer, 'TP-Link');
    assert.equal(eap.model, 'EAP670');
    assert.equal(eap.mac, 'AA:BB:CC:11:22:33');
    assert.ok(eap.sources.includes('lldp'));
    assert.ok(eap.tags.includes('lldp-neighbor'));
    assert.match(eap.notes, /LLDP: linked to mock-lldp-switch GE1\/0\/5 · peer port eth0/);
    assert.deepEqual(eap.lldpLinks, [{ localPort: 'eth0', neighbor: 'mock-lldp-switch', neighborPort: 'GE1/0/5', capabilities: [] }]);

    const switchRes = await api('GET', '/api/assets?search=mock-lldp-switch&pageSize=20');
    const sw = switchRes.json.items.find((item: any) => item.hostname === 'mock-lldp-switch');
    assert.ok(sw);
    assert.equal(sw.type, 'switch');
    assert.equal(sw.manufacturer, 'TP-Link');
    assert.ok(sw.sources.includes('snmp') && sw.sources.includes('lldp'));
    assert.match(sw.notes, /LLDP GE1\/0\/5 → EAP670-Lobby \(eth0\) · bridge, WLAN access point/);
    assert.deepEqual(sw.lldpLinks, [{ localPort: 'GE1/0/5', neighbor: 'EAP670-Lobby', neighborPort: 'eth0', capabilities: ['bridge', 'WLAN access point'] }]);
  } finally {
    await api('DELETE', `/api/credentials/${credId}`);
    await agent.close();
  }
});

test('LLDP scan keeps one real link for answering peers and adds a reverse link only for peers that do not answer', async () => {
  const port = await freePort();
  const switchScalars = (name: string): MockSnmpScalar[] => [
    { oid: '1.3.6.1.2.1.1.1.0', type: 'string', value: 'TP-Link TL-SG3428 28-Port Gigabit L2 Managed Switch' },
    { oid: '1.3.6.1.2.1.1.2.0', type: 'oid', value: '1.3.6.1.4.1.11863.6' },
    { oid: '1.3.6.1.2.1.1.3.0', type: 'integer', value: 720000 },
    { oid: '1.3.6.1.2.1.1.5.0', type: 'string', value: name },
    { oid: '1.3.6.1.2.1.1.6.0', type: 'string', value: 'Comms room 1' },
    { oid: '1.3.6.1.2.1.1.7.0', type: 'integer', value: 2 },
  ];
  const lldpTables = (localPortNum: number, localPortDesc: string, neighbors: {
    chassis: Buffer; portId: string; systemName: string; systemDesc: string; caps: Buffer;
  }[]): MockSnmpTable[] => [
    {
      name: 'mockLldpPort', oid: '1.0.8802.1.1.2.1.3.7.1', indexColumn: 'lldpLocPortNum',
      columns: [
        { number: 1, name: 'lldpLocPortNum', type: 'integer' },
        { number: 2, name: 'lldpLocPortIdSubtype', type: 'integer' },
        { number: 3, name: 'lldpLocPortId', type: 'string' },
        { number: 4, name: 'lldpLocPortDesc', type: 'string' },
      ],
      rows: [[localPortNum, 5, localPortDesc, localPortDesc]],
    },
    {
      name: 'mockLldpRem', oid: '1.0.8802.1.1.2.1.4.1.1',
      indexColumns: ['lldpRemTimeMark', 'lldpRemLocalPortNum', 'lldpRemIndex'],
      columns: [
        { number: 1, name: 'lldpRemTimeMark', type: 'integer' },
        { number: 2, name: 'lldpRemLocalPortNum', type: 'integer' },
        { number: 3, name: 'lldpRemIndex', type: 'integer' },
        { number: 4, name: 'lldpRemChassisIdSubtype', type: 'integer' },
        { number: 5, name: 'lldpRemChassisId', type: 'octet' },
        { number: 6, name: 'lldpRemPortIdSubtype', type: 'integer' },
        { number: 7, name: 'lldpRemPortId', type: 'string' },
        { number: 8, name: 'lldpRemPortDesc', type: 'string' },
        { number: 9, name: 'lldpRemSysName', type: 'string' },
        { number: 10, name: 'lldpRemSysDesc', type: 'string' },
        { number: 11, name: 'lldpRemSysCapSupported', type: 'octet' },
        { number: 12, name: 'lldpRemSysCapEnabled', type: 'octet' },
      ],
      rows: neighbors.map((neighbor, index) => [
        index + 1, localPortNum, index + 1, 4, neighbor.chassis, 5, neighbor.portId, neighbor.portId,
        neighbor.systemName, neighbor.systemDesc, neighbor.caps, neighbor.caps,
      ]),
    },
  ];
  const switchDesc = 'TP-Link TL-SG3428 28-Port Gigabit L2 Managed Switch';
  const agentA = await startMockSnmpAgent(port, switchScalars('mock-lldp-peer-a'), lldpTables(5, 'GE1/0/5', [
    { chassis: Buffer.from([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x02]), portId: 'GE1/0/8', systemName: 'mock-lldp-peer-b', systemDesc: switchDesc, caps: Buffer.from([0x20]) },
    { chassis: Buffer.from([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x03]), portId: 'eth0', systemName: 'mock-silent-printer', systemDesc: 'HP LaserJet printer', caps: Buffer.from([0x01]) },
  ]), '127.0.0.4');
  const agentB = await startMockSnmpAgent(port, switchScalars('mock-lldp-peer-b'), lldpTables(8, 'GE1/0/8', [
    { chassis: Buffer.from([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01]), portId: 'GE1/0/5', systemName: 'mock-lldp-peer-a', systemDesc: switchDesc, caps: Buffer.from([0x20]) },
  ]), '127.0.0.5');
  const credRes = await api('POST', '/api/credentials', {
    name: 'LLDP reverse link mock profile', kind: 'snmp_v2c', hostHint: '127.0.0.4',
    fields: { port: String(port) }, secret: { community: 'public' },
  });
  assert.equal(credRes.status, 201);
  const credId = credRes.json.credential.id;
  try {
    const created = await api('POST', '/api/scans', {
      name: 'LLDP reverse link scan', target: '127.0.0.4-127.0.0.5', mode: 'live', profile: 'lldp',
      protocols: ['lldp'], credentialIds: [credId],
    });
    assert.equal(created.status, 201);
    let finished = created.json.scan;
    for (let attempt = 0; attempt < 150; attempt += 1) {
      const polled = await api('GET', `/api/scans/${finished.id}`);
      finished = polled.json;
      if (finished.status === 'completed' || finished.status === 'failed') break;
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    assert.equal(finished.status, 'completed', finished.error ?? '');

    const peerA = (await api('GET', '/api/assets?search=mock-lldp-peer-a&pageSize=20')).json.items
      .find((item: any) => item.hostname === 'mock-lldp-peer-a');
    const peerB = (await api('GET', '/api/assets?search=mock-lldp-peer-b&pageSize=20')).json.items
      .find((item: any) => item.hostname === 'mock-lldp-peer-b');
    const silent = (await api('GET', '/api/assets?search=mock-silent-printer&pageSize=20')).json.items
      .find((item: any) => item.hostname === 'mock-silent-printer');
    assert.ok(peerA && peerB && silent);

    // Both peers answer LLDP, so each keeps only its own real row and gets no reverse duplicate.
    assert.deepEqual(peerA.lldpLinks, [
      { localPort: 'GE1/0/5', neighbor: 'mock-lldp-peer-b', neighborPort: 'GE1/0/8', capabilities: ['bridge'] },
      { localPort: 'GE1/0/5', neighbor: 'mock-silent-printer', neighborPort: 'eth0', capabilities: ['station only'] },
    ]);
    assert.deepEqual(peerB.lldpLinks, [
      { localPort: 'GE1/0/8', neighbor: 'mock-lldp-peer-a', neighborPort: 'GE1/0/5', capabilities: ['bridge'] },
    ]);
    // The silent printer does not answer LLDP, so it gets the reverse link.
    assert.deepEqual(silent.lldpLinks, [
      { localPort: 'eth0', neighbor: 'mock-lldp-peer-a', neighborPort: 'GE1/0/5', capabilities: [] },
    ]);
  } finally {
    await api('DELETE', `/api/credentials/${credId}`);
    await agentA.close();
    await agentB.close();
  }
});

test('SNMP printer health reads supplies, alerts, trays, error state and page count from mock agents', async () => {
  const port = await freePort();
  const agent = await startMockSnmpAgent(port, [
    { oid: '1.3.6.1.2.1.1.1.0', type: 'string', value: 'HP LaserJet Enterprise M611dn' },
    { oid: '1.3.6.1.2.1.1.2.0', type: 'oid', value: '1.3.6.1.4.1.11.2.3.9.4.2.1.1.3' },
    { oid: '1.3.6.1.2.1.1.3.0', type: 'integer', value: 360000 },
    { oid: '1.3.6.1.2.1.1.5.0', type: 'string', value: 'mock-printer' },
  ], [
    {
      name: 'mockColorant',
      oid: '1.3.6.1.2.1.43.12.1.1',
      indexColumn: 'prtMarkerColorantIndex',
      columns: [
        { number: 1, name: 'prtMarkerColorantIndex', type: 'integer' },
        { number: 2, name: 'prtMarkerColorantMarkerIndex', type: 'integer' },
        { number: 3, name: 'prtMarkerColorantRole', type: 'integer' },
        { number: 4, name: 'prtMarkerColorantValue', type: 'string' },
      ],
      rows: [[1, 1, 3, 'black'], [2, 1, 3, 'cyan']],
    },
    {
      name: 'mockSupplies',
      oid: '1.3.6.1.2.1.43.11.1.1',
      indexColumn: 'prtMarkerSuppliesIndex',
      columns: [
        { number: 1, name: 'prtMarkerSuppliesIndex', type: 'integer' },
        { number: 2, name: 'prtMarkerSuppliesMarkerIndex', type: 'integer' },
        { number: 3, name: 'prtMarkerSuppliesColorantIndex', type: 'integer' },
        { number: 4, name: 'prtMarkerSuppliesClass', type: 'integer' },
        { number: 5, name: 'prtMarkerSuppliesType', type: 'integer' },
        { number: 6, name: 'prtMarkerSuppliesDescription', type: 'string' },
        { number: 7, name: 'prtMarkerSuppliesSupplyUnit', type: 'integer' },
        { number: 8, name: 'prtMarkerSuppliesMaxCapacity', type: 'integer' },
        { number: 9, name: 'prtMarkerSuppliesLevel', type: 'integer' },
      ],
      rows: [
        [1, 1, 1, 3, 21, 'Black Toner Cartridge', 19, 100, 42],
        [2, 1, 2, 3, 21, 'Cyan Toner Cartridge', 19, 100, 7],
        [3, 1, 0, 4, 4, 'Waste Toner Container', 19, 100, 92],
      ],
    },
    {
      name: 'mockAlerts',
      oid: '1.3.6.1.2.1.43.18.1.1',
      indexColumn: 'prtAlertIndex',
      columns: [
        { number: 1, name: 'prtAlertIndex', type: 'integer' },
        { number: 2, name: 'prtAlertSeverityLevel', type: 'integer' },
        { number: 3, name: 'prtAlertTrainingLevel', type: 'integer' },
        { number: 4, name: 'prtAlertGroup', type: 'integer' },
        { number: 5, name: 'prtAlertGroupIndex', type: 'integer' },
        { number: 6, name: 'prtAlertLocation', type: 'integer' },
        { number: 7, name: 'prtAlertCode', type: 'integer' },
        { number: 8, name: 'prtAlertDescription', type: 'string' },
        { number: 9, name: 'prtAlertTime', type: 'integer' },
      ],
      rows: [
        [1, 3, 3, 9, 0, 0, 8, 'Paper jam in Tray 1', 300000],
        [2, 4, 3, 7, 2, 0, 808, 'Tray 2 is out of paper', 354000],
        [3, 4, 3, 9, 0, 0, 1104, 'Cyan toner is low', 350000],
        [4, 4, 3, 9, 0, 0, 507, 'Ready to print', 355000],
      ],
    },
    {
      name: 'mockInputs',
      oid: '1.3.6.1.2.1.43.8.2.1',
      indexColumn: 'prtInputIndex',
      columns: [
        { number: 1, name: 'prtInputIndex', type: 'integer' },
        { number: 2, name: 'prtInputType', type: 'integer' },
        { number: 9, name: 'prtInputMaxCapacity', type: 'integer' },
        { number: 10, name: 'prtInputCurrentLevel', type: 'integer' },
        { number: 11, name: 'prtInputStatus', type: 'integer' },
        { number: 12, name: 'prtInputMediaName', type: 'string' },
        { number: 13, name: 'prtInputName', type: 'string' },
        { number: 18, name: 'prtInputDescription', type: 'string' },
      ],
      rows: [
        [1, 3, 550, 420, 0, 'A4 plain', 'Tray 1', 'Tray 1'],
        [2, 3, 550, 0, 27, 'Letter plain', 'Tray 2', 'Tray 2'],
      ],
    },
    {
      name: 'mockMarkers',
      oid: '1.3.6.1.2.1.43.10.2.1',
      indexColumn: 'prtMarkerIndex',
      columns: [
        { number: 1, name: 'prtMarkerIndex', type: 'integer' },
        { number: 4, name: 'prtMarkerLifeCount', type: 'integer' },
      ],
      rows: [[1, 48213]],
    },
    {
      name: 'mockConsole',
      oid: '1.3.6.1.2.1.43.16.5.1',
      indexColumn: 'prtConsoleDisplayBufferIndex',
      columns: [
        { number: 1, name: 'prtConsoleDisplayBufferIndex', type: 'integer' },
        { number: 2, name: 'prtConsoleDisplayBufferText', type: 'string' },
      ],
      rows: [[1, 'Paper Jam Tray 1'], [2, 'Open front cover']],
    },
    {
      name: 'mockHrPrinter',
      oid: '1.3.6.1.2.1.25.3.5.1',
      indexColumn: 'hrPrinterStatus',
      columns: [
        { number: 1, name: 'hrPrinterStatus', type: 'integer' },
        { number: 2, name: 'hrPrinterDetectedErrorState', type: 'octet' },
      ],
      rows: [[3, Buffer.from([0x44, 0x04])]],
    },
    {
      name: 'mockHrDevice',
      oid: '1.3.6.1.2.1.25.3.2.1',
      indexColumn: 'hrDeviceIndex',
      columns: [
        { number: 1, name: 'hrDeviceIndex', type: 'integer' },
        { number: 5, name: 'hrDeviceStatus', type: 'integer' },
      ],
      rows: [[1, 3]],
    },
  ]);
  try {
    const result = await snmpCollect('127.0.0.1', { version: 'v2c', community: 'public', port, timeoutMs: 900, retries: 0 });
    assert.ok(result);
    assert.equal(result.fact.type, 'printer');
    const health = result.fact.printerHealth;
    assert.ok(health);
    assert.equal(health.state, 'error');
    assert.equal(health.deviceStatus, 'warning');
    assert.equal(health.pageCount, 48213);
    assert.deepEqual(health.errorStates, ['Out of paper', 'Paper jam', 'Input tray empty']);
    assert.deepEqual(health.panelMessage, ['Paper Jam Tray 1', 'Open front cover']);
    assert.equal(health.supplies.length, 3);
    const black = health.supplies.find((supply) => supply.color === 'Black');
    assert.ok(black);
    assert.equal(black.name, 'Black Toner Cartridge');
    assert.equal(black.type, 'Toner cartridge');
    assert.equal(black.supplyClass, 'consumed');
    assert.equal(black.percent, 42);
    assert.equal(black.status, 'ok');
    const cyan = health.supplies.find((supply) => supply.color === 'Cyan');
    assert.ok(cyan);
    assert.equal(cyan.percent, 7);
    assert.equal(cyan.status, 'low');
    const waste = health.supplies.find((supply) => supply.name === 'Waste Toner Container');
    assert.ok(waste);
    assert.equal(waste.supplyClass, 'receptacle');
    assert.equal(waste.percent, 92);
    assert.equal(waste.status, 'full');
    assert.equal(health.alerts.length, 3);
    assert.equal(health.alerts[0].severity, 'critical');
    assert.equal(health.alerts[0].label, 'Paper jam');
    assert.equal(health.alerts[0].description, 'Paper jam in Tray 1');
    assert.equal(health.alerts[0].ageSeconds, 600);
    assert.ok(health.alerts.some((alert) => alert.label === 'Out of paper' && alert.severity === 'warning'));
    assert.ok(health.alerts.some((alert) => alert.label === 'Toner almost empty — replace soon'));
    assert.equal(health.alerts.some((alert) => alert.label.includes('Ready to print')), false);
    assert.equal(health.trays.length, 2);
    assert.deepEqual(health.trays[0], {
      index: '1', name: 'Tray 1', media: 'A4 plain', level: 420, maxCapacity: 550, percent: 76, status: 'ok', statusLabel: 'Ready',
    });
    assert.equal(health.trays[1].status, 'empty');
    assert.equal(health.trays[1].percent, 0);
    assert.equal(result.printerLog, 'SNMP printer health for 127.0.0.1 · state error · supplies 3 (1 low, 0 empty, 1 full) · alerts 3 (1 critical, 2 warning) · trays 2 (1 empty) · pages 48213 · conditions Out of paper, Paper jam, Input tray empty');

    assert.equal(decodePrinterAlertCode(30208), 'Stapler jam');
    assert.equal(decodePrinterAlertCode(30411), 'Folder life over — replace part');
    assert.deepEqual(decodeDetectedErrorState(Buffer.from([0x44, 0x04])), ['Out of paper', 'Paper jam', 'Input tray empty']);
    assert.equal(buildPrinterHealth({}), null);
    assert.equal(formatPrinterHealthLog('10.0.0.9', null), 'SNMP printer health for 10.0.0.9 · no Printer MIB or HOST-RESOURCES-MIB printer data returned');

    const built = buildPrinterFindings('mock-printer', health);
    const builtTitles = built.map((finding) => finding.title);
    assert.ok(builtTitles.includes('Printer error'));
    assert.ok(builtTitles.includes('Printer paper jam'));
    assert.ok(builtTitles.includes('Printer out of paper'));
    assert.ok(builtTitles.includes('Printer toner low'));
    assert.equal(builtTitles.includes('Printer toner empty'), false, 'a full waste toner container must not count as empty toner');
    const builtLow = built.find((finding) => finding.title === 'Printer toner low');
    assert.ok(builtLow);
    assert.match(builtLow.description, /Cyan Toner Cartridge \(7%\)/);
    assert.equal(builtLow.category, 'Printer health');
    assert.ok(built.every((finding) => finding.category === 'Printer health' && finding.remediation.length > 0));

    const partAlert = buildPrinterFindings('mock-printer', normalizePrinterHealth({
      state: 'ready',
      alerts: [{ severity: 'warning', code: 11, label: 'Part life over — replace part', description: 'Fuser life over' }],
    }));
    assert.deepEqual(partAlert.map((finding) => finding.title), ['Printer part needs replacement']);
    assert.equal(partAlert[0].severity, 'high');
    assert.match(partAlert[0].description, /Fuser life over/);
    assert.equal(partAlert[0].category, 'Printer health');

    const partSupplies = buildPrinterFindings('mock-printer', normalizePrinterHealth({
      state: 'ready',
      supplies: [
        { name: 'Waste Toner Container', type: 'Waste toner', supplyClass: 'receptacle', percent: 100, status: 'full' },
        { name: 'Photoconductor Drum', type: 'Photoconductor drum', supplyClass: 'consumed', percent: 0, status: 'empty' },
        { name: 'Black Toner Cartridge', type: 'Toner cartridge', supplyClass: 'consumed', percent: 100, status: 'ok' },
      ],
    }));
    assert.deepEqual(partSupplies.map((finding) => finding.title), ['Printer part needs replacement']);
    assert.match(partSupplies[0].description, /Waste Toner Container \(100%\) is full/);
    assert.match(partSupplies[0].description, /Photoconductor Drum \(0%\) is empty/);

    const tonerNotPart = buildPrinterFindings('mock-printer', normalizePrinterHealth({
      state: 'ready',
      supplies: [{ name: 'Cyan Toner Cartridge', type: 'Toner cartridge', supplyClass: 'consumed', percent: 7, status: 'low' }],
      alerts: [{ severity: 'warning', code: 1104, label: 'Toner almost empty — replace soon', description: 'Cyan toner cartridge is low' }],
    }));
    assert.ok(tonerNotPart.some((finding) => finding.title === 'Printer toner low'));
    assert.equal(tonerNotPart.some((finding) => finding.title === 'Printer part needs replacement'), false);

    const emptyToner = buildPrinterFindings('mock-printer', normalizePrinterHealth({
      state: 'unknown',
      supplies: [{ name: 'Black Toner Cartridge', type: 'Toner cartridge', supplyClass: 'consumed', percent: 0, status: 'empty' }],
    }));
    assert.deepEqual(emptyToner.map((finding) => finding.title), ['Printer toner empty']);
    assert.equal(emptyToner[0].severity, 'high');
    assert.match(emptyToner[0].description, /Black Toner Cartridge \(0%\)/);

    const alertOnly = buildPrinterFindings('mock-printer', normalizePrinterHealth({
      alerts: [{ severity: 'warning', code: 1101, label: 'Toner empty', description: 'Replace the black toner cartridge' }],
      state: 'error',
    }));
    assert.ok(alertOnly.some((finding) => finding.title === 'Printer toner empty'));

    const healthy = buildPrinterFindings('healthy-printer', normalizePrinterHealth({
      state: 'ready',
      supplies: [{ name: 'Black Toner Cartridge', type: 'Toner cartridge', supplyClass: 'consumed', percent: 80, status: 'ok' }],
      trays: [{ name: 'Tray 1', percent: 80, status: 'ok', statusLabel: 'Ready' }],
      panelMessage: ['Ready to print'],
    }));
    assert.deepEqual(healthy, []);
  } finally {
    await agent.close();
  }
});

test('Windows scanner deployment handles callbacks, cleans up on failure and falls back to direct WMI', async () => {
  const scannerData = {
    hostname: 'WIN-SCANNER-02', manufacturer: 'Dell Inc.', model: 'OptiPlex 7010', serial: 'SCAN5678',
    os: 'Microsoft Windows 11 Pro', osVersion: '10.0.22631', loggedOnUser: 'CORP\\alice',
    installedApps: [{ name: 'Microsoft 365 Apps', version: '16.0', publisher: 'Microsoft', installDate: null }],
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
  assert.deepEqual(fact.installedApps, [
    { name: 'Microsoft 365 Apps', version: '16.0', publisher: 'Microsoft', installDate: null },
  ]);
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

test('Windows command agent runs locally through one-time tokens and cleans up on timeout', async () => {
  const commandBootstrap = renderWindowsCommandBootstrap({
    token: 'cmd-token',
    callbackBaseUrl: 'http://127.0.0.1:3000',
    workDir: 'C:\\ProgramData\\Sightline\\Command\\abc',
    shell: 'powershell',
    commandBase64: Buffer.from("Write-Output 'ok'").toString('base64'),
    timeoutMs: 5000,
  });
  assert.match(commandBootstrap, /\$Token = 'cmd-token'/);
  assert.ok(commandBootstrap.includes('/api/windows-command/$Token/agent.ps1'));
  assert.ok(commandBootstrap.includes("Remove-Item -LiteralPath $WorkDir"));
  const commandAgent = renderWindowsCommandAgentScript({
    token: 'cmd-token',
    callbackBaseUrl: 'http://127.0.0.1:3000',
    workDir: 'C:\\ProgramData\\Sightline\\Command\\abc',
    shell: 'powershell',
    commandBase64: Buffer.from("Write-Output 'ok'").toString('base64'),
    timeoutMs: 5000,
  });
  assert.match(commandAgent, /\$Shell = 'powershell'/);
  assert.match(commandAgent, /\$TimeoutMs = 5000/);
  assert.match(commandAgent, /\$ResultUrl = "\$BaseUrl\/api\/windows-command\/\$Token\/result"/);

  const launches: string[] = [];
  const psLaunch: typeof import('../server/collectors/wmi').launchWmiPowerShell = async (host, cfg, script) => {
    assert.equal(host, '10.0.0.50');
    assert.equal(cfg.username, 'administrator');
    launches.push(script);
    const token = /\$Token = '([^']+)'/.exec(script)?.[1];
    assert.ok(token);
    assert.ok(script.includes('/api/windows-command/$Token/agent.ps1'));
    assert.equal(script.includes(Buffer.from('Get-Date').toString('base64')), false);
    const payload = getWindowsCommandPayload(token);
    assert.ok(payload);
    assert.match(payload, /\$Shell = 'powershell'/);
    const encoded = /\$CommandBase64 = '([^']+)'/.exec(payload)?.[1];
    assert.ok(encoded);
    assert.equal(Buffer.from(encoded, 'base64').toString('utf8'), 'Get-Date');
    assert.equal(handleWindowsCommandResult(token, { ok: true, exitCode: null, timedOut: false }).status, 400);
    assert.ok(getWindowsCommandPayload(token));
    assert.equal(handleWindowsCommandResult(token, {
      ok: true, shell: 'powershell', exitCode: 0, stdout: 'ok', stderr: '', timedOut: false, durationMs: 12,
    }).status, 200);
    assert.equal(getWindowsCommandPayload(token), null);
    assert.equal(handleWindowsCommandResult(token, { ok: true, exitCode: 0, timedOut: false, durationMs: 1 }).status, 404);
    return { backend: 'impacket', stdout: '', stderr: '' };
  };
  const psResult = await runWindowsCommand('10.0.0.50', { username: 'administrator', password: 'secret' }, 'powershell', 'Get-Date', {
    callbackBaseUrl: 'http://127.0.0.1:3000', timeoutMs: 1000, waitMs: 1000, launch: psLaunch,
  });
  assert.deepEqual(psResult, { shell: 'powershell', exitCode: 0, stdout: 'ok', stderr: '', timedOut: false, durationMs: 12 });
  assert.equal(launches.length, 1);

  const cmdLaunch: typeof import('../server/collectors/wmi').launchWmiPowerShell = async (_host, _cfg, script) => {
    const token = /\$Token = '([^']+)'/.exec(script)?.[1];
    assert.ok(token);
    const payload = getWindowsCommandPayload(token);
    assert.ok(payload);
    assert.match(payload, /\$Shell = 'cmd'/);
    const encoded = /\$CommandBase64 = '([^']+)'/.exec(payload)?.[1];
    assert.ok(encoded);
    assert.equal(Buffer.from(encoded, 'base64').toString('utf8'), 'whoami /all');
    assert.equal(handleWindowsCommandResult(token, {
      ok: true, shell: 'cmd', exitCode: 3, stdout: 'out', stderr: 'err', timedOut: false, durationMs: 5,
    }).status, 200);
    return { backend: 'windows', stdout: '', stderr: '' };
  };
  const cmdResult = await runWindowsCommand('10.0.0.50', { username: 'administrator', password: 'secret' }, 'cmd', 'whoami /all', {
    callbackBaseUrl: 'http://127.0.0.1:3000', timeoutMs: 1000, waitMs: 1000, launch: cmdLaunch,
  });
  assert.deepEqual(cmdResult, { shell: 'cmd', exitCode: 3, stdout: 'out', stderr: 'err', timedOut: false, durationMs: 5 });

  const timeoutLaunches: string[] = [];
  let timeoutToken = '';
  const timeoutLaunch: typeof import('../server/collectors/wmi').launchWmiPowerShell = async (_host, _cfg, script) => {
    timeoutLaunches.push(script);
    if (!timeoutToken) {
      timeoutToken = /\$Token = '([^']+)'/.exec(script)?.[1] ?? '';
      assert.ok(timeoutToken);
      assert.ok(getWindowsCommandPayload(timeoutToken));
    } else {
      assert.equal(getWindowsCommandPayload(timeoutToken), null);
    }
    return { backend: 'impacket', stdout: '', stderr: '' };
  };
  await assert.rejects(
    () => runWindowsCommand('10.0.0.51', { username: 'administrator', password: 'secret' }, 'powershell', 'Start-Sleep 5', {
      callbackBaseUrl: 'http://127.0.0.1:3000', timeoutMs: 30, waitMs: 30, launch: timeoutLaunch,
    }),
    /did not return a result within/,
  );
  assert.equal(getWindowsCommandPayload(timeoutToken), null);
  assert.equal(timeoutLaunches.length, 2);
  const commandWorkDir = `C:\\ProgramData\\Sightline\\Command\\${timeoutToken}`;
  assert.match(timeoutLaunches[0], new RegExp(`\\$WorkDir = '${commandWorkDir.replace(/\\/g, '\\\\')}'`));
  assert.ok(timeoutLaunches[1].includes(`Remove-Item -LiteralPath '${commandWorkDir}'`));
  assert.equal(handleWindowsCommandResult(timeoutToken, { ok: true, exitCode: 0, timedOut: false }).status, 404);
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

test('Windows scanner API flow serves one-time payloads, maps callback facts and cleans up after timeout', async () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-scanner-flow-'));
  const stateFile = path.join(tempDir, 'scanner-mode.txt');
  const logFile = path.join(tempDir, 'transport-log.jsonl');
  fs.writeFileSync(stateFile, 'success');
  const fingerprintServer = await startWindowsFingerprintServer();
  const scannerServer = await startScannerFlowServer({ tempDir, stateFile, logFile });
  const call = scannerServer.call;
  const readEvents = () => {
    if (!fs.existsSync(logFile)) return [] as any[];
    return fs.readFileSync(logFile, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
  };
  try {
    const credential = await call('POST', '/api/credentials', {
      name: 'Scanner API flow profile',
      kind: 'wmi',
      hostHint: '127.0.0.1',
      username: 'scanner-admin',
      fields: {},
      secret: { password: 'scanner-secret' },
    });
    assert.equal(credential.status, 201);
    const credentialId = credential.json.credential.id;

    const runScan = async (name: string) => {
      const created = await call('POST', '/api/scans', {
        name,
        target: '127.0.0.1',
        mode: 'live',
        profile: 'windows-wmi',
        protocols: ['wmi'],
        credentialIds: [credentialId],
      });
      assert.equal(created.status, 201);
      const scanId = created.json.scan.id;
      let finished: any = null;
      const deadline = Date.now() + 15000;
      while (Date.now() < deadline) {
        const state = await call('GET', `/api/scans/${scanId}`);
        assert.equal(state.status, 200);
        if (state.json.status === 'completed' || state.json.status === 'failed') {
          finished = state.json;
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      assert.ok(finished, 'Scanner API flow scan did not finish.');
      return finished;
    };

    const successScan = await runScan('Scanner API flow success');
    assert.equal(successScan.status, 'completed');
    const successLogs = successScan.logs.map((entry: any) => entry.message).join('\n');
    assert.match(successLogs, /Deploying a temporary local scanner service to 1 Windows host using Scanner API flow profile/);
    assert.match(successLogs, /Windows inventory returned for 1 of 1 host \(1 local scanner, 0 direct WMI\)/);
    assert.equal(successLogs.includes('Local scanner 127.0.0.1 failed:'), false);

    const inventory = await call('GET', '/api/assets?search=127.0.0.1&pageSize=50');
    assert.equal(inventory.status, 200);
    const asset = inventory.json.items.find((item: any) => item.ip === '127.0.0.1');
    assert.ok(asset);
    assert.equal(asset.hostname, 'localhost');
    assert.equal(asset.type, 'workstation');
    assert.equal(asset.manufacturer, 'Dell');
    assert.equal(asset.model, 'OptiPlex 7010');
    assert.equal(asset.serial, 'API-SCAN-1234');
    assert.equal(asset.os, 'Windows 11 Pro');
    assert.equal(asset.osVersion, '10.0.22631.4169');
    assert.equal(asset.loggedOnUser, 'CORP\\api-scanner');
    assert.deepEqual(asset.installedApps, [
      { name: '7-Zip 23.01 (x64)', version: '23.01', publisher: 'Igor Pavlov', installDate: '20260115' },
      { name: 'Microsoft Edge', version: '131.0.2903.86', publisher: 'Microsoft Corporation', installDate: null },
    ]);
    assert.equal(asset.cpuModel, 'Intel Core i7-12700');
    assert.equal(asset.cpuCores, 12);
    assert.equal(asset.memoryGb, 32);
    assert.deepEqual(asset.memoryModules, [
      { slot: 'DIMM_A1', capacityGb: 16, inUse: true },
      { slot: 'DIMM_A2', capacityGb: 16, inUse: true },
      { slot: 'Slot 3', capacityGb: null, inUse: false },
      { slot: 'Slot 4', capacityGb: null, inUse: false },
    ]);
    assert.deepEqual(asset.shares, [
      { name: 'ADMIN$', path: 'C:\\Windows', description: 'Remote Admin', type: 'Disk drive' },
      { name: 'Data', path: 'D:\\Data', description: 'Team files', type: 'Disk drive' },
      { name: 'HP-LaserJet', path: null, description: 'Printer queue', type: 'Print queue' },
    ]);
    assert.deepEqual(asset.printers, [
      { name: 'Front Desk', kind: 'local', port: 'USB001', driver: 'HP LaserJet Pro', shared: true, shareName: 'FrontDesk', default: true, status: 'Idle' },
      { name: 'Office MFP', kind: 'network', port: '\\\\print01\\Office', driver: 'Ricoh IM C300', shared: false, shareName: null, default: false, status: 'Idle' },
    ]);
    assert.equal(asset.diskGb, 512);
    assert.equal(asset.mac, 'AA:BB:CC:DD:EE:FF');
    assert.deepEqual(asset.ipConfigurations, [
      { ip: '10.20.0.10', subnet: '255.255.255.0', gateway: null, mac: 'AA:BB:CC:DD:EE:01', interface: 'Wi-Fi' },
      { ip: '192.168.50.10', subnet: '255.255.255.0', gateway: '192.168.50.1', mac: 'AA:BB:CC:DD:EE:FF', interface: 'Ethernet' },
    ]);
    assert.ok(asset.tags.includes('local-scanner'));
    assert.ok(asset.tags.includes('wmi-verified'));
    assert.ok(asset.sources.includes('wmi'));
    assert.deepEqual(asset.pendingRestart, {
      pending: true,
      level: 'required',
      reasons: ['Windows Update needs a restart'],
      requiredReasons: ['Windows Update needs a restart'],
      optionalReasons: [],
      collectedAt: '2026-12-19T10:00:00.000Z',
    });

    const appSearch = await call('GET', '/api/assets?search=Microsoft%20Edge&pageSize=50');
    assert.equal(appSearch.status, 200);
    assert.equal(appSearch.json.total, 1);
    assert.equal(appSearch.json.items[0].id, asset.id);
    const appSearchCase = await call('GET', '/api/assets?search=7-zip&pageSize=50');
    assert.equal(appSearchCase.status, 200);
    assert.equal(appSearchCase.json.items[0].id, asset.id);
    const missingAppSearch = await call('GET', '/api/assets?search=Notepad%2B%2B&pageSize=50');
    assert.equal(missingAppSearch.status, 200);
    assert.equal(missingAppSearch.json.total, 0);
    const ipSearch = await call('GET', '/api/assets?search=10.20.0.10&pageSize=50');
    assert.equal(ipSearch.status, 200);
    assert.equal(ipSearch.json.total, 1);
    assert.equal(ipSearch.json.items[0].id, asset.id);
    const appCsv = await call('GET', '/api/export/assets.csv?search=Microsoft%20Edge');
    assert.equal(appCsv.status, 200);
    const appCsvRows = parseCsv(appCsv.text.replace(/^\uFEFF/, ''));
    assert.equal(appCsvRows.length, 2);
    assert.equal(appCsvRows[1][0], asset.id);

    const csvExport = await call('GET', '/api/export/assets.csv');
    assert.equal(csvExport.status, 200);
    const csvRows = parseCsv(csvExport.text.replace(/^\uFEFF/, ''));
    const installedAppsColumn = csvRows[0].indexOf('Installed apps');
    assert.ok(installedAppsColumn >= 0);
    const csvAssetRow = csvRows.find((row) => row[0] === asset.id);
    assert.ok(csvAssetRow);
    assert.match(csvAssetRow[installedAppsColumn], /7-Zip 23\.01 \(x64\) 23\.01/);
    assert.match(csvAssetRow[installedAppsColumn], /Microsoft Edge 131\.0\.2903\.86/);

    const successEvents = readEvents();
    const bootstrap = successEvents.find((event) => event.type === 'bootstrap');
    assert.ok(bootstrap);
    assert.match(bootstrap.token, /^[0-9a-f]{36}$/);
    assert.equal(bootstrap.target, '127.0.0.1');
    assert.equal(bootstrap.base, scannerServer.url);
    assert.equal(bootstrap.serviceName, `SightlineScanner_${bootstrap.token.slice(0, 12)}`);
    assert.equal(bootstrap.workDir, `C:\\ProgramData\\Sightline\\Scanner\\${bootstrap.token}`);
    const download = successEvents.find((event) => event.type === 'download' && event.token === bootstrap.token);
    assert.ok(download);
    assert.equal(download.scannerStatus, 200);
    assert.equal(download.serviceStatus, 200);
    assert.equal(download.scannerHasToken, true);
    assert.equal(download.serviceHasClass, true);
    const callback = successEvents.find((event) => event.type === 'callback' && event.token === bootstrap.token);
    assert.ok(callback);
    assert.equal(callback.status, 200);

    assert.equal((await call('GET', `/api/windows-scanner/${bootstrap.token}/scanner.ps1`)).status, 404);
    assert.equal((await call('GET', `/api/windows-scanner/${bootstrap.token}/service.cs`)).status, 404);
    const replay = await call('POST', `/api/windows-scanner/${bootstrap.token}/result`, { ok: true, data: {} });
    assert.equal(replay.status, 404);

    // Give the asset a stale DHCP address. Power and Run command must still use the hostname.
    const staleDb = new DatabaseSync(path.join(tempDir, 'sightline.db'));
    try {
      staleDb.prepare('UPDATE assets SET ip = ? WHERE id = ?').run('10.0.0.99', asset.id);
    } finally {
      staleDb.close();
    }

    const badAction = await call('POST', `/api/assets/${asset.id}/power`, { action: 'explode' });
    assert.equal(badAction.status, 400);
    assert.match(badAction.json.error, /Action must be logoff, shutdown or restart/);
    const badCredential = await call('POST', `/api/assets/${asset.id}/power`, { action: 'restart', credentialId: 'missing-profile' });
    assert.equal(badCredential.status, 400);
    assert.match(badCredential.json.error, /valid WMI credential profile/);

    const powerChecks = [
      { action: 'logoff', flags: 0, message: 'Log out request sent to localhost.', title: 'Log out request sent to localhost' },
      { action: 'shutdown', flags: 1, message: 'Shut down request sent to localhost.', title: 'Shut down request sent to localhost' },
      { action: 'restart', flags: 2, message: 'Restart request sent to localhost.', title: 'Restart request sent to localhost' },
    ];
    for (const [index, check] of powerChecks.entries()) {
      const result = await call('POST', `/api/assets/${asset.id}/power`, {
        action: check.action,
        ...(index === 0 ? { credentialId } : {}),
      });
      assert.equal(result.status, 200);
      assert.equal(result.json.ok, true);
      assert.equal(result.json.action, check.action);
      assert.equal(result.json.message, check.message);
    }
    const successfulPowerEvents = readEvents().filter((event) => event.type === 'power');
    assert.equal(successfulPowerEvents.length, 3);
    assert.deepEqual(successfulPowerEvents.map((event) => event.flags), [0, 1, 2]);
    assert.ok(successfulPowerEvents.every((event) => event.target === '127.0.0.1'));
    const poweredDetail = await call('GET', `/api/assets/${asset.id}`);
    for (const check of powerChecks) {
      const entry = poweredDetail.json.activity.find((item: any) => item.title === check.title);
      assert.ok(entry);
      assert.match(entry.detail, /WMI profile: Scanner API flow profile · 10\.0\.0\.99 · Requested by Scanner Admin$/);
    }

    const commandDetail = await call('GET', `/api/assets/${asset.id}`);
    assert.equal(commandDetail.status, 200);
    assert.equal(commandDetail.json.windowsCommandAvailable, true);
    const psCommand = await call('POST', `/api/assets/${asset.id}/windows-command`, { shell: 'powershell', command: 'Get-Date' });
    assert.equal(psCommand.status, 200);
    assert.equal(psCommand.json.ok, true);
    assert.equal(psCommand.json.shell, 'powershell');
    assert.equal(psCommand.json.exitCode, 0);
    assert.equal(psCommand.json.stdout, 'mock-powershell-output:Get-Date');
    assert.equal(psCommand.json.stderr, 'mock-stderr');
    assert.equal(psCommand.json.timedOut, false);
    assert.equal(psCommand.json.credentialName, 'Scanner API flow profile');
    assert.equal(psCommand.json.host, '127.0.0.1');
    assert.equal(psCommand.text.includes('scanner-secret'), false);
    const cmdCommand = await call('POST', `/api/assets/${asset.id}/windows-command`, { shell: 'cmd', command: 'whoami /all' });
    assert.equal(cmdCommand.status, 200);
    assert.equal(cmdCommand.json.shell, 'cmd');
    assert.equal(cmdCommand.json.stdout, 'mock-cmd-output:whoami /all');
    const secretCommand = 'Write-Output super-secret-token-123';
    const secretCommandRes = await call('POST', `/api/assets/${asset.id}/windows-command`, { shell: 'powershell', command: secretCommand });
    assert.equal(secretCommandRes.status, 200);
    assert.equal(secretCommandRes.json.stdout, `mock-powershell-output:${secretCommand}`);
    const badShell = await call('POST', `/api/assets/${asset.id}/windows-command`, { shell: 'bash', command: 'id' });
    assert.equal(badShell.status, 400);
    assert.match(badShell.json.error, /Shell must be powershell or cmd/);
    const emptyCommand = await call('POST', `/api/assets/${asset.id}/windows-command`, { shell: 'powershell', command: '   ' });
    assert.equal(emptyCommand.status, 400);
    assert.match(emptyCommand.json.error, /Enter a command to run/);
    const longCommand = await call('POST', `/api/assets/${asset.id}/windows-command`, { shell: 'powershell', command: 'x'.repeat(4001) });
    assert.equal(longCommand.status, 400);
    assert.match(longCommand.json.error, /Command is too long/);

    const commandEvents = readEvents();
    const commandBootstraps = commandEvents.filter((event) => event.type === 'command-bootstrap');
    assert.equal(commandBootstraps.length, 3);
    const firstCommandBootstrap = commandBootstraps[0];
    assert.equal(firstCommandBootstrap.target, '127.0.0.1');
    assert.equal(firstCommandBootstrap.base, scannerServer.url);
    assert.equal(firstCommandBootstrap.workDir, `C:\\ProgramData\\Sightline\\Command\\${firstCommandBootstrap.token}`);
    const commandDownload = commandEvents.find((event) => event.type === 'command-download' && event.token === firstCommandBootstrap.token);
    assert.ok(commandDownload);
    assert.equal(commandDownload.agentStatus, 200);
    assert.equal(commandDownload.agentHasToken, true);
    assert.equal(commandDownload.shell, 'powershell');
    assert.equal(commandDownload.command, 'Get-Date');
    const commandCallback = commandEvents.find((event) => event.type === 'command-callback' && event.token === firstCommandBootstrap.token);
    assert.ok(commandCallback);
    assert.equal(commandCallback.status, 200);
    assert.equal(commandCallback.ok, true);
    assert.equal((await call('GET', `/api/windows-command/${firstCommandBootstrap.token}/agent.ps1`)).status, 404);
    assert.equal((await call('POST', `/api/windows-command/${firstCommandBootstrap.token}/result`, { ok: true, exitCode: 0, timedOut: false })).status, 404);

    const commandActivityDetail = await call('GET', `/api/assets/${asset.id}`);
    const psActivity = commandActivityDetail.json.activity.find((item: any) => item.title === 'localhost command completed');
    assert.ok(psActivity);
    assert.match(psActivity.detail, /PowerShell · exit code 0 · 12 ms · discovery WMI profile: Scanner API flow profile · 10\.0\.0\.99 · Requested by Scanner Admin/);
    assert.equal(commandActivityDetail.text.includes('super-secret-token-123'), false);
    assert.equal(commandActivityDetail.text.includes('Get-Date'), false);

    const commandViewer = await call('POST', '/api/users', {
      username: 'windows-command-viewer@example.com', displayName: 'Command Viewer', roleId: 'role_viewer', password: 'Command-Viewer-Password-1!',
    });
    assert.equal(commandViewer.status, 201);
    const commandViewerLogin = await fetch(`${scannerServer.url}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'windows-command-viewer@example.com', password: 'Command-Viewer-Password-1!' }),
    });
    assert.equal(commandViewerLogin.status, 200);
    const commandViewerCookie = sessionCookieFrom(commandViewerLogin.headers);
    assert.ok(commandViewerCookie);
    const deniedCommand = await fetch(`${scannerServer.url}/api/assets/${asset.id}/windows-command`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: commandViewerCookie },
      body: JSON.stringify({ shell: 'powershell', command: 'whoami' }),
    });
    assert.equal(deniedCommand.status, 403);
    assert.equal((await call('DELETE', `/api/users/${commandViewer.json.user.id}`)).status, 200);

    // An unresolvable hostname falls back to the saved IP for power and Run command.
    const fallbackDb = new DatabaseSync(path.join(tempDir, 'sightline.db'));
    try {
      fallbackDb.prepare('UPDATE assets SET hostname = ?, ip = ? WHERE id = ?').run('offline-pc.invalid', '127.0.0.1', asset.id);
    } finally {
      fallbackDb.close();
    }
    const fallbackPower = await call('POST', `/api/assets/${asset.id}/power`, { action: 'logoff' });
    assert.equal(fallbackPower.status, 200);
    assert.equal(fallbackPower.json.message, 'Log out request sent to offline-pc.invalid.');
    const fallbackPowerEvent = readEvents().filter((event) => event.type === 'power').at(-1);
    assert.equal(fallbackPowerEvent?.target, '127.0.0.1');
    const fallbackCommand = await call('POST', `/api/assets/${asset.id}/windows-command`, { shell: 'powershell', command: 'Get-Date' });
    assert.equal(fallbackCommand.status, 200);
    assert.equal(fallbackCommand.json.host, '127.0.0.1');
    const fallbackCommandBootstrap = readEvents().filter((event) => event.type === 'command-bootstrap').at(-1);
    assert.equal(fallbackCommandBootstrap?.target, '127.0.0.1');

    // Restore the scanned hostname and IP so the failed power and timeout checks match this asset.
    const restoreDb = new DatabaseSync(path.join(tempDir, 'sightline.db'));
    try {
      restoreDb.prepare('UPDATE assets SET hostname = ?, ip = ? WHERE id = ?').run('localhost', '127.0.0.1', asset.id);
    } finally {
      restoreDb.close();
    }

    fs.writeFileSync(stateFile, 'power-fail');
    const failedPower = await call('POST', `/api/assets/${asset.id}/power`, { action: 'restart' });
    assert.equal(failedPower.status, 502);
    assert.match(failedPower.json.error, /Windows could not restart \(Win32Shutdown returned 3\)/);
    const failedDetail = await call('GET', `/api/assets/${asset.id}`);
    const failedEntry = failedDetail.json.activity.find((item: any) => item.title === 'Restart request failed for localhost');
    assert.ok(failedEntry);
    assert.match(failedEntry.detail, /Win32Shutdown returned 3.* · Requested by Scanner Admin$/);

    fs.writeFileSync(stateFile, 'timeout');
    const timeoutScan = await runScan('Scanner API flow timeout');
    assert.equal(timeoutScan.status, 'completed');
    const timeoutLogs = timeoutScan.logs.map((entry: any) => entry.message).join('\n');
    assert.match(timeoutLogs, /Local scanner 127\.0\.0\.1 failed: The local scanner did not return data within \d+ seconds\.+ Trying direct WMI\./);
    assert.match(timeoutLogs, /Windows inventory returned for 1 of 1 host \(0 local scanner, 1 direct WMI\)/);
    const timeoutAsset = await call('GET', `/api/assets/${asset.id}`);
    assert.equal(timeoutAsset.status, 200);
    assert.equal(timeoutAsset.json.asset.pendingRestart.pending, true);
    assert.equal(timeoutAsset.json.asset.pendingRestart.level, 'optional');
    assert.deepEqual(timeoutAsset.json.asset.pendingRestart.reasons, ['File changes are waiting for a restart']);
    assert.deepEqual(timeoutAsset.json.asset.pendingRestart.requiredReasons, []);
    assert.deepEqual(timeoutAsset.json.asset.pendingRestart.optionalReasons, ['File changes are waiting for a restart']);

    const timeoutEvents = readEvents();
    const bootstraps = timeoutEvents.filter((event) => event.type === 'bootstrap');
    assert.equal(bootstraps.length, 2);
    const timeoutBootstrap = bootstraps[1];
    assert.notEqual(timeoutBootstrap.token, bootstrap.token);
    assert.equal(timeoutEvents.some((event) => event.type === 'download' && event.token === timeoutBootstrap.token), false);
    const cleanup = timeoutEvents.find((event) => event.type === 'cleanup' && event.serviceName === timeoutBootstrap.serviceName);
    assert.ok(cleanup);
    assert.equal(cleanup.workDir, timeoutBootstrap.workDir);
    assert.equal(cleanup.hasStop, true);
    assert.equal(cleanup.hasDelete, true);
    assert.equal(cleanup.hasRemove, true);
    assert.equal((await call('GET', `/api/windows-scanner/${timeoutBootstrap.token}/scanner.ps1`)).status, 404);
  } finally {
    await scannerServer.stop();
    await fingerprintServer.stop();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Windows power action scripts use Win32Shutdown flags and sanitize the remote host', async () => {
  const { windowsPowerActionScript, WINDOWS_POWER_ACTION_FLAGS } = await import('../server/collectors/wmi');
  assert.deepEqual(WINDOWS_POWER_ACTION_FLAGS, { logoff: 0, shutdown: 1, restart: 2 });
  const local = windowsPowerActionScript('restart');
  assert.match(local, /Get-CimInstance -ClassName Win32_OperatingSystem/);
  assert.ok(local.includes('Invoke-CimMethod -InputObject $os -MethodName Win32Shutdown -Arguments @{ Flags = 2 }'));
  const remote = windowsPowerActionScript('logoff', "10.0.0.9'; Remove-Item C:\\temp");
  assert.ok(remote.includes("New-CimSession -ComputerName '10.0.0.9Remove-ItemC:temp'"));
  assert.ok(remote.includes('Win32Shutdown -Arguments @{ Flags = 0 }'));
  assert.throws(() => windowsPowerActionScript('explode' as any), /Unknown Windows power action/);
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
    cpuModel: 'Scan CPU', cpuCores: 8, memoryGb: 16, diskGb: 512,
    memoryModules: [{ slot: 'DIMM_A1', capacityGb: 8, inUse: true }],
    openPorts: [{ port: 22, protocol: 'tcp', service: 'ssh' }], tags: ['scan-tag'],
  };
  const adminPatch = {
    hostname: 'admin-win-41', manufacturer: 'AdminMaker', model: 'AdminModel', serial: 'ADMIN-SERIAL',
    os: 'Windows 10 Pro', osVersion: '22H2', loggedOnUser: 'CORP\\adminuser', firmware: '9.9.9',
    cpuModel: 'Admin CPU', cpuCores: 16, memoryGb: 32, diskGb: 1024,
    memoryModules: [{ slot: 'DIMM_A1', capacityGb: 16, inUse: true }, { slot: 'Slot 2', capacityGb: null, inUse: false }],
    openPorts: [{ port: 443, protocol: 'tcp', service: 'https' }], tags: ['admin-tag'],
  };
  const laterScan = {
    ...scanInput, hostname: 'scan-win-41-new', manufacturer: 'LaterScanMaker', model: 'LaterScanModel',
    serial: 'LATER-SERIAL', os: 'Windows 12 Pro', osVersion: '24H2', loggedOnUser: 'CORP\\lateruser', firmware: '2.0.0',
    cpuModel: 'Later CPU', cpuCores: 4, memoryGb: 8, diskGb: 256,
    memoryModules: [{ slot: 'DIMM_A1', capacityGb: 4, inUse: true }, { slot: 'Slot 2', capacityGb: null, inUse: false }],
    openPorts: [{ port: 80, protocol: 'tcp', service: 'http' }], tags: ['later-scan-tag'],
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

test('a device with multiple IP addresses stays one asset and keeps all IP configurations', async () => {
  const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
  const script = `
import { initSchema, upsertDiscoveredAsset, updateAssetDetails, getAssetByIpOrExternal, db } from ${JSON.stringify(dbUrl)};
initSchema();
const first = upsertDiscoveredAsset({
  hostname: 'multi-ip-host', ip: '10.250.77.10', type: 'workstation', mac: 'AA:BB:CC:00:00:10',
  ipConfigurations: [
    { ip: '10.250.77.10', subnet: '255.255.255.0', gateway: '10.250.77.1', mac: 'AA:BB:CC:00:00:10', interface: 'Ethernet' },
    { ip: '192.168.77.10', subnet: '255.255.255.0', gateway: null, mac: 'AA:BB:CC:00:00:11', interface: 'Wi-Fi' },
  ],
  sources: ['wmi'],
}, 'wmi', 'scan-ip-1');
if (!first.created) throw new Error('First scan should create the asset.');
const second = upsertDiscoveredAsset({
  hostname: '10.250.77.11', ip: '10.250.77.11', type: 'unknown',
  ipConfigurations: [
    { ip: '10.250.77.10', subnet: '255.255.255.0', interface: 'Ethernet' },
    { ip: '10.250.77.11', subnet: '255.255.255.0', interface: 'USB Ethernet' },
  ],
  sources: ['network'],
}, 'network', 'scan-ip-2');
if (second.created) throw new Error('Second scan created a duplicate asset.');
if (second.asset.id !== first.asset.id) throw new Error('Second scan did not match the existing asset.');
if (second.asset.ip !== '10.250.77.10') throw new Error('Primary IP changed to ' + second.asset.ip);
if (second.asset.hostname !== 'multi-ip-host') throw new Error('Hostname changed to ' + second.asset.hostname);
const ips = second.asset.ipConfigurations.map((config) => config.ip);
if (JSON.stringify(ips) !== JSON.stringify(['10.250.77.10', '10.250.77.11', '192.168.77.10'])) {
  throw new Error('Unexpected IP configurations: ' + JSON.stringify(ips));
}
const wifi = second.asset.ipConfigurations.find((config) => config.ip === '192.168.77.10');
if (!wifi || wifi.gateway !== null || wifi.interface !== 'Wi-Fi') throw new Error('Existing adapter details changed.');
const third = upsertDiscoveredAsset({
  hostname: 'multi-ip-host', ip: '192.168.77.10', type: 'workstation',
  ipConfigurations: [{ ip: '192.168.77.10', subnet: '255.255.255.0', gateway: '192.168.77.1', interface: 'Wi-Fi' }],
  sources: ['wmi'],
}, 'wmi', 'scan-ip-3');
if (third.created || third.asset.id !== first.asset.id) throw new Error('Third scan did not match by additional IP.');
const mergedWifi = third.asset.ipConfigurations.find((config) => config.ip === '192.168.77.10');
if (!mergedWifi || mergedWifi.gateway !== '192.168.77.1') throw new Error('Adapter details did not merge.');
const lookup = getAssetByIpOrExternal('192.168.77.10', null);
if (!lookup || lookup.id !== first.asset.id) throw new Error('Lookup by additional IP failed.');
const count = db.prepare('SELECT COUNT(*) AS n FROM assets').get().n;
if (count !== 1) throw new Error('Expected one asset, found ' + count);
const edited = updateAssetDetails(first.asset.id, { notes: 'keep the IPs' });
if (!edited || edited.ipConfigurations.length !== 3) throw new Error('Detail edit lost IP configurations.');
console.log('MULTI_IP_ONE_ASSET');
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
    assert.match(output, /MULTI_IP_ONE_ASSET/);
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

test('built-in role edits persist after the schema initializes again', async () => {
  const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
  const authUrl = pathToFileURL(path.join(ROOT, 'server', 'auth.ts')).href;
  const script = `
import { initSchema } from ${JSON.stringify(dbUrl)};
import { updateRole, listRoles } from ${JSON.stringify(authUrl)};
initSchema();
const edited = updateRole('role_viewer', { name: 'Auditor', description: 'Read-only auditor', permissions: ['inventory.view', 'discovery.view'] });
if (edited.name !== 'Auditor') throw new Error('Built-in role was not updated.');
initSchema();
const role = listRoles().find((item) => item.id === 'role_viewer');
if (!role || role.name !== 'Auditor' || role.description !== 'Read-only auditor') throw new Error('Built-in role edit was overwritten on init.');
if (JSON.stringify(role.permissions) !== JSON.stringify(['inventory.view', 'discovery.view'])) throw new Error('Built-in role permissions were overwritten on init.');
console.log('BUILTIN_ROLE_EDIT_PERSISTED');
`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-role-check-'));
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
    assert.match(output, /BUILTIN_ROLE_EDIT_PERSISTED/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('browser notifications describe website down and recovery alerts for a background tab', () => {
  const down = websiteAlertNotification({ id: 'wal_1', kind: 'down', name: 'Shop', url: 'https://shop.example/', detail: 'HTTP 503' });
  assert.deepEqual(down, {
    title: 'Website down: Shop',
    body: 'https://shop.example/ · HTTP 503',
    tag: 'sightline-website-wal_1',
  });
  const recovered = websiteAlertNotification({ id: 'wal_2', kind: 'recovered', name: 'Shop', url: 'https://shop.example/', detail: 'HTTP 200 · 42 ms' });
  assert.equal(recovered?.title, 'Website recovered: Shop');
  assert.equal(recovered?.body, 'https://shop.example/ · HTTP 200 · 42 ms');
  assert.equal(shouldShowDesktopNotification(true, 'granted', 'hidden'), true);
  assert.equal(shouldShowDesktopNotification(true, 'granted', 'visible'), false);
  assert.equal(shouldShowDesktopNotification(false, 'granted', 'hidden'), false);
  assert.equal(shouldShowDesktopNotification(true, 'default', 'hidden'), false);
  assert.equal(shouldShowDesktopNotification(true, 'denied', 'hidden'), false);
});

test('browser notifications describe expiring and expired HTTPS certificates for a background tab', () => {
  const now = Date.parse('2026-12-19T00:00:00Z');
  const expiring = websiteCertificateNotification({ id: 'web_cert', name: 'Shop', url: 'https://shop.example/', expiresAt: '2026-12-26T00:00:00Z' }, now);
  assert.equal(expiring.title, 'SSL certificate expires soon: Shop');
  assert.match(expiring.body, /^https:\/\/shop\.example\/ · /);
  assert.match(expiring.body, /7 days left/);
  assert.equal(expiring.tag, 'sightline-certificate-web_cert-2026-12-26T00:00:00Z-expiring');
  const expired = websiteCertificateNotification({ id: 'web_cert', name: 'Shop', url: 'https://shop.example/', expiresAt: '2026-12-18T00:00:00Z' }, now);
  assert.equal(expired.title, 'SSL certificate expired: Shop');
  assert.match(expired.body, /^https:\/\/shop\.example\/ · /);
  assert.match(expired.body, /expired 1 day ago/);
  assert.equal(expired.tag, 'sightline-certificate-web_cert-2026-12-18T00:00:00Z-expired');
});

test('manual website checks suppress only their own duplicate alert toast', () => {
  resetWebsiteAlertNotices();
  try {
    beginManualWebsiteCheck('web_manual');
    assert.equal(shouldSuppressWebsiteAlertToast({ id: 'wal_manual', monitorId: 'web_manual' }), true);
    assert.equal(shouldSuppressWebsiteAlertToast({ id: 'wal_other', monitorId: 'web_other' }), false);
    endManualWebsiteCheck('web_manual', 'wal_manual');
    assert.equal(shouldSuppressWebsiteAlertToast({ id: 'wal_manual', monitorId: 'web_manual' }), false);
    beginManualWebsiteCheck('web_manual');
    endManualWebsiteCheck('web_manual', 'wal_later');
    assert.equal(shouldSuppressWebsiteAlertToast({ id: 'wal_later', monitorId: 'web_manual' }), true);
    assert.equal(shouldSuppressWebsiteAlertToast({ id: 'wal_later', monitorId: 'web_manual' }), false);
  } finally {
    resetWebsiteAlertNotices();
  }
});

test('website monitors validate URLs, record HTTP status and keep per-URL frequency', async () => {
  assert.equal(normalizeWebsiteUrl('example.com'), 'https://example.com/');
  assert.throws(() => normalizeWebsiteUrl('ftp://example.com'), /Only http/);
  assert.throws(() => normalizeWebsiteUrl('   '), /Enter a website URL/);

  let statusCode = 200;
  const target = http.createServer((_req, res) => {
    res.writeHead(statusCode, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
  await new Promise<void>((resolve) => { target.listen(0, '127.0.0.1', () => resolve()); });
  const address = target.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  try {
    const invalidUrl = await api('POST', '/api/monitors', { name: 'Bad URL', url: 'ftp://example.com', frequencyMinutes: 5 });
    assert.equal(invalidUrl.status, 400);
    assert.match(invalidUrl.json.error, /Only http/);
    const invalidFreq = await api('POST', '/api/monitors', { name: 'Bad frequency', url: `http://127.0.0.1:${port}/`, frequencyMinutes: 0 });
    assert.equal(invalidFreq.status, 400);
    assert.match(invalidFreq.json.error, /Check frequency/);

    const created = await api('POST', '/api/monitors', {
      name: 'Local test site', url: `http://127.0.0.1:${port}`, frequencyMinutes: 5, enabled: false,
    });
    assert.equal(created.status, 201);
    const monitor = created.json.monitor;
    assert.equal(monitor.url, `http://127.0.0.1:${port}/`);
    assert.equal(monitor.frequencyMinutes, 5);
    assert.equal(monitor.enabled, false);
    assert.equal(monitor.status, 'pending');

    const up = await api('POST', `/api/monitors/${monitor.id}/check`, {});
    assert.equal(up.status, 200);
    assert.equal(up.json.alert, null);
    assert.equal(up.json.monitor.status, 'up');
    assert.equal(up.json.monitor.lastHttpStatus, 200);
    assert.equal(up.json.monitor.checks24h, 1);
    assert.equal(up.json.monitor.uptime24h, 100);
    assert.equal(up.json.monitor.recentChecks.length, 1);
    assert.equal(up.json.monitor.recentChecks[0].up, true);
    assert.ok(up.json.monitor.lastResponseMs >= 0);
    assert.equal(up.json.monitor.lastCertExpiresAt, null);
    assert.equal(up.json.monitor.recentChecks[0].certExpiresAt, null);

    statusCode = 503;
    const firstAlerts = await api('GET', '/api/monitors/alerts');
    assert.equal(firstAlerts.status, 200);
    assert.equal(firstAlerts.json.alerts.some((alert: any) => alert.monitorId === monitor.id), false);
    assert.equal(firstAlerts.json.down.some((item: any) => item.id === monitor.id), false);

    const down = await api('POST', `/api/monitors/${monitor.id}/check`, {});
    assert.equal(down.status, 200);
    assert.equal(down.json.alert.kind, 'down');
    assert.equal(down.json.monitor.status, 'down');
    assert.equal(down.json.monitor.lastHttpStatus, 503);
    assert.match(down.json.monitor.lastError, /HTTP 503/);
    assert.equal(down.json.monitor.checks24h, 2);
    assert.equal(down.json.monitor.uptime24h, 50);
    assert.equal(down.json.monitor.recentChecks.length, 2);

    const downAlerts = await api('GET', '/api/monitors/alerts');
    assert.equal(downAlerts.status, 200);
    const downAlert = downAlerts.json.alerts.find((alert: any) => alert.id === down.json.alert.id);
    assert.equal(downAlert.kind, 'down');
    assert.equal(downAlert.name, 'Local test site');
    assert.match(downAlert.detail, /HTTP 503/);
    // A paused monitor still records alerts, but it is not an active failure.
    assert.equal(downAlerts.json.down.some((item: any) => item.id === monitor.id), false);

    statusCode = 200;
    const recovered = await api('POST', `/api/monitors/${monitor.id}/check`, {});
    assert.equal(recovered.status, 200);
    assert.equal(recovered.json.alert.kind, 'recovered');
    assert.equal(recovered.json.monitor.status, 'up');
    const recoveredAlerts = await api('GET', '/api/monitors/alerts');
    const recoveryAlert = recoveredAlerts.json.alerts.find((alert: any) => alert.monitorId === monitor.id && alert.kind === 'recovered');
    assert.ok(recoveryAlert);
    assert.match(recoveryAlert.detail, /HTTP 200/);
    assert.equal(recoveredAlerts.json.down.some((item: any) => item.id === monitor.id), false);

    const updated = await api('PATCH', `/api/monitors/${monitor.id}`, { name: 'Paused local site', frequencyMinutes: 15, enabled: true });
    assert.equal(updated.status, 200);
    assert.equal(updated.json.monitor.name, 'Paused local site');
    assert.equal(updated.json.monitor.frequencyMinutes, 15);
    assert.equal(updated.json.monitor.enabled, true);

    statusCode = 503;
    const downEnabled = await api('POST', `/api/monitors/${monitor.id}/check`, {});
    assert.equal(downEnabled.status, 200);
    assert.equal(downEnabled.json.monitor.status, 'down');
    const enabledAlerts = await api('GET', '/api/monitors/alerts');
    assert.equal(enabledAlerts.json.down.some((item: any) => item.id === monitor.id && /HTTP 503/.test(item.error ?? '')), true);

    statusCode = 200;
    const recoveredAgain = await api('POST', `/api/monitors/${monitor.id}/check`, {});
    assert.equal(recoveredAgain.status, 200);
    assert.equal(recoveredAgain.json.monitor.status, 'up');
    const clearedAlerts = await api('GET', '/api/monitors/alerts');
    assert.equal(clearedAlerts.json.down.some((item: any) => item.id === monitor.id), false);

    const list = await api('GET', '/api/monitors');
    assert.equal(list.status, 200);
    assert.equal(list.json.items.some((item: any) => item.id === monitor.id && item.frequencyMinutes === 15), true);

    const removed = await api('DELETE', `/api/monitors/${monitor.id}`);
    assert.equal(removed.status, 200);
    const missingCheck = await api('POST', `/api/monitors/${monitor.id}/check`, {});
    assert.equal(missingCheck.status, 404);
    const afterDeleteAlerts = await api('GET', '/api/monitors/alerts');
    assert.equal(afterDeleteAlerts.status, 200);
    assert.equal(afterDeleteAlerts.json.alerts.some((alert: any) => alert.monitorId === monitor.id), false);
  } finally {
    await new Promise<void>((resolve) => { target.close(() => resolve()); });
  }
});

test('first failed check of a new website monitor records a down alert', async () => {
  const target = http.createServer((_req, res) => {
    res.writeHead(503, { 'Content-Type': 'text/plain' });
    res.end('down');
  });
  await new Promise<void>((resolve) => { target.listen(0, '127.0.0.1', () => resolve()); });
  const address = target.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  try {
    const created = await api('POST', '/api/monitors', {
      name: 'First check failure', url: `http://127.0.0.1:${port}`, frequencyMinutes: 5, enabled: false,
    });
    assert.equal(created.status, 201);
    const monitor = created.json.monitor;
    assert.equal(monitor.status, 'pending');
    try {
      const failed = await api('POST', `/api/monitors/${monitor.id}/check`, {});
      assert.equal(failed.status, 200);
      assert.equal(failed.json.alert.kind, 'down');
      assert.equal(failed.json.monitor.status, 'down');
      assert.match(failed.json.monitor.lastError, /HTTP 503/);

      const alerts = await api('GET', '/api/monitors/alerts');
      assert.equal(alerts.status, 200);
      const downAlert = alerts.json.alerts.find((alert: any) => alert.id === failed.json.alert.id);
      assert.ok(downAlert);
      assert.equal(downAlert.kind, 'down');
      assert.equal(downAlert.name, 'First check failure');
      assert.match(downAlert.detail, /HTTP 503/);
      assert.equal(alerts.json.alerts.some((alert: any) => alert.monitorId === monitor.id && alert.kind === 'recovered'), false);
    } finally {
      await api('DELETE', `/api/monitors/${monitor.id}`);
    }
  } finally {
    await new Promise<void>((resolve) => { target.close(() => resolve()); });
  }
});

test('website alerts list active HTTPS certificate warnings from enabled monitors', async () => {
  const now = Date.now();
  const checkedAt = new Date(now).toISOString();
  const farExpiry = new Date(now + 45 * 86400000).toISOString();
  const soonExpiry = new Date(now + 12 * 86400000).toISOString();
  const expiredExpiry = new Date(now - 2 * 86400000).toISOString();
  const createdIds: string[] = [];
  const configureMonitor = (id: string, url: string, expiresAt: string, enabled: boolean) => {
    const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      db.prepare(`
        UPDATE website_monitors
        SET url = ?, enabled = ?, next_check_at = ?, last_cert_expires_at = ?, last_checked_at = ?, last_up = 1
        WHERE id = ?
      `).run(url, enabled ? 1 : 0, '2099-01-01T00:00:00.000Z', expiresAt, checkedAt, id);
    } finally {
      db.close();
    }
  };
  try {
    const cases = [
      { name: 'Expired HTTPS', url: 'https://expired.example.com/', expiresAt: expiredExpiry, enabled: true },
      { name: 'Expiring HTTPS', url: 'https://expiring.example.com/', expiresAt: soonExpiry, enabled: true },
      { name: 'Healthy HTTPS', url: 'https://healthy.example.com/', expiresAt: farExpiry, enabled: true },
      { name: 'HTTP near expiry', url: 'http://plain.example.com/', expiresAt: soonExpiry, enabled: true },
      { name: 'Paused HTTPS', url: 'https://paused.example.com/', expiresAt: soonExpiry, enabled: false },
    ];
    for (const item of cases) {
      const created = await api('POST', '/api/monitors', { name: item.name, url: item.url, frequencyMinutes: 60, enabled: false });
      assert.equal(created.status, 201);
      createdIds.push(created.json.monitor.id);
      configureMonitor(created.json.monitor.id, item.url, item.expiresAt, item.enabled);
    }

    const alerts = await api('GET', '/api/monitors/alerts');
    assert.equal(alerts.status, 200);
    assert.ok(Array.isArray(alerts.json.certificates));
    assert.deepEqual(alerts.json.certificates.map((cert: any) => cert.name), ['Expired HTTPS', 'Expiring HTTPS']);
    const [expired, expiring] = alerts.json.certificates;
    assert.equal(expired.expiresAt, expiredExpiry);
    assert.equal(expired.url, 'https://expired.example.com/');
    assert.equal(expired.lastCheckedAt, checkedAt);
    assert.equal(expiring.expiresAt, soonExpiry);
    assert.equal(certificateStatus(expired.expiresAt, now).pill, 'Expired');
    assert.equal(certificateStatus(expiring.expiresAt, now).pill, 'Expires soon');
    assert.equal(alerts.json.down.some((item: any) => item.name.endsWith('HTTPS')), false);
  } finally {
    for (const id of createdIds) await api('DELETE', `/api/monitors/${id}`);
  }
});

test('certificate warning recovery adds a website alert when the warning clears', async () => {
  const now = Date.now();
  const soonExpiry = new Date(now + 5 * 86400000).toISOString();
  const createdIds: string[] = [];
  const configureMonitor = (id: string, url: string, expiresAt: string, enabled: boolean) => {
    const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      db.prepare(`
        UPDATE website_monitors
        SET url = ?, enabled = ?, next_check_at = ?, last_cert_expires_at = ?, last_checked_at = ?, last_up = 1
        WHERE id = ?
      `).run(url, enabled ? 1 : 0, '2099-01-01T00:00:00.000Z', expiresAt, new Date().toISOString(), id);
    } finally {
      db.close();
    }
  };
  try {
    const paused = await api('POST', '/api/monitors', { name: 'Pause clears certificate', url: 'https://pause-cert.example.com/', frequencyMinutes: 60, enabled: false });
    assert.equal(paused.status, 201);
    const pausedId = paused.json.monitor.id;
    createdIds.push(pausedId);
    configureMonitor(pausedId, 'https://pause-cert.example.com/', soonExpiry, true);
    let alerts = await api('GET', '/api/monitors/alerts');
    assert.equal(alerts.json.certificates.some((cert: any) => cert.id === pausedId), true);
    assert.equal(alerts.json.alerts.some((alert: any) => alert.monitorId === pausedId), false);

    const renamed = await api('PATCH', `/api/monitors/${pausedId}`, { name: 'Paused certificate site' });
    assert.equal(renamed.status, 200);
    alerts = await api('GET', '/api/monitors/alerts');
    assert.equal(alerts.json.certificates.some((cert: any) => cert.id === pausedId), true);
    assert.equal(alerts.json.alerts.some((alert: any) => alert.monitorId === pausedId), false);

    const pausedPatch = await api('PATCH', `/api/monitors/${pausedId}`, { enabled: false });
    assert.equal(pausedPatch.status, 200);
    alerts = await api('GET', '/api/monitors/alerts');
    assert.equal(alerts.json.certificates.some((cert: any) => cert.id === pausedId), false);
    const pausedAlerts = alerts.json.alerts.filter((alert: any) => alert.monitorId === pausedId);
    assert.equal(pausedAlerts.length, 1);
    assert.equal(pausedAlerts[0].kind, 'recovered');
    assert.equal(pausedAlerts[0].name, 'Paused certificate site');
    assert.match(pausedAlerts[0].detail, /SSL certificate warning cleared/);
    assert.match(pausedAlerts[0].detail, /monitor paused/i);

    const secondPause = await api('PATCH', `/api/monitors/${pausedId}`, { enabled: false });
    assert.equal(secondPause.status, 200);
    alerts = await api('GET', '/api/monitors/alerts');
    assert.equal(alerts.json.alerts.filter((alert: any) => alert.monitorId === pausedId).length, 1);

    const httpSwitch = await api('POST', '/api/monitors', { name: 'Switch clears certificate', url: 'https://switch-cert.example.com/', frequencyMinutes: 60, enabled: false });
    assert.equal(httpSwitch.status, 201);
    const switchId = httpSwitch.json.monitor.id;
    createdIds.push(switchId);
    configureMonitor(switchId, 'https://switch-cert.example.com/', soonExpiry, true);
    alerts = await api('GET', '/api/monitors/alerts');
    assert.equal(alerts.json.certificates.some((cert: any) => cert.id === switchId), true);
    const switchPatch = await api('PATCH', `/api/monitors/${switchId}`, { url: 'http://plain-switch.example.com/' });
    assert.equal(switchPatch.status, 200);
    alerts = await api('GET', '/api/monitors/alerts');
    assert.equal(alerts.json.certificates.some((cert: any) => cert.id === switchId), false);
    const switchAlerts = alerts.json.alerts.filter((alert: any) => alert.monitorId === switchId && alert.kind === 'recovered');
    assert.equal(switchAlerts.length, 1);
    assert.match(switchAlerts[0].detail, /SSL certificate warning cleared/);
    assert.match(switchAlerts[0].detail, /URL no longer uses HTTPS/i);
  } finally {
    for (const id of createdIds) await api('DELETE', `/api/monitors/${id}`);
  }
});

test('website checks read HTTPS certificate expiry, store it and warn near expiry', async () => {
  const now = Date.parse('2026-12-19T00:00:00Z');
  assert.equal(certificateStatus('2027-03-01T00:00:00Z', now).tone, 'ok');
  assert.equal(certificateStatus('2027-01-10T00:00:00Z', now).tone, 'warn');
  assert.equal(certificateStatus('2026-12-25T00:00:00Z', now).tone, 'danger');
  assert.equal(certificateStatus('2026-12-18T00:00:00Z', now).tone, 'danger');
  assert.equal(certificateStatus(null, now).tone, 'unknown');
  assert.match(certificateStatus('2026-12-20T00:00:00Z', now).detail, /1 day left/);

  const testCert = `-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUQV8jn7TPU+suyLydSXGSJz4V1akwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxOTA5MzAyNloXDTM2MTIx
NjA5MzAyNlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAgxQC6f6C+JBo6DuJLF4DSJUxiB2getWJNtk0MMdgy4J4
dusWnqylGimFuomgitn7a4mI1Cy9+nMKLAUiDY4664yK6sE+anGSQi5BfWxJgZFH
baK51XP36QNTMUORR6OlHLAzPby2THihOV261Eo4vO+Qn5HH3UOipPDUFzueXNvf
FidA0qNFaz4+TuNDtjbif8qtpQjJel/aR07mgxhJssyEe+BArTLnU26L5h4xHpK9
n2ogNNx0miMF2Ppq8RlFDKD6WSLZaIZOAvP1TT8fsDLfzKjZYeLFqx2x+m7uxvnX
Imq7MdMgVP+eCF7Bkm+jorEaN2+u87UlGn8sw5c07wIDAQABo28wbTAdBgNVHQ4E
FgQUujnkRMxyPLW0hiS+8u9grQK8qS0wHwYDVR0jBBgwFoAUujnkRMxyPLW0hiS+
8u9grQK8qS0wDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBADnFrhNfaaAIboBwt10r/MQ/IYAmZ8Ut
SzQZ2bNfjRw/21MxEwTl4gtFviQbMzNl20/xBSm0hoSTZ2yX3NK9ZnkkBgbWzEGP
uJ5ibxq0JSOmqbAbVR+rh958Okr5PkCIHy4aRgRoXnvjJk5UElYOWlNw97MlRuJH
RA591s/j3SYu+74Cb0ZNzorMKmhjmPdRKiw+M6OnXTM4LAid8BkdlYtDCqJT5ZkO
7seuLpqZ9iXH7ZqFh0y965YvNSpvDgH1UnTbCQDDUxMqjB3616REX2Xc9xMKKEoh
MZjB23DQSBzZLIbFpxIBHTURqGv5iomcoPpZYv6SxEBJc95e3Us+7vM=
-----END CERTIFICATE-----`;
  const testKey = `-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCDFALp/oL4kGjo
O4ksXgNIlTGIHaB61Yk22TQwx2DLgnh26xaerKUaKYW6iaCK2ftriYjULL36cwos
BSINjjrrjIrqwT5qcZJCLkF9bEmBkUdtornVc/fpA1MxQ5FHo6UcsDM9vLZMeKE5
XbrUSji875CfkcfdQ6Kk8NQXO55c298WJ0DSo0VrPj5O40O2NuJ/yq2lCMl6X9pH
TuaDGEmyzIR74ECtMudTbovmHjEekr2faiA03HSaIwXY+mrxGUUMoPpZItlohk4C
8/VNPx+wMt/MqNlh4sWrHbH6bu7G+dciarsx0yBU/54IXsGSb6OisRo3b67ztSUa
fyzDlzTvAgMBAAECggEAHcwExZCX0U1yq6gtDKrqcCuKMPkbLBEyugcyOAx60oh8
Pfw/Dh8NAR+DSN5UYnwfDVkcg68QGMjh/RPFo/M7LaSrR6ZaO/RJXUYKmSpuo0eV
RzUAradJKe0Zkk9bzT9EH3tmiphFkKizbckC2ZNtxnVnGP8YwhHH/VrJu+ZPn6gA
i8uJhrseEdKt+HrzcQN+Y+kZuFjsM0bt7NBoQXCksnHCbszLdhq028actlCkM+4P
f8MoWSxQEJHvejR5+vsdSfqVqyHZNlaoyoD6ZqQ3heiywrogmaZzeHYo6fiXHyDP
fX5Ma/p8CZWseQpzY/4wX0hDK1EMhvBhW+Cn0ucsQQKBgQC3W4zX2L2zJ7x9wJ2W
JayS9ok6+DqdlV8fBi2FJkejw0ZEeAeLoZ/9ULEzFvwL47XWWRs540fbBVvKgHxX
VFAIzbzVBbuK0A7FLRk5FJ3/WAkKwBfLdtABw/23lV7fTNVnjAbOJ2VvaL23syLV
Xk3kJqMz2ck119hVvCPSm9tqXwKBgQC3AjAxeANALde99VK0VeTgyA2PYYfQD/oC
XTymPJkBb7ShZs1uKjn0p/xDuefZnNa6J13Y8bgu0m7FMH10bwZV1I/Qr0ZgopKz
DW4NF+bASVAj1ASBOTSzW0q1AWgoo3yuBvIsKw/EB55Yl05WAxjozYcR/BznkI6w
S938gzxfcQKBgC1NMT8jDbt11dw7+rNeG4Uz5DPtoI3OmfHQVO7QxmJvnKzN+w9E
n4K2rREyXJOTbxnGajOjM92pNUSS+iWZbyy9qCn5gJyLSxrsSY8QyPiNh65gR4C9
mibVhZoWDZqeIRu0PPoyQZ2FA1qfp7uP0S7NXQUyicQD0C9ejHs8hrmBAoGAU7+N
nGXGXw1biFOG2H3iMrd59R51z1IwX/qY8Z4TiuO6ro3j/sEWKo7hU4D0x9INNb0k
Jk5fshWcmWKaVrkkFg0jDyXWuAxNw+Cmdxl0AJTMNskkkppCMr3ZT0Hoj4hZWy5U
jr/aBCRUY0hCkfvy3z6GzEUqWRH/KlBdstu/uhECgYBz1Rn6b+Q7JChwlrBeQ7Mn
TMWcIuetrjIoRPPO/Jt4MxeAGwC22aU36520CpjcRo0F+i5POg7PAoux1kw3pdJH
jTLIZgq35j6w/OmdcpMdr+zFQ+ggOE5lwtzPEhj48IMvry7sxGNKNsuEPZ5z4bEw
Fm4ivfmHDxkn+Zzy5k/Gbg==
-----END PRIVATE KEY-----`;

  const secure = tls.createServer({ key: testKey, cert: testCert }, (socket) => {
    socket.on('error', () => undefined);
    socket.once('data', () => {
      socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
    });
  });
  await new Promise<void>((resolve) => { secure.listen(0, '127.0.0.1', () => resolve()); });
  const address = secure.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  const previousTls = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  try {
    const certExpiry = await getCertificateExpiry(`https://127.0.0.1:${port}/`, 3000);
    assert.ok(certExpiry);
    assert.ok(Date.parse(certExpiry) > Date.now());
    const check = await checkWebsiteUrl(`https://127.0.0.1:${port}/`, 5000);
    assert.equal(check.up, true);
    assert.equal(check.certExpiresAt, certExpiry);
    assert.equal(await getCertificateExpiry('http://127.0.0.1:1/', 1000), null);

    const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
    const uptimeUrl = pathToFileURL(path.join(ROOT, 'server', 'uptime.ts')).href;
    const script = `
import { initSchema, createWebsiteMonitor, recordWebsiteCheck, listWebsiteMonitors, listWebsiteAlerts, listWebsiteCertificateWarnings } from ${JSON.stringify(dbUrl)};
import { runWebsiteCheck } from ${JSON.stringify(uptimeUrl)};
initSchema();
const monitor = createWebsiteMonitor({ name: 'Secure site', url: 'https://example.com/', frequencyMinutes: 5 });
recordWebsiteCheck(monitor.id, { up: true, httpStatus: 200, responseMs: 12, error: null, certExpiresAt: ${JSON.stringify(certExpiry)} });
const stored = listWebsiteMonitors().find((item) => item.id === monitor.id);
if (!stored || stored.lastCertExpiresAt !== ${JSON.stringify(certExpiry)}) throw new Error('Certificate expiry was not stored.');
if (stored.recentChecks[0].certExpiresAt !== ${JSON.stringify(certExpiry)}) throw new Error('Check certificate expiry was not stored.');
recordWebsiteCheck(monitor.id, { up: false, httpStatus: null, responseMs: 10, error: 'Connection failed', certExpiresAt: null });
const failed = listWebsiteMonitors().find((item) => item.id === monitor.id);
if (!failed || failed.lastCertExpiresAt !== ${JSON.stringify(certExpiry)}) throw new Error('Last certificate expiry was cleared after a failed check.');
const renewing = createWebsiteMonitor({ name: 'Renewing site', url: ${JSON.stringify(`https://127.0.0.1:${port}/`)}, frequencyMinutes: 5, enabled: true });
const nearExpiry = new Date(Date.now() + 2 * 86400000).toISOString();
recordWebsiteCheck(renewing.id, { up: true, httpStatus: 200, responseMs: 10, error: null, certExpiresAt: nearExpiry });
if (!listWebsiteCertificateWarnings().some((item) => item.id === renewing.id)) throw new Error('Near-expiry certificate warning was not active.');
if (listWebsiteAlerts().some((alert) => alert.monitorId === renewing.id)) throw new Error('Unexpected alert before certificate renewal.');
const renewed = await runWebsiteCheck(renewing.id);
if (!renewed || !renewed.alert || renewed.alert.kind !== 'recovered' || !/SSL certificate warning cleared/.test(renewed.alert.detail) || !/renewed/.test(renewed.alert.detail)) throw new Error('Certificate renewal did not record a recovery alert.');
if (listWebsiteCertificateWarnings().some((item) => item.id === renewing.id)) throw new Error('Certificate warning did not clear after renewal.');
if (listWebsiteAlerts().filter((alert) => alert.monitorId === renewing.id).length !== 1) throw new Error('Expected one certificate recovery alert.');
await runWebsiteCheck(renewing.id);
if (listWebsiteAlerts().filter((alert) => alert.monitorId === renewing.id).length !== 1) throw new Error('Certificate recovery alert repeated on a healthy check.');
console.log('CERT_EXPIRY_STORED');
`;
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-cert-check-'));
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
      assert.match(output, /CERT_EXPIRY_STORED/);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  } finally {
    if (previousTls === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = previousTls;
    await new Promise<void>((resolve) => { secure.close(() => resolve()); });
  }
});

test('network tools resolve hosts and check TCP ports', async () => {
  const target = http.createServer((_req, res) => { res.end('ok'); });
  await new Promise<void>((resolve) => { target.listen(0, '127.0.0.1', () => resolve()); });
  const address = target.address();
  const openPort = typeof address === 'object' && address ? address.port : 0;
  const closedPort = await freePort();
  try {
    const dns = await api('POST', '/api/tools/dns', { host: 'localhost' });
    assert.equal(dns.status, 200);
    assert.equal(dns.json.ok, true);
    assert.ok(dns.json.addresses.some((item: any) => item.address === '127.0.0.1' || item.address === '::1'));
    assert.ok(dns.json.durationMs >= 0);

    const reverse = await api('POST', '/api/tools/dns', { host: '127.0.0.1' });
    assert.equal(reverse.status, 200);
    assert.equal(reverse.json.ok, true);
    assert.ok(reverse.json.addresses.some((item: any) => item.address === '127.0.0.1'));

    const open = await api('POST', '/api/tools/port', { host: '127.0.0.1', port: openPort });
    assert.equal(open.status, 200);
    assert.equal(open.json.ok, true);
    assert.equal(open.json.open, true);
    assert.equal(open.json.port, openPort);

    const closed = await api('POST', '/api/tools/port', { host: '127.0.0.1', port: closedPort });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.open, false);
    assert.match(closed.json.error, /refused|timed out|not reachable/i);

    assert.equal((await api('POST', '/api/tools/dns', { host: 'bad host!' })).status, 400);
    assert.equal((await api('POST', '/api/tools/port', { host: '127.0.0.1', port: 70000 })).status, 400);
    assert.equal((await api('POST', '/api/tools/port', { host: '', port: 80 })).status, 400);
  } finally {
    await new Promise<void>((resolve) => { target.close(() => resolve()); });
  }
});

test('network tools parse WHOIS records and hop location replies', () => {
  const domain = parseRdapRecord({
    objectClassName: 'domain',
    ldhName: 'EXAMPLE.COM',
    status: ['client delete prohibited', 'client transfer prohibited'],
    nameservers: [{ ldhName: 'A.IANA-SERVERS.NET' }, { ldhName: 'B.IANA-SERVERS.NET' }],
    events: [
      { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
      { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' },
      { eventAction: 'last changed', eventDate: '2026-08-14T07:01:34Z' },
    ],
    entities: [
      {
        roles: ['registrar'],
        vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'RESERVED-Internet Assigned Numbers Authority']]],
      },
    ],
  }, 'domain');
  assert.ok(domain);
  assert.equal(domain.name, 'EXAMPLE.COM');
  assert.equal(domain.registrar, 'RESERVED-Internet Assigned Numbers Authority');
  assert.equal(domain.createdAt, '1995-08-14T04:00:00Z');
  assert.equal(domain.expiresAt, '2027-08-13T04:00:00Z');
  assert.equal(domain.updatedAt, '2026-08-14T07:01:34Z');
  assert.deepEqual(domain.statuses, ['client delete prohibited', 'client transfer prohibited']);
  assert.deepEqual(domain.nameservers, ['a.iana-servers.net', 'b.iana-servers.net']);

  const ip = parseRdapRecord({
    handle: 'NET-8-8-8-0-1',
    name: 'LVL3',
    startAddress: '8.8.8.0',
    endAddress: '8.8.8.255',
    country: 'US',
    status: ['active'],
    events: [{ eventAction: 'last changed', eventDate: '2023-12-28T00:00:00Z' }],
    entities: [],
  }, 'ip');
  assert.ok(ip);
  assert.equal(ip.name, 'LVL3');
  assert.equal(ip.network, '8.8.8.0 – 8.8.8.255');
  assert.equal(ip.country, 'US');
  assert.equal(ip.registrar, null);
  assert.deepEqual(ip.statuses, ['active']);
  assert.equal(parseRdapRecord(null, 'domain'), null);
  assert.equal(parseRdapRecord({}, 'domain'), null);

  const geo = parseGeoResponse({
    success: true,
    ip: '8.8.8.8',
    country: 'United States',
    country_code: 'US',
    region: 'Iowa',
    city: 'Kane',
    latitude: 41.2615195,
    longitude: -95.8304271,
    connection: { isp: 'Google LLC', org: 'Google Public DNS' },
  });
  assert.deepEqual(geo, {
    latitude: 41.2615195,
    longitude: -95.8304271,
    city: 'Kane',
    region: 'Iowa',
    country: 'United States',
    countryCode: 'US',
    isp: 'Google LLC',
    org: 'Google Public DNS',
  });
  assert.equal(parseGeoResponse({ success: false, message: 'reserved range' }), null);
  assert.equal(parseGeoResponse({ success: true, latitude: 200, longitude: 0 }), null);
});

test('IP location lookups cache ipwho.is results for the cache time', async () => {
  const originalFetch = globalThis.fetch;
  const previousTtl = process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS;
  let calls = 0;
  clearGeoCache();
  process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS = '150';
  globalThis.fetch = (async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url.startsWith('https://ipwho.is/')) {
      calls += 1;
      await new Promise((resolve) => setTimeout(resolve, 10));
      return new Response(JSON.stringify({
        success: true,
        ip: '8.8.8.8',
        country: 'United States',
        country_code: 'US',
        region: 'California',
        city: 'San Jose',
        latitude: 37.3393939,
        longitude: -121.8949553,
        connection: { isp: 'Google LLC', org: 'Google LLC' },
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return originalFetch(input, init);
  }) as typeof fetch;
  const expected = {
    latitude: 37.3393939,
    longitude: -121.8949553,
    city: 'San Jose',
    region: 'California',
    country: 'United States',
    countryCode: 'US',
    isp: 'Google LLC',
    org: 'Google LLC',
  };
  try {
    const [first, second] = await Promise.all([lookupIpGeo('8.8.8.8'), lookupIpGeo('8.8.8.8')]);
    assert.deepEqual(first, expected);
    assert.deepEqual(second, expected);
    assert.equal(calls, 1);
    assert.deepEqual(await lookupIpGeo('8.8.8.8'), expected);
    assert.equal(calls, 1);
    assert.equal(await lookupIpGeo('10.0.0.1'), null);
    assert.equal(calls, 1);
    await new Promise((resolve) => setTimeout(resolve, 180));
    assert.deepEqual(await lookupIpGeo('8.8.8.8'), expected);
    assert.equal(calls, 2);
  } finally {
    globalThis.fetch = originalFetch;
    if (previousTtl === undefined) delete process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS;
    else process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS = previousTtl;
    clearGeoCache();
  }
});

test('IP location lookups cache failed ipwho.is replies for a short time', async () => {
  const originalFetch = globalThis.fetch;
  const previousSuccessTtl = process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS;
  const previousFailureTtl = process.env.SIGHTLINE_IPWHO_FAILURE_CACHE_TTL_MS;
  const calls: Record<string, number> = {};
  const expected = {
    latitude: 37.3393939,
    longitude: -121.8949553,
    city: 'San Jose',
    region: 'California',
    country: 'United States',
    countryCode: 'US',
    isp: 'Google LLC',
    org: 'Google LLC',
  };
  const scenarios: Record<string, () => Promise<Response>> = {
    '1.1.1.1': async () => { throw new Error('network down'); },
    '4.4.4.4': async () => new Response('Too Many Requests', { status: 429 }),
    '8.8.4.4': async () => new Response('not json', { status: 200 }),
    '9.9.9.9': async () => new Response(JSON.stringify({ success: false, message: 'reserved range' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
  };
  clearGeoCache();
  process.env.SIGHTLINE_IPWHO_FAILURE_CACHE_TTL_MS = '150';
  globalThis.fetch = (async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url.startsWith('https://ipwho.is/')) {
      const ip = new URL(url).pathname.slice(1);
      calls[ip] = (calls[ip] ?? 0) + 1;
      return scenarios[ip]();
    }
    return originalFetch(input, init);
  }) as typeof fetch;
  try {
    for (const ip of Object.keys(scenarios)) {
      assert.equal(await lookupIpGeo(ip), null, ip);
      assert.equal(await lookupIpGeo(ip), null, ip);
      assert.equal(calls[ip], 1, `failed lookup was not cached for ${ip}`);
    }

    await new Promise((resolve) => setTimeout(resolve, 180));
    scenarios['4.4.4.4'] = async () => new Response(JSON.stringify({
      success: true,
      ip: '4.4.4.4',
      country: 'United States',
      country_code: 'US',
      region: 'California',
      city: 'San Jose',
      latitude: 37.3393939,
      longitude: -121.8949553,
      connection: { isp: 'Google LLC', org: 'Google LLC' },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    assert.deepEqual(await lookupIpGeo('4.4.4.4'), expected);
    assert.equal(calls['4.4.4.4'], 2);
    assert.equal(await lookupIpGeo('1.1.1.1'), null);
    assert.equal(calls['1.1.1.1'], 2);
  } finally {
    globalThis.fetch = originalFetch;
    if (previousSuccessTtl === undefined) delete process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS;
    else process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS = previousSuccessTtl;
    if (previousFailureTtl === undefined) delete process.env.SIGHTLINE_IPWHO_FAILURE_CACHE_TTL_MS;
    else process.env.SIGHTLINE_IPWHO_FAILURE_CACHE_TTL_MS = previousFailureTtl;
    clearGeoCache();
  }
});

test('network tools URL status checker reports status, redirect and errors', async () => {
  const target = http.createServer((req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { Location: '/ok' });
      res.end();
      return;
    }
    if (req.url === '/missing') {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('missing');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
  await new Promise<void>((resolve) => { target.listen(0, '127.0.0.1', () => resolve()); });
  const address = target.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  try {
    const ok = await api('POST', '/api/tools/url', { url: `http://127.0.0.1:${port}/ok` });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.ok, true);
    assert.equal(ok.json.status, 200);
    assert.equal(ok.json.up, true);
    assert.equal(ok.json.finalUrl, `http://127.0.0.1:${port}/ok`);
    assert.ok(ok.json.responseMs >= 0);

    const redirect = await api('POST', '/api/tools/url', { url: `http://127.0.0.1:${port}/redirect` });
    assert.equal(redirect.status, 200);
    assert.equal(redirect.json.status, 200);
    assert.equal(redirect.json.up, true);
    assert.equal(redirect.json.finalUrl, `http://127.0.0.1:${port}/ok`);

    const missing = await api('POST', '/api/tools/url', { url: `http://127.0.0.1:${port}/missing` });
    assert.equal(missing.status, 200);
    assert.equal(missing.json.ok, true);
    assert.equal(missing.json.status, 404);
    assert.equal(missing.json.up, false);
    assert.match(missing.json.error, /HTTP 404/);

    assert.equal((await api('POST', '/api/tools/url', { url: 'ftp://example.com' })).status, 400);
    assert.equal((await api('POST', '/api/tools/url', { url: '' })).status, 400);
  } finally {
    await new Promise<void>((resolve) => { target.close(() => resolve()); });
  }
});

test('network tools parse ping and traceroute output and validate hosts', async () => {
  const winPing = [
    'Pinging 10.0.0.5 with 32 bytes of data:',
    'Reply from 10.0.0.5: bytes=32 time=1ms TTL=64',
    'Reply from 10.0.0.5: bytes=32 time=2ms TTL=64',
    'Reply from 10.0.0.5: bytes=32 time=3ms TTL=64',
    'Reply from 10.0.0.5: bytes=32 time=2ms TTL=64',
    '',
    'Ping statistics for 10.0.0.5:',
    '    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),',
    'Approximate round trip times in milli-seconds:',
    '    Minimum = 1ms, Maximum = 3ms, Average = 2ms',
  ].join('\r\n');
  assert.deepEqual(parsePingOutput(winPing), {
    sent: 4, received: 4, lossPercent: 0, minMs: 1, avgMs: 2, maxMs: 3,
  });

  const unixPing = [
    'PING localhost (127.0.0.1) 56(84) bytes of data.',
    '64 bytes from localhost (127.0.0.1): icmp_seq=1 ttl=64 time=0.028 ms',
    '--- localhost ping statistics ---',
    '2 packets transmitted, 1 received, 50% packet loss, time 1002ms',
    'rtt min/avg/max/mdev = 0.026/0.028/0.030/0.002 ms',
  ].join('\n');
  assert.deepEqual(parsePingOutput(unixPing), {
    sent: 2, received: 1, lossPercent: 50, minMs: 0.026, avgMs: 0.028, maxMs: 0.03,
  });

  const winTrace = [
    'Tracing route to 10.0.0.5 over a maximum of 15 hops',
    '',
    '  1    <1 ms    <1 ms    <1 ms  10.0.0.1',
    '  2     2 ms     1 ms     2 ms  10.0.0.5',
    '  3     *        *        *     Request timed out.',
    '',
    'Trace complete.',
  ].join('\r\n');
  const winHops = parseTracerouteOutput(winTrace);
  assert.equal(winHops.length, 3);
  assert.deepEqual(winHops[0], { hop: 1, host: '10.0.0.1', timesMs: [0.5, 0.5, 0.5] });
  assert.deepEqual(winHops[1], { hop: 2, host: '10.0.0.5', timesMs: [2, 1, 2] });
  assert.deepEqual(winHops[2], { hop: 3, host: null, timesMs: [null] });

  const unixTrace = [
    'traceroute to example.local (10.0.0.5), 15 hops max, 60 byte packets',
    ' 1  10.0.0.1  0.500 ms',
    ' 2  *',
    ' 3  10.0.0.5  1.25 ms',
  ].join('\n');
  const unixHops = parseTracerouteOutput(unixTrace);
  assert.equal(unixHops.length, 3);
  assert.deepEqual(unixHops[0], { hop: 1, host: '10.0.0.1', timesMs: [0.5] });
  assert.deepEqual(unixHops[1], { hop: 2, host: null, timesMs: [null] });
  assert.deepEqual(unixHops[2], { hop: 3, host: '10.0.0.5', timesMs: [1.25] });

  assert.equal((await api('POST', '/api/tools/ping', { host: 'bad host!' })).status, 400);
  assert.equal((await api('POST', '/api/tools/ping', { host: '' })).status, 400);
  assert.equal((await api('POST', '/api/tools/traceroute', { host: 'bad;host' })).status, 400);
  assert.equal((await api('POST', '/api/tools/traceroute', { host: '' })).status, 400);
  assert.equal((await api('POST', '/api/tools/whois', { query: 'bad host!' })).status, 400);
  assert.equal((await api('POST', '/api/tools/whois', { query: '' })).status, 400);
  assert.equal((await api('POST', '/api/tools/whois', { query: 'http://example.com' })).status, 400);

  const ping = await api('POST', '/api/tools/ping', { host: 'localhost' });
  assert.equal(ping.status, 200);
  assert.equal(ping.json.host, 'localhost');
  assert.equal(typeof ping.json.ok, 'boolean');
  assert.ok(ping.json.durationMs >= 0);
  assert.equal(typeof ping.json.raw, 'string');
  if (ping.json.ok) assert.ok(ping.json.received >= 1);
  else assert.ok(typeof ping.json.error === 'string' && ping.json.error.length > 0);

  const trace = await api('POST', '/api/tools/traceroute', { host: 'localhost' });
  assert.equal(trace.status, 200);
  assert.equal(trace.json.host, 'localhost');
  assert.equal(typeof trace.json.ok, 'boolean');
  assert.ok(Array.isArray(trace.json.hops));
  assert.equal(trace.json.hops.every((hop: any) => 'geo' in hop), true);
  assert.ok(trace.json.durationMs >= 0);
  if (!trace.json.ok) assert.ok(typeof trace.json.error === 'string' && trace.json.error.length > 0);
});

test('asset status check pings the asset IP and skips assets without an IP', async () => {
  const withIp = await api('POST', '/api/assets', { hostname: 'PING-CHECK-ONE', ip: '127.0.0.1', type: 'server', status: 'unknown' });
  assert.equal(withIp.status, 201);
  const id = withIp.json.asset.id;
  const noIp = await api('POST', '/api/assets', { hostname: 'PING-CHECK-NOIP', type: 'printer' });
  assert.equal(noIp.status, 201);
  const noIpId = noIp.json.asset.id;
  const viewerRes = await api('POST', '/api/users', {
    username: 'ping-status-viewer@example.com', displayName: 'Ping Status Viewer', roleId: 'role_viewer', password: 'Ping-Viewer-Password-1!',
  });
  assert.equal(viewerRes.status, 201);
  const viewerId = viewerRes.json.user.id;
  try {
    const viewerCookie = await loginCookie('ping-status-viewer@example.com', 'Ping-Viewer-Password-1!');
    assert.equal((await request('POST', `/api/assets/${id}/check-status`, {}, viewerCookie)).status, 403);
    const res = await api('POST', `/api/assets/${id}/check-status`, {});
    assert.equal(res.status, 200);
    assert.equal(res.json.asset.id, id);
    assert.ok(Array.isArray(res.json.manualFields));
    assert.ok(Array.isArray(res.json.pendingChanges));
    if (res.json.reachable === true) {
      assert.equal(res.json.checked, true);
      assert.equal(res.json.asset.status, 'online');
    } else if (res.json.reachable === false) {
      assert.equal(res.json.checked, true);
      assert.equal(res.json.asset.status, 'offline');
    } else {
      assert.equal(res.json.checked, false);
      assert.ok(typeof res.json.error === 'string' && res.json.error.length > 0);
      assert.equal(res.json.asset.status, 'unknown');
    }
    const skipped = await api('POST', `/api/assets/${noIpId}/check-status`, {});
    assert.equal(skipped.status, 200);
    assert.equal(skipped.json.checked, false);
    assert.equal(skipped.json.reason, 'no-ip');
    assert.equal((await api('POST', '/api/assets/ast_missing/check-status', {})).status, 404);
  } finally {
    await api('DELETE', `/api/assets/${id}`);
    await api('DELETE', `/api/assets/${noIpId}`);
    await api('DELETE', `/api/users/${viewerId}`);
  }
});

test('asset categories can be listed, renamed, added, assigned and deleted when unused', async () => {
  const initial = await api('GET', '/api/categories');
  assert.equal(initial.status, 200);
  const names = initial.json.items.map((category: any) => category.name);
  assert.ok(names.includes('Computers'));
  assert.ok(initial.json.items.every((category: any) => category.builtIn === true && typeof category.assetCount === 'number'));

  assert.equal((await api('POST', '/api/categories', { name: '  computers  ' })).status, 400);
  assert.equal((await api('DELETE', '/api/categories/computers')).status, 409);

  const created = await api('POST', '/api/categories', { name: 'Field devices' });
  assert.equal(created.status, 201);
  const categoryId = created.json.category.id;
  const asset = await api('POST', '/api/assets', { hostname: 'CATEGORY-CHECK-HOST', type: 'server', status: 'online' });
  assert.equal(asset.status, 201);
  const assetId = asset.json.asset.id;
  try {
    assert.equal(asset.json.asset.categoryId, 'computers');

    const renamed = await api('PATCH', `/api/categories/${categoryId}`, { name: 'Field gear' });
    assert.equal(renamed.status, 200);
    assert.equal(renamed.json.category.name, 'Field gear');

    const moved = await api('PATCH', `/api/assets/${assetId}`, { categoryId });
    assert.equal(moved.status, 200);
    assert.equal(moved.json.asset.categoryId, categoryId);

    const filtered = await api('GET', `/api/assets?category=${encodeURIComponent(categoryId)}&pageSize=100`);
    assert.equal(filtered.status, 200);
    assert.ok(filtered.json.items.length >= 1);
    assert.ok(filtered.json.items.every((item: any) => item.categoryId === categoryId));
    assert.ok(filtered.json.items.some((item: any) => item.id === assetId));

    assert.equal((await api('DELETE', `/api/categories/${categoryId}`)).status, 409);
    assert.equal((await api('PATCH', `/api/assets/${assetId}`, { categoryId: 'missing-category' })).status, 400);

    const restored = await api('PATCH', `/api/assets/${assetId}`, { categoryId: 'computers' });
    assert.equal(restored.status, 200);
    assert.equal(restored.json.asset.categoryId, 'computers');
    assert.equal((await api('DELETE', `/api/categories/${categoryId}`)).status, 200);
    assert.equal((await api('DELETE', `/api/categories/${categoryId}`)).status, 404);
  } finally {
    await api('DELETE', `/api/assets/${assetId}`);
    await api('DELETE', `/api/categories/${categoryId}`);
  }
});

test('WHOIS endpoint uses a local RDAP service for domain and IP lookups', async () => {
  rdapMockRequests.length = 0;

  const domain = await api('POST', '/api/tools/whois', { query: 'Example.Test.' });
  assert.equal(domain.status, 200);
  assert.equal(domain.json.ok, true);
  assert.equal(domain.json.type, 'domain');
  assert.equal(domain.json.query, 'example.test');
  assert.equal(domain.json.name, 'EXAMPLE.TEST');
  assert.equal(domain.json.registrar, 'Mock Registrar, Inc.');
  assert.equal(domain.json.createdAt, '2020-01-02T00:00:00Z');
  assert.equal(domain.json.updatedAt, '2024-02-03T04:05:06Z');
  assert.equal(domain.json.expiresAt, '2027-01-02T00:00:00Z');
  assert.deepEqual(domain.json.statuses, ['client transfer prohibited', 'active']);
  assert.deepEqual(domain.json.nameservers, ['ns1.example.test', 'ns2.example.test']);
  assert.ok(domain.json.durationMs >= 0);

  const ip = await api('POST', '/api/tools/whois', { query: '203.0.113.10' });
  assert.equal(ip.status, 200);
  assert.equal(ip.json.ok, true);
  assert.equal(ip.json.type, 'ip');
  assert.equal(ip.json.query, '203.0.113.10');
  assert.equal(ip.json.name, 'NET-203-0-113-0-24');
  assert.equal(ip.json.network, '203.0.113.0 – 203.0.113.255');
  assert.equal(ip.json.country, 'NL');
  assert.deepEqual(ip.json.statuses, ['active']);
  assert.equal(ip.json.registrar, null);

  const missing = await api('POST', '/api/tools/whois', { query: 'missing.test' });
  assert.equal(missing.status, 200);
  assert.equal(missing.json.ok, false);
  assert.match(missing.json.error, /No WHOIS record/);

  const busy = await api('POST', '/api/tools/whois', { query: 'busy.test' });
  assert.equal(busy.status, 200);
  assert.equal(busy.json.ok, false);
  assert.match(busy.json.error, /busy/);

  assert.deepEqual(
    rdapMockRequests.map((item) => item.url),
    ['/domain/example.test', '/ip/203.0.113.10', '/domain/missing.test', '/domain/busy.test'],
  );
  assert.equal(rdapMockRequests.every((item) => item.method === 'GET' && item.accept === 'application/rdap+json'), true);
});

test('shared contacts manager uses the Sightline session and stores contacts in its own database', async () => {
  const anon = await request('GET', '/api/shared-contacts/session', undefined, '');
  assert.equal(anon.status, 401);

  const session = await api('GET', '/api/shared-contacts/session');
  assert.equal(session.status, 200);
  assert.equal(session.json.authenticated, undefined);
  assert.equal(session.json.mustChangePassword, undefined);
  assert.equal(session.json.canEdit, true);
  assert.equal(typeof session.json.setup.google.configured, 'boolean');

  const html = fs.readFileSync(path.join(ROOT, 'public/shared-contacts/index.html'), 'utf8');
  assert.match(html, /\/shared-contacts\/app\.js/);
  assert.match(html, /\/shared-contacts\/styles\.css/);
  assert.doesNotMatch(html, /local-login-form|change-password-dialog|id="logout-btn"|id="auth-view"/);
  const css = fs.readFileSync(path.join(ROOT, 'public/shared-contacts/styles.css'), 'utf8');
  assert.doesNotMatch(css, /\.auth-shell|\.local-login-form|\.art-card/);

  const sharedDb = new DatabaseSync(path.join(dataDir, 'shared-contacts.sqlite'));
  try {
    const authTables = sharedDb.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('sessions', 'login_attempts', 'admin_account') ORDER BY name",
    ).all() as Array<{ name: string }>;
    assert.deepEqual(authTables, []);
  } finally {
    sharedDb.close();
  }

  const created = await api('POST', '/api/shared-contacts/contacts', {
    first_name: 'Ada', last_name: 'Lovelace', email: 'Ada@Example.com', department: 'Engineering',
  });
  assert.equal(created.status, 201);
  const contact = created.json.contact;
  assert.equal(contact.email, 'ada@example.com');
  assert.equal(contact.sync_state, 'pending_create');
  const id = contact.id;

  const list = await api('GET', '/api/shared-contacts/contacts');
  assert.equal(list.status, 200);
  assert.ok(list.json.contacts.some((item: any) => item.id === id));

  const updated = await api('PATCH', `/api/shared-contacts/contacts/${id}/status`, { active: false });
  assert.equal(updated.status, 200);
  assert.equal(updated.json.contact.active, false);
  assert.equal(updated.json.contact.sync_state, 'none');

  const exported = await fetch(`${baseUrl}/api/shared-contacts/csv/export`, { headers: { Cookie: sessionCookie } });
  assert.equal(exported.status, 200);
  const csv = await exported.text();
  assert.match(csv, /first_name,last_name,email,department,active/);
  assert.match(csv, /Ada,Lovelace,ada@example\.com,Engineering,false/);

  const imported = await fetch(`${baseUrl}/api/shared-contacts/csv/import`, {
    method: 'POST',
    headers: { Cookie: sessionCookie, 'Content-Type': 'text/csv; charset=utf-8' },
    body: 'first_name,last_name,email,department,active\nGrace,Hopper,grace@example.com,Operations,true\n',
  });
  assert.equal(imported.status, 200);
  const importedJson = await imported.json() as any;
  assert.equal(importedJson.summary.inserted, 1);

  const duplicate = await api('POST', '/api/shared-contacts/contacts', {
    first_name: 'Ada', last_name: 'Lovelace', email: 'ada@example.com', department: '',
  });
  assert.equal(duplicate.status, 409);

  const removedLocal = await api('DELETE', `/api/shared-contacts/contacts/${id}`);
  assert.equal(removedLocal.status, 200);
  const listAfter = await api('GET', '/api/shared-contacts/contacts');
  assert.equal(listAfter.json.contacts.some((item: any) => item.email === 'ada@example.com'), false);

  const localLogin = await api('POST', '/api/shared-contacts/auth/local/login', { username: 'admin', password: 'password' });
  assert.equal(localLogin.status, 404);
});

test('shared contacts read-only users can read contacts but cannot change them or Google settings', async () => {
  const viewerRole = await api('POST', '/api/roles', { name: 'Contacts viewer', permissions: ['inventory.view'] });
  assert.equal(viewerRole.status, 201);
  const viewer = await api('POST', '/api/users', {
    username: 'contacts-viewer@example.com', displayName: 'Contacts Viewer', roleId: viewerRole.json.role.id, password: 'Viewer-Password-1!',
  });
  assert.equal(viewer.status, 201);
  const viewerCookie = await loginCookie('contacts-viewer@example.com', 'Viewer-Password-1!');

  const viewerSession = await request('GET', '/api/shared-contacts/session', undefined, viewerCookie);
  assert.equal(viewerSession.status, 200);
  assert.equal(viewerSession.json.canEdit, false);

  const contacts = await request('GET', '/api/shared-contacts/contacts', undefined, viewerCookie);
  assert.equal(contacts.status, 200);
  assert.ok(Array.isArray(contacts.json.contacts));
  const exported = await fetch(`${baseUrl}/api/shared-contacts/csv/export`, { headers: { Cookie: viewerCookie } });
  assert.equal(exported.status, 200);
  assert.match(await exported.text(), /first_name,last_name,email,department,active/);
  assert.equal((await request('GET', '/api/shared-contacts/settings/google', undefined, viewerCookie)).status, 200);
  assert.equal((await request('GET', '/api/shared-contacts/schedule', undefined, viewerCookie)).status, 200);

  const writes: Array<[string, string, unknown?]> = [
    ['POST', '/api/shared-contacts/contacts', { first_name: 'Grace', last_name: 'Hopper', email: 'grace@example.com' }],
    ['PUT', '/api/shared-contacts/contacts/1', { first_name: 'Grace', last_name: 'Hopper', email: 'grace@example.com' }],
    ['PATCH', '/api/shared-contacts/contacts/1/status', { active: false }],
    ['DELETE', '/api/shared-contacts/contacts/1'],
    ['PUT', '/api/shared-contacts/settings/google', { domain: 'example.com', client_id: 'x', client_secret: 'y', refresh_token: 'z' }],
    ['POST', '/api/shared-contacts/oauth/refresh-token/start', { domain: 'example.com', client_id: 'x', client_secret: 'y' }],
    ['PUT', '/api/shared-contacts/schedule', { enabled: true }],
    ['POST', '/api/shared-contacts/import', {}],
    ['POST', '/api/shared-contacts/sync', {}],
  ];
  for (const [method, route, body] of writes) {
    const res = await request(method, route, body, viewerCookie);
    assert.equal(res.status, 403, `${method} ${route} must be forbidden for view-only users`);
    assert.match(res.json.error, /permission to edit inventory/);
  }
  const csvImport = await fetch(`${baseUrl}/api/shared-contacts/csv/import`, {
    method: 'POST',
    headers: { Cookie: viewerCookie, 'Content-Type': 'text/csv; charset=utf-8' },
    body: 'first_name,last_name,email,department,active\nGrace,Hopper,grace@example.com,Operations,true\n',
  });
  assert.equal(csvImport.status, 403);

  const listAfter = await request('GET', '/api/shared-contacts/contacts', undefined, viewerCookie);
  assert.ok(listAfter.json.contacts.some((item: any) => item.email === 'grace@example.com'));
  assert.equal(listAfter.json.contacts.some((item: any) => item.email === 'ada@example.com'), false);
});

test('shared contacts Google import and sync use a local mock with pagination and write access control', async () => {
  const viewerCookie = await loginCookie('contacts-viewer@example.com', 'Viewer-Password-1!');

  const initial = await api('GET', '/api/shared-contacts/contacts');
  for (const contact of initial.json.contacts) {
    if (contact.email === 'grace@example.com') {
      assert.equal((await api('DELETE', `/api/shared-contacts/contacts/${contact.id}`)).status, 200);
    }
  }

  const requestsBeforeViewer = googleMockRequests.length;
  const viewerImport = await request('POST', '/api/shared-contacts/import', {}, viewerCookie);
  assert.equal(viewerImport.status, 403);
  assert.match(viewerImport.json.error, /permission to edit inventory/);
  const viewerSync = await request('POST', '/api/shared-contacts/sync', {}, viewerCookie);
  assert.equal(viewerSync.status, 403);
  assert.match(viewerSync.json.error, /permission to edit inventory/);
  assert.equal(googleMockRequests.length, requestsBeforeViewer);

  const feedPath = '/m8/feeds/contacts/example.com/full';
  const firstImport = await api('POST', '/api/shared-contacts/import', {});
  assert.equal(firstImport.status, 200);
  assert.equal(firstImport.json.summary.total_from_google, 2);
  assert.equal(firstImport.json.summary.inserted, 2);
  assert.equal(firstImport.json.summary.updated, 0);
  assert.equal(firstImport.json.summary.has_more, true);
  const nextPageUrl = `${googleMockBase}${feedPath}?page=2`;
  assert.equal(firstImport.json.summary.next_page_url, nextPageUrl);

  const secondImport = await api('POST', '/api/shared-contacts/import', { page_url: nextPageUrl });
  assert.equal(secondImport.status, 200);
  assert.equal(secondImport.json.summary.total_from_google, 1);
  assert.equal(secondImport.json.summary.inserted, 1);
  assert.equal(secondImport.json.summary.updated, 0);
  assert.equal(secondImport.json.summary.has_more, false);
  assert.equal(secondImport.json.summary.next_page_url, null);

  const feedGets = googleMockRequests.filter((item) => {
    if (item.method !== 'GET') return false;
    const parsed = new URL(item.url, 'http://localhost');
    return parsed.pathname === feedPath;
  });
  assert.deepEqual(feedGets.map((item) => new URL(item.url, 'http://localhost').search), ['?max-results=100', '?page=2']);

  let list = await api('GET', '/api/shared-contacts/contacts');
  const importedByEmail = new Map<string, any>(list.json.contacts.map((contact: any) => [contact.email, contact]));
  for (const email of ['ivy.import@example.com', 'owen.import@example.com', 'maya.import@example.com']) {
    assert.equal(importedByEmail.get(email)?.sync_state, 'synced', `${email} must be linked after import`);
  }

  const ivy = importedByEmail.get('ivy.import@example.com');
  assert.ok(ivy);
  const editedIvy = await api('PUT', `/api/shared-contacts/contacts/${ivy.id}`, {
    first_name: 'Ivy Updated', last_name: 'Import', email: 'ivy.import@example.com', department: 'Finance', active: true,
  });
  assert.equal(editedIvy.status, 200);
  assert.equal(editedIvy.json.contact.sync_state, 'pending_update');

  const owen = importedByEmail.get('owen.import@example.com');
  assert.ok(owen);
  const deactivatedOwen = await api('PATCH', `/api/shared-contacts/contacts/${owen.id}/status`, { active: false });
  assert.equal(deactivatedOwen.status, 200);
  assert.equal(deactivatedOwen.json.contact.sync_state, 'pending_delete');

  for (let index = 1; index <= 12; index += 1) {
    const created = await api('POST', '/api/shared-contacts/contacts', {
      first_name: 'Sync', last_name: `User ${index}`, email: `sync.user.${index}@example.com`, department: 'Operations',
    });
    assert.equal(created.status, 201);
  }

  const firstSync = await api('POST', '/api/shared-contacts/sync', {});
  assert.equal(firstSync.status, 200);
  assert.equal(firstSync.json.summary.processed, 10);
  assert.equal(firstSync.json.summary.created, 8);
  assert.equal(firstSync.json.summary.updated, 1);
  assert.equal(firstSync.json.summary.deleted, 1);
  assert.equal(firstSync.json.summary.failed, 0);
  assert.equal(firstSync.json.summary.has_more, true);
  assert.equal(firstSync.json.summary.remaining, 4);
  assert.equal(typeof firstSync.json.summary.next_after_id, 'number');

  const secondSync = await api('POST', '/api/shared-contacts/sync', { after_id: firstSync.json.summary.next_after_id });
  assert.equal(secondSync.status, 200);
  assert.equal(secondSync.json.summary.processed, 4);
  assert.equal(secondSync.json.summary.created, 4);
  assert.equal(secondSync.json.summary.updated, 0);
  assert.equal(secondSync.json.summary.deleted, 0);
  assert.equal(secondSync.json.summary.failed, 0);
  assert.equal(secondSync.json.summary.has_more, false);
  assert.equal(secondSync.json.summary.remaining, 0);
  assert.equal(secondSync.json.summary.next_after_id, null);

  const googlePuts = googleMockRequests.filter((item) => item.method === 'PUT');
  assert.equal(googlePuts.length, 1);
  assert.match(googlePuts[0].url, /\/m8\/feeds\/contacts\/example.com\/full\/import-1\/1$/);
  assert.match(googlePuts[0].body, /Ivy Updated/);
  assert.match(googlePuts[0].body, /ivy\.import@example\.com/);
  const googleDeletes = googleMockRequests.filter((item) => item.method === 'DELETE');
  assert.equal(googleDeletes.length, 1);
  assert.match(googleDeletes[0].url, /\/m8\/feeds\/contacts\/example.com\/full\/import-2\/1$/);
  const googleCreates = googleMockRequests.filter((item) => {
    if (item.method !== 'POST') return false;
    return new URL(item.url, 'http://localhost').pathname === feedPath;
  });
  assert.equal(googleCreates.length, 12);

  list = await api('GET', '/api/shared-contacts/contacts');
  const finalByEmail = new Map<string, any>(list.json.contacts.map((contact: any) => [contact.email, contact]));
  assert.equal(finalByEmail.get('ivy.import@example.com')?.first_name, 'Ivy Updated');
  assert.equal(finalByEmail.get('ivy.import@example.com')?.sync_state, 'synced');
  assert.equal(finalByEmail.get('owen.import@example.com')?.active, false);
  assert.equal(finalByEmail.get('owen.import@example.com')?.sync_state, 'none');
  for (let index = 1; index <= 12; index += 1) {
    const contact = finalByEmail.get(`sync.user.${index}@example.com`);
    assert.equal(contact?.active, true);
    assert.equal(contact?.sync_state, 'synced', `sync.user.${index} must be linked after sync`);
    assert.equal(typeof contact?.google_synced_at, 'string');
  }
});

test('shared contacts Google settings validate input, persist overrides and keep secrets private', async () => {
  const initial = await api('GET', '/api/shared-contacts/settings/google');
  assert.equal(initial.status, 200);
  assert.equal(initial.json.settings.stored, false);
  assert.equal(initial.json.settings.domain, 'example.com');
  assert.equal(initial.json.settings.clientId, 'mock-client-id');
  assert.equal(initial.json.settings.hasClientSecret, true);
  assert.equal(initial.json.settings.hasRefreshToken, true);
  assert.equal(initial.json.settings.configured, true);
  assert.equal(initial.json.settings.method, 'oauth_refresh_token');
  assert.deepEqual(initial.json.settings.problems, []);
  assert.equal(initial.text.includes('mock-client-secret'), false);
  assert.equal(initial.text.includes('mock-refresh-token'), false);

  const nonObject = await api('PUT', '/api/shared-contacts/settings/google', []);
  assert.equal(nonObject.status, 400);
  assert.match(nonObject.json.error, /Send a JSON object/);

  const empty = await api('PUT', '/api/shared-contacts/settings/google', {});
  assert.equal(empty.status, 400);
  assert.equal(empty.json.error, 'Check the Google settings.');
  assert.ok(empty.json.fields.domain);
  assert.ok(empty.json.fields.client_id);
  assert.equal('client_secret' in empty.json.fields, false);
  assert.equal('refresh_token' in empty.json.fields, false);

  const badDomain = await api('PUT', '/api/shared-contacts/settings/google', {
    domain: 'not a domain', client_id: 'saved-client-id', client_secret: 'saved-client-secret', refresh_token: 'saved-refresh-token',
  });
  assert.equal(badDomain.status, 400);
  assert.match(badDomain.json.fields.domain, /domain name/);
  assert.equal((await api('GET', '/api/shared-contacts/settings/google')).json.settings.stored, false);

  const saved = await api('PUT', '/api/shared-contacts/settings/google', {
    domain: ' EXAMPLE.com ', client_id: ' saved-client-id ', client_secret: ' saved-client-secret ', refresh_token: ' saved-refresh-token ',
  });
  assert.equal(saved.status, 200);
  assert.equal(saved.json.settings.domain, 'example.com');
  assert.equal(saved.json.settings.clientId, 'saved-client-id');
  assert.equal(saved.json.settings.stored, true);
  assert.equal(saved.json.settings.configured, true);
  assert.equal(saved.json.settings.hasClientSecret, true);
  assert.equal(saved.json.settings.hasRefreshToken, true);
  assert.equal(saved.json.settings.method, 'oauth_refresh_token');
  for (const secret of ['saved-client-secret', 'saved-refresh-token']) {
    assert.equal(saved.text.includes(secret), false);
  }

  const rotated = await api('PUT', '/api/shared-contacts/settings/google', {
    domain: 'example.com', client_id: 'saved-client-id-2', client_secret: '', refresh_token: '',
  });
  assert.equal(rotated.status, 200);
  assert.equal(rotated.json.settings.clientId, 'saved-client-id-2');
  assert.equal(rotated.json.settings.hasClientSecret, true);
  assert.equal(rotated.json.settings.hasRefreshToken, true);
  assert.equal(rotated.text.includes('saved-client-secret'), false);
  assert.equal(rotated.text.includes('saved-refresh-token'), false);

  const tokenRequestsBefore = googleMockRequests.length;
  const importAfterSave = await api('POST', '/api/shared-contacts/import', {});
  assert.equal(importAfterSave.status, 200);
  assert.equal(importAfterSave.json.summary.total_from_google, 2);
  assert.equal(importAfterSave.json.summary.inserted, 0);
  assert.equal(importAfterSave.json.summary.has_more, true);
  assert.equal(importAfterSave.json.summary.unchanged + importAfterSave.json.summary.updated, 2);
  const tokenRequests = googleMockRequests.slice(tokenRequestsBefore).filter((item) => {
    const parsed = new URL(item.url, 'http://localhost');
    return item.method === 'POST' && parsed.pathname === '/token';
  });
  assert.equal(tokenRequests.length, 1);
  const tokenBody = new URLSearchParams(tokenRequests[0].body);
  assert.equal(tokenBody.get('client_id'), 'saved-client-id-2');
  assert.equal(tokenBody.get('client_secret'), 'saved-client-secret');
  assert.equal(tokenBody.get('refresh_token'), 'saved-refresh-token');
  assert.equal(tokenBody.get('grant_type'), 'refresh_token');

  const readBack = await api('GET', '/api/shared-contacts/settings/google');
  assert.equal(readBack.status, 200);
  assert.equal(readBack.json.settings.stored, true);
  assert.equal(readBack.json.settings.clientId, 'saved-client-id-2');
  assert.equal(readBack.text.includes('saved-client-secret'), false);
  assert.equal(readBack.text.includes('saved-refresh-token'), false);
});

test('shared contacts scheduled sync respects the switch, saved settings, cursor batches and lock', async () => {
  const sharedDb = openLocalDatabase(path.join(dataDir, 'shared-contacts.sqlite'));
  try {
    const env: Parameters<typeof sharedContactsWorker.scheduled>[0] = {
      DB: sharedDb,
      ASSETS: {
        async fetch() {
          return new Response('Not found.', { status: 404 });
        },
      },
      GOOGLE_DOMAIN: 'env-override.test',
      GOOGLE_CLIENT_ID: 'env-client-id',
      GOOGLE_CLIENT_SECRET: 'env-client-secret',
      GOOGLE_REFRESH_TOKEN: 'env-refresh-token',
      GOOGLE_API_BASE_URL: googleMockBase,
      GOOGLE_TOKEN_URL: `${googleMockBase}/token`,
    };
    const runScheduled = () => sharedContactsWorker.scheduled(env);
    const googleContactPosts = (fromIndex: number) => googleMockRequests.slice(fromIndex).filter((item) => {
      if (item.method !== 'POST') return false;
      return new URL(item.url, 'http://localhost').pathname === '/m8/feeds/contacts/example.com/full';
    });

    const initial = await api('GET', '/api/shared-contacts/schedule');
    assert.equal(initial.status, 200);
    assert.equal(initial.json.schedule.enabled, false);
    assert.equal(initial.json.schedule.last_run_at, null);
    assert.deepEqual(initial.json.schedule.runs, []);

    const disabledBefore = googleMockRequests.length;
    await runScheduled();
    assert.equal(googleMockRequests.length, disabledBefore);

    const invalidSchedule = await api('PUT', '/api/shared-contacts/schedule', { enabled: 'yes' });
    assert.equal(invalidSchedule.status, 400);
    assert.match(invalidSchedule.json.error, /enabled true\/false/);
    const enabled = await api('PUT', '/api/shared-contacts/schedule', { enabled: true });
    assert.equal(enabled.status, 200);
    assert.equal(enabled.json.schedule.enabled, true);

    for (let index = 1; index <= 12; index += 1) {
      const created = await api('POST', '/api/shared-contacts/contacts', {
        first_name: 'Scheduled', last_name: `User ${index}`, email: `scheduled.user.${index}@example.com`, department: 'Operations',
      });
      assert.equal(created.status, 201);
    }

    const firstRunStart = googleMockRequests.length;
    await runScheduled();
    let schedule = (await api('GET', '/api/shared-contacts/schedule')).json.schedule;
    assert.equal(schedule.last_status, 'success');
    assert.equal(schedule.last_message, '10 changes sent to Google (10 added). 2 contacts remain pending for the next run.');
    assert.equal(schedule.runs.length, 1);
    assert.equal(schedule.runs[0].status, 'success');
    assert.equal(schedule.runs[0].message, schedule.last_message);
    assert.equal(schedule.runs[0].run_at, schedule.last_run_at);
    assert.equal(googleContactPosts(firstRunStart).length, 10);
    const scheduledToken = googleMockRequests.slice(firstRunStart).find((item) => {
      return item.method === 'POST' && new URL(item.url, 'http://localhost').pathname === '/token';
    });
    assert.ok(scheduledToken);
    const scheduledTokenBody = new URLSearchParams(scheduledToken.body);
    assert.equal(scheduledTokenBody.get('client_id'), 'saved-client-id-2');
    assert.equal(scheduledTokenBody.get('client_secret'), 'saved-client-secret');
    assert.equal(scheduledTokenBody.get('refresh_token'), 'saved-refresh-token');

    const secondRunStart = googleMockRequests.length;
    await runScheduled();
    schedule = (await api('GET', '/api/shared-contacts/schedule')).json.schedule;
    assert.equal(schedule.last_status, 'success');
    assert.equal(schedule.last_message, '2 changes sent to Google (2 added).');
    assert.equal(schedule.runs.length, 2);
    assert.equal(schedule.last_run_at, schedule.runs[0].run_at);
    assert.equal(googleContactPosts(secondRunStart).length, 2);

    const thirdRunStart = googleMockRequests.length;
    await runScheduled();
    schedule = (await api('GET', '/api/shared-contacts/schedule')).json.schedule;
    assert.equal(schedule.last_status, 'success');
    assert.equal(schedule.last_message, 'No pending changes.');
    assert.equal(schedule.runs.length, 3);
    assert.equal(googleMockRequests.length, thirdRunStart);

    const contactsAfterBatches = (await api('GET', '/api/shared-contacts/contacts')).json.contacts;
    for (let index = 1; index <= 12; index += 1) {
      const contact = contactsAfterBatches.find((item: any) => item.email === `scheduled.user.${index}@example.com`);
      assert.equal(contact?.sync_state, 'synced', `scheduled.user.${index} must be synced after the scheduled batches`);
    }

    const disabled = await api('PUT', '/api/shared-contacts/schedule', { enabled: false });
    assert.equal(disabled.status, 200);
    const disabledContact = await api('POST', '/api/shared-contacts/contacts', {
      first_name: 'Scheduled', last_name: 'Disabled', email: 'scheduled.disabled@example.com', department: 'Operations',
    });
    assert.equal(disabledContact.status, 201);
    const offRunStart = googleMockRequests.length;
    await runScheduled();
    assert.equal(googleMockRequests.length, offRunStart);
    schedule = (await api('GET', '/api/shared-contacts/schedule')).json.schedule;
    assert.equal(schedule.enabled, false);
    assert.equal(schedule.runs.length, 3);

    await api('PUT', '/api/shared-contacts/schedule', { enabled: true });
    await sharedDb
      .prepare('UPDATE scheduled_sync SET running_until = ?, running_token = ? WHERE id = 1')
      .bind(Date.now() + 60_000, 'other-operation')
      .run();
    const busyRunStart = googleMockRequests.length;
    await runScheduled();
    assert.equal(googleMockRequests.length, busyRunStart);
    schedule = (await api('GET', '/api/shared-contacts/schedule')).json.schedule;
    assert.equal(schedule.runs.length, 3);
    await sharedDb.prepare('UPDATE scheduled_sync SET running_until = 0, running_token = ? WHERE id = 1').bind('').run();

    const resumedRunStart = googleMockRequests.length;
    await runScheduled();
    schedule = (await api('GET', '/api/shared-contacts/schedule')).json.schedule;
    assert.equal(schedule.last_status, 'success');
    assert.equal(schedule.last_message, '1 change sent to Google (1 added).');
    assert.equal(schedule.runs.length, 4);
    assert.equal(googleContactPosts(resumedRunStart).length, 1);
    const contactsAfterResume = (await api('GET', '/api/shared-contacts/contacts')).json.contacts;
    assert.equal(contactsAfterResume.find((item: any) => item.email === 'scheduled.disabled@example.com')?.sync_state, 'synced');

    for (let index = 0; index < 2; index += 1) {
      const noopStart = googleMockRequests.length;
      await runScheduled();
      assert.equal(googleMockRequests.length, noopStart);
    }
    schedule = (await api('GET', '/api/shared-contacts/schedule')).json.schedule;
    assert.equal(schedule.runs.length, 5);
    assert.equal(schedule.last_message, 'No pending changes.');
    assert.ok(schedule.runs.every((run: any) => run.status === 'success'));
  } finally {
    sharedDb.close();
  }
});

test('shared contacts scheduled sync records missing credentials and token errors with the local Google mock', async () => {
  const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-shared-scheduled-errors-'));
  const sharedDb = openLocalDatabase(path.join(testDir, 'shared-contacts.sqlite'));
  try {
    migrateDatabase(sharedDb, path.join(ROOT, 'server/shared-contacts/migrations'));
    await sharedDb.prepare('UPDATE scheduled_sync SET enabled = 1 WHERE id = 1').run();
    const now = '2026-01-02T03:04:05.000Z';
    await sharedDb
      .prepare(`INSERT INTO contacts (first_name, last_name, email, department, active, created_at, updated_at)
        VALUES (?, ?, ?, ?, 1, ?, ?)`)
      .bind('Token', 'Pending', 'token.pending@example.com', 'Operations', now, now)
      .run();

    const makeEnv = (extra: Record<string, string> = {}) => ({
      DB: sharedDb,
      ASSETS: {
        async fetch() {
          return new Response('Not found.', { status: 404 });
        },
      },
      GOOGLE_DOMAIN: 'example.com',
      GOOGLE_API_BASE_URL: googleMockBase,
      GOOGLE_TOKEN_URL: `${googleMockBase}/token`,
      ...extra,
    }) as unknown as Parameters<typeof sharedContactsWorker.scheduled>[0];
    const scheduleRow = () => sharedDb
      .prepare('SELECT last_status, last_message, sync_cursor FROM scheduled_sync WHERE id = 1')
      .first<any>();
    const recentRuns = async () => (await sharedDb
      .prepare('SELECT status, message FROM scheduled_sync_runs ORDER BY id DESC')
      .all<any>()).results;
    const pendingContact = () => sharedDb
      .prepare('SELECT google_id, google_synced_at FROM contacts WHERE email = ?')
      .bind('token.pending@example.com')
      .first<any>();
    const feedPostsSince = (start: number) => googleMockRequests.slice(start).filter((item) => {
      return item.method === 'POST' && new URL(item.url, 'http://localhost').pathname === '/m8/feeds/contacts/example.com/full';
    });

    const beforeMissing = googleMockRequests.length;
    await sharedContactsWorker.scheduled(makeEnv());
    assert.equal(googleMockRequests.length, beforeMissing, 'missing credentials must not call Google');
    let row = await scheduleRow();
    assert.equal(row.last_status, 'error');
    assert.match(row.last_message, /^Google credentials are not set\. Use the Google setup button/);
    let runs = await recentRuns();
    assert.equal(runs.length, 1);
    assert.equal(runs[0].status, 'error');
    assert.equal(runs[0].message, row.last_message);

    await sharedContactsWorker.scheduled(makeEnv({ GOOGLE_CLIENT_ID: 'partial-client' }));
    assert.equal(googleMockRequests.length, beforeMissing, 'incomplete credentials must not call Google');
    row = await scheduleRow();
    assert.equal(row.last_status, 'error');
    assert.equal(row.last_message, 'OAuth refresh token setup is incomplete. Missing: GOOGLE_CLIENT_SECRET, GOOGLE_REFRESH_TOKEN.');
    runs = await recentRuns();
    assert.equal(runs.length, 2);
    assert.equal(runs[0].status, 'error');
    assert.match(runs[0].message, /OAuth refresh token setup is incomplete/);

    const creds = {
      GOOGLE_CLIENT_ID: 'mock-client-id',
      GOOGLE_CLIENT_SECRET: 'mock-client-secret',
      GOOGLE_REFRESH_TOKEN: 'mock-refresh-token',
    };
    googleMockTokenFailureStatus = 401;
    try {
      const beforeTokenFailure = googleMockRequests.length;
      await sharedContactsWorker.scheduled(makeEnv(creds));
      const tokenRequests = googleMockRequests.slice(beforeTokenFailure).filter((item) => {
        return item.method === 'POST' && new URL(item.url, 'http://localhost').pathname === '/token';
      });
      assert.equal(tokenRequests.length, 1);
      assert.equal(feedPostsSince(beforeTokenFailure).length, 0, 'a token failure must stop before contact writes');
      row = await scheduleRow();
      assert.equal(row.last_status, 'error');
      assert.equal(row.last_message, 'Google token request failed (401): invalid_grant: Token has been expired or revoked.');
      assert.equal(row.sync_cursor, 0);
      runs = await recentRuns();
      assert.equal(runs.length, 3);
      assert.equal(runs[0].status, 'error');
      assert.equal(runs[0].message, row.last_message);
      const failedContact = await pendingContact();
      assert.equal(failedContact.google_id, null);
      assert.equal(failedContact.google_synced_at, null);
    } finally {
      googleMockTokenFailureStatus = null;
    }

    const beforeRecovery = googleMockRequests.length;
    await sharedContactsWorker.scheduled(makeEnv(creds));
    row = await scheduleRow();
    assert.equal(row.last_status, 'success');
    assert.equal(row.last_message, '1 change sent to Google (1 added).');
    assert.equal(row.sync_cursor, 0);
    runs = await recentRuns();
    assert.equal(runs.length, 4);
    assert.equal(runs[0].status, 'success');
    assert.equal(runs[0].message, row.last_message);
    const syncedContact = await pendingContact();
    assert.match(String(syncedContact.google_id), /\/created-\d+$/);
    assert.ok(syncedContact.google_synced_at);
    assert.equal(feedPostsSince(beforeRecovery).length, 1);
  } finally {
    googleMockTokenFailureStatus = null;
    sharedDb.close();
    fs.rmSync(testDir, { recursive: true, force: true });
  }
});

test('shared contacts scheduled sync reports a failed contact as issues and keeps it pending', async () => {
  const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-shared-scheduled-issues-'));
  const sharedDb = openLocalDatabase(path.join(testDir, 'shared-contacts.sqlite'));
  try {
    migrateDatabase(sharedDb, path.join(ROOT, 'server/shared-contacts/migrations'));
    await sharedDb.prepare('UPDATE scheduled_sync SET enabled = 1 WHERE id = 1').run();
    const now = '2026-01-02T03:04:05.000Z';
    const insertContact = (firstName: string, email: string) => sharedDb
      .prepare(`INSERT INTO contacts (first_name, last_name, email, department, active, created_at, updated_at)
        VALUES (?, ?, ?, ?, 1, ?, ?)`)
      .bind(firstName, 'Scheduled', email, 'Operations', now, now)
      .run();
    await insertContact('Failed', 'failed.contact@example.com');
    await insertContact('Good', 'good.contact@example.com');

    const env = {
      DB: sharedDb,
      ASSETS: {
        async fetch() {
          return new Response('Not found.', { status: 404 });
        },
      },
      GOOGLE_DOMAIN: 'example.com',
      GOOGLE_CLIENT_ID: 'mock-client-id',
      GOOGLE_CLIENT_SECRET: 'mock-client-secret',
      GOOGLE_REFRESH_TOKEN: 'mock-refresh-token',
      GOOGLE_API_BASE_URL: googleMockBase,
      GOOGLE_TOKEN_URL: `${googleMockBase}/token`,
    } as unknown as Parameters<typeof sharedContactsWorker.scheduled>[0];
    const scheduleRow = () => sharedDb
      .prepare('SELECT last_status, last_message, sync_cursor FROM scheduled_sync WHERE id = 1')
      .first<any>();
    const recentRuns = async () => (await sharedDb
      .prepare('SELECT status, message FROM scheduled_sync_runs ORDER BY id DESC')
      .all<any>()).results;
    const contactByEmail = (email: string) => sharedDb
      .prepare('SELECT google_id, google_synced_at FROM contacts WHERE email = ?')
      .bind(email)
      .first<any>();
    const feedPostsSince = (start: number) => googleMockRequests.slice(start).filter((item) => {
      return item.method === 'POST' && new URL(item.url, 'http://localhost').pathname === '/m8/feeds/contacts/example.com/full';
    });

    googleMockRejectCreateEmails.add('failed.contact@example.com');
    try {
      const beforeRun = googleMockRequests.length;
      await sharedContactsWorker.scheduled(env);
      let row = await scheduleRow();
      assert.equal(row.last_status, 'issues');
      assert.equal(row.last_message, '1 change sent to Google (1 added). 1 contact failed and stays pending.');
      assert.equal(row.sync_cursor, 0);
      let runs = await recentRuns();
      assert.equal(runs.length, 1);
      assert.equal(runs[0].status, 'issues');
      assert.equal(runs[0].message, row.last_message);
      const failedContact = await contactByEmail('failed.contact@example.com');
      assert.equal(failedContact.google_id, null);
      assert.equal(failedContact.google_synced_at, null);
      const goodContact = await contactByEmail('good.contact@example.com');
      assert.match(String(goodContact.google_id), /\/created-\d+$/);
      assert.ok(goodContact.google_synced_at);
      const posts = feedPostsSince(beforeRun);
      assert.equal(posts.length, 2);
      assert.ok(posts.some((item) => item.body.includes('failed.contact@example.com')));
      assert.ok(posts.some((item) => item.body.includes('good.contact@example.com')));
    } finally {
      googleMockRejectCreateEmails.clear();
    }

    const beforeRetry = googleMockRequests.length;
    await sharedContactsWorker.scheduled(env);
    const row = await scheduleRow();
    assert.equal(row.last_status, 'success');
    assert.equal(row.last_message, '1 change sent to Google (1 added).');
    const runs = await recentRuns();
    assert.equal(runs.length, 2);
    assert.equal(runs[0].status, 'success');
    const retriedContact = await contactByEmail('failed.contact@example.com');
    assert.match(String(retriedContact.google_id), /\/created-\d+$/);
    assert.ok(retriedContact.google_synced_at);
    const retryPosts = feedPostsSince(beforeRetry);
    assert.equal(retryPosts.length, 1);
    assert.ok(retryPosts[0].body.includes('failed.contact@example.com'));
  } finally {
    googleMockRejectCreateEmails.clear();
    sharedDb.close();
    fs.rmSync(testDir, { recursive: true, force: true });
  }
});

test('shared contacts can generate a Google refresh token in the app', async () => {
  const startRoute = '/api/shared-contacts/oauth/refresh-token/start';
  const statusRoute = (state: string) => `/api/shared-contacts/oauth/refresh-token/status?state=${encodeURIComponent(state)}`;
  const callbackUrl = (state: string, extra = '') => `${baseUrl}/api/shared-contacts/oauth/callback?state=${encodeURIComponent(state)}${extra}`;
  const callbackRedirect = async (url: string) => fetch(url, { headers: { Cookie: sessionCookie }, redirect: 'manual' });
  const redirectParams = (response: Response) => new URL(response.headers.get('location') ?? '', baseUrl);

  const invalid = await api('POST', startRoute, { domain: 'not a domain', client_id: '' });
  assert.equal(invalid.status, 400);
  assert.ok(invalid.json.fields.domain);
  assert.ok(invalid.json.fields.client_id);

  const start = await api('POST', startRoute, {
    domain: ' Example.com ', client_id: ' oauth-client-id ', client_secret: ' oauth-client-secret ',
  });
  assert.equal(start.status, 200);
  assert.ok(start.json.state);
  assert.equal(start.json.redirectUri, `${baseUrl}/api/shared-contacts/oauth/callback`);
  const auth = new URL(start.json.url);
  assert.equal(`${auth.origin}${auth.pathname}`, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(auth.searchParams.get('client_id'), 'oauth-client-id');
  assert.equal(auth.searchParams.get('redirect_uri'), `${baseUrl}/api/shared-contacts/oauth/callback`);
  assert.equal(auth.searchParams.get('response_type'), 'code');
  assert.equal(auth.searchParams.get('scope'), 'https://www.google.com/m8/feeds');
  assert.equal(auth.searchParams.get('access_type'), 'offline');
  assert.equal(auth.searchParams.get('prompt'), 'consent');
  assert.equal(auth.searchParams.get('state'), start.json.state);

  const pending = await api('GET', statusRoute(start.json.state));
  assert.equal(pending.status, 200);
  assert.equal(pending.json.status, 'pending');

  const beforeExchange = googleMockRequests.length;
  const callback = await callbackRedirect(callbackUrl(start.json.state, '&code=mock-auth-code'));
  assert.equal(callback.status, 302);
  const location = redirectParams(callback);
  assert.equal(location.pathname, '/shared-contacts/oauth-callback.html');
  assert.equal(location.searchParams.get('status'), 'ok');
  const exchange = googleMockRequests.slice(beforeExchange).find((item) => {
    return item.method === 'POST' && new URL(item.url, 'http://localhost').pathname === '/token';
  });
  assert.ok(exchange);
  const exchangeBody = new URLSearchParams(exchange.body);
  assert.equal(exchangeBody.get('grant_type'), 'authorization_code');
  assert.equal(exchangeBody.get('code'), 'mock-auth-code');
  assert.equal(exchangeBody.get('client_id'), 'oauth-client-id');
  assert.equal(exchangeBody.get('client_secret'), 'oauth-client-secret');
  assert.equal(exchangeBody.get('redirect_uri'), `${baseUrl}/api/shared-contacts/oauth/callback`);

  const done = await api('GET', statusRoute(start.json.state));
  assert.equal(done.status, 200);
  assert.equal(done.json.status, 'done');
  assert.equal(done.json.settings.domain, 'example.com');
  assert.equal(done.json.settings.clientId, 'oauth-client-id');
  assert.equal(done.json.settings.hasRefreshToken, true);
  assert.equal(done.json.settings.method, 'oauth_refresh_token');
  assert.equal(done.text.includes('mock-issued-refresh-token'), false);

  const settings = await api('GET', '/api/shared-contacts/settings/google');
  assert.equal(settings.json.settings.stored, true);
  assert.equal(settings.json.settings.clientId, 'oauth-client-id');
  assert.equal(settings.text.includes('oauth-client-secret'), false);
  assert.equal(settings.text.includes('mock-issued-refresh-token'), false);

  const beforeImport = googleMockRequests.length;
  const imported = await api('POST', '/api/shared-contacts/import', {});
  assert.equal(imported.status, 200);
  const importToken = googleMockRequests.slice(beforeImport).find((item) => {
    return item.method === 'POST' && new URL(item.url, 'http://localhost').pathname === '/token';
  });
  assert.ok(importToken);
  assert.equal(new URLSearchParams(importToken.body).get('refresh_token'), 'mock-issued-refresh-token');

  const replay = await callbackRedirect(callbackUrl(start.json.state, '&code=mock-auth-code'));
  assert.equal(replay.status, 302);
  assert.equal(redirectParams(replay).searchParams.get('status'), 'ok');

  const unknown = await callbackRedirect(callbackUrl('unknown-state', '&code=x'));
  assert.equal(unknown.status, 302);
  const unknownLocation = redirectParams(unknown);
  assert.equal(unknownLocation.searchParams.get('status'), 'error');
  assert.match(unknownLocation.searchParams.get('message') ?? '', /expired or was already used/);

  const cancelled = await api('POST', startRoute, {
    domain: 'example.com', client_id: 'oauth-client-id', client_secret: 'oauth-client-secret',
  });
  assert.equal(cancelled.status, 200);
  const denied = await callbackRedirect(callbackUrl(cancelled.json.state, '&error=access_denied'));
  assert.equal(denied.status, 302);
  assert.equal(redirectParams(denied).searchParams.get('message'), 'Google sign-in was cancelled.');
  const cancelledStatus = await api('GET', statusRoute(cancelled.json.state));
  assert.equal(cancelledStatus.json.status, 'error');
  assert.equal(cancelledStatus.json.message, 'Google sign-in was cancelled.');

  googleMockTokenFailureStatus = 400;
  try {
    const failing = await api('POST', startRoute, {
      domain: 'example.com', client_id: 'oauth-client-id', client_secret: 'oauth-client-secret',
    });
    assert.equal(failing.status, 200);
    const failed = await callbackRedirect(callbackUrl(failing.json.state, '&code=mock-auth-code'));
    assert.equal(failed.status, 302);
    const failedLocation = redirectParams(failed);
    assert.equal(failedLocation.searchParams.get('status'), 'error');
    assert.match(failedLocation.searchParams.get('message') ?? '', /Token has been expired or revoked/);
  } finally {
    googleMockTokenFailureStatus = null;
  }
});

test('device image lookup sends the manufacturer and model as the search query', async () => {
  assert.equal(deviceImageKey('Dell', '  '), null);
  assert.equal(deviceImageKey(null, 'OptiPlex 7010'), null);
  assert.equal(deviceImageKey(' Dell ', ' OptiPlex   7010 '), 'dell optiplex 7010');

  const seen: string[] = [];
  const mockFetch = (async (input: string | URL | Request) => {
    seen.push(String(input));
    return new Response(JSON.stringify({
      results: [
        { title: 'Dell Latitude 3540', url: 'https://example.test/latitude.jpg' },
        { title: 'Dell OptiPlex 7010 rear', url: 'https://example.test/optiplex-rear.svg' },
        { title: 'Dell OptiPlex 7010 DT (Front)', url: 'https://example.test/optiplex.jpg' },
      ],
    }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  const previous = process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL;
  process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL = 'http://images.example.test/v1/images/';
  try {
    const image = await findDeviceImage('Dell', 'OptiPlex 7010', mockFetch);
    assert.ok(image);
    assert.equal(image.url, 'https://example.test/optiplex.jpg');
    assert.match(seen[0], /^http:\/\/images\.example\.test\/v1\/images\/\?q=dell\+optiplex\+7010&page_size=20$/);
    const unmatched = selectDeviceImage([{ title: 'Dell Latitude 3540', url: 'https://example.test/latitude.jpg' }], 'Dell', 'OptiPlex 7010');
    assert.equal(unmatched, null);
    assert.equal(selectDeviceImage([{ title: 'Dell OptiPlex 70100', url: 'https://example.test/optiplex.jpg' }], 'Dell', 'OptiPlex 7010'), null);
    assert.equal(selectDeviceImage([{ title: 'LaserJet Enterprise M611dn', url: 'https://example.test/m611dn.jpg' }], 'HP', 'LaserJet Enterprise M611dn'), null);
    assert.equal(selectDeviceImage([{ title: 'HP LaserJet Enterprise M610', url: 'https://example.test/m610.jpg' }], 'HP', 'LaserJet Enterprise M611dn'), null);
    const printerPhoto = selectDeviceImage(
      [{ title: 'HP LaserJet Enterprise M611dn printer', url: 'https://example.test/m611dn.jpg' }],
      'HP',
      'LaserJet Enterprise M611dn',
    );
    assert.equal(printerPhoto?.url, 'https://example.test/m611dn.jpg');
    const switchPhoto = selectDeviceImage(
      [{ title: 'Cisco Catalyst 9300 Switch', url: 'https://example.test/9300.jpg' }],
      'Cisco',
      'Catalyst 9300-48P',
    );
    assert.equal(switchPhoto, null);
  } finally {
    if (previous === undefined) delete process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL;
    else process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL = previous;
  }
});

test('device image lookup uses Brave first when an API key is set', async () => {
  const requests: { url: string; headers: Record<string, string> }[] = [];
  const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    requests.push({ url: String(input), headers: Object.fromEntries(new Headers(init?.headers as HeadersInit).entries()) });
    return new Response(JSON.stringify({
      results: [
        { title: 'HP LaserJet Enterprise M610 printer', url: 'https://example.test/m610', properties: { url: 'https://cdn.example.test/m610.jpg', width: 800, height: 600 }, meta_url: { hostname: 'example.test' } },
        { title: 'HP LaserJet Enterprise M611dn printer', url: 'https://hp.example.test/m611dn', properties: { url: 'https://cdn.example.test/m611dn.jpg', width: 1200, height: 900 }, meta_url: { hostname: 'hp.example.test' } },
      ],
    }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
  const previous = {
    key: process.env.SIGHTLINE_BRAVE_SEARCH_API_KEY,
    braveUrl: process.env.SIGHTLINE_BRAVE_IMAGE_SEARCH_URL,
    openverseUrl: process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL,
  };
  process.env.SIGHTLINE_BRAVE_SEARCH_API_KEY = 'test-brave-key';
  process.env.SIGHTLINE_BRAVE_IMAGE_SEARCH_URL = 'http://brave.example.test/images';
  process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL = 'http://openverse.example.test/v1/images/';
  try {
    const image = await findDeviceImage('HP', 'LaserJet Enterprise M611dn', mockFetch);
    assert.ok(image);
    assert.equal(image.url, 'https://cdn.example.test/m611dn.jpg');
    assert.equal(image.sourceUrl, 'https://hp.example.test/m611dn');
    assert.equal(image.author, 'hp.example.test');
    assert.equal(requests.length, 1);
    assert.match(requests[0].url, /^http:\/\/brave\.example\.test\/images\?q=hp\+laserjet\+enterprise\+m611dn&/);
    assert.equal(requests[0].headers['x-subscription-token'], 'test-brave-key');
  } finally {
    if (previous.key === undefined) delete process.env.SIGHTLINE_BRAVE_SEARCH_API_KEY;
    else process.env.SIGHTLINE_BRAVE_SEARCH_API_KEY = previous.key;
    if (previous.braveUrl === undefined) delete process.env.SIGHTLINE_BRAVE_IMAGE_SEARCH_URL;
    else process.env.SIGHTLINE_BRAVE_IMAGE_SEARCH_URL = previous.braveUrl;
    if (previous.openverseUrl === undefined) delete process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL;
    else process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL = previous.openverseUrl;
  }
});

test('device image lookup falls back from Openverse to Wikimedia Commons', async () => {
  const requests: string[] = [];
  const mockFetch = (async (input: string | URL | Request) => {
    const url = String(input);
    requests.push(url);
    if (url.startsWith('http://openverse.example.test/')) {
      return new Response(JSON.stringify({ detail: 'Too Many Requests' }), { status: 429, headers: { 'Content-Type': 'application/json' } });
    }
    if (url.startsWith('http://commons.example.test/')) {
      return new Response(JSON.stringify({
        query: {
          pages: {
            1: { title: 'File:Cisco Catalyst 9300-48P switch.jpg', imageinfo: [{ url: 'https://upload.example.test/catalyst-9300-48p.jpg', descriptionurl: 'https://commons.example.test/wiki/File:Cisco_Catalyst_9300-48P_switch.jpg', width: 1200, height: 800, extmetadata: { Artist: { value: '<a href="https://example.test">Tester</a>' }, LicenseShortName: { value: 'CC BY-SA 4.0' } } }] },
            2: { title: 'File:Cisco Catalyst 9300 switch.jpg', imageinfo: [{ url: 'https://upload.example.test/catalyst-9300.jpg', descriptionurl: 'https://commons.example.test/wiki/File:Cisco_Catalyst_9300_switch.jpg', width: 1200, height: 800, extmetadata: {} }] },
          },
        },
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return new Response('{}', { status: 404 });
  }) as typeof fetch;
  const previous = {
    key: process.env.SIGHTLINE_BRAVE_SEARCH_API_KEY,
    openverseUrl: process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL,
    commonsUrl: process.env.SIGHTLINE_COMMONS_IMAGE_SEARCH_URL,
  };
  delete process.env.SIGHTLINE_BRAVE_SEARCH_API_KEY;
  process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL = 'http://openverse.example.test/v1/images/';
  process.env.SIGHTLINE_COMMONS_IMAGE_SEARCH_URL = 'http://commons.example.test/w/api.php';
  try {
    const image = await findDeviceImage('Cisco', 'Catalyst 9300-48P', mockFetch);
    assert.ok(image);
    assert.equal(image.url, 'https://upload.example.test/catalyst-9300-48p.jpg');
    assert.equal(image.sourceUrl, 'https://commons.example.test/wiki/File:Cisco_Catalyst_9300-48P_switch.jpg');
    assert.equal(image.author, 'Tester');
    assert.equal(image.license, 'CC BY-SA 4.0');
    assert.equal(requests.length, 2);
    assert.match(requests[0], /^http:\/\/openverse\.example\.test\//);
    assert.match(requests[1], /^http:\/\/commons\.example\.test\/w\/api\.php\?action=query/);
    assert.match(requests[1], /gsrsearch=cisco\+catalyst\+9300-48p/);
  } finally {
    if (previous.key !== undefined) process.env.SIGHTLINE_BRAVE_SEARCH_API_KEY = previous.key;
    if (previous.openverseUrl === undefined) delete process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL;
    else process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL = previous.openverseUrl;
    if (previous.commonsUrl === undefined) delete process.env.SIGHTLINE_COMMONS_IMAGE_SEARCH_URL;
    else process.env.SIGHTLINE_COMMONS_IMAGE_SEARCH_URL = previous.commonsUrl;
  }
});

test('asset device image uses manufacturer and model and caches the result', async () => {
  const now = new Date().toISOString();
  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    const insert = db.prepare(`
      INSERT INTO assets (id, hostname, ip, type, manufacturer, model, first_seen, last_seen, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    insert.run('ast_device_image_test', 'image-mock-host', '192.168.50.10', 'workstation', 'Dell', 'OptiPlex 7010', now, now, now, now);
    insert.run('ast_device_image_missing_test', 'image-missing-host', '192.168.50.11', 'unknown', 'Dell', null, now, now, now, now);
  } finally {
    db.close();
  }
  try {
    const requestsBefore = deviceImageRequests.length;
    const first = await api('GET', '/api/assets/ast_device_image_test/device-image');
    assert.equal(first.status, 200);
    assert.equal(first.json.image.url, 'https://images.example.test/optiplex-7010.jpg');
    assert.equal(first.json.image.title, 'Dell OptiPlex 7010 DT (Front)');
    assert.equal(first.json.image.sourceUrl, 'https://commons.example.test/optiplex-7010');
    assert.equal(first.json.image.author, 'Bindydad123');
    assert.equal(first.json.image.license, 'by-sa');
    assert.equal(deviceImageRequests.length, requestsBefore + 1);
    assert.equal(deviceImageRequests[deviceImageRequests.length - 1], 'dell optiplex 7010');

    const second = await api('GET', '/api/assets/ast_device_image_test/device-image');
    assert.equal(second.status, 200);
    assert.deepEqual(second.json.image, first.json.image);
    assert.equal(deviceImageRequests.length, requestsBefore + 1, 'The device image lookup was not cached.');

    const missing = await api('GET', '/api/assets/ast_device_image_missing_test/device-image');
    assert.equal(missing.status, 200);
    assert.equal(missing.json.image, null);
    assert.equal(deviceImageRequests.length, requestsBefore + 1, 'A lookup started without a model number.');

    const notFound = await api('GET', '/api/assets/ast_missing_device_image/device-image');
    assert.equal(notFound.status, 404);
  } finally {
    const cleanupDb = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      cleanupDb.prepare("DELETE FROM assets WHERE id IN ('ast_device_image_test', 'ast_device_image_missing_test')").run();
    } finally {
      cleanupDb.close();
    }
  }
});

test('device image failure cache expires after the short timeout', () => {
  clearDeviceImageFailureCache();
  const previous = process.env.SIGHTLINE_DEVICE_IMAGE_FAILURE_TTL_MS;
  process.env.SIGHTLINE_DEVICE_IMAGE_FAILURE_TTL_MS = '1500';
  try {
    const base = 1_000_000;
    rememberDeviceImageFailure('ast_cache_test', 'dell optiplex 7010', base);
    assert.equal(hasRecentDeviceImageFailure('ast_cache_test', 'dell optiplex 7010', base + 1000), true);
    assert.equal(hasRecentDeviceImageFailure('ast_cache_test', 'dell optiplex 7010', base + 2000), false);
    rememberDeviceImageFailure('ast_cache_test', 'dell optiplex 7010', base);
    assert.equal(hasRecentDeviceImageFailure('ast_cache_test', 'dell optiplex 7011', base + 100), false);
    rememberDeviceImageFailure('ast_cache_test', 'dell optiplex 7010', base);
    forgetDeviceImageFailure('ast_cache_test');
    assert.equal(hasRecentDeviceImageFailure('ast_cache_test', 'dell optiplex 7010', base + 100), false);
  } finally {
    if (previous === undefined) delete process.env.SIGHTLINE_DEVICE_IMAGE_FAILURE_TTL_MS;
    else process.env.SIGHTLINE_DEVICE_IMAGE_FAILURE_TTL_MS = previous;
    clearDeviceImageFailureCache();
  }
});

test('asset device image caches failed lookups for a short time', async () => {
  const now = new Date().toISOString();
  const db = new DatabaseSync(path.join(dataDir, 'sightline.db'));
  try {
    db.prepare(`
      INSERT INTO assets (id, hostname, ip, type, manufacturer, model, first_seen, last_seen, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run('ast_device_image_fail_test', 'image-fail-host', '192.168.50.12', 'printer', 'HP', 'LaserJet Enterprise M611dn', now, now, now, now);
  } finally {
    db.close();
  }
  try {
    const requestsBefore = deviceImageRequests.length;
    const first = await api('GET', '/api/assets/ast_device_image_fail_test/device-image');
    assert.equal(first.status, 200);
    assert.equal(first.json.image, null);
    assert.equal(deviceImageRequests.length, requestsBefore + 2);
    assert.equal(deviceImageRequests[deviceImageRequests.length - 1], 'hp laserjet enterprise m611dn');

    const second = await api('GET', '/api/assets/ast_device_image_fail_test/device-image');
    assert.equal(second.status, 200);
    assert.equal(second.json.image, null);
    assert.equal(deviceImageRequests.length, requestsBefore + 2, 'A failed device image lookup was not cached.');

    const updateDb = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      updateDb.prepare("UPDATE assets SET model = 'LaserJet Enterprise M612dn' WHERE id = 'ast_device_image_fail_test'").run();
    } finally {
      updateDb.close();
    }
    const third = await api('GET', '/api/assets/ast_device_image_fail_test/device-image');
    assert.equal(third.status, 200);
    assert.equal(third.json.image, null);
    assert.equal(deviceImageRequests.length, requestsBefore + 4, 'A changed model did not start a new lookup.');
    assert.equal(deviceImageRequests[deviceImageRequests.length - 1], 'hp laserjet enterprise m612dn');
  } finally {
    const cleanupDb = new DatabaseSync(path.join(dataDir, 'sightline.db'));
    try {
      cleanupDb.prepare("DELETE FROM assets WHERE id = 'ast_device_image_fail_test'").run();
    } finally {
      cleanupDb.close();
    }
  }
});

test('manual asset creation works without a network address', async () => {
  const createdIds: string[] = [];
  try {
    const created = await api('POST', '/api/assets', {
      hostname: 'OFFLINE-LAB-PRINTER',
      type: 'printer',
      status: 'offline',
      criticality: 'low',
      manufacturer: 'HP',
      model: 'LaserJet Pro M404dn',
      serial: 'CNB1234567',
      location: 'Lab 2',
      owner: 'Lab Team',
      department: 'Research',
      cpuCores: 4,
      memoryGb: 8,
      diskGb: 256,
      tags: [' Offline ', 'lab', 'lab'],
      notes: 'No network card installed.',
    });
    assert.equal(created.status, 201);
    const asset = created.json.asset;
    createdIds.push(asset.id);
    assert.equal(asset.hostname, 'OFFLINE-LAB-PRINTER');
    assert.equal(asset.ip, null);
    assert.equal(asset.type, 'printer');
    assert.equal(asset.status, 'offline');
    assert.equal(asset.criticality, 'low');
    assert.equal(asset.manufacturer, 'HP');
    assert.equal(asset.model, 'LaserJet Pro M404dn');
    assert.deepEqual(asset.sources, ['manual']);
    assert.deepEqual(asset.tags, ['offline', 'lab']);
    assert.equal(asset.cpuCores, 4);
    assert.equal(asset.memoryGb, 8);
    assert.equal(asset.diskGb, 256);
    assert.equal(asset.notes, 'No network card installed.');

    const fetched = await api('GET', `/api/assets/${asset.id}`);
    assert.equal(fetched.status, 200);
    assert.equal(fetched.json.asset.hostname, 'OFFLINE-LAB-PRINTER');
    assert.deepEqual(fetched.json.asset.sources, ['manual']);

    const duplicateIp = await api('POST', '/api/assets', { hostname: 'MANUAL-ONE', ip: '192.168.77.20', type: 'workstation' });
    assert.equal(duplicateIp.status, 201);
    createdIds.push(duplicateIp.json.asset.id);
    const secondSameIp = await api('POST', '/api/assets', { hostname: 'MANUAL-TWO', ip: '192.168.77.20', type: 'workstation' });
    assert.equal(secondSameIp.status, 201);
    createdIds.push(secondSameIp.json.asset.id);
    assert.notEqual(secondSameIp.json.asset.id, duplicateIp.json.asset.id);

    const missingHostname = await api('POST', '/api/assets', { type: 'printer' });
    assert.equal(missingHostname.status, 400);
    const badType = await api('POST', '/api/assets', { hostname: 'BAD-TYPE', type: 'toaster' });
    assert.equal(badType.status, 400);
  } finally {
    for (const id of createdIds) await api('DELETE', `/api/assets/${id}`);
  }
});

test('manual asset form builds payloads for site assignment and rejects invalid input', () => {
  const minimal = buildManualAssetPayload({ ...EMPTY_MANUAL_ASSET, hostname: '  FORM-PC-01  ' });
  assert.equal(minimal.hostname, 'FORM-PC-01');
  assert.equal(minimal.type, 'unknown');
  assert.equal(minimal.status, 'unknown');
  assert.equal(minimal.criticality, 'medium');
  assert.equal(minimal.siteId, null);
  assert.equal('ip' in minimal, false);

  const full = buildManualAssetPayload({
    ...EMPTY_MANUAL_ASSET,
    hostname: 'FORM-PC-02', type: 'laptop', status: 'offline', criticality: 'high',
    manufacturer: '  Dell ', model: 'Latitude 5440', serial: 'SER-1', os: 'Windows 11 Pro', osVersion: '24H2',
    siteId: 'site_form', location: ' Lab 2 ', owner: 'Dana Smith', department: 'Finance',
    ip: '', mac: ' 00:1A:2B:3C:4D:5E ', cpuModel: 'Intel Core i7', cpuCores: ' 8 ', memoryGb: '16.5', diskGb: '512',
    tags: ' Offline, lab, OFFLINE ,, ', notes: 'No network card installed.',
  });
  assert.equal(full.hostname, 'FORM-PC-02');
  assert.equal(full.siteId, 'site_form');
  assert.equal(full.manufacturer, 'Dell');
  assert.equal(full.location, 'Lab 2');
  assert.equal(full.mac, '00:1A:2B:3C:4D:5E');
  assert.equal(full.cpuCores, 8);
  assert.equal(full.memoryGb, 16.5);
  assert.equal(full.diskGb, 512);
  assert.deepEqual(full.tags, ['offline', 'lab']);
  assert.equal(full.notes, 'No network card installed.');
  assert.equal('ip' in full, false);

  assert.throws(() => buildManualAssetPayload({ ...EMPTY_MANUAL_ASSET, hostname: '   ' }), /Hostname is required/);
  assert.throws(() => buildManualAssetPayload({ ...EMPTY_MANUAL_ASSET, hostname: 'PC', cpuCores: '4.5' }), /CPU threads must be a whole number/);
  assert.throws(() => buildManualAssetPayload({ ...EMPTY_MANUAL_ASSET, hostname: 'PC', cpuCores: '-1' }), /CPU threads must be a whole number/);
  assert.throws(() => buildManualAssetPayload({ ...EMPTY_MANUAL_ASSET, hostname: 'PC', memoryGb: '-1' }), /Memory \(GB\) must be a number of 0 or more/);
  assert.throws(() => buildManualAssetPayload({ ...EMPTY_MANUAL_ASSET, hostname: 'PC', memoryGb: 'abc' }), /Memory \(GB\) must be a number of 0 or more/);
  assert.throws(() => buildManualAssetPayload({ ...EMPTY_MANUAL_ASSET, hostname: 'PC', diskGb: '512GB' }), /Storage \(GB\) must be a number of 0 or more/);
});

test('manual asset endpoint assigns a site and rejects invalid input', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let siteId: string | null = null;
  let assetId: string | null = null;
  try {
    const siteRes = await request('POST', '/api/sites', { name: 'Manual Entry Site' }, adminCookie);
    assert.equal(siteRes.status, 201);
    siteId = siteRes.json.site.id;

    const created = await request('POST', '/api/assets', {
      hostname: 'MANUAL-SITE-ASSET', type: 'printer', status: 'offline', criticality: 'low', siteId,
      manufacturer: 'HP', model: 'LaserJet Pro M404dn', location: 'Lab 2', tags: ['lab'],
    }, adminCookie);
    assert.equal(created.status, 201);
    assetId = created.json.asset.id;
    assert.equal(created.json.asset.siteId, siteId);
    assert.equal(created.json.asset.siteName, 'Manual Entry Site');

    const fetched = await request('GET', `/api/assets/${assetId}`, undefined, adminCookie);
    assert.equal(fetched.status, 200);
    assert.equal(fetched.json.asset.siteId, siteId);
    assert.equal(fetched.json.asset.siteName, 'Manual Entry Site');

    const unassigned = await request('POST', '/api/assets', { hostname: 'MANUAL-NO-SITE', type: 'workstation', siteId: null }, adminCookie);
    assert.equal(unassigned.status, 201);
    assert.equal(unassigned.json.asset.siteId, null);
    const unassignedId = unassigned.json.asset.id;
    assert.equal((await request('DELETE', `/api/assets/${unassignedId}`, undefined, adminCookie)).status, 200);

    const invalidCases: { body: any; pattern: RegExp; label: string }[] = [
      { body: [], pattern: /JSON object/, label: 'array body' },
      { body: { type: 'printer' }, pattern: /Hostname is required/, label: 'missing hostname' },
      { body: { hostname: '   ' }, pattern: /Hostname is required/, label: 'blank hostname' },
      { body: { hostname: 42 }, pattern: /Hostname must be text/, label: 'non-string hostname' },
      { body: { hostname: 'MANUAL-INVALID', type: 'toaster' }, pattern: /Invalid asset type/, label: 'invalid type' },
      { body: { hostname: 'MANUAL-INVALID', status: 'sleeping' }, pattern: /Invalid status/, label: 'invalid status' },
      { body: { hostname: 'MANUAL-INVALID', criticality: 'urgent' }, pattern: /Invalid criticality/, label: 'invalid criticality' },
      { body: { hostname: 'MANUAL-INVALID', siteId: 'site_missing' }, pattern: /Choose a valid site/, label: 'unknown site' },
      { body: { hostname: 'MANUAL-INVALID', siteId: 42 }, pattern: /Choose a valid site/, label: 'non-string site' },
      { body: { hostname: 'MANUAL-INVALID', cpuCores: -1 }, pattern: /Invalid CPU threads/, label: 'negative CPU threads' },
      { body: { hostname: 'MANUAL-INVALID', cpuCores: 2.5 }, pattern: /Invalid CPU threads/, label: 'fractional CPU threads' },
      { body: { hostname: 'MANUAL-INVALID', memoryGb: '8' }, pattern: /Invalid memory/, label: 'text memory' },
      { body: { hostname: 'MANUAL-INVALID', diskGb: -10 }, pattern: /Invalid storage/, label: 'negative storage' },
      { body: { hostname: 'MANUAL-INVALID', notes: 42 }, pattern: /Notes must be text/, label: 'non-string notes' },
      { body: { hostname: 'MANUAL-INVALID', tags: 'lab' }, pattern: /Tags must be a list/, label: 'non-array tags' },
      { body: { hostname: 'MANUAL-INVALID', tags: ['lab', 42] }, pattern: /Tags must be a list/, label: 'non-string tag' },
    ];
    for (const testCase of invalidCases) {
      const res = await request('POST', '/api/assets', testCase.body, adminCookie);
      assert.equal(res.status, 400, `Expected 400 for ${testCase.label}`);
      assert.match(res.json.error, testCase.pattern, `Unexpected error for ${testCase.label}`);
    }
    const invalidSearch = await request('GET', '/api/assets?search=MANUAL-INVALID&pageSize=10', undefined, adminCookie);
    assert.equal(invalidSearch.status, 200);
    assert.equal(invalidSearch.json.items.length, 0, 'Invalid manual asset requests must not create assets.');
  } finally {
    if (assetId) await request('DELETE', `/api/assets/${assetId}`, undefined, adminCookie);
    if (siteId) await request('DELETE', `/api/sites/${siteId}`, undefined, adminCookie);
  }
});

test('manual asset endpoint requires inventory.manage permission', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let viewerId: string | null = null;
  let createdId: string | null = null;
  try {
    const viewerRes = await request('POST', '/api/users', {
      username: 'manual-viewer@example.com',
      displayName: 'Manual Viewer',
      roleId: 'role_viewer',
      password: 'Manual-Viewer-Password-1!',
    }, adminCookie);
    assert.equal(viewerRes.status, 201);
    viewerId = viewerRes.json.user.id;
    const viewerCookie = await loginCookie('manual-viewer@example.com', 'Manual-Viewer-Password-1!');

    const forbidden = await request('POST', '/api/assets', { hostname: 'DENIED-MANUAL-ASSET', type: 'printer' }, viewerCookie);
    assert.equal(forbidden.status, 403);
    assert.match(forbidden.json.error, /permission/i);
    const deniedSearch = await request('GET', '/api/assets?search=DENIED-MANUAL-ASSET&pageSize=10', undefined, adminCookie);
    assert.equal(deniedSearch.json.items.length, 0);

    const anonymous = await request('POST', '/api/assets', { hostname: 'ANON-MANUAL-ASSET', type: 'printer' }, '');
    assert.equal(anonymous.status, 401);

    // A user with inventory.manage can add a manual asset.
    createdId = (await request('POST', '/api/assets', { hostname: 'ADMIN-MANUAL-ASSET', type: 'printer' }, adminCookie)).json.asset?.id ?? null;
    assert.ok(createdId);
  } finally {
    if (createdId) await request('DELETE', `/api/assets/${createdId}`, undefined, adminCookie);
    if (viewerId) await request('DELETE', `/api/users/${viewerId}`, undefined, adminCookie);
  }
});

test('people endpoints support add, rename, delete and keep site assignments', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  const anon = await request('GET', '/api/people', undefined, '');
  assert.equal(anon.status, 401);

  let firstId: string | null = null;
  let secondId: string | null = null;
  let readdedId: string | null = null;
  let siteId: string | null = null;
  let assetId: string | null = null;
  try {
    const first = await request('POST', '/api/people', { name: '  People Test   Alpha  ' }, adminCookie);
    assert.equal(first.status, 201);
    const person = first.json.person as { id: string; name: string; assetCount: number };
    firstId = person.id;
    assert.equal(person.name, 'People Test Alpha');
    assert.equal(person.assetCount, 0);

    const second = await request('POST', '/api/people', { name: 'People Test Beta' }, adminCookie);
    assert.equal(second.status, 201);
    secondId = second.json.person.id;

    const duplicate = await request('POST', '/api/people', { name: 'people test alpha' }, adminCookie);
    assert.equal(duplicate.status, 400);
    assert.match(duplicate.json.error, /already exists/);
    const blank = await request('POST', '/api/people', { name: '   ' }, adminCookie);
    assert.equal(blank.status, 400);
    assert.match(blank.json.error, /Person name is required/);

    const listed = await request('GET', '/api/people', undefined, adminCookie);
    assert.equal(listed.status, 200);
    assert.ok(listed.json.items.some((item: any) => item.id === firstId && item.name === 'People Test Alpha'));
    assert.ok(listed.json.items.some((item: any) => item.id === secondId && item.name === 'People Test Beta'));
    const meta = await request('GET', '/api/assets/meta', undefined, adminCookie);
    assert.equal(meta.status, 200);
    assert.ok(meta.json.people.includes('People Test Alpha'));
    assert.ok(meta.json.people.includes('People Test Beta'));

    const renameDuplicate = await request('PATCH', `/api/people/${firstId}`, { name: 'people test beta' }, adminCookie);
    assert.equal(renameDuplicate.status, 400);
    assert.match(renameDuplicate.json.error, /already exists/);
    const renameBlank = await request('PATCH', `/api/people/${firstId}`, { name: '   ' }, adminCookie);
    assert.equal(renameBlank.status, 400);
    assert.match(renameBlank.json.error, /Person name is required/);
    assert.equal((await request('PATCH', '/api/people/person_missing', { name: 'No One' }, adminCookie)).status, 404);

    const siteRes = await request('POST', '/api/sites', { name: 'People Site Assignment' }, adminCookie);
    assert.equal(siteRes.status, 201);
    siteId = siteRes.json.site.id;
    const assetRes = await request('POST', '/api/assets', {
      hostname: 'PEOPLE-SITE-DEVICE', type: 'printer', siteId, owner: 'People Test Alpha',
    }, adminCookie);
    assert.equal(assetRes.status, 201);
    assetId = assetRes.json.asset.id;
    assert.equal(assetRes.json.asset.siteId, siteId);
    assert.equal(assetRes.json.asset.owner, 'People Test Alpha');

    const countsAfterAdd = await request('GET', '/api/people', undefined, adminCookie);
    assert.equal(countsAfterAdd.json.items.find((item: any) => item.id === firstId)?.assetCount, 1);
    assert.equal(countsAfterAdd.json.items.find((item: any) => item.id === secondId)?.assetCount, 0);
    const sitesAfterAdd = await request('GET', '/api/sites', undefined, adminCookie);
    assert.equal(sitesAfterAdd.json.items.find((item: any) => item.id === siteId)?.assetCount, 1);

    const renamed = await request('PATCH', `/api/people/${firstId}`, { name: '  People Test   Gamma  ' }, adminCookie);
    assert.equal(renamed.status, 200);
    assert.equal(renamed.json.person.name, 'People Test Gamma');
    assert.equal(renamed.json.person.assetCount, 1);
    const metaAfterRename = await request('GET', '/api/assets/meta', undefined, adminCookie);
    assert.ok(metaAfterRename.json.people.includes('People Test Gamma'));
    assert.equal(metaAfterRename.json.people.includes('People Test Alpha'), false);

    const assetAfterRename = await request('GET', `/api/assets/${assetId}`, undefined, adminCookie);
    assert.equal(assetAfterRename.json.asset.owner, 'People Test Gamma');
    assert.equal(assetAfterRename.json.asset.siteId, siteId);
    assert.equal(assetAfterRename.json.asset.siteName, 'People Site Assignment');
    const sitesAfterRename = await request('GET', '/api/sites', undefined, adminCookie);
    assert.equal(sitesAfterRename.json.items.find((item: any) => item.id === siteId)?.assetCount, 1);

    // Changing the asset site does not change the person or their asset count.
    const unassigned = await request('PATCH', `/api/assets/${assetId}`, { siteId: null }, adminCookie);
    assert.equal(unassigned.status, 200);
    assert.equal(unassigned.json.asset.siteId, null);
    assert.equal(unassigned.json.asset.owner, 'People Test Gamma');
    const sitesAfterUnassign = await request('GET', '/api/sites', undefined, adminCookie);
    assert.equal(sitesAfterUnassign.json.items.find((item: any) => item.id === siteId)?.assetCount, 0);
    const peopleAfterUnassign = await request('GET', '/api/people', undefined, adminCookie);
    assert.equal(peopleAfterUnassign.json.items.find((item: any) => item.id === firstId)?.assetCount, 1);

    const reassigned = await request('PATCH', `/api/assets/${assetId}`, { siteId }, adminCookie);
    assert.equal(reassigned.status, 200);
    assert.equal(reassigned.json.asset.siteId, siteId);
    assert.equal(reassigned.json.asset.siteName, 'People Site Assignment');
    assert.equal(reassigned.json.asset.owner, 'People Test Gamma');

    const removed = await request('DELETE', `/api/people/${firstId}`, undefined, adminCookie);
    assert.equal(removed.status, 200);
    firstId = null;
    const listAfterDelete = await request('GET', '/api/people', undefined, adminCookie);
    assert.equal(listAfterDelete.json.items.some((item: any) => item.name === 'People Test Gamma'), false);
    const assetAfterDelete = await request('GET', `/api/assets/${assetId}`, undefined, adminCookie);
    assert.equal(assetAfterDelete.json.asset.owner, 'People Test Gamma');
    assert.equal(assetAfterDelete.json.asset.siteId, siteId);
    assert.equal(assetAfterDelete.json.asset.siteName, 'People Site Assignment');
    const sitesAfterDelete = await request('GET', '/api/sites', undefined, adminCookie);
    assert.equal(sitesAfterDelete.json.items.find((item: any) => item.id === siteId)?.assetCount, 1);
    const overviewAfterDelete = await request('GET', '/api/overview', undefined, adminCookie);
    assert.equal(overviewAfterDelete.status, 200);
    assert.equal(overviewAfterDelete.json.siteDistribution.find((item: any) => item.id === siteId)?.count, 1);
    const blockedSiteDelete = await request('DELETE', `/api/sites/${siteId}`, undefined, adminCookie);
    assert.equal(blockedSiteDelete.status, 409);
    assert.match(blockedSiteDelete.json.error, /assigned to 1 asset/);
    assert.equal((await request('DELETE', '/api/people/person_missing', undefined, adminCookie)).status, 404);

    const readded = await request('POST', '/api/people', { name: 'People Test Gamma' }, adminCookie);
    assert.equal(readded.status, 201);
    readdedId = readded.json.person.id;
    assert.equal(readded.json.person.assetCount, 1);
    assert.equal((await request('DELETE', `/api/people/${readdedId}`, undefined, adminCookie)).status, 200);
    readdedId = null;

    assert.equal((await request('DELETE', `/api/people/${secondId}`, undefined, adminCookie)).status, 200);
    secondId = null;
    const finalList = await request('GET', '/api/people', undefined, adminCookie);
    assert.equal(finalList.json.items.some((item: any) => item.name === 'People Test Beta'), false);
  } finally {
    if (assetId) await request('DELETE', `/api/assets/${assetId}`, undefined, adminCookie);
    if (readdedId) await request('DELETE', `/api/people/${readdedId}`, undefined, adminCookie);
    if (firstId) await request('DELETE', `/api/people/${firstId}`, undefined, adminCookie);
    if (secondId) await request('DELETE', `/api/people/${secondId}`, undefined, adminCookie);
    if (siteId) await request('DELETE', `/api/sites/${siteId}`, undefined, adminCookie);
  }
});

test('users without users.manage cannot add, rename or delete people', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let personId: string | null = null;
  let userId: string | null = null;
  try {
    const created = await request('POST', '/api/people', { name: 'Guard Test Person' }, adminCookie);
    assert.equal(created.status, 201);
    personId = created.json.person.id;

    const userCreated = await request('POST', '/api/users', {
      username: 'people-guard@example.com',
      displayName: 'People Guard',
      roleId: 'role_viewer',
      password: 'People-Guard-Password-1!',
    }, adminCookie);
    assert.equal(userCreated.status, 201);
    userId = userCreated.json.user.id;
    const userCookie = await loginCookie('people-guard@example.com', 'People-Guard-Password-1!');
    const status = await request('GET', '/api/auth/status', undefined, userCookie);
    assert.equal(status.status, 200);
    assert.equal(status.json.user.permissions.includes('users.manage'), false);

    const anon = await request('GET', '/api/people', undefined, '');
    assert.equal(anon.status, 401);
    const listedForViewer = await request('GET', '/api/people', undefined, userCookie);
    assert.equal(listedForViewer.status, 200);
    assert.ok(listedForViewer.json.items.some((item: any) => item.id === personId && item.name === 'Guard Test Person'));

    const add = await request('POST', '/api/people', { name: 'Forbidden Person' }, userCookie);
    assert.equal(add.status, 403);
    assert.match(add.json.error, /permission/);
    const rename = await request('PATCH', `/api/people/${personId}`, { name: 'Forbidden Rename' }, userCookie);
    assert.equal(rename.status, 403);
    assert.match(rename.json.error, /permission/);
    const remove = await request('DELETE', `/api/people/${personId}`, undefined, userCookie);
    assert.equal(remove.status, 403);
    assert.match(remove.json.error, /permission/);

    const listedAfter = await request('GET', '/api/people', undefined, adminCookie);
    assert.equal(listedAfter.status, 200);
    assert.equal(listedAfter.json.items.some((item: any) => item.name === 'Forbidden Person'), false);
    assert.equal(listedAfter.json.items.some((item: any) => item.name === 'Forbidden Rename'), false);
    assert.equal(listedAfter.json.items.find((item: any) => item.id === personId)?.name, 'Guard Test Person');
  } finally {
    if (personId) await request('DELETE', `/api/people/${personId}`, undefined, adminCookie);
    if (userId) await request('DELETE', `/api/users/${userId}`, undefined, adminCookie);
  }
});

test('departments can be managed in settings and selected for assets', async () => {
  const created = await api('POST', '/api/departments', { name: 'Finance' });
  assert.equal(created.status, 201);
  const department = created.json.department as { id: string; name: string };
  let assetId: string | null = null;
  try {
    assert.equal((await api('POST', '/api/departments', { name: 'finance' })).status, 400);
    assert.equal((await api('POST', '/api/departments', { name: '   ' })).status, 400);

    const list = await api('GET', '/api/departments');
    assert.equal(list.status, 200);
    assert.ok(list.json.items.some((item: any) => item.id === department.id && item.name === 'Finance'));

    const meta = await api('GET', '/api/assets/meta');
    assert.equal(meta.status, 200);
    assert.ok(meta.json.departments.includes('Finance'));

    const assetRes = await api('POST', '/api/assets', { hostname: 'DEPT-OWNED-DEVICE', type: 'workstation', department: 'Finance' });
    assert.equal(assetRes.status, 201);
    assetId = assetRes.json.asset.id;
    assert.equal(assetRes.json.asset.department, 'Finance');

    const renamed = await api('PATCH', `/api/departments/${department.id}`, { name: 'Accounting' });
    assert.equal(renamed.status, 200);
    assert.equal(renamed.json.department.name, 'Accounting');
    assert.equal(renamed.json.department.assetCount, 1);
    const assetAfterRename = await api('GET', `/api/assets/${assetId}`);
    assert.equal(assetAfterRename.json.asset.department, 'Accounting');

    const removed = await api('DELETE', `/api/departments/${department.id}`);
    assert.equal(removed.status, 200);
    const listAfterDelete = await api('GET', '/api/departments');
    assert.equal(listAfterDelete.json.items.some((item: any) => item.id === department.id), false);
    const assetAfterDelete = await api('GET', `/api/assets/${assetId}`);
    assert.equal(assetAfterDelete.json.asset.department, 'Accounting');
  } finally {
    if (assetId) await api('DELETE', `/api/assets/${assetId}`);
    await api('DELETE', `/api/departments/${department.id}`);
  }
});

test('manufacturers can be managed in settings and filter assets', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let manufacturerId: string | null = null;
  let viewerId: string | null = null;
  const assetIds: string[] = [];
  try {
    const created = await api('POST', '/api/manufacturers', { name: 'Mfr Filter Maker' });
    assert.equal(created.status, 201);
    manufacturerId = created.json.manufacturer.id;
    assert.equal(created.json.manufacturer.name, 'Mfr Filter Maker');
    assert.equal((await api('POST', '/api/manufacturers', { name: 'mfr filter maker' })).status, 400);
    assert.equal((await api('POST', '/api/manufacturers', { name: '   ' })).status, 400);

    const list = await api('GET', '/api/manufacturers');
    assert.equal(list.status, 200);
    assert.ok(list.json.items.some((item: any) => item.id === manufacturerId && item.name === 'Mfr Filter Maker'));

    const assetA = await api('POST', '/api/assets', { hostname: 'MFR-FILTER-A', type: 'workstation', manufacturer: 'Mfr Filter Maker', department: 'Finance' });
    const assetB = await api('POST', '/api/assets', { hostname: 'MFR-FILTER-B', type: 'workstation', manufacturer: 'HP', department: 'Operations' });
    const assetC = await api('POST', '/api/assets', { hostname: 'MFR-FILTER-C', type: 'workstation' });
    const assetD = await api('POST', '/api/assets', { hostname: 'MFR-FILTER-D', type: 'workstation', department: 'Unassigned' });
    for (const res of [assetA, assetB, assetC, assetD]) {
      assert.equal(res.status, 201);
      assetIds.push(res.json.asset.id);
    }

    const meta = await api('GET', '/api/assets/meta');
    assert.equal(meta.status, 200);
    assert.ok(meta.json.manufacturers.includes('Mfr Filter Maker'));
    assert.ok(meta.json.manufacturers.includes('HP'));
    assert.ok(meta.json.departments.includes('Finance'));
    assert.ok(meta.json.departments.includes('Operations'));
    assert.equal(meta.json.departments.some((name: string) => name.toLowerCase() === 'unassigned'), false);

    const byManufacturer = await api('GET', '/api/assets?manufacturer=mfr%20filter%20maker&search=MFR-FILTER&pageSize=50');
    assert.equal(byManufacturer.status, 200);
    assert.deepEqual(byManufacturer.json.items.map((item: any) => item.hostname), ['MFR-FILTER-A']);
    const byDepartment = await api('GET', '/api/assets?department=FINANCE&search=MFR-FILTER&pageSize=50');
    assert.equal(byDepartment.status, 200);
    assert.deepEqual(byDepartment.json.items.map((item: any) => item.hostname), ['MFR-FILTER-A']);
    const unassignedManufacturer = await api('GET', '/api/assets?manufacturer=unassigned&search=MFR-FILTER&pageSize=50');
    assert.equal(unassignedManufacturer.status, 200);
    assert.deepEqual(unassignedManufacturer.json.items.map((item: any) => item.hostname), ['MFR-FILTER-C', 'MFR-FILTER-D']);
    const unassignedDepartment = await api('GET', '/api/assets?department=unassigned&search=MFR-FILTER&pageSize=50');
    assert.equal(unassignedDepartment.status, 200);
    assert.deepEqual(unassignedDepartment.json.items.map((item: any) => item.hostname), ['MFR-FILTER-C', 'MFR-FILTER-D']);

    const renamed = await api('PATCH', `/api/manufacturers/${manufacturerId}`, { name: 'Mfr Filter Maker Renamed' });
    assert.equal(renamed.status, 200);
    assert.equal(renamed.json.manufacturer.name, 'Mfr Filter Maker Renamed');
    assert.equal(renamed.json.manufacturer.assetCount, 1);
    const assetAfterRename = await api('GET', `/api/assets/${assetIds[0]}`);
    assert.equal(assetAfterRename.json.asset.manufacturer, 'Mfr Filter Maker Renamed');
    const byRenamed = await api('GET', '/api/assets?manufacturer=Mfr%20Filter%20Maker%20Renamed&search=MFR-FILTER&pageSize=50');
    assert.deepEqual(byRenamed.json.items.map((item: any) => item.hostname), ['MFR-FILTER-A']);

    const viewerRes = await request('POST', '/api/users', {
      username: 'manufacturer-viewer@example.com', displayName: 'Manufacturer Viewer', roleId: 'role_viewer', password: 'Manufacturer-Viewer-Password-1!',
    }, adminCookie);
    assert.equal(viewerRes.status, 201);
    viewerId = viewerRes.json.user.id;
    const viewerCookie = await loginCookie('manufacturer-viewer@example.com', 'Manufacturer-Viewer-Password-1!');
    assert.equal((await request('GET', '/api/manufacturers', undefined, viewerCookie)).status, 200);
    assert.equal((await request('POST', '/api/manufacturers', { name: 'Denied Manufacturer' }, viewerCookie)).status, 403);
    assert.equal((await request('PATCH', `/api/manufacturers/${manufacturerId}`, { name: 'Denied Rename' }, viewerCookie)).status, 403);
    assert.equal((await request('DELETE', `/api/manufacturers/${manufacturerId}`, undefined, viewerCookie)).status, 403);

    const deletedId = manufacturerId;
    const removed = await api('DELETE', `/api/manufacturers/${manufacturerId}`);
    assert.equal(removed.status, 200);
    manufacturerId = null;
    const listAfterDelete = await api('GET', '/api/manufacturers');
    assert.equal(listAfterDelete.json.items.some((item: any) => item.id === deletedId), false);
    const assetAfterDelete = await api('GET', `/api/assets/${assetIds[0]}`);
    assert.equal(assetAfterDelete.json.asset.manufacturer, 'Mfr Filter Maker Renamed');
  } finally {
    for (const assetId of assetIds) await api('DELETE', `/api/assets/${assetId}`);
    if (manufacturerId) await api('DELETE', `/api/manufacturers/${manufacturerId}`);
    if (viewerId) await request('DELETE', `/api/users/${viewerId}`, undefined, adminCookie);
  }
});

test('device types can be managed in settings and used on assets', async () => {
  const adminCookie = await loginCookie('admin@example.com', 'Api-Test-Password-1!');
  let viewerId: string | null = null;
  let typeId: string | null = null;
  let assetId: string | null = null;
  try {
    const initial = await api('GET', '/api/device-types');
    assert.equal(initial.status, 200);
    assert.ok(initial.json.items.some((item: any) => item.key === 'workstation' && item.builtIn === true && item.label === 'Workstation'));
    assert.ok(initial.json.items.some((item: any) => item.key === 'laptop' && item.builtIn === true));

    const blank = await api('POST', '/api/device-types', { label: '   ' });
    assert.equal(blank.status, 400);
    assert.match(blank.json.error, /Device type name is required/);
    const duplicateBuiltIn = await api('POST', '/api/device-types', { label: 'workstation' });
    assert.equal(duplicateBuiltIn.status, 400);
    assert.match(duplicateBuiltIn.json.error, /already exists/);
    const builtInType = initial.json.items.find((item: any) => item.key === 'unknown');
    const builtInDelete = await api('DELETE', `/api/device-types/${builtInType.id}`);
    assert.equal(builtInDelete.status, 409);
    assert.match(builtInDelete.json.error, /Built-in device types cannot be deleted/);

    const created = await api('POST', '/api/device-types', { label: 'Virtual Machine' });
    assert.equal(created.status, 201);
    const deviceType = created.json.deviceType as { id: string; key: string; label: string; builtIn: boolean };
    typeId = deviceType.id;
    assert.equal(deviceType.key, 'virtual_machine');
    assert.equal(deviceType.label, 'Virtual Machine');
    assert.equal(deviceType.builtIn, false);

    assert.equal((await api('POST', '/api/device-types', { label: 'virtual machine' })).status, 400);
    const second = await api('POST', '/api/device-types', { label: 'Virtual Machine' });
    assert.equal(second.status, 400);

    const meta = await api('GET', '/api/assets/meta');
    assert.equal(meta.status, 200);
    assert.ok(meta.json.deviceTypes.some((item: any) => item.key === 'virtual_machine' && item.label === 'Virtual Machine'));

    const assetRes = await api('POST', '/api/assets', { hostname: 'CUSTOM-TYPE-DEVICE', type: 'virtual_machine' });
    assert.equal(assetRes.status, 201);
    assetId = assetRes.json.asset.id;
    assert.equal(assetRes.json.asset.type, 'virtual_machine');
    assert.equal(assetRes.json.asset.criticality, 'medium');

    const renamed = await api('PATCH', `/api/device-types/${typeId}`, { label: 'VM' });
    assert.equal(renamed.status, 200);
    assert.equal(renamed.json.deviceType.label, 'VM');
    assert.equal(renamed.json.deviceType.key, 'virtual_machine');
    const metaAfterRename = await api('GET', '/api/assets/meta');
    assert.ok(metaAfterRename.json.deviceTypes.some((item: any) => item.key === 'virtual_machine' && item.label === 'VM'));
    const overview = await api('GET', '/api/overview');
    assert.equal(overview.status, 200);
    assert.ok(overview.json.typeDistribution.some((item: any) => item.key === 'virtual_machine' && item.label === 'VM'));

    const blockedDelete = await api('DELETE', `/api/device-types/${typeId}`);
    assert.equal(blockedDelete.status, 409);
    assert.match(blockedDelete.json.error, /Reassign those assets before deleting/);
    assert.equal((await api('DELETE', `/api/assets/${assetId}`)).status, 200);
    assetId = null;
    const deleted = await api('DELETE', `/api/device-types/${typeId}`);
    assert.equal(deleted.status, 200);
    typeId = null;
    const afterDelete = await api('GET', '/api/device-types');
    assert.equal(afterDelete.json.items.some((item: any) => item.key === 'virtual_machine'), false);

    const viewerRes = await request('POST', '/api/users', {
      username: 'settings-viewer@example.com', displayName: 'Settings Viewer', roleId: 'role_viewer', password: 'Settings-Viewer-Password-1!',
    }, adminCookie);
    assert.equal(viewerRes.status, 201);
    viewerId = viewerRes.json.user.id;
    const viewerCookie = await loginCookie('settings-viewer@example.com', 'Settings-Viewer-Password-1!');
    assert.equal((await request('POST', '/api/departments', { name: 'Denied Dept' }, viewerCookie)).status, 403);
    assert.equal((await request('POST', '/api/device-types', { label: 'Denied Type' }, viewerCookie)).status, 403);
    assert.equal((await request('PATCH', `/api/device-types/${initial.json.items[0].id}`, { label: 'Denied Rename' }, viewerCookie)).status, 403);
    assert.equal((await request('DELETE', `/api/device-types/${initial.json.items[0].id}`, undefined, viewerCookie)).status, 403);
    assert.equal((await request('GET', '/api/departments', undefined, viewerCookie)).status, 200);
    assert.equal((await request('GET', '/api/device-types', undefined, viewerCookie)).status, 200);
  } finally {
    if (assetId) await api('DELETE', `/api/assets/${assetId}`);
    if (typeId) await api('DELETE', `/api/device-types/${typeId}`);
    if (viewerId) await request('DELETE', `/api/users/${viewerId}`, undefined, adminCookie);
  }
});

test('asset connection actions target computers by hostname instead of DHCP IP', () => {
  assert.equal(assetConnectionTarget({ type: 'workstation', hostname: 'WS-OPS-1', ip: '192.168.1.50' }), 'WS-OPS-1');
  assert.equal(assetConnectionTarget({ type: 'laptop', hostname: 'LT-1', ip: '192.168.1.51' }), 'LT-1');
  assert.equal(assetConnectionTarget({ type: 'server', hostname: 'srv-1', ip: '10.0.0.5' }), 'srv-1');
  assert.equal(assetConnectionTarget({ type: 'workstation', hostname: 'OFFLINE-PC', ip: null }), 'OFFLINE-PC');
  assert.equal(assetConnectionTarget({ type: 'server', hostname: '  ', ip: '10.0.0.6' }), '10.0.0.6');
  assert.equal(assetConnectionTarget({ type: 'printer', hostname: 'PRN-1', ip: '192.168.1.60' }), '192.168.1.60');
  assert.equal(assetConnectionTarget({ type: 'printer', hostname: 'OFFLINE-PRINTER', ip: null }), undefined);
  assert.equal(assetConnectionTarget({ type: 'printer', hostname: 'PRN-2', ip: '  ' }), undefined);
  assert.deepEqual(assetConnectionTargets({ type: 'workstation', hostname: 'WS-OPS-1', ip: '192.168.1.50' }), ['WS-OPS-1', '192.168.1.50']);
  assert.deepEqual(assetConnectionTargets({ type: 'server', hostname: 'srv-1', ip: 'srv-1' }), ['srv-1']);
  assert.deepEqual(assetConnectionTargets({ type: 'printer', hostname: 'PRN-1', ip: '192.168.1.60' }), ['192.168.1.60']);
});

test('asset rescans target computers by hostname instead of DHCP IP', () => {
  assert.equal(rescanTargetForAsset({ type: 'workstation', hostname: 'WS-OPS-1', ip: '192.168.1.50' }), 'WS-OPS-1');
  assert.equal(rescanTargetForAsset({ type: 'laptop', hostname: 'LT-1', ip: '192.168.1.51' }), 'LT-1');
  assert.equal(rescanTargetForAsset({ type: 'server', hostname: 'srv-1', ip: '10.0.0.5' }), 'srv-1');
  assert.equal(rescanTargetForAsset({ type: 'workstation', hostname: 'OFFLINE-PC', ip: null }), 'OFFLINE-PC');
  assert.equal(rescanTargetForAsset({ type: 'printer', hostname: 'PRN-1', ip: '192.168.1.60' }), '192.168.1.60');
  assert.equal(rescanTargetForAsset({ type: 'printer', hostname: 'OFFLINE-PRINTER', ip: null }), undefined);
});

test('hostname-targeted scans update an existing computer after its DHCP address changes', async () => {
  const dbUrl = pathToFileURL(path.join(ROOT, 'server', 'db.ts')).href;
  const script = `
import { initSchema, upsertDiscoveredAsset, getAsset } from ${JSON.stringify(dbUrl)};
initSchema();
const first = upsertDiscoveredAsset({ hostname: 'DHCP-PC-01', ip: '192.168.1.20', type: 'workstation', manufacturer: 'Dell' }, 'wmi', null);
const moved = upsertDiscoveredAsset(
  { hostname: 'DHCP-PC-01', ip: '192.168.1.77', type: 'workstation', manufacturer: 'Dell' },
  'network',
  'scan-hostname-1',
  { matchHostname: true, targetHostname: 'dhcp-pc-01.corp.example' },
);
if (moved.created) throw new Error('Hostname rescan created a duplicate asset.');
if (moved.asset.id !== first.asset.id) throw new Error('Hostname rescan did not match the existing asset.');
const saved = getAsset(first.asset.id);
if (!saved || saved.ip !== '192.168.1.77') throw new Error('Hostname rescan did not update the DHCP address: ' + JSON.stringify(saved && saved.ip));
console.log('HOSTNAME_RESCAN_MATCHED');
`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sightline-db-rescan-'));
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
    assert.match(output, /HOSTNAME_RESCAN_MATCHED/);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('new scan defaults select WMI and the last used WMI profile', () => {
  assert.equal(DEFAULT_SCAN_PROFILE, 'windows-wmi');
  assert.deepEqual(DEFAULT_SCAN_PROTOCOLS, ['wmi']);
  const credentials = [
    { id: 'wmi-old', protocol: 'wmi', isDemo: false, lastUsedAt: '2026-12-18T10:00:00Z', name: 'Old WMI' },
    { id: 'wmi-new', protocol: 'wmi', isDemo: false, lastUsedAt: '2026-12-19T10:00:00Z', name: 'New WMI' },
    { id: 'snmp-1', protocol: 'snmp', isDemo: false, lastUsedAt: '2026-12-20T10:00:00Z', name: 'SNMP' },
  ] as any[];
  const scans = [
    { createdAt: '2026-12-19T09:00:00Z', protocols: ['wmi'], credentialIds: ['wmi-old'] },
    { createdAt: '2026-12-20T09:00:00Z', protocols: ['snmp'], credentialIds: ['snmp-1'] },
  ] as any[];
  assert.equal(lastUsedWmiCredentialId(credentials, scans), 'wmi-old');
  const latestScans = [
    { createdAt: '2026-12-19T09:00:00Z', protocols: ['wmi'], credentialIds: ['wmi-old'] },
    { createdAt: '2026-12-20T09:00:00Z', protocols: ['wmi', 'ssh'], credentialIds: ['wmi-new', 'ssh-1'] },
  ] as any[];
  assert.equal(lastUsedWmiCredentialId(credentials, latestScans), 'wmi-new');
  assert.equal(lastUsedWmiCredentialId(credentials, []), 'wmi-new');
  assert.equal(lastUsedWmiCredentialId([{ id: 'snmp-only', protocol: 'snmp' } as any], scans), null);
});

test('device rescans reuse last scan protocols and credential profiles by default', () => {
  assert.deepEqual(rescanScanDefaults(null), {});
  const defaults = rescanScanDefaults({ profile: 'custom', protocols: ['snmp', 'wmi', 'cloud'], credentialIds: ['snmp-1', 'wmi-1'] });
  assert.equal(defaults.profile, 'custom');
  assert.deepEqual(defaults.protocols, ['snmp', 'wmi']);
  assert.deepEqual(defaults.credentialIds, ['snmp-1', 'wmi-1']);
  const noProtocols = rescanScanDefaults({ profile: 'quick', protocols: [], credentialIds: [] });
  assert.equal(noProtocols.profile, 'quick');
  assert.equal('protocols' in noProtocols, false);

  const profileKeys = ['deep', 'quick', 'windows-wmi', 'network-snmp', 'linux-ssh', 'custom'];
  assert.equal(initialScanProfile('quick', profileKeys), 'quick');
  assert.equal(initialScanProfile('missing', profileKeys), DEFAULT_SCAN_PROFILE);
  assert.equal(initialScanProfile(undefined, profileKeys), DEFAULT_SCAN_PROFILE);
  assert.equal(profileAfterProtocolToggle('quick', ['snmp'], ['snmp', 'wmi']), 'custom');
  assert.equal(profileAfterProtocolToggle('deep', ['snmp', 'wmi', 'ssh'], ['ssh', 'snmp', 'wmi']), 'deep');
  assert.equal(profileAfterProtocolToggle('custom', ['snmp'], ['snmp', 'ssh']), 'custom');

  const credentials = [
    { id: 'snmp-1', protocol: 'snmp' },
    { id: 'wmi-1', protocol: 'wmi' },
    { id: 'snmp-2', protocol: 'snmp' },
  ] as any[];
  assert.deepEqual(prefillCredentialSelection(credentials, ['snmp', 'wmi', 'ssh'], ['snmp-1', 'wmi-missing', 'ssh-1']), { snmp: 'snmp-1' });
  assert.deepEqual(prefillCredentialSelection(credentials, ['snmp', 'wmi'], ['snmp-2', 'wmi-1']), { snmp: 'snmp-2', wmi: 'wmi-1' });
  assert.deepEqual(prefillCredentialSelection(credentials, ['wmi'], ['snmp-1']), {});
  assert.deepEqual(prefillCredentialSelection(credentials, ['snmp'], undefined), {});

  assert.deepEqual(rescanScanDefaults({ profile: 'lldp', protocols: ['snmp', 'lldp'], credentialIds: ['snmp-1'] }).protocols, ['snmp', 'lldp']);

  // Toggling a protocol updates the credential field list and keeps it in SNMP, LLDP, WMI, SSH order.
  assert.deepEqual(toggleCollectorProtocol(['snmp'], 'lldp'), ['snmp', 'lldp']);
  assert.deepEqual(toggleCollectorProtocol(['snmp', 'wmi', 'ssh'], 'wmi'), ['snmp', 'ssh']);
  assert.deepEqual(toggleCollectorProtocol(['snmp', 'ssh'], 'wmi'), ['snmp', 'wmi', 'ssh']);
  assert.deepEqual(toggleCollectorProtocol(['snmp', 'ssh'], 'ssh'), ['snmp']);
  // A pick the user makes while the dialog loads is not replaced by the rescan prefill.
  assert.deepEqual(mergeCredentialSelection(credentials, ['snmp', 'wmi'], ['snmp-1', 'wmi-1'], { snmp: 'snmp-2' }), { snmp: 'snmp-2', wmi: 'wmi-1' });
  assert.deepEqual(mergeCredentialSelection(credentials, ['snmp', 'wmi'], ['snmp-1', 'wmi-1'], { wmi: '' }), { snmp: 'snmp-1', wmi: '' });
  assert.deepEqual(mergeCredentialSelection(credentials, ['snmp'], ['snmp-1'], {}), { snmp: 'snmp-1' });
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
