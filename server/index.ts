import express, { type NextFunction, type Request, type Response } from 'express';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Asset, AssetDetailsPatch, AssetInput, AssetStatus, AssetType, CloudProvider, Criticality, PortInfo, Protocol, ScanMode, Schedule, Severity, WindowsPowerAction } from '../shared/types';
import { maskSecret } from './crypto';
import {
  AuthError,
  changeOwnPassword,
  setOwnTheme,
  createRole,
  createUser,
  deleteRole,
  deleteUserAccount,
  endUserSession,
  endUserSessions,
  getAuthStatus,
  listRoles,
  listUsers,
  listUserSessions,
  loginSession,
  logoutSession,
  refreshUserSession,
  resetBuiltInRole,
  requireAnyPermission,
  requireAuth,
  requirePermission,
  setupSession,
  updateRole,
  updateUserAccount,
} from './auth';
import {
  CRITICALITIES,
  STATUSES,
  addActivity,
  createCategory,
  createCloudAccount,
  createCredential,
  createDepartment,
  createDeviceType,
  createManufacturer,
  createManualAsset,
  createPerson,
  createScan,
  createSchedule,
  createSite,
  createWebsiteMonitor,
  db,
  deleteAsset,
  deleteCategory,
  deleteCloudAccount,
  deleteCredential,
  deleteDepartment,
  deleteDeviceType,
  deleteManufacturer,
  deletePerson,
  deleteSchedule,
  deleteSite,
  deleteWebsiteMonitor,
  failStaleScans,
  findCategoryByName,
  findDepartmentByName,
  findDeviceTypeByLabel,
  findManufacturerByName,
  findPersonByName,
  findSiteByName,
  getAsset,
  getCategory,
  getDepartment,
  getDeviceType,
  getAssetDeviceImage,
  getAssetManualState,
  getCloudAccount,
  getCredential,
  getDataCounts,
  getFinding,
  getManufacturer,
  getOverviewData,
  getPerson,
  getScan,
  getSite,
  getWebsiteMonitor,
  initSchema,
  isKnownAssetType,
  listActivity,
  listAssets,
  listCategories,
  listCloudAccounts,
  listCredentials,
  listDepartments,
  listDeviceTypes,
  listFindings,
  listManufacturers,
  listPeople,
  listScans,
  listDownWebsiteMonitors,
  listWebsiteCertificateWarnings,
  listSchedules,
  listSites,
  listWebsiteAlerts,
  listWebsiteMonitors,
  normalizeOpenPorts,
  resolveAssetPendingChange,
  setAssetDeviceImage,
  setFindingStatus,
  TYPE_LABELS,
  updateAssetDetails,
  updateCategoryName,
  updateDepartment,
  updateDeviceTypeLabel,
  updateManufacturer,
  updatePerson,
  updateSchedule,
  updateSite,
  updateWebsiteMonitor,
  type AssetQuery,
} from './db';
import { assetConnectionTargets } from '../shared/asset-target';
import { HostnameLookupError, resolveTargets } from './collectors/network';
import { runAssetPowerAction, runCredentialTest, startScan, startScheduleRunner, syncCloudAccount, listConnectorRuntime, WindowsPowerActionError } from './scanner';
import { normalizeWebsiteUrl } from './collectors/uptime';
import { runWebsiteCheck, startWebsiteMonitorRunner } from './uptime';
import { lookupTool, checkPortTool, pingTool, tracerouteTool, urlStatusTool, whoisTool } from './network-tools';
import { pingAssetStatus, startAssetPingRunner } from './asset-ping';
import { sharedContacts, startSharedContactsScheduler } from './shared-contacts/runtime';
import { getWindowsScannerPayload, handleWindowsScannerResult } from './collectors/windows-scanner';
import { getWindowsCommandPayload, handleWindowsCommandResult, type WindowsCommandShell } from './collectors/windows-command';
import { normalizeMemoryModules } from './collectors/wmi';
import { attachSshTerminalWebSocket, createSshTerminalTicket, createToolSshTerminalTicket, isSshTerminalAvailable, listToolSshProfiles } from './ssh-terminal';
import { resolveIdleTimeoutMs } from './terminal-sockets';
import { attachTelnetTerminalWebSocket, createTelnetTerminalTicket } from './telnet-terminal';
import { isWindowsCommandAvailable, runAssetWindowsCommand, WindowsCommandError } from './windows-command';
import { deviceImageKey, findDeviceImage, forgetDeviceImageFailure, hasRecentDeviceImageFailure, rememberDeviceImageFailure } from './device-image';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PORT = Number(process.env.PORT) || 3000;

initSchema();
failStaleScans();
startScheduleRunner();
startWebsiteMonitorRunner();
startAssetPingRunner();
const sharedContactsTimer = startSharedContactsScheduler();

const app = express();
app.disable('x-powered-by');

// Mount the Google Workspace Shared Contacts Manager API before express.json so raw CSV and
// JSON bodies reach its own request handler unchanged. Sightline handles sign-in and access.
app.use('/api/shared-contacts', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const canEdit = !!req.authUser?.permissions.includes('inventory.manage');
  if (req.method !== 'GET' && req.method !== 'HEAD' && !canEdit) {
    res.status(403).json({ error: 'You need permission to edit inventory to change Shared Contacts.' });
    return;
  }
  const chunks: Buffer[] = [];
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks);
  const headers = new Headers();
  headers.set('x-sightline-inventory-manage', canEdit ? 'true' : 'false');
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    headers.set(key, Array.isArray(value) ? value.join(', ') : value);
  }
  const forwardedProto = Array.isArray(req.headers['x-forwarded-proto']) ? req.headers['x-forwarded-proto'][0] : req.headers['x-forwarded-proto'];
  const proto = forwardedProto?.split(',')[0]?.trim() || req.protocol;
  const host = req.get('host') || 'localhost';
  const pathWithQuery = req.url.startsWith('/') ? req.url : `/${req.url}`;
  const target = new URL(`/api${pathWithQuery}`, `${proto}://${host}`);
  let body: Uint8Array<ArrayBuffer> | undefined;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    body = new Uint8Array(raw.byteLength);
    body.set(raw);
  }
  const response = await sharedContacts.worker.fetch(new Request(target, { method: req.method, headers, body }), sharedContacts.env);
  res.status(response.status);
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() !== 'set-cookie') res.setHeader(key, value);
  });
  const cookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
  if (cookies.length > 0) res.setHeader('Set-Cookie', cookies);
  if (req.method === 'HEAD') {
    res.end();
    return;
  }
  res.send(Buffer.from(await response.arrayBuffer()));
}));

app.use(express.json({ limit: '1mb' }));
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function str(value: unknown, max = 200): string {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

function required(value: unknown, label: string, max = 200): string {
  const s = str(value, max);
  if (!s) throw new HttpError(400, `${label} is required.`);
  return s;
}

function asyncRoute(handler: (req: Request, res: Response) => Promise<void>) {
  return (req: Request, res: Response, next: NextFunction) => {
    handler(req, res).catch(next);
  };
}

const DEFAULT_PROTOCOLS: Record<string, Protocol[]> = {
  quick: ['snmp'],
  deep: ['snmp', 'wmi', 'ssh'],
  'windows-wmi': ['wmi'],
  'network-snmp': ['snmp', 'ssh'],
  'linux-ssh': ['snmp', 'ssh'],
  lldp: ['snmp', 'lldp'],
  custom: ['snmp'],
};

const PROFILE_LABELS: Record<string, string> = {
  quick: 'Quick sweep',
  deep: 'Deep inventory',
  'windows-wmi': 'Windows fleet',
  'network-snmp': 'Network gear',
  'linux-ssh': 'Linux servers',
  lldp: 'LLDP topology',
  custom: 'Custom',
};

const VALID_PROTOCOLS: Protocol[] = ['snmp', 'lldp', 'wmi', 'ssh'];

function normalizeProtocols(raw: unknown, profile: string): Protocol[] {
  const source = Array.isArray(raw) && raw.length ? raw : DEFAULT_PROTOCOLS[profile] ?? ['snmp'];
  const protocols = VALID_PROTOCOLS.filter((p) => source.includes(p));
  if (!protocols.length) throw new HttpError(400, 'Select at least one collection protocol (SNMP, LLDP, WMI or SSH).');
  // LLDP-MIB is read over SNMP, so an LLDP scan always needs the SNMP collector.
  if (protocols.includes('lldp') && !protocols.includes('snmp')) protocols.unshift('snmp');
  return protocols;
}

// ── Authentication ───────────────────────────────────────────

app.get('/api/auth/status', (req, res) => {
  res.json(getAuthStatus(req));
});

app.post('/api/auth/setup', (req, res) => {
  res.status(201).json(setupSession(req, res));
});

app.post('/api/auth/login', (req, res) => {
  res.json(loginSession(req, res));
});

app.post('/api/auth/logout', (req, res) => {
  logoutSession(req, res);
  res.json({ ok: true });
});

// The local Windows updater checks /api/health without signing in.
// Signed-out calls get a small heartbeat. Signed-in calls get full details.
app.get('/api/health', (req, res) => {
  if (!getAuthStatus(req).authenticated) {
    res.json({ ok: true, name: 'Sightline', time: new Date().toISOString() });
    return;
  }
  const overview = getOverviewData();
  res.json({
    ok: true,
    name: 'Sightline',
    counts: getDataCounts(),
    openFindings: overview.stats.openFindings,
    criticalFindings: overview.stats.criticalFindings,
    activeScans: overview.recentScans.filter((s) => s.status === 'running' || s.status === 'queued').length,
    protocolHealth: overview.protocolHealth,
    time: new Date().toISOString(),
  });
});

// The temporary Windows scanner service downloads its payload and posts results here.
// These routes use one-time deployment tokens because the service has no sign-in session.
app.get('/api/windows-scanner/:token/scanner.ps1', (req, res) => {
  const script = getWindowsScannerPayload(String(req.params.token), 'scanner.ps1');
  if (!script) throw new HttpError(404, 'Scanner deployment not found or expired.');
  res.setHeader('Cache-Control', 'no-store');
  res.type('text/plain; charset=utf-8').send(script);
});

app.get('/api/windows-scanner/:token/service.cs', (req, res) => {
  const source = getWindowsScannerPayload(String(req.params.token), 'service.cs');
  if (!source) throw new HttpError(404, 'Scanner deployment not found or expired.');
  res.setHeader('Cache-Control', 'no-store');
  res.type('text/plain; charset=utf-8').send(source);
});

app.post('/api/windows-scanner/:token/result', (req, res) => {
  const outcome = handleWindowsScannerResult(String(req.params.token), req.body);
  if (outcome.error) {
    res.status(outcome.status).json({ error: outcome.error });
    return;
  }
  res.json({ ok: true });
});

// The temporary Windows command agent downloads its script and posts results here.
// These routes use one-time deployment tokens because the agent has no sign-in session.
app.get('/api/windows-command/:token/agent.ps1', (req, res) => {
  const script = getWindowsCommandPayload(String(req.params.token));
  if (!script) throw new HttpError(404, 'Command agent not found or expired.');
  res.setHeader('Cache-Control', 'no-store');
  res.type('text/plain; charset=utf-8').send(script);
});

app.post('/api/windows-command/:token/result', (req, res) => {
  const outcome = handleWindowsCommandResult(String(req.params.token), req.body);
  if (outcome.error) {
    res.status(outcome.status).json({ error: outcome.error });
    return;
  }
  res.json({ ok: true });
});

app.use('/api', requireAuth);

// ── Account ──────────────────────────────────────────────────

app.patch('/api/account/password', (req, res) => {
  const body = req.body ?? {};
  const userId = req.authUser!.id;
  // Only the password changes. Existing self-edit checks stay in place, and the current session gets a new cookie.
  changeOwnPassword(userId, { currentPassword: body.currentPassword, password: body.password });
  refreshUserSession(req, res, userId);
  res.json({ ok: true });
});

app.patch('/api/account/theme', (req, res) => {
  const theme = setOwnTheme(req.authUser!.id, req.body?.theme);
  res.json({ ok: true, theme });
});

// ── Sites ────────────────────────────────────────────────────

app.get('/api/sites', requireAnyPermission(['inventory.view', 'users.manage']), (_req, res) => {
  res.json({ items: listSites() });
});

function validateSiteName(value: unknown, excludeId?: string): string {
  const name = str(value, 80).replace(/\s+/g, ' ').trim();
  if (!name) throw new HttpError(400, 'Site name is required.');
  if (findSiteByName(name, excludeId)) throw new HttpError(400, 'A site with this name already exists.');
  return name;
}

app.post('/api/sites', requirePermission('users.manage'), (req, res) => {
  const name = validateSiteName(req.body?.name);
  const site = createSite(name);
  addActivity('system', 'Site created', name);
  res.status(201).json({ site });
});

app.patch('/api/sites/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getSite(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Site not found.');
  const name = validateSiteName(req.body?.name, existing.id);
  const site = updateSite(existing.id, name)!;
  addActivity('system', 'Site updated', existing.name === name ? name : `${existing.name} → ${name}`);
  res.json({ site });
});

app.delete('/api/sites/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getSite(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Site not found.');
  if (existing.assetCount > 0) {
    throw new HttpError(409, `This site is assigned to ${existing.assetCount} asset${existing.assetCount === 1 ? '' : 's'}. Move those assets before deleting it.`);
  }
  deleteSite(existing.id);
  addActivity('system', 'Site deleted', existing.name);
  res.json({ ok: true });
});

// ── People ───────────────────────────────────────────────────

app.get('/api/people', requireAnyPermission(['inventory.view', 'users.manage']), (_req, res) => {
  res.json({ items: listPeople() });
});

function validatePersonName(value: unknown, excludeId?: string): string {
  const name = str(value, 120).replace(/\s+/g, ' ').trim();
  if (!name) throw new HttpError(400, 'Person name is required.');
  if (findPersonByName(name, excludeId)) throw new HttpError(400, 'A person with this name already exists.');
  return name;
}

app.post('/api/people', requirePermission('users.manage'), (req, res) => {
  const name = validatePersonName(req.body?.name);
  const person = createPerson(name);
  addActivity('system', 'Person added', name);
  res.status(201).json({ person });
});

app.patch('/api/people/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getPerson(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Person not found.');
  const name = validatePersonName(req.body?.name, existing.id);
  const person = updatePerson(existing.id, name)!;
  addActivity('system', 'Person updated', existing.name === name ? name : `${existing.name} → ${name}`);
  res.json({ person });
});

app.delete('/api/people/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getPerson(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Person not found.');
  deletePerson(existing.id);
  addActivity('system', 'Person deleted', existing.name);
  res.json({ ok: true });
});

// ── Departments ──────────────────────────────────────────────

app.get('/api/departments', requireAnyPermission(['inventory.view', 'users.manage']), (_req, res) => {
  res.json({ items: listDepartments() });
});

function validateDepartmentName(value: unknown, excludeId?: string): string {
  const name = str(value, 120).replace(/\s+/g, ' ').trim();
  if (!name) throw new HttpError(400, 'Department name is required.');
  if (findDepartmentByName(name, excludeId)) throw new HttpError(400, 'A department with this name already exists.');
  return name;
}

app.post('/api/departments', requirePermission('users.manage'), (req, res) => {
  const name = validateDepartmentName(req.body?.name);
  const department = createDepartment(name);
  addActivity('system', 'Department created', name);
  res.status(201).json({ department });
});

app.patch('/api/departments/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getDepartment(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Department not found.');
  const name = validateDepartmentName(req.body?.name, existing.id);
  const department = updateDepartment(existing.id, name)!;
  addActivity('system', 'Department updated', existing.name === name ? name : `${existing.name} → ${name}`);
  res.json({ department });
});

app.delete('/api/departments/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getDepartment(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Department not found.');
  deleteDepartment(existing.id);
  addActivity('system', 'Department deleted', existing.name);
  res.json({ ok: true });
});

// ── Manufacturers ────────────────────────────────────────────

app.get('/api/manufacturers', requireAnyPermission(['inventory.view', 'users.manage']), (_req, res) => {
  res.json({ items: listManufacturers() });
});

function validateManufacturerName(value: unknown, excludeId?: string): string {
  const name = str(value, 200).replace(/\s+/g, ' ').trim();
  if (!name) throw new HttpError(400, 'Manufacturer name is required.');
  if (findManufacturerByName(name, excludeId)) throw new HttpError(400, 'A manufacturer with this name already exists.');
  return name;
}

app.post('/api/manufacturers', requirePermission('users.manage'), (req, res) => {
  const name = validateManufacturerName(req.body?.name);
  const manufacturer = createManufacturer(name);
  addActivity('system', 'Manufacturer created', name);
  res.status(201).json({ manufacturer });
});

app.patch('/api/manufacturers/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getManufacturer(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Manufacturer not found.');
  const name = validateManufacturerName(req.body?.name, existing.id);
  const manufacturer = updateManufacturer(existing.id, name)!;
  addActivity('system', 'Manufacturer updated', existing.name === name ? name : `${existing.name} → ${name}`);
  res.json({ manufacturer });
});

app.delete('/api/manufacturers/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getManufacturer(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Manufacturer not found.');
  deleteManufacturer(existing.id);
  addActivity('system', 'Manufacturer deleted', existing.name);
  res.json({ ok: true });
});

// ── Categories ───────────────────────────────────────────────

app.get('/api/categories', requirePermission('inventory.view'), (_req, res) => {
  res.json({ items: listCategories() });
});

function validateCategoryName(value: unknown, excludeId?: string): string {
  const name = str(value, 60).replace(/\s+/g, ' ').trim();
  if (!name) throw new HttpError(400, 'Category name is required.');
  if (findCategoryByName(name, excludeId)) throw new HttpError(400, 'A category with this name already exists.');
  return name;
}

app.post('/api/categories', requirePermission('inventory.manage'), (req, res) => {
  const name = validateCategoryName(req.body?.name);
  const category = createCategory(name);
  addActivity('system', 'Category created', name);
  res.status(201).json({ category });
});

app.patch('/api/categories/:id', requirePermission('inventory.manage'), (req, res) => {
  const existing = getCategory(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Category not found.');
  const name = validateCategoryName(req.body?.name, existing.id);
  const category = updateCategoryName(existing.id, name)!;
  addActivity('system', 'Category updated', existing.name === name ? name : `${existing.name} → ${name}`);
  res.json({ category });
});

app.delete('/api/categories/:id', requirePermission('inventory.manage'), (req, res) => {
  const existing = getCategory(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Category not found.');
  if (existing.builtIn) throw new HttpError(409, 'Built-in categories cannot be deleted. Rename it instead.');
  if (existing.assetCount > 0) {
    throw new HttpError(409, `This category is used by ${existing.assetCount} asset${existing.assetCount === 1 ? '' : 's'}. Move those assets to another category before deleting it.`);
  }
  deleteCategory(existing.id);
  addActivity('system', 'Category deleted', existing.name);
  res.json({ ok: true });
});

// ── Device types ─────────────────────────────────────────────

app.get('/api/device-types', requireAnyPermission(['inventory.view', 'users.manage']), (_req, res) => {
  res.json({ items: listDeviceTypes() });
});

function validateDeviceTypeLabel(value: unknown, excludeId?: string): string {
  const label = str(value, 60).replace(/\s+/g, ' ').trim();
  if (!label) throw new HttpError(400, 'Device type name is required.');
  if (findDeviceTypeByLabel(label, excludeId)) throw new HttpError(400, 'A device type with this name already exists.');
  return label;
}

app.post('/api/device-types', requirePermission('users.manage'), (req, res) => {
  const label = validateDeviceTypeLabel(req.body?.label ?? req.body?.name);
  const deviceType = createDeviceType(label);
  addActivity('system', 'Device type created', label);
  res.status(201).json({ deviceType });
});

app.patch('/api/device-types/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getDeviceType(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Device type not found.');
  const label = validateDeviceTypeLabel(req.body?.label ?? req.body?.name, existing.id);
  const deviceType = updateDeviceTypeLabel(existing.id, label)!;
  addActivity('system', 'Device type updated', existing.label === label ? label : `${existing.label} → ${label}`);
  res.json({ deviceType });
});

app.delete('/api/device-types/:id', requirePermission('users.manage'), (req, res) => {
  const existing = getDeviceType(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Device type not found.');
  if (existing.builtIn) throw new HttpError(409, 'Built-in device types cannot be deleted. Rename it instead.');
  if (existing.assetCount > 0) {
    throw new HttpError(409, `This device type is used by ${existing.assetCount} asset${existing.assetCount === 1 ? '' : 's'}. Reassign those assets before deleting it.`);
  }
  deleteDeviceType(existing.id);
  addActivity('system', 'Device type deleted', existing.label);
  res.json({ ok: true });
});

// ── Overview ─────────────────────────────────────────────────

app.get('/api/overview', requirePermission('inventory.view'), (_req, res) => {
  res.json(getOverviewData());
});

// ── Assets ───────────────────────────────────────────────────

function mergeFilterNames(primary: string[], extra: string[]): string[] {
  const names = new Map<string, string>();
  for (const raw of [...primary, ...extra]) {
    const name = raw.trim();
    if (name && !names.has(name.toLowerCase())) names.set(name.toLowerCase(), name);
  }
  return Array.from(names.values())
    .filter((name) => name.toLowerCase() !== 'unassigned')
    .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
}

function distinctAssetValues(column: 'department' | 'manufacturer'): string[] {
  const rows = db.prepare(`SELECT DISTINCT ${column} AS value FROM assets WHERE ${column} IS NOT NULL AND TRIM(${column}) != ''`).all() as { value: string }[];
  return rows.map((row) => row.value);
}

app.get('/api/assets/meta', requirePermission('inventory.view'), (_req, res) => {
  const locations = (db.prepare("SELECT DISTINCT location FROM assets WHERE location IS NOT NULL AND location != '' ORDER BY location").all() as { location: string }[]).map((r) => r.location);
  const types = (db.prepare('SELECT type, COUNT(*) AS count FROM assets GROUP BY type').all() as { type: string; count: number }[]);
  const sites = listSites().map((site) => ({ id: site.id, name: site.name }));
  const people = listPeople().map((person) => person.name);
  const departments = mergeFilterNames(listDepartments().map((department) => department.name), distinctAssetValues('department'));
  const manufacturers = mergeFilterNames(listManufacturers().map((manufacturer) => manufacturer.name), distinctAssetValues('manufacturer'));
  const deviceTypes = listDeviceTypes().map((type) => ({ key: type.key, label: type.label }));
  const categories = listCategories().map((category) => ({ id: category.id, name: category.name }));
  res.json({ locations, types, sites, people, departments, manufacturers, deviceTypes, categories });
});

function exportQuery(req: Request): AssetQuery {
  return {
    search: str(req.query.search, 120) || undefined,
    category: str(req.query.category, 40) || undefined,
    type: str(req.query.type, 60) || undefined,
    status: str(req.query.status, 20) || undefined,
    source: str(req.query.source, 20) || undefined,
    location: str(req.query.location, 80) || undefined,
    department: str(req.query.department, 120) || undefined,
    manufacturer: str(req.query.manufacturer, 200) || undefined,
    site: str(req.query.site, 80) || undefined,
    criticality: str(req.query.criticality, 20) || undefined,
    restart: str(req.query.restart, 20) || undefined,
    sort: str(req.query.sort, 30) || undefined,
    order: str(req.query.order, 8) || undefined,
    pageSize: 100000,
    page: 1,
  };
}

function csvCell(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

app.get('/api/export/assets.csv', requirePermission('inventory.view'), (req, res) => {
  const { items, total } = listAssets(exportQuery(req));
  const headers = [
    'Asset ID', 'Hostname', 'IP address', 'MAC address', 'Type', 'Manufacturer', 'Model', 'Serial', 'OS', 'OS version',
    'Logged-on user', 'Installed apps', 'Firmware', 'Status', 'Criticality', 'Location', 'Site', 'Department', 'Assigned to', 'Subnet', 'VLAN', 'Gateway', 'Sources',
    'Open ports', 'Tags', 'Cloud provider', 'Cloud region', 'Instance type', 'First seen', 'Last seen', 'Notes',
  ];
  const rows = items.map((a) => [
    a.id, a.hostname, a.ip, a.mac, TYPE_LABELS[a.type] ?? a.type, a.manufacturer, a.model, a.serial, a.os, a.osVersion, a.loggedOnUser,
    (a.installedApps ?? []).map((app) => `${app.name}${app.version ? ` ${app.version}` : ''}`).join('; '), a.firmware,
    a.status, a.criticality, a.location, a.siteName ?? '', a.department, a.owner, a.subnet, a.vlan, a.gateway, a.sources.join('; '),
    a.openPorts.map((p) => `${p.port}/${p.protocol} ${p.service}`).join('; '), a.tags.join('; '), a.cloudProvider, a.cloudRegion, a.instanceType,
    a.firstSeen, a.lastSeen, a.notes.replace(/\s+/g, ' '),
  ]);
  const csv = [headers, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n');
  const date = new Date().toISOString().slice(0, 10);
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="sightline-inventory-${date}.csv"`);
  res.setHeader('X-Total-Count', String(total));
  res.send(`\uFEFF${csv}\r\n`);
});

app.get('/api/export/assets.json', requirePermission('inventory.view'), (req, res) => {
  const { items, total } = listAssets(exportQuery(req));
  const date = new Date().toISOString().slice(0, 10);
  res.setHeader('Content-Disposition', `attachment; filename="sightline-inventory-${date}.json"`);
  res.json({
    exportedAt: new Date().toISOString(),
    generator: 'Sightline agentless inventory',
    count: total,
    assets: items.map((asset) => ({ ...asset, siteName: asset.siteName ?? '' })),
  });
});

app.get('/api/assets', requirePermission('inventory.view'), (req, res) => {
  const query: AssetQuery = {
    search: str(req.query.search, 120) || undefined,
    category: str(req.query.category, 40) || undefined,
    type: str(req.query.type, 60) || undefined,
    status: str(req.query.status, 20) || undefined,
    source: str(req.query.source, 20) || undefined,
    location: str(req.query.location, 80) || undefined,
    department: str(req.query.department, 120) || undefined,
    manufacturer: str(req.query.manufacturer, 200) || undefined,
    site: str(req.query.site, 80) || undefined,
    criticality: str(req.query.criticality, 20) || undefined,
    restart: str(req.query.restart, 20) || undefined,
    sort: str(req.query.sort, 30) || undefined,
    order: str(req.query.order, 8) || undefined,
    page: Number(req.query.page) || 1,
    pageSize: Number(req.query.pageSize) || 12,
  };
  res.json(listAssets(query));
});

app.get('/api/assets/:id', requirePermission('inventory.view'), (req, res) => {
  const asset = getAsset(String(req.params.id));
  if (!asset) throw new HttpError(404, 'Asset not found.');
  const findings = listFindings({ assetId: asset.id });
  const activity = listActivity(200).filter((a) => a.assetId === asset.id).slice(0, 10);
  const lastScan = asset.lastScanId ? getScan(asset.lastScanId) : null;
  const manualState = getAssetManualState(asset.id);
  res.json({
    asset,
    findings,
    activity,
    lastScan,
    sshTerminalAvailable: isSshTerminalAvailable(asset.id),
    sshTerminalIdleTimeoutMs: resolveIdleTimeoutMs(),
    windowsCommandAvailable: isWindowsCommandAvailable(asset.id),
    ...manualState,
  });
});

app.post('/api/assets/:id/check-status', requirePermission('inventory.manage'), asyncRoute(async (req, res) => {
  const asset = getAsset(String(req.params.id));
  if (!asset) throw new HttpError(404, 'Asset not found.');
  const result = await pingAssetStatus(asset);
  const updated = result.asset ?? asset;
  res.json({ ...result, asset: updated, ...getAssetManualState(updated.id) });
}));

app.get('/api/assets/:id/device-image', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const asset = getAsset(String(req.params.id));
  if (!asset) throw new HttpError(404, 'Asset not found.');
  const key = deviceImageKey(asset.manufacturer, asset.model);
  if (!key) {
    res.json({ image: null });
    return;
  }
  const cached = getAssetDeviceImage(asset.id);
  if (cached && cached.key === key) {
    res.json({ image: cached });
    return;
  }
  if (hasRecentDeviceImageFailure(asset.id, key)) {
    res.json({ image: null });
    return;
  }
  const found = await findDeviceImage(asset.manufacturer, asset.model);
  const image = found ? { key, ...found } : null;
  if (image) {
    setAssetDeviceImage(asset.id, image);
    forgetDeviceImageFailure(asset.id);
  } else {
    rememberDeviceImageFailure(asset.id, key);
  }
  res.json({ image });
}));

app.post('/api/assets/:id/ssh-terminal', requirePermission('inventory.manage'), asyncRoute(async (req, res) => {
  const result = await createSshTerminalTicket(String(req.params.id), activityActor(req));
  if (!result.ok) throw new HttpError(result.status, result.message);
  const { ok: _ok, ...session } = result;
  res.status(201).json(session);
}));

const BASIC_ASSET_EDIT_FIELDS = new Set(['type', 'categoryId', 'criticality', 'status', 'owner', 'location', 'siteId', 'department', 'notes', 'tags']);

const ASSET_FIELD_LABELS: Record<string, string> = {
  externalId: 'External ID', hostname: 'Hostname', ip: 'IP address', mac: 'MAC address', type: 'Type',
  manufacturer: 'Manufacturer', model: 'Model', serial: 'Serial', os: 'OS', osVersion: 'OS version',
  loggedOnUser: 'Logged-on user', firmware: 'Firmware', status: 'Status', criticality: 'Criticality',
  location: 'Location', siteId: 'Site', department: 'Department', owner: 'Assigned to', subnet: 'Subnet', vlan: 'VLAN',
  gateway: 'Gateway', uptimeHours: 'Uptime hours', cpuModel: 'CPU model', cpuCores: 'CPU threads',
  memoryGb: 'Memory (GB)', memoryModules: 'Memory modules', diskGb: 'Storage (GB)', openPorts: 'Open services', tags: 'Tags', notes: 'Notes',
  cloudProvider: 'Cloud provider', cloudRegion: 'Cloud region', cloudAccountId: 'Cloud account ID', instanceType: 'Instance type', categoryId: 'Category',
};

function describeActivityValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return 'empty';
  return JSON.stringify(value);
}

function describeAssetChanges(changed: string[], before: any, after: any): string {
  return changed.map((field) => {
    if (field === 'siteId') return `Site: ${describeActivityValue(before.siteName)} → ${describeActivityValue(after.siteName)}`;
    if (field === 'categoryId') {
      const name = (id: unknown) => (typeof id === 'string' && id ? getCategory(id)?.name ?? id : null);
      return `Category: ${describeActivityValue(name(before.categoryId))} → ${describeActivityValue(name(after.categoryId))}`;
    }
    return `${ASSET_FIELD_LABELS[field] ?? field}: ${describeActivityValue(before[field])} → ${describeActivityValue(after[field])}`;
  }).join('; ');
}

function activityActor(req: Request): string {
  return req.authUser?.displayName?.trim() || req.authUser?.username || 'Unknown user';
}

function withActivityActor(detail: string, req: Request, action = 'Edited by'): string {
  const actor = activityActor(req);
  return detail ? `${detail} · ${action} ${actor}` : `${action} ${actor}`;
}

const ADMIN_TEXT_LIMITS: Record<string, number> = {
  externalId: 240, ip: 120, mac: 64, manufacturer: 200, model: 200, serial: 200, os: 200, osVersion: 120,
  loggedOnUser: 200, firmware: 200, location: 120, department: 120, owner: 120, subnet: 64, vlan: 64,
  gateway: 120, cpuModel: 200, cloudProvider: 80, cloudRegion: 80, cloudAccountId: 200, instanceType: 120,
};

const ADMIN_NUMBER_FIELDS: { key: 'uptimeHours' | 'cpuCores' | 'memoryGb' | 'diskGb'; label: string; integer?: boolean }[] = [
  { key: 'uptimeHours', label: 'uptime hours', integer: true },
  { key: 'cpuCores', label: 'CPU threads', integer: true },
  { key: 'memoryGb', label: 'memory' },
  { key: 'diskGb', label: 'storage' },
];

app.post('/api/assets', requirePermission('inventory.manage'), (req, res) => {
  const body = req.body ?? {};
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.');
  }
  if (body.hostname === undefined || body.hostname === null) throw new HttpError(400, 'Hostname is required.');
  if (typeof body.hostname !== 'string') throw new HttpError(400, 'Hostname must be text.');
  const hostname = str(body.hostname, 255);
  if (!hostname) throw new HttpError(400, 'Hostname is required.');
  const type = body.type === undefined ? 'unknown' : body.type;
  if (typeof type !== 'string' || !isKnownAssetType(type)) throw new HttpError(400, 'Invalid asset type.');
  const status = body.status === undefined ? 'unknown' : body.status;
  if (!STATUSES.includes(status)) throw new HttpError(400, 'Invalid status.');
  const criticality = body.criticality === undefined ? 'medium' : body.criticality;
  if (!CRITICALITIES.includes(criticality)) throw new HttpError(400, 'Invalid criticality.');
  const input: AssetInput = { hostname, type: type as AssetType, status: status as AssetStatus, criticality: criticality as Criticality };
  if ('categoryId' in body && body.categoryId !== null && body.categoryId !== undefined) {
    if (typeof body.categoryId !== 'string' || !getCategory(body.categoryId)) throw new HttpError(400, 'Choose a valid category.');
    input.categoryId = body.categoryId;
  }
  for (const key of Object.keys(ADMIN_TEXT_LIMITS) as (keyof AssetInput & string)[]) {
    if (!(key in body)) continue;
    if (body[key] !== null && typeof body[key] !== 'string') throw new HttpError(400, `Invalid ${key}.`);
    const text = body[key] === null ? '' : str(body[key], ADMIN_TEXT_LIMITS[key]);
    if (text) (input as any)[key] = text;
  }
  let siteId: string | null = null;
  if ('siteId' in body) {
    if (body.siteId !== null && typeof body.siteId !== 'string') throw new HttpError(400, 'Choose a valid site.');
    siteId = body.siteId === null ? null : str(body.siteId, 80) || null;
    if (siteId && !getSite(siteId)) throw new HttpError(400, 'Choose a valid site.');
  }
  for (const field of ADMIN_NUMBER_FIELDS) {
    if (!(field.key in body)) continue;
    const value = body[field.key];
    if (value === null || value === '') continue;
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || (field.integer && !Number.isInteger(value))) {
      throw new HttpError(400, `Invalid ${field.label}.`);
    }
    (input as any)[field.key] = value;
  }
  if ('notes' in body) {
    if (typeof body.notes !== 'string') throw new HttpError(400, 'Notes must be text.');
    input.notes = body.notes.slice(0, 4000);
  }
  if ('tags' in body) {
    if (!Array.isArray(body.tags) || body.tags.some((t: unknown) => typeof t !== 'string')) throw new HttpError(400, 'Tags must be a list of text values.');
    input.tags = Array.from(new Set((body.tags as string[]).map((t) => t.trim().toLowerCase().slice(0, 32)).filter(Boolean))).slice(0, 16);
  }
  const asset = createManualAsset({ ...input, siteId });
  addActivity('asset', `${asset.hostname} added manually`, withActivityActor('Manually entered asset', req, 'Added by'), asset.id);
  res.status(201).json({ asset });
});

app.patch('/api/assets/bulk', requirePermission('inventory.manage'), (req, res) => {
  const body = req.body ?? {};
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.');
  }
  const rawAssetIds: unknown = body.assetIds;
  if (!Array.isArray(rawAssetIds) || rawAssetIds.some((value: unknown) => typeof value !== 'string' || !value.trim())) {
    throw new HttpError(400, 'Choose at least one valid asset.');
  }
  const assetIds: string[] = Array.from(new Set(rawAssetIds.map((value: unknown) => (value as string).trim())));
  if (assetIds.length === 0) throw new HttpError(400, 'Select at least one asset.');
  if (assetIds.length > 500) throw new HttpError(400, 'Select 500 assets or fewer.');
  const rawSiteId: unknown = body.siteId;
  if (rawSiteId !== null && typeof rawSiteId !== 'string') {
    throw new HttpError(400, 'Choose a valid site, or null to set assets to Unassigned.');
  }
  const siteId = typeof rawSiteId === 'string' ? rawSiteId.trim() : '';
  const site = siteId ? getSite(siteId) : null;
  if (rawSiteId !== null && !site) throw new HttpError(400, 'Choose a valid site, or null to set assets to Unassigned.');
  const targetSiteId = site?.id ?? null;
  const assets = assetIds.map((id) => getAsset(id));
  if (assets.some((asset) => !asset)) throw new HttpError(404, 'Asset not found.');
  let updated = 0;
  for (const existing of assets) {
    if (!existing || (existing.siteId ?? null) === targetSiteId) continue;
    const next = updateAssetDetails(existing.id, { siteId: targetSiteId });
    if (!next) continue;
    updated += 1;
    addActivity('asset', `${existing.hostname} updated`, withActivityActor(describeAssetChanges(['siteId'], existing, next), req), existing.id);
  }
  res.json({ ok: true, updated, site: site ? { id: site.id, name: site.name } : null });
});

app.patch('/api/assets/:id', requirePermission('inventory.manage'), (req, res) => {
  const existing = getAsset(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Asset not found.');
  const body = req.body ?? {};
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new HttpError(400, 'Request body must be a JSON object.');
  }
  const isAdministrator = !!req.authUser?.permissions.includes('users.manage');
  if (!isAdministrator && Object.keys(body).some((key) => !BASIC_ASSET_EDIT_FIELDS.has(key))) {
    throw new HttpError(403, 'Only administrators can edit these asset fields.');
  }
  const patch: AssetDetailsPatch = {};
  if ('hostname' in body) {
    if (typeof body.hostname !== 'string') throw new HttpError(400, 'Hostname must be text.');
    const hostname = str(body.hostname, 255);
    if (!hostname) throw new HttpError(400, 'Hostname is required.');
    patch.hostname = hostname;
  }
  if ('type' in body) {
    if (typeof body.type !== 'string' || !isKnownAssetType(body.type)) throw new HttpError(400, 'Invalid asset type.');
    patch.type = body.type as AssetType;
  }
  if ('categoryId' in body) {
    if (typeof body.categoryId !== 'string' || !getCategory(body.categoryId)) throw new HttpError(400, 'Choose a valid category.');
    patch.categoryId = body.categoryId;
  }
  if ('criticality' in body) {
    if (!CRITICALITIES.includes(body.criticality)) throw new HttpError(400, 'Invalid criticality.');
    patch.criticality = body.criticality as Criticality;
  }
  if ('status' in body) {
    if (!STATUSES.includes(body.status)) throw new HttpError(400, 'Invalid status.');
    patch.status = body.status as AssetStatus;
  }
  for (const key of Object.keys(ADMIN_TEXT_LIMITS) as (keyof AssetDetailsPatch)[]) {
    if (!(key in body)) continue;
    if (body[key] !== null && typeof body[key] !== 'string') throw new HttpError(400, `Invalid ${key}.`);
    patch[key] = (body[key] === null ? null : str(body[key], ADMIN_TEXT_LIMITS[key]) || null) as any;
  }
  if ('siteId' in body) {
    if (body.siteId !== null && typeof body.siteId !== 'string') throw new HttpError(400, 'Choose a valid site.');
    const siteId = body.siteId === null ? null : str(body.siteId, 80) || null;
    if (siteId && !getSite(siteId)) throw new HttpError(400, 'Choose a valid site.');
    patch.siteId = siteId;
  }
  for (const field of ADMIN_NUMBER_FIELDS) {
    if (!(field.key in body)) continue;
    const value = body[field.key];
    if (value === null) {
      patch[field.key] = null;
      continue;
    }
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || (field.integer && !Number.isInteger(value))) {
      throw new HttpError(400, `Invalid ${field.label}.`);
    }
    patch[field.key] = value;
  }
  if ('notes' in body) {
    if (typeof body.notes !== 'string') throw new HttpError(400, 'Notes must be text.');
    patch.notes = body.notes.slice(0, 4000);
  }
  if ('openPorts' in body) {
    if (!Array.isArray(body.openPorts)) throw new HttpError(400, 'Open services must be a list.');
    if (body.openPorts.length > 200) throw new HttpError(400, 'Too many open services.');
    const ports: PortInfo[] = [];
    for (const raw of body.openPorts) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new HttpError(400, 'Each open service must be an object.');
      const item = raw as Record<string, unknown>;
      const port = Number(item.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new HttpError(400, 'Service port must be a whole number from 1 to 65535.');
      if (item.protocol !== 'tcp' && item.protocol !== 'udp') throw new HttpError(400, 'Service protocol must be tcp or udp.');
      if (typeof item.service !== 'string' || !item.service.trim()) throw new HttpError(400, 'Service name is required.');
      if (item.product !== undefined && item.product !== null && typeof item.product !== 'string') throw new HttpError(400, 'Service product must be text.');
      if (item.exposed !== undefined && item.exposed !== null && typeof item.exposed !== 'boolean') throw new HttpError(400, 'Service exposed must be true or false.');
      ports.push({
        port,
        protocol: item.protocol,
        service: str(item.service, 80),
        ...(typeof item.product === 'string' && item.product.trim() ? { product: str(item.product, 160) } : {}),
        ...(item.exposed === true ? { exposed: true } : {}),
      });
    }
    patch.openPorts = normalizeOpenPorts(ports);
  }
  if ('memoryModules' in body) {
    if (!Array.isArray(body.memoryModules)) throw new HttpError(400, 'Memory modules must be a list.');
    if (body.memoryModules.length > 64) throw new HttpError(400, 'Too many memory modules.');
    const modules = [];
    for (const raw of body.memoryModules) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new HttpError(400, 'Each memory module must be an object.');
      const item = raw as Record<string, unknown>;
      if (typeof item.slot !== 'string' || !item.slot.trim()) throw new HttpError(400, 'Memory module slot is required.');
      if (item.capacityGb !== null && item.capacityGb !== undefined && (typeof item.capacityGb !== 'number' || !Number.isFinite(item.capacityGb) || item.capacityGb < 0)) {
        throw new HttpError(400, 'Memory module capacity must be a non-negative number or empty.');
      }
      if (typeof item.inUse !== 'boolean') throw new HttpError(400, 'Memory module inUse must be true or false.');
      modules.push({
        slot: str(item.slot, 120),
        capacityGb: typeof item.capacityGb === 'number' ? item.capacityGb : null,
        inUse: item.inUse,
      });
    }
    patch.memoryModules = normalizeMemoryModules(modules);
  }
  if ('tags' in body) {
    if (!Array.isArray(body.tags) || body.tags.some((t: unknown) => typeof t !== 'string')) throw new HttpError(400, 'Tags must be a list of text values.');
    patch.tags = Array.from(new Set((body.tags as string[]).map((t) => t.trim().toLowerCase().slice(0, 32)).filter(Boolean))).slice(0, 16);
  }
  const updated = updateAssetDetails(existing.id, patch);
  const changed = Object.keys(patch).filter((k) => JSON.stringify((existing as any)[k]) !== JSON.stringify((updated as any)[k]));
  if (changed.length) addActivity('asset', `${existing.hostname} updated`, withActivityActor(describeAssetChanges(changed, existing, updated), req), existing.id);
  res.json({ asset: updated, ...getAssetManualState(existing.id) });
});

app.post('/api/assets/:id/pending-changes/:field/:action', requirePermission('inventory.manage'), (req, res) => {
  const existing = getAsset(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Asset not found.');
  const action = String(req.params.action);
  if (action !== 'accept' && action !== 'dismiss') throw new HttpError(400, 'Action must be accept or dismiss.');
  const field = String(req.params.field);
  const pendingChange = getAssetManualState(existing.id).pendingChanges.find((entry) => entry.field === field);
  const state = resolveAssetPendingChange(existing.id, field, action);
  if (!state) throw new HttpError(404, 'Pending scan change not found.');
  const asset = getAsset(existing.id)!;
  if (action === 'accept') {
    const detail = pendingChange
      ? `${ASSET_FIELD_LABELS[field] ?? field}: ${describeActivityValue(pendingChange.currentValue)} → ${describeActivityValue(pendingChange.scannedValue)}`
      : `Applied scanned value for ${field}`;
    addActivity('asset', `${asset.hostname} scan change applied`, withActivityActor(detail, req), asset.id);
  } else addActivity('asset', `${asset.hostname} manual value kept`, withActivityActor(`Kept manual value for ${field}`, req), asset.id);
  res.json({ asset, ...state });
});

async function resolveAssetPrivateTarget(asset: Asset, privateMessage: string, rangeMessage: string): Promise<string> {
  const targets = assetConnectionTargets(asset);
  if (!targets.length) throw new HttpError(400, 'This asset has no IP address or hostname to connect to.');
  let lastError: Error | null = null;
  for (const target of targets) {
    try {
      const resolved = await resolveTargets(target, { privateOnly: true, privateMessage });
      if (resolved.kind === 'cidr' || resolved.kind === 'range') throw new Error(rangeMessage);
      return resolved.targets[0];
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
      if (!(lastError instanceof HostnameLookupError)) break;
    }
  }
  throw new HttpError(400, lastError?.message ?? 'Could not resolve the asset address.');
}

const POWER_ACTION_NAMES: Record<WindowsPowerAction, string> = { logoff: 'Log out', shutdown: 'Shut down', restart: 'Restart' };
const POWER_ACTIONS: WindowsPowerAction[] = ['logoff', 'shutdown', 'restart'];

app.post('/api/assets/:id/power', requirePermission('inventory.manage'), asyncRoute(async (req, res) => {
  const existing = getAsset(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Asset not found.');
  const action = str(req.body?.action, 20) as WindowsPowerAction;
  if (!POWER_ACTIONS.includes(action)) throw new HttpError(400, 'Action must be logoff, shutdown or restart.');
  if (!/windows/i.test(`${existing.os ?? ''} ${existing.osVersion ?? ''}`)) {
    throw new HttpError(400, 'Power actions are only available for Windows computers.');
  }
  if (existing.isDemo) throw new HttpError(400, 'Sample assets cannot run power actions. Scan a real Windows computer first.');
  const target = await resolveAssetPrivateTarget(
    existing,
    'Power actions are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. Hostnames must resolve to private IPv4 addresses.',
    'Enter a single target IPv4 address or hostname for this power action.',
  );
  const credentialId = str(req.body?.credentialId, 80) || undefined;
  const label = POWER_ACTION_NAMES[action];
  try {
    const result = await runAssetPowerAction(existing, target, action, credentialId);
    addActivity(
      'asset',
      `${label} request sent to ${existing.hostname}`,
      withActivityActor(`WMI profile: ${result.credentialName}${existing.ip ? ` · ${existing.ip}` : ''}`, req, 'Requested by'),
      existing.id,
    );
    res.json({ ok: true, action, message: result.message });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (err instanceof WindowsPowerActionError && err.status === 502) {
      addActivity('asset', `${label} request failed for ${existing.hostname}`, withActivityActor(message.slice(0, 240), req, 'Requested by'), existing.id);
    }
    throw new HttpError(err instanceof WindowsPowerActionError ? err.status : 502, message);
  }
}));

const COMMAND_SHELL_LABELS: Record<WindowsCommandShell, string> = { powershell: 'PowerShell', cmd: 'Command Prompt' };

app.post('/api/assets/:id/windows-command', requirePermission('inventory.manage'), asyncRoute(async (req, res) => {
  const existing = getAsset(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Asset not found.');
  if (!/windows/i.test(`${existing.os ?? ''} ${existing.osVersion ?? ''}`)) {
    throw new HttpError(400, 'Commands are only available for Windows computers.');
  }
  if (existing.isDemo) throw new HttpError(400, 'Sample assets cannot run commands. Scan a real Windows computer first.');
  const shell = str(req.body?.shell, 20) as WindowsCommandShell;
  if (shell !== 'powershell' && shell !== 'cmd') {
    throw new HttpError(400, 'Shell must be powershell or cmd.');
  }
  const command = typeof req.body?.command === 'string' ? req.body.command : '';
  if (!command.trim()) throw new HttpError(400, 'Enter a command to run.');
  if (command.length > 4000) throw new HttpError(400, 'Command is too long. Use 4000 characters or fewer.');
  if (command.includes('\u0000')) throw new HttpError(400, 'Command contains an unsupported character.');
  const target = await resolveAssetPrivateTarget(
    existing,
    'Commands are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. Hostnames must resolve to private IPv4 addresses.',
    'Enter a single target IPv4 address or hostname for this command.',
  );
  try {
    const result = await runAssetWindowsCommand(existing, target, shell, command);
    const shellLabel = COMMAND_SHELL_LABELS[shell];
    const outcome = result.timedOut ? 'timed out' : `exit code ${result.exitCode}`;
    const title = result.timedOut ? `${existing.hostname} command timed out` : `${existing.hostname} command completed`;
    addActivity(
      'asset',
      title,
      withActivityActor(`${shellLabel} · ${outcome} · ${result.durationMs} ms · discovery WMI profile: ${result.credentialName}${existing.ip ? ` · ${existing.ip}` : ''}`, req, 'Requested by'),
      existing.id,
    );
    res.json({ ok: true, ...result });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (err instanceof WindowsCommandError && err.status !== 502) {
      throw new HttpError(err.status, message);
    }
    addActivity('asset', `${existing.hostname} command failed`, withActivityActor(message.slice(0, 240), req, 'Requested by'), existing.id);
    throw new HttpError(err instanceof WindowsCommandError ? err.status : 502, message);
  }
}));

app.delete('/api/assets/:id', requirePermission('inventory.manage'), (req, res) => {
  const existing = getAsset(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Asset not found.');
  deleteAsset(existing.id);
  addActivity('asset', `${existing.hostname} removed`, withActivityActor(`Asset record deleted from inventory${existing.ip ? ` (${existing.ip})` : ''}`, req, 'Removed by'));
  res.json({ ok: true });
});

// ── Findings ─────────────────────────────────────────────────

app.get('/api/findings', requireAnyPermission(['inventory.view', 'findings.manage']), (req, res) => {
  const status = str(req.query.status, 20) || 'all';
  const severity = str(req.query.severity, 20) || 'all';
  const category = str(req.query.category, 80) || 'all';
  const assetId = str(req.query.assetId, 60) || undefined;
  const items = listFindings({ status, severity, category, assetId });
  const all = listFindings({});
  const countBy = (s: Severity) => all.filter((f) => f.status === 'open' && f.severity === s).length;
  res.json({
    items,
    total: items.length,
    summary: {
      open: all.filter((f) => f.status === 'open').length,
      resolved: all.filter((f) => f.status === 'resolved').length,
      critical: countBy('critical'), high: countBy('high'), medium: countBy('medium'), low: countBy('low'),
    },
    categories: Array.from(new Set(all.map((f) => f.category))).sort(),
  });
});

app.patch('/api/findings/:id', requirePermission('findings.manage'), (req, res) => {
  const status = str(req.body?.status, 20);
  if (status !== 'open' && status !== 'resolved') throw new HttpError(400, 'Status must be "open" or "resolved".');
  const existing = getFinding(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Finding not found.');
  const updated = setFindingStatus(existing.id, status);
  addActivity('finding', status === 'resolved' ? `Resolved: ${existing.title}` : `Reopened: ${existing.title}`, existing.assetHostname ? `${existing.assetHostname} · ${existing.category}` : existing.category, existing.assetId);
  res.json({ finding: updated });
});

// ── Scans ────────────────────────────────────────────────────

app.get('/api/scans', requireAnyPermission(['discovery.view', 'discovery.run']), (_req, res) => {
  const items = listScans(100);
  res.json({ items, active: items.filter((s) => s.status === 'running' || s.status === 'queued') });
});

app.get('/api/scans/:id', requireAnyPermission(['discovery.view', 'discovery.run']), (req, res) => {
  const scan = getScan(String(req.params.id));
  if (!scan) throw new HttpError(404, 'Scan not found.');
  res.json(scan);
});

app.post('/api/scans', requirePermission('discovery.run'), asyncRoute(async (req, res) => {
  const body = req.body ?? {};
  const target = required(body.target, 'Target', 253);
  const mode: ScanMode = body.mode === 'demo' ? 'demo' : 'live';
  const profile = Object.prototype.hasOwnProperty.call(PROFILE_LABELS, body.profile) ? body.profile : 'custom';
  const protocols = normalizeProtocols(body.protocols, profile);

  try {
    await resolveTargets(target, {
      privateOnly: mode === 'live',
      privateMessage: 'Live scans are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. Hostnames must resolve to private IPv4 addresses. Use Demo lab mode to preview with other addresses.',
    });
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Invalid target.');
  }

  const credentialIds: string[] = Array.isArray(body.credentialIds)
    ? Array.from(new Set<string>(body.credentialIds.filter((id: unknown): id is string => typeof id === 'string' && !!getCredential(id))))
    : [];
  const name = str(body.name, 80) || `${target} ${mode === 'demo' ? 'demo sweep' : 'sweep'}`;
  const scan = createScan({ name, target, profile, mode, protocols, credentialIds });
  addActivity('scan', `${mode === 'demo' ? 'Demo scan' : 'Scan'} started: ${scan.name}`, `${target} · ${protocols.map((p) => p.toUpperCase()).join(', ')} · ${PROFILE_LABELS[profile] ?? profile}`);
  startScan(scan.id);
  res.status(201).json({ scan: getScan(scan.id) });
}));

// ── Credentials ──────────────────────────────────────────────

app.get('/api/credentials', requireAnyPermission(['integrations.view', 'integrations.manage', 'discovery.run']), (_req, res) => {
  res.json({ items: listCredentials(), runtime: listConnectorRuntime() });
});

const KIND_PROTOCOL: Record<string, 'snmp' | 'ssh' | 'wmi'> = {
  snmp_v2c: 'snmp', snmp_v3: 'snmp', ssh_password: 'ssh', ssh_key: 'ssh', wmi: 'wmi',
};

app.post('/api/credentials', requirePermission('integrations.manage'), (req, res) => {
  const body = req.body ?? {};
  const name = required(body.name, 'Profile name', 80);
  const kind = str(body.kind, 20);
  if (!KIND_PROTOCOL[kind]) throw new HttpError(400, 'Choose a valid credential type.');
  const protocol = KIND_PROTOCOL[kind];
  const hostHint = str(body.hostHint, 253) || null;
  const usernameRaw = str(body.username, 120);
  const fields = body.fields && typeof body.fields === 'object' ? body.fields : {};
  const secretIn = body.secret && typeof body.secret === 'object' ? body.secret : {};
  const portRaw = Number(fields.port) || (kind === 'snmp_v2c' || kind === 'snmp_v3' ? 161 : kind === 'ssh_password' || kind === 'ssh_key' ? 22 : 0);
  if (portRaw && (portRaw < 1 || portRaw > 65535)) throw new HttpError(400, 'Port must be between 1 and 65535.');

  let username: string | null = usernameRaw || null;
  let summary = '';
  let meta: Record<string, string> = {};
  let secret: Record<string, string> = {};

  if (kind === 'snmp_v2c') {
    const community = required(secretIn.community, 'Community string', 200);
    meta = { port: String(portRaw || 161) };
    secret = { community };
    summary = `Community · ${maskSecret(community)}`;
  } else if (kind === 'snmp_v3') {
    username = required(usernameRaw, 'SNMPv3 username', 80);
    const securityLevel = ['noAuthNoPriv', 'authNoPriv', 'authPriv'].includes(fields.securityLevel) ? fields.securityLevel : 'authPriv';
    const authProtocols = ['md5', 'sha', 'sha224', 'sha256', 'sha384', 'sha512'];
    const privProtocols = ['des', 'aes', 'aes256b', 'aes256r'];
    const authProtocol = authProtocols.includes(fields.authProtocol) ? fields.authProtocol : 'sha';
    const privProtocol = privProtocols.includes(fields.privProtocol) ? fields.privProtocol : 'aes';
    if (securityLevel !== 'noAuthNoPriv') {
      secret.authKey = required(secretIn.authKey, 'Authentication key', 200);
    }
    if (securityLevel === 'authPriv') {
      secret.privKey = required(secretIn.privKey, 'Privacy key', 200);
    }
    meta = { port: String(portRaw || 161), securityLevel, authProtocol, privProtocol };
    summary = `${securityLevel} · ${authProtocol.toUpperCase()} / ${privProtocol.toUpperCase()}`;
  } else if (kind === 'ssh_password') {
    username = required(usernameRaw, 'Username', 80);
    const password = required(secretIn.password, 'Password', 300);
    meta = { port: String(portRaw || 22) };
    secret = { password };
    summary = 'Password authentication';
  } else if (kind === 'ssh_key') {
    username = required(usernameRaw, 'Username', 80);
    const privateKey = required(secretIn.privateKey, 'Private key', 12000);
    meta = { port: String(portRaw || 22) };
    secret = { privateKey, passphrase: str(secretIn.passphrase, 300) };
    summary = `Private key · ${secret.passphrase ? 'with passphrase' : 'no passphrase'}`;
  } else if (kind === 'wmi') {
    username = required(usernameRaw, 'Username', 120);
    const password = required(secretIn.password, 'Password', 300);
    const domain = str(fields.domain, 80);
    meta = { domain };
    secret = { password };
    summary = domain ? `Domain ${domain} · least privilege` : 'Local account · least privilege';
  }

  const credential = createCredential({ name, protocol, kind: kind as any, hostHint, username, summary, meta, secret });
  addActivity('system', 'Credential profile added', `${name} · ${protocol.toUpperCase()} · secrets encrypted at rest`);
  res.status(201).json({ credential });
});

app.delete('/api/credentials/:id', requirePermission('integrations.manage'), (req, res) => {
  const existing = getCredential(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Credential profile not found.');
  deleteCredential(existing.id);
  addActivity('system', 'Credential profile removed', existing.name);
  res.json({ ok: true });
});

app.post('/api/credentials/:id/test', requirePermission('integrations.manage'), async (req, res) => {
  try {
    const result = await runCredentialTest(String(req.params.id), str(req.body?.host, 253) || undefined);
    res.json({ ...result, credential: getCredential(String(req.params.id)) });
  } catch (err) {
    const status = err instanceof HttpError ? err.status : 400;
    res.status(status).json({ error: err instanceof Error ? err.message : String(err) });
  }
});

// ── Cloud accounts ───────────────────────────────────────────

app.get('/api/cloud', requireAnyPermission(['integrations.view', 'integrations.manage']), (_req, res) => {
  res.json({ items: listCloudAccounts(), runtime: listConnectorRuntime() });
});

function parseRegions(value: unknown): string[] {
  const raw = Array.isArray(value) ? value : typeof value === 'string' ? value.split(/[,\s]+/) : [];
  return Array.from(new Set(raw.map((r) => String(r).trim().toLowerCase()).filter((r) => /^[a-z0-9-]{2,32}$/.test(r)))).slice(0, 12);
}

app.post('/api/cloud', requirePermission('integrations.manage'), (req, res) => {
  const body = req.body ?? {};
  const provider = str(body.provider, 10) as CloudProvider;
  if (!['aws', 'azure', 'gcp'].includes(provider)) throw new HttpError(400, 'Choose AWS, Azure or Google Cloud.');
  const name = required(body.name, 'Account name', 80);
  const fields = body.fields && typeof body.fields === 'object' ? body.fields : {};
  const regions = parseRegions(body.regions);

  if (provider === 'aws') {
    const accessKeyId = required(fields.accessKeyId, 'Access key ID', 200);
    const secretAccessKey = required(fields.secretAccessKey, 'Secret access key', 300);
    const sessionToken = str(fields.sessionToken, 2000);
    if (!regions.length) regions.push('us-east-1');
    const accountId = str(body.accountId, 40) || 'AWS account';
    const account = createCloudAccount({
      provider, name, accountId, regions,
      summary: `Read-only IAM key · ${maskSecret(accessKeyId)}`,
      meta: { accessKeyHint: maskSecret(accessKeyId) },
      secret: { accessKeyId, secretAccessKey, ...(sessionToken ? { sessionToken } : {}) },
    });
    addActivity('cloud', 'Cloud account connected', `${name} · AWS · regions: ${regions.join(', ')}`);
    res.status(201).json({ account });
    return;
  }

  if (provider === 'azure') {
    const tenantId = required(fields.tenantId, 'Tenant ID', 100);
    const clientId = required(fields.clientId, 'Client ID', 100);
    const clientSecret = required(fields.clientSecret, 'Client secret', 400);
    const subscriptionId = required(fields.subscriptionId, 'Subscription ID', 100);
    const account = createCloudAccount({
      provider, name, accountId: subscriptionId, regions,
      summary: 'Reader role · App registration',
      meta: { tenantId, clientId, subscriptionId },
      secret: { tenantId, clientId, clientSecret, subscriptionId },
    });
    addActivity('cloud', 'Cloud account connected', `${name} · Azure subscription ${subscriptionId.slice(0, 8)}…`);
    res.status(201).json({ account });
    return;
  }

  const rawKey = fields.serviceAccountJson;
  let parsed: { client_email?: string; private_key?: string; project_id?: string };
  try {
    parsed = typeof rawKey === 'string' ? JSON.parse(rawKey) : rawKey ?? {};
  } catch {
    throw new HttpError(400, 'The service account key must be valid JSON. Paste the full JSON key file.');
  }
  if (!parsed.client_email || !parsed.private_key) throw new HttpError(400, 'The service account key is missing client_email or private_key.');
  const projectId = str(fields.projectId, 100) || str(parsed.project_id, 100);
  if (!projectId) throw new HttpError(400, 'Project ID is required.');
  const account = createCloudAccount({
    provider, name, accountId: projectId, regions: [],
    summary: 'Read-only service account · Compute Viewer',
    meta: { projectId, clientEmail: parsed.client_email },
    secret: { serviceAccountJson: JSON.stringify(parsed), projectId },
  });
  addActivity('cloud', 'Cloud account connected', `${name} · Google Cloud project ${projectId}`);
  res.status(201).json({ account });
});

app.delete('/api/cloud/:id', requirePermission('integrations.manage'), (req, res) => {
  const existing = getCloudAccount(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Cloud account not found.');
  deleteCloudAccount(existing.id);
  addActivity('cloud', 'Cloud account removed', existing.name);
  res.json({ ok: true });
});

app.post('/api/cloud/:id/sync', requirePermission('integrations.manage'), async (req, res) => {
  try {
    const result = await syncCloudAccount(String(req.params.id));
    res.json({ ok: true, ...result, account: getCloudAccount(String(req.params.id)) });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const status = /not found|sample cloud account/i.test(message) ? 400 : 502;
    res.status(status).json({ error: message });
  }
});

// ── Schedules ────────────────────────────────────────────────

app.get('/api/schedules', requireAnyPermission(['discovery.view', 'discovery.run']), (_req, res) => {
  res.json({ items: listSchedules() });
});

app.post('/api/schedules', requirePermission('discovery.run'), asyncRoute(async (req, res) => {
  const body = req.body ?? {};
  const target = required(body.target, 'Target', 253);
  const mode: ScanMode = body.mode === 'demo' ? 'demo' : 'live';
  const profile = Object.prototype.hasOwnProperty.call(PROFILE_LABELS, body.profile) ? body.profile : 'custom';
  const protocols = normalizeProtocols(body.protocols, profile);
  const cadence: Schedule['cadence'] = ['hourly', 'daily', 'weekly'].includes(body.cadence) ? body.cadence : 'daily';
  try {
    await resolveTargets(target, {
      privateOnly: mode === 'live',
      privateMessage: 'Scheduled live scans are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. Hostnames must resolve to private IPv4 addresses.',
    });
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Invalid target.');
  }
  const cadenceMs = cadence === 'hourly' ? 3600000 : cadence === 'weekly' ? 7 * 86400000 : 86400000;
  const schedule = createSchedule({
    name: str(body.name, 80) || `${target} ${cadence} sweep`, target, profile, mode, protocols, cadence,
    nextRun: new Date(Date.now() + cadenceMs).toISOString(),
  });
  addActivity('system', 'Schedule created', `${schedule.name} · ${cadence} · next run ${new Date(schedule.nextRun!).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' })}`);
  res.status(201).json({ schedule });
}));

app.patch('/api/schedules/:id', requirePermission('discovery.run'), (req, res) => {
  const body = req.body ?? {};
  if (typeof body.enabled !== 'boolean') throw new HttpError(400, 'enabled must be true or false.');
  const schedules = listSchedules();
  const existing = schedules.find((s) => s.id === String(req.params.id));
  if (!existing) throw new HttpError(404, 'Schedule not found.');
  if (existing.isDemo) throw new HttpError(400, 'This is a sample schedule. Create a new schedule to automate real scans.');
  let nextRun = existing.nextRun;
  const cadenceMs = existing.cadence === 'hourly' ? 3600000 : existing.cadence === 'weekly' ? 7 * 86400000 : 86400000;
  if (body.enabled && (!nextRun || new Date(nextRun).getTime() < Date.now())) nextRun = new Date(Date.now() + cadenceMs).toISOString();
  const schedule = updateSchedule(existing.id, { enabled: body.enabled, nextRun });
  res.json({ schedule });
});

app.delete('/api/schedules/:id', requirePermission('discovery.run'), (req, res) => {
  if (!deleteSchedule(String(req.params.id))) throw new HttpError(404, 'Schedule not found.');
  res.json({ ok: true });
});

// ── Website monitors ─────────────────────────────────────────

function parseMonitorUrl(value: unknown): string {
  try {
    return normalizeWebsiteUrl(typeof value === 'string' ? value : '');
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Enter a valid website URL.');
  }
}

function parseMonitorFrequency(value: unknown): number {
  const minutes = Number(value);
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
    throw new HttpError(400, 'Check frequency must be a whole number of minutes from 1 to 1440.');
  }
  return minutes;
}

app.get('/api/monitors', requirePermission('inventory.view'), (_req, res) => {
  res.json({ items: listWebsiteMonitors() });
});

app.get('/api/monitors/alerts', requirePermission('inventory.view'), (_req, res) => {
  res.json({
    alerts: listWebsiteAlerts(30),
    down: listDownWebsiteMonitors(),
    certificates: listWebsiteCertificateWarnings(),
  });
});

app.post('/api/monitors', requirePermission('inventory.manage'), (req, res) => {
  const body = req.body ?? {};
  const name = required(body.name, 'Monitor name', 80);
  const url = parseMonitorUrl(body.url);
  const frequencyMinutes = body.frequencyMinutes === undefined ? 5 : parseMonitorFrequency(body.frequencyMinutes);
  if ('enabled' in body && typeof body.enabled !== 'boolean') throw new HttpError(400, 'enabled must be true or false.');
  const enabled = body.enabled !== false;
  const monitor = createWebsiteMonitor({ name, url, frequencyMinutes, enabled });
  addActivity('system', 'Website monitor added', `${monitor.name} · ${monitor.url} · every ${monitor.frequencyMinutes} min`);
  res.status(201).json({ monitor });
});

app.patch('/api/monitors/:id', requirePermission('inventory.manage'), (req, res) => {
  const existing = getWebsiteMonitor(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Website monitor not found.');
  const body = req.body ?? {};
  const patch: Parameters<typeof updateWebsiteMonitor>[1] = {};
  if ('name' in body) patch.name = required(body.name, 'Monitor name', 80);
  if ('url' in body) patch.url = parseMonitorUrl(body.url);
  if ('frequencyMinutes' in body) patch.frequencyMinutes = parseMonitorFrequency(body.frequencyMinutes);
  if ('enabled' in body) {
    if (typeof body.enabled !== 'boolean') throw new HttpError(400, 'enabled must be true or false.');
    patch.enabled = body.enabled;
  }
  const monitor = updateWebsiteMonitor(existing.id, patch);
  res.json({ monitor });
});

app.delete('/api/monitors/:id', requirePermission('inventory.manage'), (req, res) => {
  if (!deleteWebsiteMonitor(String(req.params.id))) throw new HttpError(404, 'Website monitor not found.');
  res.json({ ok: true });
});

app.post('/api/monitors/:id/check', requirePermission('inventory.manage'), asyncRoute(async (req, res) => {
  const existing = getWebsiteMonitor(String(req.params.id));
  if (!existing) throw new HttpError(404, 'Website monitor not found.');
  const outcome = await runWebsiteCheck(existing.id);
  res.json({ monitor: outcome?.monitor ?? null, alert: outcome?.alert ?? null });
}));

// ── Network tools ────────────────────────────────────────────

app.post('/api/tools/dns', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const body = req.body ?? {};
  const host = str(body.host, 253);
  if (!host) throw new HttpError(400, 'Enter a host name or IP address.');
  try {
    res.json(await lookupTool(host));
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Enter a valid host name or IP address.');
  }
}));

app.post('/api/tools/port', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const body = req.body ?? {};
  const host = str(body.host, 253);
  if (!host) throw new HttpError(400, 'Enter a host name or IP address.');
  const port = Number(body.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new HttpError(400, 'Port must be a whole number from 1 to 65535.');
  }
  try {
    res.json(await checkPortTool(host, port));
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Enter a valid host name or IP address.');
  }
}));

app.post('/api/tools/ping', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const body = req.body ?? {};
  const host = str(body.host, 253);
  if (!host) throw new HttpError(400, 'Enter a host name or IP address.');
  try {
    res.json(await pingTool(host));
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Enter a valid host name or IP address.');
  }
}));

app.post('/api/tools/traceroute', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const body = req.body ?? {};
  const host = str(body.host, 253);
  if (!host) throw new HttpError(400, 'Enter a host name or IP address.');
  try {
    res.json(await tracerouteTool(host));
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Enter a valid host name or IP address.');
  }
}));

app.post('/api/tools/url', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const url = str(req.body?.url, 2048);
  if (!url) throw new HttpError(400, 'Enter a website URL.');
  try {
    res.json(await urlStatusTool(url));
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Enter a valid website URL.');
  }
}));

app.post('/api/tools/whois', requirePermission('inventory.view'), asyncRoute(async (req, res) => {
  const query = str(req.body?.query, 253);
  if (!query) throw new HttpError(400, 'Enter a domain name or IP address.');
  try {
    res.json(await whoisTool(query));
  } catch (err) {
    throw new HttpError(400, err instanceof Error ? err.message : 'Enter a valid domain name or IP address.');
  }
}));

app.get('/api/tools/ssh-credentials', requirePermission('inventory.manage'), (_req, res) => {
  const items = listToolSshProfiles().map(({ id, name, hostHint }) => ({ id, name, hostHint }));
  res.json({ items });
});

app.post('/api/tools/ssh-terminal', requirePermission('inventory.manage'), (req, res) => {
  const result = createToolSshTerminalTicket(str(req.body?.host, 253), str(req.body?.credentialId, 80), activityActor(req));
  if (!result.ok) throw new HttpError(result.status, result.message);
  const { ok: _ok, ...session } = result;
  res.status(201).json(session);
});

app.post('/api/tools/telnet-terminal', requirePermission('inventory.manage'), (req, res) => {
  const result = createTelnetTerminalTicket(str(req.body?.host, 253), req.body?.port, activityActor(req));
  if (!result.ok) throw new HttpError(result.status, result.message);
  const { ok: _ok, ...session } = result;
  res.status(201).json(session);
});

// ── Users & roles ────────────────────────────────────────────

app.get('/api/users', requirePermission('users.manage'), (_req, res) => {
  res.json({ items: listUsers() });
});

app.post('/api/users', requirePermission('users.manage'), (req, res) => {
  const body = req.body ?? {};
  const user = createUser({
    username: body.username,
    displayName: body.displayName,
    roleId: body.roleId,
    password: body.password,
    enabled: body.enabled,
  });
  res.status(201).json({ user });
});

app.patch('/api/users/:id', requirePermission('users.manage'), (req, res) => {
  const id = String(req.params.id);
  const body = req.body ?? {};
  const result = updateUserAccount(req.authUser!.id, id, {
    displayName: body.displayName,
    roleId: body.roleId,
    password: body.password,
    enabled: body.enabled,
  });
  if (result.passwordChanged && id === req.authUser!.id) refreshUserSession(req, res, id);
  res.json({ user: result.user });
});

app.get('/api/users/:id/sessions', requirePermission('users.manage'), (req, res) => {
  res.json({ items: listUserSessions(String(req.params.id), req.authTokenHash) });
});

app.delete('/api/users/:id/sessions/:sessionId', requirePermission('users.manage'), (req, res) => {
  const result = endUserSession(String(req.params.id), String(req.params.sessionId), req.authTokenHash);
  if (result.endedCurrent) logoutSession(req, res);
  res.json({ ok: true, ...result });
});

app.delete('/api/users/:id/sessions', requirePermission('users.manage'), (req, res) => {
  const result = endUserSessions(String(req.params.id), req.authTokenHash);
  if (result.endedCurrent) logoutSession(req, res);
  res.json({ ok: true, ...result });
});

app.delete('/api/users/:id', requirePermission('users.manage'), (req, res) => {
  deleteUserAccount(req.authUser!.id, String(req.params.id));
  res.json({ ok: true });
});

app.get('/api/roles', requirePermission('users.manage'), (_req, res) => {
  res.json({ items: listRoles() });
});

app.post('/api/roles', requirePermission('users.manage'), (req, res) => {
  const body = req.body ?? {};
  const role = createRole({ name: body.name, description: body.description, permissions: body.permissions });
  res.status(201).json({ role });
});

app.patch('/api/roles/:id', requirePermission('users.manage'), (req, res) => {
  const body = req.body ?? {};
  const role = updateRole(String(req.params.id), { name: body.name, description: body.description, permissions: body.permissions });
  res.json({ role });
});

app.post('/api/roles/:id/reset', requirePermission('users.manage'), (req, res) => {
  const role = resetBuiltInRole(String(req.params.id));
  res.json({ role });
});

app.delete('/api/roles/:id', requirePermission('users.manage'), (req, res) => {
  deleteRole(String(req.params.id));
  res.json({ ok: true });
});

app.get('/api/meta', (_req, res) => {
  res.json({
    typeLabels: TYPE_LABELS,
    profiles: Object.entries(PROFILE_LABELS).map(([key, label]) => ({ key, label, protocols: DEFAULT_PROTOCOLS[key] ?? [] })),
  });
});

// ── Static frontend (production build) ───────────────────────

const distDir = path.join(ROOT, 'dist');
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir, {
    index: false,
    maxAge: '1h',
    setHeaders: (res, filePath) => {
      // The embedded contacts app is small and changes with Sightline updates. Do not cache it for an hour.
      if (filePath.includes(`${path.sep}shared-contacts${path.sep}`)) res.setHeader('Cache-Control', 'no-store');
    },
  }));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(path.join(distDir, 'index.html'));
  });
} else {
  app.get('/', (_req, res) => {
    res.type('text/plain').send('Sightline API is running. Build the frontend with "npm run build" or run "npm run dev" and open http://localhost:5173.');
  });
}

app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API route not found.' });
});

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof HttpError || err instanceof AuthError) {
    res.status(err.status).json({ error: err.message });
    return;
  }
  if (err && typeof err === 'object' && 'type' in err && (err as { type?: string }).type === 'entity.parse.failed') {
    res.status(400).json({ error: 'Request body is not valid JSON.' });
    return;
  }
  console.error('[api] Unhandled error:', err);
  res.status(500).json({ error: 'Unexpected server error. Check the server log for details.' });
});

const server = http.createServer(app);
attachSshTerminalWebSocket(server);
attachTelnetTerminalWebSocket(server);
server.listen(PORT, '0.0.0.0', () => {
  console.log(`\n  Sightline API + UI listening on http://localhost:${PORT}`);
  console.log(`  Database: ${db ? 'data/sightline.db' : 'unavailable'}\n`);
});

function shutdown() {
  clearInterval(sharedContactsTimer);
  server.close(() => {
    sharedContacts.database.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
