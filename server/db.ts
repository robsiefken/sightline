import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  Activity,
  Asset,
  AssetDetailsPatch,
  AssetFieldValue,
  AssetInput,
  AssetManualState,
  AssetPendingChange,
  AssetStatus,
  AssetType,
  Category,
  CloudAccount,
  CloudProvider,
  Credential,
  Criticality,
  Department,
  DeviceImage,
  DeviceType,
  DiscoverySource,
  Finding,
  IpConfiguration,
  Manufacturer,
  OverviewData,
  Paged,
  Person,
  PortInfo,
  Protocol,
  Scan,
  ScanLogEntry,
  ScanMode,
  Schedule,
  Severity,
  Site,
  WebsiteAlert,
  WebsiteCertificateWarning,
  WebsiteCheck,
  WebsiteMonitor,
} from '../shared/types';
import { decryptJson, encryptJson, newId } from './crypto';
import { BUILTIN_ROLES } from '../shared/auth';
import { normalizeInstalledApps, normalizeInstalledPrinters, normalizeIpConfigurations, normalizeMemoryModules, normalizePendingRestart, normalizeWindowsShares, wmiDependency } from './collectors/wmi';
import { normalizePrinterHealth } from './collectors/printer-info';
import { normalizeLldpLinks } from './collectors/lldp';

const DATA_DIR = process.env.SIGHTLINE_DATA_DIR || path.resolve(process.cwd(), 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_FILE = path.join(DATA_DIR, 'sightline.db');
export const db = new DatabaseSync(DB_FILE);

export const ASSET_TYPES: AssetType[] = [
  'server',
  'laptop',
  'workstation',
  'switch',
  'router',
  'printer',
  'iot',
  'storage',
  'access_point',
  'unknown',
];
export const CRITICALITIES: Criticality[] = ['critical', 'high', 'medium', 'low'];

const BUILT_IN_CATEGORIES = [
  { id: 'computers', name: 'Computers' },
  { id: 'network', name: 'Network equipment' },
  { id: 'printers', name: 'Printers' },
  { id: 'iot', name: 'IoT and sensors' },
  { id: 'storage', name: 'Storage' },
  { id: 'unclassified', name: 'Unclassified' },
];

const CATEGORY_BY_TYPE: Record<string, string> = {
  server: 'computers', laptop: 'computers', workstation: 'computers',
  switch: 'network', router: 'network', access_point: 'network',
  printer: 'printers', iot: 'iot', storage: 'storage', unknown: 'unclassified',
};

/** Category used for a new or migrated asset when no category is set by hand. */
export function defaultCategoryIdForType(type: string | null | undefined): string {
  return (type && CATEGORY_BY_TYPE[type]) || 'unclassified';
}
const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
export const STATUSES: AssetStatus[] = ['online', 'offline', 'warning', 'unknown'];

export const TYPE_LABELS: Record<AssetType, string> = {
  server: 'Servers',
  laptop: 'Laptops',
  workstation: 'Workstations',
  switch: 'Switches',
  router: 'Routers & firewalls',
  printer: 'Printers',
  iot: 'IoT & sensors',
  storage: 'Storage',
  access_point: 'Access points',
  unknown: 'Unclassified',
};

const BUILT_IN_DEVICE_TYPE_LABELS: Record<AssetType, string> = {
  server: 'Server',
  laptop: 'Laptop',
  workstation: 'Workstation',
  switch: 'Switch',
  router: 'Router / firewall',
  printer: 'Printer',
  iot: 'IoT device',
  storage: 'Storage',
  access_point: 'Access point',
  unknown: 'Unclassified',
};

const SOURCE_LABELS: Record<DiscoverySource, string> = {
  snmp: 'SNMP',
  lldp: 'LLDP',
  ssh: 'SSH',
  wmi: 'WMI',
  cloud: 'Cloud APIs',
  network: 'Network probe',
  manual: 'Manual',
};

export function nowIso(): string {
  return new Date().toISOString();
}

export function initSchema(): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS assets (
      id TEXT PRIMARY KEY,
      external_id TEXT,
      hostname TEXT NOT NULL,
      ip TEXT,
      ip_configurations TEXT NOT NULL DEFAULT '[]',
      mac TEXT,
      type TEXT NOT NULL DEFAULT 'unknown',
      manufacturer TEXT,
      model TEXT,
      serial TEXT,
      os TEXT,
      os_version TEXT,
      firmware TEXT,
      status TEXT NOT NULL DEFAULT 'online',
      criticality TEXT NOT NULL DEFAULT 'medium',
      location TEXT,
      site_id TEXT,
      department TEXT,
      owner TEXT,
      subnet TEXT,
      vlan TEXT,
      gateway TEXT,
      uptime_hours INTEGER,
      logged_on_user TEXT,
      pending_restart TEXT,
      installed_apps TEXT NOT NULL DEFAULT '[]',
      cpu_model TEXT,
      cpu_cores INTEGER,
      memory_gb REAL,
      memory_modules TEXT NOT NULL DEFAULT '[]',
      shares TEXT NOT NULL DEFAULT '[]',
      printers TEXT NOT NULL DEFAULT '[]',
      printer_health TEXT,
      lldp_links TEXT NOT NULL DEFAULT '[]',
      category_id TEXT,
      disk_gb REAL,
      open_ports TEXT NOT NULL DEFAULT '[]',
      sources TEXT NOT NULL DEFAULT '[]',
      tags TEXT NOT NULL DEFAULT '[]',
      notes TEXT NOT NULL DEFAULT '',
      manual_fields TEXT NOT NULL DEFAULT '[]',
      pending_changes TEXT NOT NULL DEFAULT '{}',
      cloud_provider TEXT,
      cloud_region TEXT,
      cloud_account_id TEXT,
      instance_type TEXT,
      device_image TEXT,
      first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      last_scan_id TEXT,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(ip);
    CREATE INDEX IF NOT EXISTS idx_assets_external ON assets(external_id);
    CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type);

    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      asset_id TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      severity TEXT NOT NULL,
      category TEXT NOT NULL,
      remediation TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      detected_at TEXT NOT NULL,
      resolved_at TEXT,
      FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      target TEXT NOT NULL,
      profile TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'live',
      protocols TEXT NOT NULL DEFAULT '[]',
      credential_ids TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'queued',
      progress INTEGER NOT NULL DEFAULT 0,
      phase TEXT NOT NULL DEFAULT 'Queued',
      discovered INTEGER NOT NULL DEFAULT 0,
      updated INTEGER NOT NULL DEFAULT 0,
      failed INTEGER NOT NULL DEFAULT 0,
      started_at TEXT,
      completed_at TEXT,
      duration_ms INTEGER,
      logs TEXT NOT NULL DEFAULT '[]',
      error TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS credentials (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      protocol TEXT NOT NULL,
      kind TEXT NOT NULL,
      host_hint TEXT,
      username TEXT,
      summary TEXT NOT NULL DEFAULT '',
      meta TEXT NOT NULL DEFAULT '{}',
      secret_encrypted TEXT NOT NULL,
      is_demo INTEGER NOT NULL DEFAULT 0,
      last_used_at TEXT,
      last_test_status TEXT,
      last_test_message TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cloud_accounts (
      id TEXT PRIMARY KEY,
      provider TEXT NOT NULL,
      name TEXT NOT NULL,
      account_id TEXT NOT NULL,
      regions TEXT NOT NULL DEFAULT '[]',
      summary TEXT NOT NULL DEFAULT '',
      meta TEXT NOT NULL DEFAULT '{}',
      credential_encrypted TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'connected',
      asset_count INTEGER NOT NULL DEFAULT 0,
      last_sync TEXT,
      last_error TEXT,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS schedules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      target TEXT NOT NULL,
      profile TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'live',
      protocols TEXT NOT NULL DEFAULT '[]',
      cadence TEXT NOT NULL DEFAULT 'daily',
      next_run TEXT,
      last_run TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      is_demo INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS website_monitors (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      frequency_minutes INTEGER NOT NULL DEFAULT 5,
      enabled INTEGER NOT NULL DEFAULT 1,
      last_checked_at TEXT,
      next_check_at TEXT,
      last_up INTEGER,
      last_http_status INTEGER,
      last_response_ms INTEGER,
      last_error TEXT,
      last_cert_expires_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_website_monitors_next ON website_monitors(enabled, next_check_at);

    CREATE TABLE IF NOT EXISTS website_checks (
      id TEXT PRIMARY KEY,
      monitor_id TEXT NOT NULL,
      checked_at TEXT NOT NULL,
      up INTEGER NOT NULL,
      http_status INTEGER,
      response_ms INTEGER,
      error TEXT,
      cert_expires_at TEXT,
      FOREIGN KEY(monitor_id) REFERENCES website_monitors(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_website_checks_monitor ON website_checks(monitor_id, checked_at);

    CREATE TABLE IF NOT EXISTS website_alerts (
      id TEXT PRIMARY KEY,
      monitor_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      FOREIGN KEY(monitor_id) REFERENCES website_monitors(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_website_alerts_created ON website_alerts(created_at);

    CREATE TABLE IF NOT EXISTS activity (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      title TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT '',
      asset_id TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_activity_created ON activity(created_at);

    CREATE TABLE IF NOT EXISTS roles (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL COLLATE NOCASE UNIQUE,
      description TEXT NOT NULL DEFAULT '',
      permissions TEXT NOT NULL DEFAULT '[]',
      is_builtin INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL COLLATE NOCASE UNIQUE,
      display_name TEXT NOT NULL,
      role_id TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      theme TEXT NOT NULL DEFAULT 'dark',
      last_login_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY(role_id) REFERENCES roles(id)
    );
    CREATE INDEX IF NOT EXISTS idx_users_role ON users(role_id);

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      ip_address TEXT NOT NULL DEFAULT '',
      browser TEXT NOT NULL DEFAULT '',
      os TEXT NOT NULL DEFAULT '',
      device_type TEXT NOT NULL DEFAULT '',
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

    CREATE TABLE IF NOT EXISTS sites (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL COLLATE NOCASE UNIQUE,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS people (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL COLLATE NOCASE UNIQUE,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS departments (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL COLLATE NOCASE UNIQUE,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS manufacturers (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL COLLATE NOCASE UNIQUE,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS device_types (
      id TEXT PRIMARY KEY,
      key TEXT NOT NULL UNIQUE,
      label TEXT NOT NULL COLLATE NOCASE UNIQUE,
      built_in INTEGER NOT NULL DEFAULT 0,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS categories (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL COLLATE NOCASE UNIQUE,
      built_in INTEGER NOT NULL DEFAULT 0,
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  const deviceTypeRow = db.prepare('SELECT COUNT(*) AS count FROM device_types').get() as Row | undefined;
  if (Number(deviceTypeRow?.count ?? 0) === 0) {
    const now = nowIso();
    const insert = db.prepare('INSERT OR IGNORE INTO device_types (id, key, label, built_in, sort_order, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?, ?)');
    ASSET_TYPES.forEach((key, index) => insert.run(`dtype_${key}`, key, BUILT_IN_DEVICE_TYPE_LABELS[key], index + 1, now, now));
  }

  const categoryNow = nowIso();
  const insertCategory = db.prepare('INSERT OR IGNORE INTO categories (id, name, built_in, sort_order, created_at, updated_at) VALUES (?, ?, 1, ?, ?, ?)');
  BUILT_IN_CATEGORIES.forEach((category, index) => insertCategory.run(category.id, category.name, index + 1, categoryNow, categoryNow));

  const assetColumns = db.prepare('PRAGMA table_info(assets)').all() as Row[];
  if (!assetColumns.some((column) => column.name === 'logged_on_user')) {
    db.exec('ALTER TABLE assets ADD COLUMN logged_on_user TEXT');
  }
  if (!assetColumns.some((column) => column.name === 'installed_apps')) {
    db.exec("ALTER TABLE assets ADD COLUMN installed_apps TEXT NOT NULL DEFAULT '[]'");
  }
  if (!assetColumns.some((column) => column.name === 'ip_configurations')) {
    db.exec("ALTER TABLE assets ADD COLUMN ip_configurations TEXT NOT NULL DEFAULT '[]'");
  }
  if (!assetColumns.some((column) => column.name === 'manual_fields')) {
    db.exec("ALTER TABLE assets ADD COLUMN manual_fields TEXT NOT NULL DEFAULT '[]'");
  }
  if (!assetColumns.some((column) => column.name === 'pending_changes')) {
    db.exec("ALTER TABLE assets ADD COLUMN pending_changes TEXT NOT NULL DEFAULT '{}'");
  }
  if (!assetColumns.some((column) => column.name === 'memory_modules')) {
    db.exec("ALTER TABLE assets ADD COLUMN memory_modules TEXT NOT NULL DEFAULT '[]'");
  }
  if (!assetColumns.some((column) => column.name === 'shares')) {
    db.exec("ALTER TABLE assets ADD COLUMN shares TEXT NOT NULL DEFAULT '[]'");
  }
  if (!assetColumns.some((column) => column.name === 'printers')) {
    db.exec("ALTER TABLE assets ADD COLUMN printers TEXT NOT NULL DEFAULT '[]'");
  }
  if (!assetColumns.some((column) => column.name === 'printer_health')) {
    db.exec('ALTER TABLE assets ADD COLUMN printer_health TEXT');
  }
  if (!assetColumns.some((column) => column.name === 'lldp_links')) {
    db.exec("ALTER TABLE assets ADD COLUMN lldp_links TEXT NOT NULL DEFAULT '[]'");
  }
  if (!assetColumns.some((column) => column.name === 'category_id')) {
    db.exec('ALTER TABLE assets ADD COLUMN category_id TEXT');
  }
  const uncategorized = db.prepare("SELECT id, type FROM assets WHERE category_id IS NULL OR TRIM(category_id) = ''").all() as Row[];
  const setAssetCategory = db.prepare('UPDATE assets SET category_id = ? WHERE id = ?');
  for (const row of uncategorized) setAssetCategory.run(defaultCategoryIdForType(row.type), row.id);
  if (!assetColumns.some((column) => column.name === 'pending_restart')) {
    db.exec('ALTER TABLE assets ADD COLUMN pending_restart TEXT');
  }
  if (!assetColumns.some((column) => column.name === 'site_id')) {
    db.exec('ALTER TABLE assets ADD COLUMN site_id TEXT');
  }
  if (!assetColumns.some((column) => column.name === 'ssh_credential_id')) {
    db.exec('ALTER TABLE assets ADD COLUMN ssh_credential_id TEXT');
  }
  if (!assetColumns.some((column) => column.name === 'wmi_credential_id')) {
    db.exec('ALTER TABLE assets ADD COLUMN wmi_credential_id TEXT');
  }
  if (!assetColumns.some((column) => column.name === 'device_image')) {
    db.exec('ALTER TABLE assets ADD COLUMN device_image TEXT');
  }

  const userColumns = db.prepare('PRAGMA table_info(users)').all() as Row[];
  if (!userColumns.some((column) => column.name === 'theme')) {
    db.exec("ALTER TABLE users ADD COLUMN theme TEXT NOT NULL DEFAULT 'dark'");
  }

  const sessionColumns = db.prepare('PRAGMA table_info(sessions)').all() as Row[];
  if (!sessionColumns.some((column) => column.name === 'ip_address')) {
    db.exec("ALTER TABLE sessions ADD COLUMN ip_address TEXT NOT NULL DEFAULT ''");
  }
  if (!sessionColumns.some((column) => column.name === 'browser')) {
    db.exec("ALTER TABLE sessions ADD COLUMN browser TEXT NOT NULL DEFAULT ''");
  }
  if (!sessionColumns.some((column) => column.name === 'os')) {
    db.exec("ALTER TABLE sessions ADD COLUMN os TEXT NOT NULL DEFAULT ''");
  }
  if (!sessionColumns.some((column) => column.name === 'device_type')) {
    db.exec("ALTER TABLE sessions ADD COLUMN device_type TEXT NOT NULL DEFAULT ''");
  }

  const monitorColumns = db.prepare('PRAGMA table_info(website_monitors)').all() as Row[];
  if (!monitorColumns.some((column) => column.name === 'last_cert_expires_at')) {
    db.exec('ALTER TABLE website_monitors ADD COLUMN last_cert_expires_at TEXT');
  }
  const checkColumns = db.prepare('PRAGMA table_info(website_checks)').all() as Row[];
  if (!checkColumns.some((column) => column.name === 'cert_expires_at')) {
    db.exec('ALTER TABLE website_checks ADD COLUMN cert_expires_at TEXT');
  }

  const now = nowIso();
  // Seed built-in roles only when they are missing. Keep later edits made by administrators.
  const upsertBuiltin = db.prepare(`
    INSERT INTO roles (id, name, description, permissions, is_builtin, created_at, updated_at)
    VALUES (?, ?, ?, ?, 1, ?, ?)
    ON CONFLICT(id) DO UPDATE SET is_builtin = 1
  `);
  for (const role of BUILTIN_ROLES) {
    upsertBuiltin.run(role.id, role.name, role.description, JSON.stringify(role.permissions), now, now);
  }
}

type Row = Record<string, any>;

function jsonParse<T>(value: unknown, fallback: T): T {
  if (typeof value !== 'string') return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

// Fields that people can edit by hand. Later scans may propose changes to these fields,
// but a manual value is kept until an administrator accepts the scan value.
const MANUAL_FIELD_SET = new Set<string>([
  'externalId', 'hostname', 'ip', 'mac', 'type', 'manufacturer', 'model', 'serial', 'os', 'osVersion',
  'loggedOnUser', 'firmware', 'status', 'criticality', 'location', 'department', 'owner', 'subnet', 'vlan',
  'gateway', 'uptimeHours', 'cpuModel', 'cpuCores', 'memoryGb', 'memoryModules', 'diskGb', 'openPorts', 'tags', 'notes', 'cloudProvider',
  'categoryId',
  'cloudRegion', 'cloudAccountId', 'instanceType',
]);
const NUMBER_FIELDS = new Set(['uptimeHours', 'cpuCores', 'memoryGb', 'diskGb']);

interface StoredPendingChange {
  field: string;
  currentValue: AssetFieldValue;
  scannedValue: AssetFieldValue;
  source: DiscoverySource;
  scanId: string | null;
  detectedAt: string;
  dismissed?: boolean;
}

interface StoredAssetProtection {
  manualFields: string[];
  pending: Record<string, StoredPendingChange>;
}

export function normalizeOpenPorts(value: unknown): PortInfo[] {
  let items: unknown[] = [];
  if (Array.isArray(value)) items = value;
  else if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) items = parsed;
    } catch {
      return [];
    }
  }
  const map = new Map<string, PortInfo>();
  for (const raw of items) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const item = raw as Record<string, unknown>;
    const port = Number(item.port);
    const protocol = item.protocol === 'tcp' || item.protocol === 'udp' ? item.protocol : null;
    const service = typeof item.service === 'string' ? item.service.trim().slice(0, 80) : '';
    if (!protocol || !Number.isInteger(port) || port < 1 || port > 65535 || !service) continue;
    const product = typeof item.product === 'string' ? item.product.trim().slice(0, 160) : '';
    const normalized: PortInfo = {
      port,
      protocol,
      service,
      ...(product ? { product } : {}),
      ...(item.exposed === true ? { exposed: true } : {}),
    };
    map.set(`${protocol}:${port}`, normalized);
    if (map.size >= 200) break;
  }
  return [...map.values()].sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol));
}

function normalizeFieldValue(field: string, value: unknown): AssetFieldValue {
  if (field === 'openPorts') return normalizeOpenPorts(value);
  if (field === 'memoryModules') return normalizeMemoryModules(value);
  if (field === 'tags') {
    return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
  }
  if (NUMBER_FIELDS.has(field)) {
    if (value === null || value === undefined || value === '') return null;
    const number = typeof value === 'number' ? value : Number(value);
    return Number.isFinite(number) ? number : null;
  }
  if (value === null || value === undefined || value === '') return null;
  return String(value);
}

function sameFieldValue(field: string, left: unknown, right: unknown): boolean {
  const a = normalizeFieldValue(field, left);
  const b = normalizeFieldValue(field, right);
  if (field === 'tags') {
    const sortTags = (value: AssetFieldValue) => Array.isArray(value) ? [...value].sort() : [];
    return JSON.stringify(sortTags(a)) === JSON.stringify(sortTags(b));
  }
  return JSON.stringify(a) === JSON.stringify(b);
}

function readAssetProtection(id: string): StoredAssetProtection {
  const row = db.prepare('SELECT manual_fields, pending_changes FROM assets WHERE id = ?').get(id) as Row | undefined;
  const manualFields = jsonParse<unknown[]>(row?.manual_fields, [])
    .filter((field): field is string => typeof field === 'string' && MANUAL_FIELD_SET.has(field));
  const rawPending = jsonParse<Record<string, unknown>>(row?.pending_changes, {});
  const pending: Record<string, StoredPendingChange> = {};
  if (rawPending && typeof rawPending === 'object' && !Array.isArray(rawPending)) {
    for (const [field, raw] of Object.entries(rawPending)) {
      if (!MANUAL_FIELD_SET.has(field) || !raw || typeof raw !== 'object') continue;
      const change = raw as Partial<StoredPendingChange>;
      if (change.field !== field || typeof change.source !== 'string' || typeof change.detectedAt !== 'string') continue;
      pending[field] = {
        field,
        currentValue: normalizeFieldValue(field, change.currentValue),
        scannedValue: normalizeFieldValue(field, change.scannedValue),
        source: change.source as DiscoverySource,
        scanId: typeof change.scanId === 'string' ? change.scanId : null,
        detectedAt: change.detectedAt,
        ...(change.dismissed ? { dismissed: true } : {}),
      };
    }
  }
  return { manualFields, pending };
}

function writeAssetProtection(id: string, protection: StoredAssetProtection): void {
  db.prepare('UPDATE assets SET manual_fields = ?, pending_changes = ? WHERE id = ?').run(
    JSON.stringify(protection.manualFields),
    JSON.stringify(protection.pending),
    id,
  );
}

export function getAssetManualState(id: string): AssetManualState {
  const asset = getAsset(id);
  if (!asset) return { manualFields: [], pendingChanges: [] };
  const { manualFields, pending } = readAssetProtection(id);
  const pendingChanges: AssetPendingChange[] = Object.values(pending)
    .filter((change) => !change.dismissed)
    .map((change) => ({
      field: change.field,
      currentValue: normalizeFieldValue(change.field, (asset as any)[change.field]),
      scannedValue: change.scannedValue,
      source: change.source,
      scanId: change.scanId,
      detectedAt: change.detectedAt,
    }))
    .sort((a, b) => a.field.localeCompare(b.field));
  return { manualFields, pendingChanges };
}

// ───────────────────────────── Assets ─────────────────────────────

function rowToAsset(row: Row): Asset {
  return {
    id: row.id,
    externalId: row.external_id ?? null,
    hostname: row.hostname,
    ip: row.ip ?? null,
    ipConfigurations: normalizeIpConfigurations(jsonParse(row.ip_configurations, [])),
    mac: row.mac ?? null,
    type: row.type,
    categoryId: row.category_id || defaultCategoryIdForType(row.type),
    manufacturer: row.manufacturer ?? null,
    model: row.model ?? null,
    serial: row.serial ?? null,
    os: row.os ?? null,
    osVersion: row.os_version ?? null,
    firmware: row.firmware ?? null,
    status: row.status,
    criticality: row.criticality,
    location: row.location ?? null,
    siteId: row.site_id ?? null,
    siteName: row.site_name ?? null,
    department: row.department ?? null,
    owner: row.owner ?? null,
    subnet: row.subnet ?? null,
    vlan: row.vlan ?? null,
    gateway: row.gateway ?? null,
    uptimeHours: row.uptime_hours ?? null,
    loggedOnUser: row.logged_on_user ?? null,
    pendingRestart: normalizePendingRestart(jsonParse(row.pending_restart, null)),
    installedApps: normalizeInstalledApps(jsonParse(row.installed_apps, [])),
    cpuModel: row.cpu_model ?? null,
    cpuCores: row.cpu_cores ?? null,
    memoryGb: row.memory_gb ?? null,
    memoryModules: normalizeMemoryModules(jsonParse(row.memory_modules, [])),
    shares: normalizeWindowsShares(jsonParse(row.shares, [])),
    printers: normalizeInstalledPrinters(jsonParse(row.printers, [])),
    printerHealth: normalizePrinterHealth(jsonParse(row.printer_health, null)),
    lldpLinks: normalizeLldpLinks(jsonParse(row.lldp_links, [])),
    diskGb: row.disk_gb ?? null,
    openPorts: normalizeOpenPorts(jsonParse(row.open_ports, [])),
    sources: jsonParse(row.sources, []),
    tags: jsonParse(row.tags, []),
    notes: row.notes ?? '',
    cloudProvider: row.cloud_provider ?? null,
    cloudRegion: row.cloud_region ?? null,
    cloudAccountId: row.cloud_account_id ?? null,
    instanceType: row.instance_type ?? null,
    firstSeen: row.first_seen,
    lastSeen: row.last_seen,
    lastScanId: row.last_scan_id ?? null,
    isDemo: !!row.is_demo,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

const ASSET_SELECT = 'SELECT *, (SELECT name FROM sites WHERE sites.id = assets.site_id) AS site_name FROM assets';

export interface AssetQuery {
  search?: string;
  category?: string;
  type?: string;
  status?: string;
  source?: string;
  location?: string;
  department?: string;
  manufacturer?: string;
  site?: string;
  criticality?: string;
  restart?: string;
  sort?: string;
  order?: string;
  page?: number;
  pageSize?: number;
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, (char) => `\\${char}`);
}

/** Real assets with an IP address for the scheduled status ping. */
export function listPingTargets(): { id: string; ip: string }[] {
  return db.prepare("SELECT id, ip FROM assets WHERE is_demo = 0 AND ip IS NOT NULL AND TRIM(ip) <> '' ORDER BY hostname COLLATE NOCASE").all() as { id: string; ip: string }[];
}

export function listAssets(query: AssetQuery = {}): Paged<Asset> {
  const where: string[] = [];
  const params: (string | number)[] = [];
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(10000, Math.max(1, Number(query.pageSize) || 25));

  if (query.search?.trim()) {
    const like = `%${escapeLike(query.search.trim())}%`;
    where.push(`(
      hostname LIKE ? ESCAPE '\\' OR IFNULL(ip,'') LIKE ? ESCAPE '\\' OR IFNULL(manufacturer,'') LIKE ? ESCAPE '\\'
      OR IFNULL(model,'') LIKE ? ESCAPE '\\' OR IFNULL(os,'') LIKE ? ESCAPE '\\' OR IFNULL(serial,'') LIKE ? ESCAPE '\\'
      OR IFNULL(location,'') LIKE ? ESCAPE '\\' OR IFNULL(owner,'') LIKE ? ESCAPE '\\' OR tags LIKE ? ESCAPE '\\'
      OR installed_apps LIKE ? ESCAPE '\\' OR ip_configurations LIKE ? ESCAPE '\\'
      OR EXISTS (SELECT 1 FROM sites WHERE sites.id = assets.site_id AND sites.name LIKE ? ESCAPE '\\')
    )`);
    params.push(like, like, like, like, like, like, like, like, like, like, like, like);
  }
  const category = (query.category ?? '').trim();
  if (category && category !== 'all') {
    // Category IDs win. Fall back to a device type so old category links keep working.
    if (getCategory(category)) {
      where.push('category_id = ?');
      params.push(category);
    } else if (isKnownAssetType(category)) {
      where.push('type = ?');
      params.push(category);
    } else {
      where.push('category_id = ?');
      params.push(category);
    }
  }
  if (query.type && query.type !== 'all') {
    const types = query.type.split(',').map((t) => t.trim()).filter(Boolean);
    if (types.length) {
      where.push(`type IN (${types.map(() => '?').join(',')})`);
      params.push(...types);
    }
  }
  if (query.status && query.status !== 'all' && STATUSES.includes(query.status as AssetStatus)) {
    where.push('status = ?');
    params.push(query.status);
  }
  if (query.criticality && query.criticality !== 'all' && CRITICALITIES.includes(query.criticality as Criticality)) {
    where.push('criticality = ?');
    params.push(query.criticality);
  }
  if (query.source && query.source !== 'all') {
    const source = query.source.replace(/[^a-z_]/g, '');
    where.push(`sources LIKE ?`);
    params.push(`%"${source}"%`);
  }
  if (query.location && query.location !== 'all') {
    where.push('location = ?');
    params.push(query.location);
  }
  const department = (query.department ?? '').trim();
  if (department && department !== 'all') {
    if (department.toLowerCase() === 'unassigned') {
      where.push("(department IS NULL OR TRIM(department) = '' OR department = 'Unassigned' COLLATE NOCASE)");
    } else {
      where.push('department = ? COLLATE NOCASE');
      params.push(department);
    }
  }
  const manufacturer = (query.manufacturer ?? '').trim();
  if (manufacturer && manufacturer !== 'all') {
    if (manufacturer.toLowerCase() === 'unassigned') {
      where.push("(manufacturer IS NULL OR TRIM(manufacturer) = '' OR manufacturer = 'Unassigned' COLLATE NOCASE)");
    } else {
      where.push('manufacturer = ? COLLATE NOCASE');
      params.push(manufacturer);
    }
  }
  const site = (query.site ?? '').trim();
  if (site && site !== 'all') {
    if (site === 'unassigned') {
      where.push('site_id IS NULL');
    } else {
      where.push('site_id = ?');
      params.push(site);
    }
  }
  const restart = (query.restart ?? '').trim().toLowerCase();
  if (restart === 'pending' || restart === 'yes') {
    where.push("pending_restart IS NOT NULL AND json_valid(pending_restart) AND json_extract(pending_restart, '$.pending') = 1");
  } else if (restart === 'required' || restart === 'optional') {
    where.push("pending_restart IS NOT NULL AND json_valid(pending_restart) AND json_extract(pending_restart, '$.pending') = 1 AND json_extract(pending_restart, '$.level') = ?");
    params.push(restart);
  } else if (restart === 'none' || restart === 'no') {
    where.push("(pending_restart IS NULL OR NOT json_valid(pending_restart) OR IFNULL(json_extract(pending_restart, '$.pending'), 0) != 1)");
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const total = (db.prepare(`SELECT COUNT(*) AS c FROM assets ${whereSql}`).get(...params) as Row).c as number;

  const sortMap: Record<string, string> = {
    hostname: 'hostname COLLATE NOCASE',
    site: "CASE WHEN assets.site_id IS NULL THEN 1 ELSE 0 END, IFNULL((SELECT name FROM sites WHERE sites.id = assets.site_id), '') COLLATE NOCASE",
    ip: "ip COLLATE NOCASE",
    type: 'type',
    status: 'status',
    criticality: "CASE criticality WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END",
    lastSeen: 'last_seen',
    firstSeen: 'first_seen',
    manufacturer: 'IFNULL(manufacturer, "") COLLATE NOCASE',
    risk: "(SELECT COUNT(*) FROM findings f WHERE f.asset_id = assets.id AND f.status = 'open' AND f.severity = 'critical') DESC, (SELECT COUNT(*) FROM findings f WHERE f.asset_id = assets.id AND f.status = 'open')",
  };
  const sortSql = sortMap[query.sort || 'hostname'] || sortMap.hostname;
  const orderSql = query.order === 'desc' ? 'DESC' : 'ASC';
  const effectiveOrder = query.sort && query.sort !== 'hostname' && query.sort !== 'ip' ? (query.order === 'asc' ? 'ASC' : 'DESC') : orderSql;
  const rows = db
    .prepare(`${ASSET_SELECT} ${whereSql} ORDER BY ${sortSql} ${effectiveOrder}, hostname COLLATE NOCASE ASC LIMIT ? OFFSET ?`)
    .all(...params, pageSize, (page - 1) * pageSize) as Row[];

  return {
    items: rows.map(rowToAsset),
    total,
    page,
    pageSize,
    pages: Math.max(1, Math.ceil(total / pageSize)),
  };
}

export function getAsset(id: string): Asset | null {
  const row = db.prepare(`${ASSET_SELECT} WHERE id = ?`).get(id) as Row | undefined;
  return row ? rowToAsset(row) : null;
}

export interface StoredDeviceImage extends DeviceImage {
  /** Manufacturer and model key that produced this image. */
  key: string;
}

export function getAssetDeviceImage(assetId: string): StoredDeviceImage | null {
  const row = db.prepare('SELECT device_image FROM assets WHERE id = ?').get(assetId) as Row | undefined;
  const image = jsonParse<StoredDeviceImage | null>(row?.device_image, null);
  if (!image || typeof image !== 'object' || typeof image.url !== 'string' || typeof image.key !== 'string') return null;
  return image;
}

export function setAssetDeviceImage(assetId: string, image: StoredDeviceImage): void {
  db.prepare('UPDATE assets SET device_image = ? WHERE id = ?').run(JSON.stringify(image), assetId);
}

/** Remember which SSH credential profile successfully discovered this asset. */
export function setAssetSshCredentialId(assetId: string, credentialId: string): void {
  db.prepare('UPDATE assets SET ssh_credential_id = ? WHERE id = ?').run(credentialId, assetId);
}

export function getAssetSshCredentialId(assetId: string): string | null {
  const row = db.prepare('SELECT ssh_credential_id FROM assets WHERE id = ?').get(assetId) as Row | undefined;
  return row?.ssh_credential_id ?? null;
}

/** Remember which WMI credential profile successfully discovered this asset. */
export function setAssetWmiCredentialId(assetId: string, credentialId: string): void {
  db.prepare('UPDATE assets SET wmi_credential_id = ? WHERE id = ?').run(credentialId, assetId);
}

export function getAssetWmiCredentialId(assetId: string): string | null {
  const row = db.prepare('SELECT wmi_credential_id FROM assets WHERE id = ?').get(assetId) as Row | undefined;
  return row?.wmi_credential_id ?? null;
}

export function getAssetByHostname(hostname?: string | null): Asset | null {
  const name = hostname?.trim();
  if (!name) return null;
  const row = db.prepare(`${ASSET_SELECT} WHERE hostname = ? COLLATE NOCASE ORDER BY created_at ASC LIMIT 1`).get(name) as Row | undefined;
  return row ? rowToAsset(row) : null;
}

export function getAssetByIpOrExternal(ip?: string | null, externalId?: string | null, additionalIps: string[] = []): Asset | null {
  if (externalId) {
    const row = db.prepare(`${ASSET_SELECT} WHERE external_id = ?`).get(externalId) as Row | undefined;
    if (row) return rowToAsset(row);
  }
  const ips = Array.from(new Set([...(ip ? [ip] : []), ...additionalIps].filter(Boolean)));
  for (const candidate of ips) {
    const row = db.prepare(`${ASSET_SELECT} WHERE ip = ? ORDER BY created_at ASC LIMIT 1`).get(candidate) as Row | undefined;
    if (row) return rowToAsset(row);
  }
  if (!ips.length) return null;
  const rows = db.prepare(`${ASSET_SELECT} WHERE ip_configurations != '[]' ORDER BY created_at ASC`).all() as Row[];
  for (const row of rows) {
    const asset = rowToAsset(row);
    if (ips.some((candidate) => asset.ipConfigurations.some((config) => config.ip === candidate))) return asset;
  }
  return null;
}

function defaultCriticality(type: AssetType): Criticality {
  switch (type) {
    case 'switch':
    case 'router':
    case 'storage':
      return 'high';
    case 'server':
      return 'high';
    case 'laptop':
    case 'workstation':
    case 'access_point':
    case 'iot':
    case 'unknown':
      return 'medium';
    case 'printer':
      return 'low';
    default:
      return 'medium';
  }
}

export type { AssetInput };

/** Insert a discovered asset or merge new facts into an existing one (matched by external ID, then IP). */
export function upsertDiscoveredAsset(
  input: AssetInput,
  source: DiscoverySource,
  scanId: string | null,
  opts: { isDemo?: boolean; forceCreate?: boolean; matchHostname?: boolean; targetHostname?: string | null } = {},
): { asset: Asset; created: boolean } {
  const now = nowIso();
  const incomingConfigs = normalizeIpConfigurations(input.ipConfigurations);
  let existing = opts.forceCreate ? null : getAssetByIpOrExternal(input.ip ?? null, input.externalId ?? null, incomingConfigs.map((config) => config.ip));
  if (!existing && opts.matchHostname) {
    const names = [input.hostname, opts.targetHostname]
      .map((name) => name?.trim())
      .filter((name): name is string => !!name && name !== input.ip);
    for (const name of names) {
      const shortName = name.split('.')[0];
      existing = getAssetByHostname(name) ?? (shortName !== name ? getAssetByHostname(shortName) : null);
      if (existing) break;
    }
  }

  if (!existing) {
    const type = (input.type && isKnownAssetType(input.type) ? input.type : 'unknown') as AssetType;
    const id = newId('ast');
    const requestedCategory = typeof input.categoryId === 'string' ? getCategory(input.categoryId) : null;
    const asset: Asset = {
      id,
      externalId: input.externalId ?? null,
      hostname: input.hostname || input.ip || 'unknown-host',
      ip: input.ip ?? null,
      ipConfigurations: incomingConfigs,
      mac: input.mac ?? null,
      type,
      categoryId: requestedCategory?.id ?? defaultCategoryIdForType(type),
      manufacturer: input.manufacturer ?? null,
      model: input.model ?? null,
      serial: input.serial ?? null,
      os: input.os ?? null,
      osVersion: input.osVersion ?? null,
      firmware: input.firmware ?? null,
      status: input.status ?? 'online',
      criticality: input.criticality ?? defaultCriticality(type),
      location: input.location ?? null,
      siteId: null,
      siteName: null,
      department: input.department ?? null,
      owner: input.owner ?? null,
      subnet: input.subnet ?? null,
      vlan: input.vlan ?? null,
      gateway: input.gateway ?? null,
      uptimeHours: input.uptimeHours ?? null,
      loggedOnUser: input.loggedOnUser ?? null,
      pendingRestart: normalizePendingRestart(input.pendingRestart),
      installedApps: normalizeInstalledApps(input.installedApps),
      cpuModel: input.cpuModel ?? null,
      cpuCores: input.cpuCores ?? null,
      memoryGb: input.memoryGb ?? null,
      memoryModules: normalizeMemoryModules(input.memoryModules),
      shares: normalizeWindowsShares(input.shares),
      printers: normalizeInstalledPrinters(input.printers),
      printerHealth: normalizePrinterHealth(input.printerHealth),
      lldpLinks: normalizeLldpLinks(input.lldpLinks),
      diskGb: input.diskGb ?? null,
      openPorts: normalizeOpenPorts(input.openPorts),
      sources: Array.from(new Set([...(input.sources ?? []), source])) as DiscoverySource[],
      tags: input.tags ?? [],
      notes: input.notes ?? '',
      cloudProvider: input.cloudProvider ?? null,
      cloudRegion: input.cloudRegion ?? null,
      cloudAccountId: input.cloudAccountId ?? null,
      instanceType: input.instanceType ?? null,
      firstSeen: now,
      lastSeen: now,
      lastScanId: scanId,
      isDemo: !!opts.isDemo,
      createdAt: now,
      updatedAt: now,
    };
    db.prepare(`
      INSERT INTO assets (
        id, external_id, hostname, ip, mac, type, manufacturer, model, serial, os, os_version, firmware,
        status, criticality, location, department, owner, subnet, vlan, gateway, uptime_hours, cpu_model,
        cpu_cores, memory_gb, disk_gb, open_ports, sources, tags, notes, cloud_provider, cloud_region,
        cloud_account_id, instance_type, first_seen, last_seen, last_scan_id, is_demo, created_at, updated_at,
        logged_on_user, installed_apps, ip_configurations, memory_modules, shares, printers, printer_health, lldp_links, pending_restart, category_id
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      )
    `).run(
      asset.id, asset.externalId, asset.hostname, asset.ip, asset.mac, asset.type, asset.manufacturer, asset.model,
      asset.serial, asset.os, asset.osVersion, asset.firmware, asset.status, asset.criticality, asset.location,
      asset.department, asset.owner, asset.subnet, asset.vlan, asset.gateway, asset.uptimeHours, asset.cpuModel,
      asset.cpuCores, asset.memoryGb, asset.diskGb, JSON.stringify(asset.openPorts), JSON.stringify(asset.sources),
      JSON.stringify(asset.tags), asset.notes, asset.cloudProvider, asset.cloudRegion, asset.cloudAccountId,
      asset.instanceType, asset.firstSeen, asset.lastSeen, asset.lastScanId, asset.isDemo ? 1 : 0, asset.createdAt,
      asset.updatedAt, asset.loggedOnUser, JSON.stringify(asset.installedApps ?? []), JSON.stringify(asset.ipConfigurations ?? []),
      JSON.stringify(asset.memoryModules ?? []), JSON.stringify(asset.shares ?? []), JSON.stringify(asset.printers ?? []),
      asset.printerHealth ? JSON.stringify(asset.printerHealth) : null,
      JSON.stringify(asset.lldpLinks ?? []),
      asset.pendingRestart ? JSON.stringify(asset.pendingRestart) : null,
      asset.categoryId,
    );
    return { asset, created: true };
  }

  // Merge: apply new facts unless the field was manually edited. Store conflicting scan facts for review.
  const merged: Asset = { ...existing };
  const protection = readAssetProtection(existing.id);
  const manualFields = new Set(protection.manualFields);
  const pending = { ...protection.pending };

  const protectOrApply = (field: keyof Asset, incomingValue: unknown) => {
    const fieldName = String(field);
    if (!MANUAL_FIELD_SET.has(fieldName)) {
      (merged as any)[field] = incomingValue;
      return;
    }
    const scannedValue = normalizeFieldValue(fieldName, incomingValue);
    if (manualFields.has(fieldName)) {
      const currentValue = normalizeFieldValue(fieldName, existing[field]);
      if (sameFieldValue(fieldName, currentValue, scannedValue)) {
        delete pending[fieldName];
        return;
      }
      const previous = pending[fieldName];
      const dismissed = !!previous?.dismissed && sameFieldValue(fieldName, previous.scannedValue, scannedValue);
      pending[fieldName] = {
        field: fieldName,
        currentValue,
        scannedValue,
        source,
        scanId,
        detectedAt: now,
        ...(dismissed ? { dismissed: true } : {}),
      };
      return;
    }
    (merged as any)[field] = scannedValue;
    delete pending[fieldName];
  };

  const scalarKeys: (keyof Asset)[] = [
    'hostname', 'mac', 'manufacturer', 'model', 'serial', 'os', 'osVersion', 'firmware', 'location',
    'department', 'subnet', 'vlan', 'gateway', 'uptimeHours', 'cpuModel', 'cpuCores', 'memoryGb', 'diskGb',
    'cloudProvider', 'cloudRegion', 'cloudAccountId', 'instanceType', 'externalId',
  ];
  for (const key of scalarKeys) {
    const incoming = (input as any)[key];
    if (key === 'hostname' && input.ip && incoming === input.ip && existing.hostname && existing.hostname !== existing.ip) continue;
    if (incoming !== undefined && incoming !== null && incoming !== '') {
      protectOrApply(key, incoming);
    }
  }
  if (input.ip) {
    if (!existing.ip) {
      protectOrApply('ip', input.ip);
    } else if (input.ip !== existing.ip) {
      // Keep the first IP as the primary address when another known IP reports the same device.
      const sameDeviceWithMultipleIps = existing.ipConfigurations.some((config) => config.ip === input.ip)
        || incomingConfigs.some((config) => config.ip === existing.ip);
      if (!sameDeviceWithMultipleIps) protectOrApply('ip', input.ip);
    }
  }
  const configMap = new Map<string, IpConfiguration>();
  for (const config of existing.ipConfigurations) configMap.set(config.ip, config);
  for (const config of incomingConfigs) {
    const previous = configMap.get(config.ip);
    configMap.set(config.ip, previous ? {
      ip: config.ip,
      subnet: config.subnet ?? previous.subnet,
      gateway: config.gateway ?? previous.gateway,
      mac: config.mac ?? previous.mac,
      interface: config.interface ?? previous.interface,
    } : config);
  }
  if (input.ip && input.ip !== merged.ip && !configMap.has(input.ip)) {
    configMap.set(input.ip, {
      ip: input.ip,
      subnet: input.subnet ?? null,
      gateway: input.gateway ?? null,
      mac: input.mac ?? null,
      interface: null,
    });
  }
  merged.ipConfigurations = normalizeIpConfigurations([...configMap.values()]);
  if (Object.prototype.hasOwnProperty.call(input, 'loggedOnUser')) {
    const incoming = input.loggedOnUser ?? null;
    if (!manualFields.has('loggedOnUser') || (incoming !== null && incoming !== '')) {
      protectOrApply('loggedOnUser', incoming);
    }
  }
  if (input.type && isKnownAssetType(input.type) && !(existing.type !== 'unknown' && input.type === 'unknown')) {
    protectOrApply('type', input.type);
  }
  if (input.status) protectOrApply('status', input.status);
  if (input.criticality) protectOrApply('criticality', input.criticality);
  if (Array.isArray(input.installedApps)) merged.installedApps = normalizeInstalledApps(input.installedApps);
  if (Array.isArray(input.memoryModules) && input.memoryModules.length) {
    protectOrApply('memoryModules', normalizeMemoryModules(input.memoryModules));
  }
  if (Array.isArray(input.shares)) merged.shares = normalizeWindowsShares(input.shares);
  if (Array.isArray(input.printers)) merged.printers = normalizeInstalledPrinters(input.printers);
  if (input.printerHealth) {
    const incomingHealth = normalizePrinterHealth(input.printerHealth);
    if (incomingHealth) merged.printerHealth = incomingHealth;
  }
  if (Array.isArray(input.lldpLinks)) merged.lldpLinks = normalizeLldpLinks(input.lldpLinks);
  if (input.pendingRestart) {
    const incomingRestart = normalizePendingRestart(input.pendingRestart);
    if (incomingRestart) merged.pendingRestart = incomingRestart;
  }
  if (Array.isArray(input.openPorts) && input.openPorts.length) {
    protectOrApply('openPorts', normalizeOpenPorts(input.openPorts));
  }
  if (input.tags?.length) {
    const mergedTags = Array.from(new Set([...(existing.tags ?? []), ...input.tags]));
    protectOrApply('tags', mergedTags);
  }
  if (input.notes) protectOrApply('notes', input.notes);
  merged.sources = Array.from(new Set([...existing.sources, source, ...(input.sources ?? [])])) as DiscoverySource[];
  merged.lastSeen = now;
  merged.updatedAt = now;
  if (scanId) merged.lastScanId = scanId;

  db.prepare(`
    UPDATE assets SET
      external_id = ?, hostname = ?, ip = ?, mac = ?, type = ?, manufacturer = ?, model = ?, serial = ?, os = ?,
      os_version = ?, firmware = ?, status = ?, criticality = ?, location = ?, department = ?, subnet = ?, vlan = ?,
      gateway = ?, uptime_hours = ?, logged_on_user = ?, installed_apps = ?, ip_configurations = ?, cpu_model = ?, cpu_cores = ?, memory_gb = ?, memory_modules = ?, shares = ?, printers = ?, printer_health = ?, lldp_links = ?, pending_restart = ?, disk_gb = ?, open_ports = ?,
      sources = ?, tags = ?, notes = ?, cloud_provider = ?, cloud_region = ?, cloud_account_id = ?, instance_type = ?,
      manual_fields = ?, pending_changes = ?, last_seen = ?, last_scan_id = ?, updated_at = ?
    WHERE id = ?
  `).run(
    merged.externalId, merged.hostname, merged.ip, merged.mac, merged.type, merged.manufacturer, merged.model,
    merged.serial, merged.os, merged.osVersion, merged.firmware, merged.status, merged.criticality, merged.location,
    merged.department, merged.subnet, merged.vlan, merged.gateway, merged.uptimeHours, merged.loggedOnUser,
    JSON.stringify(merged.installedApps ?? []), JSON.stringify(merged.ipConfigurations ?? []), merged.cpuModel, merged.cpuCores,
    merged.memoryGb, JSON.stringify(merged.memoryModules ?? []), JSON.stringify(merged.shares ?? []), JSON.stringify(merged.printers ?? []), merged.printerHealth ? JSON.stringify(merged.printerHealth) : null, JSON.stringify(merged.lldpLinks ?? []), merged.pendingRestart ? JSON.stringify(merged.pendingRestart) : null, merged.diskGb, JSON.stringify(merged.openPorts), JSON.stringify(merged.sources),
    JSON.stringify(merged.tags), merged.notes, merged.cloudProvider, merged.cloudRegion, merged.cloudAccountId, merged.instanceType,
    JSON.stringify([...manualFields]), JSON.stringify(pending), merged.lastSeen, merged.lastScanId, merged.updatedAt, merged.id,
  );

  return { asset: merged, created: false };
}

/** Create an asset by hand with no network scan. Always creates a new record. */
export function createManualAsset(input: AssetInput & { siteId?: string | null }): Asset {
  const { asset } = upsertDiscoveredAsset(
    { ...input, sources: ['manual'], status: input.status ?? 'unknown' },
    'manual',
    null,
    { forceCreate: true },
  );
  if (input.siteId) updateAssetDetails(asset.id, { siteId: input.siteId }, { markManual: false });
  return getAsset(asset.id)!;
}

/** Apply a detected status change, but keep a hand-edited status and record the detected value as pending. */
function applyAssetStatus(
  id: string,
  status: AssetStatus,
  source: DiscoverySource,
  detectedAt: string = nowIso(),
  skipUnchanged = false,
): Asset | null {
  const existing = getAsset(id);
  if (!existing) return null;
  const protection = readAssetProtection(id);
  const pending = { ...protection.pending };
  let nextStatus: AssetStatus = status;
  if (protection.manualFields.includes('status')) {
    const currentValue = normalizeFieldValue('status', existing.status);
    const scannedValue = normalizeFieldValue('status', status);
    if (sameFieldValue('status', currentValue, scannedValue)) {
      delete pending.status;
    } else {
      const previous = pending.status;
      const dismissed = !!previous?.dismissed && sameFieldValue('status', previous.scannedValue, scannedValue);
      pending.status = {
        field: 'status',
        currentValue,
        scannedValue,
        source,
        scanId: null,
        detectedAt,
        ...(dismissed ? { dismissed: true } : {}),
      };
    }
    nextStatus = existing.status;
  } else {
    delete pending.status;
  }
  if (skipUnchanged && nextStatus === existing.status && JSON.stringify(pending) === JSON.stringify(protection.pending)) {
    return existing;
  }
  db.prepare('UPDATE assets SET status = ?, pending_changes = ?, updated_at = ? WHERE id = ?').run(
    nextStatus, JSON.stringify(pending), detectedAt, id,
  );
  return getAsset(id);
}

/** Mark a cloud asset that is no longer returned as offline, unless status was edited by hand. */
export function markMissingCloudAssetOffline(id: string, detectedAt: string = nowIso()): Asset | null {
  return applyAssetStatus(id, 'offline', 'cloud', detectedAt);
}

/** Apply a live reachability result, such as from a ping, to the asset status. */
export function setAssetLiveStatus(id: string, status: AssetStatus): Asset | null {
  return applyAssetStatus(id, status, 'network', nowIso(), true);
}

export function updateAssetDetails(
  id: string,
  patch: AssetDetailsPatch,
  options: { markManual?: boolean } = {},
): Asset | null {
  const existing = getAsset(id);
  if (!existing) return null;
  const normalizedPatch = { ...patch };
  if ('openPorts' in patch) normalizedPatch.openPorts = normalizeOpenPorts(patch.openPorts);
  if ('memoryModules' in patch) normalizedPatch.memoryModules = normalizeMemoryModules(patch.memoryModules);
  const next = { ...existing, ...normalizedPatch, updatedAt: nowIso() };
  const protection = readAssetProtection(id);
  const manualFields = new Set(protection.manualFields);
  const pending = { ...protection.pending };
  if (options.markManual !== false) {
    const changed = (Object.keys(patch) as (keyof AssetDetailsPatch)[]).filter((field) =>
      JSON.stringify((existing as any)[field] ?? null) !== JSON.stringify((next as any)[field] ?? null));
    for (const field of changed) {
      if (!MANUAL_FIELD_SET.has(field)) continue;
      manualFields.add(field);
      const entry = pending[field];
      if (!entry) continue;
      if (sameFieldValue(field, (next as any)[field], entry.scannedValue)) {
        delete pending[field];
      } else {
        pending[field] = {
          ...entry,
          currentValue: normalizeFieldValue(field, (next as any)[field]),
          dismissed: false,
        };
      }
    }
  }
  db.prepare(`
    UPDATE assets SET
      external_id = ?, hostname = ?, ip = ?, mac = ?, type = ?, category_id = ?, manufacturer = ?, model = ?, serial = ?, os = ?,
      os_version = ?, logged_on_user = ?, firmware = ?, status = ?, criticality = ?, location = ?, site_id = ?, department = ?,
      owner = ?, subnet = ?, vlan = ?, gateway = ?, uptime_hours = ?, cpu_model = ?, cpu_cores = ?, memory_gb = ?, memory_modules = ?,
      disk_gb = ?, open_ports = ?, tags = ?, notes = ?, cloud_provider = ?, cloud_region = ?, cloud_account_id = ?, instance_type = ?,
      manual_fields = ?, pending_changes = ?, updated_at = ?
    WHERE id = ?
  `).run(
    next.externalId, next.hostname, next.ip, next.mac, next.type, next.categoryId, next.manufacturer, next.model, next.serial, next.os,
    next.osVersion, next.loggedOnUser, next.firmware, next.status, next.criticality, next.location, next.siteId ?? null, next.department,
    next.owner, next.subnet, next.vlan, next.gateway, next.uptimeHours, next.cpuModel, next.cpuCores, next.memoryGb,
    JSON.stringify(normalizeMemoryModules(next.memoryModules)), next.diskGb, JSON.stringify(normalizeOpenPorts(next.openPorts)), JSON.stringify(next.tags), next.notes, next.cloudProvider, next.cloudRegion, next.cloudAccountId,
    next.instanceType, JSON.stringify([...manualFields]), JSON.stringify(pending), next.updatedAt, id,
  );
  return getAsset(id);
}

export function resolveAssetPendingChange(
  id: string,
  field: string,
  action: 'accept' | 'dismiss',
): AssetManualState | null {
  const existing = getAsset(id);
  if (!existing || !MANUAL_FIELD_SET.has(field)) return null;
  const protection = readAssetProtection(id);
  const change = protection.pending[field];
  if (!change || change.dismissed) return null;
  if (action === 'dismiss') {
    protection.pending[field] = { ...change, dismissed: true };
    writeAssetProtection(id, protection);
    return getAssetManualState(id);
  }
  updateAssetDetails(id, { [field]: change.scannedValue } as AssetDetailsPatch, { markManual: false });
  const latest = readAssetProtection(id);
  latest.manualFields = latest.manualFields.filter((name) => name !== field);
  delete latest.pending[field];
  writeAssetProtection(id, latest);
  return getAssetManualState(id);
}

export function deleteAsset(id: string): boolean {
  const res = db.prepare('DELETE FROM assets WHERE id = ?').run(id);
  return Number(res.changes) > 0;
}

// ───────────────────────────── Sites ─────────────────────────────

function rowToSite(row: Row): Site {
  return {
    id: row.id,
    name: row.name,
    assetCount: Number(row.asset_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listSites(): Site[] {
  const rows = db.prepare(`
    SELECT s.*, (SELECT COUNT(*) FROM assets a WHERE a.site_id = s.id) AS asset_count
    FROM sites s
    ORDER BY s.name COLLATE NOCASE ASC
  `).all() as Row[];
  return rows.map(rowToSite);
}

export function getSite(id: string): Site | null {
  const row = db.prepare(`
    SELECT s.*, (SELECT COUNT(*) FROM assets a WHERE a.site_id = s.id) AS asset_count
    FROM sites s WHERE s.id = ?
  `).get(id) as Row | undefined;
  return row ? rowToSite(row) : null;
}

export function findSiteByName(name: string, excludeId?: string): Site | null {
  const row = (excludeId
    ? db.prepare('SELECT id FROM sites WHERE name = ? COLLATE NOCASE AND id != ? LIMIT 1').get(name, excludeId)
    : db.prepare('SELECT id FROM sites WHERE name = ? COLLATE NOCASE LIMIT 1').get(name)) as Row | undefined;
  return row ? getSite(row.id) : null;
}

export function createSite(name: string): Site {
  const id = newId('site');
  const now = nowIso();
  db.prepare('INSERT INTO sites (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)').run(id, name, now, now);
  return getSite(id)!;
}

export function updateSite(id: string, name: string): Site | null {
  const existing = getSite(id);
  if (!existing) return null;
  db.prepare('UPDATE sites SET name = ?, updated_at = ? WHERE id = ?').run(name, nowIso(), id);
  return getSite(id);
}

export function deleteSite(id: string): boolean {
  const res = db.prepare('DELETE FROM sites WHERE id = ?').run(id);
  return Number(res.changes) > 0;
}

// ───────────────────────────── People ─────────────────────────────

function rowToPerson(row: Row): Person {
  return {
    id: row.id,
    name: row.name,
    assetCount: Number(row.asset_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listPeople(): Person[] {
  const rows = db.prepare(`
    SELECT p.*, (SELECT COUNT(*) FROM assets a WHERE a.owner = p.name COLLATE NOCASE) AS asset_count
    FROM people p
    ORDER BY p.name COLLATE NOCASE ASC
  `).all() as Row[];
  return rows.map(rowToPerson);
}

export function getPerson(id: string): Person | null {
  const row = db.prepare(`
    SELECT p.*, (SELECT COUNT(*) FROM assets a WHERE a.owner = p.name COLLATE NOCASE) AS asset_count
    FROM people p WHERE p.id = ?
  `).get(id) as Row | undefined;
  return row ? rowToPerson(row) : null;
}

export function findPersonByName(name: string, excludeId?: string): Person | null {
  const row = (excludeId
    ? db.prepare('SELECT id FROM people WHERE name = ? COLLATE NOCASE AND id != ? LIMIT 1').get(name, excludeId)
    : db.prepare('SELECT id FROM people WHERE name = ? COLLATE NOCASE LIMIT 1').get(name)) as Row | undefined;
  return row ? getPerson(row.id) : null;
}

export function createPerson(name: string): Person {
  const id = newId('person');
  const now = nowIso();
  db.prepare('INSERT INTO people (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)').run(id, name, now, now);
  return getPerson(id)!;
}

export function updatePerson(id: string, name: string): Person | null {
  const existing = getPerson(id);
  if (!existing) return null;
  const now = nowIso();
  db.prepare('UPDATE people SET name = ?, updated_at = ? WHERE id = ?').run(name, now, id);
  if (existing.name !== name) {
    db.prepare('UPDATE assets SET owner = ?, updated_at = ? WHERE owner = ? COLLATE NOCASE').run(name, now, existing.name);
  }
  return getPerson(id);
}

export function deletePerson(id: string): boolean {
  const res = db.prepare('DELETE FROM people WHERE id = ?').run(id);
  return Number(res.changes) > 0;
}

// ───────────────────────────── Departments ─────────────────────────────

function rowToDepartment(row: Row): Department {
  return {
    id: row.id,
    name: row.name,
    assetCount: Number(row.asset_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listDepartments(): Department[] {
  const rows = db.prepare(`
    SELECT d.*, (SELECT COUNT(*) FROM assets a WHERE a.department = d.name COLLATE NOCASE) AS asset_count
    FROM departments d
    ORDER BY d.name COLLATE NOCASE ASC
  `).all() as Row[];
  return rows.map(rowToDepartment);
}

export function getDepartment(id: string): Department | null {
  const row = db.prepare(`
    SELECT d.*, (SELECT COUNT(*) FROM assets a WHERE a.department = d.name COLLATE NOCASE) AS asset_count
    FROM departments d WHERE d.id = ?
  `).get(id) as Row | undefined;
  return row ? rowToDepartment(row) : null;
}

export function findDepartmentByName(name: string, excludeId?: string): Department | null {
  const row = (excludeId
    ? db.prepare('SELECT id FROM departments WHERE name = ? COLLATE NOCASE AND id != ? LIMIT 1').get(name, excludeId)
    : db.prepare('SELECT id FROM departments WHERE name = ? COLLATE NOCASE LIMIT 1').get(name)) as Row | undefined;
  return row ? getDepartment(row.id) : null;
}

export function createDepartment(name: string): Department {
  const id = newId('dept');
  const now = nowIso();
  db.prepare('INSERT INTO departments (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)').run(id, name, now, now);
  return getDepartment(id)!;
}

export function updateDepartment(id: string, name: string): Department | null {
  const existing = getDepartment(id);
  if (!existing) return null;
  const now = nowIso();
  db.prepare('UPDATE departments SET name = ?, updated_at = ? WHERE id = ?').run(name, now, id);
  if (existing.name !== name) {
    db.prepare('UPDATE assets SET department = ?, updated_at = ? WHERE department = ? COLLATE NOCASE').run(name, now, existing.name);
  }
  return getDepartment(id);
}

export function deleteDepartment(id: string): boolean {
  const res = db.prepare('DELETE FROM departments WHERE id = ?').run(id);
  return Number(res.changes) > 0;
}

// ───────────────────────────── Manufacturers ─────────────────────────────

function rowToManufacturer(row: Row): Manufacturer {
  return {
    id: row.id,
    name: row.name,
    assetCount: Number(row.asset_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listManufacturers(): Manufacturer[] {
  const rows = db.prepare(`
    SELECT m.*, (SELECT COUNT(*) FROM assets a WHERE a.manufacturer = m.name COLLATE NOCASE) AS asset_count
    FROM manufacturers m
    ORDER BY m.name COLLATE NOCASE ASC
  `).all() as Row[];
  return rows.map(rowToManufacturer);
}

export function getManufacturer(id: string): Manufacturer | null {
  const row = db.prepare(`
    SELECT m.*, (SELECT COUNT(*) FROM assets a WHERE a.manufacturer = m.name COLLATE NOCASE) AS asset_count
    FROM manufacturers m WHERE m.id = ?
  `).get(id) as Row | undefined;
  return row ? rowToManufacturer(row) : null;
}

export function findManufacturerByName(name: string, excludeId?: string): Manufacturer | null {
  const row = (excludeId
    ? db.prepare('SELECT id FROM manufacturers WHERE name = ? COLLATE NOCASE AND id != ? LIMIT 1').get(name, excludeId)
    : db.prepare('SELECT id FROM manufacturers WHERE name = ? COLLATE NOCASE LIMIT 1').get(name)) as Row | undefined;
  return row ? getManufacturer(row.id) : null;
}

export function createManufacturer(name: string): Manufacturer {
  const id = newId('mfr');
  const now = nowIso();
  db.prepare('INSERT INTO manufacturers (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)').run(id, name, now, now);
  return getManufacturer(id)!;
}

export function updateManufacturer(id: string, name: string): Manufacturer | null {
  const existing = getManufacturer(id);
  if (!existing) return null;
  const now = nowIso();
  db.prepare('UPDATE manufacturers SET name = ?, updated_at = ? WHERE id = ?').run(name, now, id);
  if (existing.name !== name) {
    db.prepare('UPDATE assets SET manufacturer = ?, updated_at = ? WHERE manufacturer = ? COLLATE NOCASE').run(name, now, existing.name);
  }
  return getManufacturer(id);
}

export function deleteManufacturer(id: string): boolean {
  const res = db.prepare('DELETE FROM manufacturers WHERE id = ?').run(id);
  return Number(res.changes) > 0;
}

// ───────────────────────────── Device types ─────────────────────────────

function rowToDeviceType(row: Row): DeviceType {
  return {
    id: row.id,
    key: row.key,
    label: row.label,
    builtIn: !!row.built_in,
    assetCount: Number(row.asset_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

const DEVICE_TYPE_SELECT = `
  SELECT t.*, (SELECT COUNT(*) FROM assets a WHERE a.type = t.key) AS asset_count
  FROM device_types t
`;

export function listDeviceTypes(): DeviceType[] {
  const rows = db.prepare(`${DEVICE_TYPE_SELECT} ORDER BY t.sort_order ASC, t.label COLLATE NOCASE ASC`).all() as Row[];
  return rows.map(rowToDeviceType);
}

export function getDeviceType(id: string): DeviceType | null {
  const row = db.prepare(`${DEVICE_TYPE_SELECT} WHERE t.id = ?`).get(id) as Row | undefined;
  return row ? rowToDeviceType(row) : null;
}

export function findDeviceTypeByKey(key: string): DeviceType | null {
  const row = db.prepare(`${DEVICE_TYPE_SELECT} WHERE t.key = ?`).get(key) as Row | undefined;
  return row ? rowToDeviceType(row) : null;
}

export function findDeviceTypeByLabel(label: string, excludeId?: string): DeviceType | null {
  const row = (excludeId
    ? db.prepare('SELECT id FROM device_types WHERE label = ? COLLATE NOCASE AND id != ? LIMIT 1').get(label, excludeId)
    : db.prepare('SELECT id FROM device_types WHERE label = ? COLLATE NOCASE LIMIT 1').get(label)) as Row | undefined;
  return row ? getDeviceType(row.id) : null;
}

export function isKnownAssetType(type: string | null | undefined): type is AssetType {
  if (!type) return false;
  return !!db.prepare('SELECT 1 AS found FROM device_types WHERE key = ? LIMIT 1').get(type);
}

function newDeviceTypeKey(label: string): string {
  const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40);
  const base = /^[a-z]/.test(slug) ? slug : `type_${slug || 'custom'}`;
  let key = base;
  let suffix = 2;
  while (findDeviceTypeByKey(key)) {
    key = `${base}_${suffix}`;
    suffix += 1;
  }
  return key;
}

export function createDeviceType(label: string): DeviceType {
  const id = newId('dtype');
  const now = nowIso();
  const orderRow = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS max_order FROM device_types').get() as Row | undefined;
  db.prepare('INSERT INTO device_types (id, key, label, built_in, sort_order, created_at, updated_at) VALUES (?, ?, ?, 0, ?, ?, ?)')
    .run(id, newDeviceTypeKey(label), label, Number(orderRow?.max_order ?? 0) + 1, now, now);
  return getDeviceType(id)!;
}

export function updateDeviceTypeLabel(id: string, label: string): DeviceType | null {
  const existing = getDeviceType(id);
  if (!existing) return null;
  db.prepare('UPDATE device_types SET label = ?, updated_at = ? WHERE id = ?').run(label, nowIso(), id);
  return getDeviceType(id);
}

export function deleteDeviceType(id: string): boolean {
  const res = db.prepare('DELETE FROM device_types WHERE id = ?').run(id);
  return Number(res.changes) > 0;
}

// ───────────────────────────── Categories ─────────────────────────────

function rowToCategory(row: Row): Category {
  return {
    id: row.id,
    name: row.name,
    builtIn: !!row.built_in,
    assetCount: Number(row.asset_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listCategories(): Category[] {
  const rows = db.prepare(`
    SELECT c.*, (SELECT COUNT(*) FROM assets a WHERE a.category_id = c.id) AS asset_count
    FROM categories c
    ORDER BY c.sort_order ASC, c.name COLLATE NOCASE ASC
  `).all() as Row[];
  return rows.map(rowToCategory);
}

export function getCategory(id: string): Category | null {
  const row = db.prepare(`
    SELECT c.*, (SELECT COUNT(*) FROM assets a WHERE a.category_id = c.id) AS asset_count
    FROM categories c WHERE c.id = ?
  `).get(id) as Row | undefined;
  return row ? rowToCategory(row) : null;
}

export function findCategoryByName(name: string, excludeId?: string): Category | null {
  const row = (excludeId
    ? db.prepare('SELECT id FROM categories WHERE name = ? COLLATE NOCASE AND id != ? LIMIT 1').get(name, excludeId)
    : db.prepare('SELECT id FROM categories WHERE name = ? COLLATE NOCASE LIMIT 1').get(name)) as Row | undefined;
  return row ? getCategory(row.id) : null;
}

export function createCategory(name: string): Category {
  const id = newId('cat');
  const now = nowIso();
  const orderRow = db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS max_order FROM categories').get() as Row | undefined;
  db.prepare('INSERT INTO categories (id, name, built_in, sort_order, created_at, updated_at) VALUES (?, ?, 0, ?, ?, ?)')
    .run(id, name, Number(orderRow?.max_order ?? 0) + 1, now, now);
  return getCategory(id)!;
}

export function updateCategoryName(id: string, name: string): Category | null {
  const existing = getCategory(id);
  if (!existing) return null;
  db.prepare('UPDATE categories SET name = ?, updated_at = ? WHERE id = ?').run(name, nowIso(), id);
  return getCategory(id);
}

export function deleteCategory(id: string): boolean {
  const res = db.prepare('DELETE FROM categories WHERE id = ?').run(id);
  return Number(res.changes) > 0;
}

// ───────────────────────────── Findings ─────────────────────────────

function rowToFinding(row: Row): Finding {
  return {
    id: row.id,
    assetId: row.asset_id,
    assetHostname: row.asset_hostname ?? undefined,
    assetIp: row.asset_ip ?? undefined,
    assetType: row.asset_type ?? undefined,
    title: row.title,
    description: row.description,
    severity: row.severity,
    category: row.category,
    remediation: row.remediation,
    status: row.status,
    detectedAt: row.detected_at,
    resolvedAt: row.resolved_at ?? null,
  };
}

export function listFindings(opts: { status?: string; severity?: string; assetId?: string; category?: string } = {}): Finding[] {
  const where: string[] = [];
  const params: string[] = [];
  if (opts.status && opts.status !== 'all') {
    where.push('f.status = ?');
    params.push(opts.status);
  }
  if (opts.severity && opts.severity !== 'all' && SEVERITIES.includes(opts.severity as Severity)) {
    where.push('f.severity = ?');
    params.push(opts.severity);
  }
  if (opts.assetId) {
    where.push('f.asset_id = ?');
    params.push(opts.assetId);
  }
  if (opts.category && opts.category !== 'all') {
    where.push('f.category = ?');
    params.push(opts.category);
  }
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const rows = db.prepare(`
    SELECT f.*, a.hostname AS asset_hostname, a.ip AS asset_ip, a.type AS asset_type
    FROM findings f JOIN assets a ON a.id = f.asset_id
    ${whereSql}
    ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
      f.detected_at DESC
  `).all(...params) as Row[];
  return rows.map(rowToFinding);
}

export function getFinding(id: string): Finding | null {
  const row = db.prepare(`
    SELECT f.*, a.hostname AS asset_hostname, a.ip AS asset_ip, a.type AS asset_type
    FROM findings f JOIN assets a ON a.id = f.asset_id WHERE f.id = ?
  `).get(id) as Row | undefined;
  return row ? rowToFinding(row) : null;
}

export function createFinding(input: Omit<Finding, 'assetHostname' | 'assetIp' | 'assetType' | 'resolvedAt'> & { resolvedAt?: string | null }): Finding {
  const id = input.id || newId('fnd');
  db.prepare(`
    INSERT INTO findings (id, asset_id, title, description, severity, category, remediation, status, detected_at, resolved_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, input.assetId, input.title, input.description, input.severity, input.category, input.remediation, input.status, input.detectedAt, input.resolvedAt ?? null);
  return getFinding(id)!;
}

export function setFindingStatus(id: string, status: 'open' | 'resolved'): Finding | null {
  const existing = getFinding(id);
  if (!existing) return null;
  db.prepare('UPDATE findings SET status = ?, resolved_at = ? WHERE id = ?').run(status, status === 'resolved' ? nowIso() : null, id);
  return getFinding(id);
}

// ───────────────────────────── Activity ─────────────────────────────

export function addActivity(type: Activity['type'], title: string, detail = '', assetId: string | null = null, createdAt?: string): Activity {
  const id = newId('act');
  const when = createdAt ?? nowIso();
  db.prepare('INSERT INTO activity (id, type, title, detail, asset_id, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
    id, type, title, detail, assetId, when,
  );
  return { id, type, title, detail, assetId, createdAt: when };
}

export function listActivity(limit = 30): Activity[] {
  const rows = db.prepare('SELECT * FROM activity ORDER BY created_at DESC LIMIT ?').all(limit) as Row[];
  return rows.map((r) => ({
    id: r.id, type: r.type, title: r.title, detail: r.detail, assetId: r.asset_id ?? null, createdAt: r.created_at,
  }));
}

// ───────────────────────────── Scans ─────────────────────────────

function rowToScan(row: Row): Scan {
  return {
    id: row.id,
    name: row.name,
    target: row.target,
    profile: row.profile,
    mode: row.mode,
    protocols: jsonParse<Protocol[]>(row.protocols, []),
    credentialIds: jsonParse<string[]>(row.credential_ids, []),
    status: row.status,
    progress: row.progress,
    phase: row.phase,
    discovered: row.discovered,
    updated: row.updated,
    failed: row.failed,
    startedAt: row.started_at ?? null,
    completedAt: row.completed_at ?? null,
    durationMs: row.duration_ms ?? null,
    logs: jsonParse<ScanLogEntry[]>(row.logs, []),
    error: row.error ?? null,
    createdAt: row.created_at,
  };
}

export function listScans(limit = 50): Scan[] {
  const rows = db.prepare('SELECT * FROM scans ORDER BY created_at DESC LIMIT ?').all(limit) as Row[];
  return rows.map(rowToScan);
}

export function getScan(id: string): Scan | null {
  const row = db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as Row | undefined;
  return row ? rowToScan(row) : null;
}

export function createScan(input: {
  name: string;
  target: string;
  profile: string;
  mode: ScanMode;
  protocols: Protocol[];
  credentialIds?: string[];
}): Scan {
  const id = newId('scn');
  const now = nowIso();
  db.prepare(`
    INSERT INTO scans (id, name, target, profile, mode, protocols, credential_ids, status, progress, phase, logs, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', 0, 'Queued', '[]', ?)
  `).run(id, input.name, input.target, input.profile, input.mode, JSON.stringify(input.protocols), JSON.stringify(input.credentialIds ?? []), now);
  return getScan(id)!;
}

export function updateScan(
  id: string,
  patch: Partial<Pick<Scan, 'status' | 'progress' | 'phase' | 'discovered' | 'updated' | 'failed' | 'startedAt' | 'completedAt' | 'durationMs' | 'logs' | 'error'>>,
): void {
  const sets: string[] = [];
  const params: (string | number | null)[] = [];
  const map: Record<string, string> = {
    status: 'status', progress: 'progress', phase: 'phase', discovered: 'discovered', updated: 'updated', failed: 'failed',
    startedAt: 'started_at', completedAt: 'completed_at', durationMs: 'duration_ms', logs: 'logs', error: 'error',
  };
  for (const [key, col] of Object.entries(map)) {
    if (key in patch) {
      const value = (patch as any)[key];
      sets.push(`${col} = ?`);
      if (key === 'logs') params.push(JSON.stringify(value ?? []));
      else params.push(value ?? null);
    }
  }
  if (!sets.length) return;
  params.push(id);
  db.prepare(`UPDATE scans SET ${sets.join(', ')} WHERE id = ?`).run(...params);
}

export function appendScanLog(id: string, message: string, level: ScanLogEntry['level'] = 'info'): void {
  const scan = getScan(id);
  if (!scan) return;
  const logs = [...scan.logs, { t: nowIso(), message, level }].slice(-120);
  updateScan(id, { logs });
}

export function failStaleScans(): void {
  const stale = db.prepare("SELECT id FROM scans WHERE status IN ('queued','running')").all() as Row[];
  for (const row of stale) {
    updateScan(row.id, { status: 'failed', phase: 'Interrupted', error: 'The server restarted before this scan finished.', completedAt: nowIso() });
  }
}

// ───────────────────────────── Credentials ─────────────────────────────

function rowToCredential(row: Row): Credential {
  return {
    id: row.id,
    name: row.name,
    protocol: row.protocol,
    kind: row.kind,
    hostHint: row.host_hint ?? null,
    username: row.username ?? null,
    summary: row.summary,
    fields: jsonParse<Record<string, string>>(row.meta, {}),
    isDemo: !!row.is_demo,
    lastUsedAt: row.last_used_at ?? null,
    lastTestStatus: row.last_test_status ?? null,
    lastTestMessage: row.last_test_message ?? null,
    createdAt: row.created_at,
  };
}

export function listCredentials(): Credential[] {
  const rows = db.prepare('SELECT * FROM credentials ORDER BY created_at ASC').all() as Row[];
  return rows.map(rowToCredential);
}

export function getCredential(id: string): Credential | null {
  const row = db.prepare('SELECT * FROM credentials WHERE id = ?').get(id) as Row | undefined;
  return row ? rowToCredential(row) : null;
}

export function getCredentialSecret(id: string): { credential: Credential; config: Record<string, string> } | null {
  const row = db.prepare('SELECT * FROM credentials WHERE id = ?').get(id) as Row | undefined;
  if (!row) return null;
  return {
    credential: rowToCredential(row),
    config: decryptJson<Record<string, string>>(row.secret_encrypted, {}),
  };
}

export function createCredential(input: {
  name: string;
  protocol: 'snmp' | 'ssh' | 'wmi';
  kind: Credential['kind'];
  hostHint?: string | null;
  username?: string | null;
  summary?: string;
  meta?: Record<string, string>;
  secret: Record<string, string>;
}): Credential {
  const id = newId('crd');
  db.prepare(`
    INSERT INTO credentials (id, name, protocol, kind, host_hint, username, summary, meta, secret_encrypted, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id, input.name, input.protocol, input.kind, input.hostHint ?? null, input.username ?? null, input.summary ?? '',
    JSON.stringify(input.meta ?? {}), encryptJson(input.secret), nowIso(),
  );
  return getCredential(id)!;
}

export function updateCredentialTest(id: string, status: 'ok' | 'failed', message: string): void {
  db.prepare('UPDATE credentials SET last_test_status = ?, last_test_message = ? WHERE id = ?').run(status, message.slice(0, 300), id);
}

export function touchCredential(id: string): void {
  db.prepare('UPDATE credentials SET last_used_at = ? WHERE id = ?').run(nowIso(), id);
}

export function deleteCredential(id: string): boolean {
  return Number(db.prepare('DELETE FROM credentials WHERE id = ?').run(id).changes) > 0;
}

// ───────────────────────────── Cloud accounts ─────────────────────────────

function rowToCloudAccount(row: Row): CloudAccount {
  return {
    id: row.id,
    provider: row.provider,
    name: row.name,
    accountId: row.account_id,
    regions: jsonParse<string[]>(row.regions, []),
    summary: row.summary,
    status: row.status,
    assetCount: row.asset_count,
    lastSync: row.last_sync ?? null,
    lastError: row.last_error ?? null,
    isDemo: !!row.is_demo,
    fields: jsonParse<Record<string, string>>(row.meta, {}),
    createdAt: row.created_at,
  };
}

export function listCloudAccounts(): CloudAccount[] {
  const rows = db.prepare('SELECT * FROM cloud_accounts ORDER BY created_at ASC').all() as Row[];
  return rows.map(rowToCloudAccount);
}

export function getCloudAccount(id: string): CloudAccount | null {
  const row = db.prepare('SELECT * FROM cloud_accounts WHERE id = ?').get(id) as Row | undefined;
  return row ? rowToCloudAccount(row) : null;
}

export function getCloudAccountSecret(id: string): { account: CloudAccount; config: Record<string, string> } | null {
  const row = db.prepare('SELECT * FROM cloud_accounts WHERE id = ?').get(id) as Row | undefined;
  if (!row) return null;
  return {
    account: rowToCloudAccount(row),
    config: decryptJson<Record<string, string>>(row.credential_encrypted, {}),
  };
}

export function createCloudAccount(input: {
  provider: CloudProvider;
  name: string;
  accountId: string;
  regions: string[];
  summary?: string;
  meta?: Record<string, string>;
  secret: Record<string, string>;
}): CloudAccount {
  const id = newId('cld');
  db.prepare(`
    INSERT INTO cloud_accounts (id, provider, name, account_id, regions, summary, meta, credential_encrypted, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id, input.provider, input.name, input.accountId, JSON.stringify(input.regions), input.summary ?? '', JSON.stringify(input.meta ?? {}),
    encryptJson(input.secret), nowIso(),
  );
  return getCloudAccount(id)!;
}

export function updateCloudAccount(
  id: string,
  patch: Partial<Pick<CloudAccount, 'status' | 'assetCount' | 'lastSync' | 'lastError'>>,
): void {
  const existing = getCloudAccount(id);
  if (!existing) return;
  const next = { ...existing, ...patch };
  db.prepare('UPDATE cloud_accounts SET status = ?, asset_count = ?, last_sync = ?, last_error = ? WHERE id = ?').run(
    next.status, next.assetCount, next.lastSync, next.lastError, id,
  );
}

export function refreshCloudAssetCount(id: string): number {
  const count = (db.prepare("SELECT COUNT(*) AS c FROM assets WHERE cloud_account_id = ? AND is_demo = 0").get(id) as Row).c as number;
  db.prepare('UPDATE cloud_accounts SET asset_count = ? WHERE id = ?').run(count, id);
  return count;
}

export function deleteCloudAccount(id: string): boolean {
  return Number(db.prepare('DELETE FROM cloud_accounts WHERE id = ?').run(id).changes) > 0;
}

// ───────────────────────────── Schedules ─────────────────────────────

function rowToSchedule(row: Row): Schedule {
  return {
    id: row.id,
    name: row.name,
    target: row.target,
    profile: row.profile,
    mode: row.mode,
    protocols: jsonParse<Protocol[]>(row.protocols, []),
    cadence: row.cadence,
    nextRun: row.next_run ?? null,
    lastRun: row.last_run ?? null,
    enabled: !!row.enabled,
    isDemo: !!row.is_demo,
    createdAt: row.created_at,
  };
}

export function listSchedules(): Schedule[] {
  const rows = db.prepare('SELECT * FROM schedules ORDER BY created_at ASC').all() as Row[];
  return rows.map(rowToSchedule);
}

export function createSchedule(input: {
  name: string;
  target: string;
  profile: string;
  mode: ScanMode;
  protocols: Protocol[];
  cadence: Schedule['cadence'];
  nextRun: string;
}): Schedule {
  const id = newId('sch');
  db.prepare(`
    INSERT INTO schedules (id, name, target, profile, mode, protocols, cadence, next_run, enabled, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `).run(id, input.name, input.target, input.profile, input.mode, JSON.stringify(input.protocols), input.cadence, input.nextRun, nowIso());
  const row = db.prepare('SELECT * FROM schedules WHERE id = ?').get(id) as Row;
  return rowToSchedule(row);
}

export function updateSchedule(id: string, patch: Partial<Pick<Schedule, 'enabled' | 'nextRun' | 'lastRun'>>): Schedule | null {
  const row = db.prepare('SELECT * FROM schedules WHERE id = ?').get(id) as Row | undefined;
  if (!row) return null;
  const next = { ...rowToSchedule(row), ...patch };
  db.prepare('UPDATE schedules SET enabled = ?, next_run = ?, last_run = ? WHERE id = ?').run(next.enabled ? 1 : 0, next.nextRun, next.lastRun, id);
  const updated = db.prepare('SELECT * FROM schedules WHERE id = ?').get(id) as Row;
  return rowToSchedule(updated);
}

export function deleteSchedule(id: string): boolean {
  return Number(db.prepare('DELETE FROM schedules WHERE id = ?').run(id).changes) > 0;
}

// ───────────────────────────── Website monitors ─────────────────────────────

function rowToWebsiteCheck(row: Row): WebsiteCheck {
  return {
    id: row.id,
    monitorId: row.monitor_id,
    checkedAt: row.checked_at,
    up: !!row.up,
    httpStatus: row.http_status ?? null,
    responseMs: row.response_ms ?? null,
    error: row.error ?? null,
    certExpiresAt: row.cert_expires_at ?? null,
  };
}

function rowToWebsiteMonitor(row: Row): WebsiteMonitor {
  const cutoff = new Date(Date.now() - 86400000).toISOString();
  const recent = (db.prepare('SELECT * FROM website_checks WHERE monitor_id = ? ORDER BY checked_at DESC, id DESC LIMIT 20').all(row.id) as Row[]).map(rowToWebsiteCheck);
  const stats = db.prepare('SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN up = 1 THEN 1 ELSE 0 END), 0) AS up FROM website_checks WHERE monitor_id = ? AND checked_at >= ?').get(row.id, cutoff) as Row;
  const total = Number(stats?.total ?? 0);
  const upCount = Number(stats?.up ?? 0);
  const lastUp = row.last_up === null || row.last_up === undefined ? null : row.last_up === 1;
  const status: WebsiteMonitor['status'] = !row.last_checked_at || lastUp === null ? 'pending' : lastUp ? 'up' : 'down';
  return {
    id: row.id,
    name: row.name,
    url: row.url,
    frequencyMinutes: row.frequency_minutes,
    enabled: !!row.enabled,
    status,
    lastCheckedAt: row.last_checked_at ?? null,
    nextCheckAt: row.next_check_at ?? null,
    lastHttpStatus: row.last_http_status ?? null,
    lastResponseMs: row.last_response_ms ?? null,
    lastError: row.last_error ?? null,
    lastCertExpiresAt: row.last_cert_expires_at ?? null,
    uptime24h: total ? Math.round((upCount / total) * 1000) / 10 : null,
    checks24h: total,
    recentChecks: recent,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listWebsiteMonitors(): WebsiteMonitor[] {
  const rows = db.prepare('SELECT * FROM website_monitors ORDER BY created_at ASC').all() as Row[];
  return rows.map(rowToWebsiteMonitor);
}

export function getWebsiteMonitor(id: string): WebsiteMonitor | null {
  const row = db.prepare('SELECT * FROM website_monitors WHERE id = ?').get(id) as Row | undefined;
  return row ? rowToWebsiteMonitor(row) : null;
}

export function createWebsiteMonitor(input: { name: string; url: string; frequencyMinutes: number; enabled?: boolean }): WebsiteMonitor {
  const id = newId('web');
  const now = nowIso();
  const enabled = input.enabled !== false;
  db.prepare(`
    INSERT INTO website_monitors (id, name, url, frequency_minutes, enabled, next_check_at, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, input.name, input.url, input.frequencyMinutes, enabled ? 1 : 0, enabled ? now : null, now, now);
  return getWebsiteMonitor(id)!;
}

export function updateWebsiteMonitor(
  id: string,
  patch: Partial<Pick<WebsiteMonitor, 'name' | 'url' | 'frequencyMinutes' | 'enabled'>>,
): WebsiteMonitor | null {
  const existing = getWebsiteMonitor(id);
  if (!existing) return null;
  const next = { ...existing, ...patch };
  let nextCheckAt = existing.nextCheckAt;
  if (next.enabled && (!existing.enabled || next.url !== existing.url || next.frequencyMinutes !== existing.frequencyMinutes || !nextCheckAt)) {
    nextCheckAt = nowIso();
  }
  db.prepare(`
    UPDATE website_monitors
    SET name = ?, url = ?, frequency_minutes = ?, enabled = ?, next_check_at = ?, updated_at = ?
    WHERE id = ?
  `).run(next.name, next.url, next.frequencyMinutes, next.enabled ? 1 : 0, nextCheckAt, nowIso(), id);
  const updated = getWebsiteMonitor(id)!;
  addWebsiteCertificateRecovery(existing, updated);
  return updated;
}

export function deleteWebsiteMonitor(id: string): boolean {
  return Number(db.prepare('DELETE FROM website_monitors WHERE id = ?').run(id).changes) > 0;
}

export function listDueWebsiteMonitorIds(now = nowIso()): string[] {
  const rows = db.prepare(`
    SELECT id FROM website_monitors
    WHERE enabled = 1 AND (next_check_at IS NULL OR next_check_at <= ?)
    ORDER BY next_check_at ASC
  `).all(now) as Row[];
  return rows.map((row) => row.id);
}

export function recordWebsiteCheck(
  monitorId: string,
  result: { up: boolean; httpStatus: number | null; responseMs: number | null; error: string | null; certExpiresAt: string | null },
): WebsiteMonitor | null {
  const row = db.prepare('SELECT frequency_minutes FROM website_monitors WHERE id = ?').get(monitorId) as Row | undefined;
  if (!row) return null;
  const checkedAt = nowIso();
  const nextCheckAt = new Date(Date.parse(checkedAt) + Number(row.frequency_minutes) * 60000).toISOString();
  db.prepare(`
    INSERT INTO website_checks (id, monitor_id, checked_at, up, http_status, response_ms, error, cert_expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(newId('chk'), monitorId, checkedAt, result.up ? 1 : 0, result.httpStatus, result.responseMs, result.error, result.certExpiresAt);
  db.prepare(`
    UPDATE website_monitors
    SET last_checked_at = ?, last_up = ?, last_http_status = ?, last_response_ms = ?, last_error = ?, last_cert_expires_at = COALESCE(?, last_cert_expires_at), next_check_at = ?
    WHERE id = ?
  `).run(checkedAt, result.up ? 1 : 0, result.httpStatus, result.responseMs, result.error, result.certExpiresAt, nextCheckAt, monitorId);
  db.prepare(`
    DELETE FROM website_checks
    WHERE monitor_id = ? AND id NOT IN (
      SELECT id FROM website_checks WHERE monitor_id = ? ORDER BY checked_at DESC, id DESC LIMIT 200
    )
  `).run(monitorId, monitorId);
  return getWebsiteMonitor(monitorId);
}

export function addWebsiteAlert(
  monitorId: string,
  kind: WebsiteAlert['kind'],
  name: string,
  url: string,
  detail: string,
  createdAt?: string,
): WebsiteAlert {
  const id = newId('wal');
  const when = createdAt ?? nowIso();
  db.prepare(`
    INSERT INTO website_alerts (id, monitor_id, kind, name, url, detail, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(id, monitorId, kind, name, url, detail, when);
  return { id, monitorId, kind, name, url, detail, createdAt: when };
}

const CERTIFICATE_WARNING_WINDOW_MS = 30 * 86400000;

/** True when an enabled HTTPS monitor has a certificate that expires within 30 days or has expired. */
export function isWebsiteCertificateWarning(
  monitor: Pick<WebsiteMonitor, 'enabled' | 'url' | 'lastCertExpiresAt'>,
  now = Date.now(),
): boolean {
  if (!monitor.enabled || !/^https:\/\//i.test(monitor.url) || !monitor.lastCertExpiresAt) return false;
  const expires = Date.parse(monitor.lastCertExpiresAt);
  return Number.isFinite(expires) && expires <= now + CERTIFICATE_WARNING_WINDOW_MS;
}

function certificateRecoveryDetail(monitor: WebsiteMonitor, now: number): string {
  const https = /^https:\/\//i.test(monitor.url);
  if (monitor.enabled && https && monitor.lastCertExpiresAt) {
    const expires = Date.parse(monitor.lastCertExpiresAt);
    if (Number.isFinite(expires) && expires > now + CERTIFICATE_WARNING_WINDOW_MS) {
      const days = Math.ceil((expires - now) / 86400000);
      const date = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }).format(new Date(expires));
      return `SSL certificate warning cleared · renewed, expires ${date} · ${days} ${days === 1 ? 'day' : 'days'} left`;
    }
  }
  if (!monitor.enabled) return 'SSL certificate warning cleared · monitor paused';
  if (!https) return 'SSL certificate warning cleared · URL no longer uses HTTPS';
  return 'SSL certificate warning cleared';
}

/** Record a recovery alert when an active certificate warning clears. */
export function addWebsiteCertificateRecovery(previous: WebsiteMonitor, current: WebsiteMonitor, now = Date.now()): WebsiteAlert | null {
  if (!isWebsiteCertificateWarning(previous, now) || isWebsiteCertificateWarning(current, now)) return null;
  const detail = certificateRecoveryDetail(current, now);
  addActivity('system', `SSL certificate warning cleared: ${current.name}`, `${current.url} · ${detail}`);
  return addWebsiteAlert(current.id, 'recovered', current.name, current.url, detail);
}

export function listWebsiteAlerts(limit = 30): WebsiteAlert[] {
  const rows = db.prepare('SELECT * FROM website_alerts ORDER BY created_at DESC, id DESC LIMIT ?').all(limit) as Row[];
  return rows.map((row) => ({
    id: row.id,
    monitorId: row.monitor_id,
    kind: row.kind === 'recovered' ? 'recovered' : 'down',
    name: row.name,
    url: row.url,
    detail: row.detail ?? '',
    createdAt: row.created_at,
  }));
}

export function listDownWebsiteMonitors(): { id: string; name: string; url: string; error: string | null; lastCheckedAt: string | null }[] {
  const rows = db.prepare(`
    SELECT id, name, url, last_error, last_checked_at FROM website_monitors
    WHERE enabled = 1 AND last_up = 0
    ORDER BY name COLLATE NOCASE ASC
  `).all() as Row[];
  return rows.map((row) => ({
    id: row.id,
    name: row.name,
    url: row.url,
    error: row.last_error ?? null,
    lastCheckedAt: row.last_checked_at ?? null,
  }));
}

/** Active HTTPS monitors with a certificate that expires within 30 days or has expired. */
export function listWebsiteCertificateWarnings(now = Date.now()): WebsiteCertificateWarning[] {
  const limit = new Date(now + CERTIFICATE_WARNING_WINDOW_MS).toISOString();
  const rows = db.prepare(`
    SELECT id, name, url, last_cert_expires_at, last_checked_at FROM website_monitors
    WHERE enabled = 1 AND LOWER(url) LIKE 'https://%'
      AND last_cert_expires_at IS NOT NULL AND last_cert_expires_at <= ?
    ORDER BY last_cert_expires_at ASC, name COLLATE NOCASE ASC
  `).all(limit) as Row[];
  return rows.map((row) => ({
    id: row.id,
    name: row.name,
    url: row.url,
    expiresAt: row.last_cert_expires_at,
    lastCheckedAt: row.last_checked_at ?? null,
  }));
}

// ───────────────────────────── Overview & reports ─────────────────────────────

function classifyOs(os: string | null, cloudProvider: string | null): string {
  if (cloudProvider) {
    if (/windows/i.test(os ?? '')) return 'Windows';
    if (/ubuntu|debian|linux|amazon|red hat|centos|fedora/i.test(os ?? '')) return 'Linux (cloud)';
  }
  const value = os ?? '';
  if (/windows server/i.test(value)) return 'Windows Server';
  if (/windows/i.test(value)) return 'Windows';
  if (/ubuntu/i.test(value)) return 'Ubuntu';
  if (/debian/i.test(value)) return 'Debian';
  if (/macos|mac os/i.test(value)) return 'macOS';
  if (/ios|ios xe|nx-os|arista eos|fortiOS|pan-os/i.test(value)) return 'Network OS';
  if (/linux/i.test(value)) return 'Linux';
  if (/synology|dsm|pure|firmware|embedded/i.test(value)) return 'Appliance OS';
  return 'Other / unknown';
}

export function getOverviewData(): OverviewData {
  const assets = (db.prepare(ASSET_SELECT).all() as Row[]).map(rowToAsset);
  const scans = listScans(6);
  const findings = listFindings({ status: 'open' });
  const printerHealthFindings = findings.filter((finding) => finding.category === 'Printer health');
  const weekAgo = Date.now() - 7 * 24 * 3600 * 1000;

  const countBy = <T extends string>(items: T[]): Record<string, number> =>
    items.reduce<Record<string, number>>((acc, key) => { acc[key] = (acc[key] ?? 0) + 1; return acc; }, {});

  const typeCounts = countBy(assets.map((a) => a.type));
  const statusCounts = countBy(assets.map((a) => a.status));
  const sourceCounts = countBy(assets.flatMap((a) => a.sources));
  const severityCounts = countBy(findings.map((f) => f.severity));

  const locationMap = new Map<string, { location: string; count: number; online: number }>();
  for (const asset of assets) {
    const location = asset.location || 'Unassigned';
    const entry = locationMap.get(location) ?? { location, count: 0, online: 0 };
    entry.count += 1;
    if (asset.status === 'online') entry.online += 1;
    locationMap.set(location, entry);
  }

  const siteMap = new Map<string, { id: string | null; name: string; count: number; online: number }>();
  for (const site of listSites()) siteMap.set(site.id, { id: site.id, name: site.name, count: 0, online: 0 });
  const unassignedSite = { id: null as string | null, name: 'Unassigned', count: 0, online: 0 };
  for (const asset of assets) {
    const online = asset.status === 'online' ? 1 : 0;
    if (asset.siteId) {
      const entry = siteMap.get(asset.siteId) ?? { id: asset.siteId, name: asset.siteName ?? 'Unknown site', count: 0, online: 0 };
      entry.count += 1;
      entry.online += online;
      siteMap.set(asset.siteId, entry);
    } else {
      unassignedSite.count += 1;
      unassignedSite.online += online;
    }
  }
  const siteDistribution = [...siteMap.values(), ...(unassignedSite.count ? [unassignedSite] : [])]
    .sort((a, b) => b.count - a.count || (a.id === null ? 1 : b.id === null ? -1 : a.name.localeCompare(b.name)));

  const osCounts = new Map<string, number>();
  for (const asset of assets) {
    const family = classifyOs(asset.os, asset.cloudProvider);
    osCounts.set(family, (osCounts.get(family) ?? 0) + 1);
  }

  const lastScan = scans[0] ?? null;
  const managed = assets.filter((a) => a.sources.some((s) => s !== 'network')).length;
  const total = assets.length;

  const creds = listCredentials();
  const clouds = listCloudAccounts();
  const cloudReady = clouds.some((c) => !c.isDemo);
  const wmiTransport = wmiDependency();
  const wmiProfiles = creds.some((c) => c.protocol === 'wmi' && !c.isDemo);
  const snmpReady = creds.some((c) => c.protocol === 'snmp' && !c.isDemo);
  const protocolHealth: OverviewData['protocolHealth'] = [
    {
      key: 'snmp',
      label: 'SNMP',
      assets: assets.filter((a) => a.sources.includes('snmp')).length,
      status: snmpReady ? 'operational' : 'needs_setup',
      detail: snmpReady ? 'Read-only profile configured' : 'Add a community or v3 profile for live scans',
    },
    {
      key: 'lldp',
      label: 'LLDP',
      assets: assets.filter((a) => a.sources.includes('lldp')).length,
      status: snmpReady ? 'operational' : 'needs_setup',
      detail: snmpReady ? 'Reads LLDP-MIB over SNMP' : 'Add an SNMP profile for LLDP scans',
    },
    {
      key: 'wmi',
      label: 'WMI',
      assets: assets.filter((a) => a.sources.includes('wmi')).length,
      status: wmiTransport.backend && wmiProfiles ? 'operational' : 'needs_setup',
      detail: !wmiTransport.backend
        ? wmiTransport.setupCommand
          ? `WMI transport missing — run ${wmiTransport.setupCommand} to install Impacket`
          : 'WMI transport missing — install PowerShell 5.1 to query WMI'
        : wmiProfiles
          ? 'WMI transport ready · Windows profile configured'
          : 'WMI transport ready — add a Windows profile',
    },
    {
      key: 'ssh',
      label: 'SSH',
      assets: assets.filter((a) => a.sources.includes('ssh')).length,
      status: creds.some((c) => c.protocol === 'ssh' && !c.isDemo) ? 'operational' : 'needs_setup',
      detail: creds.some((c) => c.protocol === 'ssh' && !c.isDemo) ? 'Key or password profile configured' : 'Add a credential for Linux & network gear',
    },
    {
      key: 'cloud',
      label: 'Cloud APIs',
      assets: assets.filter((a) => a.sources.includes('cloud')).length,
      status: cloudReady ? 'operational' : 'needs_setup',
      detail: cloudReady ? 'Read-only accounts connected' : 'Connect AWS, Azure or GCP',
    },
  ];

  const attention: OverviewData['attention'] = findings
    .slice(0, 5)
    .map((f) => ({
      id: f.id,
      title: f.title,
      detail: f.assetHostname ? `${f.assetHostname} · ${f.category}` : f.category,
      severity: f.severity,
      assetId: f.assetId,
      createdAt: f.detectedAt,
    }));

  return {
    stats: {
      totalAssets: total,
      online: statusCounts.online ?? 0,
      offline: statusCounts.offline ?? 0,
      warning: statusCounts.warning ?? 0,
      unknown: statusCounts.unknown ?? 0,
      discoveredThisWeek: assets.filter((a) => new Date(a.firstSeen).getTime() > weekAgo).length,
      openFindings: findings.length,
      criticalFindings: severityCounts.critical ?? 0,
      sources: protocolHealth.length,
      coveragePercent: total ? Math.round((managed / total) * 100) : 0,
      lastScanAt: lastScan?.completedAt ?? lastScan?.startedAt ?? null,
      lastScanName: lastScan?.name ?? null,
      lastScanStatus: lastScan?.status ?? null,
    },
    typeDistribution: (() => {
      const deviceTypes = listDeviceTypes();
      const knownKeys = new Set(deviceTypes.map((type) => type.key));
      return [
        ...deviceTypes.filter((type) => typeCounts[type.key]).map((type) => ({ key: type.key as AssetType, label: type.label, count: typeCounts[type.key] })),
        ...Object.entries(typeCounts)
          .filter(([key]) => !knownKeys.has(key))
          .map(([key, count]) => ({ key: key as AssetType, label: TYPE_LABELS[key as AssetType] ?? key, count })),
      ];
    })(),
    sourceDistribution: (Object.keys(SOURCE_LABELS) as DiscoverySource[])
      .filter((key) => sourceCounts[key])
      .map((key) => ({ key, label: SOURCE_LABELS[key], count: sourceCounts[key] })),
    printerHealthFindings,
    statusDistribution: STATUSES.map((key) => ({
      key,
      label: key.charAt(0).toUpperCase() + key.slice(1),
      count: statusCounts[key] ?? 0,
    })),
    locationDistribution: [...locationMap.values()].sort((a, b) => b.count - a.count),
    siteDistribution,
    severityDistribution: SEVERITIES.map((key) => ({
      key,
      label: key.charAt(0).toUpperCase() + key.slice(1),
      count: severityCounts[key] ?? 0,
    })),
    osFamilies: [...osCounts.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
    recentAssets: [...assets].sort((a, b) => b.firstSeen.localeCompare(a.firstSeen)).slice(0, 5),
    recentScans: scans,
    recentActivity: listActivity(12),
    protocolHealth,
    attention,
  };
}

export function getDataCounts() {
  const count = (table: string) => (db.prepare(`SELECT COUNT(*) AS c FROM ${table}`).get() as Row).c as number;
  return {
    assets: count('assets'),
    scans: count('scans'),
    credentials: count('credentials'),
    cloudAccounts: count('cloud_accounts'),
    schedules: count('schedules'),
    findings: count('findings'),
    activity: count('activity'),
  };
}
