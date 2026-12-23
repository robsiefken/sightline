export type AssetType =
  | 'server'
  | 'laptop'
  | 'workstation'
  | 'switch'
  | 'router'
  | 'printer'
  | 'iot'
  | 'storage'
  | 'access_point'
  | 'unknown';

export type AssetStatus = 'online' | 'offline' | 'warning' | 'unknown';
export type Criticality = 'critical' | 'high' | 'medium' | 'low';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type DiscoverySource = 'snmp' | 'lldp' | 'ssh' | 'wmi' | 'cloud' | 'network' | 'manual';
export type Protocol = 'snmp' | 'lldp' | 'ssh' | 'wmi' | 'cloud';
export type WindowsPowerAction = 'logoff' | 'shutdown' | 'restart';
export type ScanMode = 'live' | 'demo';

export interface WmiRuntime {
  backend: 'windows' | 'impacket' | null;
  command: string | null;
  note: string;
  setupCommand: string | null;
}

type ScanStatus = 'queued' | 'running' | 'completed' | 'failed';

export interface PortInfo {
  port: number;
  protocol: 'tcp' | 'udp';
  service: string;
  product?: string;
  exposed?: boolean;
}

export interface InstalledApp {
  name: string;
  version: string | null;
  publisher: string | null;
  installDate: string | null;
}

export interface IpConfiguration {
  ip: string;
  subnet: string | null;
  gateway: string | null;
  mac: string | null;
  interface: string | null;
}

export interface MemoryModule {
  slot: string;
  capacityGb: number | null;
  inUse: boolean;
}

export interface WindowsShare {
  name: string;
  path: string | null;
  description: string | null;
  type: string | null;
}

export interface InstalledPrinter {
  name: string;
  kind: 'local' | 'network';
  port: string | null;
  driver: string | null;
  shared: boolean;
  shareName: string | null;
  default: boolean;
  status: string | null;
}

export type PrinterSupplyClass = 'consumed' | 'receptacle' | 'other';
export type PrinterSupplyStatus = 'ok' | 'low' | 'empty' | 'full' | 'unknown';

export interface PrinterSupply {
  index: string;
  name: string;
  type: string | null;
  color: string | null;
  supplyClass: PrinterSupplyClass;
  level: number | null;
  maxCapacity: number | null;
  percent: number | null;
  unit: string | null;
  status: PrinterSupplyStatus;
}

export type PrinterAlertSeverity = 'critical' | 'warning';

export interface PrinterAlert {
  index: string;
  severity: PrinterAlertSeverity;
  code: number | null;
  label: string;
  description: string | null;
  ageSeconds: number | null;
}

export type PrinterTrayStatus = 'ok' | 'low' | 'empty' | 'check' | 'unknown';

export interface PrinterTray {
  index: string;
  name: string;
  media: string | null;
  level: number | null;
  maxCapacity: number | null;
  percent: number | null;
  status: PrinterTrayStatus;
  statusLabel: string;
}

export type PrinterState = 'ready' | 'printing' | 'warming-up' | 'busy' | 'error' | 'offline' | 'unknown';

export interface PrinterHealth {
  state: PrinterState;
  deviceStatus: string | null;
  pageCount: number | null;
  supplies: PrinterSupply[];
  alerts: PrinterAlert[];
  trays: PrinterTray[];
  errorStates: string[];
  panelMessage: string[];
  collectedAt: string;
}

export type PendingRestartLevel = 'required' | 'optional';

export interface PendingRestart {
  pending: boolean;
  level: PendingRestartLevel | null;
  reasons: string[];
  requiredReasons: string[];
  optionalReasons: string[];
  collectedAt: string;
}

export interface LldpLink {
  localPort: string;
  neighbor: string;
  neighborPort: string | null;
  capabilities: string[];
}

export interface DeviceImage {
  url: string;
  title: string;
  sourceUrl: string | null;
  author: string | null;
  license: string | null;
  licenseVersion: string | null;
  width: number | null;
  height: number | null;
}

export interface Asset {
  id: string;
  externalId: string | null;
  hostname: string;
  ip: string | null;
  ipConfigurations: IpConfiguration[];
  mac: string | null;
  type: AssetType;
  categoryId: string;
  manufacturer: string | null;
  model: string | null;
  serial: string | null;
  os: string | null;
  osVersion: string | null;
  loggedOnUser: string | null;
  pendingRestart: PendingRestart | null;
  installedApps: InstalledApp[];
  firmware: string | null;
  status: AssetStatus;
  criticality: Criticality;
  location: string | null;
  siteId: string | null;
  siteName: string | null;
  department: string | null;
  owner: string | null;
  subnet: string | null;
  vlan: string | null;
  gateway: string | null;
  uptimeHours: number | null;
  cpuModel: string | null;
  cpuCores: number | null;
  memoryGb: number | null;
  memoryModules: MemoryModule[];
  shares: WindowsShare[];
  printers: InstalledPrinter[];
  printerHealth: PrinterHealth | null;
  lldpLinks: LldpLink[];
  diskGb: number | null;
  openPorts: PortInfo[];
  sources: DiscoverySource[];
  tags: string[];
  notes: string;
  cloudProvider: string | null;
  cloudRegion: string | null;
  cloudAccountId: string | null;
  instanceType: string | null;
  firstSeen: string;
  lastSeen: string;
  lastScanId: string | null;
  isDemo: boolean;
  createdAt: string;
  updatedAt: string;
}

export type AssetInput = Partial<Omit<Asset, 'id' | 'firstSeen' | 'lastSeen' | 'createdAt' | 'updatedAt'>> & {
  hostname?: string;
  ip?: string | null;
};

export type AssetDetailsPatch = Partial<Pick<Asset,
  | 'externalId' | 'hostname' | 'ip' | 'mac' | 'type' | 'manufacturer' | 'model' | 'serial' | 'os' | 'osVersion'
  | 'loggedOnUser' | 'firmware' | 'status' | 'criticality' | 'location' | 'siteId' | 'department' | 'owner' | 'subnet' | 'vlan'
  | 'gateway' | 'uptimeHours' | 'cpuModel' | 'cpuCores' | 'memoryGb' | 'memoryModules' | 'diskGb' | 'openPorts' | 'tags' | 'notes'
  | 'cloudProvider' | 'cloudRegion' | 'cloudAccountId' | 'instanceType' | 'categoryId'
>>;

export type AssetFieldValue = string | number | string[] | PortInfo[] | MemoryModule[] | null;

export interface AssetPendingChange {
  field: string;
  currentValue: AssetFieldValue;
  scannedValue: AssetFieldValue;
  source: DiscoverySource;
  scanId: string | null;
  detectedAt: string;
}

export interface AssetManualState {
  manualFields: string[];
  pendingChanges: AssetPendingChange[];
}

export interface Site {
  id: string;
  name: string;
  assetCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface Person {
  id: string;
  name: string;
  assetCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface Department {
  id: string;
  name: string;
  assetCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface Manufacturer {
  id: string;
  name: string;
  assetCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface DeviceType {
  id: string;
  key: string;
  label: string;
  builtIn: boolean;
  assetCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface Category {
  id: string;
  name: string;
  builtIn: boolean;
  assetCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface Finding {
  id: string;
  assetId: string;
  assetHostname?: string;
  assetIp?: string | null;
  assetType?: AssetType;
  title: string;
  description: string;
  severity: Severity;
  category: string;
  remediation: string;
  status: 'open' | 'resolved';
  detectedAt: string;
  resolvedAt: string | null;
}

export interface ScanLogEntry {
  t: string;
  message: string;
  level: 'info' | 'success' | 'warn' | 'error';
}

export interface Scan {
  id: string;
  name: string;
  target: string;
  profile: string;
  mode: ScanMode;
  protocols: Protocol[];
  credentialIds: string[];
  status: ScanStatus;
  progress: number;
  phase: string;
  discovered: number;
  updated: number;
  failed: number;
  startedAt: string | null;
  completedAt: string | null;
  durationMs: number | null;
  logs: ScanLogEntry[];
  error: string | null;
  createdAt: string;
}

export interface Credential {
  id: string;
  name: string;
  protocol: 'snmp' | 'ssh' | 'wmi';
  kind: 'snmp_v2c' | 'snmp_v3' | 'ssh_password' | 'ssh_key' | 'wmi';
  hostHint: string | null;
  username: string | null;
  summary: string;
  fields: Record<string, string>;
  isDemo: boolean;
  lastUsedAt: string | null;
  lastTestStatus: 'ok' | 'failed' | null;
  lastTestMessage: string | null;
  createdAt: string;
}

export type CloudProvider = 'aws' | 'azure' | 'gcp';

export interface CloudAccount {
  id: string;
  provider: CloudProvider;
  name: string;
  accountId: string;
  regions: string[];
  summary: string;
  status: 'connected' | 'error' | 'syncing';
  assetCount: number;
  lastSync: string | null;
  lastError: string | null;
  isDemo: boolean;
  fields: Record<string, string>;
  createdAt: string;
}

export interface Schedule {
  id: string;
  name: string;
  target: string;
  profile: string;
  mode: ScanMode;
  protocols: Protocol[];
  cadence: 'hourly' | 'daily' | 'weekly';
  nextRun: string | null;
  lastRun: string | null;
  enabled: boolean;
  isDemo: boolean;
  createdAt: string;
}

export interface WebsiteCheck {
  id: string;
  monitorId: string;
  checkedAt: string;
  up: boolean;
  httpStatus: number | null;
  responseMs: number | null;
  error: string | null;
  certExpiresAt: string | null;
}

export interface WebsiteMonitor {
  id: string;
  name: string;
  url: string;
  frequencyMinutes: number;
  enabled: boolean;
  status: 'pending' | 'up' | 'down';
  lastCheckedAt: string | null;
  nextCheckAt: string | null;
  lastHttpStatus: number | null;
  lastResponseMs: number | null;
  lastError: string | null;
  lastCertExpiresAt: string | null;
  uptime24h: number | null;
  checks24h: number;
  recentChecks: WebsiteCheck[];
  createdAt: string;
  updatedAt: string;
}

export interface WebsiteAlert {
  id: string;
  monitorId: string;
  name: string;
  url: string;
  kind: 'down' | 'recovered';
  detail: string;
  createdAt: string;
}

export interface WebsiteCertificateWarning {
  id: string;
  name: string;
  url: string;
  expiresAt: string;
  lastCheckedAt: string | null;
}

export interface WebsiteAlertState {
  alerts: WebsiteAlert[];
  down: { id: string; name: string; url: string; error: string | null; lastCheckedAt: string | null }[];
  certificates: WebsiteCertificateWarning[];
}

export interface Activity {
  id: string;
  type: 'discovery' | 'scan' | 'cloud' | 'finding' | 'system' | 'asset';
  title: string;
  detail: string;
  assetId: string | null;
  createdAt: string;
}

export interface OverviewData {
  stats: {
    totalAssets: number;
    online: number;
    offline: number;
    warning: number;
    unknown: number;
    discoveredThisWeek: number;
    openFindings: number;
    criticalFindings: number;
    sources: number;
    coveragePercent: number;
    lastScanAt: string | null;
    lastScanName: string | null;
    lastScanStatus: string | null;
  };
  typeDistribution: { key: AssetType; label: string; count: number }[];
  sourceDistribution: { key: DiscoverySource; label: string; count: number }[];
  printerHealthFindings: Finding[];
  statusDistribution: { key: AssetStatus; label: string; count: number }[];
  locationDistribution: { location: string; count: number; online: number }[];
  siteDistribution: { id: string | null; name: string; count: number; online: number }[];
  severityDistribution: { key: Severity; label: string; count: number }[];
  osFamilies: { name: string; count: number }[];
  recentAssets: Asset[];
  recentScans: Scan[];
  recentActivity: Activity[];
  protocolHealth: {
    key: Protocol;
    label: string;
    assets: number;
    status: 'operational' | 'needs_setup';
    detail: string;
  }[];
  attention: { id: string; title: string; detail: string; severity: Severity; assetId: string; createdAt: string }[];
}

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  pages: number;
}
