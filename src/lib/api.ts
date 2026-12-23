import { isPrivateIp, isValidHostname } from '../../shared/network';
import type {
  Activity, Asset, AssetManualState, AssetStatus, AssetType, CloudAccount, Credential, Finding, OverviewData, PortInfo, Scan, Schedule, Severity, WmiRuntime,
} from '../../shared/types';

export type HealthData = {
  ok: boolean;
  name: string;
  counts: { assets: number; scans: number; credentials: number; cloudAccounts: number; schedules: number; findings: number; activity: number };
  openFindings: number;
  criticalFindings: number;
  activeScans: number;
  protocolHealth: { key: string; label: string; assets: number; status: 'operational' | 'needs_setup'; detail: string }[];
  time: string;
};

class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers: {
        ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    throw new ApiError('Cannot reach the Sightline server. Check that it is still running.', 0);
  }
  if (res.status === 401 && !path.startsWith('/api/auth/')) {
    window.dispatchEvent(new Event('sightline:unauthorized'));
  }
  const text = await res.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = null; }
  if (!res.ok) {
    throw new ApiError(data?.error || `Request failed with status ${res.status}.`, res.status);
  }
  return data as T;
}

export const apiGet = <T,>(path: string) => api<T>(path);
export const apiPost = <T,>(path: string, body: unknown) => api<T>(path, { method: 'POST', body: JSON.stringify(body) });
export const apiPatch = <T,>(path: string, body: unknown) => api<T>(path, { method: 'PATCH', body: JSON.stringify(body) });
export const apiDelete = <T,>(path: string) => api<T>(path, { method: 'DELETE' });

export type OverviewResponse = OverviewData;

export interface AssetDetailResponse {
  asset: Asset;
  findings: Finding[];
  activity: Activity[];
  lastScan: Scan | null;
  manualFields: AssetManualState['manualFields'];
  pendingChanges: AssetManualState['pendingChanges'];
  sshTerminalAvailable: boolean;
  sshTerminalIdleTimeoutMs: number;
  windowsCommandAvailable: boolean;
}

export interface AssetsMeta {
  locations: string[];
  types: { type: AssetType; count: number }[];
  sites: { id: string; name: string }[];
  people: string[];
  departments: string[];
  manufacturers: string[];
  deviceTypes: { key: string; label: string }[];
  categories: { id: string; name: string }[];
}

export interface RuntimeInfo {
  wmi: WmiRuntime;
}

export interface FindingsResponse {
  items: Finding[];
  total: number;
  summary: { open: number; resolved: number; critical: number; high: number; medium: number; low: number };
  categories: string[];
}

export interface ScansResponse { items: Scan[]; active: Scan[]; }
export interface CredentialsResponse { items: Credential[]; runtime: RuntimeInfo; }
export interface CloudResponse { items: CloudAccount[]; runtime: RuntimeInfo; }
export interface SchedulesResponse { items: Schedule[]; }

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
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

export function pluralize(count: number, singular: string, plural?: string): string {
  return `${count.toLocaleString()} ${count === 1 ? singular : plural ?? `${singular}s`}`;
}

export function timeAgo(iso?: string | null, now = Date.now()): string {
  if (!iso) return '—';
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return '—';
  const diff = now - t;
  const future = diff < 0;
  const abs = Math.abs(diff);
  const minute = 60000, hour = 3600000, day = 86400000;
  if (abs < 45000) return future ? 'in a moment' : 'just now';
  if (abs < hour) {
    const m = Math.round(abs / minute);
    return future ? `in ${m} min` : `${m} min ago`;
  }
  if (abs < day) {
    const h = Math.round(abs / hour);
    return future ? `in ${h} hr` : `${h} hr ago`;
  }
  if (abs < 7 * day) {
    const d = Math.round(abs / day);
    return future ? `in ${d} day${d === 1 ? '' : 's'}` : `${d} day${d === 1 ? '' : 's'} ago`;
  }
  return formatDate(iso);
}

export function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }).format(d);
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false }).format(d);
}

export function formatTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(d);
}

export function formatDuration(ms?: number | null): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const totalSeconds = Math.round(ms / 1000);
  if (totalSeconds < 60) return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;
  const m = Math.floor(totalSeconds / 60);
  const s = totalSeconds % 60;
  return `${m}m ${String(s).padStart(2, '0')}s`;
}

export function formatUptime(hours?: number | null): string {
  if (hours === null || hours === undefined || hours <= 0) return '—';
  const days = Math.floor(hours / 24);
  const h = hours % 24;
  if (days === 0) return `${h}h`;
  return `${days}d ${h}h`;
}

export type CertificateTone = 'ok' | 'warn' | 'danger' | 'unknown';

export interface CertificateStatus {
  tone: CertificateTone;
  title: string;
  detail: string;
  pill: string;
  pillClass: string;
}

/** Describe an SSL certificate expiry date. Warn at 30 days or less and use danger at 7 days or less. */
export function certificateStatus(expiresAt: string | null, now = Date.now()): CertificateStatus {
  const unknown: CertificateStatus = {
    tone: 'unknown',
    title: 'SSL certificate expiry is not known',
    detail: 'Run a check to read the certificate.',
    pill: 'Unknown',
    pillClass: 'pill--neutral',
  };
  if (!expiresAt) return unknown;
  const end = Date.parse(expiresAt);
  if (!Number.isFinite(end)) return unknown;
  const day = 86400000;
  const days = Math.ceil((end - now) / day);
  const date = formatDate(expiresAt);
  if (days <= 0) {
    const ago = Math.abs(Math.floor((now - end) / day));
    return {
      tone: 'danger',
      title: 'SSL certificate has expired',
      detail: ago > 0 ? `${date} · expired ${pluralize(ago, 'day')} ago` : `${date} · expired today`,
      pill: 'Expired',
      pillClass: 'pill--danger',
    };
  }
  if (days <= 30) {
    const urgent = days <= 7;
    return {
      tone: urgent ? 'danger' : 'warn',
      title: 'SSL certificate expires soon',
      detail: `${date} · ${pluralize(days, 'day')} left`,
      pill: 'Expires soon',
      pillClass: urgent ? 'pill--danger' : 'pill--amber',
    };
  }
  return {
    tone: 'ok',
    title: `SSL certificate expires ${date}`,
    detail: `${pluralize(days, 'day')} left`,
    pill: 'Valid',
    pillClass: 'pill--ok',
  };
}

export function hostCountHint(target: string): { count: number; hostname?: boolean; error?: string } {
  const t = target.trim();
  if (!t) return { count: 0 };
  if (/[a-z]/i.test(t)) {
    if (!isValidHostname(t)) return { count: 0, error: 'Enter a valid hostname or FQDN, for example server.example.local.' };
    return { count: 1, hostname: true };
  }
  const validIp = (ip: string) => {
    const parts = ip.split('.');
    return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  };
  if (t.includes('/')) {
    const [ip, prefixRaw] = t.split('/');
    const prefix = Number(prefixRaw);
    if (!validIp(ip) || !Number.isInteger(prefix) || prefix < 8 || prefix > 32) return { count: 0, error: 'Invalid CIDR block. Example: 192.168.10.0/24.' };
    const size = 2 ** (32 - prefix);
    return { count: prefix <= 30 ? size - 2 : size };
  }
  if (t.includes('-')) {
    const [start, endRaw] = t.split('-').map((s) => s.trim());
    if (!validIp(start)) return { count: 0, error: 'Invalid IP range. Example: 192.168.10.20-192.168.10.60.' };
    const parts = start.split('.');
    const end = endRaw.includes('.') ? endRaw : [...parts.slice(0, 3), endRaw].join('.');
    if (!validIp(end)) return { count: 0, error: 'Invalid IP range. Example: 192.168.10.20-192.168.10.60.' };
    const toInt = (ip: string) => ip.split('.').reduce((a, p) => a * 256 + Number(p), 0);
    const n = toInt(end) - toInt(start) + 1;
    if (n < 1) return { count: 0, error: 'Invalid IP range. Example: 192.168.10.20-192.168.10.60.' };
    return { count: n };
  }
  if (!validIp(t)) return { count: 0, error: 'Invalid IPv4 address. Example: 192.168.10.25.' };
  return { count: 1 };
}

const WEB_HTTPS_PORTS = new Set([443, 8006, 8443]);
const WEB_HTTP_PORTS = new Set([80, 3000, 5000, 8000, 8001, 8080, 9090]);

function webSchemeForPort(port: PortInfo): 'http' | 'https' | null {
  if (port.protocol !== 'tcp') return null;
  const service = (port.service ?? '').trim().toLowerCase();
  if (WEB_HTTPS_PORTS.has(port.port) || /https|ssl|tls/.test(service)) return 'https';
  if (WEB_HTTP_PORTS.has(port.port) || /http/.test(service)) return 'http';
  return null;
}

/** Build the web UI link for an asset with an open HTTP or HTTPS port. Prefer HTTPS. */
export function assetWebUrl(asset: Pick<Asset, 'ip' | 'hostname' | 'openPorts'>): string | null {
  const target = (asset.ip ?? asset.hostname ?? '').trim();
  if (!target || /[\s/\\?#]/.test(target)) return null;
  const candidates = (asset.openPorts ?? [])
    .map((port) => ({ scheme: webSchemeForPort(port), port: port.port }))
    .filter((item): item is { scheme: 'http' | 'https'; port: number } => item.scheme !== null)
    .sort((a, b) => (a.scheme === b.scheme ? a.port - b.port : a.scheme === 'https' ? -1 : 1));
  const picked = candidates[0];
  if (!picked) return null;
  const defaultPort = (picked.scheme === 'https' && picked.port === 443) || (picked.scheme === 'http' && picked.port === 80);
  const host = target.includes(':') && !target.startsWith('[') ? `[${target}]` : target;
  return `${picked.scheme}://${host}${defaultPort ? '' : `:${picked.port}`}/`;
}

export function scanTargetHint(target: string): string | undefined {
  const hint = hostCountHint(target);
  if (hint.error) return undefined;
  if (!target) return 'IPv4 address, hostname or FQDN, range (192.168.10.20-60) or CIDR block.';
  if (hint.hostname) return 'Hostname or FQDN will be resolved on the server. Live scans must resolve to private IPv4 addresses.';
  if (hint.count > 0) return `${hint.count.toLocaleString()} address${hint.count === 1 ? '' : 'es'} will be probed · TCP sweep covers 29 common service ports.`;
  return undefined;
}

export function scheduleTargetHint(target: string): string | undefined {
  const hint = hostCountHint(target);
  if (hint.error) return undefined;
  if (hint.hostname) return 'Hostname or FQDN will be resolved at the start of each run. Live runs must resolve to private IPv4 addresses.';
  if (hint.count > 0) return `${pluralize(hint.count, 'address', 'addresses')} per run`;
  return 'IPv4 address, hostname or FQDN, range or CIDR block.';
}

export function isPrivateTarget(target: string): boolean {
  const t = target.trim();
  if (t.includes('/')) {
    const [ip, prefixRaw] = t.split('/');
    const prefix = Number(prefixRaw);
    return Number.isInteger(prefix) && prefix >= 8 && prefix <= 32 && isPrivateIp(ip);
  }
  if (t.includes('-')) {
    const [start, endRaw] = t.split('-').map((s) => s.trim());
    const end = endRaw.includes('.') ? endRaw : [...start.split('.').slice(0, 3), endRaw].join('.');
    return isPrivateIp(start) && isPrivateIp(end);
  }
  return isPrivateIp(t);
}

export function statusLabel(status: AssetStatus | string): string {
  return status.charAt(0).toUpperCase() + status.slice(1);
}

export function severityLabel(severity: Severity | string): string {
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}

export function percent(part: number, total: number): number {
  if (!total) return 0;
  return Math.round((part / total) * 100);
}

export function greeting(): string {
  const h = new Date().getHours();
  if (h < 12) return 'Good morning';
  if (h < 18) return 'Good afternoon';
  return 'Good evening';
}

export function todayLabel(): string {
  return new Intl.DateTimeFormat('en-GB', { weekday: 'long', day: 'numeric', month: 'long' }).format(new Date());
}

export function newTag(tag: string): string {
  return tag.trim().toLowerCase().replace(/[^a-z0-9-_ ]/g, '').replace(/\s+/g, '-').slice(0, 32);
}
