import type {
  Activity, Asset, AssetStatus, AssetType, CloudAccount, Credential, Finding, OverviewData, Scan, Schedule, Severity, WmiRuntime,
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
}

export interface AssetsMeta {
  locations: string[];
  types: { type: AssetType; count: number }[];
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

export function isHostnameTarget(target: string): boolean {
  const name = target.trim().replace(/\.$/, '');
  if (!name || name.length > 253 || !/[a-z]/i.test(name)) return false;
  return name.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

export function hostCountHint(target: string): { count: number; hostname?: boolean; error?: string } {
  const t = target.trim();
  if (!t) return { count: 0 };
  if (isHostnameTarget(t)) return { count: 1, hostname: true };
  const validIp = (ip: string) => {
    const parts = ip.split('.');
    return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
  };
  if (t.includes('/')) {
    const [ip, prefixRaw] = t.split('/');
    const prefix = Number(prefixRaw);
    if (!validIp(ip) || !Number.isInteger(prefix) || prefix < 8 || prefix > 32) return { count: 0, error: 'Use an IPv4 CIDR block, for example 192.168.10.0/24.' };
    const size = 2 ** (32 - prefix);
    if (size > 256) return { count: 0, error: `That block has ${size.toLocaleString()} addresses. Live scans are limited to 256 (/24).` };
    return { count: prefix <= 30 ? size - 2 : size };
  }
  if (t.includes('-')) {
    const [start, endRaw] = t.split('-').map((s) => s.trim());
    if (!validIp(start)) return { count: 0, error: 'Use a range like 192.168.10.20-60.' };
    const parts = start.split('.');
    const end = endRaw.includes('.') ? endRaw : [...parts.slice(0, 3), endRaw].join('.');
    if (!validIp(end)) return { count: 0, error: 'Use a range like 192.168.10.20-60.' };
    const toInt = (ip: string) => ip.split('.').reduce((a, p) => a * 256 + Number(p), 0);
    const n = toInt(end) - toInt(start) + 1;
    if (n < 1) return { count: 0, error: 'The end of the range must be after the start.' };
    if (n > 256) return { count: 0, error: `That range has ${n.toLocaleString()} addresses. Live scans are limited to 256.` };
    return { count: n };
  }
  if (!validIp(t)) return { count: 0, error: 'Enter an IPv4 address, hostname, FQDN, range or CIDR block.' };
  return { count: 1 };
}

function isPrivateIp(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}

export function isPrivateTarget(target: string): boolean {
  const t = target.trim();
  if (t.includes('/')) {
    const [ip, prefixRaw] = t.split('/');
    const prefix = Number(prefixRaw);
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || !Number.isInteger(prefix) || prefix < 8 || prefix > 32) return false;
    return isPrivateIp(ip);
  }
  if (t.includes('-')) {
    const [start, endRaw] = t.split('-').map((s) => s.trim());
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(start)) return false;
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
