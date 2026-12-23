import { execFile } from 'node:child_process';
import dns from 'node:dns/promises';
import net from 'node:net';
import path from 'node:path';
import { domainToASCII } from 'node:url';
import { isPrivateIp, isValidHostname, isValidHostTarget } from '../shared/network';
import { normalizeWebsiteUrl } from './collectors/uptime';

export interface DnsToolResult {
  ok: boolean;
  host: string;
  addresses: { address: string; family: number }[];
  reverse: string[];
  durationMs: number;
  error?: string;
}

export interface PortToolResult {
  ok: boolean;
  host: string;
  port: number;
  open: boolean;
  durationMs: number;
  error?: string;
}

export interface PingToolResult {
  ok: boolean;
  host: string;
  sent: number;
  received: number;
  lossPercent: number;
  minMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  durationMs: number;
  raw: string;
  error?: string;
}

export interface HopGeo {
  latitude: number;
  longitude: number;
  city: string | null;
  region: string | null;
  country: string | null;
  countryCode: string | null;
  isp: string | null;
  org: string | null;
}

export interface TraceHop {
  hop: number;
  host: string | null;
  timesMs: (number | null)[];
  geo?: HopGeo | null;
}

export interface UrlStatusToolResult {
  ok: boolean;
  url: string;
  finalUrl: string | null;
  status: number | null;
  statusText: string | null;
  up: boolean;
  responseMs: number;
  durationMs: number;
  error?: string;
}

export type WhoisQueryType = 'domain' | 'ip';

export interface WhoisToolResult {
  ok: boolean;
  query: string;
  type: WhoisQueryType;
  name: string | null;
  registrar: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  expiresAt: string | null;
  statuses: string[];
  nameservers: string[];
  network: string | null;
  country: string | null;
  durationMs: number;
  error?: string;
}

export interface WhoisRecord {
  name: string | null;
  registrar: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  expiresAt: string | null;
  statuses: string[];
  nameservers: string[];
  network: string | null;
  country: string | null;
}

export interface TracerouteToolResult {
  ok: boolean;
  host: string;
  hops: TraceHop[];
  reached: boolean;
  durationMs: number;
  raw: string;
  error?: string;
}

interface CommandResult {
  stdout: string;
  stderr: string;
  error?: NodeJS.ErrnoException & { killed?: boolean; signal?: NodeJS.Signals | null };
  timedOut: boolean;
}

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), ms);
    }),
  ]).finally(() => { if (timer) clearTimeout(timer); });
}

function normalizeHost(hostInput: string): string {
  const host = hostInput.trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!isValidHostTarget(host)) throw new Error('Enter a valid host name or IPv4 address.');
  return host;
}

function runCommand(file: string, args: string[], timeoutMs: number): Promise<CommandResult> {
  return new Promise((resolve) => {
    execFile(file, args, {
      timeout: timeoutMs,
      windowsHide: true,
      maxBuffer: 256 * 1024,
      encoding: 'utf8',
    }, (error, stdout, stderr) => {
      const err = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: NodeJS.Signals | null }) | null;
      resolve({
        stdout: stdout ?? '',
        stderr: stderr ?? '',
        error: err ?? undefined,
        timedOut: Boolean(err && (err.killed || err.signal === 'SIGTERM')),
      });
    });
  });
}

function windowsSystemExe(name: string): string {
  const root = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
  return path.join(root, 'System32', `${name}.exe`);
}

function combineOutput(stdout: string, stderr: string): string {
  const text = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n').trim();
  return text.length > 8000 ? `${text.slice(0, 8000)}\n…` : text;
}

function firstLine(...chunks: string[]): string {
  for (const chunk of chunks) {
    const line = chunk.split(/\r?\n/).map((item) => item.trim()).find(Boolean);
    if (line) return line;
  }
  return '';
}

function toNumber(value: string | undefined): number | null {
  if (value === undefined) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .map((item) => item.trim());
}

export function parsePingOutput(output: string): Pick<PingToolResult, 'sent' | 'received' | 'lossPercent' | 'minMs' | 'avgMs' | 'maxMs'> {
  const text = output.replace(/\r/g, '');
  const sentMatch = /Sent\s*=\s*(\d+)/i.exec(text) ?? /(\d+)\s+packets transmitted/i.exec(text);
  const receivedMatch = /Received\s*=\s*(\d+)/i.exec(text) ?? /(\d+)\s+(?:packets\s+)?received/i.exec(text);
  const lossMatch = /\(([\d.]+)%\s+loss\)/i.exec(text) ?? /([\d.]+)%\s+packet loss/i.exec(text);
  const winRtt = /Minimum\s*=\s*(\d+)\s*ms,\s*Maximum\s*=\s*(\d+)\s*ms,\s*Average\s*=\s*(\d+)\s*ms/i.exec(text);
  const unixRtt = /(?:rtt|round-trip)\s+min\/avg\/max(?:\/mdev|\/stddev)?\s*=\s*([\d.]+)\/([\d.]+)\/([\d.]+)/i.exec(text);
  const sent = sentMatch ? Number(sentMatch[1]) : 0;
  const received = receivedMatch ? Number(receivedMatch[1]) : 0;
  const lossPercent = lossMatch ? Number(lossMatch[1]) : (sent > 0 ? Math.round(((sent - received) / sent) * 100) : 0);
  if (winRtt) {
    return { sent, received, lossPercent, minMs: Number(winRtt[1]), avgMs: Number(winRtt[3]), maxMs: Number(winRtt[2]) };
  }
  if (unixRtt) {
    return { sent, received, lossPercent, minMs: toNumber(unixRtt[1]), avgMs: toNumber(unixRtt[2]), maxMs: toNumber(unixRtt[3]) };
  }
  return { sent, received, lossPercent, minMs: null, avgMs: null, maxMs: null };
}

export function parseTracerouteOutput(output: string): TraceHop[] {
  const hops: TraceHop[] = [];
  for (const rawLine of output.replace(/\r/g, '').split('\n')) {
    const line = rawLine.trimEnd();
    if (!line.trim()) continue;
    const match = /^\s*(\d+)\s+(.+)$/.exec(line);
    if (!match) continue;
    const hop = Number(match[1]);
    if (hops.some((item) => item.hop === hop)) continue;
    const timesMs: (number | null)[] = [];
    let rest = match[2].replace(/(<\s*1|\d+(?:\.\d+)?)\s*ms/gi, (_all, value: string) => {
      const cleaned = value.replace(/\s+/g, '');
      const parsed = cleaned === '<1' ? 0.5 : Number(cleaned);
      timesMs.push(Number.isFinite(parsed) ? parsed : null);
      return ' ';
    });
    rest = rest.replace(/\*/g, ' ');
    rest = rest.replace(/Request timed out\.?|Transmit failed\.?|General failure\.?/gi, ' ');
    const ipMatch = /\b(?:\d{1,3}\.){3}\d{1,3}\b/.exec(rest);
    const token = rest.trim().split(/\s+/).find((item) => item && !item.startsWith('!'));
    const host = ipMatch ? ipMatch[0] : (token && /^[a-z0-9.-]+$/i.test(token) ? token : null);
    const timedOut = timesMs.length === 0 || timesMs.every((value) => value === null);
    hops.push({ hop, host: timedOut ? null : host, timesMs: timesMs.length ? timesMs : [null] });
  }
  return hops;
}

function canLookupGeo(ip: string): boolean {
  const version = net.isIP(ip);
  if (!version) return false;
  if (version === 4) {
    if (isPrivateIp(ip)) return false;
    const [a, b] = ip.split('.').map(Number);
    if (a === 0 || a >= 224) return false;
    if (a === 192 && b === 0) return false;
    if (a === 198 && (b === 18 || b === 19 || b === 51)) return false;
    if (a === 203 && b === 0) return false;
    return true;
  }
  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '::1') return false;
  if (/^fe[89ab][0-9a-f]:/.test(lower) || /^f[cd][0-9a-f]{2}:/.test(lower) || /^ff[0-9a-f]{2}:/.test(lower)) return false;
  return true;
}

/** Parse the JSON reply from ipwho.is into the map fields used by the traceroute view. */
export function parseGeoResponse(data: unknown): HopGeo | null {
  if (!data || typeof data !== 'object') return null;
  const root = data as Record<string, unknown>;
  if (root.success === false) return null;
  const latitude = typeof root.latitude === 'number' ? root.latitude : Number(root.latitude);
  const longitude = typeof root.longitude === 'number' ? root.longitude : Number(root.longitude);
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return null;
  if (latitude < -90 || latitude > 90 || longitude < -180 || longitude > 180) return null;
  const connection = root.connection && typeof root.connection === 'object' ? root.connection as Record<string, unknown> : {};
  return {
    latitude,
    longitude,
    city: asString(root.city),
    region: asString(root.region),
    country: asString(root.country),
    countryCode: asString(root.country_code),
    isp: asString(connection.isp),
    org: asString(connection.org),
  };
}

const DEFAULT_GEO_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_GEO_FAILURE_CACHE_TTL_MS = 60 * 1000;
const GEO_CACHE_MAX_ENTRIES = 2000;

interface GeoCacheEntry {
  geo: HopGeo | null;
  expiresAt: number;
}

const geoCache = new Map<string, GeoCacheEntry>();
const geoPending = new Map<string, Promise<HopGeo | null>>();

export function clearGeoCache(): void {
  geoCache.clear();
  geoPending.clear();
}

function geoCacheTtlMs(): number {
  const value = Number(process.env.SIGHTLINE_IPWHO_CACHE_TTL_MS);
  return Number.isFinite(value) && value >= 0 ? value : DEFAULT_GEO_CACHE_TTL_MS;
}

function geoFailureCacheTtlMs(): number {
  const value = Number(process.env.SIGHTLINE_IPWHO_FAILURE_CACHE_TTL_MS);
  return Number.isFinite(value) && value >= 0 ? value : DEFAULT_GEO_FAILURE_CACHE_TTL_MS;
}

function trimGeoCache(now: number): void {
  if (geoCache.size < GEO_CACHE_MAX_ENTRIES) return;
  for (const [key, entry] of geoCache) {
    if (entry.expiresAt <= now || geoCache.size >= GEO_CACHE_MAX_ENTRIES) geoCache.delete(key);
  }
}

function storeGeoCache(key: string, geo: HopGeo | null, ttlMs: number): void {
  if (ttlMs <= 0) return;
  const now = Date.now();
  trimGeoCache(now);
  geoCache.set(key, { geo, expiresAt: now + ttlMs });
}

export async function lookupIpGeo(ip: string, timeoutMs = 4000): Promise<HopGeo | null> {
  if (!canLookupGeo(ip)) return null;
  const key = ip.toLowerCase();
  const cached = geoCache.get(key);
  if (cached) {
    if (cached.expiresAt > Date.now()) return cached.geo;
    geoCache.delete(key);
  }
  const pending = geoPending.get(key);
  if (pending) return pending;
  const task = (async (): Promise<HopGeo | null> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let failed = true;
    try {
      const response = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}?fields=success,ip,country,country_code,region,city,latitude,longitude,connection`, {
        headers: { Accept: 'application/json', 'User-Agent': 'Sightline-NetworkTools/1.0' },
        signal: controller.signal,
      });
      if (!response.ok) return null;
      const geo = parseGeoResponse(await response.json());
      if (!geo) return null;
      storeGeoCache(key, geo, geoCacheTtlMs());
      failed = false;
      return geo;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
      if (failed) storeGeoCache(key, null, geoFailureCacheTtlMs());
    }
  })().finally(() => { geoPending.delete(key); });
  geoPending.set(key, task);
  return task;
}

async function addHopGeolocation(hops: TraceHop[]): Promise<TraceHop[]> {
  const hosts = Array.from(new Set(
    hops
      .map((hop) => hop.host)
      .filter((host): host is string => typeof host === 'string' && canLookupGeo(host)),
  ));
  if (hosts.length === 0) return hops.map((hop) => ({ ...hop, geo: null }));
  const entries = await Promise.all(hosts.map(async (host) => [host, await lookupIpGeo(host)] as const));
  const geoByHost = new Map(entries);
  return hops.map((hop) => ({ ...hop, geo: hop.host ? geoByHost.get(hop.host) ?? null : null }));
}

function vcardName(vcard: unknown): string | null {
  if (!Array.isArray(vcard)) return null;
  const properties = Array.isArray(vcard[1]) ? vcard[1] : [];
  for (const property of properties) {
    if (!Array.isArray(property) || property[0] !== 'fn') continue;
    const value = property[3];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return null;
}

function findEntityName(entities: unknown, role: string): string | null {
  if (!Array.isArray(entities)) return null;
  for (const entity of entities) {
    if (!entity || typeof entity !== 'object') continue;
    const item = entity as Record<string, unknown>;
    const roles = asStringArray(item.roles).map((value) => value.toLowerCase());
    if (roles.includes(role)) {
      const name = vcardName(item.vcardArray) ?? asString(item.handle) ?? asString(item.title);
      if (name) return name;
    }
    const nested = findEntityName(item.entities, role);
    if (nested) return nested;
  }
  return null;
}

function rdapEventDate(events: unknown, actions: string[]): string | null {
  if (!Array.isArray(events)) return null;
  const wanted = actions.map((action) => action.toLowerCase());
  for (const event of events) {
    if (!event || typeof event !== 'object') continue;
    const item = event as Record<string, unknown>;
    const action = asString(item.eventAction)?.toLowerCase();
    if (action && wanted.includes(action)) {
      const date = asString(item.eventDate);
      if (date) return date;
    }
  }
  return null;
}

/** Turn an RDAP record (the structured WHOIS service) into display fields. */
export function parseRdapRecord(data: unknown, type: WhoisQueryType): WhoisRecord | null {
  if (!data || typeof data !== 'object') return null;
  const root = data as Record<string, unknown>;
  const nameservers = Array.isArray(root.nameservers)
    ? root.nameservers
      .map((item) => (item && typeof item === 'object' ? asString((item as Record<string, unknown>).ldhName) : null))
      .filter((name): name is string => !!name)
      .map((name) => name.toLowerCase())
    : [];
  const start = asString(root.startAddress);
  const end = asString(root.endAddress);
  const network = start && end ? `${start} – ${end}` : asString(root.cidr0) ?? asString(root.handle);
  const record: WhoisRecord = {
    name: asString(root.ldhName) ?? asString(root.unicodeName) ?? asString(root.name) ?? asString(root.handle),
    registrar: type === 'domain' ? findEntityName(root.entities, 'registrar') : null,
    createdAt: rdapEventDate(root.events, ['registration']),
    updatedAt: rdapEventDate(root.events, ['last changed', 'last update', 'last update of rdap database']),
    expiresAt: rdapEventDate(root.events, ['expiration']),
    statuses: asStringArray(root.status),
    nameservers,
    network,
    country: asString(root.country),
  };
  if (!record.name && !record.registrar && !record.network && record.statuses.length === 0) return null;
  return record;
}

function emptyWhoisRecord(): WhoisRecord {
  return {
    name: null,
    registrar: null,
    createdAt: null,
    updatedAt: null,
    expiresAt: null,
    statuses: [],
    nameservers: [],
    network: null,
    country: null,
  };
}

export async function urlStatusTool(urlInput: string): Promise<UrlStatusToolResult> {
  const url = normalizeWebsiteUrl(urlInput);
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const response = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'Sightline-NetworkTools/1.0', Accept: '*/*' },
    });
    const responseMs = Date.now() - started;
    try { await response.body?.cancel(); } catch { /* response body already closed */ }
    const up = response.status >= 200 && response.status < 400;
    return {
      ok: true,
      url,
      finalUrl: response.url || url,
      status: response.status,
      statusText: response.statusText || null,
      up,
      responseMs,
      durationMs: Date.now() - started,
      ...(up ? {} : { error: `The URL returned HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}.` }),
    };
  } catch (err) {
    const responseMs = Date.now() - started;
    const cause = (err as { cause?: { code?: string } })?.cause?.code;
    const raw = err instanceof Error ? err.message : String(err);
    const message = controller.signal.aborted
      ? 'The URL check timed out after 10 seconds.'
      : cause
        ? `Connection failed (${cause}).`
        : raw && !/^fetch failed$/i.test(raw) ? raw : 'Could not connect to the URL.';
    return {
      ok: false,
      url,
      finalUrl: null,
      status: null,
      statusText: null,
      up: false,
      responseMs,
      durationMs: Date.now() - started,
      error: message,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function whoisTool(queryInput: string): Promise<WhoisToolResult> {
  const raw = queryInput.trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!raw) throw new Error('Enter a domain name or IP address.');
  let type: WhoisQueryType;
  let query: string;
  if (net.isIP(raw)) {
    type = 'ip';
    query = raw.toLowerCase();
  } else {
    const ascii = domainToASCII(raw);
    if (!ascii || !ascii.includes('.') || !isValidHostname(ascii)) {
      throw new Error('Enter a valid domain name or IP address.');
    }
    type = 'domain';
    query = ascii.toLowerCase();
  }
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const baseUrl = (process.env.SIGHTLINE_RDAP_BASE_URL || 'https://rdap.org').replace(/\/+$/, '');
    const response = await fetch(`${baseUrl}/${type}/${encodeURIComponent(query)}`, {
      headers: { Accept: 'application/rdap+json', 'User-Agent': 'Sightline-NetworkTools/1.0' },
      redirect: 'follow',
      signal: controller.signal,
    });
    const durationMs = Date.now() - started;
    if (response.status === 404) {
      try { await response.body?.cancel(); } catch { /* response body already closed */ }
      return {
        ok: false, query, type, ...emptyWhoisRecord(), durationMs,
        error: `No WHOIS record or RDAP service was found for ${query}.`,
      };
    }
    if (!response.ok) {
      try { await response.body?.cancel(); } catch { /* response body already closed */ }
      const error = response.status === 429
        ? 'The WHOIS service is busy. Try again later.'
        : `The WHOIS service returned HTTP ${response.status}.`;
      return { ok: false, query, type, ...emptyWhoisRecord(), durationMs, error };
    }
    const record = parseRdapRecord(await response.json(), type);
    if (!record) {
      return {
        ok: false, query, type, ...emptyWhoisRecord(), durationMs,
        error: 'The WHOIS service returned an unexpected response.',
      };
    }
    return { ok: true, query, type, ...record, durationMs: Date.now() - started };
  } catch {
    const error = controller.signal.aborted
      ? 'The WHOIS lookup timed out.'
      : 'Could not reach the WHOIS service. Check that the Sightline server can access the internet.';
    return { ok: false, query, type, ...emptyWhoisRecord(), durationMs: Date.now() - started, error };
  } finally {
    clearTimeout(timer);
  }
}

export async function lookupTool(hostInput: string): Promise<DnsToolResult> {
  const host = hostInput.trim().replace(/\.$/, '');
  if (!isValidHostTarget(host)) throw new Error('Enter a valid host name or IPv4 address.');
  const started = Date.now();
  const ipFamily = net.isIP(host);
  try {
    if (ipFamily) {
      let reverse: string[] = [];
      try {
        reverse = await withTimeout(dns.reverse(host), 3000, 'Reverse DNS lookup timed out.');
      } catch { /* reverse records are optional */ }
      return {
        ok: true,
        host,
        addresses: [{ address: host, family: ipFamily }],
        reverse,
        durationMs: Date.now() - started,
      };
    }
    const addresses = await withTimeout(
      dns.lookup(host, { all: true, verbatim: true }),
      4000,
      'DNS lookup timed out.',
    );
    return {
      ok: true,
      host,
      addresses: addresses.map((item) => ({ address: item.address, family: item.family })),
      reverse: [],
      durationMs: Date.now() - started,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      host,
      addresses: [],
      reverse: [],
      durationMs: Date.now() - started,
      error: message === 'DNS lookup timed out.' ? message : `Could not resolve ${host}. ${message}`,
    };
  }
}

export function checkPortTool(hostInput: string, port: number, timeoutMs = 3000): Promise<PortToolResult> {
  const host = hostInput.trim().replace(/^\[|\]$/g, '');
  if (!isValidHostTarget(host)) throw new Error('Enter a valid host name or IPv4 address.');
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const finish = (result: Omit<PortToolResult, 'host' | 'port' | 'durationMs'>) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ...result, host, port, durationMs: Date.now() - started });
    };
    const socket = net.connect({ host, port });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish({ ok: true, open: true }));
    socket.once('timeout', () => finish({ ok: false, open: false, error: `Connection timed out after ${Math.round(timeoutMs / 1000)} seconds.` }));
    socket.once('error', (err: NodeJS.ErrnoException) => {
      const code = err.code ?? '';
      const reason = code === 'ECONNREFUSED'
        ? 'Connection refused. The port is closed or no service listens on it.'
        : code === 'ENOTFOUND'
          ? `Host ${host} was not found.`
          : code === 'EHOSTUNREACH' || code === 'ENETUNREACH'
            ? 'The host is not reachable from the Sightline server.'
            : (err.message || 'Connection failed.');
      finish({ ok: false, open: false, error: reason });
    });
  });
}

function pingBinary(): string {
  return process.platform === 'win32' ? windowsSystemExe('ping') : 'ping';
}

function pingArgs(count: number, host: string): string[] {
  return process.platform === 'win32'
    ? ['-n', String(count), '-w', '1000', host]
    : process.platform === 'darwin'
      ? ['-c', String(count), '-n', '-W', '1000', host]
      : ['-c', String(count), '-n', '-W', '1', host];
}

export async function pingTool(hostInput: string): Promise<PingToolResult> {
  const host = normalizeHost(hostInput);
  const started = Date.now();
  const result = await runCommand(pingBinary(), pingArgs(4, host), 15000);
  const raw = combineOutput(result.stdout, result.stderr);
  const stats = parsePingOutput(`${result.stdout}\n${result.stderr}`);
  const durationMs = Date.now() - started;
  if (result.error?.code === 'ENOENT') {
    return { ...stats, ok: false, host, durationMs, raw, error: 'The ping command is not available on the Sightline server.' };
  }
  if (stats.received > 0) {
    return { ...stats, ok: true, host, durationMs, raw };
  }
  let error = `No reply from ${host}. The host may be off, or a firewall may block ICMP echo requests.`;
  if (result.timedOut) error = 'The ping test timed out.';
  else if (/operation not permitted|permission denied/i.test(raw)) error = 'The ping command is not permitted on the Sightline server.';
  else if (raw && stats.sent === 0) error = `Could not run ping. ${firstLine(result.stderr, result.stdout)}`;
  return { ...stats, ok: false, host, durationMs, raw, error };
}

export interface QuickPingResult {
  /** true when the host replied, false when the ping ran with no reply, null when ping could not run. */
  reachable: boolean | null;
  replyMs: number | null;
  error?: string;
}

/** Send one ICMP echo with a short wait for a quick up or down check. */
export async function quickPing(hostInput: string): Promise<QuickPingResult> {
  let host: string;
  try {
    host = normalizeHost(hostInput);
  } catch (err) {
    return { reachable: null, replyMs: null, error: err instanceof Error ? err.message : 'Enter a valid host name or IPv4 address.' };
  }
  const result = await runCommand(pingBinary(), pingArgs(1, host), 4000);
  const raw = combineOutput(result.stdout, result.stderr);
  const stats = parsePingOutput(`${result.stdout}\n${result.stderr}`);
  if (result.error?.code === 'ENOENT') {
    return { reachable: null, replyMs: null, error: 'The ping command is not available on the Sightline server.' };
  }
  if (stats.received > 0) {
    return { reachable: true, replyMs: stats.avgMs ?? stats.minMs ?? null };
  }
  if (stats.sent === 0) {
    const error = /operation not permitted|permission denied/i.test(raw)
      ? 'The ping command is not permitted on the Sightline server.'
      : `Could not run ping. ${firstLine(result.stderr, result.stdout)}`;
    return { reachable: null, replyMs: null, error };
  }
  return { reachable: false, replyMs: null };
}

export interface QuickTcpResult {
  /** true when a TCP port answered or refused, false when the network reports the host unreachable, null when probes cannot tell. */
  reachable: boolean | null;
}

export const QUICK_TCP_FALLBACK_PORTS = [80, 443, 22, 445, 3389, 9100, 631, 8080];

/** Check a few TCP ports when ICMP gets no reply. A connection or refusal proves the host is up. */
export function quickTcpReachable(hostInput: string, ports: number[] = QUICK_TCP_FALLBACK_PORTS, timeoutMs = 800): Promise<QuickTcpResult> {
  let host: string;
  try {
    host = normalizeHost(hostInput);
  } catch {
    return Promise.resolve({ reachable: null });
  }
  if (!ports.length) return Promise.resolve({ reachable: null });
  return new Promise((resolve) => {
    const sockets: net.Socket[] = [];
    let pending = ports.length;
    let unreachable = false;
    let settled = false;
    const finish = (reachable: boolean | null) => {
      if (settled) return;
      settled = true;
      for (const socket of sockets) socket.destroy();
      resolve({ reachable });
    };
    const fail = () => {
      pending -= 1;
      if (pending === 0) finish(unreachable ? false : null);
    };
    for (const port of ports) {
      const socket = net.connect({ host, port });
      sockets.push(socket);
      let socketDone = false;
      const miss = () => {
        if (socketDone) return;
        socketDone = true;
        socket.destroy();
        fail();
      };
      socket.setTimeout(timeoutMs, miss);
      socket.once('connect', () => finish(true));
      socket.once('error', (err: NodeJS.ErrnoException) => {
        if (socketDone) return;
        const code = err.code ?? '';
        if (code === 'ECONNREFUSED' || code === 'ECONNRESET') {
          finish(true);
          return;
        }
        if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') unreachable = true;
        miss();
      });
    }
  });
}

export async function tracerouteTool(hostInput: string): Promise<TracerouteToolResult> {
  const host = normalizeHost(hostInput);
  const started = Date.now();
  let targetAddresses: string[] = [];
  try {
    const addresses = await withTimeout(dns.lookup(host, { all: true, verbatim: true }), 4000, 'DNS lookup timed out.');
    targetAddresses = addresses.map((item) => item.address.toLowerCase());
  } catch { /* the trace command does its own lookup */ }
  const args = process.platform === 'win32'
    ? ['-d', '-h', '15', '-w', '1000', host]
    : ['-n', '-q', '1', '-m', '15', '-w', '2', host];
  const file = process.platform === 'win32' ? windowsSystemExe('tracert') : 'traceroute';
  const result = await runCommand(file, args, 45000);
  const raw = combineOutput(result.stdout, result.stderr);
  const hops = parseTracerouteOutput(`${result.stdout}\n${result.stderr}`);
  if (result.error?.code === 'ENOENT') {
    return {
      ok: false, host, hops, reached: false, durationMs: Date.now() - started, raw,
      error: 'The traceroute command is not available on the Sightline server.',
    };
  }
  const locatedHops = await addHopGeolocation(hops);
  const lastHost = locatedHops[locatedHops.length - 1]?.host?.toLowerCase() ?? '';
  const reached = locatedHops.length > 0 && (lastHost === host.toLowerCase() || targetAddresses.includes(lastHost));
  const durationMs = Date.now() - started;
  if (reached) return { ok: true, host, hops: locatedHops, reached: true, durationMs, raw };
  let error = `The trace did not reach ${host} within 15 hops.`;
  if (result.timedOut) {
    error = 'The traceroute test timed out.';
  } else if (locatedHops.length === 0) {
    if (/operation not permitted|permission denied/i.test(raw)) error = 'The traceroute command is not permitted on the Sightline server.';
    else if (raw) error = `Could not run traceroute. ${firstLine(result.stderr, result.stdout)}`;
    else error = `Could not trace the route to ${host}.`;
  }
  return { ok: false, host, hops: locatedHops, reached: false, durationMs, raw, error };
}
