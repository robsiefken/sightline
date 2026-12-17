import dns from 'node:dns/promises';
import https from 'node:https';
import http from 'node:http';
import net from 'node:net';
import type { AssetInput, AssetType, PortInfo } from '../../shared/types';

export interface NetworkFact extends AssetInput {
  hostname: string;
  ip: string;
  type: AssetType;
}

interface PortDef {
  port: number;
  service: string;
  web?: 'http' | 'https';
  banner?: boolean;
}

const PORT_DEFS: PortDef[] = [
  { port: 22, service: 'ssh', banner: true },
  { port: 23, service: 'telnet', banner: true },
  { port: 53, service: 'domain' },
  { port: 80, service: 'http', web: 'http' },
  { port: 135, service: 'msrpc' },
  { port: 139, service: 'netbios-ssn' },
  { port: 443, service: 'https', web: 'https' },
  { port: 445, service: 'microsoft-ds' },
  { port: 515, service: 'printer' },
  { port: 548, service: 'afp' },
  { port: 554, service: 'rtsp' },
  { port: 631, service: 'ipp' },
  { port: 1883, service: 'mqtt' },
  { port: 3000, service: 'http-alt', web: 'http' },
  { port: 3306, service: 'mysql' },
  { port: 3389, service: 'ms-wbt-server' },
  { port: 5000, service: 'upnp', web: 'http' },
  { port: 5432, service: 'postgresql' },
  { port: 5900, service: 'vnc' },
  { port: 5985, service: 'wsman' },
  { port: 8000, service: 'http-alt', web: 'http' },
  { port: 8001, service: 'http-alt', web: 'http' },
  { port: 8006, service: 'https-alt', web: 'https' },
  { port: 8080, service: 'http-alt', web: 'http' },
  { port: 8443, service: 'https-alt', web: 'https' },
  { port: 8883, service: 'secure-mqtt' },
  { port: 9090, service: 'http-alt', web: 'http' },
  { port: 9100, service: 'pdl-datastream' },
  { port: 27017, service: 'mongodb' },
];


// ── Target parsing ───────────────────────────────────────────

function ipToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

function intToIp(value: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(value / 2 ** shift) % 256).join('.');
}

export interface TargetExpansion {
  targets: string[];
  kind: 'cidr' | 'range' | 'host' | 'hostname';
  label: string;
}

export function isPrivateIp(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}

const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function isValidHostname(raw: string): boolean {
  const name = raw.replace(/\.$/, '');
  if (!name || name.length > 253 || !/[a-z]/i.test(name)) return false;
  return name.split('.').every((label) => HOST_LABEL_RE.test(label));
}

async function lookupIPv4(hostname: string, timeoutMs = 5000): Promise<string[]> {
  let timer: NodeJS.Timeout | undefined;
  try {
    const addresses = await Promise.race([
      dns.lookup(hostname.replace(/\.$/, ''), { all: true, family: 4 }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`DNS lookup for ${hostname} timed out.`)), timeoutMs);
      }),
    ]);
    const ips = Array.from(new Set(addresses.map((address) => address.address)));
    if (!ips.length) throw new Error(`Could not resolve ${hostname} to an IPv4 address.`);
    return ips;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('DNS lookup')) throw err;
    throw new Error(`Could not resolve ${hostname}. Check the spelling and DNS settings.`);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Resolve an IPv4 target, range, CIDR block or hostname/FQDN to IPv4 addresses. */
export async function resolveTargets(
  raw: string,
  options: { maxHosts?: number; privateOnly?: boolean; privateMessage?: string } = {},
): Promise<TargetExpansion> {
  const { maxHosts = 256, privateOnly = false, privateMessage } = options;
  const target = raw.trim();
  if (!target) throw new Error('Enter an IPv4 address, hostname, range or CIDR block, for example 192.168.10.0/24.');
  if (/[a-z]/i.test(target)) {
    if (!isValidHostname(target)) throw new Error('Enter a valid hostname or FQDN, for example server.example.local.');
    const targets = await lookupIPv4(target);
    if (targets.length > maxHosts) throw new Error(`${target} resolves to ${targets.length} addresses. Scans are limited to ${maxHosts} addresses.`);
    if (privateOnly && targets.some((ip) => !isPrivateIp(ip))) {
      throw new Error(privateMessage ?? 'Live scans are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. Hostnames must resolve to private IPv4 addresses.');
    }
    return { targets, kind: 'hostname', label: target };
  }
  const expanded = expandTargets(target, maxHosts);
  if (privateOnly && expanded.targets.some((ip) => !isPrivateIp(ip))) {
    throw new Error(privateMessage ?? 'Live scans are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges.');
  }
  return expanded;
}

/** Parse an IPv4 host, CIDR block (≤ /24, 256 addresses) or a.b.c.d–a.b.c.e range. */
function expandTargets(raw: string, maxHosts = 256): TargetExpansion {
  const target = raw.trim();
  if (!target) throw new Error('Enter an IPv4 address, range or CIDR block, for example 192.168.10.0/24.');

  let first = 0;
  let last = 0;
  let kind: 'cidr' | 'range' | 'host' = 'host';

  if (target.includes('/')) {
    const [ip, prefixRaw] = target.split('/');
    const base = ipToInt(ip);
    const prefix = Number(prefixRaw);
    if (base === null || !Number.isInteger(prefix) || prefix < 8 || prefix > 32) {
      throw new Error('Invalid CIDR block. Example: 192.168.10.0/24.');
    }
    const size = 2 ** (32 - prefix);
    if (size > maxHosts) {
      throw new Error(`That block has ${size.toLocaleString()} addresses. Live scans are limited to ${maxHosts} addresses (/24). Split it into smaller ranges.`);
    }
    first = base - (base % size) + (prefix <= 30 ? 1 : 0);
    last = base - (base % size) + size - (prefix <= 30 ? 2 : 1);
    kind = 'cidr';
  } else if (target.includes('-')) {
    const [startRaw, endRaw] = target.split('-').map((s) => s.trim());
    let endIp = endRaw;
    if (startRaw.includes('.') && endRaw && !endRaw.includes('.')) {
      const parts = startRaw.split('.');
      parts[3] = endRaw;
      endIp = parts.join('.');
    }
    const start = ipToInt(startRaw);
    const end = ipToInt(endIp);
    if (start === null || end === null || end < start) throw new Error('Invalid IP range. Example: 192.168.10.20-192.168.10.60.');
    if (end - start + 1 > maxHosts) throw new Error(`That range has ${end - start + 1} addresses. Live scans are limited to ${maxHosts} addresses.`);
    first = start;
    last = end;
    kind = 'range';
  } else {
    const value = ipToInt(target);
    if (value === null) throw new Error('Invalid IPv4 address. Example: 192.168.10.25.');
    first = value;
    last = value;
  }

  if (last < first) throw new Error('The target range contains no usable host addresses.');
  const targets: string[] = [];
  for (let v = first; v <= last; v += 1) targets.push(intToIp(v));
  return { targets, kind, label: target };
}

export async function runPool<T, R>(items: T[], concurrency: number, worker: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(runners);
  return results;
}

// ── TCP probes ───────────────────────────────────────────────

function probeTcp(ip: string, port: number, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: ip, port });
    let done = false;
    const finish = (open: boolean) => {
      if (done) return;
      done = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
  });
}

export async function tcpProbeHost(ip: string, timeoutMs = 280): Promise<PortInfo[]> {
  const results = await Promise.all(PORT_DEFS.map(async (def) => ({ def, open: await probeTcp(ip, def.port, timeoutMs) })));
  return results
    .filter((r) => r.open)
    .map(({ def }) => ({ port: def.port, protocol: 'tcp' as const, service: def.service }));
}

// ── Banner & HTTP fingerprinting ─────────────────────────────

function readBanner(ip: string, port: number, timeoutMs = 700): Promise<string | null> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: ip, port });
    let data = '';
    let done = false;
    const finish = (value: string | null) => {
      if (done) return;
      done = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(timeoutMs);
    socket.once('data', (chunk: Buffer) => {
      data += chunk.toString('utf8');
      finish(data.split(/\r?\n/)[0].trim().slice(0, 160) || null);
    });
    socket.once('timeout', () => finish(data.trim() || null));
    socket.once('end', () => finish(data.trim() || null));
    socket.once('error', () => finish(null));
  });
}

interface WebFingerprint {
  server: string | null;
  title: string | null;
  status: number | null;
}

function httpFingerprint(ip: string, port: number, secure: boolean, timeoutMs = 1100): Promise<WebFingerprint> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (value: WebFingerprint) => {
      if (done) return;
      done = true;
      resolve(value);
    };
    const request = (secure ? https : http).request(
      {
        host: ip, port, path: '/', method: 'GET', timeout: timeoutMs, rejectUnauthorized: false,
        headers: { 'User-Agent': 'SightlineInventory/1.0', Accept: 'text/html,*/*;q=0.8', Connection: 'close' },
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => { if (body.length < 16000) body += chunk; });
        res.on('end', () => {
          const title = body.match(/<title[^>]*>([^<]{1,120})<\/title>/i)?.[1]?.replace(/\s+/g, ' ').trim() ?? null;
          finish({ server: (res.headers.server as string | undefined)?.slice(0, 120) ?? null, title, status: res.statusCode ?? null });
        });
        res.on('error', () => finish({ server: null, title: null, status: res.statusCode ?? null }));
      },
    );
    const timer = setTimeout(() => {
      request.destroy();
      finish({ server: null, title: null, status: null });
    }, timeoutMs + 200);
    request.on('timeout', () => { request.destroy(); clearTimeout(timer); finish({ server: null, title: null, status: null }); });
    request.on('error', () => { clearTimeout(timer); finish({ server: null, title: null, status: null }); });
    request.on('close', () => clearTimeout(timer));
    request.end();
  });
}

function guessVendor(text: string): string | null {
  const map: [RegExp, string][] = [
    [/cisco/i, 'Cisco'], [/arista/i, 'Arista'], [/fortinet|fortigate/i, 'Fortinet'], [/palo alto/i, 'Palo Alto Networks'],
    [/hewlett[- ]packard|hp (inc|embedded|laserjet)|laserjet|officejet/i, 'HP'], [/xerox|versalink|altalink/i, 'Xerox'],
    [/brother/i, 'Brother'], [/lexmark/i, 'Lexmark'], [/axis/i, 'Axis'], [/siemens|desigo/i, 'Siemens'],
    [/samsung|tizen/i, 'Samsung'], [/synology/i, 'Synology'], [/ubiquiti|unifi/i, 'Ubiquiti'], [/netgear/i, 'Netgear'],
    [/tp-link/i, 'TP-Link'], [/mikrotik/i, 'MikroTik'], [/pure storage|flasharray/i, 'Pure Storage'], [/hanwell/i, 'Hanwell'],
    [/hikvision/i, 'Hikvision'], [/dahua/i, 'Dahua'], [/dell/i, 'Dell'], [/lenovo/i, 'Lenovo'],
  ];
  for (const [re, vendor] of map) if (re.test(text)) return vendor;
  return null;
}

async function reverseDns(ip: string, timeoutMs = 600): Promise<string | null> {
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise<string[]>((resolve) => setTimeout(() => resolve([]), timeoutMs)),
    ]);
    const name = names[0]?.split('.')[0]?.trim();
    if (name && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,40}$/.test(name)) return name.toLowerCase();
    return null;
  } catch {
    return null;
  }
}

/** Enrich open ports with banners/HTTP titles and infer a network-only asset record. */
export async function fingerprintHost(ip: string, openPorts: PortInfo[]): Promise<{ ports: PortInfo[]; fact: NetworkFact }> {
  const ports = openPorts.map((p) => ({ ...p }));
  const webResults = await Promise.all(
    ports.map(async (portInfo) => {
      const def = PORT_DEFS.find((d) => d.port === portInfo.port);
      if (!def) return { portInfo, web: null as WebFingerprint | null, banner: null as string | null };
      if (def.web) return { portInfo, web: await httpFingerprint(ip, def.port, def.web === 'https'), banner: null };
      if (def.banner) return { portInfo, web: null, banner: await readBanner(ip, def.port) };
      return { portInfo, web: null, banner: null };
    }),
  );

  let serverHeader = '';
  let title = '';
  let sshBanner = '';
  let telnetBanner = '';
  for (const item of webResults) {
    if (item.web?.server) {
      item.portInfo.product = item.web.server;
      serverHeader += ` ${item.web.server}`;
    } else if (item.web?.title) {
      item.portInfo.product = item.portInfo.product ?? item.web.title;
    }
    if (item.web?.title) title += ` ${item.web.title}`;
    if (item.banner && item.portInfo.port === 22) {
      sshBanner = item.banner;
      item.portInfo.product = item.banner.replace(/^SSH-2\.0-/, '').slice(0, 80);
    }
    if (item.banner && item.portInfo.port === 23) telnetBanner = item.banner;
  }

  const portNumbers = new Set(ports.map((p) => p.port));
  const webText = `${serverHeader} ${title}`;
  const vendor = guessVendor(`${webText} ${sshBanner} ${telnetBanner}`);
  const lower = webText.toLowerCase();

  let type: AssetType = 'unknown';
  if (portNumbers.has(515) || portNumbers.has(631) || portNumbers.has(9100) || /printer|laserjet|xerox|lexmark|brother|mfp|copier/.test(lower)) {
    type = 'printer';
  } else if (portNumbers.has(554) || portNumbers.has(1883) || portNumbers.has(8883) || /camera|axis|hvac|desigo|siemens|hanwell|tizen|smart tv|display|access control|environmental|bacnet/.test(lower)) {
    type = 'iot';
  } else if (portNumbers.has(3389) || portNumbers.has(445) || portNumbers.has(135) || portNumbers.has(5985)) {
    type = 'workstation';
  } else if (portNumbers.has(22) && (portNumbers.has(80) || portNumbers.has(443) || portNumbers.has(5432) || portNumbers.has(3306) || portNumbers.has(9090) || portNumbers.has(3000)) && /linux|ubuntu|debian|openssh/i.test(sshBanner)) {
    type = 'server';
  } else if (portNumbers.has(22) && !portNumbers.has(80) && !portNumbers.has(443)) {
    type = 'unknown';
  }

  const reverse = await reverseDns(ip);
  const lastOctet = ip.split('.').pop() ?? '0';
  const fallbackPrefix: Record<AssetType, string> = {
    printer: 'printer', iot: 'iot-device', workstation: 'windows-host', server: 'linux-host', unknown: 'unclassified', switch: 'switch', router: 'router', access_point: 'access-point', storage: 'storage',
  };
  const hostname = reverse ?? `${fallbackPrefix[type]}-${lastOctet}`;
  const os = /windows/i.test(webText) || type === 'workstation' ? 'Windows' : /linux|ubuntu|debian/i.test(sshBanner) ? 'Linux' : null;
  const tags = ['network-discovered'];
  if (type === 'unknown') tags.push('needs-review');

  return {
    ports,
    fact: {
      hostname,
      ip,
      type,
      manufacturer: vendor,
      os,
      openPorts: ports,
      sources: ['network'],
      tags,
    },
  };
}
