import type { AssetType, LldpLink } from '../../shared/types';
import { classifySnmp, snmpWalk, type SnmpConfig, type SnmpWalkRow } from './snmp';

// Read-only LLDP-MIB objects (IEEE 802.1AB). Works on TP-Link switches and EAPs
// that expose the standard LLDP agent over SNMP.
const LLDP_OIDS = {
  locPortTable: '1.0.8802.1.1.2.1.3.7.1', // lldpLocPortEntry
  remTable: '1.0.8802.1.1.2.1.4.1.1', // lldpRemEntry
  remManAddrTable: '1.0.8802.1.1.2.1.4.2.1', // lldpRemManAddrEntry
};

interface LldpPort {
  num: number;
  label: string;
}

export interface LldpNeighbor {
  localPortNum: number | null;
  localPort: string | null;
  chassisId: string | null;
  portId: string | null;
  portDesc: string | null;
  systemName: string | null;
  systemDesc: string | null;
  capabilities: string[];
  managementAddresses: string[];
}

export interface LldpCollection {
  ports: LldpPort[];
  neighbors: LldpNeighbor[];
}

const LLDP_CAPABILITY_BITS = [
  'other', 'repeater', 'bridge', 'WLAN access point', 'router', 'telephone', 'DOCSIS cable device', 'station only',
];

function isOctets(value: unknown): value is Buffer | Uint8Array {
  return Buffer.isBuffer(value) || value instanceof Uint8Array;
}

function cleanText(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
}

function valueText(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (isOctets(value)) return cleanText(Buffer.from(value).toString('utf8'));
  if (typeof value === 'object') return '';
  return cleanText(String(value));
}

function formatMac(value: Buffer): string {
  return Array.from(value.subarray(0, 6)).map((byte) => byte.toString(16).padStart(2, '0')).join(':').toUpperCase();
}

/** Decode an LLDP chassis or port identifier. MAC subtypes hold six raw bytes. */
function decodeLldpId(value: unknown, subtype: number | null): string | null {
  if (value === null || value === undefined) return null;
  if (isOctets(value)) {
    const buf = Buffer.from(value);
    if ((subtype === 3 || subtype === 4) && buf.length === 6) return formatMac(buf);
    const text = valueText(buf);
    if (text) return text;
    return buf.length ? Array.from(buf).map((byte) => byte.toString(16).padStart(2, '0')).join(':') : null;
  }
  return valueText(value) || null;
}

/** Decode the lldpRemSysCapSupported BITS value into readable capability names. */
export function decodeLldpCapabilities(value: unknown): string[] {
  if (!isOctets(value)) return [];
  const buf = Buffer.from(value);
  const bits: number[] = [];
  for (let octet = 0; octet < buf.length; octet += 1) {
    for (let bit = 0; bit < 8; bit += 1) {
      if (buf[octet] & (0x80 >> bit)) bits.push(octet * 8 + bit);
    }
  }
  return bits.map((bit) => LLDP_CAPABILITY_BITS[bit]).filter((name): name is string => !!name);
}

function indexMap(rows: SnmpWalkRow[], base: string): Map<string, Map<number, unknown>> {
  const prefix = `${base}.`;
  const result = new Map<string, Map<number, unknown>>();
  for (const row of rows) {
    if (!row.oid.startsWith(prefix)) continue;
    const parts = row.oid.slice(prefix.length).split('.');
    if (parts.length < 2) continue;
    const column = Number(parts[0]);
    if (!Number.isInteger(column)) continue;
    const key = parts.slice(1).join('.');
    let columns = result.get(key);
    if (!columns) {
      columns = new Map<number, unknown>();
      result.set(key, columns);
    }
    columns.set(column, row.value);
  }
  return result;
}

/** Parse lldpLocPortTable rows into a port-number keyed list with readable labels. */
function parseLldpPorts(rows: SnmpWalkRow[]): LldpPort[] {
  const ports: LldpPort[] = [];
  for (const [key, columns] of indexMap(rows, LLDP_OIDS.locPortTable)) {
    const num = Number(key);
    if (!Number.isInteger(num)) continue;
    const subtype = Number(valueText(columns.get(2)));
    const id = decodeLldpId(columns.get(3), Number.isInteger(subtype) ? subtype : null);
    const desc = valueText(columns.get(4)) || null;
    ports.push({ num, label: desc || id || `port ${num}` });
  }
  return ports.sort((a, b) => a.num - b.num);
}

function ipv6FromBytes(bytes: number[]): string | null {
  if (bytes.length !== 16) return null;
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  return groups.join(':');
}

/** Parse lldpRemTable, lldpRemManAddrTable and local port rows into neighbor records. */
function parseLldpNeighbors(
  rows: SnmpWalkRow[],
  manAddrRows: SnmpWalkRow[] = [],
  ports: LldpPort[] = [],
): LldpNeighbor[] {
  const portLabels = new Map(ports.map((port) => [port.num, port.label]));
  const management = new Map<string, string[]>();
  const manPrefix = `${LLDP_OIDS.remManAddrTable}.`;
  for (const row of manAddrRows) {
    if (!row.oid.startsWith(manPrefix)) continue;
    const parts = row.oid.slice(manPrefix.length).split('.').map(Number);
    if (parts.length < 6 || parts.some((part) => !Number.isInteger(part))) continue;
    const key = `${parts[1]}.${parts[2]}.${parts[3]}`;
    const subtype = parts[4];
    const addressBytes = parts.slice(5);
    let address: string | null = null;
    if (subtype === 1 && addressBytes.length === 4) address = addressBytes.join('.');
    else if (subtype === 2) address = ipv6FromBytes(addressBytes);
    if (!address || /^0\.0\.0\.0$/.test(address)) continue;
    const list = management.get(key) ?? [];
    if (!list.includes(address)) list.push(address);
    management.set(key, list);
  }

  const neighbors: LldpNeighbor[] = [];
  for (const [key, columns] of indexMap(rows, LLDP_OIDS.remTable)) {
    const keyParts = key.split('.').map(Number);
    const localPortNum = keyParts.length >= 3 && Number.isInteger(keyParts[1]) ? keyParts[1] : null;
    const chassisSubtype = Number(valueText(columns.get(4)));
    const chassisId = decodeLldpId(columns.get(5), Number.isInteger(chassisSubtype) ? chassisSubtype : null);
    const portSubtype = Number(valueText(columns.get(6)));
    const portId = decodeLldpId(columns.get(7), Number.isInteger(portSubtype) ? portSubtype : null);
    const portDesc = valueText(columns.get(8)) || null;
    const systemName = valueText(columns.get(9)) || null;
    const systemDesc = valueText(columns.get(10)) || null;
    let capabilities = decodeLldpCapabilities(columns.get(11));
    if (!capabilities.length) capabilities = decodeLldpCapabilities(columns.get(12));
    if (!chassisId && !portId && !systemName && !systemDesc) continue;
    neighbors.push({
      localPortNum,
      localPort: localPortNum !== null ? portLabels.get(localPortNum) ?? null : null,
      chassisId,
      portId,
      portDesc,
      systemName,
      systemDesc,
      capabilities,
      managementAddresses: management.get(key) ?? [],
    });
  }
  return neighbors.sort((a, b) => (a.localPortNum ?? 0) - (b.localPortNum ?? 0));
}

export function parseLldpCollection(locPortRows: SnmpWalkRow[], remRows: SnmpWalkRow[], manAddrRows: SnmpWalkRow[] = []): LldpCollection {
  const ports = parseLldpPorts(locPortRows);
  return { ports, neighbors: parseLldpNeighbors(remRows, manAddrRows, ports) };
}

/** Read LLDP local ports and the neighbor table from one SNMP device. */
export async function collectLldp(host: string, cfg: SnmpConfig): Promise<LldpCollection> {
  const walkCfg: SnmpConfig = { ...cfg, timeoutMs: Math.min(cfg.timeoutMs ?? 1500, 1500), retries: 0 };
  const [locPortRows, remRows, manAddrRows] = await Promise.all([
    snmpWalk(host, walkCfg, LLDP_OIDS.locPortTable, 400),
    snmpWalk(host, walkCfg, LLDP_OIDS.remTable, 4000),
    snmpWalk(host, walkCfg, LLDP_OIDS.remManAddrTable, 2000),
  ]);
  return parseLldpCollection(locPortRows, remRows, manAddrRows);
}

export interface LldpNeighborInfo {
  type: AssetType;
  manufacturer: string | null;
  model: string | null;
  os: string | null;
  osVersion: string | null;
  firmware: string | null;
}

/**
 * Infer hardware facts for a neighbor from its LLDP system description and
 * capabilities. LLDP rarely carries serial numbers, but system descriptions on
 * TP-Link EAPs and switches usually include the model and firmware version.
 */
export function lldpNeighborInfo(neighbor: LldpNeighbor): LldpNeighborInfo {
  const classified = classifySnmp(neighbor.systemDesc ?? '', neighbor.systemName ?? '', 0);
  let type = classified.type;
  if (type === 'unknown') {
    if (neighbor.capabilities.includes('WLAN access point')) type = 'access_point';
    else if (neighbor.capabilities.includes('bridge')) type = 'switch';
    else if (neighbor.capabilities.includes('router')) type = 'router';
  }
  return {
    type,
    manufacturer: classified.manufacturer,
    model: classified.model,
    os: classified.os,
    osVersion: classified.osVersion,
    firmware: classified.firmware,
  };
}

export function lldpNeighborName(neighbor: LldpNeighbor): string {
  return neighbor.systemName || neighbor.chassisId || 'unknown neighbour';
}

/** One compact line for the local device notes, such as "GE1/0/5 → EAP670-Lobby (eth0) · WLAN access point". */
export function formatLldpLink(portLabel: string, neighbor: LldpNeighbor): string {
  const peerPort = neighbor.portId ? ` (${neighbor.portId})` : '';
  const capabilities = neighbor.capabilities.length ? ` · ${neighbor.capabilities.join(', ')}` : '';
  return `${portLabel} → ${lldpNeighborName(neighbor)}${peerPort}${capabilities}`;
}

/** Add one LLDP link, merging a duplicate key and keeping real capabilities over a reverse link. */
export function addLldpLink(links: LldpLink[], link: LldpLink): LldpLink[] {
  const existing = links.find((item) => item.localPort === link.localPort && item.neighbor === link.neighbor && item.neighborPort === link.neighborPort);
  if (!existing) return [...links, link];
  if (existing.capabilities.length || !link.capabilities.length) return links;
  return links.map((item) => (item === existing ? { ...item, capabilities: link.capabilities } : item));
}

/** Keep valid LLDP link rows and drop duplicates. */
export function normalizeLldpLinks(input: unknown): LldpLink[] {
  if (!Array.isArray(input)) return [];
  let links: LldpLink[] = [];
  for (const item of input) {
    if (!item || typeof item !== 'object') continue;
    const raw = item as Record<string, unknown>;
    const localPort = typeof raw.localPort === 'string' ? raw.localPort.trim() : '';
    const neighbor = typeof raw.neighbor === 'string' ? raw.neighbor.trim() : '';
    if (!localPort || !neighbor) continue;
    const neighborPort = typeof raw.neighborPort === 'string' && raw.neighborPort.trim() ? raw.neighborPort.trim() : null;
    const capabilities = Array.isArray(raw.capabilities) ? raw.capabilities.filter((cap): cap is string => typeof cap === 'string') : [];
    links = addLldpLink(links, { localPort, neighbor, neighborPort, capabilities });
    if (links.length >= 200) break;
  }
  return links.slice(0, 200);
}
