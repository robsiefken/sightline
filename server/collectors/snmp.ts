import snmp from 'net-snmp';
import type { AssetInput, AssetType, PortInfo, PrinterHealth } from '../../shared/types';
import { cleanSnmpMibValue, selectSnmpVendorMibs, type SnmpMibField, type SnmpVendorMib } from './snmp-mibs';
import { PRINTER_WALK_OIDS, buildPrinterHealth, formatPrinterHealthLog, type PrinterWalkVarbind } from './printer-info';

export interface SnmpConfig {
  version: 'v2c' | 'v3';
  community?: string;
  username?: string;
  authProtocol?: string;
  authKey?: string;
  privProtocol?: string;
  privKey?: string;
  securityLevel?: string;
  port?: number;
  timeoutMs?: number;
  retries?: number;
}

export interface SnmpFact extends AssetInput {
  hostname: string;
  ip: string;
  type: AssetType;
}

export interface SnmpMibFieldDiagnostic {
  field: SnmpMibField;
  value: string | null;
  oid: string | null;
  oidsTried: number;
}

export interface SnmpMibDiagnostics {
  matchedMibs: string[];
  queryFailed: boolean;
  fields: Record<SnmpMibField, SnmpMibFieldDiagnostic>;
}

export interface SnmpCollectResult {
  fact: SnmpFact;
  mibLog: string;
  printerLog: string | null;
}

const OIDS = {
  sysDescr: '1.3.6.1.2.1.1.1.0',
  sysObjectID: '1.3.6.1.2.1.1.2.0',
  sysUpTime: '1.3.6.1.2.1.1.3.0',
  sysContact: '1.3.6.1.2.1.1.4.0',
  sysName: '1.3.6.1.2.1.1.5.0',
  sysLocation: '1.3.6.1.2.1.1.6.0',
  sysServices: '1.3.6.1.2.1.1.7.0',
};

const MANUFACTURERS: [RegExp, string][] = [
  [/cisco/i, 'Cisco'],
  [/arista/i, 'Arista'],
  [/juniper/i, 'Juniper Networks'],
  [/fortinet|fortigate|fortios/i, 'Fortinet'],
  [/palo alto|pan-os/i, 'Palo Alto Networks'],
  [/aruba|hewlett[- ]packard|hp inc|procurve|laserjet|officejet|color laserjet/i, 'HP'],
  [/hpe|proliant/i, 'HPE'],
  [/dell|poweredge|optiplex|latitude/i, 'Dell'],
  [/lenovo|thinkstation|thinkcentre/i, 'Lenovo'],
  [/xerox|versalink|altalink|workcentre/i, 'Xerox'],
  [/brother/i, 'Brother'],
  [/lexmark/i, 'Lexmark'],
  [/synology|diskstation|rackstation/i, 'Synology'],
  [/ubiquiti|unifi/i, 'Ubiquiti'],
  [/axis/i, 'Axis'],
  [/siemens|desigo/i, 'Siemens'],
  [/samsung/i, 'Samsung'],
  [/hanwell/i, 'Hanwell'],
  [/pure storage|flasharray/i, 'Pure Storage'],
  [/netgear/i, 'Netgear'],
  [/linksys/i, 'Linksys'],
  [/tp-link|tplink|\beap\d+|tl-s[glsx]/i, 'TP-Link'],
  [/sophos|sfos|astaro/i, 'Sophos'],
  [/mikrotik|routeros/i, 'MikroTik'],
  [/ruckus/i, 'Ruckus'],
  [/hikvision/i, 'Hikvision'],
  [/dahua/i, 'Dahua'],
  [/canon/i, 'Canon'],
  [/ricoh/i, 'Ricoh'],
  [/kyocera/i, 'Kyocera'],
  [/epson/i, 'Epson'],
  [/apc |american power/i, 'APC'],
  [/vmware|esxi/i, 'VMware'],
  [/microsoft|windows/i, 'Microsoft'],
];

function guessManufacturer(text: string): string | null {
  for (const [re, name] of MANUFACTURERS) {
    if (re.test(text)) return name;
  }
  return null;
}

function firstMatch(text: string, re: RegExp): string | null {
  const m = text.match(re);
  return m ? m[0].replace(/[,\s]+$/, '').trim() : null;
}

export function classifySnmp(sysDescr: string, hostname = '', sysServices = 0): { type: AssetType; manufacturer: string | null; model: string | null; os: string | null; osVersion: string | null; firmware: string | null } {
  const text = sysDescr.replace(/\s+/g, ' ').trim();
  const lower = `${text} ${hostname}`.toLowerCase();
  const manufacturer = guessManufacturer(text);

  let type: AssetType = 'unknown';
  if (/laserjet|printer|officejet|deskjet|xerox|versalink|altalink|workcentre|brother|lexmark|imageclass|copier|mfp/i.test(lower)) type = 'printer';
  else if (/camera|ptz|axis q\d|hvac|bacnet|desigo|building control|environmental monitor|hanwell|smart tv|tizen|display|thermostat|access control|aero x\d|iot|sensor/i.test(lower)) type = 'iot';
  else if (/access point|aironet|c9130|c9120|unifi u6|unifi ap|wireless access|\bomada\b|\beap\d+|\blapac\d|velop/i.test(lower)) type = 'access_point';
  else if (/catalyst|switch|nexus|procurve|unifi switch|arista|eos|powerconnect|edge-?switch|dlink dgs|netgear gs\d|jetstream|tl-sg|tl-sl|tl-sx|lgs\d/i.test(lower)) type = 'switch';
  else if (/fortigate|fortios|palo alto|pan-os|firewall|router|isr\s*\d|junos|routeros|edge[- ]?router|asa\s*\d|secured appliance|sophos|sfos|astaro|xgs\s*\d|tl-er|tl-wr|archer|deco|wrt\d|linksys/i.test(lower)) type = 'router';
  else if (/windows server|server|ubuntu|debian|linux|esxi|proxmox|synology|dsm|purity|flasharray|truenas|freenas/i.test(lower)) {
    type = /synology|dsm|purity|flasharray|truenas|freenas|storage|storagetek/i.test(lower) ? 'storage' : 'server';
  } else if (sysServices && ((sysServices & 2) === 2) && !((sysServices & 4) === 4)) type = 'switch';
  else if (sysServices && ((sysServices & 4) === 4) && !((sysServices & 8) === 8)) type = 'router';

  let model: string | null = null;
  const patterns: RegExp[] = [
    /Catalyst\s+[\w-]+/i,
    /(?:C9300|C9200|C2960|C9130|C9120|ISR\s*\d{3,4}|ASA\s*\d{3,4}|CBS\d+|C1000[\w-]*|C1200[\w-]*)[\w-]*/i,
    /FortiGate[\s-]*\d+[A-Z]?/i,
    /\bPA-\d{3,5}\b/i,
    /(?:ProCurve|HP)\s+J\w+(?:\s+Switch)?(?:\s+[\w-]+)?/i,
    /Aruba\s+[\w-]+(?:\s+Switch)?(?:\s+[\w-]+)?/i,
    /Color LaserJet[\w -]{0,28}/i,
    /LaserJet[\w -]{0,28}/i,
    /VersaLink[\w -]{0,24}/i,
    /FlashArray\/\/[\w]+/i,
    /PowerEdge\s+R\d+\w*/i,
    /ProLiant\s+DL\d+\s+Gen\d+/i,
    /XGS?\s*\d{2,4}[A-Za-z]*/i,
    /(?:TP-Link|JetStream)\s+[\w-]+/i,
    /\bTL-S[GLSX][\w-]*/i,
    /(?:Linksys\s+)?(?:LGS\d+[\w-]*|LAPAC\d+[\w-]*|EAP\d+[\w-]*|Archer\s+[\w-]+)/i,
    /Q\d{3,4}[\w-]*/i,
    /Desigo\s+PXC[\w.]+/i,
    /Aero\s+X\d+/i,
  ];
  for (const re of patterns) {
    const match = firstMatch(text, re);
    if (match) { model = match; break; }
  }
  if (!model) {
    const nameMatch = firstMatch(text, /(?:Linux|Windows)[^,;]{0,20}/i);
    if (nameMatch) model = nameMatch;
  }

  let os: string | null = null;
  let osVersion: string | null = null;
  let firmware: string | null = null;
  if (/cisco ios xe/i.test(text)) { os = 'Cisco IOS XE'; osVersion = text.match(/Version\s+([\w.()-]+)/i)?.[1] ?? null; }
  else if (/cisco ios/i.test(text)) { os = 'Cisco IOS'; osVersion = text.match(/Version\s+([\w.()-]+)/i)?.[1] ?? null; }
  else if (/arista|eos/i.test(text)) { os = 'Arista EOS'; osVersion = text.match(/version\s+([\w.()-]+)/i)?.[1] ?? null; }
  else if (/nx-os/i.test(text)) { os = 'Cisco NX-OS'; osVersion = text.match(/version\s+([\w.()-]+)/i)?.[1] ?? null; }
  else if (/junos/i.test(text)) { os = 'Junos'; osVersion = text.match(/[\d]+\.[\dA-Za-z.-]+/)?.[0] ?? null; }
  else if (/sophos|sfos|astaro/i.test(text)) { os = 'Sophos Firewall OS'; firmware = text.match(/(?:SFOS|Sophos Firewall)\s*([\d.]+)/i)?.[1] ?? null; }
  else if (/procurve|hp .*switch|netswitch/i.test(text)) { os = 'HP ProCurve'; firmware = text.match(/revision\s+([\w.]+)/i)?.[1] ?? null; }
  else if (/windows server/i.test(text)) { os = 'Windows Server'; osVersion = text.match(/Windows Server(?: \d{4})?(?: Version [\w.]+)?/i)?.[0] ?? null; }
  else if (/ubuntu/i.test(text)) { os = 'Ubuntu'; osVersion = text.match(/Ubuntu[^\d]{0,3}([\d.]+(?:\s*LTS)?)/i)?.[1] ?? null; }
  else if (/synology|dsm/i.test(text)) { os = 'Synology DSM'; firmware = text.match(/DSM\s*([\d.]+)/i)?.[1] ?? null; }
  else if (/fortios|fortigate/i.test(text)) { os = 'FortiOS'; firmware = text.match(/v?(\d+\.\d+\.\d+[a-z]?)/i)?.[1] ?? null; }
  else if (/pan-os|palo alto/i.test(text)) { os = 'PAN-OS'; osVersion = text.match(/(\d+\.\d+\.\d+(?:-h\d+)?)/)?.[1] ?? null; }
  else if (/axis/i.test(text)) { os = 'AXIS OS'; firmware = text.match(/AXIS OS\s*([\d.]+)/i)?.[1] ?? null; }
  else if (/pure storage|purity|flasharray/i.test(text)) { os = 'Purity//FA'; osVersion = text.match(/Purity(?:\/\/FA)?\s*([\d.]+)/i)?.[1] ?? null; }
  if (firmware && !osVersion) osVersion = firmware;

  return { type, manufacturer, model, os, osVersion, firmware };
}

function createSession(host: string, cfg: SnmpConfig) {
  const timeout = cfg.timeoutMs ?? 2000;
  const retries = cfg.retries ?? 0;
  const port = cfg.port ?? 161;
  if (cfg.version === 'v3') {
    const levelName = cfg.securityLevel ?? 'authPriv';
    const level = (snmp.SecurityLevel as Record<string, number>)[levelName] ?? snmp.SecurityLevel.authPriv;
    const authProtocol = (snmp.AuthProtocols as Record<string, number>)[(cfg.authProtocol ?? 'sha').toLowerCase()] ?? snmp.AuthProtocols.sha;
    const privProtocol = (snmp.PrivProtocols as Record<string, number>)[(cfg.privProtocol ?? 'aes').toLowerCase()] ?? snmp.PrivProtocols.aes;
    const user: Record<string, unknown> = {
      name: cfg.username ?? '',
      level,
      ...(level >= snmp.SecurityLevel.authNoPriv ? { authProtocol, authKey: cfg.authKey ?? '' } : {}),
      ...(level >= snmp.SecurityLevel.authPriv ? { privProtocol, privKey: cfg.privKey ?? '' } : {}),
    };
    return snmp.createV3Session(host, user, { port, retries, timeout, transport: 'udp4' });
  }
  return snmp.createSession(host, cfg.community ?? 'public', {
    port, retries, timeout, transport: 'udp4', version: snmp.Version2c,
  });
}

function valueToString(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (Buffer.isBuffer(value)) return value.toString('utf8');
  return String(value);
}

interface SnmpSystem {
  sysDescr: string;
  sysObjectID: string;
  sysUpTime: number | null;
  sysContact: string;
  sysName: string;
  sysLocation: string;
  sysServices: number;
}

/** Read the MIB-II system group. Resolves null when the agent does not answer. */
/** Read a set of OIDs in one request. Returns null when the agent does not answer. */
function snmpGetValues(host: string, cfg: SnmpConfig, oids: string[]): Promise<Record<string, string> | null> {
  if (!oids.length) return Promise.resolve({});
  return new Promise((resolve, reject) => {
    let session: ReturnType<typeof createSession>;
    try {
      session = createSession(host, cfg);
    } catch (err) {
      reject(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      try { session.close(); } catch { /* ignore */ }
      fn();
    };
    session.on('error', (err: Error) => finish(() => reject(err)));
    session.get(oids, (error, varbinds) => {
      if (error || !varbinds || !varbinds.length) {
        finish(() => resolve(null));
        return;
      }
      const values: Record<string, string> = {};
      for (let i = 0; i < oids.length; i += 1) {
        const vb = varbinds[i];
        if (!vb || snmp.isVarbindError(vb)) continue;
        values[oids[i]] = valueToString(vb.value);
      }
      finish(() => resolve(values));
    });
  });
}

/** Read the MIB-II system group. Resolves null when the agent does not answer. */
function snmpGetSystem(host: string, cfg: SnmpConfig): Promise<SnmpSystem | null> {
  return snmpGetValues(host, cfg, Object.values(OIDS)).then((raw) => {
    if (!raw) return null;
    const values: Record<string, string> = {};
    for (const [name, oid] of Object.entries(OIDS)) values[name] = raw[oid] ?? '';
    if (!values.sysDescr && !values.sysName) return null;
    const uptimeRaw = Number(values.sysUpTime);
    return {
      sysDescr: values.sysDescr ?? '',
      sysObjectID: values.sysObjectID ?? '',
      sysUpTime: Number.isFinite(uptimeRaw) ? uptimeRaw : null,
      sysContact: values.sysContact ?? '',
      sysName: values.sysName ?? '',
      sysLocation: values.sysLocation ?? '',
      sysServices: Number(values.sysServices) || 0,
    };
  });
}

function emptyMibDiagnostics(mibs: SnmpVendorMib[]): SnmpMibDiagnostics {
  const fields = {} as Record<SnmpMibField, SnmpMibFieldDiagnostic>;
  for (const field of ['model', 'serial', 'firmware'] as SnmpMibField[]) {
    const oids = new Set<string>();
    for (const mib of mibs) for (const read of mib.reads) if (read.field === field) oids.add(read.oid);
    fields[field] = { field, value: null, oid: null, oidsTried: oids.size };
  }
  return { matchedMibs: mibs.map((mib) => mib.name), queryFailed: false, fields };
}

async function readVendorMibValues(host: string, cfg: SnmpConfig, mibs: SnmpVendorMib[]): Promise<{
  values: Partial<Record<SnmpMibField, string>>;
  diagnostics: SnmpMibDiagnostics;
}> {
  const diagnostics = emptyMibDiagnostics(mibs);
  if (!mibs.length) return { values: {}, diagnostics };
  const oids = [...new Set(mibs.flatMap((mib) => mib.reads.map((read) => read.oid)))];
  const raw = await snmpGetValues(host, {
    ...cfg,
    timeoutMs: Math.min(cfg.timeoutMs ?? 2000, 2000),
    retries: 0,
  }, oids).catch(() => null);
  if (!raw) {
    diagnostics.queryFailed = true;
    return { values: {}, diagnostics };
  }
  const result: Partial<Record<SnmpMibField, string>> = {};
  for (const mib of mibs) {
    for (const read of mib.reads) {
      if (diagnostics.fields[read.field].value) continue;
      const value = cleanSnmpMibValue(raw[read.oid], read.field);
      if (value) {
        diagnostics.fields[read.field].value = value;
        diagnostics.fields[read.field].oid = read.oid;
        result[read.field] = value;
      }
    }
  }
  return { values: result, diagnostics };
}

export interface SnmpWalkRow {
  oid: string;
  value: unknown;
}

/** Walk one SNMP subtree and return up to `limit` rows. Resolves an empty list on agent errors. */
export function snmpWalk(host: string, cfg: SnmpConfig, baseOid: string, limit = 250): Promise<SnmpWalkRow[]> {
  return new Promise((resolve) => {
    let session: ReturnType<typeof createSession>;
    try {
      session = createSession(host, cfg);
    } catch {
      resolve([]);
      return;
    }
    let settled = false;
    const rows: SnmpWalkRow[] = [];
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      try { session.close(); } catch { /* ignore */ }
      fn();
    };
    session.on('error', () => finish(() => resolve(rows)));
    const feedCb = (varbinds: { oid: string; value: unknown }[]) => {
      for (const vb of varbinds) {
        if (!vb) continue;
        // Stop at the end of the subtree or an endOfMibView error. Without this,
        // an agent that has no table at this OID keeps the walk open until timeout.
        if (snmp.isVarbindError(vb as any)) return true;
        if (!vb.oid || !vb.oid.startsWith(`${baseOid}.`)) return true;
        rows.push({ oid: vb.oid, value: vb.value });
        if (rows.length >= limit) return true;
      }
      return false;
    };
    const doneCb = () => finish(() => resolve(rows));
    try {
      session.subtree(baseOid, 20, feedCb, doneCb);
    } catch {
      finish(() => resolve(rows));
    }
  });
}

function snmpWalkSubtree(host: string, cfg: SnmpConfig, baseOid: string): Promise<PrinterWalkVarbind[]> {
  return snmpWalk(host, cfg, baseOid, 250);
}

async function readPrinterHealth(host: string, cfg: SnmpConfig, sysUpTime: number | null): Promise<PrinterHealth | null> {
  const walkCfg: SnmpConfig = {
    ...cfg,
    timeoutMs: Math.min(cfg.timeoutMs ?? 2000, 1800),
    retries: 0,
  };
  const [supplies, colorants, alerts, inputs, pageCount, console, hrPrinter, hrDeviceStatus] = await Promise.all([
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.supplies),
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.colorants),
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.alerts),
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.inputs),
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.pageCount),
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.console),
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.hrPrinter),
    snmpWalkSubtree(host, walkCfg, PRINTER_WALK_OIDS.hrDeviceStatus),
  ]);
  return buildPrinterHealth({ supplies, colorants, alerts, inputs, pageCount, console, hrPrinter, hrDeviceStatus }, sysUpTime);
}

function shortLogValue(value: string): string {
  const clean = value.replace(/\s+/g, ' ').trim();
  return clean.length > 64 ? `${clean.slice(0, 61)}...` : clean;
}

/** Build one log line that shows which vendor MIB fields were read or missing and what fallback filled the gap. */
export function formatSnmpMibLog(
  host: string,
  sysObjectID: string,
  diagnostics: SnmpMibDiagnostics,
  fallback: { model: string | null; serial: string | null; firmware: string | null },
): string {
  const matched = diagnostics.matchedMibs;
  const mibLabel = matched.length
    ? `${matched.join(' + ')} vendor MIB${matched.length === 1 ? '' : 's'}`
    : 'no vendor MIB matched';
  const oidLabel = sysObjectID.trim() ? `sysObjectID ${sysObjectID.trim()}` : 'sysObjectID missing';
  const fields = (['model', 'serial', 'firmware'] as SnmpMibField[]).map((field) => {
    const state = diagnostics.fields[field];
    if (state.value) return `${field} READ "${shortLogValue(state.value)}" via ${state.oid}`;
    const reasons: string[] = [];
    if (!matched.length) reasons.push('no vendor MIB matched');
    else if (diagnostics.queryFailed) reasons.push('vendor MIB query failed or timed out');
    else if (state.oidsTried === 0) reasons.push('no OID configured');
    else reasons.push(`no usable value from ${state.oidsTried} OID${state.oidsTried === 1 ? '' : 's'}`);
    const fallbackValue = fallback[field];
    if (fallbackValue) reasons.push(`using fallback "${shortLogValue(fallbackValue)}"`);
    else reasons.push('final value is empty');
    return `${field} MISSING (${reasons.join('; ')})`;
  });
  return `SNMP MIB fields for ${host} · ${mibLabel} · ${oidLabel} · ${fields.join(' · ')}`;
}

export async function snmpCollect(host: string, cfg: SnmpConfig): Promise<SnmpCollectResult | null> {
  const sys = await snmpGetSystem(host, { ...cfg, timeoutMs: cfg.timeoutMs ?? 2500, retries: cfg.retries ?? 1 });
  if (!sys) return null;
  const classified = classifySnmp(sys.sysDescr, sys.sysName, sys.sysServices);
  const vendor = await readVendorMibValues(host, cfg, selectSnmpVendorMibs(sys.sysObjectID, sys.sysDescr));
  const vendorMibs = vendor.values;
  const model = vendorMibs.model ?? classified.model ?? (sys.sysDescr ? sys.sysDescr.slice(0, 80) : null);
  const serial = vendorMibs.serial ?? null;
  const firmware = vendorMibs.firmware ?? classified.firmware;
  const osVersion = classified.osVersion ?? firmware;
  const hostname = (sys.sysName || '').trim() || host;
  const uptimeHours = sys.sysUpTime !== null ? Math.max(0, Math.round(sys.sysUpTime / 100 / 3600)) : null;
  const ports: PortInfo[] = [{ port: cfg.port ?? 161, protocol: 'udp', service: 'snmp' }];
  const printerHealth = classified.type === 'printer' ? await readPrinterHealth(host, cfg, sys.sysUpTime) : null;
  const printerLog = classified.type === 'printer' ? formatPrinterHealthLog(host, printerHealth) : null;
  return {
    fact: {
      hostname,
      ip: host,
      type: classified.type,
      manufacturer: classified.manufacturer,
      model,
      serial,
      os: classified.os,
      osVersion,
      firmware,
      uptimeHours,
      location: sys.sysLocation ? sys.sysLocation.trim() : null,
      ...(printerHealth ? { printerHealth } : {}),
      openPorts: ports,
      sources: ['snmp'],
      tags: ['snmp-verified'],
    },
    mibLog: formatSnmpMibLog(host, sys.sysObjectID, vendor.diagnostics, { model, serial, firmware }),
    printerLog,
  };
}

export async function snmpTest(host: string, cfg: SnmpConfig): Promise<string> {
  const sys = await snmpGetSystem(host, { ...cfg, timeoutMs: 2500, retries: 1, port: cfg.port ?? 161 });
  if (!sys) throw new Error(`No SNMP response from ${host}:${cfg.port ?? 161}. Check reachability and the community/auth settings.`);
  const classified = classifySnmp(sys.sysDescr, sys.sysName, sys.sysServices);
  const vendor = await readVendorMibValues(host, cfg, selectSnmpVendorMibs(sys.sysObjectID, sys.sysDescr));
  const model = vendor.values.model ?? classified.model ?? (sys.sysDescr ? sys.sysDescr.slice(0, 80) : null);
  const serial = vendor.values.serial ?? null;
  const firmware = vendor.values.firmware ?? classified.firmware;
  const mibLog = formatSnmpMibLog(host, sys.sysObjectID, vendor.diagnostics, { model, serial, firmware });
  const name = sys.sysName || 'agent';
  const descr = sys.sysDescr ? sys.sysDescr.slice(0, 60) : 'no sysDescr';
  return `SNMP agent "${name}" replied · ${descr} · ${mibLog}`;
}
