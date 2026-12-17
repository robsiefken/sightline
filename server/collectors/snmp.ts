import snmp from 'net-snmp';
import type { AssetInput, AssetType, PortInfo } from '../../shared/types';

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

interface SnmpFact extends AssetInput {
  hostname: string;
  ip: string;
  type: AssetType;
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
  [/tp-link/i, 'TP-Link'],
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

function classifySnmp(sysDescr: string, hostname = '', sysServices = 0): { type: AssetType; manufacturer: string | null; model: string | null; os: string | null; osVersion: string | null; firmware: string | null } {
  const text = sysDescr.replace(/\s+/g, ' ').trim();
  const lower = `${text} ${hostname}`.toLowerCase();
  const manufacturer = guessManufacturer(text);

  let type: AssetType = 'unknown';
  if (/laserjet|printer|officejet|deskjet|xerox|versalink|altalink|workcentre|brother|lexmark|imageclass|copier|mfp/i.test(lower)) type = 'printer';
  else if (/camera|ptz|axis q\d|hvac|bacnet|desigo|building control|environmental monitor|hanwell|smart tv|tizen|display|thermostat|access control|aero x\d|iot|sensor/i.test(lower)) type = 'iot';
  else if (/access point|aironet|c9130|c9120|unifi u6|unifi ap|wireless access/i.test(lower)) type = 'access_point';
  else if (/catalyst|switch|nexus|procurve|unifi switch|arista|eos|powerconnect|edge-?switch|dlink dgs|netgear gs\d/i.test(lower)) type = 'switch';
  else if (/fortigate|fortios|palo alto|pan-os|firewall|router|isr\s*\d|junos|routeros|edge[- ]?router|asa\s*\d|secured appliance/i.test(lower)) type = 'router';
  else if (/windows server|server|ubuntu|debian|linux|esxi|proxmox|synology|dsm|purity|flasharray|truenas|freenas/i.test(lower)) {
    type = /synology|dsm|purity|flasharray|truenas|freenas|storage|storagetek/i.test(lower) ? 'storage' : 'server';
  } else if (sysServices && ((sysServices & 2) === 2) && !((sysServices & 4) === 4)) type = 'switch';
  else if (sysServices && ((sysServices & 4) === 4) && !((sysServices & 8) === 8)) type = 'router';

  let model: string | null = null;
  const patterns: RegExp[] = [
    /Catalyst\s+[\w-]+/i,
    /(?:C9300|C9200|C2960|C9130|C9120|ISR\s*\d{3,4}|ASA\s*\d{3,4})[\w-]*/i,
    /FortiGate[\s-]*\d+[A-Z]?/i,
    /\bPA-\d{3,5}\b/i,
    /LaserJet[\w -]{0,28}/i,
    /Color LaserJet[\w -]{0,28}/i,
    /VersaLink[\w -]{0,24}/i,
    /FlashArray\/\/[\w]+/i,
    /PowerEdge\s+R\d+\w*/i,
    /ProLiant\s+DL\d+\s+Gen\d+/i,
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
function snmpGetSystem(host: string, cfg: SnmpConfig): Promise<SnmpSystem | null> {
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
    session.get(Object.values(OIDS), (error, varbinds) => {
      if (error || !varbinds || !varbinds.length) {
        finish(() => resolve(null));
        return;
      }
      const values: Record<string, string> = {};
      for (let i = 0; i < Object.values(OIDS).length; i += 1) {
        const vb = varbinds[i];
        if (!vb || snmp.isVarbindError(vb)) continue;
        values[Object.keys(OIDS)[i]] = valueToString(vb.value);
      }
      if (!values.sysDescr && !values.sysName) {
        finish(() => resolve(null));
        return;
      }
      const uptimeRaw = Number(values.sysUpTime);
      finish(() => resolve({
        sysDescr: values.sysDescr ?? '',
        sysObjectID: values.sysObjectID ?? '',
        sysUpTime: Number.isFinite(uptimeRaw) ? uptimeRaw : null,
        sysContact: values.sysContact ?? '',
        sysName: values.sysName ?? '',
        sysLocation: values.sysLocation ?? '',
        sysServices: Number(values.sysServices) || 0,
      }));
    });
  });
}

export async function snmpCollect(host: string, cfg: SnmpConfig): Promise<SnmpFact | null> {
  const sys = await snmpGetSystem(host, { ...cfg, timeoutMs: cfg.timeoutMs ?? 2500, retries: cfg.retries ?? 1 });
  if (!sys) return null;
  const classified = classifySnmp(sys.sysDescr, sys.sysName, sys.sysServices);
  const hostname = (sys.sysName || '').trim() || host;
  const uptimeHours = sys.sysUpTime !== null ? Math.max(0, Math.round(sys.sysUpTime / 100 / 3600)) : null;
  const ports: PortInfo[] = [{ port: cfg.port ?? 161, protocol: 'udp', service: 'snmp' }];
  return {
    hostname,
    ip: host,
    type: classified.type,
    manufacturer: classified.manufacturer,
    model: classified.model ?? (sys.sysDescr ? sys.sysDescr.slice(0, 80) : null),
    os: classified.os,
    osVersion: classified.osVersion,
    firmware: classified.firmware,
    uptimeHours,
    location: sys.sysLocation ? sys.sysLocation.trim() : null,
    openPorts: ports,
    sources: ['snmp'],
    tags: ['snmp-verified'],
  };
}

export async function snmpTest(host: string, cfg: SnmpConfig): Promise<string> {
  const sys = await snmpGetSystem(host, { ...cfg, timeoutMs: 2500, retries: 1, port: cfg.port ?? 161 });
  if (!sys) throw new Error(`No SNMP response from ${host}:${cfg.port ?? 161}. Check reachability and the community/auth settings.`);
  const name = sys.sysName || 'agent';
  const descr = sys.sysDescr ? sys.sysDescr.slice(0, 60) : 'no sysDescr';
  return `SNMP agent "${name}" replied · ${descr}`;
}
