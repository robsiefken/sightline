import type { Asset, AssetType, DiscoverySource, PortInfo, Protocol, Scan, Severity, WindowsPowerAction, WmiRuntime } from '../shared/types';
import {
  type AssetInput,
  addActivity,
  appendScanLog,
  createFinding,
  createScan,
  db,
  getAssetByIpOrExternal,
  getAssetManualState,
  getCloudAccountSecret,
  getCredentialSecret,
  getScan,
  listCredentials,
  listFindings,
  listSchedules,
  markMissingCloudAssetOffline,
  nowIso,
  refreshCloudAssetCount,
  setAssetSshCredentialId,
  setAssetWmiCredentialId,
  setFindingStatus,
  touchCredential,
  updateCloudAccount,
  updateCredentialTest,
  updateScan,
  updateSchedule,
  upsertDiscoveredAsset,
} from './db';
import { buildPrinterFindings } from './collectors/printer-info';
import { collectCloud, formatMissingCloudResourceNote } from './collectors/cloud';
import { resolveTargets, fingerprintHost, runPool, tcpProbeHost, type NetworkFact } from './collectors/network';
import { snmpCollect, snmpTest, type SnmpCollectResult, type SnmpConfig } from './collectors/snmp';
import { addLldpLink, collectLldp, formatLldpLink, lldpNeighborInfo, lldpNeighborName, type LldpCollection, type LldpNeighbor } from './collectors/lldp';
import { sshCollect, sshTest, type SshConfig } from './collectors/ssh';
import { normalizeInstalledPrinters, normalizeIpConfigurations, normalizeMemoryModules, normalizePendingRestart, normalizeWindowsShares, runWindowsPowerAction, wmiDependency, wmiErrorHint, wmiTest, type WmiConfig } from './collectors/wmi';
import { collectWindowsWithFallback } from './collectors/windows-scanner';
import { TYPE_LABELS } from './db';

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const activeJobs = new Set<string>();

function ipToInt(ip: string): number {
  return ip.split('.').reduce((acc, part) => acc * 256 + Number(part), 0);
}
function intToIp(value: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(value / 2 ** shift) % 256).join('.');
}

function dedupePorts(ports: PortInfo[]): PortInfo[] {
  const map = new Map<string, PortInfo>();
  for (const port of ports) {
    const key = `${port.protocol}:${port.port}`;
    const existing = map.get(key);
    if (!existing) map.set(key, { ...port });
    else map.set(key, { ...existing, ...port, product: port.product ?? existing.product, exposed: port.exposed ?? existing.exposed });
  }
  return [...map.values()].sort((a, b) => a.port - b.port);
}

const NETWORK_GEAR_TYPES: AssetType[] = ['switch', 'router', 'printer', 'iot', 'access_point', 'storage'];

/** Merge facts from a richer protocol into a network-discovered base record. */
function mergeFacts(base: NetworkFact, incoming: AssetInput, source: 'snmp' | 'ssh' | 'wmi'): NetworkFact {
  const next: NetworkFact = { ...base };
  const scalarKeys: (keyof AssetInput)[] = [
    'manufacturer', 'model', 'serial', 'os', 'osVersion', 'firmware', 'location', 'department', 'gateway',
    'uptimeHours', 'cpuModel', 'cpuCores', 'memoryGb', 'diskGb', 'mac',
  ];
  for (const key of scalarKeys) {
    const value = incoming[key];
    if (value !== undefined && value !== null && value !== '') (next as any)[key] = value;
  }
  if (Object.prototype.hasOwnProperty.call(incoming, 'loggedOnUser')) {
    next.loggedOnUser = incoming.loggedOnUser ?? null;
  }
  if (Array.isArray(incoming.installedApps)) {
    next.installedApps = incoming.installedApps;
  }
  if (Array.isArray(incoming.ipConfigurations) && incoming.ipConfigurations.length) {
    next.ipConfigurations = normalizeIpConfigurations([...(base.ipConfigurations ?? []), ...incoming.ipConfigurations]);
  }
  if (Array.isArray(incoming.memoryModules) && incoming.memoryModules.length) {
    next.memoryModules = normalizeMemoryModules(incoming.memoryModules);
  }
  if (Array.isArray(incoming.shares)) {
    next.shares = normalizeWindowsShares(incoming.shares);
  }
  if (Array.isArray(incoming.printers)) {
    next.printers = normalizeInstalledPrinters(incoming.printers);
  }
  if (incoming.printerHealth) next.printerHealth = incoming.printerHealth;
  if (incoming.pendingRestart) {
    const pendingRestart = normalizePendingRestart(incoming.pendingRestart);
    if (pendingRestart) next.pendingRestart = pendingRestart;
  }
  const incomingHost = incoming.hostname?.trim();
  if (incomingHost && incomingHost !== base.ip) next.hostname = incomingHost;
  if (incoming.type) {
    const takeIncoming = incoming.type !== 'unknown' && (
      base.type === 'unknown' || !NETWORK_GEAR_TYPES.includes(base.type) || source === 'wmi' || (source === 'ssh' && !NETWORK_GEAR_TYPES.includes(base.type))
    );
    if (takeIncoming) next.type = incoming.type;
  }
  next.openPorts = dedupePorts([...(base.openPorts ?? []), ...(incoming.openPorts ?? [])]);
  next.sources = Array.from(new Set([...(base.sources ?? []), source, ...(incoming.sources ?? [])])) as DiscoverySource[];
  next.tags = Array.from(new Set([...(base.tags ?? []), ...(incoming.tags ?? [])]));
  return next;
}

function credSnmpConfig(entry: { credential: ReturnType<typeof listCredentials>[number]; config: Record<string, string> }): SnmpConfig {
  const meta = entry.credential.fields ?? {};
  const port = Number(meta.port) || 161;
  if (entry.credential.kind === 'snmp_v3') {
    return {
      version: 'v3', username: entry.credential.username ?? '', authKey: entry.config.authKey ?? '', privKey: entry.config.privKey ?? '',
      authProtocol: meta.authProtocol ?? 'sha', privProtocol: meta.privProtocol ?? 'aes', securityLevel: meta.securityLevel ?? 'authPriv', port,
    };
  }
  return { version: 'v2c', community: entry.config.community || 'public', port };
}

function credSshConfig(entry: { credential: ReturnType<typeof listCredentials>[number]; config: Record<string, string> }): SshConfig {
  const meta = entry.credential.fields ?? {};
  return {
    username: entry.credential.username ?? 'root',
    password: entry.config.password,
    privateKey: entry.config.privateKey,
    passphrase: entry.config.passphrase,
    port: Number(meta.port) || 22,
  };
}

function credWmiConfig(entry: { credential: ReturnType<typeof listCredentials>[number]; config: Record<string, string> }): WmiConfig {
  const meta = entry.credential.fields ?? {};
  return { username: entry.credential.username ?? '', password: entry.config.password ?? '', domain: meta.domain || undefined };
}

function ensureOpenFinding(assetId: string, input: { title: string; description: string; severity: Severity; category: string; remediation: string }): boolean {
  const existing = (db.prepare("SELECT id FROM findings WHERE asset_id = ? AND title = ? AND status = 'open'").get(assetId, input.title) as { id?: string } | undefined);
  if (existing?.id) return false;
  createFinding({ id: '', assetId, ...input, status: 'open', detectedAt: nowIso() });
  return true;
}

function ensurePrinterHealthFindings(asset: Asset): string[] {
  const created: string[] = [];
  const current = buildPrinterFindings(asset.hostname, asset.printerHealth);
  const currentTitles = new Set(current.map((finding) => finding.title));
  for (const finding of current) {
    if (ensureOpenFinding(asset.id, finding)) {
      created.push(finding.title);
      addActivity('finding', `${finding.title} on ${asset.hostname}`, finding.description.slice(0, 180), asset.id);
    }
  }
  // Only close findings when this scan returned fresh printer health data.
  if (asset.printerHealth) {
    for (const finding of listFindings({ assetId: asset.id, category: 'Printer health', status: 'open' })) {
      if (currentTitles.has(finding.title)) continue;
      setFindingStatus(finding.id, 'resolved');
      addActivity('finding', `Resolved: ${finding.title}`, `${asset.hostname} · condition cleared on rescan`, asset.id);
    }
  }
  return created;
}

async function log(scanId: string, message: string, level: 'info' | 'success' | 'warn' | 'error' = 'info') {
  appendScanLog(scanId, message, level);
}

function failScan(scanId: string, error: unknown): void {
  const message = error instanceof Error ? error.message : String(error);
  const scan = getScan(scanId);
  if (!scan) return;
  updateScan(scanId, {
    status: 'failed', phase: 'Failed', error: message, completedAt: nowIso(),
    durationMs: scan.startedAt ? Date.now() - new Date(scan.startedAt).getTime() : 0,
  });
  appendScanLog(scanId, `Scan failed: ${message}`, 'error');
  addActivity('scan', `${scan.name} failed`, message.slice(0, 160));
}

// ── Live network scan ────────────────────────────────────────

function normalizeMacKey(value: string | null | undefined): string {
  return (value ?? '').replace(/[^0-9a-f]/gi, '').toLowerCase();
}

function macFromKey(key: string): string | null {
  if (key.length !== 12) return null;
  return (key.match(/../g) ?? []).map((part) => part.toUpperCase()).join(':');
}

type LldpFact = AssetInput & { hostname: string; type: AssetType };

function markLldp(fact: AssetInput & { hostname: string }): void {
  fact.tags = Array.from(new Set([...(fact.tags ?? []), 'lldp']));
  fact.sources = Array.from(new Set<DiscoverySource>([...(fact.sources ?? []), 'lldp']));
}

async function runLiveScan(scan: Scan): Promise<void> {
  const scanId = scan.id;
  const { targets, kind } = await resolveTargets(scan.target, {
    privateOnly: true,
    privateMessage: `Live scans are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. ${scan.target} resolved to an address outside these ranges.`,
  });
  const total = targets.length;
  const protocols = new Set<Protocol>(scan.protocols);
  const wantSnmp = protocols.has('snmp') || protocols.has('lldp');

  // Resolve credential profiles selected for this scan.
  const credentialEntries = scan.credentialIds
    .map((id) => getCredentialSecret(id))
    .filter(Boolean) as { credential: ReturnType<typeof listCredentials>[number]; config: Record<string, string> }[];
  const snmpEntry = credentialEntries.find((e) => e.credential.protocol === 'snmp');
  const sshEntry = credentialEntries.find((e) => e.credential.protocol === 'ssh');
  const wmiEntry = credentialEntries.find((e) => e.credential.protocol === 'wmi');

  if (kind === 'hostname') await log(scanId, `${scan.target} resolved to ${targets.join(', ')}`);
  await log(scanId, `Starting live inventory of ${scan.target} · ${total} address${total === 1 ? '' : 'es'} · TCP probe${wantSnmp ? ', SNMP' : ''}${protocols.has('lldp') ? ', LLDP' : ''}${protocols.has('wmi') ? ', WMI' : ''}${protocols.has('ssh') ? ', SSH' : ''}`);
  await log(scanId, 'Only read-only inventory queries run on targets. Windows scans briefly deploy a temporary local scanner service and remove it when finished.');

  // Phase 1: TCP sweep
  updateScan(scanId, { progress: 4, phase: 'Probing live hosts' });
  let probed = 0;
  const probeResults = await runPool(targets, 96, async (ip) => {
    let ports: PortInfo[] = [];
    try {
      ports = await tcpProbeHost(ip, 260);
    } catch { /* unreachable */ }
    probed += 1;
    const pct = 4 + Math.round((probed / total) * 34);
    updateScan(scanId, { progress: Math.min(38, pct) });
    return { ip, ports };
  });
  const responsive = new Map<string, PortInfo[]>();
  for (const r of probeResults) if (r.ports.length) responsive.set(r.ip, r.ports);
  await log(scanId, `TCP probe finished · ${responsive.size} of ${total} address${total === 1 ? '' : 'es'} responded on common service ports`, responsive.size ? 'info' : 'warn');

  // Phase 2: SNMP MIB-II system group
  updateScan(scanId, { progress: 40, phase: 'Querying SNMP agents' });
  const snmpFacts = new Map<string, NetworkFact>();
  let snmpCfg: SnmpConfig = { version: 'v2c', community: 'public', port: 161 };
  if (wantSnmp) {
    if (snmpEntry) {
      snmpCfg = credSnmpConfig(snmpEntry);
      await log(scanId, `SNMP profile: ${snmpEntry.credential.name} (${snmpEntry.credential.kind === 'snmp_v3' ? 'v3' : 'v2c'})`);
      touchCredential(snmpEntry.credential.id);
    } else {
      snmpCfg = { version: 'v2c', community: 'public', port: 161 };
      await log(scanId, 'No SNMP profile selected — trying the read-only community "public".', 'warn');
    }
    let snmpDone = 0;
    const snmpResponses = await runPool(targets, 28, async (ip) => {
      const open = responsive.has(ip);
      let result: SnmpCollectResult | null = null;
      try {
        result = await snmpCollect(ip, { ...snmpCfg, timeoutMs: open ? 1400 : 550, retries: 0 });
      } catch { /* no agent or auth failed */ }
      snmpDone += 1;
      updateScan(scanId, { progress: 40 + Math.round((snmpDone / total) * 22) });
      return { ip, fact: result?.fact ?? null, mibLog: result?.mibLog ?? null, printerLog: result?.printerLog ?? null };
    });
    for (const r of snmpResponses) if (r.fact) {
      snmpFacts.set(r.ip, r.fact);
      if (!responsive.has(r.ip)) responsive.set(r.ip, []);
      if (r.mibLog) await log(scanId, r.mibLog, /\bMISSING\b/.test(r.mibLog) ? 'warn' : 'info');
      if (r.printerLog) await log(scanId, r.printerLog, /no Printer MIB/.test(r.printerLog) ? 'warn' : 'info');
    }
    await log(scanId, snmpFacts.size ? `SNMP replied from ${snmpFacts.size} device${snmpFacts.size === 1 ? '' : 's'}` : 'No SNMP agents replied with the selected profile', snmpFacts.size ? 'info' : 'warn');
  }

  // Phase 2b: LLDP neighbor tables (IEEE 802.1AB) over SNMP.
  const lldpCollections = new Map<string, LldpCollection>();
  if (protocols.has('lldp')) {
    updateScan(scanId, { progress: 62, phase: 'Reading LLDP neighbor tables' });
    const lldpHosts = [...snmpFacts.keys()];
    if (!lldpHosts.length) {
      await log(scanId, 'LLDP: no SNMP devices replied, so no LLDP tables could be read.', 'warn');
    } else {
      let lldpDone = 0;
      const lldpResults = await runPool(lldpHosts, 12, async (ip) => {
        let collection: LldpCollection | null = null;
        try {
          collection = await collectLldp(ip, snmpCfg);
        } catch { /* device has no LLDP agent */ }
        lldpDone += 1;
        updateScan(scanId, { progress: Math.min(68, 62 + Math.round((lldpDone / lldpHosts.length) * 6)) });
        return { ip, collection };
      });
      let links = 0;
      for (const r of lldpResults) {
        if (!r.collection) continue;
        lldpCollections.set(r.ip, r.collection);
        links += r.collection.neighbors.length;
      }
      await log(scanId, links
        ? `LLDP: ${links} neighbor link${links === 1 ? '' : 's'} read from ${lldpCollections.size} of ${lldpHosts.length} SNMP device${lldpHosts.length === 1 ? '' : 's'}`
        : `LLDP: no neighbor entries on ${lldpHosts.length} SNMP device${lldpHosts.length === 1 ? '' : 's'}. Turn on LLDP on the switches and EAPs.`, links ? 'info' : 'warn');
    }
  }

  // Build candidates from all responsive hosts (TCP or SNMP)
  updateScan(scanId, { progress: 70, phase: 'Fingerprinting services' });
  const candidates = new Map<string, NetworkFact>();
  const responsiveIps = [...responsive.keys()];
  let fpDone = 0;
  const fingerprinted = await runPool(responsiveIps, 12, async (ip) => {
    const ports = responsive.get(ip) ?? [];
    let netFact: NetworkFact = { hostname: ip, ip, type: 'unknown', sources: ['network'], openPorts: ports, tags: ['network-discovered'] };
    if (ports.length) {
      try {
        const res = await fingerprintHost(ip, ports);
        netFact = res.fact;
      } catch { /* keep basic fact */ }
    }
    let merged = netFact;
    const snmpFact = snmpFacts.get(ip);
    if (snmpFact) merged = mergeFacts(merged, snmpFact, 'snmp');
    fpDone += 1;
    updateScan(scanId, { progress: 70 + Math.round((fpDone / Math.max(1, responsiveIps.length)) * 6) });
    return merged;
  });
  for (const fact of fingerprinted) if (fact.ip) candidates.set(fact.ip, fact);
  await log(scanId, `${candidates.size} host${candidates.size === 1 ? '' : 's'} identified at the network layer`);

  // Phase 2c: merge LLDP links and add EAP/switch neighbours that did not answer SNMP.
  const extraLldpFacts: { key: string; fact: LldpFact }[] = [];
  if (lldpCollections.size) {
    const allFacts = (): LldpFact[] => [...candidates.values(), ...extraLldpFacts.map((entry) => entry.fact)];
    const factKey = (fact: AssetInput & { hostname: string }) => normalizeMacKey(fact.mac) || `host:${(fact.hostname ?? '').toLowerCase()}`;
    const findKnown = (neighbor: LldpNeighbor): LldpFact | null => {
      const macKey = normalizeMacKey(neighbor.chassisId);
      if (macKey.length === 12) {
        const byMac = allFacts().find((fact) => normalizeMacKey(fact.mac) === macKey);
        if (byMac) return byMac;
      }
      const address = neighbor.managementAddresses.find((item) => /^\d+\.\d+\.\d+\.\d+$/.test(item));
      if (address && candidates.has(address)) return candidates.get(address)!;
      const host = (neighbor.systemName ?? '').trim().toLowerCase();
      return host ? allFacts().find((fact) => (fact.hostname ?? '').trim().toLowerCase() === host) ?? null : null;
    };
    const notesByKey = new Map<string, string[]>();
    const addNote = (fact: AssetInput & { hostname: string }, line: string) => {
      const key = factKey(fact);
      notesByKey.set(key, [...(notesByKey.get(key) ?? []), line]);
    };
    const addLink = (fact: AssetInput, link: NonNullable<AssetInput['lldpLinks']>[number]) => {
      fact.lldpLinks = addLldpLink(fact.lldpLinks ?? [], link);
    };
    // A device that answered LLDP with no neighbours now must clear its old links.
    for (const localIp of lldpCollections.keys()) {
      const local = candidates.get(localIp);
      if (local) local.lldpLinks = [];
    }
    for (const [localIp, collection] of lldpCollections) {
      const local = candidates.get(localIp);
      if (!local) continue;
      markLldp(local);
      const localName = local.hostname || localIp;
      for (const neighbor of collection.neighbors) {
        const portLabel = neighbor.localPort ?? (neighbor.localPortNum !== null ? `port ${neighbor.localPortNum}` : 'unknown port');
        const info = lldpNeighborInfo(neighbor);
        const macKey = normalizeMacKey(neighbor.chassisId);
        const mac = macFromKey(macKey);
        let target = findKnown(neighbor);
        if (!target) {
          const hostname = neighbor.systemName || neighbor.chassisId || `lldp-${localName}-${portLabel}`;
          const key = macKey.length === 12 ? `mac:${macKey}` : `host:${hostname.toLowerCase()}`;
          const existingExtra = extraLldpFacts.find((entry) => entry.key === key);
          if (existingExtra) target = existingExtra.fact;
          else {
            const fact: LldpFact = {
              externalId: `lldp:${macKey.length === 12 ? macKey : hostname.toLowerCase()}`,
              hostname,
              ip: neighbor.managementAddresses.find((item) => /^\d+\.\d+\.\d+\.\d+$/.test(item)) ?? null,
              mac,
              type: info.type,
              status: 'online',
              tags: ['lldp', 'lldp-neighbor'],
              sources: ['lldp'],
            };
            extraLldpFacts.push({ key, fact });
            target = fact;
          }
        }
        if ((!target.type || target.type === 'unknown') && info.type !== 'unknown') target.type = info.type;
        for (const field of ['manufacturer', 'model', 'firmware', 'os', 'osVersion'] as const) {
          if (!target[field] && info[field]) target[field] = info[field];
        }
        if (!target.mac && mac) target.mac = mac;
        if ((!target.hostname || target.hostname === target.ip) && neighbor.systemName) target.hostname = neighbor.systemName;
        markLldp(target);
        addNote(local, `LLDP ${formatLldpLink(portLabel, neighbor)}`);
        addNote(target, `LLDP: linked to ${localName} ${portLabel}${neighbor.portId ? ` · peer port ${neighbor.portId}` : ''}`);
        addLink(local, { localPort: portLabel, neighbor: lldpNeighborName(neighbor), neighborPort: neighbor.portId ?? null, capabilities: neighbor.capabilities });
        // A peer that answers LLDP will add its own real row. Keep a reverse row only for peers that do not answer.
        if (!target.ip || !lldpCollections.has(target.ip)) {
          addLink(target, { localPort: neighbor.portId ?? 'unknown port', neighbor: localName, neighborPort: portLabel, capabilities: [] });
        }
      }
    }
    for (const fact of allFacts()) {
      const lines = notesByKey.get(factKey(fact));
      if (lines?.length) fact.notes = [fact.notes?.trim(), ...lines].filter(Boolean).join('\n').slice(0, 2000);
    }
    if (extraLldpFacts.length) await log(scanId, `LLDP: added details for ${extraLldpFacts.length} neighbour${extraLldpFacts.length === 1 ? '' : 's'} that did not answer SNMP`);
  }

  // Phase 3: WMI collection for Windows candidates
  let skippedNoCreds = 0;
  const wmiCredentialByIp = new Map<string, string>();
  if (protocols.has('wmi')) {
    const winCandidates = [...candidates.values()].filter((c) => {
      const ports = new Set((c.openPorts ?? []).map((p) => p.port));
      return c.type === 'workstation' || ports.has(135) || ports.has(445) || ports.has(3389) || ports.has(5985) || /windows/i.test(c.os ?? '');
    });
    if (!wmiEntry) {
      if (winCandidates.length) {
        skippedNoCreds += winCandidates.length;
        await log(scanId, `WMI is enabled, but no WMI credential profile is selected. Skipped ${winCandidates.length} Windows host${winCandidates.length === 1 ? '' : 's'}.`, 'warn');
      }
    } else {
      const dep = wmiDependency();
      if (!dep.backend) {
        await log(scanId, `WMI collector unavailable on this server: ${dep.note}${dep.setupCommand ? ` Run: ${dep.setupCommand}` : ''}`, 'warn');
      } else {
        let wmiDone = 0;
        let wmiOk = 0;
        let scannerOk = 0;
        let directOk = 0;
        let wmiErrShown = 0;
        const wmiCfg = credWmiConfig(wmiEntry);
        touchCredential(wmiEntry.credential.id);
        await log(scanId, `Deploying a temporary local scanner service to ${winCandidates.length} Windows host${winCandidates.length === 1 ? '' : 's'} using ${wmiEntry.credential.name}`);
        const wmiResults = await runPool(winCandidates, 3, async (cand) => {
          try {
            const result = await collectWindowsWithFallback(cand.ip!, wmiCfg, {
              onScannerError: async (message) => {
                if (wmiErrShown < 3) {
                  wmiErrShown += 1;
                  await log(scanId, `Local scanner ${cand.ip} failed: ${message}. Trying direct WMI.`, 'warn');
                  const hint = wmiErrorHint(message);
                  if (hint) await log(scanId, hint, 'warn');
                }
              },
            });
            if (result.used === 'scanner') scannerOk += 1;
            else directOk += 1;
            wmiOk += 1;
            return { cand, fact: result.fact, error: null as string | null };
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (wmiErrShown < 3) {
              wmiErrShown += 1;
              await log(scanId, `WMI ${cand.ip}: ${msg}`, 'warn');
              const hint = wmiErrorHint(msg);
              if (hint) await log(scanId, hint, 'warn');
            }
            return { cand, fact: null, error: msg };
          } finally {
            wmiDone += 1;
            updateScan(scanId, { progress: 76 + Math.round((wmiDone / Math.max(1, winCandidates.length)) * 8) });
          }
        });
        for (const r of wmiResults) {
          if (r.fact) {
            wmiCredentialByIp.set(r.cand.ip!, wmiEntry.credential.id);
            candidates.set(r.cand.ip!, mergeFacts(r.cand, r.fact, 'wmi'));
          }
        }
        await log(scanId, `Windows inventory returned for ${wmiOk} of ${winCandidates.length} host${winCandidates.length === 1 ? '' : 's'} (${scannerOk} local scanner, ${directOk} direct WMI)`, wmiOk ? 'info' : 'warn');
      }
    }
  }

  // Phase 4: SSH collection for Unix-like hosts with port 22 open
  const sshCredentialByIp = new Map<string, string>();
  if (protocols.has('ssh')) {
    const sshCandidates = [...candidates.values()].filter((c) => (c.openPorts ?? []).some((p) => p.port === 22) || /ssh/i.test(c.model ?? ''));
    if (!sshEntry) {
      if (sshCandidates.length) {
        skippedNoCreds += sshCandidates.length;
        await log(scanId, `SSH is enabled, but no SSH credential profile is selected. Skipped ${sshCandidates.length} host${sshCandidates.length === 1 ? '' : 's'} with port 22 open.`, 'warn');
      }
    } else {
      const sshCfg = credSshConfig(sshEntry);
      touchCredential(sshEntry.credential.id);
      let sshDone = 0;
      let sshOk = 0;
      let sshErrShown = 0;
      await log(scanId, `Collecting OS and hardware facts over SSH from ${sshCandidates.length} host${sshCandidates.length === 1 ? '' : 's'} using ${sshEntry.credential.name}`);
      const sshResults = await runPool(sshCandidates, 6, async (cand) => {
        try {
          const fact = await sshCollect(cand.ip!, { ...sshCfg, timeoutMs: 12000 });
          if (fact) sshOk += 1;
          return { cand, fact, error: null as string | null };
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (sshErrShown < 3) { sshErrShown += 1; await log(scanId, `SSH ${cand.ip}: ${msg}`, 'warn'); }
          return { cand, fact: null, error: msg };
        } finally {
          sshDone += 1;
          updateScan(scanId, { progress: 85 + Math.round((sshDone / Math.max(1, sshCandidates.length)) * 7) });
        }
      });
      for (const r of sshResults) {
        if (r.fact) {
          sshCredentialByIp.set(r.cand.ip!, sshEntry.credential.id);
          const current = candidates.get(r.cand.ip!)!;
          const merged = mergeFacts(current, r.fact, 'ssh');
          // Prefer the resolved hostname and server/workstation distinction from the target OS itself.
          if (r.fact.hostname && r.fact.hostname !== r.cand.ip) merged.hostname = r.fact.hostname;
          if (!NETWORK_GEAR_TYPES.includes(current.type)) merged.type = r.fact.type ?? current.type;
          candidates.set(r.cand.ip!, merged);
        }
      }
      await log(scanId, sshOk ? `SSH inventory returned for ${sshOk} of ${sshCandidates.length} host${sshCandidates.length === 1 ? '' : 's'}` : 'SSH connected to no hosts with the selected profile', sshOk ? 'info' : 'warn');
    }
  }

  // Phase 5: Save assets
  updateScan(scanId, { progress: 94, phase: 'Saving inventory' });
  let discovered = 0;
  let updated = 0;
  const seenIds = new Set<string>();
  const saveQueue: { fact: AssetInput & { hostname: string }; source: DiscoverySource }[] = [
    ...[...candidates.values()].filter((fact) => !!fact.ip).map((fact) => ({ fact: fact as AssetInput & { hostname: string }, source: 'network' as DiscoverySource })),
    ...extraLldpFacts.map((entry) => ({ fact: entry.fact, source: 'lldp' as DiscoverySource })),
  ];
  for (const { fact, source } of saveQueue) {
    const { asset, created } = upsertDiscoveredAsset(fact, source, scanId, { matchHostname: kind === 'hostname', targetHostname: kind === 'hostname' ? scan.target : null });
    const sshCredentialId = fact.ip ? sshCredentialByIp.get(fact.ip) : undefined;
    if (sshCredentialId) setAssetSshCredentialId(asset.id, sshCredentialId);
    const wmiCredentialId = fact.ip ? wmiCredentialByIp.get(fact.ip) : undefined;
    if (wmiCredentialId) setAssetWmiCredentialId(asset.id, wmiCredentialId);
    if (seenIds.has(asset.id)) continue;
    seenIds.add(asset.id);
    if (created) {
      discovered += 1;
      addActivity('discovery', 'New asset discovered', `${asset.hostname} · ${asset.ip ?? 'no IP'} · ${TYPE_LABELS[asset.type]} via ${asset.sources.map((s) => s.toUpperCase()).join(', ')}`, asset.id);
    } else updated += 1;

    // Lightweight, deterministic finding checks. Deeper findings come from cloud sync and manual review.
    const openPorts = new Set(asset.openPorts.map((p) => p.port));
    if (openPorts.has(23)) {
      if (ensureOpenFinding(asset.id, {
        title: 'Telnet service exposed', severity: 'high', category: 'Configuration',
        description: `${asset.hostname} accepts Telnet on TCP/23. Credentials and session data cross the network in clear text.`,
        remediation: 'Disable the Telnet server and use SSHv2 for management.',
      })) addActivity('finding', 'Telnet exposed on ' + asset.hostname, 'Unencrypted management service found by the network collector', asset.id);
    }
    if (asset.type === 'unknown') {
      ensureOpenFinding(asset.id, {
        title: 'Unclassified device needs review', severity: 'medium', category: 'Unclassified asset',
        description: `${asset.hostname} (${asset.ip}) responded to network probes but could not be matched to an inventory protocol. It has no confirmed owner or device type.`,
        remediation: 'Identify the device with the site owner, add SNMP/SSH/WMI credentials for it, and assign an owner and location.',
      });
    }
    ensurePrinterHealthFindings(asset);
  }
  updateScan(scanId, { discovered, updated, progress: 98 });

  const warnings: string[] = [];
  if (skippedNoCreds) warnings.push(`${skippedNoCreds} host(s) skipped for missing credentials`);
  const finish = (detail: string, level: 'success' | 'warn' = 'success') => {
    const done = getScan(scanId);
    const durationMs = done?.startedAt ? Date.now() - new Date(done.startedAt).getTime() : 0;
    updateScan(scanId, { status: 'completed', progress: 100, phase: 'Completed', discovered, updated, completedAt: nowIso(), durationMs });
    appendScanLog(scanId, detail, level);
    addActivity('scan', `${scan.name} completed`, `${discovered} new · ${updated} refreshed${warnings.length ? ` · ${warnings.join(', ')}` : ''}`);
  };

  if (!candidates.size) {
    finish(`No responsive hosts on ${scan.target}. Check routing, VLAN access and firewall rules for the collector.`, 'warn');
  } else {
    finish(`Scan complete · ${discovered} new asset${discovered === 1 ? '' : 's'} · ${updated} refreshed${warnings.length ? ` · ${warnings.join(', ')}` : ''}`);
  }
}

// ── Demo lab scan ────────────────────────────────────────────

interface DemoSpec {
  hostname: string;
  type: AssetType;
  manufacturer: string;
  model: string;
  os: string;
  osVersion: string;
  criticality: 'low' | 'medium' | 'high';
  protocol: DiscoverySource;
  ports: PortInfo[];
  department: string;
  tags: string[];
  memoryGb?: number;
  memoryModules?: Asset['memoryModules'];
  printerHealth?: Asset['printerHealth'];
  pendingRestart?: Asset['pendingRestart'];
  diskGb?: number;
  cpuModel?: string;
  cpuCores?: number;
  uptimeHours?: number;
  status?: 'online' | 'warning' | 'unknown';
}

function demoSpecs(octet: number, index: number, existing?: Asset): DemoSpec[] {
  const specs: DemoSpec[] = [
    {
      hostname: `ws-ops-${octet}`, type: 'workstation', manufacturer: 'Dell', model: 'OptiPlex 7010', os: 'Windows 11 Pro', osVersion: '24H2 (26100.2605)',
      criticality: 'medium', protocol: 'wmi', department: 'Operations', tags: ['demo-lab', 'windows'], memoryGb: 32, diskGb: 1024, cpuModel: 'Intel Core i7-13700', cpuCores: 16, uptimeHours: 42,
      pendingRestart: {
        pending: true, level: 'required', reasons: ['Windows Update needs a restart'],
        requiredReasons: ['Windows Update needs a restart'], optionalReasons: [], collectedAt: nowIso(),
      },
      memoryModules: [
        { slot: 'DIMM_A1', capacityGb: 16, inUse: true }, { slot: 'DIMM_A2', capacityGb: 16, inUse: true },
        { slot: 'Slot 3', capacityGb: null, inUse: false }, { slot: 'Slot 4', capacityGb: null, inUse: false },
      ],
      ports: [{ port: 135, protocol: 'tcp', service: 'msrpc' }, { port: 139, protocol: 'tcp', service: 'netbios-ssn' }, { port: 445, protocol: 'tcp', service: 'microsoft-ds' }, { port: 3389, protocol: 'tcp', service: 'ms-wbt-server' }, { port: 5357, protocol: 'tcp', service: 'wsdapi' }],
    },
    {
      hostname: `prn-hq-lab-${octet}`, type: 'printer', manufacturer: 'HP', model: 'LaserJet Enterprise M611dn', os: 'HP FutureSmart', osVersion: '5.7', criticality: 'low',
      protocol: 'snmp', department: 'Facilities', tags: ['demo-lab', 'printer'], memoryGb: 1, uptimeHours: 310, status: 'online',
      ports: [{ port: 80, protocol: 'tcp', service: 'http', product: 'HP Embedded Web Server' }, { port: 443, protocol: 'tcp', service: 'https' }, { port: 515, protocol: 'tcp', service: 'printer' }, { port: 631, protocol: 'tcp', service: 'ipp' }, { port: 9100, protocol: 'tcp', service: 'pdl-datastream' }, { port: 161, protocol: 'udp', service: 'snmp' }],
      printerHealth: {
        state: 'error', deviceStatus: 'warning', pageCount: 48213,
        supplies: [
          { index: '1', name: 'Black Toner Cartridge', type: 'Toner cartridge', color: 'Black', supplyClass: 'consumed', level: 42, maxCapacity: 100, percent: 42, unit: 'percent', status: 'ok' },
          { index: '2', name: 'Cyan Toner Cartridge', type: 'Toner cartridge', color: 'Cyan', supplyClass: 'consumed', level: 7, maxCapacity: 100, percent: 7, unit: 'percent', status: 'low' },
          { index: '3', name: 'Magenta Toner Cartridge', type: 'Toner cartridge', color: 'Magenta', supplyClass: 'consumed', level: 28, maxCapacity: 100, percent: 28, unit: 'percent', status: 'ok' },
          { index: '4', name: 'Yellow Toner Cartridge', type: 'Toner cartridge', color: 'Yellow', supplyClass: 'consumed', level: 61, maxCapacity: 100, percent: 61, unit: 'percent', status: 'ok' },
          { index: '5', name: 'Waste Toner Container', type: 'Waste toner', color: null, supplyClass: 'receptacle', level: 65, maxCapacity: 100, percent: 65, unit: 'percent', status: 'ok' },
        ],
        alerts: [
          { index: '1', severity: 'critical', code: 8, label: 'Paper jam', description: 'Paper jam in Tray 1', ageSeconds: 120 },
          { index: '2', severity: 'warning', code: 1104, label: 'Toner almost empty — replace soon', description: 'Cyan toner cartridge is low', ageSeconds: 3600 },
          { index: '3', severity: 'critical', code: 11, label: 'Part life over — replace part', description: 'Fuser maintenance kit needs replacement', ageSeconds: 7200 },
        ],
        trays: [
          { index: '1', name: 'Tray 1', media: 'A4 plain', level: 420, maxCapacity: 550, percent: 76, status: 'ok', statusLabel: 'Ready' },
          { index: '2', name: 'Tray 2', media: 'Letter plain', level: 0, maxCapacity: 550, percent: 0, status: 'empty', statusLabel: 'Empty' },
        ],
        errorStates: ['Paper jam', 'Out of paper'],
        panelMessage: ['Paper Jam Tray 1', 'Open front cover'],
        collectedAt: nowIso(),
      },
    },
    {
      hostname: `app-lab-${octet}`, type: 'server', manufacturer: 'Dell', model: 'PowerEdge R660', os: 'Ubuntu', osVersion: '22.04.5 LTS', criticality: 'high',
      protocol: 'ssh', department: 'Platform Engineering', tags: ['demo-lab', 'linux'], memoryGb: 128, diskGb: 1920, cpuModel: 'Intel Xeon Gold 6438Y+', cpuCores: 32, uptimeHours: 168, status: 'online',
      ports: [{ port: 22, protocol: 'tcp', service: 'ssh', product: 'OpenSSH 8.9p1' }, { port: 443, protocol: 'tcp', service: 'https', product: 'nginx' }, { port: 9100, protocol: 'tcp', service: 'node-exporter' }, { port: 161, protocol: 'udp', service: 'snmp' }],
    },
    {
      hostname: `sw-lab-${octet}`, type: 'switch', manufacturer: 'Cisco', model: 'Catalyst 9300-48P', os: 'Cisco IOS XE', osVersion: '17.9.4a', criticality: 'high',
      protocol: 'snmp', department: 'IT Operations', tags: ['demo-lab', 'access-switch'], memoryGb: 8, uptimeHours: 860, status: 'online',
      ports: [{ port: 22, protocol: 'tcp', service: 'ssh', product: 'Cisco IOS SSH 2.0' }, { port: 443, protocol: 'tcp', service: 'https' }, { port: 161, protocol: 'udp', service: 'snmp' }],
    },
    {
      hostname: `iot-env-${octet}`, type: 'iot', manufacturer: 'Hanwell', model: 'EMS Environmental Monitor', os: 'Hanwell Embedded', osVersion: '3.14', criticality: 'medium',
      protocol: 'snmp', department: 'Facilities', tags: ['demo-lab', 'sensor'], uptimeHours: 1120, status: 'online',
      ports: [{ port: 80, protocol: 'tcp', service: 'http', product: 'Hanwell web UI' }, { port: 161, protocol: 'udp', service: 'snmp' }],
    },
    {
      hostname: `device-${octet}`, type: 'unknown', manufacturer: 'Unknown', model: 'Unclassified network device', os: '', osVersion: '', criticality: 'medium',
      protocol: 'network', department: 'Unassigned', tags: ['demo-lab', 'needs-review'], status: 'unknown',
      ports: [{ port: 80, protocol: 'tcp', service: 'http', product: 'lighttpd 1.4.35' }, { port: 443, protocol: 'tcp', service: 'https' }, { port: 8080, protocol: 'tcp', service: 'http', product: 'GoAhead WebServer' }],
    },
  ];
  if (existing) {
    // Single-host demo scan refreshes the known device instead of inventing a new one.
    return [{
      hostname: existing.hostname, type: existing.type, manufacturer: existing.manufacturer ?? 'Unknown', model: existing.model ?? 'Unknown device',
      os: existing.os ?? '', osVersion: existing.osVersion ?? '', criticality: existing.criticality === 'critical' ? 'high' : (existing.criticality as 'low' | 'medium' | 'high'),
      protocol: existing.sources[0] ?? 'network', department: existing.department ?? 'Unassigned', tags: ['demo-lab'], ports: existing.openPorts,
      memoryGb: existing.memoryGb ?? undefined, memoryModules: existing.memoryModules ?? undefined, printerHealth: existing.printerHealth ?? undefined, pendingRestart: existing.pendingRestart ?? undefined, diskGb: existing.diskGb ?? undefined, cpuModel: existing.cpuModel ?? undefined, cpuCores: existing.cpuCores ?? undefined,
      uptimeHours: existing.uptimeHours ?? undefined,
    }];
  }
  // Rotate which device kinds appear first based on the target's last octet so different subnets vary.
  const rotation = (index + octet) % specs.length;
  return specs.map((_, i) => specs[(i + rotation) % specs.length]);
}

async function runDemoScan(scan: Scan): Promise<void> {
  const scanId = scan.id;
  const { targets } = await resolveTargets(scan.target);
  const firstInt = ipToInt(targets[0]);
  const lastInt = ipToInt(targets[targets.length - 1]);
  const single = targets.length === 1;

  await log(scanId, 'Demo lab mode · no packets are sent to the target range. Results are synthetic.', 'warn');
  await log(scanId, `Preparing a simulated discovery of ${scan.target} (${targets.length} address${targets.length === 1 ? '' : 'es'})`);
  await sleep(420);

  let ips: string[];
  if (single) {
    ips = [targets[0]];
  } else {
    const candidates = [151, 152, 153, 154, 155, 156, 157, 158, 159, 160].map((n) => {
      const base = Math.floor(firstInt / 256) * 256 + n;
      return base;
    }).filter((v) => v >= firstInt && v <= lastInt);
    const count = Math.min(candidates.length, 4 + (firstInt % 3));
    // Prefer IPs that already exist in the workspace when scanning the same subnet, then add new ones.
    const existing = db.prepare('SELECT ip FROM assets WHERE ip IS NOT NULL').all() as { ip: string }[];
    const existingInts = existing.map((e) => ipToInt(e.ip)).filter((v) => v >= firstInt && v <= lastInt).sort((a, b) => a - b);
    const chosen = new Set<number>();
    for (const v of existingInts.slice(-Math.min(2, existingInts.length))) chosen.add(v);
    for (const v of candidates) { if (chosen.size >= count) break; chosen.add(v); }
    ips = [...chosen].slice(0, Math.max(count, 4)).sort((a, b) => a - b).map(intToIp);
  }

  const phases: [number, string, string][] = [
    [14, 'Probing live hosts', `Simulating TCP probes on common ports across ${targets.length} address${targets.length === 1 ? '' : 'es'}`],
    [36, 'Probing live hosts', `${ips.length} simulated host${ips.length === 1 ? '' : 's'} responded · fingerprinting services`],
    [58, 'Collecting device facts', scan.protocols.includes('snmp') ? 'Simulating SNMP MIB-II system group queries' : 'Simulating device fingerprinting'],
  ];
  if (scan.protocols.includes('wmi')) phases.push([76, 'Collecting device facts', 'Simulating WMI queries for Windows hardware and OS facts']);
  if (scan.protocols.includes('ssh')) phases.push([86, 'Collecting device facts', 'Simulating SSH OS and hardware inventory on Linux hosts']);
  phases.push([94, 'Saving inventory', 'Merging discovered facts into the asset inventory']);

  for (const [progress, phase, message] of phases) {
    if (!getScan(scanId)) return;
    updateScan(scanId, { progress, phase });
    await log(scanId, message);
    await sleep(430);
  }

  let discovered = 0;
  let updated = 0;
  let idx = 0;
  for (const ip of ips) {
    const existing = getAssetByIpOrExternal(ip, null);
    const octet = ip.split('.').pop() ?? '0';
    const specs = demoSpecs(Number(octet), idx, existing ?? undefined);
    const spec = single ? specs[0] : specs[idx % specs.length];
    const fact: AssetInput = {
      hostname: single && existing ? existing.hostname : spec.hostname,
      ip,
      type: single && existing ? existing.type : spec.type,
      manufacturer: spec.manufacturer || null,
      model: spec.model || null,
      os: spec.os || null,
      osVersion: spec.osVersion || null,
      criticality: spec.criticality,
      department: existing?.department ?? spec.department,
      owner: existing?.owner ?? (spec.department === 'Unassigned' ? null : `${spec.department} team`),
      status: spec.status ?? 'online',
      uptimeHours: spec.uptimeHours ?? null,
      memoryGb: spec.memoryGb ?? null,
      memoryModules: spec.memoryModules ?? [],
      printerHealth: spec.printerHealth ?? null,
      pendingRestart: spec.pendingRestart ?? null,
      diskGb: spec.diskGb ?? null,
      cpuModel: spec.cpuModel ?? null,
      cpuCores: spec.cpuCores ?? null,
      openPorts: dedupePorts(spec.ports),
      tags: Array.from(new Set([...(existing?.tags ?? []), ...spec.tags])),
      sources: Array.from(new Set([spec.protocol, ...(single && existing ? existing.sources : [])])) as DiscoverySource[],
      notes: noteForDemo(existing, spec),
    };
    const { asset, created } = upsertDiscoveredAsset(fact, spec.protocol, scanId, { isDemo: true });
    if (created) {
      discovered += 1;
      addActivity('discovery', 'Demo discovery found a device', `${asset.hostname} · ${asset.ip} · ${TYPE_LABELS[asset.type]} (simulated, no network traffic)`, asset.id);
    } else {
      updated += 1;
    }
    if (spec.type === 'unknown' && (created || asset.type === 'unknown')) {
      ensureOpenFinding(asset.id, {
        title: 'Unclassified device needs review', severity: 'medium', category: 'Unclassified asset',
        description: `${asset.hostname} (${asset.ip}) responded to network probes but does not match a managed device profile.`,
        remediation: 'Identify the device with the site owner, add SNMP/SSH/WMI credentials, and assign an owner and location.',
      });
    }
    ensurePrinterHealthFindings(asset);
    idx += 1;
    updateScan(scanId, { discovered, updated, progress: Math.min(99, 94 + idx) });
  }

  const durationMs = 420 + phases.length * 430 + ips.length * 25;
  updateScan(scanId, { status: 'completed', progress: 100, phase: 'Completed', discovered, updated, completedAt: nowIso(), durationMs });
  await log(scanId, `Demo scan complete · ${discovered} new asset${discovered === 1 ? '' : 's'} · ${updated} refreshed · synthetic results`, 'success');
  addActivity('scan', `${scan.name} completed (demo)`, `${discovered} new · ${updated} refreshed · simulated results, no packets sent`);
}

function noteForDemo(existing: { notes?: string } | null, spec: DemoSpec): string {
  if (spec.type === 'unknown') return existing?.notes ? existing.notes : 'Identified only by network fingerprint. Needs an owner and a device profile.';
  return existing?.notes ?? '';
}

// ── Public API ───────────────────────────────────────────────

export function startScan(scanId: string): void {
  const scan = getScan(scanId);
  if (!scan) return;
  if (activeJobs.has(scanId)) return;
  activeJobs.add(scanId);
  updateScan(scanId, { status: 'running', phase: 'Starting', startedAt: nowIso(), error: null });
  const runner = scan.mode === 'demo' ? runDemoScan : runLiveScan;
  runner(scan)
    .catch((err) => failScan(scanId, err))
    .finally(() => activeJobs.delete(scanId));
}

export class WindowsPowerActionError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

const POWER_REQUEST_LABELS: Record<WindowsPowerAction, string> = { logoff: 'Log out request', shutdown: 'Shut down request', restart: 'Restart request' };

/** Pick a saved WMI profile and run one power action on a Windows target. */
export async function runAssetPowerAction(
  asset: Asset,
  host: string,
  action: WindowsPowerAction,
  credentialId?: string,
): Promise<{ message: string; credentialName: string }> {
  const profiles = listCredentials().filter((c) => c.protocol === 'wmi' && !c.isDemo);
  let selected = credentialId ? profiles.find((p) => p.id === credentialId) : undefined;
  if (credentialId && !selected) throw new WindowsPowerActionError('Choose a valid WMI credential profile.');
  if (!selected) {
    const lastScan = asset.lastScanId ? getScan(asset.lastScanId) : null;
    const scanProfileId = lastScan?.credentialIds.find((id) => profiles.some((p) => p.id === id));
    if (scanProfileId) selected = profiles.find((p) => p.id === scanProfileId);
  }
  if (!selected) {
    const keys = [asset.ip, asset.hostname, host]
      .filter((value): value is string => !!value && !!value.trim())
      .map((value) => value.trim().toLowerCase());
    selected = profiles.find((p) => p.hostHint && keys.includes(p.hostHint.trim().toLowerCase()));
  }
  if (!selected && profiles.length === 1) selected = profiles[0];
  if (!selected) {
    throw new WindowsPowerActionError(profiles.length === 0
      ? 'No real WMI credential profile is saved. Add a WMI profile in Integrations first.'
      : 'More than one WMI credential profile is saved. Choose one or add a host hint that matches this asset.');
  }
  const entry = getCredentialSecret(selected.id);
  if (!entry) throw new WindowsPowerActionError('The selected WMI credential profile no longer exists.');
  if (!entry.credential.username) throw new WindowsPowerActionError('The selected WMI credential profile needs a username.');
  try {
    await runWindowsPowerAction(host, credWmiConfig(entry), action);
  } catch (err) {
    throw new WindowsPowerActionError(err instanceof Error ? err.message : String(err), 502);
  }
  touchCredential(selected.id);
  return { message: `${POWER_REQUEST_LABELS[action]} sent to ${asset.hostname}.`, credentialName: selected.name };
}

export async function runCredentialTest(id: string, hostOverride?: string): Promise<{ ok: boolean; message: string }> {
  const entry = getCredentialSecret(id);
  if (!entry) throw new Error('Credential profile not found.');
  const { credential } = entry;
  if (credential.isDemo) throw new Error('This is a sample profile. Add a real credential profile to test a connection.');
  const target = (hostOverride || credential.hostHint || '').trim();
  if (!target) throw new Error('Enter a target IPv4 address or hostname to test this profile against.');
  const resolved = await resolveTargets(target, {
    privateOnly: true,
    privateMessage: 'Credential tests are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. Hostnames must resolve to private IPv4 addresses.',
  });
  if (resolved.kind === 'cidr' || resolved.kind === 'range') {
    throw new Error('Enter a single target IPv4 address or hostname to test this profile against.');
  }
  const host = resolved.targets[0];
  try {
    let message: string;
    if (credential.protocol === 'snmp') message = await snmpTest(host, credSnmpConfig(entry));
    else if (credential.protocol === 'ssh') message = await sshTest(host, credSshConfig(entry));
    else message = await wmiTest(host, credWmiConfig(entry));
    updateCredentialTest(id, 'ok', message);
    touchCredential(id);
    return { ok: true, message };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    updateCredentialTest(id, 'failed', message);
    return { ok: false, message };
  }
}

export async function syncCloudAccount(id: string): Promise<{ discovered: number; updated: number; total: number; notes: string[] }> {
  const entry = getCloudAccountSecret(id);
  if (!entry) throw new Error('Cloud account not found.');
  const { account, config } = entry;
  if (account.isDemo) throw new Error('This is a sample cloud account. Add a real account with read-only API credentials to sync live inventory.');
  updateCloudAccount(id, { status: 'syncing', lastError: null });
  try {
    const result = await collectCloud(account.provider, config, account.regions, account.id);
    let discovered = 0;
    let updated = 0;
    const seenIds: string[] = [];
    for (const fact of result.facts) {
      const { asset, created } = upsertDiscoveredAsset({ ...fact, tags: Array.from(new Set([...(fact.tags ?? []), account.provider])) }, 'cloud', null);
      seenIds.push(asset.id);
      if (created) {
        discovered += 1;
        addActivity('discovery', 'Cloud instance discovered', `${asset.hostname} · ${asset.cloudProvider?.toUpperCase()} ${asset.cloudRegion} · ${asset.instanceType ?? 'instance'}`, asset.id);
      } else updated += 1;
    }
    // Create exposure findings reported by the cloud provider.
    const createdFindings: string[] = [];
    for (const f of result.findings) {
      const asset = getAssetByIpOrExternal(null, f.externalId);
      if (!asset) continue;
      if (ensureOpenFinding(asset.id, f)) createdFindings.push(`${f.title} (${asset.hostname})`);
    }
    // Any previously synced resource no longer returned by the provider is marked offline.
    const existingCloud = db.prepare('SELECT id, external_id FROM assets WHERE cloud_account_id = ? AND is_demo = 0').all(id) as { id: string; external_id: string | null }[];
    let gone = 0;
    let keptManual = 0;
    let pendingOffline = 0;
    const now = nowIso();
    for (const row of existingCloud) {
      if (row.external_id && !seenIds.includes(row.id)) {
        const asset = markMissingCloudAssetOffline(row.id, now);
        if (asset) {
          gone += 1;
          const manualState = getAssetManualState(row.id);
          if (manualState.manualFields.includes('status')) {
            keptManual += 1;
            if (manualState.pendingChanges.some((change) => change.field === 'status' && change.scannedValue === 'offline')) {
              pendingOffline += 1;
            }
          }
        }
      }
    }
    const count = refreshCloudAssetCount(id);
    updateCloudAccount(id, { status: 'connected', assetCount: count, lastSync: now, lastError: null });
    const notes = [...result.notes];
    if (createdFindings.length) notes.push(`${createdFindings.length} new exposure finding${createdFindings.length === 1 ? '' : 's'} created`);
    if (gone) {
      notes.push(formatMissingCloudResourceNote({ total: gone, keptManual, pendingOffline }));
    }
    addActivity('cloud', `${account.name} synced`, `${discovered} new · ${updated} refreshed · ${count} resource${count === 1 ? '' : 's'} in inventory`);
    return { discovered, updated, total: count, notes };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    updateCloudAccount(id, { status: 'error', lastError: message.slice(0, 400) });
    addActivity('cloud', `${account.name} sync failed`, message.slice(0, 180));
    throw err;
  }
}

// ── Schedule runner ──────────────────────────────────────────

let scheduleTimer: NodeJS.Timeout | null = null;
let scheduleBusy = false;

export function startScheduleRunner(): void {
  if (scheduleTimer) return;
  const tick = async () => {
    if (scheduleBusy) return;
    scheduleBusy = true;
    try {
      const schedules = listSchedules();
      const due = schedules.filter((s) => s.enabled && !s.isDemo && s.nextRun && new Date(s.nextRun).getTime() <= Date.now());
      for (const schedule of due) {
        const cadenceMs = schedule.cadence === 'hourly' ? 3600000 : schedule.cadence === 'weekly' ? 7 * 86400000 : 86400000;
        const now = Date.now();
        const scan = createScan({ name: schedule.name, target: schedule.target, profile: schedule.profile, mode: schedule.mode, protocols: schedule.protocols, credentialIds: [] });
        updateSchedule(schedule.id, { lastRun: new Date(now).toISOString(), nextRun: new Date(now + cadenceMs).toISOString() });
        // Scheduled scans reuse credentials configured for each protocol when none are pinned.
        const all = listCredentials().filter((c) => !c.isDemo);
        const ids = schedule.protocols.map((p) => all.find((c) => c.protocol === p)?.id).filter(Boolean) as string[];
        db.prepare('UPDATE scans SET credential_ids = ? WHERE id = ?').run(JSON.stringify(ids), scan.id);
        startScan(scan.id);
      }
    } catch (err) {
      console.error('[scheduler] tick failed:', err);
    } finally {
      scheduleBusy = false;
    }
  };
  scheduleTimer = setInterval(() => { void tick(); }, 30000);
  scheduleTimer.unref?.();
}

export function listConnectorRuntime(): { wmi: WmiRuntime } {
  return { wmi: wmiDependency() };
}

