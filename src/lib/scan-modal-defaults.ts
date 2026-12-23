import type { Credential, Scan } from '../../shared/types';

export type ScanProtocol = 'snmp' | 'lldp' | 'wmi' | 'ssh';
const SCAN_PROTOCOL_ORDER: ScanProtocol[] = ['snmp', 'lldp', 'wmi', 'ssh'];
export const DEFAULT_SCAN_PROFILE = 'windows-wmi';
export const DEFAULT_SCAN_PROTOCOLS: ScanProtocol[] = ['wmi'];

/** Keep only collector protocols that the scan modal can select. */
export function normalizeCollectorProtocols(protocols: readonly string[] | null | undefined): ScanProtocol[] {
  if (!protocols?.length) return [];
  return SCAN_PROTOCOL_ORDER.filter((protocol) => protocols.includes(protocol));
}

/** Scan modal defaults for a rescan: reuse the profile, protocols and credential profiles from the last scan. */
export function rescanScanDefaults(lastScan: Pick<Scan, 'profile' | 'protocols' | 'credentialIds'> | null | undefined): { profile?: string; protocols?: ScanProtocol[]; credentialIds?: string[] } {
  if (!lastScan) return {};
  const protocols = normalizeCollectorProtocols(lastScan.protocols);
  return {
    profile: lastScan.profile,
    ...(protocols.length ? { protocols } : {}),
    credentialIds: lastScan.credentialIds ?? [],
  };
}

/** Keep the stored profile for a rescan, even when the last scan used custom protocols. */
export function initialScanProfile(prefillProfile: string | undefined, availableProfiles: readonly string[]): string {
  return prefillProfile && availableProfiles.includes(prefillProfile) ? prefillProfile : DEFAULT_SCAN_PROFILE;
}

/** Add or remove one collector protocol and keep the SNMP, WMI, SSH order for credential fields. */
export function toggleCollectorProtocol(protocols: readonly string[], key: ScanProtocol): ScanProtocol[] {
  const next = protocols.includes(key) ? protocols.filter((protocol) => protocol !== key) : [...protocols, key];
  return normalizeCollectorProtocols(next);
}

/** Apply rescan credential defaults without replacing a choice the user already made. */
export function mergeCredentialSelection(
  credentials: Pick<Credential, 'id' | 'protocol'>[],
  protocols: ScanProtocol[],
  credentialIds: string[] | undefined,
  current: Partial<Record<ScanProtocol, string>>,
): Partial<Record<ScanProtocol, string>> {
  return { ...prefillCredentialSelection(credentials, protocols, credentialIds), ...current };
}

/** Keep the selected profile while protocols match its defaults; otherwise mark the scan as custom. */
export function profileAfterProtocolToggle(currentProfile: string, profileProtocols: readonly string[], nextProtocols: readonly string[]): string {
  if (currentProfile === 'custom') return 'custom';
  return normalizeCollectorProtocols(nextProtocols).join(',') === normalizeCollectorProtocols(profileProtocols).join(',')
    ? currentProfile
    : 'custom';
}

/** Select the saved credential for each protocol, ignoring deleted or mismatched profiles. */
export function prefillCredentialSelection(
  credentials: Pick<Credential, 'id' | 'protocol'>[],
  protocols: ScanProtocol[],
  credentialIds: string[] | undefined,
): Partial<Record<ScanProtocol, string>> {
  const selection: Partial<Record<ScanProtocol, string>> = {};
  if (!credentialIds?.length) return selection;
  for (const protocol of protocols) {
    const match = credentials.find((credential) => credential.protocol === protocol && credentialIds.includes(credential.id));
    if (match) selection[protocol] = match.id;
  }
  return selection;
}

function timeValue(value: string | null | undefined): number {
  if (!value) return 0;
  const time = Date.parse(value);
  return Number.isNaN(time) ? 0 : time;
}

/** Pick the WMI credential from the newest scan that used one, then the most recently used WMI credential. */
export function lastUsedWmiCredentialId(credentials: Credential[], scans: Scan[]): string | null {
  const wmiIds = new Set(credentials.filter((credential) => credential.protocol === 'wmi').map((credential) => credential.id));
  if (!wmiIds.size) return null;
  const orderedScans = scans
    .filter((scan) => scan.protocols.includes('wmi'))
    .slice()
    .sort((a, b) => timeValue(b.createdAt) - timeValue(a.createdAt));
  for (const scan of orderedScans) {
    const id = scan.credentialIds.find((value) => wmiIds.has(value));
    if (id) return id;
  }
  const recentlyUsed = credentials
    .filter((credential) => credential.protocol === 'wmi' && credential.lastUsedAt)
    .sort((a, b) => timeValue(b.lastUsedAt) - timeValue(a.lastUsedAt))[0];
  return recentlyUsed?.id ?? null;
}
