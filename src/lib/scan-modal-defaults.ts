import type { Credential, Scan } from '../../shared/types';

export type ScanProtocol = 'snmp' | 'wmi' | 'ssh';

export const DEFAULT_SCAN_PROFILE = 'windows-wmi';
export const DEFAULT_SCAN_PROTOCOLS: ScanProtocol[] = ['wmi'];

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
