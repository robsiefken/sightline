import type { Asset } from '../../shared/types';

const COMPUTER_TYPES = new Set<Asset['type']>(['workstation', 'laptop', 'server']);

/** Pick the scan target for an asset rescan. Computers use their hostname so DHCP IP changes do not break scans. */
export function rescanTargetForAsset(asset: Pick<Asset, 'type' | 'hostname' | 'ip'>): string | undefined {
  const hostname = asset.hostname?.trim();
  const ip = asset.ip?.trim();
  if (COMPUTER_TYPES.has(asset.type)) return hostname || ip || undefined;
  return ip || undefined;
}
