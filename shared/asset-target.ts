import type { Asset } from './types';

const COMPUTER_TYPES = new Set<Asset['type']>(['workstation', 'laptop', 'server']);

/** Ordered connection targets for an asset. Computers try their hostname first, then their saved IP. */
export function assetConnectionTargets(asset: Pick<Asset, 'type' | 'hostname' | 'ip'>): string[] {
  const hostname = asset.hostname?.trim();
  const ip = asset.ip?.trim();
  if (!COMPUTER_TYPES.has(asset.type)) return ip ? [ip] : [];
  if (hostname && ip && hostname !== ip) return [hostname, ip];
  const target = hostname || ip;
  return target ? [target] : [];
}

/** Pick the primary connection target for an asset. */
export function assetConnectionTarget(asset: Pick<Asset, 'type' | 'hostname' | 'ip'>): string | undefined {
  return assetConnectionTargets(asset)[0];
}
