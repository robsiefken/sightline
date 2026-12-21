import type { Asset } from '../shared/types';
import { assetConnectionTarget } from '../shared/asset-target';
import {
  getAsset,
  getAssetWmiCredentialId,
  getCredential,
  getCredentialSecret,
  getScan,
  setAssetWmiCredentialId,
  touchCredential,
} from './db';
import { runWindowsCommand, type WindowsCommandResult, type WindowsCommandShell } from './collectors/windows-command';

export class WindowsCommandError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

function findDiscoveryCredentialId(asset: Asset): string | null {
  if (asset.isDemo || !assetConnectionTarget(asset) || !asset.sources.includes('wmi')) return null;
  const stored = getAssetWmiCredentialId(asset.id);
  if (stored) {
    const credential = getCredential(stored);
    return credential?.protocol === 'wmi' && !credential.isDemo ? stored : null;
  }
  // Older assets have no saved link. Recover the WMI profile from the scan that last updated them.
  if (!asset.lastScanId) return null;
  const scan = getScan(asset.lastScanId);
  if (!scan?.protocols.includes('wmi')) return null;
  for (const credentialId of scan.credentialIds) {
    const credential = getCredential(credentialId);
    if (credential?.protocol === 'wmi' && !credential.isDemo) {
      setAssetWmiCredentialId(asset.id, credentialId);
      return credentialId;
    }
  }
  return null;
}

export function isWindowsCommandAvailable(assetId: string): boolean {
  const asset = getAsset(assetId);
  return asset ? findDiscoveryCredentialId(asset) !== null : false;
}

/** Run one command locally on the asset through the temporary agent and its WMI discovery account. */
export async function runAssetWindowsCommand(
  asset: Asset,
  host: string,
  shell: WindowsCommandShell,
  command: string,
): Promise<WindowsCommandResult & { credentialName: string; host: string }> {
  const credentialId = findDiscoveryCredentialId(asset);
  if (!credentialId) {
    throw new WindowsCommandError('This asset has no saved WMI discovery credential. Run a live WMI scan for this computer with the credential.', 400);
  }
  const entry = getCredentialSecret(credentialId);
  if (!entry || entry.credential.protocol !== 'wmi' || entry.credential.isDemo) {
    throw new WindowsCommandError('The WMI credential used during discovery is no longer available.', 400);
  }
  if (!entry.credential.username) {
    throw new WindowsCommandError('The WMI credential used during discovery needs a username.', 400);
  }
  const meta = entry.credential.fields ?? {};
  const cfg = {
    username: entry.credential.username,
    password: entry.config.password ?? '',
    domain: meta.domain || undefined,
  };
  try {
    const result = await runWindowsCommand(host, cfg, shell, command);
    touchCredential(credentialId);
    return { ...result, credentialName: entry.credential.name, host };
  } catch (err) {
    throw new WindowsCommandError(err instanceof Error ? err.message : String(err), 502);
  }
}
