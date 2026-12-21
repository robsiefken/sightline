import type { AssetStatus, AssetType, Criticality } from '../../shared/types';

export type ManualAssetForm = {
  hostname: string; type: AssetType; status: AssetStatus; criticality: Criticality;
  manufacturer: string; model: string; serial: string; os: string; osVersion: string;
  siteId: string; location: string; owner: string; department: string;
  ip: string; mac: string; cpuModel: string; cpuCores: string; memoryGb: string; diskGb: string;
  tags: string; notes: string;
};

export const EMPTY_MANUAL_ASSET: ManualAssetForm = {
  hostname: '', type: 'unknown', status: 'unknown', criticality: 'medium',
  manufacturer: '', model: '', serial: '', os: '', osVersion: '',
  siteId: '', location: '', owner: '', department: '',
  ip: '', mac: '', cpuModel: '', cpuCores: '', memoryGb: '', diskGb: '',
  tags: '', notes: '',
};

/** Convert the Add asset manually form into the POST /api/assets request body. */
export function buildManualAssetPayload(form: ManualAssetForm): Record<string, unknown> {
  const hostname = form.hostname.trim();
  if (!hostname) throw new Error('Hostname is required.');
  const payload: Record<string, unknown> = {
    hostname,
    type: form.type,
    status: form.status,
    criticality: form.criticality,
    siteId: form.siteId || null,
  };
  for (const key of ['manufacturer', 'model', 'serial', 'os', 'osVersion', 'location', 'owner', 'department', 'ip', 'mac', 'cpuModel'] as const) {
    const value = form[key].trim();
    if (value) payload[key] = value;
  }
  const numbers: { key: 'cpuCores' | 'memoryGb' | 'diskGb'; label: string; integer?: boolean }[] = [
    { key: 'cpuCores', label: 'CPU threads', integer: true },
    { key: 'memoryGb', label: 'Memory (GB)' },
    { key: 'diskGb', label: 'Storage (GB)' },
  ];
  for (const field of numbers) {
    const raw = form[field.key].trim();
    if (!raw) continue;
    const value = Number(raw);
    if (!Number.isFinite(value) || value < 0 || (field.integer && !Number.isInteger(value))) {
      throw new Error(`${field.label} must be ${field.integer ? 'a whole number' : 'a number'} of 0 or more.`);
    }
    payload[field.key] = value;
  }
  const tags = Array.from(new Set(form.tags.split(',').map((tag) => tag.trim().toLowerCase()).filter(Boolean)));
  if (tags.length) payload.tags = tags;
  if (form.notes.trim()) payload.notes = form.notes;
  return payload;
}
