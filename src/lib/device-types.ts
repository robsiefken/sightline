import { ASSET_TYPE_LABELS } from './api';

export interface DeviceTypeOption {
  key: string;
  label: string;
}

/** Combine built-in labels with the device types managed in Settings. */
export function mergeDeviceTypeLabels(types: readonly DeviceTypeOption[] | null | undefined): Record<string, string> {
  const labels: Record<string, string> = { ...ASSET_TYPE_LABELS };
  for (const type of types ?? []) labels[type.key] = type.label;
  return labels;
}

export function deviceTypeLabel(type: string, labels: Record<string, string> = ASSET_TYPE_LABELS): string {
  return labels[type] ?? type.replace(/[_-]+/g, ' ').replace(/\b\w/g, (char) => char.toUpperCase());
}
