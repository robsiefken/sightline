import type { DeviceImage } from '../shared/types';

const DEFAULT_SEARCH_URL = 'https://api.openverse.org/v1/images/';
const SEARCH_TIMEOUT_MS = 8000;

function searchBaseUrl(): string {
  const configured = (process.env.SIGHTLINE_DEVICE_IMAGE_SEARCH_URL ?? '').trim();
  return configured || DEFAULT_SEARCH_URL;
}

/** Build the search query for an asset. Returns null unless both manufacturer and model are present. */
export function deviceImageKey(manufacturer?: string | null, model?: string | null): string | null {
  const maker = (manufacturer ?? '').trim();
  const name = (model ?? '').trim();
  if (!maker || !name) return null;
  return `${maker} ${name}`.replace(/\s+/g, ' ').toLowerCase();
}

function tokens(value: string): string[] {
  return value.toLowerCase().split(/[^a-z0-9]+/).filter((token) => token.length >= 2);
}

/** Pick the first image result whose title or file name mentions every token of the model number. */
export function selectDeviceImage(results: unknown[], manufacturer: string, model: string): DeviceImage | null {
  const modelTokens = tokens(model);
  const makerTokens = tokens(manufacturer);
  const candidates: { score: number; order: number; image: DeviceImage }[] = [];

  results.forEach((raw, order) => {
    if (!raw || typeof raw !== 'object') return;
    const row = raw as Record<string, unknown>;
    const url = typeof row.url === 'string' ? row.url.trim() : '';
    if (!/^https?:\/\//i.test(url) || /\.svg(?:\?|$)/i.test(url)) return;
    const title = typeof row.title === 'string' ? row.title.trim() : '';
    const haystack = `${title} ${url}`.toLowerCase();
    if (modelTokens.length > 0 && !modelTokens.every((token) => haystack.includes(token))) return;

    const width = typeof row.width === 'number' && row.width > 0 ? row.width : null;
    const height = typeof row.height === 'number' && row.height > 0 ? row.height : null;
    let score = modelTokens.length * 2;
    if (makerTokens.some((token) => haystack.includes(token))) score += 3;
    if (width !== null && height !== null && width >= 300 && height >= 200) score += 1;

    const license = typeof row.license === 'string' && row.license.trim() ? row.license.trim() : null;
    const licenseVersion = typeof row.license_version === 'string' && row.license_version.trim() ? row.license_version.trim() : null;
    candidates.push({
      score,
      order,
      image: {
        url,
        title: title || `${manufacturer} ${model}`.trim(),
        sourceUrl: typeof row.foreign_landing_url === 'string' && /^https?:\/\//i.test(row.foreign_landing_url) ? row.foreign_landing_url : null,
        author: typeof row.creator === 'string' && row.creator.trim() ? row.creator.trim() : null,
        license,
        licenseVersion,
        width,
        height,
      },
    });
  });

  candidates.sort((a, b) => b.score - a.score || a.order - b.order);
  return candidates[0]?.image ?? null;
}

export async function findDeviceImage(
  manufacturer: string | null | undefined,
  model: string | null | undefined,
  fetchImpl: typeof fetch = fetch,
): Promise<DeviceImage | null> {
  const key = deviceImageKey(manufacturer, model);
  if (!key) return null;
  let url: URL;
  try {
    url = new URL(searchBaseUrl());
  } catch {
    return null;
  }
  url.searchParams.set('q', key);
  url.searchParams.set('page_size', '20');

  let response: Response;
  try {
    response = await fetchImpl(url, {
      headers: { Accept: 'application/json', 'User-Agent': 'SightlineInventory/1.0 (device image lookup)' },
      signal: AbortSignal.timeout(SEARCH_TIMEOUT_MS),
    });
  } catch {
    return null;
  }
  if (!response.ok) return null;
  let data: any;
  try {
    data = await response.json();
  } catch {
    return null;
  }
  const results = Array.isArray(data?.results) ? data.results : [];
  return selectDeviceImage(results, manufacturer ?? '', model ?? '');
}
