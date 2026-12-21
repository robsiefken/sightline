import type { DeviceImage } from '../shared/types';

const DEFAULT_OPENVERSE_URL = 'https://api.openverse.org/v1/images/';
const DEFAULT_BRAVE_URL = 'https://api.search.brave.com/res/v1/images/search';
const DEFAULT_COMMONS_URL = 'https://commons.wikimedia.org/w/api.php';
const SEARCH_TIMEOUT_MS = 8000;
const DEFAULT_FAILURE_TTL_MS = 10 * 60_000;

const MANUFACTURER_ALIAS_GROUPS: string[][] = [
  ['hp', 'hpe', 'hewlett', 'packard'],
];

function envValue(name: string): string {
  return (process.env[name] ?? '').trim();
}

interface DeviceImageFailure {
  key: string;
  expiresAt: number;
}

const deviceImageFailures = new Map<string, DeviceImageFailure>();

function failureTtlMs(): number {
  const parsed = Number(envValue('SIGHTLINE_DEVICE_IMAGE_FAILURE_TTL_MS'));
  if (Number.isFinite(parsed) && parsed > 0) return Math.min(60 * 60_000, Math.max(1_000, Math.round(parsed)));
  return DEFAULT_FAILURE_TTL_MS;
}

/** True when a recent lookup for this asset and search key failed. */
export function hasRecentDeviceImageFailure(assetId: string, key: string, now = Date.now()): boolean {
  const entry = deviceImageFailures.get(assetId);
  if (!entry) return false;
  if (entry.key !== key || entry.expiresAt <= now) {
    deviceImageFailures.delete(assetId);
    return false;
  }
  return true;
}

export function rememberDeviceImageFailure(assetId: string, key: string, now = Date.now()): void {
  if (deviceImageFailures.size > 2000) {
    for (const [id, entry] of deviceImageFailures) {
      if (entry.expiresAt <= now) deviceImageFailures.delete(id);
    }
  }
  deviceImageFailures.set(assetId, { key, expiresAt: now + failureTtlMs() });
}

export function forgetDeviceImageFailure(assetId: string): void {
  deviceImageFailures.delete(assetId);
}

export function clearDeviceImageFailureCache(): void {
  deviceImageFailures.clear();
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

function tokenSet(value: string): Set<string> {
  return new Set(value.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
}

function manufacturerTokens(value: string): string[] {
  const base = tokens(value);
  const expanded = new Set(base);
  for (const group of MANUFACTURER_ALIAS_GROUPS) {
    if (base.some((token) => group.includes(token))) {
      for (const token of group) expanded.add(token);
    }
  }
  return [...expanded];
}

/** Pick an image result that names the exact model tokens and the manufacturer. Unrelated photos are rejected. */
export function selectDeviceImage(results: unknown[], manufacturer: string, model: string): DeviceImage | null {
  const modelTokens = tokens(model);
  if (!modelTokens.length) return null;
  const makerTokens = manufacturerTokens(manufacturer);
  const candidates: { score: number; order: number; image: DeviceImage }[] = [];

  results.forEach((raw, order) => {
    if (!raw || typeof raw !== 'object') return;
    const row = raw as Record<string, unknown>;
    const url = typeof row.url === 'string' ? row.url.trim() : '';
    if (!/^https?:\/\//i.test(url) || /\.svg(?:\?|$)/i.test(url)) return;
    const title = typeof row.title === 'string' ? row.title.trim() : '';
    const sourceUrl = typeof row.foreign_landing_url === 'string' && /^https?:\/\//i.test(row.foreign_landing_url)
      ? row.foreign_landing_url
      : null;
    const author = typeof row.creator === 'string' && row.creator.trim() ? row.creator.trim() : null;
    const haystackTokens = tokenSet(`${title} ${url} ${sourceUrl ?? ''} ${author ?? ''}`);
    if (!modelTokens.every((token) => haystackTokens.has(token))) return;
    if (makerTokens.length > 0 && !makerTokens.some((token) => haystackTokens.has(token))) return;

    const width = typeof row.width === 'number' && row.width > 0 ? row.width : null;
    const height = typeof row.height === 'number' && row.height > 0 ? row.height : null;
    let score = modelTokens.length * 2;
    if (width !== null && height !== null && width >= 300 && height >= 200) score += 1;
    if (sourceUrl && makerTokens.some((token) => tokenSet(sourceUrl).has(token))) score += 1;

    const license = typeof row.license === 'string' && row.license.trim() ? row.license.trim() : null;
    const licenseVersion = typeof row.license_version === 'string' && row.license_version.trim() ? row.license_version.trim() : null;
    candidates.push({
      score,
      order,
      image: {
        url,
        title: title || `${manufacturer} ${model}`.trim(),
        sourceUrl,
        author,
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

function normalizeBraveResults(data: unknown): Record<string, unknown>[] {
  const results = Array.isArray((data as any)?.results) ? (data as any).results : [];
  return results.map((entry: any) => {
    const properties = entry?.properties ?? {};
    const thumbnail = entry?.thumbnail ?? {};
    const sourceUrl = typeof entry?.url === 'string' && /^https?:\/\//i.test(entry.url)
      ? entry.url
      : typeof entry?.meta_url?.url === 'string' && /^https?:\/\//i.test(entry.meta_url.url)
        ? entry.meta_url.url
        : null;
    const domain = typeof entry?.meta_url?.hostname === 'string' && entry.meta_url.hostname
      ? entry.meta_url.hostname
      : typeof entry?.source === 'string' && entry.source
        ? entry.source
        : null;
    return {
      title: typeof entry?.title === 'string' ? entry.title : '',
      url: typeof properties.url === 'string' && properties.url ? properties.url : thumbnail.src,
      foreign_landing_url: sourceUrl,
      creator: domain,
      license: null,
      license_version: null,
      width: properties.width ?? thumbnail.width ?? null,
      height: properties.height ?? thumbnail.height ?? null,
    };
  });
}

function stripHtml(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const text = value.replace(/<[^>]*>/g, ' ').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/\s+/g, ' ').trim();
  return text || null;
}

function normalizeCommonsResults(data: unknown): Record<string, unknown>[] {
  const pages = (data as any)?.query?.pages;
  if (!pages || typeof pages !== 'object') return [];
  return Object.values(pages as Record<string, any>).map((page) => {
    const info = Array.isArray(page?.imageinfo) ? page.imageinfo[0] : null;
    const meta = info?.extmetadata ?? {};
    const title = String(page?.title ?? '').replace(/^File:/i, '').trim();
    return {
      title,
      url: typeof info?.url === 'string' ? info.url : '',
      foreign_landing_url: typeof info?.descriptionurl === 'string' ? info.descriptionurl : null,
      creator: stripHtml(meta?.Artist?.value),
      license: stripHtml(meta?.LicenseShortName?.value),
      license_version: null,
      width: info?.width ?? null,
      height: info?.height ?? null,
    };
  });
}

async function fetchJson(fetchImpl: typeof fetch, url: URL, headers: Record<string, string>): Promise<unknown | null> {
  let response: Response;
  try {
    response = await fetchImpl(url, {
      headers: { Accept: 'application/json', 'User-Agent': 'SightlineInventory/1.0 (device image lookup)', ...headers },
      signal: AbortSignal.timeout(SEARCH_TIMEOUT_MS),
    });
  } catch {
    return null;
  }
  if (!response.ok) return null;
  try {
    return await response.json();
  } catch {
    return null;
  }
}

async function searchOpenverse(key: string, manufacturer: string, model: string, fetchImpl: typeof fetch): Promise<DeviceImage | null> {
  let url: URL;
  try {
    url = new URL(envValue('SIGHTLINE_DEVICE_IMAGE_SEARCH_URL') || DEFAULT_OPENVERSE_URL);
  } catch {
    return null;
  }
  url.searchParams.set('q', key);
  url.searchParams.set('page_size', '20');
  const data = await fetchJson(fetchImpl, url, {});
  if (!data) return null;
  const results = Array.isArray((data as any)?.results) ? (data as any).results : [];
  return selectDeviceImage(results, manufacturer, model);
}

async function searchBrave(apiKey: string, key: string, manufacturer: string, model: string, fetchImpl: typeof fetch): Promise<DeviceImage | null> {
  let url: URL;
  try {
    url = new URL(envValue('SIGHTLINE_BRAVE_IMAGE_SEARCH_URL') || DEFAULT_BRAVE_URL);
  } catch {
    return null;
  }
  url.searchParams.set('q', key);
  url.searchParams.set('count', '20');
  url.searchParams.set('safesearch', 'strict');
  url.searchParams.set('search_lang', 'en');
  const data = await fetchJson(fetchImpl, url, { 'X-Subscription-Token': apiKey });
  if (!data) return null;
  return selectDeviceImage(normalizeBraveResults(data), manufacturer, model);
}

async function searchWikimediaCommons(key: string, manufacturer: string, model: string, fetchImpl: typeof fetch): Promise<DeviceImage | null> {
  let url: URL;
  try {
    url = new URL(envValue('SIGHTLINE_COMMONS_IMAGE_SEARCH_URL') || DEFAULT_COMMONS_URL);
  } catch {
    return null;
  }
  url.searchParams.set('action', 'query');
  url.searchParams.set('format', 'json');
  url.searchParams.set('generator', 'search');
  url.searchParams.set('gsrsearch', key);
  url.searchParams.set('gsrnamespace', '6');
  url.searchParams.set('gsrlimit', '20');
  url.searchParams.set('prop', 'imageinfo');
  url.searchParams.set('iiprop', 'url|size|extmetadata');
  const data = await fetchJson(fetchImpl, url, {});
  if (!data) return null;
  return selectDeviceImage(normalizeCommonsResults(data), manufacturer, model);
}

export async function findDeviceImage(
  manufacturer: string | null | undefined,
  model: string | null | undefined,
  fetchImpl: typeof fetch = fetch,
): Promise<DeviceImage | null> {
  const key = deviceImageKey(manufacturer, model);
  if (!key) return null;
  const maker = manufacturer ?? '';
  const modelName = model ?? '';
  const braveKey = envValue('SIGHTLINE_BRAVE_SEARCH_API_KEY');
  if (braveKey) {
    const image = await searchBrave(braveKey, key, maker, modelName, fetchImpl);
    if (image) return image;
  }
  const openverse = await searchOpenverse(key, maker, modelName, fetchImpl);
  if (openverse) return openverse;
  return searchWikimediaCommons(key, maker, modelName, fetchImpl);
}
