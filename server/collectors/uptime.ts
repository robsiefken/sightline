export interface WebsiteCheckResult {
  up: boolean;
  httpStatus: number | null;
  responseMs: number | null;
  error: string | null;
}

/** Validate and normalize a website URL. Missing schemes default to https://. */
export function normalizeWebsiteUrl(input: string): string {
  const raw = String(input ?? '').trim();
  if (!raw) throw new Error('Enter a website URL.');
  if (raw.length > 2048) throw new Error('The website URL must be 2048 characters or less.');
  const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : `https://${raw}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('Enter a valid website URL, for example https://example.com.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// website URLs can be monitored.');
  }
  if (!parsed.hostname) throw new Error('Enter a valid website URL, for example https://example.com.');
  if (parsed.username || parsed.password) throw new Error('Remove the username and password from the website URL.');
  parsed.hash = '';
  return parsed.toString();
}

/** Send one read-only GET request. HTTP 200-399 counts as up. */
export async function checkWebsiteUrl(url: string, timeoutMs = 10000): Promise<WebsiteCheckResult> {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'Sightline-Uptime/1.0', Accept: '*/*' },
    });
    const responseMs = Date.now() - started;
    try { await response.body?.cancel(); } catch { /* response body already closed */ }
    const up = response.status >= 200 && response.status < 400;
    return {
      up,
      httpStatus: response.status,
      responseMs,
      error: up ? null : `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}`,
    };
  } catch (err) {
    const responseMs = Date.now() - started;
    if (controller.signal.aborted) {
      return { up: false, httpStatus: null, responseMs, error: `Request timed out after ${Math.round(timeoutMs / 1000)} seconds` };
    }
    const cause = (err as { cause?: { code?: string } })?.cause?.code;
    const raw = err instanceof Error ? err.message : String(err);
    const message = cause
      ? `Connection failed (${cause})`
      : (raw && !/^fetch failed$/i.test(raw) ? raw : 'Could not connect to the website');
    return { up: false, httpStatus: null, responseMs, error: message.slice(0, 240) };
  } finally {
    clearTimeout(timer);
  }
}
