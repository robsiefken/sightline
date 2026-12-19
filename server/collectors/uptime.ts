import net from 'node:net';
import tls from 'node:tls';

export interface WebsiteCheckResult {
  up: boolean;
  httpStatus: number | null;
  responseMs: number | null;
  error: string | null;
  certExpiresAt: string | null;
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

/** Read the leaf certificate expiry date from the TLS endpoint. Returns null when it cannot be read. */
export function getCertificateExpiry(url: string, timeoutMs = 5000): Promise<string | null> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return Promise.resolve(null);
  }
  if (parsed.protocol !== 'https:') return Promise.resolve(null);
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (!host) return Promise.resolve(null);
  const port = parsed.port ? Number(parsed.port) : 443;
  const servername = net.isIP(host) ? undefined : host;
  return new Promise((resolve) => {
    let settled = false;
    const socket = tls.connect({
      host,
      port,
      ...(servername ? { servername } : {}),
      rejectUnauthorized: false,
      ALPNProtocols: ['http/1.1'],
      timeout: timeoutMs,
    });
    const finish = (value: string | null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(value);
    };
    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerCertificate(false);
        const raw = cert && typeof cert === 'object' && 'valid_to' in cert ? String(cert.valid_to ?? '') : '';
        const expires = raw ? new Date(raw) : null;
        finish(expires && Number.isFinite(expires.getTime()) ? expires.toISOString() : null);
      } catch {
        finish(null);
      }
    });
    socket.once('timeout', () => finish(null));
    socket.once('error', () => finish(null));
    socket.once('close', () => finish(null));
  });
}

/** Send one read-only GET request. HTTP 200-399 counts as up. HTTPS URLs also report certificate expiry. */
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
    const finalUrl = response.url || url;
    let certExpiresAt: string | null = null;
    if (finalUrl.startsWith('https:') || url.startsWith('https:')) {
      certExpiresAt = await getCertificateExpiry(finalUrl, Math.min(timeoutMs, 5000));
    }
    const up = response.status >= 200 && response.status < 400;
    return {
      up,
      httpStatus: response.status,
      responseMs,
      error: up ? null : `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}`,
      certExpiresAt,
    };
  } catch (err) {
    const responseMs = Date.now() - started;
    if (controller.signal.aborted) {
      return { up: false, httpStatus: null, responseMs, error: `Request timed out after ${Math.round(timeoutMs / 1000)} seconds`, certExpiresAt: null };
    }
    const cause = (err as { cause?: { code?: string } })?.cause?.code;
    const raw = err instanceof Error ? err.message : String(err);
    const message = cause
      ? `Connection failed (${cause})`
      : (raw && !/^fetch failed$/i.test(raw) ? raw : 'Could not connect to the website');
    // An expired certificate makes the request fail. Read the certificate anyway so alerts can show the expiry.
    let certExpiresAt: string | null = null;
    if (!controller.signal.aborted && /^https:/i.test(url)) {
      certExpiresAt = await getCertificateExpiry(url, Math.min(timeoutMs, 5000));
    }
    return { up: false, httpStatus: null, responseMs, error: message.slice(0, 240), certExpiresAt };
  } finally {
    clearTimeout(timer);
  }
}
