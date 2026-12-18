import dns from 'node:dns/promises';
import net from 'node:net';
import { isValidHostTarget } from '../shared/network';

export interface DnsToolResult {
  ok: boolean;
  host: string;
  addresses: { address: string; family: number }[];
  reverse: string[];
  durationMs: number;
  error?: string;
}

export interface PortToolResult {
  ok: boolean;
  host: string;
  port: number;
  open: boolean;
  durationMs: number;
  error?: string;
}

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), ms);
    }),
  ]).finally(() => { if (timer) clearTimeout(timer); });
}

export async function lookupTool(hostInput: string): Promise<DnsToolResult> {
  const host = hostInput.trim().replace(/\.$/, '');
  if (!isValidHostTarget(host)) throw new Error('Enter a valid host name or IPv4 address.');
  const started = Date.now();
  const ipFamily = net.isIP(host);
  try {
    if (ipFamily) {
      let reverse: string[] = [];
      try {
        reverse = await withTimeout(dns.reverse(host), 3000, 'Reverse DNS lookup timed out.');
      } catch { /* reverse records are optional */ }
      return {
        ok: true,
        host,
        addresses: [{ address: host, family: ipFamily }],
        reverse,
        durationMs: Date.now() - started,
      };
    }
    const addresses = await withTimeout(
      dns.lookup(host, { all: true, verbatim: true }),
      4000,
      'DNS lookup timed out.',
    );
    return {
      ok: true,
      host,
      addresses: addresses.map((item) => ({ address: item.address, family: item.family })),
      reverse: [],
      durationMs: Date.now() - started,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      host,
      addresses: [],
      reverse: [],
      durationMs: Date.now() - started,
      error: message === 'DNS lookup timed out.' ? message : `Could not resolve ${host}. ${message}`,
    };
  }
}

export function checkPortTool(hostInput: string, port: number, timeoutMs = 3000): Promise<PortToolResult> {
  const host = hostInput.trim().replace(/^\[|\]$/g, '');
  if (!isValidHostTarget(host)) throw new Error('Enter a valid host name or IPv4 address.');
  return new Promise((resolve) => {
    const started = Date.now();
    let settled = false;
    const finish = (result: Omit<PortToolResult, 'host' | 'port' | 'durationMs'>) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ...result, host, port, durationMs: Date.now() - started });
    };
    const socket = net.connect({ host, port });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish({ ok: true, open: true }));
    socket.once('timeout', () => finish({ ok: false, open: false, error: `Connection timed out after ${Math.round(timeoutMs / 1000)} seconds.` }));
    socket.once('error', (err: NodeJS.ErrnoException) => {
      const code = err.code ?? '';
      const reason = code === 'ECONNREFUSED'
        ? 'Connection refused. The port is closed or no service listens on it.'
        : code === 'ENOTFOUND'
          ? `Host ${host} was not found.`
          : code === 'EHOSTUNREACH' || code === 'ENETUNREACH'
            ? 'The host is not reachable from the Sightline server.'
            : (err.message || 'Connection failed.');
      finish({ ok: false, open: false, error: reason });
    });
  });
}
