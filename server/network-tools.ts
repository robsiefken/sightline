import { execFile } from 'node:child_process';
import dns from 'node:dns/promises';
import net from 'node:net';
import path from 'node:path';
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

export interface PingToolResult {
  ok: boolean;
  host: string;
  sent: number;
  received: number;
  lossPercent: number;
  minMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  durationMs: number;
  raw: string;
  error?: string;
}

export interface TraceHop {
  hop: number;
  host: string | null;
  timesMs: (number | null)[];
}

export interface TracerouteToolResult {
  ok: boolean;
  host: string;
  hops: TraceHop[];
  reached: boolean;
  durationMs: number;
  raw: string;
  error?: string;
}

interface CommandResult {
  stdout: string;
  stderr: string;
  error?: NodeJS.ErrnoException & { killed?: boolean; signal?: NodeJS.Signals | null };
  timedOut: boolean;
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

function normalizeHost(hostInput: string): string {
  const host = hostInput.trim().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!isValidHostTarget(host)) throw new Error('Enter a valid host name or IPv4 address.');
  return host;
}

function runCommand(file: string, args: string[], timeoutMs: number): Promise<CommandResult> {
  return new Promise((resolve) => {
    execFile(file, args, {
      timeout: timeoutMs,
      windowsHide: true,
      maxBuffer: 256 * 1024,
      encoding: 'utf8',
    }, (error, stdout, stderr) => {
      const err = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: NodeJS.Signals | null }) | null;
      resolve({
        stdout: stdout ?? '',
        stderr: stderr ?? '',
        error: err ?? undefined,
        timedOut: Boolean(err && (err.killed || err.signal === 'SIGTERM')),
      });
    });
  });
}

function windowsSystemExe(name: string): string {
  const root = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows';
  return path.join(root, 'System32', `${name}.exe`);
}

function combineOutput(stdout: string, stderr: string): string {
  const text = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n').trim();
  return text.length > 8000 ? `${text.slice(0, 8000)}\n…` : text;
}

function firstLine(...chunks: string[]): string {
  for (const chunk of chunks) {
    const line = chunk.split(/\r?\n/).map((item) => item.trim()).find(Boolean);
    if (line) return line;
  }
  return '';
}

function toNumber(value: string | undefined): number | null {
  if (value === undefined) return null;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

export function parsePingOutput(output: string): Pick<PingToolResult, 'sent' | 'received' | 'lossPercent' | 'minMs' | 'avgMs' | 'maxMs'> {
  const text = output.replace(/\r/g, '');
  const sentMatch = /Sent\s*=\s*(\d+)/i.exec(text) ?? /(\d+)\s+packets transmitted/i.exec(text);
  const receivedMatch = /Received\s*=\s*(\d+)/i.exec(text) ?? /(\d+)\s+(?:packets\s+)?received/i.exec(text);
  const lossMatch = /\(([\d.]+)%\s+loss\)/i.exec(text) ?? /([\d.]+)%\s+packet loss/i.exec(text);
  const winRtt = /Minimum\s*=\s*(\d+)\s*ms,\s*Maximum\s*=\s*(\d+)\s*ms,\s*Average\s*=\s*(\d+)\s*ms/i.exec(text);
  const unixRtt = /(?:rtt|round-trip)\s+min\/avg\/max(?:\/mdev|\/stddev)?\s*=\s*([\d.]+)\/([\d.]+)\/([\d.]+)/i.exec(text);
  const sent = sentMatch ? Number(sentMatch[1]) : 0;
  const received = receivedMatch ? Number(receivedMatch[1]) : 0;
  const lossPercent = lossMatch ? Number(lossMatch[1]) : (sent > 0 ? Math.round(((sent - received) / sent) * 100) : 0);
  if (winRtt) {
    return { sent, received, lossPercent, minMs: Number(winRtt[1]), avgMs: Number(winRtt[3]), maxMs: Number(winRtt[2]) };
  }
  if (unixRtt) {
    return { sent, received, lossPercent, minMs: toNumber(unixRtt[1]), avgMs: toNumber(unixRtt[2]), maxMs: toNumber(unixRtt[3]) };
  }
  return { sent, received, lossPercent, minMs: null, avgMs: null, maxMs: null };
}

export function parseTracerouteOutput(output: string): TraceHop[] {
  const hops: TraceHop[] = [];
  for (const rawLine of output.replace(/\r/g, '').split('\n')) {
    const line = rawLine.trimEnd();
    if (!line.trim()) continue;
    const match = /^\s*(\d+)\s+(.+)$/.exec(line);
    if (!match) continue;
    const hop = Number(match[1]);
    if (hops.some((item) => item.hop === hop)) continue;
    const timesMs: (number | null)[] = [];
    let rest = match[2].replace(/(<\s*1|\d+(?:\.\d+)?)\s*ms/gi, (_all, value: string) => {
      const cleaned = value.replace(/\s+/g, '');
      const parsed = cleaned === '<1' ? 0.5 : Number(cleaned);
      timesMs.push(Number.isFinite(parsed) ? parsed : null);
      return ' ';
    });
    rest = rest.replace(/\*/g, ' ');
    rest = rest.replace(/Request timed out\.?|Transmit failed\.?|General failure\.?/gi, ' ');
    const ipMatch = /\b(?:\d{1,3}\.){3}\d{1,3}\b/.exec(rest);
    const token = rest.trim().split(/\s+/).find((item) => item && !item.startsWith('!'));
    const host = ipMatch ? ipMatch[0] : (token && /^[a-z0-9.-]+$/i.test(token) ? token : null);
    const timedOut = timesMs.length === 0 || timesMs.every((value) => value === null);
    hops.push({ hop, host: timedOut ? null : host, timesMs: timesMs.length ? timesMs : [null] });
  }
  return hops;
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

export async function pingTool(hostInput: string): Promise<PingToolResult> {
  const host = normalizeHost(hostInput);
  const started = Date.now();
  const args = process.platform === 'win32'
    ? ['-n', '4', '-w', '1000', host]
    : process.platform === 'darwin'
      ? ['-c', '4', '-n', '-W', '1000', host]
      : ['-c', '4', '-n', '-W', '1', host];
  const file = process.platform === 'win32' ? windowsSystemExe('ping') : 'ping';
  const result = await runCommand(file, args, 15000);
  const raw = combineOutput(result.stdout, result.stderr);
  const stats = parsePingOutput(`${result.stdout}\n${result.stderr}`);
  const durationMs = Date.now() - started;
  if (result.error?.code === 'ENOENT') {
    return { ...stats, ok: false, host, durationMs, raw, error: 'The ping command is not available on the Sightline server.' };
  }
  if (stats.received > 0) {
    return { ...stats, ok: true, host, durationMs, raw };
  }
  let error = `No reply from ${host}. The host may be off, or a firewall may block ICMP echo requests.`;
  if (result.timedOut) error = 'The ping test timed out.';
  else if (/operation not permitted|permission denied/i.test(raw)) error = 'The ping command is not permitted on the Sightline server.';
  else if (raw && stats.sent === 0) error = `Could not run ping. ${firstLine(result.stderr, result.stdout)}`;
  return { ...stats, ok: false, host, durationMs, raw, error };
}

export async function tracerouteTool(hostInput: string): Promise<TracerouteToolResult> {
  const host = normalizeHost(hostInput);
  const started = Date.now();
  let targetAddresses: string[] = [];
  try {
    const addresses = await withTimeout(dns.lookup(host, { all: true, verbatim: true }), 4000, 'DNS lookup timed out.');
    targetAddresses = addresses.map((item) => item.address.toLowerCase());
  } catch { /* the trace command does its own lookup */ }
  const args = process.platform === 'win32'
    ? ['-d', '-h', '15', '-w', '1000', host]
    : ['-n', '-q', '1', '-m', '15', '-w', '2', host];
  const file = process.platform === 'win32' ? windowsSystemExe('tracert') : 'traceroute';
  const result = await runCommand(file, args, 45000);
  const raw = combineOutput(result.stdout, result.stderr);
  const hops = parseTracerouteOutput(`${result.stdout}\n${result.stderr}`);
  const lastHost = hops[hops.length - 1]?.host?.toLowerCase() ?? '';
  const reached = hops.length > 0 && (lastHost === host.toLowerCase() || targetAddresses.includes(lastHost));
  const durationMs = Date.now() - started;
  if (result.error?.code === 'ENOENT') {
    return { ok: false, host, hops, reached: false, durationMs, raw, error: 'The traceroute command is not available on the Sightline server.' };
  }
  if (reached) return { ok: true, host, hops, reached: true, durationMs, raw };
  let error = `The trace did not reach ${host} within 15 hops.`;
  if (result.timedOut) {
    error = 'The traceroute test timed out.';
  } else if (hops.length === 0) {
    if (/operation not permitted|permission denied/i.test(raw)) error = 'The traceroute command is not permitted on the Sightline server.';
    else if (raw) error = `Could not run traceroute. ${firstLine(result.stderr, result.stdout)}`;
    else error = `Could not trace the route to ${host}.`;
  }
  return { ok: false, host, hops, reached: false, durationMs, raw, error };
}
