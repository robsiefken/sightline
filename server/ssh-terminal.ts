import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type http from 'node:http';
import { Client } from 'ssh2';
import { WebSocketServer, type WebSocket } from 'ws';
import type { Asset, Credential } from '../shared/types';
import { assetConnectionTarget, assetConnectionTargets } from '../shared/asset-target';
import { isValidHostTarget } from '../shared/network';
import {
  addActivity, getAsset, getAssetByHostname, getAssetByIpOrExternal, getAssetSshCredentialId, getCredential, getCredentialSecret, getScan, listCredentials,
  setAssetSshCredentialId, touchCredential,
} from './db';
import { normalizePrivateKey, type SshConfig } from './collectors/ssh';

interface TerminalTicket {
  assetId: string | null;
  assetHostname: string;
  actor: string;
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  credentialName: string;
  idleTimeoutMs: number;
  expiresAt: number;
}

const TICKET_TTL_MS = 30_000;
const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60_000;
const MIN_IDLE_TIMEOUT_MS = 1_000;
const MAX_IDLE_TIMEOUT_MS = 60 * 60_000;
const DEFAULT_HOSTNAME_LOOKUP_TIMEOUT_MS = 3_000;
const MIN_HOSTNAME_LOOKUP_TIMEOUT_MS = 100;
const MAX_HOSTNAME_LOOKUP_TIMEOUT_MS = 15_000;
const ticketStore = new Map<string, TerminalTicket>();

function envTimeoutMs(name: string, fallback: number, min: number, max: number): number {
  const envValue = Number(process.env[name]);
  if (!Number.isFinite(envValue) || envValue <= 0) return fallback;
  return Math.min(max, Math.max(min, Math.round(envValue)));
}

function resolveHostnameLookupTimeoutMs(): number {
  return envTimeoutMs('SIGHTLINE_SSH_HOSTNAME_LOOKUP_TIMEOUT_MS', DEFAULT_HOSTNAME_LOOKUP_TIMEOUT_MS, MIN_HOSTNAME_LOOKUP_TIMEOUT_MS, MAX_HOSTNAME_LOOKUP_TIMEOUT_MS);
}

export function resolveIdleTimeoutMs(): number {
  return envTimeoutMs('SIGHTLINE_SSH_TERMINAL_IDLE_TIMEOUT_MS', DEFAULT_IDLE_TIMEOUT_MS, MIN_IDLE_TIMEOUT_MS, MAX_IDLE_TIMEOUT_MS);
}

export function formatIdleTimeout(ms: number): string {
  if (ms % 60_000 === 0) {
    const minutes = ms / 60_000;
    return `${minutes} minute${minutes === 1 ? '' : 's'}`;
  }
  if (ms >= 1_000) {
    const seconds = Math.round(ms / 100) / 10;
    return `${seconds} second${seconds === 1 ? '' : 's'}`;
  }
  return `${ms} ms`;
}

export function formatSessionDuration(ms: number): string {
  if (ms < 1_000) return `${ms} ms`;
  const totalSeconds = Math.max(1, Math.round(ms / 1_000));
  if (totalSeconds < 60) return `${totalSeconds}s`;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return seconds ? `${minutes}m ${seconds}s` : `${minutes}m`;
}

const ticketCleanup = setInterval(() => {
  const now = Date.now();
  for (const [ticket, entry] of ticketStore) {
    if (entry.expiresAt <= now) ticketStore.delete(ticket);
  }
}, TICKET_TTL_MS);
ticketCleanup.unref();

function findDiscoveryCredentialId(asset: Asset): string | null {
  if (asset.isDemo || !assetConnectionTarget(asset) || !asset.sources.includes('ssh')) return null;
  const stored = getAssetSshCredentialId(asset.id);
  if (stored) {
    const credential = getCredential(stored);
    return credential?.protocol === 'ssh' ? stored : null;
  }
  // Older assets have no saved link. Recover it from the scan that last updated them.
  if (!asset.lastScanId) return null;
  const scan = getScan(asset.lastScanId);
  if (!scan?.protocols.includes('ssh')) return null;
  for (const credentialId of scan.credentialIds) {
    const credential = getCredential(credentialId);
    if (credential?.protocol === 'ssh') {
      setAssetSshCredentialId(asset.id, credentialId);
      return credentialId;
    }
  }
  return null;
}

export function isSshTerminalAvailable(assetId: string): boolean {
  const asset = getAsset(assetId);
  return asset ? findDiscoveryCredentialId(asset) !== null : false;
}

async function resolveSshHost([host, fallback]: string[]): Promise<string> {
  if (!fallback) return host;
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      dns.lookup(host),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('DNS lookup timed out.')), resolveHostnameLookupTimeoutMs());
      }),
    ]);
    return host;
  } catch {
    return fallback;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

interface TicketSession {
  ok: true;
  ticket: string;
  host: string;
  port: number;
  username: string;
  credentialName: string;
  idleTimeoutMs: number;
}

function issueTicket(entry: { credential: Credential; config: Record<string, string> }, target: Pick<TerminalTicket, 'assetId' | 'assetHostname' | 'actor' | 'host' | 'port' | 'username'>): TicketSession {
  const idleTimeoutMs = resolveIdleTimeoutMs();
  const ticket = crypto.randomBytes(32).toString('base64url');
  ticketStore.set(ticket, {
    ...target,
    password: entry.config.password || undefined,
    privateKey: entry.config.privateKey || undefined,
    passphrase: entry.config.passphrase || undefined,
    credentialName: entry.credential.name,
    idleTimeoutMs,
    expiresAt: Date.now() + TICKET_TTL_MS,
  });
  return { ok: true, ticket, host: target.host, port: target.port, username: target.username, credentialName: entry.credential.name, idleTimeoutMs };
}

export async function createSshTerminalTicket(assetId: string, actor = 'Unknown user'): Promise<TicketSession | { ok: false; status: number; message: string }> {
  const asset = getAsset(assetId);
  if (!asset) return { ok: false, status: 404, message: 'Asset not found.' };
  const targets = assetConnectionTargets(asset);
  if (!targets.length) return { ok: false, status: 400, message: 'This asset has no IP address or hostname to connect to.' };
  if (asset.isDemo) return { ok: false, status: 400, message: 'SSH terminal is not available for sample assets.' };
  if (!asset.sources.includes('ssh')) return { ok: false, status: 400, message: 'This asset was not discovered via SSH.' };
  const credentialId = findDiscoveryCredentialId(asset);
  if (!credentialId) return { ok: false, status: 400, message: 'No saved SSH discovery credential is linked to this asset. Run a live SSH scan with the credential.' };
  const entry = getCredentialSecret(credentialId);
  if (!entry || entry.credential.protocol !== 'ssh') {
    return { ok: false, status: 400, message: 'The SSH credential used during discovery is no longer available.' };
  }
  const host = await resolveSshHost(targets);
  const meta = entry.credential.fields ?? {};
  return issueTicket(entry, {
    assetId: asset.id,
    assetHostname: asset.hostname,
    actor,
    host,
    port: Number(meta.port) || 22,
    username: entry.credential.username ?? 'root',
  });
}

function pickToolSshCredential(host: string): Credential | { status: number; message: string } {
  const profiles = listCredentials().filter((credential) => credential.protocol === 'ssh' && !credential.isDemo);
  const lower = host.toLowerCase();
  const asset = getAssetByHostname(host) ?? getAssetByIpOrExternal(host);
  if (asset && !asset.isDemo) {
    const linkedId = findDiscoveryCredentialId(asset);
    const linked = linkedId ? profiles.find((profile) => profile.id === linkedId) : undefined;
    if (linked) return linked;
  }
  const hinted = profiles.find((profile) => profile.hostHint && profile.hostHint.trim().toLowerCase() === lower);
  if (hinted) return hinted;
  if (profiles.length === 1) return profiles[0];
  return {
    status: 400,
    message: profiles.length
      ? 'More than one SSH credential profile is saved. Add a host hint that matches this host.'
      : 'No SSH credential profile is saved. Add an SSH profile in Integrations first.',
  };
}

export function createToolSshTerminalTicket(hostInput: string, actor = 'Unknown user'): TicketSession | { ok: false; status: number; message: string } {
  const host = hostInput.trim();
  if (!host) return { ok: false, status: 400, message: 'Enter an IP address or host name.' };
  if (!isValidHostTarget(host)) return { ok: false, status: 400, message: 'Enter a valid IP address or host name.' };
  const selected = pickToolSshCredential(host);
  if ('status' in selected) return { ok: false, ...selected };
  const entry = getCredentialSecret(selected.id);
  if (!entry || entry.credential.protocol !== 'ssh') {
    return { ok: false, status: 400, message: 'The SSH credential profile is no longer available.' };
  }
  const meta = entry.credential.fields ?? {};
  touchCredential(selected.id);
  return issueTicket(entry, {
    assetId: null,
    assetHostname: host,
    actor,
    host,
    port: Number(meta.port) || 22,
    username: entry.credential.username ?? 'root',
  });
}

function takeTicket(ticket: string): TerminalTicket | null {
  const entry = ticketStore.get(ticket);
  if (!entry) return null;
  ticketStore.delete(ticket);
  if (entry.expiresAt <= Date.now()) return null;
  return entry;
}

function friendlyError(err: Error, ticket: TerminalTicket): string {
  const text = err.message || '';
  if (/All configured authentication methods failed/i.test(text)) {
    const source = ticket.assetId ? 'discovery credential' : 'SSH credential profile';
    return `SSH authentication failed for ${ticket.username}@${ticket.host}. The saved ${source} was not accepted.`;
  }
  if (/Cannot parse privateKey|bad decrypt|passphrase/i.test(text)) {
    return 'The saved SSH private key could not be opened. Check the key and its passphrase in the discovery credential.';
  }
  if (/timed out|ETIMEDOUT/i.test(text)) return `SSH connection to ${ticket.host}:${ticket.port} timed out.`;
  if (/ECONNREFUSED/i.test(text)) return `SSH connection to ${ticket.host}:${ticket.port} was refused.`;
  if (/ENOTFOUND|EAI_AGAIN/i.test(text)) return `Host ${ticket.host} could not be resolved.`;
  return `SSH connection to ${ticket.host}:${ticket.port} failed: ${text}`;
}

function runSession(ws: WebSocket, ticket: TerminalTicket): void {
  let client: Client | null = null;
  let stream: any = null;
  let closed = false;
  let connectedAt: number | null = null;
  let idleTimer: NodeJS.Timeout | null = null;

  const send = (message: Record<string, unknown>) => {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(message));
  };
  const logTerminalActivity = (title: string, detail: string) => {
    try { addActivity('asset', title, detail, ticket.assetId); } catch { /* activity logging must not block the terminal */ }
  };
  const clearIdleTimer = () => {
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  };
  const cleanup = (reason = 'Terminal closed') => {
    if (closed) return;
    closed = true;
    clearIdleTimer();
    if (connectedAt !== null) {
      const elapsedMs = Math.max(0, Date.now() - connectedAt);
      connectedAt = null;
      logTerminalActivity(
        `SSH terminal disconnected from ${ticket.assetHostname}`,
        `${reason} · session lasted ${formatSessionDuration(elapsedMs)} · ${ticket.username}@${ticket.host}:${ticket.port} · Opened by ${ticket.actor}`,
      );
    }
    try { stream?.end(); } catch { /* ignore */ }
    stream = null;
    try { client?.end(); } catch { /* ignore */ }
    client = null;
  };
  const closeForIdle = () => {
    if (closed) return;
    const reason = `Closed after ${formatIdleTimeout(ticket.idleTimeoutMs)} of inactivity`;
    send({ type: 'status', message: `${reason}.` });
    // Close the socket before the activity log write, which can stall on disk.
    if (ws.readyState === ws.OPEN) ws.close(1000, 'Idle timeout');
    cleanup(reason);
  };
  const resetIdleTimer = () => {
    clearIdleTimer();
    if (closed || connectedAt === null) return;
    idleTimer = setTimeout(closeForIdle, ticket.idleTimeoutMs);
    idleTimer.unref?.();
  };

  send({ type: 'status', message: `Connecting to ${ticket.username}@${ticket.host}:${ticket.port}…` });

  client = new Client();
  client.on('ready', () => {
    if (closed) return;
    client!.shell({ term: 'xterm-256color', cols: 100, rows: 30 }, (err, shell) => {
      if (err) {
        send({ type: 'error', message: `Could not open an SSH shell: ${err.message}` });
        cleanup('Could not open an SSH shell');
        if (ws.readyState === ws.OPEN) ws.close(1011);
        return;
      }
      stream = shell;
      connectedAt = Date.now();
      resetIdleTimer();
      const profileLabel = ticket.assetId ? 'discovery SSH profile' : 'SSH profile';
      logTerminalActivity(
        `SSH terminal connected to ${ticket.assetHostname}`,
        `${ticket.username}@${ticket.host}:${ticket.port} · ${profileLabel}: ${ticket.credentialName} · Opened by ${ticket.actor}`,
      );
      send({ type: 'ready', username: ticket.username, host: ticket.host, port: ticket.port, credentialName: ticket.credentialName });
      shell.on('data', (chunk: Buffer) => send({ type: 'data', data: chunk.toString('utf8') }));
      shell.stderr?.on('data', (chunk: Buffer) => send({ type: 'data', data: chunk.toString('utf8') }));
      shell.on('close', () => {
        send({ type: 'status', message: 'SSH session ended.' });
        cleanup('Remote shell ended');
        if (ws.readyState === ws.OPEN) ws.close(1000);
      });
    });
  });
  client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finishPrompt) => {
    finishPrompt(prompts.map(() => ticket.password ?? ''));
  });
  client.on('error', (err) => {
    if (closed) return;
    send({ type: 'error', message: friendlyError(err, ticket) });
    cleanup('SSH connection error');
    if (ws.readyState === ws.OPEN) ws.close(1011);
  });
  client.on('close', () => {
    if (closed) return;
    send({ type: 'status', message: 'SSH connection closed.' });
    cleanup('SSH connection closed');
    if (ws.readyState === ws.OPEN) ws.close(1000);
  });

  const cfg: SshConfig & Record<string, unknown> = {
    host: ticket.host,
    port: ticket.port,
    username: ticket.username,
    password: ticket.password,
    privateKey: ticket.privateKey ? normalizePrivateKey(ticket.privateKey) : undefined,
    passphrase: ticket.passphrase,
    readyTimeout: 15_000,
    keepaliveInterval: 10_000,
    keepaliveCountMax: 3,
    tryKeyboard: true,
  };
  try {
    client.connect(cfg);
  } catch (err) {
    send({ type: 'error', message: friendlyError(err instanceof Error ? err : new Error(String(err)), ticket) });
    cleanup('SSH connection failed');
    if (ws.readyState === ws.OPEN) ws.close(1011);
    return;
  }

  ws.on('message', (raw) => {
    if (!stream || closed) return;
    let message: any;
    try { message = JSON.parse(raw.toString()); } catch { return; }
    if (message?.type === 'input' && typeof message.data === 'string' && message.data.length <= 65_536) {
      if (message.data.length > 0) resetIdleTimer();
      stream.write(message.data);
    } else if (message?.type === 'resize') {
      const cols = Math.max(20, Math.min(300, Math.round(Number(message.cols))));
      const rows = Math.max(5, Math.min(120, Math.round(Number(message.rows))));
      if (Number.isFinite(cols) && Number.isFinite(rows)) {
        try { stream.setWindow(rows, cols, 0, 0); } catch { /* ignore */ }
      }
    }
  });
  ws.on('close', () => cleanup('Terminal closed'));
  ws.on('error', () => cleanup('Terminal connection error'));
}

export function attachSshTerminalWebSocket(server: http.Server): void {
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    let url: URL;
    try { url = new URL(req.url ?? '', 'http://localhost'); } catch { socket.destroy(); return; }
    if (url.pathname !== '/api/ssh-terminal') return;
    const ticket = takeTicket(url.searchParams.get('ticket') ?? '');
    wss.handleUpgrade(req, socket, head, (ws) => {
      if (!ticket) {
        ws.send(JSON.stringify({ type: 'error', message: 'Terminal session expired or is not valid. Close this window and try again.' }));
        ws.close(1008);
        return;
      }
      runSession(ws, ticket);
    });
  });
}
