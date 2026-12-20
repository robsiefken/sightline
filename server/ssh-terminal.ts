import crypto from 'node:crypto';
import type http from 'node:http';
import { Client } from 'ssh2';
import { WebSocketServer, type WebSocket } from 'ws';
import { getAsset, getAssetSshCredentialId, getCredential, getCredentialSecret, getScan, setAssetSshCredentialId } from './db';
import { normalizePrivateKey, type SshConfig } from './collectors/ssh';

interface TerminalTicket {
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  credentialName: string;
  expiresAt: number;
}

const TICKET_TTL_MS = 30_000;
const ticketStore = new Map<string, TerminalTicket>();

const ticketCleanup = setInterval(() => {
  const now = Date.now();
  for (const [ticket, entry] of ticketStore) {
    if (entry.expiresAt <= now) ticketStore.delete(ticket);
  }
}, TICKET_TTL_MS);
ticketCleanup.unref();

function findDiscoveryCredentialId(assetId: string): string | null {
  const asset = getAsset(assetId);
  if (!asset || asset.isDemo || !asset.ip || !asset.sources.includes('ssh')) return null;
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
  return findDiscoveryCredentialId(assetId) !== null;
}

export function createSshTerminalTicket(assetId: string): { ok: true; ticket: string; host: string; port: number; username: string; credentialName: string } | { ok: false; status: number; message: string } {
  const asset = getAsset(assetId);
  if (!asset) return { ok: false, status: 404, message: 'Asset not found.' };
  if (!asset.ip) return { ok: false, status: 400, message: 'This asset has no IP address to connect to.' };
  if (asset.isDemo) return { ok: false, status: 400, message: 'SSH terminal is not available for sample assets.' };
  if (!asset.sources.includes('ssh')) return { ok: false, status: 400, message: 'This asset was not discovered via SSH.' };
  const credentialId = findDiscoveryCredentialId(asset.id);
  if (!credentialId) return { ok: false, status: 400, message: 'No saved SSH discovery credential is linked to this asset. Run a live SSH scan with the credential.' };
  const entry = getCredentialSecret(credentialId);
  if (!entry || entry.credential.protocol !== 'ssh') {
    return { ok: false, status: 400, message: 'The SSH credential used during discovery is no longer available.' };
  }
  const meta = entry.credential.fields ?? {};
  const host = asset.ip;
  const port = Number(meta.port) || 22;
  const username = entry.credential.username ?? 'root';
  const ticket = crypto.randomBytes(32).toString('base64url');
  ticketStore.set(ticket, {
    host,
    port,
    username,
    password: entry.config.password || undefined,
    privateKey: entry.config.privateKey || undefined,
    passphrase: entry.config.passphrase || undefined,
    credentialName: entry.credential.name,
    expiresAt: Date.now() + TICKET_TTL_MS,
  });
  return { ok: true, ticket, host, port, username, credentialName: entry.credential.name };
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
    return `SSH authentication failed for ${ticket.username}@${ticket.host}. The saved discovery credential was not accepted.`;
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

  const send = (message: Record<string, unknown>) => {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(message));
  };
  const cleanup = () => {
    if (closed) return;
    closed = true;
    try { stream?.end(); } catch { /* ignore */ }
    stream = null;
    try { client?.end(); } catch { /* ignore */ }
    client = null;
  };

  send({ type: 'status', message: `Connecting to ${ticket.username}@${ticket.host}:${ticket.port}…` });

  client = new Client();
  client.on('ready', () => {
    if (closed) return;
    client!.shell({ term: 'xterm-256color', cols: 100, rows: 30 }, (err, shell) => {
      if (err) {
        send({ type: 'error', message: `Could not open an SSH shell: ${err.message}` });
        cleanup();
        if (ws.readyState === ws.OPEN) ws.close(1011);
        return;
      }
      stream = shell;
      send({ type: 'ready', username: ticket.username, host: ticket.host, port: ticket.port, credentialName: ticket.credentialName });
      shell.on('data', (chunk: Buffer) => send({ type: 'data', data: chunk.toString('utf8') }));
      shell.stderr?.on('data', (chunk: Buffer) => send({ type: 'data', data: chunk.toString('utf8') }));
      shell.on('close', () => {
        send({ type: 'status', message: 'SSH session ended.' });
        cleanup();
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
    cleanup();
    if (ws.readyState === ws.OPEN) ws.close(1011);
  });
  client.on('close', () => {
    if (closed) return;
    send({ type: 'status', message: 'SSH connection closed.' });
    cleanup();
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
    cleanup();
    if (ws.readyState === ws.OPEN) ws.close(1011);
    return;
  }

  ws.on('message', (raw) => {
    if (!stream || closed) return;
    let message: any;
    try { message = JSON.parse(raw.toString()); } catch { return; }
    if (message?.type === 'input' && typeof message.data === 'string' && message.data.length <= 65_536) {
      stream.write(message.data);
    } else if (message?.type === 'resize') {
      const cols = Math.max(20, Math.min(300, Math.round(Number(message.cols))));
      const rows = Math.max(5, Math.min(120, Math.round(Number(message.rows))));
      if (Number.isFinite(cols) && Number.isFinite(rows)) {
        try { stream.setWindow(rows, cols, 0, 0); } catch { /* ignore */ }
      }
    }
  });
  ws.on('close', cleanup);
  ws.on('error', cleanup);
}

export function attachSshTerminalWebSocket(server: http.Server): void {
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    let url: URL;
    try { url = new URL(req.url ?? '', 'http://localhost'); } catch { socket.destroy(); return; }
    if (url.pathname !== '/api/ssh-terminal') {
      socket.destroy();
      return;
    }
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
