import crypto from 'node:crypto';
import net from 'node:net';
import type http from 'node:http';
import { StringDecoder } from 'node:string_decoder';
import { WebSocketServer, type WebSocket } from 'ws';
import { isValidHostTarget } from '../shared/network';
import { addActivity } from './db';
import { formatIdleTimeout, formatSessionDuration, resolveIdleTimeoutMs } from './ssh-terminal';

interface TelnetTicket {
  host: string;
  port: number;
  actor: string;
  idleTimeoutMs: number;
  expiresAt: number;
}

const TICKET_TTL_MS = 30_000;
const DEFAULT_TELNET_PORT = 23;
const IAC = 255;
const DONT = 254;
const DO = 253;
const WONT = 252;
const WILL = 251;
const SB = 250;
const SE = 240;
const ticketStore = new Map<string, TelnetTicket>();

const ticketCleanup = setInterval(() => {
  const now = Date.now();
  for (const [ticket, entry] of ticketStore) {
    if (entry.expiresAt <= now) ticketStore.delete(ticket);
  }
}, TICKET_TTL_MS);
ticketCleanup.unref();

export function createTelnetTerminalTicket(hostInput: string, portInput?: unknown, actor = 'Unknown user'): { ok: true; ticket: string; host: string; port: number; idleTimeoutMs: number } | { ok: false; status: number; message: string } {
  const host = hostInput.trim();
  if (!host) return { ok: false, status: 400, message: 'Enter an IP address or host name.' };
  if (!isValidHostTarget(host)) return { ok: false, status: 400, message: 'Enter a valid IP address or host name.' };
  const portRaw = portInput === undefined || portInput === null || portInput === '' ? DEFAULT_TELNET_PORT : Number(portInput);
  if (!Number.isInteger(portRaw) || portRaw < 1 || portRaw > 65535) {
    return { ok: false, status: 400, message: 'Port must be a whole number from 1 to 65535.' };
  }
  const idleTimeoutMs = resolveIdleTimeoutMs();
  const ticket = crypto.randomBytes(32).toString('base64url');
  ticketStore.set(ticket, { host, port: portRaw, actor, idleTimeoutMs, expiresAt: Date.now() + TICKET_TTL_MS });
  return { ok: true, ticket, host, port: portRaw, idleTimeoutMs };
}

function takeTicket(ticket: string): TelnetTicket | null {
  const entry = ticketStore.get(ticket);
  if (!entry) return null;
  ticketStore.delete(ticket);
  if (entry.expiresAt <= Date.now()) return null;
  return entry;
}

/** Strip Telnet commands from server output and refuse every option with WONT or DONT. */
function createTelnetDecoder(): (chunk: Buffer) => { data: Buffer; replies: Buffer } {
  let state = 0;
  let command = 0;
  return (chunk) => {
    const data: number[] = [];
    const replies: number[] = [];
    for (const byte of chunk) {
      if (state === 0) {
        if (byte === IAC) state = 1;
        else data.push(byte);
      } else if (state === 1) {
        if (byte === IAC) { data.push(IAC); state = 0; }
        else if (byte >= WILL && byte <= DONT) { command = byte; state = 2; }
        else if (byte === SB) state = 3;
        else state = 0;
      } else if (state === 2) {
        if (command === DO) replies.push(IAC, WONT, byte);
        else if (command === WILL) replies.push(IAC, DONT, byte);
        state = 0;
      } else if (state === 3) {
        if (byte === IAC) state = 4;
      } else {
        state = byte === SE ? 0 : 3;
      }
    }
    return { data: Buffer.from(data), replies: Buffer.from(replies) };
  };
}

function encodeTelnetInput(text: string): Buffer {
  const out: number[] = [];
  for (const byte of Buffer.from(text, 'utf8')) {
    out.push(byte);
    if (byte === IAC) out.push(IAC);
  }
  return Buffer.from(out);
}

function friendlyError(err: Error, ticket: TelnetTicket): string {
  const text = err.message || '';
  if (/timed out|ETIMEDOUT/i.test(text)) return `Telnet connection to ${ticket.host}:${ticket.port} timed out.`;
  if (/ECONNREFUSED/i.test(text)) return `Telnet connection to ${ticket.host}:${ticket.port} was refused.`;
  if (/ENOTFOUND|EAI_AGAIN/i.test(text)) return `Host ${ticket.host} could not be resolved.`;
  return `Telnet connection to ${ticket.host}:${ticket.port} failed: ${text}`;
}

function runSession(ws: WebSocket, ticket: TelnetTicket): void {
  let socket: net.Socket | null = null;
  let closed = false;
  let connectedAt: number | null = null;
  let idleTimer: NodeJS.Timeout | null = null;
  const decoder = new StringDecoder('utf8');
  const decodeTelnet = createTelnetDecoder();

  const send = (message: Record<string, unknown>) => {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(message));
  };
  const logTerminalActivity = (title: string, detail: string) => {
    try { addActivity('asset', title, detail, null); } catch { /* activity logging must not block the terminal */ }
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
        `Telnet terminal disconnected from ${ticket.host}`,
        `${reason} · session lasted ${formatSessionDuration(elapsedMs)} · ${ticket.host}:${ticket.port} · Opened by ${ticket.actor}`,
      );
    }
    try { socket?.destroy(); } catch { /* ignore */ }
    socket = null;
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

  send({ type: 'status', message: `Connecting to ${ticket.host}:${ticket.port}…` });

  const connection = net.connect({ host: ticket.host, port: ticket.port });
  socket = connection;
  connection.on('connect', () => {
    if (closed) return;
    connectedAt = Date.now();
    resetIdleTimer();
    logTerminalActivity(`Telnet terminal connected to ${ticket.host}`, `${ticket.host}:${ticket.port} · Opened by ${ticket.actor}`);
    send({ type: 'ready', host: ticket.host, port: ticket.port });
  });
  connection.on('data', (chunk: Buffer) => {
    if (closed) return;
    const { data, replies } = decodeTelnet(chunk);
    if (replies.length) connection.write(replies);
    if (data.length) {
      const text = decoder.write(data);
      if (text) send({ type: 'data', data: text });
    }
  });
  connection.on('error', (err) => {
    if (closed) return;
    send({ type: 'error', message: friendlyError(err, ticket) });
    cleanup('Telnet connection error');
    if (ws.readyState === ws.OPEN) ws.close(1011);
  });
  connection.on('close', () => {
    if (closed) return;
    send({ type: 'status', message: 'Telnet connection closed.' });
    cleanup('Telnet connection closed');
    if (ws.readyState === ws.OPEN) ws.close(1000);
  });

  ws.on('message', (raw) => {
    if (!socket || closed) return;
    let message: any;
    try { message = JSON.parse(raw.toString()); } catch { return; }
    if (message?.type === 'input' && typeof message.data === 'string' && message.data.length <= 65_536) {
      if (message.data.length > 0) resetIdleTimer();
      socket.write(encodeTelnetInput(message.data));
    }
  });
  ws.on('close', () => cleanup('Terminal closed'));
  ws.on('error', () => cleanup('Terminal connection error'));
}

export function attachTelnetTerminalWebSocket(server: http.Server): void {
  const wss = new WebSocketServer({ noServer: true });
  server.on('upgrade', (req, socket, head) => {
    let url: URL;
    try { url = new URL(req.url ?? '', 'http://localhost'); } catch { socket.destroy(); return; }
    if (url.pathname !== '/api/telnet-terminal') return;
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
