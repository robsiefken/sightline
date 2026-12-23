import crypto from 'node:crypto';
import type http from 'node:http';
import { WebSocketServer, type WebSocket } from 'ws';

const TICKET_TTL_MS = 30_000;
const INVALID_TICKET_MESSAGE = 'Terminal session expired or is not valid. Close this window and try again.';
const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60_000;
const MIN_IDLE_TIMEOUT_MS = 1_000;
const MAX_IDLE_TIMEOUT_MS = 60 * 60_000;

export function envTimeoutMs(name: string, fallback: number, min: number, max: number): number {
  const envValue = Number(process.env[name]);
  if (!Number.isFinite(envValue) || envValue <= 0) return fallback;
  return Math.min(max, Math.max(min, Math.round(envValue)));
}

export function resolveIdleTimeoutMs(): number {
  return envTimeoutMs('SIGHTLINE_SSH_TERMINAL_IDLE_TIMEOUT_MS', DEFAULT_IDLE_TIMEOUT_MS, MIN_IDLE_TIMEOUT_MS, MAX_IDLE_TIMEOUT_MS);
}

export function formatSessionDuration(ms: number): string {
  if (ms < 1_000) return `${ms} ms`;
  const totalSeconds = Math.max(1, Math.round(ms / 1_000));
  if (totalSeconds < 60) return `${totalSeconds}s`;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return seconds ? `${minutes}m ${seconds}s` : `${minutes}m`;
}

/** Short-lived single-use tickets for terminal WebSocket sessions. */
export function createTicketStore<T extends { expiresAt: number }>() {
  const tickets = new Map<string, T>();
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [ticket, entry] of tickets) {
      if (entry.expiresAt <= now) tickets.delete(ticket);
    }
  }, TICKET_TTL_MS);
  cleanup.unref();
  return {
    add(entry: T): string {
      const ticket = crypto.randomBytes(32).toString('base64url');
      tickets.set(ticket, entry);
      return ticket;
    },
    take(ticket: string): T | null {
      const entry = tickets.get(ticket);
      if (!entry) return null;
      tickets.delete(ticket);
      if (entry.expiresAt <= Date.now()) return null;
      return entry;
    },
  };
}

export function ticketExpiresAt(): number {
  return Date.now() + TICKET_TTL_MS;
}

const routeTables = new WeakMap<http.Server, Map<string, (ws: WebSocket, url: URL) => void>>();

/** Register one upgrade listener per server for all terminal paths. Unknown paths are dropped. */
export function attachTerminalWebSocket<T>(
  server: http.Server,
  pathname: string,
  takeTicket: (ticket: string) => T | null,
  runSession: (ws: WebSocket, ticket: T) => void,
): void {
  let routes = routeTables.get(server);
  if (!routes) {
    const map = new Map<string, (ws: WebSocket, url: URL) => void>();
    routes = map;
    routeTables.set(server, map);
    const wss = new WebSocketServer({ noServer: true });
    server.on('upgrade', (req, socket, head) => {
      let url: URL;
      try { url = new URL(req.url ?? '', 'http://localhost'); } catch { socket.destroy(); return; }
      const handler = map.get(url.pathname);
      if (!handler) { socket.destroy(); return; }
      wss.handleUpgrade(req, socket, head, (ws) => handler(ws, url));
    });
  }
  routes.set(pathname, (ws, url) => {
    const ticket = takeTicket(url.searchParams.get('ticket') ?? '');
    if (!ticket) {
      ws.send(JSON.stringify({ type: 'error', message: INVALID_TICKET_MESSAGE }));
      ws.close(1008);
      return;
    }
    runSession(ws, ticket);
  });
}
