import { useEffect, useRef, useState } from 'react';
import { Terminal as TerminalIcon } from 'lucide-react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { apiPost } from '../lib/api';
import { Modal, cx } from './ui';

export type TerminalShellKind = 'ssh' | 'telnet';

interface SessionInfo {
  ticket: string;
  host: string;
  port: number;
  username?: string;
  credentialName?: string;
  idleTimeoutMs: number;
}

function formatIdleTimeout(ms: number): string {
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

export function TerminalShellModal({ assetId, kind = 'ssh', hostname, port, credentialId, onClose }: {
  assetId?: string;
  kind?: TerminalShellKind;
  hostname: string;
  port?: number;
  credentialId?: string;
  onClose: () => void;
}) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const [status, setStatus] = useState('Starting terminal…');
  const [connected, setConnected] = useState(false);
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [idleTimeoutMs, setIdleTimeoutMs] = useState<number | null>(null);
  const label = kind === 'telnet' ? 'Telnet' : 'SSH';
  const socketPath = kind === 'telnet' ? '/api/telnet-terminal' : '/api/ssh-terminal';

  useEffect(() => {
    const container = viewportRef.current;
    if (!container) return;
    let disposed = false;
    let ws: WebSocket | null = null;

    const terminal = new XTerm({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      scrollback: 3000,
      theme: {
        background: '#081018',
        foreground: '#e6edf5',
        cursor: '#9be15d',
        cursorAccent: '#081018',
        selectionBackground: 'rgba(155, 225, 93, 0.25)',
        black: '#0b1220',
        brightBlack: '#6b7a8c',
      },
    });
    const fitAddon = new FitAddon();
    terminal.loadAddon(fitAddon);
    terminal.open(container);

    const fit = () => {
      try { fitAddon.fit(); } catch { /* container is not visible yet */ }
    };
    const sendResize = () => {
      fit();
      if (ws?.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: terminal.cols, rows: terminal.rows }));
      }
    };
    fit();
    terminal.focus();
    const raf = requestAnimationFrame(sendResize);
    const observer = new ResizeObserver(() => sendResize());
    observer.observe(container);

    const writeError = (message: string) => {
      terminal.writeln(`\r\n\x1b[31m${message}\x1b[0m`);
    };

    terminal.onData((data) => {
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'input', data }));
    });

    let request: Promise<SessionInfo>;
    if (assetId) request = apiPost<SessionInfo>(`/api/assets/${assetId}/ssh-terminal`, {});
    else if (kind === 'telnet') request = apiPost<SessionInfo>('/api/tools/telnet-terminal', port ? { host: hostname, port } : { host: hostname });
    else request = apiPost<SessionInfo>('/api/tools/ssh-terminal', credentialId ? { host: hostname, credentialId } : { host: hostname });
    request
      .then((info) => {
        if (disposed) return;
        setSession(info);
        setIdleTimeoutMs(info.idleTimeoutMs);
        const target = info.username ? `${info.username}@${info.host}:${info.port}` : `${info.host}:${info.port}`;
        setStatus(`Connecting to ${target}…`);
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const socket = new WebSocket(`${protocol}//${window.location.host}${socketPath}?ticket=${encodeURIComponent(info.ticket)}`);
        ws = socket;

        socket.onopen = () => sendResize();
        socket.onmessage = (event) => {
          if (disposed) return;
          let message: any;
          try { message = JSON.parse(String(event.data)); } catch { return; }
          if (message?.type === 'data' && typeof message.data === 'string') {
            terminal.write(message.data);
          } else if (message?.type === 'ready') {
            setConnected(true);
            setStatus('Connected');
            sendResize();
            terminal.focus();
          } else if (message?.type === 'error') {
            const text = message.message || `${label} connection failed.`;
            setConnected(false);
            setStatus('Connection failed');
            writeError(text);
          } else if (message?.type === 'status' && typeof message.message === 'string') {
            setStatus(message.message);
          }
        };
        socket.onerror = () => {
          if (disposed) return;
          setConnected(false);
          setStatus('Connection failed');
          writeError('The terminal connection failed. Check that the server is running.');
        };
        socket.onclose = () => {
          if (disposed) return;
          setConnected(false);
          setStatus((current) => (current === 'Connected' ? 'Disconnected' : current));
        };
      })
      .catch((err) => {
        if (disposed) return;
        const text = err instanceof Error ? err.message : `Could not start the ${label} terminal.`;
        setStatus('Could not start terminal');
        writeError(text);
      });

    return () => {
      disposed = true;
      cancelAnimationFrame(raf);
      observer.disconnect();
      try { ws?.close(); } catch { /* ignore */ }
      terminal.dispose();
    };
  }, [assetId, kind, hostname, port, credentialId, label, socketPath]);

  const credentialNote = assetId
    ? 'Connects with the SSH credential used during discovery.'
    : kind === 'telnet'
      ? 'Connects over Telnet without encryption.'
      : 'Connects with a saved SSH credential profile.';
  const timeoutNote = idleTimeoutMs
    ? `The session closes after ${formatIdleTimeout(idleTimeoutMs)} without keyboard input.`
    : 'The session closes automatically after a period without keyboard input.';

  return (
    <Modal
      open
      onClose={onClose}
      title={`${label} terminal · ${hostname}`}
      subtitle={`${credentialNote} ${timeoutNote}`}
      icon={<TerminalIcon size={20} />}
      size="lg"
    >
      <div className="ssh-terminal">
        <div className="ssh-terminal__bar">
          <span className={cx('ssh-terminal__dot', connected && 'ssh-terminal__dot--live')} aria-hidden="true" />
          <span className="ssh-terminal__status">{status}</span>
          {session && (
            <span className="ssh-terminal__meta">
              {session.username
                ? `${session.username}@${session.host}:${session.port} · ${session.credentialName}`
                : `${session.host}:${session.port}`}
            </span>
          )}
        </div>
        <div className="ssh-terminal__viewport" ref={viewportRef} />
      </div>
    </Modal>
  );
}
