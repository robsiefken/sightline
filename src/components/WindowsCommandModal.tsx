import { useRef, useState } from 'react';
import { Terminal as TerminalIcon } from 'lucide-react';
import { apiPost } from '../lib/api';
import { scrollModalToTop } from '../lib/modal-scroll';
import { Field, InlineNotice, Modal, Spinner, cx } from './ui';

type ShellKind = 'powershell' | 'cmd';

interface CommandResponse {
  ok: boolean;
  shell: ShellKind;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
  credentialName: string;
  host: string;
}

export function WindowsCommandModal({ assetId, hostname, onClose }: {
  assetId: string;
  hostname: string;
  onClose: () => void;
}) {
  const [shell, setShell] = useState<ShellKind>('powershell');
  const [command, setCommand] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CommandResponse | null>(null);
  const formRef = useRef<HTMLDivElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  const close = () => {
    if (!running) onClose();
  };

  async function runCommand() {
    if (running || !command.trim()) return;
    setRunning(true);
    setError(null);
    setResult(null);
    try {
      const res = await apiPost<CommandResponse>(`/api/assets/${assetId}/windows-command`, { shell, command });
      setResult(res);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not run the command.');
    } finally {
      setRunning(false);
    }
  }

  return (
    <Modal
      open
      onClose={close}
      title={`Run command · ${hostname}`}
      subtitle="Runs locally on the computer with the WMI account used during discovery"
      icon={<TerminalIcon size={20} />}
      size="lg"
      footer={(
        <>
          <button type="button" className="btn btn--ghost" onClick={close} disabled={running}>Close</button>
          <button type="button" className="btn btn--primary" onClick={runCommand} disabled={running || !command.trim()}>
            {running ? <><Spinner size={15} /> Running…</> : <><TerminalIcon size={15} /> Run command</>}
          </button>
        </>
      )}
    >
      <div ref={formRef} className="scan-form command-form">
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <InlineNotice tone="warn">Commands run on this computer with the WMI discovery account. They can change files, services and settings.</InlineNotice>
        <Field label="Shell" hint="PowerShell runs the command in Windows PowerShell. Command Prompt runs it in cmd.exe.">
          <div className="command-shell-toggle" role="group" aria-label="Command shell">
            <button
              type="button"
              className={cx('btn', shell === 'powershell' ? 'btn--primary' : 'btn--ghost')}
              aria-pressed={shell === 'powershell'}
              onClick={() => setShell('powershell')}
              disabled={running}
            >
              PowerShell
            </button>
            <button
              type="button"
              className={cx('btn', shell === 'cmd' ? 'btn--primary' : 'btn--ghost')}
              aria-pressed={shell === 'cmd'}
              onClick={() => setShell('cmd')}
              disabled={running}
            >
              Command Prompt
            </button>
          </div>
        </Field>
        <Field label="Command" hint="Runs on the remote computer. Standard output and standard error are limited to 64 KB each.">
          <textarea
            className="textarea mono"
            rows={5}
            value={command}
            onChange={(event) => setCommand(event.target.value)}
            placeholder={shell === 'powershell' ? 'Get-Process | Select-Object -First 5' : 'whoami /all'}
            spellCheck={false}
            autoComplete="off"
            disabled={running}
          />
        </Field>
        {result && (
          <div className="command-result">
            <div className="command-result__bar">
              <span
                className={cx(
                  'command-result__dot',
                  !result.timedOut && result.exitCode === 0 ? 'command-result__dot--ok' : 'command-result__dot--warn',
                )}
                aria-hidden="true"
              />
              <strong>{result.timedOut ? 'Timed out' : `Exit code ${result.exitCode}`}</strong>
              <span>{result.durationMs} ms · {result.credentialName}</span>
            </div>
            {result.stdout && (
              <div className="command-result__block">
                <span>Standard output</span>
                <pre>{result.stdout}</pre>
              </div>
            )}
            {result.stderr && (
              <div className="command-result__block">
                <span>Standard error</span>
                <pre>{result.stderr}</pre>
              </div>
            )}
            {!result.stdout && !result.stderr && <div className="command-result__empty">The command returned no output.</div>}
          </div>
        )}
      </div>
    </Modal>
  );
}
