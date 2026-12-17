import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { FlaskConical, Info, KeyRound, Monitor, Network, Radar, ShieldCheck, Terminal, X } from 'lucide-react';
import type { Scan } from '../../shared/types';
import { apiGet, apiPost, hostCountHint, isPrivateTarget, type CredentialsResponse } from '../lib/api';
import type { ScanPrefill } from '../lib/app-context';
import { Field, InlineNotice, Modal, Spinner, cx } from './ui';

type CollectorProtocol = 'snmp' | 'wmi' | 'ssh';

export const SCAN_PROFILES: { key: string; label: string; desc: string; protocols: CollectorProtocol[] }[] = [
  { key: 'deep', label: 'Deep inventory', desc: 'SNMP, WMI and SSH for complete hardware and OS facts', protocols: ['snmp', 'wmi', 'ssh'] },
  { key: 'quick', label: 'Quick sweep', desc: 'Network probe plus SNMP system group — fast and low impact', protocols: ['snmp'] },
  { key: 'windows-wmi', label: 'Windows fleet', desc: 'SNMP plus WMI for Windows workstations and servers', protocols: ['snmp', 'wmi'] },
  { key: 'network-snmp', label: 'Network gear', desc: 'SNMP system group plus SSH where port 22 is open', protocols: ['snmp', 'ssh'] },
  { key: 'linux-ssh', label: 'Linux servers', desc: 'SSH OS and hardware facts plus SNMP', protocols: ['snmp', 'ssh'] },
  { key: 'custom', label: 'Custom', desc: 'Pick the protocols yourself', protocols: ['snmp'] },
];

const PROTOCOL_META: { key: CollectorProtocol; label: string; desc: string; icon: typeof Network }[] = [
  { key: 'snmp', label: 'SNMP', desc: 'Switches, routers, printers, UPS and IoT', icon: Network },
  { key: 'wmi', label: 'WMI', desc: 'Windows OS, hardware, disks and uptime', icon: Monitor },
  { key: 'ssh', label: 'SSH', desc: 'Linux and macOS hosts, network appliances', icon: Terminal },
];

const PROTOCOL_HELP: Record<CollectorProtocol, { label: string; none: string }> = {
  snmp: { label: 'SNMP profile', none: 'None — try read-only community "public"' },
  wmi: { label: 'WMI profile', none: 'None — skip WMI collection' },
  ssh: { label: 'SSH profile', none: 'None — skip SSH collection' },
};

export function ScanModal({ open, prefill, onClose, onCreated }: { open: boolean; prefill?: ScanPrefill; onClose: () => void; onCreated: (scan: Scan) => void }) {
  const [name, setName] = useState(prefill?.name ?? '');
  const [mode, setMode] = useState<'live' | 'demo'>(prefill?.mode ?? 'live');
  const [target, setTarget] = useState(prefill?.target ?? '');
  const [profile, setProfile] = useState(prefill?.profile ?? 'quick');
  const [protocols, setProtocols] = useState<CollectorProtocol[]>(SCAN_PROFILES.find((p) => p.key === (prefill?.profile ?? 'quick'))?.protocols ?? ['snmp']);
  const [credentials, setCredentials] = useState<CredentialsResponse['items']>([]);
  const [selected, setSelected] = useState<Record<string, string>>({});
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    setError(null);
    apiGet<CredentialsResponse>('/api/credentials').then((res) => setCredentials(res.items)).catch(() => setCredentials([]));
  }, [open]);

  const hint = useMemo(() => hostCountHint(target), [target]);
  const activeProfile = SCAN_PROFILES.find((p) => p.key === profile) ?? SCAN_PROFILES[1];

  function pickProfile(key: string) {
    setProfile(key);
    const found = SCAN_PROFILES.find((p) => p.key === key);
    if (found && key !== 'custom') setProtocols(found.protocols);
  }

  function toggleProtocol(key: CollectorProtocol) {
    setProtocols((prev) => (prev.includes(key) ? prev.filter((p) => p !== key) : [...prev, key]));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!target.trim()) { setError('Enter a target IP address, range or CIDR block.'); return; }
    if (hint.error) { setError(hint.error); return; }
    if (!protocols.length) { setError('Select at least one collection protocol.'); return; }
    if (mode === 'live' && !authorized) { setError('Confirm you are authorized to scan this network.'); return; }
    if (mode === 'live' && !isPrivateTarget(target)) {
      setError('Live scans only target private networks (10/8, 172.16/12, 192.168/16, loopback or link-local). Switch to Demo lab to simulate another address.');
      return;
    }
    setSubmitting(true);
    try {
      const credentialIds = protocols.map((p) => selected[p]).filter(Boolean);
      const res = await apiPost<{ scan: Scan }>('/api/scans', {
        name: name.trim() || undefined,
        target: target.trim(),
        profile,
        mode,
        protocols,
        credentialIds,
      });
      onCreated(res.scan);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start the scan.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={() => { if (!submitting) onClose(); }}
      title="New discovery scan"
      subtitle="Find and inventory devices without installing an agent."
      icon={<Radar size={20} />}
      size="lg"
    >
      <form onSubmit={submit} className="scan-form">
        <div className="mode-switch" role="radiogroup" aria-label="Discovery mode">
          <button type="button" role="radio" aria-checked={mode === 'live'} className={cx('mode-option', mode === 'live' && 'mode-option--active')} onClick={() => setMode('live')}>
            <span className="mode-option__icon"><Radar size={18} /></span>
            <span>
              <strong>Live network</strong>
              <small>Sends read-only probes to hosts on your LAN.</small>
            </span>
            <span className="mode-option__check" aria-hidden="true" />
          </button>
          <button type="button" role="radio" aria-checked={mode === 'demo'} className={cx('mode-option', mode === 'demo' && 'mode-option--active')} onClick={() => setMode('demo')}>
            <span className="mode-option__icon"><FlaskConical size={18} /></span>
            <span>
              <strong>Demo lab</strong>
              <small>Simulates a scan and adds sample assets. Sends no packets.</small>
            </span>
            <span className="mode-option__check" aria-hidden="true" />
          </button>
        </div>

        {mode === 'demo' ? (
          <InlineNotice tone="warn" icon={<FlaskConical size={16} />}>
            Demo lab is for exploring Sightline. Results are synthetic and tagged <code>demo-lab</code>. No credentials are used and nothing is sent to the target.
          </InlineNotice>
        ) : (
          <InlineNotice tone="neutral" icon={<ShieldCheck size={16} />}>
            Live discovery sends read-only probes only: TCP connect checks, SNMP GETs and authenticated WMI/SSH inventory queries. No agents, no configuration changes.
          </InlineNotice>
        )}

        <div className="form-grid form-grid--2">
          <Field label="Scan name" hint="Optional. A clear name makes history easier to read.">
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder={mode === 'demo' ? 'e.g. Lab range — demo' : 'e.g. HQ user subnet — nightly'} maxLength={80} />
          </Field>
          <Field label="Profile" hint={activeProfile.desc}>
            <select className="select" value={profile} onChange={(e) => pickProfile(e.target.value)}>
              {SCAN_PROFILES.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}
            </select>
          </Field>
        </div>

        <Field
          label="Target range"
          required
          hint={hint.error ? undefined : !target ? 'IPv4 address, range (192.168.10.20-60) or CIDR block up to /24.' : hint.count > 0 ? `${hint.count.toLocaleString()} address${hint.count === 1 ? '' : 'es'} will be probed · TCP sweep covers 29 common service ports.` : undefined}
          error={hint.error}
        >
          <div className="input-with-icon">
            <Network size={16} />
            <input
              className="input mono"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="192.168.10.0/24"
              spellCheck={false}
              autoComplete="off"
            />
          </div>
        </Field>
        {mode === 'live' && target && !hint.error && !isPrivateTarget(target) && (
          <InlineNotice tone="error">Live scans are limited to private IPv4 networks. Use Demo lab mode to simulate public addresses.</InlineNotice>
        )}

        <div className="field">
          <span className="field__label">Collection protocols <span className="field__optional">TCP service probe always runs</span></span>
          <div className="protocol-grid">
            {PROTOCOL_META.map(({ key, label, desc, icon: Icon }) => {
              const active = protocols.includes(key);
              return (
                <button type="button" key={key} className={cx('protocol-toggle', active && 'protocol-toggle--active')} onClick={() => toggleProtocol(key)} aria-pressed={active}>
                  <span className="protocol-toggle__icon"><Icon size={17} /></span>
                  <span className="protocol-toggle__text"><strong>{label}</strong><small>{desc}</small></span>
                  <span className="protocol-toggle__check" aria-hidden="true">{active && <span />}</span>
                </button>
              );
            })}
          </div>
          {!protocols.length && <span className="field__error">Select at least one protocol.</span>}
        </div>

        {mode === 'live' && protocols.length > 0 && (
          <div className="cred-picker">
            <div className="cred-picker__head">
              <span><KeyRound size={14} /> Credential profiles</span>
              <span className="muted">Stored encrypted on the server · optional for SNMP (falls back to <code>public</code>)</span>
            </div>
            <div className="form-grid form-grid--3">
              {protocols.map((p) => {
                const options = credentials.filter((c) => c.protocol === p);
                return (
                  <Field key={p} label={PROTOCOL_HELP[p].label}>
                    <select className="select" value={selected[p] ?? ''} onChange={(e) => setSelected((prev) => ({ ...prev, [p]: e.target.value }))}>
                      <option value="">{PROTOCOL_HELP[p].none}</option>
                      {options.map((c) => <option key={c.id} value={c.id}>{c.name}{c.isDemo ? ' (sample)' : ''}</option>)}
                    </select>
                    {options.length === 0 && <span className="field__hint"><Link to="/integrations" onClick={onClose}>Add a profile in Integrations →</Link></span>}
                  </Field>
                );
              })}
            </div>
            {protocols.some((p) => credentials.find((c) => c.id === selected[p])?.isDemo) && (
              <InlineNotice tone="warn" icon={<Info size={15} />}>
                Sample profiles use placeholder secrets. They work in demo examples only; add a real credential profile in Integrations for live devices.
              </InlineNotice>
            )}
          </div>
        )}

        {mode === 'live' && (
          <label className="check-row">
            <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
            <span className="check-row__box" aria-hidden="true" />
            <span>I own this network or have written authorization to run read-only inventory probes on it.</span>
          </label>
        )}

        {error && <div className="form-error" role="alert"><X size={15} /> {error}</div>}

        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={submitting}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={submitting || (mode === 'live' && !authorized)}>
            {submitting ? <><Spinner size={15} /> Starting…</> : mode === 'demo' ? <><FlaskConical size={15} /> Run demo scan</> : <><Radar size={15} /> Start live scan</>}
          </button>
        </div>
      </form>
    </Modal>
  );
}

