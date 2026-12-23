import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { FlaskConical, KeyRound, Monitor, Network, Radar, Share2, ShieldCheck, Terminal } from 'lucide-react';
import type { Scan } from '../../shared/types';
import { apiGet, apiPost, hostCountHint, isPrivateTarget, scanTargetHint, type CredentialsResponse } from '../lib/api';
import type { ScanPrefill } from '../lib/app-context';
import { scrollModalToTop } from '../lib/modal-scroll';
import { DEFAULT_SCAN_PROTOCOLS, initialScanProfile, lastUsedWmiCredentialId, mergeCredentialSelection, normalizeCollectorProtocols, profileAfterProtocolToggle, toggleCollectorProtocol } from '../lib/scan-modal-defaults';
import { Field, InlineNotice, Modal, Spinner, cx } from './ui';

type CollectorProtocol = 'snmp' | 'lldp' | 'wmi' | 'ssh';

export const SCAN_PROFILES: { key: string; label: string; desc: string; protocols: CollectorProtocol[] }[] = [
  { key: 'deep', label: 'Deep inventory', desc: 'SNMP, WMI and SSH for complete hardware and OS facts', protocols: ['snmp', 'wmi', 'ssh'] },
  { key: 'quick', label: 'Quick sweep', desc: 'Network probe plus SNMP system group — fast and low impact', protocols: ['snmp'] },
  { key: 'windows-wmi', label: 'Windows fleet', desc: 'WMI for Windows workstations and servers', protocols: ['wmi'] },
  { key: 'network-snmp', label: 'Network gear', desc: 'SNMP system group plus SSH where port 22 is open', protocols: ['snmp', 'ssh'] },
  { key: 'lldp', label: 'LLDP topology', desc: 'SNMP system group plus LLDP neighbor tables for switches and EAPs', protocols: ['snmp', 'lldp'] },
  { key: 'linux-ssh', label: 'Linux servers', desc: 'SSH OS and hardware facts plus SNMP', protocols: ['snmp', 'ssh'] },
  { key: 'custom', label: 'Custom', desc: 'Pick the protocols yourself', protocols: ['snmp'] },
];

const PROTOCOL_META: { key: CollectorProtocol; label: string; desc: string; icon: typeof Network }[] = [
  { key: 'snmp', label: 'SNMP', desc: 'Switches, routers, printers, UPS and IoT', icon: Network },
  { key: 'lldp', label: 'LLDP topology', desc: 'Neighbor links from switches and EAPs over SNMP', icon: Share2 },
  { key: 'wmi', label: 'WMI', desc: 'Windows OS, hardware, disks and uptime', icon: Monitor },
  { key: 'ssh', label: 'SSH', desc: 'Linux and macOS hosts, network appliances', icon: Terminal },
];

const PROTOCOL_HELP: Record<CollectorProtocol, { label: string; none: string }> = {
  snmp: { label: 'SNMP profile', none: 'None — public community' },
  lldp: { label: 'SNMP profile (LLDP)', none: 'None — public community' },
  wmi: { label: 'WMI profile', none: 'None — skip WMI' },
  ssh: { label: 'SSH profile', none: 'None — skip SSH' },
};

export function ScanModal({ open, prefill, onClose, onCreated }: { open: boolean; prefill?: ScanPrefill; onClose: () => void; onCreated: (scan: Scan) => void }) {
  const prefillProtocols = normalizeCollectorProtocols(prefill?.protocols);
  const initialProfile = initialScanProfile(prefill?.profile, SCAN_PROFILES.map((p) => p.key));
  const requestedProfileProtocols = SCAN_PROFILES.find((p) => p.key === initialProfile)?.protocols ?? DEFAULT_SCAN_PROTOCOLS;
  const hasPrefillProtocols = prefillProtocols.length > 0;
  const initialProtocols = hasPrefillProtocols ? prefillProtocols : requestedProfileProtocols;
  const [name, setName] = useState(prefill?.name ?? '');
  const [mode, setMode] = useState<'live' | 'demo'>(prefill?.mode ?? 'live');
  const [target, setTarget] = useState(prefill?.target ?? '');
  const [profile, setProfile] = useState(initialProfile);
  const [protocols, setProtocols] = useState<CollectorProtocol[]>(initialProtocols);
  const [credentials, setCredentials] = useState<CredentialsResponse['items']>([]);
  const [selected, setSelected] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  useEffect(() => {
    if (!open) return;
    setError(null);
    setSelected({});
    let active = true;
    Promise.all([
      apiGet<CredentialsResponse>('/api/credentials').catch(() => ({ items: [], runtime: { wmi: { backend: null, command: null, note: '', setupCommand: null } } } as CredentialsResponse)),
      apiGet<{ items: Scan[] }>('/api/scans').catch(() => ({ items: [] as Scan[] })),
    ]).then(([credRes, scanRes]) => {
      if (!active) return;
      const live = credRes.items.filter((item) => !item.isDemo);
      setCredentials(live);
      const hasCredentialPrefill = prefill?.credentialIds !== undefined || prefill?.protocols !== undefined;
      if (hasCredentialPrefill) {
        setSelected((prev) => mergeCredentialSelection(live, initialProtocols, prefill?.credentialIds, prev));
        return;
      }
      const lastUsedId = lastUsedWmiCredentialId(live, scanRes.items);
      if (lastUsedId) setSelected((prev) => ({ ...prev, wmi: prev.wmi || lastUsedId }));
    });
    return () => { active = false; };
  }, [open]);

  const hint = useMemo(() => hostCountHint(target), [target]);
  const activeProfile = SCAN_PROFILES.find((p) => p.key === profile) ?? SCAN_PROFILES[1];
  const credentialProtocols = Array.from(new Set(protocols.map((p) => (p === 'lldp' ? 'snmp' : p) as CollectorProtocol)));

  function pickProfile(key: string) {
    setProfile(key);
    const found = SCAN_PROFILES.find((p) => p.key === key);
    if (found && key !== 'custom') setProtocols(found.protocols);
  }

  function toggleProtocol(key: CollectorProtocol) {
    let nextProtocols = toggleCollectorProtocol(protocols, key);
    // LLDP neighbor tables are read over SNMP, so keep SNMP selected with LLDP.
    if (nextProtocols.includes('lldp') && !nextProtocols.includes('snmp')) {
      nextProtocols = normalizeCollectorProtocols([...nextProtocols, 'snmp']);
    }
    const active = SCAN_PROFILES.find((p) => p.key === profile);
    if (active) setProfile(profileAfterProtocolToggle(profile, active.protocols, nextProtocols));
    setProtocols(nextProtocols);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!target.trim()) { showError('Enter a target IP address, hostname, range or CIDR block.'); return; }
    if (hint.error) { showError(hint.error); return; }
    if (!protocols.length) { showError('Select at least one collection protocol.'); return; }
    if (mode === 'live' && !hint.hostname && !isPrivateTarget(target)) {
      showError('Live scans only target private networks (10/8, 172.16/12, 192.168/16, loopback or link-local). Switch to Demo lab to simulate another address.');
      return;
    }
    setSubmitting(true);
    try {
      const credentialIds = credentialProtocols.map((p) => selected[p]).filter(Boolean);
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
      showError(err instanceof Error ? err.message : 'Could not start the scan.');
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
      <form ref={formRef} onSubmit={submit} className="scan-form">
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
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
            Live discovery sends read-only probes only: TCP connect checks, SNMP GETs and authenticated WMI/SSH inventory queries. Windows scans deploy a temporary local scanner service that removes itself when finished.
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
          label="Target"
          required
          hint={scanTargetHint(target)}
          error={hint.error}
        >
          <div className="input-with-icon">
            <Network size={16} />
            <input
              className="input mono"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="192.168.10.0/24 or host"
              maxLength={253}
              spellCheck={false}
              autoComplete="off"
            />
          </div>
        </Field>
        {mode === 'live' && target && !hint.error && !hint.hostname && !isPrivateTarget(target) && (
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
              {credentialProtocols.map((p) => {
                const options = credentials.filter((c) => c.protocol === p);
                return (
                  <Field key={p} label={PROTOCOL_HELP[p].label}>
                    <select className="select" value={selected[p] ?? ''} onChange={(e) => setSelected((prev) => ({ ...prev, [p]: e.target.value }))}>
                      <option value="">{PROTOCOL_HELP[p].none}</option>
                      {options.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                    </select>
                    {options.length === 0 && <span className="field__hint"><Link to="/integrations" onClick={onClose}>Add a profile in Integrations →</Link></span>}
                  </Field>
                );
              })}
            </div>
          </div>
        )}

        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={submitting}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={submitting}>
            {submitting ? <><Spinner size={15} /> Starting…</> : mode === 'demo' ? <><FlaskConical size={15} /> Run demo scan</> : <><Radar size={15} /> Start live scan</>}
          </button>
        </div>
      </form>
    </Modal>
  );
}

