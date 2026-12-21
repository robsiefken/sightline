import { useEffect, useRef, useState } from 'react';
import {
  Activity, Check, CheckCircle2, Cloud, Eye, FlaskConical, KeyRound, Lock, Monitor, Network, Plus, Radar,
  RefreshCw, ShieldCheck, Terminal, Trash2, TriangleAlert, XCircle,
} from 'lucide-react';
import { isPrivateIp, isValidHostname, isValidHostTarget } from '../../shared/network';
import type { CloudAccount, CloudProvider, Credential } from '../../shared/types';
import { apiDelete, apiGet, apiPost, formatDate, timeAgo, type CloudResponse, type CredentialsResponse, type RuntimeInfo } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { scrollModalToTop } from '../lib/modal-scroll';
import { ConfirmDialog, EmptyState, Field, InlineNotice, Modal, PageSkeleton, Spinner, cx } from '../components/ui';

const PROTOCOL_CARDS: { key: 'snmp' | 'ssh' | 'wmi'; name: string; kicker: string; icon: typeof Network; desc: string; addLabel: string; note: string }[] = [
  {
    key: 'snmp', name: 'SNMP', kicker: 'SNMP v2c & v3', icon: Network, addLabel: 'Add SNMP profile',
    desc: 'Pulls system identity, uptime and location from switches, routers, firewalls, printers, UPS units and IoT devices.',
    note: 'Read-only profiles. When no profile is selected for a scan, Sightline tries community "public" once and logs it.',
  },
  {
    key: 'wmi', name: 'WMI', kicker: 'Windows Management Instrumentation', icon: Monitor, addLabel: 'Add WMI profile',
    desc: 'Deploys a temporary local scanner service that collects OS build, hardware model, serial, CPU, memory, disk and uptime, then removes itself.',
    note: 'The account needs local administrator rights on Windows targets. The scanner returns data to Sightline and removes its service and files.',
  },
  {
    key: 'ssh', name: 'SSH', kicker: 'Secure Shell', icon: Terminal, addLabel: 'Add SSH profile',
    desc: 'Reads OS release, CPU, memory, disks, vendor and serial from Linux and macOS hosts, and opens network appliances.',
    note: 'Runs read-only inventory utilities only (hostname, uname, lscpu, /etc/os-release, df, dmidecode).',
  },
];

const PROVIDER_META: Record<CloudProvider, { name: string; short: string; color: string; bg: string; desc: string; permissions: string }> = {
  aws: { name: 'Amazon Web Services', short: 'AWS', color: '#7a3c00', bg: '#ffb648', desc: 'EC2 instances across one or more regions, including public security-group exposure.', permissions: 'Read-only IAM permissions: ec2:DescribeInstances, ec2:DescribeSecurityGroups, ec2:DescribeRegions.' },
  azure: { name: 'Microsoft Azure', short: 'AZ', color: '#ffffff', bg: '#2f7ce0', desc: 'Virtual machines, NICs and public IP addresses in a subscription, filtered by region.', permissions: 'Reader role at subscription scope, or Microsoft.Compute/virtualMachines/read and Microsoft.Network/networkInterfaces/read.' },
  gcp: { name: 'Google Cloud', short: 'GCP', color: '#1f2937', bg: '#f4c84a', desc: 'Compute Engine instances across every zone in a project, including external IP exposure.', permissions: 'Role roles/compute.viewer on the project, with a read-only service account key.' },
};

const KIND_LABELS: Record<Credential['kind'], { name: string; tag: string }> = {
  snmp_v2c: { name: 'SNMP v2c', tag: 'Community' },
  snmp_v3: { name: 'SNMP v3', tag: 'User + auth/priv' },
  ssh_key: { name: 'SSH private key', tag: 'Ed25519 / RSA' },
  ssh_password: { name: 'SSH password', tag: 'Username + password' },
  wmi: { name: 'WMI', tag: 'Domain or local user' },
};

function ProviderMark({ provider, size = 'md' }: { provider: CloudProvider; size?: 'md' | 'lg' }) {
  const meta = PROVIDER_META[provider];
  return <span className={cx('provider-mark', `provider-mark--${size}`)} style={{ background: meta.bg, color: meta.color }}>{meta.short}</span>;
}

export function Integrations() {
  const { toast, refreshTick, bumpRefresh, can } = useAppActions();
  const canManage = can('integrations.manage');
  const [credentials, setCredentials] = useState<Credential[]>([]);
  const [clouds, setClouds] = useState<CloudAccount[]>([]);
  const [runtime, setRuntime] = useState<RuntimeInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [credModal, setCredModal] = useState<{ open: boolean; protocol?: 'snmp' | 'ssh' | 'wmi'; key: number }>({ open: false, key: 0 });
  const [testCred, setTestCred] = useState<Credential | null>(null);
  const [cloudModalOpen, setCloudModalOpen] = useState(false);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ kind: 'credential'; cred: Credential } | { kind: 'cloud'; account: CloudAccount } | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const deletingTarget = !!deleteTarget && deletingId === (deleteTarget.kind === 'credential' ? deleteTarget.cred.id : deleteTarget.account.id);

  function load() {
    setError(null);
    Promise.all([apiGet<CredentialsResponse>('/api/credentials'), apiGet<CloudResponse>('/api/cloud')])
      .then(([credRes, cloudRes]) => {
        setCredentials(credRes.items);
        setClouds(cloudRes.items);
        setRuntime(credRes.runtime);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load integrations.'))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshTick]);

  async function deleteCredential(cred: Credential) {
    setDeletingId(cred.id);
    setDeleteError(null);
    try {
      await apiDelete(`/api/credentials/${cred.id}`);
      setCredentials((prev) => prev.filter((c) => c.id !== cred.id));
      setDeleteTarget(null);
      toast('Credential profile deleted.', 'success');
      bumpRefresh();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not delete the profile.';
      setDeleteError(message);
      toast(message, 'error');
    } finally {
      setDeletingId(null);
    }
  }

  async function deleteCloud(account: CloudAccount) {
    setDeletingId(account.id);
    setDeleteError(null);
    try {
      await apiDelete(`/api/cloud/${account.id}`);
      setClouds((prev) => prev.filter((c) => c.id !== account.id));
      setDeleteTarget(null);
      toast('Cloud account removed. Its assets remain in the inventory.', 'success');
      bumpRefresh();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not remove the account.';
      setDeleteError(message);
      toast(message, 'error');
    } finally {
      setDeletingId(null);
    }
  }

  async function syncCloud(account: CloudAccount) {
    setSyncingId(account.id);
    try {
      const res = await apiPost<{ ok: boolean; discovered: number; updated: number; total: number; notes: string[] }>(`/api/cloud/${account.id}/sync`, {});
      toast(`${account.name} synced · ${res.discovered} new, ${res.updated} refreshed, ${res.total} in inventory.${res.notes.length ? ` ${res.notes[res.notes.length - 1]}` : ''}`, 'success');
      bumpRefresh();
      load();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Cloud sync failed.', 'error');
      bumpRefresh();
      load();
    } finally {
      setSyncingId(null);
    }
  }

  const wmiRuntime = runtime?.wmi;
  const realCount = credentials.filter((c) => !c.isDemo).length;

  if (loading && !credentials.length) return <PageSkeleton rows={3} />;

  return (
    <div className="page-stack integrations">
      <div className="page-head">
        <div>
          <div className="eyebrow">Integrations <span className="eyebrow__sep">/</span> Collectors &amp; clouds</div>
          <h1>Integrations</h1>
          <p className="page-sub">Give Sightline read-only access to your network devices, Windows fleet and cloud accounts. No permanent agents.</p>
        </div>
        {canManage && (
          <div className="page-head__actions">
            <button type="button" className="btn btn--secondary" onClick={() => setCloudModalOpen(true)}><Cloud size={15} /> Connect cloud account</button>
            <button type="button" className="btn btn--primary" onClick={() => setCredModal((prev) => ({ open: true, key: prev.key + 1 }))}><Plus size={16} /> Add credential</button>
          </div>
        )}
      </div>

      {error && <InlineNotice tone="error">{error} <button className="link-btn" onClick={load}>Try again</button></InlineNotice>}

      <div className="integration-summary">
        <div className="integration-summary__item"><KeyRound size={16} /><span><b>{credentials.length}</b> credential profiles</span></div>
        <div className="integration-summary__item"><Cloud size={16} /><span><b>{clouds.filter((c) => !c.isDemo).length}</b> live cloud account{clouds.filter((c) => !c.isDemo).length === 1 ? '' : 's'}</span></div>
        <div className="integration-summary__item"><Lock size={16} /><span>All secrets encrypted with AES-256-GCM at rest</span></div>
        {realCount === 0 && credentials.some((c) => c.isDemo) && <span className="pill pill--amber"><FlaskConical size={12} /> Sample profiles only — add a real profile for live devices</span>}
      </div>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Protocol collectors</h2>
            <p className="page-sub">Sightline queries devices with the access they already expose. Nothing is installed on a target.</p>
          </div>
        </div>
        <div className="collector-grid">
          {PROTOCOL_CARDS.map((card) => {
            const Icon = card.icon;
            const items = credentials.filter((c) => c.protocol === card.key);
            const hasReal = items.some((c) => !c.isDemo);
            const wmiNeedsTransport = card.key === 'wmi' && !!wmiRuntime && !wmiRuntime.backend;
            return (
              <article className="card collector-card" key={card.key}>
                <div className="collector-card__head">
                  <span className={cx('collector-icon', `collector-icon--${card.key}`)}><Icon size={20} /></span>
                  <div className="collector-card__title">
                    <h3>{card.name}</h3>
                    <span>{card.kicker}</span>
                  </div>
                  <span className={cx('pill', wmiNeedsTransport ? 'pill--amber' : hasReal ? 'pill--ok' : items.length ? 'pill--amber' : 'pill--neutral')}>
                    {wmiNeedsTransport ? 'Needs transport' : hasReal ? 'Ready' : items.length ? 'Sample only' : 'Needs profile'}
                  </span>
                </div>
                <p className="collector-card__desc">{card.desc}</p>

                {card.key === 'wmi' && wmiRuntime && (
                  wmiRuntime.backend ? (
                    <div className="dep-banner dep-banner--ok"><CheckCircle2 size={15} /><span><b>WMI transport ready</b> · {wmiRuntime.note}</span></div>
                  ) : (
                    <div className="dep-banner dep-banner--warn">
                      <TriangleAlert size={16} />
                      <div className="dep-banner__body">
                        <b>WMI transport is not installed on this server.</b>
                        <p>{wmiRuntime.note}</p>
                        {wmiRuntime.setupCommand && (
                          <div className="dep-banner__cmd-row">
                            <span>Run in the Sightline folder:</span>
                            <code className="dep-banner__cmd">{wmiRuntime.setupCommand}</code>
                          </div>
                        )}
                      </div>
                    </div>
                  )
                )}

                <div className="cred-list">
                  {items.length === 0 ? (
                    <div className="cred-empty">No {card.name} profiles yet.</div>
                  ) : items.map((cred) => (
                    <div className="cred-row" key={cred.id}>
                      <span className="cred-row__icon"><KeyRound size={15} /></span>
                      <div className="cred-row__main">
                        <div className="cred-row__name">
                          <strong>{cred.name}</strong>
                          {cred.isDemo && <span className="mini-tag mini-tag--amber">Sample</span>}
                          {!cred.isDemo && cred.lastTestStatus === 'ok' && <span className="mini-tag mini-tag--ok"><Check size={10} /> Tested</span>}
                          {!cred.isDemo && cred.lastTestStatus === 'failed' && <span className="mini-tag mini-tag--danger">Test failed</span>}
                        </div>
                        <span className="cred-row__summary">{cred.summary}</span>
                        <span className="cred-row__meta">
                          {cred.hostHint && <span className="mono">{cred.hostHint}</span>}
                          {cred.username && <span>{cred.username}</span>}
                          {cred.lastUsedAt && <span>Used {timeAgo(cred.lastUsedAt)}</span>}
                        </span>
                      </div>
                      {canManage && (
                        <div className="cred-row__actions">
                          {!cred.isDemo && <button type="button" className="btn btn--ghost btn--xs" onClick={() => setTestCred(cred)}><Activity size={13} /> Test</button>}
                          <button type="button" className="icon-btn icon-btn--sm" onClick={() => { setDeleteError(null); setDeleteTarget({ kind: 'credential', cred }); }} disabled={deletingId === cred.id} aria-label={`Delete ${cred.name}`}>{deletingId === cred.id ? <Spinner size={13} /> : <Trash2 size={14} />}</button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                <div className="collector-card__foot">
                  <p className="collector-card__note">{card.note}</p>
                  {canManage && (
                    <button type="button" className="btn btn--secondary btn--block" onClick={() => setCredModal((prev) => ({ open: true, protocol: card.key, key: prev.key + 1 }))}>
                      <Plus size={15} /> {card.addLabel}
                    </button>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      </section>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Cloud accounts</h2>
            <p className="page-sub">Sync servers and exposure facts from AWS, Azure and Google Cloud with read-only credentials.</p>
          </div>
          {canManage && <button type="button" className="btn btn--secondary" onClick={() => setCloudModalOpen(true)}><Plus size={15} /> Connect account</button>}
        </div>
        {clouds.length === 0 ? (
          <div className="card">
            <EmptyState icon={<Cloud size={28} />} title="No cloud accounts connected" description="Connect AWS, Azure or Google Cloud with a read-only role. Instances appear in the same inventory as your network devices." action={canManage ? <button type="button" className="btn btn--primary" onClick={() => setCloudModalOpen(true)}><Plus size={15} /> Connect cloud account</button> : undefined} />
          </div>
        ) : (
          <div className="cloud-grid">
            {clouds.map((account) => {
              const meta = PROVIDER_META[account.provider];
              const syncing = syncingId === account.id || account.status === 'syncing';
              return (
                <article className={cx('card cloud-card', account.status === 'error' && 'cloud-card--error')} key={account.id}>
                  <div className="cloud-card__head">
                    <ProviderMark provider={account.provider} size="lg" />
                    <div className="cloud-card__title">
                      <h3>{account.name}</h3>
                      <span>{meta.name} <span className="cloud-card__id mono">· {account.accountId.length > 28 ? `${account.accountId.slice(0, 26)}…` : account.accountId}</span></span>
                    </div>
                    <span className={cx('pill', account.isDemo ? 'pill--amber' : account.status === 'error' ? 'pill--danger' : account.status === 'syncing' ? 'pill--info' : 'pill--ok')}>
                      {syncing ? <><Spinner size={11} /> Syncing</> : account.status === 'error' ? <><XCircle size={12} /> Sync error</> : account.isDemo ? <><FlaskConical size={12} /> Sample</> : <><span className="pulse-dot" /> Connected</>}
                    </span>
                  </div>

                  <div className="cloud-card__desc">
                    <p>{meta.desc}</p>
                    <div className="cloud-card__regions">
                      <span className="micro-label">Regions</span>
                      {(account.regions.length ? account.regions : ['all regions']).map((r) => <span className="region-chip mono" key={r}>{r}</span>)}
                    </div>
                  </div>

                  {account.lastError && account.status === 'error' && (
                    <div className="cloud-card__error"><TriangleAlert size={14} /><span>{account.lastError}</span></div>
                  )}
                  {account.isDemo && (
                    <div className="cloud-card__sample"><FlaskConical size={14} /><span>Sample account. Add a real account to sync live inventory.</span></div>
                  )}

                  <div className="cloud-card__stats">
                    <div><span className="micro-label">In inventory</span><strong>{account.assetCount}</strong><small>asset{account.assetCount === 1 ? '' : 's'}</small></div>
                    <div><span className="micro-label">Last sync</span><strong>{account.lastSync ? timeAgo(account.lastSync) : 'Never'}</strong><small>{account.lastSync ? formatDate(account.lastSync) : 'Not synced yet'}</small></div>
                    <div><span className="micro-label">Access</span><strong>{account.summary.split(' · ')[0]}</strong><small title={account.summary}>{account.summary}</small></div>
                  </div>

                  {canManage && (
                    <div className="cloud-card__foot">
                      <button type="button" className="btn btn--secondary btn--sm" disabled={account.isDemo || syncing} onClick={() => syncCloud(account)} title={account.isDemo ? 'Sample accounts cannot be synced. Add a real account with read-only credentials.' : 'Pull fresh inventory from this provider'}>
                        {syncing ? <Spinner size={13} /> : <RefreshCw size={14} />} {syncing ? 'Syncing…' : 'Sync now'}
                      </button>
                      <button type="button" className="btn btn--ghost btn--sm btn--danger-text" onClick={() => { setDeleteError(null); setDeleteTarget({ kind: 'cloud', account }); }} disabled={deletingId === account.id}>
                        {deletingId === account.id ? <Spinner size={13} /> : <Trash2 size={14} />} Remove
                      </button>
                    </div>
                  )}
                </article>
              );
            })}
            {canManage && (
              <button type="button" className="cloud-add-tile" onClick={() => setCloudModalOpen(true)}>
                <span className="cloud-add-tile__icon"><Plus size={20} /></span>
                <strong>Connect another cloud</strong>
                <span>AWS · Azure · Google Cloud</span>
              </button>
            )}
          </div>
        )}
      </section>

      <section className="trust-band">
        <div className="trust-item">
          <span className="trust-item__icon"><Lock size={18} /></span>
          <div><strong>Secrets stay on the server</strong><p>Credentials are encrypted with AES-256-GCM before they touch the database. The API never returns a secret after saving.</p></div>
        </div>
        <div className="trust-item">
          <span className="trust-item__icon"><Eye size={18} /></span>
          <div><strong>Read-only collection</strong><p>SNMP GETs, WMI queries, read-only SSH commands and cloud describe calls. Windows scans deploy a temporary local scanner service that removes itself when finished.</p></div>
        </div>
        <div className="trust-item">
          <span className="trust-item__icon"><Radar size={18} /></span>
          <div><strong>No permanent agents</strong><p>Nothing stays installed on servers, workstations or network gear. The temporary Windows scanner service and its files are removed after each scan.</p></div>
        </div>
      </section>

      {canManage && credModal.open && (
        <CredentialModal
          key={credModal.key}
          initialProtocol={credModal.protocol}
          onClose={() => setCredModal((prev) => ({ ...prev, open: false }))}
          onSaved={(cred) => {
            setCredentials((prev) => [...prev, cred]);
            setCredModal((prev) => ({ ...prev, open: false }));
            toast('Credential profile saved. Secrets are encrypted at rest.', 'success');
            bumpRefresh();
          }}
        />
      )}
      {canManage && testCred && (
        <TestModal
          credential={testCred}
          onClose={() => setTestCred(null)}
          onDone={() => { load(); bumpRefresh(); }}
        />
      )}
      {canManage && cloudModalOpen && (
        <CloudModal
          onClose={() => setCloudModalOpen(false)}
          onCreated={(account) => {
            setClouds((prev) => [...prev, account]);
            setCloudModalOpen(false);
            toast('Cloud account connected. Use "Sync now" to pull instances.', 'success');
            bumpRefresh();
          }}
        />
      )}
      {canManage && deleteTarget && (
        <ConfirmDialog
          open
          onClose={() => { if (!deletingTarget) { setDeleteTarget(null); setDeleteError(null); } }}
          title={deleteTarget.kind === 'credential' ? 'Delete credential profile' : 'Remove cloud account'}
          subtitle={deleteTarget.kind === 'credential' ? deleteTarget.cred.name : deleteTarget.account.name}
          icon={<Trash2 size={20} />}
          confirmIcon={<Trash2 size={14} />}
          confirmLabel={deleteTarget.kind === 'credential' ? 'Delete profile' : 'Remove account'}
          busyLabel={deleteTarget.kind === 'credential' ? 'Deleting…' : 'Removing…'}
          busy={deletingTarget}
          error={deleteError}
          onConfirm={() => {
            if (deleteTarget.kind === 'credential') void deleteCredential(deleteTarget.cred);
            else void deleteCloud(deleteTarget.account);
          }}
        >
          {deleteTarget.kind === 'credential' ? (
            <InlineNotice tone="warn">
              Scans that use <strong>{deleteTarget.cred.name}</strong> will fall back to unauthenticated discovery. This cannot be undone.
            </InlineNotice>
          ) : (
            <InlineNotice tone="warn">
              Sightline will stop syncing <strong>{deleteTarget.account.name}</strong>. Existing assets stay in the inventory.
            </InlineNotice>
          )}
        </ConfirmDialog>
      )}
    </div>
  );
}

// ── Credential modal ─────────────────────────────────────────

type CredValues = {
  name: string; hostHint: string; port: string; username: string; community: string; securityLevel: string;
  authProtocol: string; authKey: string; privProtocol: string; privKey: string; privateKey: string; passphrase: string;
  password: string; domain: string;
};

function CredentialModal({ initialProtocol, onClose, onSaved }: { initialProtocol?: 'snmp' | 'ssh' | 'wmi'; onClose: () => void; onSaved: (cred: Credential) => void }) {
  const initialKind: Credential['kind'] = initialProtocol === 'snmp' ? 'snmp_v2c' : initialProtocol === 'ssh' ? 'ssh_key' : initialProtocol === 'wmi' ? 'wmi' : 'snmp_v2c';
  const [kind, setKind] = useState<Credential['kind']>(initialKind);
  const [v, setV] = useState<CredValues>({
    name: '', hostHint: '', port: initialProtocol === 'ssh' ? '22' : initialProtocol === 'wmi' ? '' : '161', username: '',
    community: '', securityLevel: 'authPriv', authProtocol: 'sha256', authKey: '', privProtocol: 'aes', privKey: '',
    privateKey: '', passphrase: '', password: '', domain: '',
  });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  function set<K extends keyof CredValues>(key: K, value: CredValues[K]) {
    setV((prev) => ({ ...prev, [key]: value }));
  }

  function pickKind(next: Credential['kind']) {
    setKind(next);
    setError(null);
    setV((prev) => ({
      ...prev,
      port: next === 'snmp_v2c' || next === 'snmp_v3' ? '161' : next === 'wmi' ? '' : '22',
    }));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!v.name.trim()) { showError('Give this profile a name, for example "Core switches — SNMPv3".'); return; }
    const fields: Record<string, string> = {};
    const secret: Record<string, string> = {};
    if (kind === 'snmp_v2c') {
      fields.port = v.port || '161';
      secret.community = v.community;
    } else if (kind === 'snmp_v3') {
      fields.port = v.port || '161';
      fields.securityLevel = v.securityLevel;
      fields.authProtocol = v.authProtocol;
      fields.privProtocol = v.privProtocol;
      secret.authKey = v.authKey;
      secret.privKey = v.privKey;
    } else if (kind === 'ssh_password') {
      fields.port = v.port || '22';
      secret.password = v.password;
    } else if (kind === 'ssh_key') {
      fields.port = v.port || '22';
      secret.privateKey = v.privateKey;
      secret.passphrase = v.passphrase;
    } else {
      fields.domain = v.domain;
      secret.password = v.password;
    }
    setSaving(true);
    try {
      const res = await apiPost<{ credential: Credential }>('/api/credentials', {
        name: v.name.trim(),
        kind,
        hostHint: v.hostHint.trim() || null,
        username: v.username.trim() || null,
        fields,
        secret,
      });
      onSaved(res.credential);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not save the profile.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal open onClose={() => { if (!saving) onClose(); }} title="Add a credential profile" subtitle="Secrets are encrypted before storage and never shown again." icon={<KeyRound size={20} />} size="md">
      <form ref={formRef} onSubmit={submit} className="scan-form">
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <div className="field">
          <span className="field__label">Credential type</span>
          <div className="kind-picker">
            {(Object.keys(KIND_LABELS) as Credential['kind'][]).map((k) => (
              <button type="button" key={k} className={cx('kind-option', kind === k && 'kind-option--active')} onClick={() => pickKind(k)} aria-pressed={kind === k}>
                <strong>{KIND_LABELS[k].name}</strong>
                <small>{KIND_LABELS[k].tag}</small>
              </button>
            ))}
          </div>
        </div>

        <div className="form-grid form-grid--2">
          <Field label="Profile name" required hint="Shown when you pick credentials for a scan.">
            <input className="input" value={v.name} onChange={(e) => set('name', e.target.value)} placeholder={kind.startsWith('snmp') ? 'e.g. Core switches — SNMPv3' : kind === 'wmi' ? 'e.g. Windows fleet — WMI' : 'e.g. Linux fleet — SSH key'} maxLength={80} autoFocus />
          </Field>
          <Field label="Host hint (optional)" hint="Target IP, hostname, FQDN, subnet or label. Used to prefill connection tests.">
            <input className="input mono" value={v.hostHint} onChange={(e) => set('hostHint', e.target.value)} placeholder="10.20.0.21, server.example.local or 10.20.0.0/24" maxLength={253} />
          </Field>
        </div>

        {kind === 'snmp_v2c' && (
          <div className="form-grid form-grid--2">
            <Field label="Community string" required hint="Use a unique read-only community, not the vendor default.">
              <input className="input" type="password" value={v.community} onChange={(e) => set('community', e.target.value)} placeholder="Read-only community" autoComplete="new-password" />
            </Field>
            <Field label="UDP port">
              <input className="input mono" value={v.port} onChange={(e) => set('port', e.target.value)} placeholder="161" inputMode="numeric" />
            </Field>
          </div>
        )}

        {kind === 'snmp_v3' && (
          <>
            <div className="form-grid form-grid--3">
              <Field label="Username" required><input className="input" value={v.username} onChange={(e) => set('username', e.target.value)} placeholder="sightline-ro" autoComplete="off" /></Field>
              <Field label="Security level">
                <select className="select" value={v.securityLevel} onChange={(e) => set('securityLevel', e.target.value)}>
                  <option value="authPriv">authPriv (recommended)</option>
                  <option value="authNoPriv">authNoPriv</option>
                  <option value="noAuthNoPriv">noAuthNoPriv</option>
                </select>
              </Field>
              <Field label="UDP port"><input className="input mono" value={v.port} onChange={(e) => set('port', e.target.value)} placeholder="161" inputMode="numeric" /></Field>
            </div>
            {v.securityLevel !== 'noAuthNoPriv' && (
              <div className="form-grid form-grid--2">
                <Field label="Authentication protocol"><select className="select" value={v.authProtocol} onChange={(e) => set('authProtocol', e.target.value)}><option value="sha256">SHA-256</option><option value="sha512">SHA-512</option><option value="sha">SHA-1</option><option value="md5">MD5</option></select></Field>
                <Field label="Authentication key" required><input className="input" type="password" value={v.authKey} onChange={(e) => set('authKey', e.target.value)} placeholder="At least 8 characters" autoComplete="new-password" /></Field>
              </div>
            )}
            {v.securityLevel === 'authPriv' && (
              <div className="form-grid form-grid--2">
                <Field label="Privacy protocol"><select className="select" value={v.privProtocol} onChange={(e) => set('privProtocol', e.target.value)}><option value="aes">AES-128</option><option value="aes256b">AES-256</option><option value="des">DES</option></select></Field>
                <Field label="Privacy key" required><input className="input" type="password" value={v.privKey} onChange={(e) => set('privKey', e.target.value)} placeholder="Encryption passphrase" autoComplete="new-password" /></Field>
              </div>
            )}
          </>
        )}

        {(kind === 'ssh_key' || kind === 'ssh_password') && (
          <div className="form-grid form-grid--2">
            <Field label="Username" required><input className="input" value={v.username} onChange={(e) => set('username', e.target.value)} placeholder="inventory" autoComplete="off" /></Field>
            <Field label="TCP port"><input className="input mono" value={v.port} onChange={(e) => set('port', e.target.value)} placeholder="22" inputMode="numeric" /></Field>
          </div>
        )}
        {kind === 'ssh_key' && (
          <>
            <Field label="Private key" required hint="Paste an OpenSSH or PEM private key. The matching public key must be in the target's authorized_keys.">
              <textarea className="textarea mono" rows={5} value={v.privateKey} onChange={(e) => set('privateKey', e.target.value)} placeholder={'-----BEGIN OPENSSH PRIVATE KEY-----\n…\n-----END OPENSSH PRIVATE KEY-----'} spellCheck={false} autoComplete="off" />
            </Field>
            <Field label="Key passphrase" hint="Leave empty if the key has no passphrase.">
              <input className="input" type="password" value={v.passphrase} onChange={(e) => set('passphrase', e.target.value)} placeholder="Optional passphrase" autoComplete="new-password" />
            </Field>
          </>
        )}
        {kind === 'ssh_password' && (
          <Field label="Password" required hint="Use a dedicated read-only account where possible.">
            <input className="input" type="password" value={v.password} onChange={(e) => set('password', e.target.value)} placeholder="SSH password" autoComplete="new-password" />
          </Field>
        )}

        {kind === 'wmi' && (
          <>
            <div className="form-grid form-grid--2">
              <Field label="Domain (optional)" hint="Domain account: enter the domain. Target local account: enter the target computer name."><input className="input" value={v.domain} onChange={(e) => set('domain', e.target.value)} placeholder="MERIDIAN" autoComplete="off" /></Field>
              <Field label="Username" required><input className="input" value={v.username} onChange={(e) => set('username', e.target.value)} placeholder="svc_inventory" autoComplete="off" /></Field>
            </div>
            <Field label="Password" required hint="Use a local administrator account on Windows targets. The password is stored encrypted.">
              <input className="input" type="password" value={v.password} onChange={(e) => set('password', e.target.value)} placeholder="Service account password" autoComplete="new-password" />
            </Field>
          </>
        )}

        <InlineNotice tone="neutral" icon={<ShieldCheck size={15} />}>
          {kind.startsWith('snmp') ? 'SNMP profiles should be read-only. Sightline only sends GET requests for the MIB-II system group.' : kind === 'wmi' ? 'Windows scans deploy a temporary local scanner service that runs CIM queries, posts inventory data to Sightline, then removes its service and files.' : 'SSH collection runs one read-only shell script that prints OS, CPU, memory, disk, vendor, model and serial. No files are changed.'}
        </InlineNotice>

        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>{saving ? <><Spinner size={15} /> Encrypting…</> : <><Lock size={15} /> Save encrypted profile</>}</button>
        </div>
      </form>
    </Modal>
  );
}

// ── Connection test modal ────────────────────────────────────

function TestModal({ credential, onClose, onDone }: { credential: Credential; onClose: () => void; onDone: () => void }) {
  const [host, setHost] = useState(credential.hostHint && isValidHostTarget(credential.hostHint) ? credential.hostHint : '');
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  const protocolName = credential.protocol.toUpperCase();
  const hostnameTarget = isValidHostname(host);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    const target = host.trim();
    if (!isValidHostTarget(target)) { setResult({ ok: false, message: 'Enter a valid IPv4 address, hostname or FQDN to test against.' }); return; }
    if (!isValidHostname(target) && !isPrivateIp(target)) {
      setResult({ ok: false, message: 'Credential tests are limited to private networks (10/8, 172.16/12, 192.168/16), loopback and link-local ranges. Hostnames must resolve to private IPv4 addresses.' });
      return;
    }
    setRunning(true);
    setResult(null);
    try {
      const res = await apiPost<{ ok: boolean; message: string }>(`/api/credentials/${credential.id}/test`, { host: target });
      setResult(res);
      onDone();
    } catch (err) {
      setResult({ ok: false, message: err instanceof Error ? err.message : 'Connection test failed.' });
    } finally {
      setRunning(false);
    }
  }

  return (
    <Modal open onClose={() => { if (!running) onClose(); }} title={`Test ${protocolName} profile`} subtitle={credential.name} icon={<Activity size={20} />} size="sm">
      <form onSubmit={run} className="scan-form">
        <InlineNotice tone="neutral">
          Sightline will open one short, read-only {protocolName} session to the target below. Use a host you are authorized to query.
        </InlineNotice>
        <Field label="Target IP address or hostname" required hint={hostnameTarget ? 'Hostname or FQDN will be resolved on the server. Tests must resolve to private IPv4 addresses.' : credential.hostHint ? `Host hint on this profile: ${credential.hostHint}` : 'This profile has no host hint. Enter the target IP or hostname.'}>
          <input className="input mono" value={host} onChange={(e) => { setHost(e.target.value); setResult(null); }} placeholder="10.20.0.21 or server.example.local" maxLength={253} spellCheck={false} autoFocus />
        </Field>
        {result && (
          <div className={cx('test-result', result.ok ? 'test-result--ok' : 'test-result--fail')} role="status">
            {result.ok ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
            <div><strong>{result.ok ? 'Connection succeeded' : 'Connection failed'}</strong><p>{result.message}</p></div>
          </div>
        )}
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={running}>Close</button>
          <button type="submit" className="btn btn--primary" disabled={running || !host.trim()}>{running ? <><Spinner size={15} /> Testing…</> : <><Activity size={15} /> {result ? 'Test again' : 'Run test'}</>}</button>
        </div>
      </form>
    </Modal>
  );
}

// ── Cloud account modal ──────────────────────────────────────

type CloudValues = {
  name: string; regions: string; accountId: string; accessKeyId: string; secretAccessKey: string; sessionToken: string;
  tenantId: string; clientId: string; clientSecret: string; subscriptionId: string; projectId: string; serviceAccountJson: string;
};

function CloudModal({ onClose, onCreated }: { onClose: () => void; onCreated: (account: CloudAccount) => void }) {
  const [provider, setProvider] = useState<CloudProvider>('aws');
  const [v, setV] = useState<CloudValues>({
    name: '', regions: 'us-east-1', accountId: '', accessKeyId: '', secretAccessKey: '', sessionToken: '',
    tenantId: '', clientId: '', clientSecret: '', subscriptionId: '', projectId: '', serviceAccountJson: '',
  });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const meta = PROVIDER_META[provider];

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  function set<K extends keyof CloudValues>(key: K, value: CloudValues[K]) {
    setV((prev) => ({ ...prev, [key]: value }));
  }

  function pickProvider(next: CloudProvider) {
    setProvider(next);
    setError(null);
    setV((prev) => ({ ...prev, regions: next === 'aws' ? 'us-east-1' : next === 'azure' ? '' : '' }));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!v.name.trim()) { showError('Give this account a friendly name, for example "AWS Production".'); return; }
    let fields: Record<string, string> = {};
    let regions = v.regions.split(/[,\s]+/).map((r) => r.trim()).filter(Boolean);
    if (provider === 'aws') {
      if (!v.accessKeyId.trim() || !v.secretAccessKey.trim()) { showError('Access key ID and secret access key are required.'); return; }
      fields = { accessKeyId: v.accessKeyId.trim(), secretAccessKey: v.secretAccessKey.trim(), ...(v.sessionToken.trim() ? { sessionToken: v.sessionToken.trim() } : {}) };
      if (!regions.length) regions = ['us-east-1'];
    } else if (provider === 'azure') {
      if (!v.tenantId.trim() || !v.clientId.trim() || !v.clientSecret.trim() || !v.subscriptionId.trim()) { showError('Tenant ID, client ID, client secret and subscription ID are all required.'); return; }
      fields = { tenantId: v.tenantId.trim(), clientId: v.clientId.trim(), clientSecret: v.clientSecret.trim(), subscriptionId: v.subscriptionId.trim() };
      regions = regions.map((r) => r.toLowerCase());
    } else {
      if (!v.serviceAccountJson.trim()) { showError('Paste the service account JSON key.'); return; }
      fields = { serviceAccountJson: v.serviceAccountJson.trim(), ...(v.projectId.trim() ? { projectId: v.projectId.trim() } : {}) };
      regions = [];
    }
    setSaving(true);
    try {
      const res = await apiPost<{ account: CloudAccount }>('/api/cloud', {
        provider, name: v.name.trim(), accountId: v.accountId.trim() || undefined, regions, fields,
      });
      onCreated(res.account);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not connect the cloud account.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal open onClose={() => { if (!saving) onClose(); }} title="Connect a cloud account" subtitle="Sightline uses read-only APIs and stores the credentials encrypted on this server." icon={<Cloud size={20} />} size="md">
      <form ref={formRef} onSubmit={submit} className="scan-form">
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <div className="provider-picker">
          {(Object.keys(PROVIDER_META) as CloudProvider[]).map((p) => (
            <button type="button" key={p} className={cx('provider-option', provider === p && 'provider-option--active')} onClick={() => pickProvider(p)} aria-pressed={provider === p}>
              <ProviderMark provider={p} />
              <span><strong>{PROVIDER_META[p].name}</strong><small>{PROVIDER_META[p].short}</small></span>
              <span className="provider-option__check" aria-hidden="true" />
            </button>
          ))}
        </div>

        <InlineNotice tone="neutral" icon={<ShieldCheck size={15} />}>
          <strong>{meta.name} permissions:</strong> {meta.permissions}
        </InlineNotice>

        <div className="form-grid form-grid--2">
          <Field label="Account name" required hint="How this account appears in the inventory.">
            <input className="input" value={v.name} onChange={(e) => set('name', e.target.value)} placeholder={provider === 'aws' ? 'AWS Production' : provider === 'azure' ? 'Azure Core' : 'Google Cloud Prod'} autoFocus />
          </Field>
          {provider === 'aws' && (
            <Field label="AWS account ID (optional)"><input className="input mono" value={v.accountId} onChange={(e) => set('accountId', e.target.value)} placeholder="1234-5678-9012" /></Field>
          )}
          {provider === 'gcp' && (
            <Field label="Project ID (optional)" hint="Detected from the service account key if empty."><input className="input mono" value={v.projectId} onChange={(e) => set('projectId', e.target.value)} placeholder="my-project-123" /></Field>
          )}
          {provider !== 'gcp' && (
            <Field label={provider === 'aws' ? 'Regions' : 'Regions (optional filter)'} hint={provider === 'aws' ? 'Comma-separated, e.g. us-east-1, eu-west-1' : 'Comma-separated, e.g. eastus, westeurope. Leave empty for all regions.'}>
              <input className="input mono" value={v.regions} onChange={(e) => set('regions', e.target.value)} placeholder={provider === 'aws' ? 'us-east-1' : 'eastus'} />
            </Field>
          )}
        </div>

        {provider === 'aws' && (
          <>
            <div className="form-grid form-grid--2">
              <Field label="Access key ID" required><input className="input mono" value={v.accessKeyId} onChange={(e) => set('accessKeyId', e.target.value)} placeholder="AKIA…" autoComplete="off" spellCheck={false} /></Field>
              <Field label="Secret access key" required><input className="input" type="password" value={v.secretAccessKey} onChange={(e) => set('secretAccessKey', e.target.value)} placeholder="Secret access key" autoComplete="new-password" /></Field>
            </div>
            <Field label="Session token (optional)" hint="Only needed for temporary STS credentials."><input className="input" type="password" value={v.sessionToken} onChange={(e) => set('sessionToken', e.target.value)} placeholder="Leave empty for long-lived IAM keys" autoComplete="new-password" /></Field>
          </>
        )}

        {provider === 'azure' && (
          <>
            <div className="form-grid form-grid--2">
              <Field label="Tenant ID" required><input className="input mono" value={v.tenantId} onChange={(e) => set('tenantId', e.target.value)} placeholder="Enter tenant GUID" spellCheck={false} /></Field>
              <Field label="Client ID" required><input className="input mono" value={v.clientId} onChange={(e) => set('clientId', e.target.value)} placeholder="Application (client) ID" spellCheck={false} /></Field>
            </div>
            <div className="form-grid form-grid--2">
              <Field label="Subscription ID" required><input className="input mono" value={v.subscriptionId} onChange={(e) => set('subscriptionId', e.target.value)} placeholder="Subscription ID" spellCheck={false} /></Field>
              <Field label="Client secret" required><input className="input" type="password" value={v.clientSecret} onChange={(e) => set('clientSecret', e.target.value)} placeholder="Client secret value" autoComplete="new-password" /></Field>
            </div>
          </>
        )}

        {provider === 'gcp' && (
          <Field label="Service account key (JSON)" required hint="Create a service account with the Compute Viewer role, download a JSON key, and paste the full file contents.">
            <textarea className="textarea mono" rows={6} value={v.serviceAccountJson} onChange={(e) => set('serviceAccountJson', e.target.value)} placeholder={'{\n  "type": "service_account",\n  "project_id": "my-project",\n  "client_email": "…",\n  "private_key": "-----BEGIN PRIVATE KEY-----…"\n}'} spellCheck={false} autoComplete="off" />
          </Field>
        )}

        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>{saving ? <><Spinner size={15} /> Connecting…</> : <><Cloud size={15} /> Connect {meta.short} account</>}</button>
        </div>
      </form>
    </Modal>
  );
}
