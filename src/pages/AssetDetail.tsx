import { useEffect, useMemo, useState, type CSSProperties, type ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowLeft, Check, ChevronRight, CircleCheck, Cloud, Plus, Radar, RefreshCw, Save, ScanSearch, Server, X,
} from 'lucide-react';
import type { Asset, Criticality, DiscoverySource, Finding } from '../../shared/types';
import {
  ASSET_TYPE_LABELS, apiGet, apiPatch, formatDate, formatDateTime, formatDuration, formatUptime, newTag, pluralize, timeAgo,
  type AssetDetailResponse,
} from '../lib/api';
import { useAppActions } from '../lib/app-context';
import {
  AssetTypeIcon, CriticalityPill, EmptyState, PageSkeleton, SeverityBadge, SourceIcon, Spinner, StatusPill,
  TYPE_COLORS, cx,
} from '../components/ui';

interface EditForm { criticality: Criticality; owner: string; location: string; department: string; notes: string; tags: string[] }

function toForm(asset: Asset): EditForm {
  return {
    criticality: asset.criticality,
    owner: asset.owner ?? '',
    location: asset.location ?? '',
    department: asset.department ?? '',
    notes: asset.notes ?? '',
    tags: asset.tags ?? [],
  };
}

function formatStorage(gb: number | null): string {
  if (!gb) return '—';
  if (gb >= 1000) return `${(gb / 1000).toFixed(gb >= 10000 ? 0 : 1)} TB`;
  return `${gb} GB`;
}

function Fact({ label, value, mono, wide }: { label: string; value: ReactNode; mono?: boolean; wide?: boolean }) {
  return (
    <div className={cx('fact', wide && 'fact--wide')}>
      <span className="fact__label">{label}</span>
      <span className={cx('fact__value', mono && 'mono')}>{value ?? '—'}</span>
    </div>
  );
}

const SOURCE_DESCRIPTION: Record<Exclude<DiscoverySource, 'manual'>, string> = {
  snmp: 'SNMP system group',
  wmi: 'WMI (Windows)',
  ssh: 'SSH shell',
  cloud: 'Cloud provider API',
  network: 'TCP/HTTP probe',
};

export function AssetDetail() {
  const { id } = useParams<{ id: string }>();
  const { openScan, toast, bumpRefresh, refreshTick, can } = useAppActions();
  const [data, setData] = useState<AssetDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<EditForm | null>(null);
  const [saving, setSaving] = useState(false);
  const [tagInput, setTagInput] = useState('');
  const [busyFinding, setBusyFinding] = useState<string | null>(null);

  function load(showSpinner = false) {
    if (!id) return;
    if (showSpinner) setLoading(true);
    setError(null);
    apiGet<AssetDetailResponse>(`/api/assets/${id}`)
      .then((res) => {
        setData(res);
        setForm(toForm(res.asset));
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load this asset.'))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    load(!data);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, refreshTick]);

  const original = useMemo(() => (data ? toForm(data.asset) : null), [data]);
  const dirty = !!form && !!original && JSON.stringify(form) !== JSON.stringify(original);

  if (loading && !data) return <PageSkeleton rows={3} />;
  if (error || !data) {
    return (
      <div className="page-stack">
        <Link to="/assets" className="back-link"><ArrowLeft size={15} /> All assets</Link>
        <div className="card">
          <EmptyState
            icon={<Server size={28} />}
            title="Asset not found"
            description={error ?? 'This asset record may have been removed from the inventory.'}
            action={<Link to="/assets" className="btn btn--primary">Back to inventory</Link>}
          />
        </div>
      </div>
    );
  }

  const { asset, findings, activity, lastScan } = data;
  const iconColor = TYPE_COLORS[asset.type];
  const openFindings = findings.filter((f) => f.status === 'open');
  const resolvedFindings = findings.filter((f) => f.status === 'resolved');

  const computeFacts = [
    asset.cpuModel && { label: 'Processor', value: `${asset.cpuModel}${asset.cpuCores ? ` · ${asset.cpuCores} threads` : ''}` },
    asset.memoryGb ? { label: 'Memory', value: `${asset.memoryGb} GB` } : null,
    asset.diskGb ? { label: 'Storage', value: formatStorage(asset.diskGb) } : null,
    asset.uptimeHours ? { label: 'Uptime', value: formatUptime(asset.uptimeHours) } : null,
  ].filter(Boolean) as { label: string; value: string }[];

  function addTag() {
    if (!form) return;
    const clean = newTag(tagInput);
    if (!clean) return;
    if (form.tags.includes(clean)) { setTagInput(''); return; }
    setForm({ ...form, tags: [...form.tags, clean].slice(0, 16) });
    setTagInput('');
  }

  async function save() {
    if (!form || !asset) return;
    setSaving(true);
    try {
      const res = await apiPatch<{ asset: Asset }>(`/api/assets/${asset.id}`, {
        criticality: form.criticality,
        owner: form.owner.trim() || null,
        location: form.location.trim() || null,
        department: form.department.trim() || null,
        notes: form.notes,
        tags: form.tags,
      });
      setData((prev) => (prev ? { ...prev, asset: res.asset } : prev));
      setForm(toForm(res.asset));
      toast('Asset record saved.', 'success');
      bumpRefresh();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not save the asset.', 'error');
    } finally {
      setSaving(false);
    }
  }

  async function toggleFinding(finding: Finding) {
    setBusyFinding(finding.id);
    const nextStatus = finding.status === 'open' ? 'resolved' : 'open';
    try {
      await apiPatch(`/api/findings/${finding.id}`, { status: nextStatus });
      toast(nextStatus === 'resolved' ? 'Finding marked as resolved.' : 'Finding reopened.', 'success');
      load();
      bumpRefresh();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not update the finding.', 'error');
    } finally {
      setBusyFinding(null);
    }
  }

  const timeline = [
    ...activity.map((a) => ({ at: a.createdAt, title: a.title, detail: a.detail, kind: a.type })),
    { at: asset.lastSeen, title: 'Last seen in inventory', detail: lastScan ? `${lastScan.name} · ${lastScan.mode === 'demo' ? 'demo lab' : 'live scan'}` : 'Inventory refresh', kind: 'scan' },
    { at: asset.firstSeen, title: 'First discovered', detail: `Seen via ${asset.sources.map((s) => s.toUpperCase()).join(', ')}`, kind: 'discovery' },
  ].sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime()).slice(0, 7);

  const tags = form?.tags ?? asset.tags;

  return (
    <div className="page-stack asset-detail">
      <div className="detail-nav">
        <Link to="/assets" className="back-link"><ArrowLeft size={15} /> All assets</Link>
        <span className="detail-nav__sep">/</span>
        <span className="detail-nav__current">{asset.hostname}</span>
      </div>

      <div className="asset-hero">
        <div className="asset-hero__pattern" aria-hidden="true" />
        <div className="asset-hero__main">
          <span className="asset-hero__glyph" style={{ background: `${iconColor}1a`, color: iconColor }}><AssetTypeIcon type={asset.type} size={32} strokeWidth={1.7} /></span>
          <div className="asset-hero__text">
            <div className="asset-hero__chips">
              <span className="type-chip type-chip--light" style={{ '--chip-color': iconColor } as CSSProperties}><i style={{ background: iconColor }} /> {ASSET_TYPE_LABELS[asset.type]}</span>
              <StatusPill status={asset.status} />
              <CriticalityPill level={asset.criticality} compact />
              {asset.isDemo && <span className="pill pill--neutral">Sample data</span>}
              {asset.cloudProvider && <span className="pill pill--cloud"><Cloud size={12} /> {asset.cloudProvider.toUpperCase()}</span>}
            </div>
            <h1>{asset.hostname}</h1>
            <p className="asset-hero__meta">
              {asset.ip && <span className="mono">{asset.ip}</span>}
              <span>{asset.manufacturer ?? 'Unknown vendor'}{asset.model ? ` · ${asset.model}` : ''}</span>
              {asset.location && <span>{asset.location}</span>}
            </p>
          </div>
        </div>
        <div className="asset-hero__actions">
          {can('discovery.run') && !asset.cloudProvider && asset.ip && (
            <button type="button" className="btn btn--lime" onClick={() => openScan({ target: asset.ip ?? undefined, profile: 'deep', mode: 'live', name: `${asset.hostname} — targeted scan` })}>
              <Radar size={16} /> Scan this asset
            </button>
          )}
          {asset.cloudProvider && can('integrations.manage') && (
            <Link to="/integrations" className="btn btn--lime"><RefreshCw size={15} /> Sync cloud account</Link>
          )}
          <Link to={`/assets?search=${encodeURIComponent(asset.hostname)}`} className="btn btn--dark-ghost">Find similar</Link>
        </div>
      </div>

      <div className="detail-grid">
        <div className="detail-main">
          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">System profile</h2>
                <p className="card__sub">Identity and hardware facts collected without an agent</p>
              </div>
              <span className="card__stamp"><RefreshCw size={12} /> Updated {timeAgo(asset.updatedAt)}</span>
            </div>
            <div className="fact-grid">
              <Fact label="Operating system" value={asset.os ? `${asset.os}${asset.osVersion ? ` ${asset.osVersion}` : ''}` : 'Unknown'} />
              {(asset.loggedOnUser || /windows/i.test(`${asset.os ?? ''} ${asset.osVersion ?? ''}`)) && (
                <Fact label="Logged-on user" value={asset.loggedOnUser ?? 'None'} mono={!!asset.loggedOnUser} />
              )}
              <Fact label="Firmware" value={asset.firmware ?? '—'} mono />
              <Fact label="Manufacturer" value={asset.manufacturer ?? '—'} />
              <Fact label="Model" value={asset.model ?? '—'} />
              <Fact label="Serial number" value={asset.serial ?? '—'} mono />
              <Fact label="Asset ID" value={asset.id} mono />
              {computeFacts.map((f) => <Fact key={f.label} label={f.label} value={f.value} />)}
            </div>
          </section>

          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">Network &amp; services</h2>
                <p className="card__sub">Addressing, cloud placement and reachable services</p>
              </div>
              <span className="card__stamp">{pluralize(asset.openPorts.length, 'service')} observed</span>
            </div>
            <div className="fact-grid fact-grid--network">
              <Fact label="IP address" value={asset.ip ?? '—'} mono />
              <Fact label="MAC address" value={asset.mac ?? '—'} mono />
              <Fact label="Subnet" value={asset.subnet ?? '—'} mono />
              <Fact label="VLAN" value={asset.vlan ?? '—'} mono />
              <Fact label="Default gateway" value={asset.gateway ?? '—'} mono />
              {asset.cloudProvider ? (
                <Fact label="Cloud placement" value={`${asset.cloudProvider.toUpperCase()} · ${asset.cloudRegion ?? 'unknown region'}${asset.instanceType ? ` · ${asset.instanceType}` : ''}`} />
              ) : (
                <Fact label="Discovery methods" value={asset.sources.map((s) => s.toUpperCase()).join(' · ')} />
              )}
            </div>

            <div className="ports-head">
              <h3>Observed services</h3>
              <span className="muted">Read-only port fingerprints and protocol facts</span>
            </div>
            {asset.openPorts.length === 0 ? (
              <div className="empty-inline">No open services were observed. Run a targeted scan with credentials for a deeper service inventory.</div>
            ) : (
              <div className="ports-list">
                {asset.openPorts.map((port) => (
                  <div className={cx('port-row', port.exposed && 'port-row--exposed')} key={`${port.protocol}-${port.port}`}>
                    <span className="port-row__num mono">{port.port}</span>
                    <span className="port-row__proto mono">{port.protocol.toUpperCase()}</span>
                    <span className="port-row__service"><strong>{port.service}</strong>{port.product && <small>{port.product}</small>}</span>
                    {port.exposed && <span className="pill pill--danger">Internet exposed</span>}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">Findings</h2>
                <p className="card__sub">Configuration gaps, exposure and lifecycle risks for this asset</p>
              </div>
              <div className="finding-summary">
                {openFindings.length > 0 && <span className="pill pill--neutral">{openFindings.length} open</span>}
                {resolvedFindings.length > 0 && <span className="pill pill--ok">{resolvedFindings.length} resolved</span>}
              </div>
            </div>
            {findings.length === 0 ? (
              <div className="empty-inline"><CircleCheck size={16} /> No findings recorded for this asset.</div>
            ) : (
              <div className="finding-list">
                {[...openFindings, ...resolvedFindings].map((finding) => (
                  <article key={finding.id} className={cx('finding-card', finding.status === 'resolved' && 'finding-card--resolved')}>
                    <div className="finding-card__head">
                      <SeverityBadge severity={finding.severity} />
                      <h3>{finding.title}</h3>
                      <span className="finding-card__age" title={formatDateTime(finding.detectedAt)}>Detected {timeAgo(finding.detectedAt)}</span>
                      {can('findings.manage') && (
                        <button
                          type="button"
                          className={cx('btn btn--sm', finding.status === 'open' ? 'btn--secondary' : 'btn--ghost')}
                          disabled={busyFinding === finding.id}
                          onClick={() => toggleFinding(finding)}
                        >
                          {busyFinding === finding.id ? <Spinner size={13} /> : finding.status === 'open' ? <Check size={14} /> : <RefreshCw size={13} />}
                          {finding.status === 'open' ? 'Mark resolved' : 'Reopen'}
                        </button>
                      )}
                    </div>
                    <p className="finding-card__desc">{finding.description}</p>
                    <div className="finding-card__fix">
                      <span className="finding-card__fix-label">How to fix</span>
                      <p>{finding.remediation}</p>
                    </div>
                    <div className="finding-card__meta">
                      <span>{finding.category}</span>
                      {finding.status === 'resolved' && finding.resolvedAt && <span className="finding-card__resolved"><CircleCheck size={13} /> Resolved {timeAgo(finding.resolvedAt)}</span>}
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>
        </div>

        <aside className="detail-side">
          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">Ownership &amp; context</h2>
                <p className="card__sub">Human facts that no protocol can tell us</p>
              </div>
              {dirty && <span className="unsaved-dot" title="Unsaved changes" />}
            </div>
            {!can('inventory.manage') ? (
              <div className="record-facts ownership-readonly">
                <div><span>Business criticality</span><strong>{asset.criticality.charAt(0).toUpperCase() + asset.criticality.slice(1)}</strong></div>
                <div><span>Owner</span><strong>{asset.owner ?? '—'}</strong></div>
                <div><span>Department</span><strong>{asset.department ?? '—'}</strong></div>
                <div><span>Location</span><strong>{asset.location ?? '—'}</strong></div>
                <div><span>Tags</span><strong>{asset.tags.length ? asset.tags.join(', ') : '—'}</strong></div>
                <div><span>Notes</span><strong>{asset.notes || '—'}</strong></div>
              </div>
            ) : form && (
              <form className="edit-form" onSubmit={(e) => { e.preventDefault(); save(); }}>
                <label className="field">
                  <span className="field__label">Business criticality</span>
                  <select className="select" value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value as Criticality })}>
                    <option value="critical">Critical — outage stops the business</option>
                    <option value="high">High — major business impact</option>
                    <option value="medium">Medium — team-level impact</option>
                    <option value="low">Low — minimal impact</option>
                  </select>
                </label>
                <div className="form-grid form-grid--2">
                  <label className="field">
                    <span className="field__label">Owner</span>
                    <input className="input" value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} placeholder="Team or person" />
                  </label>
                  <label className="field">
                    <span className="field__label">Department</span>
                    <input className="input" value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} placeholder="e.g. Finance" />
                  </label>
                </div>
                <label className="field">
                  <span className="field__label">Location</span>
                  <input className="input" value={form.location} onChange={(e) => setForm({ ...form, location: e.target.value })} placeholder="Site, rack or cloud region" />
                </label>
                <div className="field">
                  <span className="field__label">Tags</span>
                  <div className="tag-editor">
                    {tags.map((t) => (
                      <span key={t} className="tag-chip">{t}<button type="button" onClick={() => setForm({ ...form, tags: form.tags.filter((x) => x !== t) })} aria-label={`Remove tag ${t}`}><X size={11} /></button></span>
                    ))}
                    {tags.length === 0 && <span className="muted tag-editor__empty">No tags yet</span>}
                  </div>
                  <div className="tag-add">
                    <input
                      className="input input--sm"
                      value={tagInput}
                      onChange={(e) => setTagInput(e.target.value)}
                      onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); addTag(); } }}
                      placeholder="Add a tag and press Enter"
                    />
                    <button type="button" className="btn btn--secondary btn--sm" onClick={addTag} disabled={!newTag(tagInput)}><Plus size={14} /> Add</button>
                  </div>
                </div>
                <label className="field">
                  <span className="field__label">Notes</span>
                  <textarea className="textarea" rows={4} value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} placeholder="Maintenance windows, dependencies, anything the next engineer should know…" />
                </label>
                <div className="edit-form__actions">
                  {dirty && <button type="button" className="btn btn--ghost btn--sm" onClick={() => { setForm(toForm(asset)); setTagInput(''); }} disabled={saving}>Discard</button>}
                  <button type="submit" className="btn btn--primary btn--sm" disabled={!dirty || saving}>{saving ? <Spinner size={14} /> : <Save size={14} />} {saving ? 'Saving…' : 'Save changes'}</button>
                </div>
              </form>
            )}
          </section>

          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">Discovery trail</h2>
                <p className="card__sub">How this asset entered and changed in the inventory</p>
              </div>
            </div>
            <div className="source-list">
              {asset.sources.map((s) => (
                <div className="source-row" key={s}>
                  <span className={cx('source-row__icon', `source-row__icon--${s}`)}><SourceIcon source={s} size={15} /></span>
                  <div><strong>{s === 'network' ? 'Network probe' : s.toUpperCase()}</strong><small>{s === 'manual' ? 'Imported or manual record' : SOURCE_DESCRIPTION[s]}</small></div>
                </div>
              ))}
            </div>
            <div className="trail-stats">
              <div><span>First seen</span><strong>{formatDate(asset.firstSeen)}</strong></div>
              <div><span>Last seen</span><strong>{timeAgo(asset.lastSeen)}</strong></div>
            </div>
            <div className="timeline">
              {timeline.map((item, i) => (
                <div className="timeline__item" key={`${item.at}-${i}`}>
                  <span className={cx('timeline__dot', `timeline__dot--${item.kind}`)} aria-hidden="true" />
                  <div className="timeline__main">
                    <strong>{item.title}</strong>
                    <span>{item.detail}</span>
                  </div>
                  <time title={formatDateTime(item.at)}>{timeAgo(item.at)}</time>
                </div>
              ))}
            </div>
            {lastScan && (
              <Link to={`/discovery?scan=${lastScan.id}`} className="trail-scan">
                <span className="trail-scan__icon"><ScanSearch size={16} /></span>
                <span><strong>{lastScan.name}</strong><small>{lastScan.mode === 'demo' ? 'Demo lab' : 'Live scan'} · {formatDuration(lastScan.durationMs)} · {formatDate(lastScan.completedAt ?? lastScan.startedAt)}</small></span>
                <ChevronRight size={15} />
              </Link>
            )}
          </section>

          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">Record details</h2>
              </div>
            </div>
            <div className="record-facts">
              <div><span>Asset ID</span><code>{asset.id}</code></div>
              {asset.externalId && <div><span>External ID</span><code title={asset.externalId}>{asset.externalId}</code></div>}
              <div><span>Record created</span><strong>{formatDateTime(asset.createdAt)}</strong></div>
              <div><span>Last updated</span><strong>{formatDateTime(asset.updatedAt)}</strong></div>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
