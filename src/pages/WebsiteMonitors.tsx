import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import {
  CheckCircle2, ChevronDown, Clock, ExternalLink, Globe, History, Pause, Pencil, Play, Plus, RefreshCw, ShieldCheck, Trash2, TriangleAlert, XCircle,
} from 'lucide-react';
import type { WebsiteAlert, WebsiteMonitor } from '../../shared/types';
import { apiDelete, apiGet, apiPatch, apiPost, certificateStatus, formatDateTime, pluralize, timeAgo } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { scrollModalToTop } from '../lib/modal-scroll';
import { beginManualWebsiteCheck, endManualWebsiteCheck } from '../lib/website-alert-notices';
import { EmptyState, Field, InlineNotice, Modal, PageSkeleton, Spinner, Toggle, cx } from '../components/ui';

const FREQUENCY_PRESETS: { minutes: number; label: string }[] = [
  { minutes: 1, label: 'Every minute' },
  { minutes: 5, label: 'Every 5 minutes' },
  { minutes: 15, label: 'Every 15 minutes' },
  { minutes: 30, label: 'Every 30 minutes' },
  { minutes: 60, label: 'Every hour' },
  { minutes: 360, label: 'Every 6 hours' },
  { minutes: 720, label: 'Every 12 hours' },
  { minutes: 1440, label: 'Every day' },
];

function frequencyLabel(minutes: number): string {
  const preset = FREQUENCY_PRESETS.find((option) => option.minutes === minutes);
  if (preset) return preset.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} days`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hours`;
  return `Every ${minutes} minutes`;
}

function MonitorFormModal({
  monitor, onClose, onSaved,
}: {
  monitor: WebsiteMonitor | null;
  onClose: () => void;
  onSaved: (monitor: WebsiteMonitor) => void;
}) {
  const { toast } = useAppActions();
  const [name, setName] = useState(monitor?.name ?? '');
  const [url, setUrl] = useState(monitor?.url ?? '');
  const [frequencyMinutes, setFrequencyMinutes] = useState(monitor?.frequencyMinutes ?? 5);
  const [enabled, setEnabled] = useState(monitor?.enabled ?? true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const options = FREQUENCY_PRESETS.some((option) => option.minutes === frequencyMinutes)
    ? FREQUENCY_PRESETS
    : [...FREQUENCY_PRESETS, { minutes: frequencyMinutes, label: frequencyLabel(frequencyMinutes) }].sort((a, b) => a.minutes - b.minutes);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!name.trim()) { showError('Enter a name for this website monitor.'); return; }
    if (!url.trim()) { showError('Enter the website URL to check.'); return; }
    setSaving(true);
    try {
      const payload = { name: name.trim(), url: url.trim(), frequencyMinutes, enabled };
      const res = monitor
        ? await apiPatch<{ monitor: WebsiteMonitor }>(`/api/monitors/${monitor.id}`, payload)
        : await apiPost<{ monitor: WebsiteMonitor }>('/api/monitors', payload);
      toast(monitor ? 'Website monitor updated.' : 'Website monitor added.', 'success');
      onSaved(res.monitor);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not save this website monitor.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title={monitor ? 'Edit website monitor' : 'Add website monitor'}
      subtitle={monitor ? `Change the URL, frequency or state for ${monitor.name}.` : 'Choose a website URL and how often Sightline checks it.'}
      icon={<Globe size={20} />}
      size="md"
    >
      <form ref={formRef} className="scan-form" onSubmit={submit} noValidate>
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <Field label="Name" required hint="A short name you will recognize in the list.">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} placeholder="Company website" autoFocus />
        </Field>
        <Field label="Website URL" required hint="Use http:// or https://. If you leave out the scheme, Sightline uses https://.">
          <input className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} maxLength={2048} placeholder="https://example.com" />
        </Field>
        <div className="form-grid form-grid--2">
          <Field label="Check frequency" required hint="Each URL has its own schedule.">
            <select className="select" value={frequencyMinutes} onChange={(e) => setFrequencyMinutes(Number(e.target.value))}>
              {options.map((option) => (
                <option key={option.minutes} value={option.minutes}>{option.label}</option>
              ))}
            </select>
          </Field>
          <div className="field">
            <span className="field__label">Monitoring</span>
            <div className="monitor-toggle-row">
              <Toggle checked={enabled} onChange={setEnabled} label="Monitoring enabled" />
              <span>{enabled ? 'Enabled — checks run on schedule' : 'Paused — no automatic checks'}</span>
            </div>
          </div>
        </div>
        <InlineNotice tone="neutral">
          During each check, Sightline sends one GET request. It marks a website <strong>Up</strong> when it returns HTTP 200 to 399 and records the status code and response time. For <strong>https://</strong> URLs, it also reads the SSL certificate expiry date. A certificate that expires within 30 days shows a warning.
        </InlineNotice>
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>
            {saving ? <Spinner size={14} /> : <Plus size={14} />} {saving ? 'Saving…' : monitor ? 'Save monitor' : 'Add monitor'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function WebsiteMonitors() {
  const { toast, refreshTick, bumpRefresh, can } = useAppActions();
  const canManage = can('inventory.manage');
  const [monitors, setMonitors] = useState<WebsiteMonitor[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<WebsiteMonitor | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<WebsiteMonitor | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const deleting = !!deleteTarget && busy === `delete:${deleteTarget.id}`;

  function toggleExpanded(id: string) {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const load = useCallback(async (quiet = false) => {
    try {
      if (!quiet) setError(null);
      const res = await apiGet<{ items: WebsiteMonitor[] }>('/api/monitors');
      setMonitors(res.items);
    } catch (err) {
      if (!quiet) setError(err instanceof Error ? err.message : 'Could not load website monitors.');
    } finally {
      if (!quiet) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(monitors.length > 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshTick, load]);

  const hasEnabled = monitors.some((monitor) => monitor.enabled);
  useEffect(() => {
    if (!hasEnabled) return;
    const timer = window.setInterval(() => { void load(true); }, 10000);
    return () => window.clearInterval(timer);
  }, [hasEnabled, load]);

  function replaceMonitor(next: WebsiteMonitor) {
    setMonitors((prev) => prev.map((monitor) => (monitor.id === next.id ? next : monitor)));
  }

  async function checkNow(monitor: WebsiteMonitor) {
    const key = `check:${monitor.id}`;
    setBusy(key);
    beginManualWebsiteCheck(monitor.id);
    let alertId: string | null = null;
    try {
      const res = await apiPost<{ monitor: WebsiteMonitor; alert: WebsiteAlert | null }>(`/api/monitors/${monitor.id}/check`, {});
      alertId = res.alert?.id ?? null;
      replaceMonitor(res.monitor);
      if (res.monitor.status === 'up') {
        toast(`${res.monitor.name} is up · HTTP ${res.monitor.lastHttpStatus ?? 'OK'} · ${res.monitor.lastResponseMs ?? 0} ms`, 'success');
      } else {
        toast(`${res.monitor.name} is down. ${res.monitor.lastError ?? 'No response.'}`, 'error');
      }
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not check this website.', 'error');
    } finally {
      endManualWebsiteCheck(monitor.id, alertId);
      setBusy(null);
    }
  }

  async function toggleMonitor(monitor: WebsiteMonitor) {
    const key = `toggle:${monitor.id}`;
    setBusy(key);
    try {
      const res = await apiPatch<{ monitor: WebsiteMonitor }>(`/api/monitors/${monitor.id}`, { enabled: !monitor.enabled });
      replaceMonitor(res.monitor);
      toast(res.monitor.enabled ? `${res.monitor.name} monitoring resumed.` : `${res.monitor.name} monitoring paused.`, 'success');
      bumpRefresh();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not change this website monitor.', 'error');
    } finally {
      setBusy(null);
    }
  }

  async function deleteMonitor(monitor: WebsiteMonitor) {
    const key = `delete:${monitor.id}`;
    setBusy(key);
    setDeleteError(null);
    try {
      await apiDelete(`/api/monitors/${monitor.id}`);
      setMonitors((prev) => prev.filter((item) => item.id !== monitor.id));
      setDeleteTarget(null);
      toast(`${monitor.name} monitor deleted.`, 'success');
      bumpRefresh();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not delete this website monitor.';
      setDeleteError(message);
      toast(message, 'error');
    } finally {
      setBusy(null);
    }
  }

  if (loading && monitors.length === 0) return <PageSkeleton rows={3} />;

  const active = monitors.filter((monitor) => monitor.enabled);
  const upCount = active.filter((monitor) => monitor.status === 'up').length;
  const downCount = active.filter((monitor) => monitor.status === 'down').length;
  const pendingCount = active.filter((monitor) => monitor.status === 'pending').length;
  const pausedCount = monitors.length - active.length;

  return (
    <div className="page-stack monitors-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Website monitors <span className="eyebrow__sep">/</span> Uptime</div>
          <h1>Website monitors</h1>
          <p className="page-sub">Check website uptime, HTTP status and response time. Set a separate check frequency for each URL.</p>
        </div>
        <div className="page-head__actions">
          <button type="button" className="btn btn--ghost" onClick={() => { void load(); }}>
            <RefreshCw size={15} /> Refresh
          </button>
          {canManage && (
            <button type="button" className="btn btn--primary" onClick={() => { setEditing(null); setModalOpen(true); }}>
              <Plus size={16} /> Add monitor
            </button>
          )}
        </div>
      </div>

      {error && <InlineNotice tone="error">{error}</InlineNotice>}

      {monitors.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={<Globe size={28} />}
            title="No website monitors yet"
            description="Add a URL to check its uptime and HTTP status. You can choose a different frequency for each website."
            action={canManage ? (
              <button type="button" className="btn btn--primary" onClick={() => { setEditing(null); setModalOpen(true); }}>
                <Plus size={16} /> Add your first monitor
              </button>
            ) : undefined}
          />
        </div>
      ) : (
        <>
          <div className="monitor-summary">
            <div className="monitor-summary__item"><span>Monitors</span><strong>{monitors.length}</strong></div>
            <div className="monitor-summary__item monitor-summary__item--up"><span>Up</span><strong>{upCount}</strong></div>
            <div className="monitor-summary__item monitor-summary__item--down"><span>Down</span><strong>{downCount}</strong></div>
            <div className="monitor-summary__item"><span>Waiting for first check</span><strong>{pendingCount}</strong></div>
            <div className="monitor-summary__item"><span>Paused</span><strong>{pausedCount}</strong></div>
          </div>

          <div className="monitor-grid">
            {monitors.map((monitor) => {
              const paused = !monitor.enabled;
              const stateLabel = paused ? 'Paused' : monitor.status === 'up' ? 'Up' : monitor.status === 'down' ? 'Down' : 'Waiting';
              const stateClass = paused
                ? 'pill--neutral'
                : monitor.status === 'up'
                  ? 'pill--ok'
                  : monitor.status === 'down'
                    ? 'pill--danger'
                    : 'pill--amber';
              const checks = monitor.recentChecks;
              const cert = /^https:/i.test(monitor.url) ? certificateStatus(monitor.lastCertExpiresAt) : null;
              const expanded = expandedIds.has(monitor.id);
              const bodyId = `monitor-body-${monitor.id}`;
              return (
                <article className={cx('card monitor-card', expanded && 'monitor-card--expanded', !paused && monitor.status === 'down' && 'monitor-card--down')} key={monitor.id}>
                  <button
                    type="button"
                    className="monitor-card__head monitor-card__toggle"
                    onClick={() => toggleExpanded(monitor.id)}
                    aria-expanded={expanded}
                    aria-controls={bodyId}
                  >
                    <span className="monitor-card__title">
                      <span className="monitor-card__icon"><Globe size={18} /></span>
                      <span className="monitor-card__name">{monitor.name}</span>
                    </span>
                    <span className="monitor-card__head-end">
                      <span className={cx('pill', stateClass)}>
                        {!paused && monitor.status === 'up' && <CheckCircle2 size={12} />}
                        {!paused && monitor.status === 'down' && <XCircle size={12} />}
                        {stateLabel}
                      </span>
                      <ChevronDown size={16} className="monitor-card__chevron" aria-hidden="true" />
                    </span>
                  </button>

                  {expanded && (
                  <div className="monitor-card__body" id={bodyId}>
                  <a className="monitor-card__url mono" href={monitor.url} target="_blank" rel="noreferrer">
                    {monitor.url} <ExternalLink size={11} />
                  </a>

                  <div className="monitor-card__stats">
                    <div><span>HTTP status</span><strong className="mono">{monitor.lastHttpStatus ?? '—'}</strong></div>
                    <div><span>Response time</span><strong className="mono">{monitor.lastResponseMs !== null ? `${monitor.lastResponseMs} ms` : '—'}</strong></div>
                    <div>
                      <span>Uptime 24h</span>
                      <strong>{monitor.uptime24h !== null ? `${monitor.uptime24h}%` : '—'}</strong>
                      <small>{monitor.checks24h > 0 ? pluralize(monitor.checks24h, 'check') : 'No checks yet'}</small>
                    </div>
                    <div><span>Check frequency</span><strong>{frequencyLabel(monitor.frequencyMinutes)}</strong></div>
                  </div>

                  {monitor.lastError && (
                    <div className="monitor-card__error"><TriangleAlert size={14} /><span>{monitor.lastError}</span></div>
                  )}

                  {cert && (
                    <div className={cx(
                      'monitor-cert',
                      cert.tone === 'warn' && 'monitor-cert--warn',
                      cert.tone === 'danger' && 'monitor-cert--danger',
                      cert.tone === 'unknown' && 'monitor-cert--neutral',
                    )}>
                      <span className="monitor-cert__icon"><ShieldCheck size={14} /></span>
                      <div className="monitor-cert__main">
                        <strong>{cert.title}</strong>
                        <span>{cert.detail}</span>
                      </div>
                      <span className={cx('pill', cert.pillClass)}>{cert.pill}</span>
                    </div>
                  )}

                  <div className="monitor-card__meta">
                    <span><Clock size={12} /> Last check: {monitor.lastCheckedAt ? timeAgo(monitor.lastCheckedAt) : 'not yet'}</span>
                    <span>{paused ? 'Next check: paused' : `Next check: ${monitor.nextCheckAt ? timeAgo(monitor.nextCheckAt) : 'soon'}`}</span>
                  </div>

                  {checks.length > 0 && (
                    <details className="monitor-checks">
                      <summary><History size={13} /> Recent checks <span>{pluralize(checks.length, 'result')}</span></summary>
                      <div className="monitor-checks__list">
                        {checks.slice(0, 10).map((check) => (
                          <div className="monitor-check-row" key={check.id}>
                            <span className={cx('monitor-check-row__dot', check.up ? 'monitor-check-row__dot--up' : 'monitor-check-row__dot--down')} />
                            <span className="monitor-check-row__time">{formatDateTime(check.checkedAt)}</span>
                            <span className="mono">{check.httpStatus ?? '—'}</span>
                            <span className="mono">{check.responseMs !== null ? `${check.responseMs} ms` : '—'}</span>
                            <span className={check.up ? 'monitor-check-row__ok' : 'monitor-check-row__fail'}>{check.up ? 'Up' : (check.error ?? 'Down')}</span>
                          </div>
                        ))}
                      </div>
                    </details>
                  )}

                  {canManage && (
                    <div className="monitor-card__actions">
                      <button type="button" className="btn btn--secondary btn--sm" onClick={() => { void checkNow(monitor); }} disabled={busy === `check:${monitor.id}`}>
                        {busy === `check:${monitor.id}` ? <Spinner size={13} /> : <RefreshCw size={13} />} Check now
                      </button>
                      <button type="button" className="btn btn--ghost btn--sm" onClick={() => { void toggleMonitor(monitor); }} disabled={busy === `toggle:${monitor.id}`}>
                        {busy === `toggle:${monitor.id}` ? <Spinner size={13} /> : monitor.enabled ? <Pause size={13} /> : <Play size={13} />}
                        {monitor.enabled ? 'Pause' : 'Resume'}
                      </button>
                      <span className="monitor-card__actions-spacer" />
                      <button type="button" className="icon-btn icon-btn--sm" onClick={() => { setEditing(monitor); setModalOpen(true); }} aria-label={`Edit ${monitor.name}`} title="Edit monitor">
                        <Pencil size={14} />
                      </button>
                      <button type="button" className="icon-btn icon-btn--sm" onClick={() => { setDeleteError(null); setDeleteTarget(monitor); }} disabled={busy === `delete:${monitor.id}`} aria-label={`Delete ${monitor.name}`} title="Delete monitor">
                        {busy === `delete:${monitor.id}` ? <Spinner size={14} /> : <Trash2 size={14} />}
                      </button>
                    </div>
                  )}
                  </div>
                  )}
                </article>
              );
            })}
          </div>
        </>
      )}

      {modalOpen && (
        <MonitorFormModal
          monitor={editing}
          onClose={() => { setModalOpen(false); setEditing(null); }}
          onSaved={() => { setModalOpen(false); setEditing(null); void load(true); bumpRefresh(); }}
        />
      )}

      {deleteTarget && (
        <Modal
          open
          onClose={() => { if (!deleting) setDeleteTarget(null); }}
          title="Delete website monitor"
          subtitle={deleteTarget.name}
          icon={<Trash2 size={20} />}
          size="sm"
          footer={
            <>
              <button type="button" className="btn btn--ghost" onClick={() => setDeleteTarget(null)} disabled={deleting}>Cancel</button>
              <button type="button" className="btn btn--ghost btn--danger-text" onClick={() => { void deleteMonitor(deleteTarget); }} disabled={deleting}>
                {deleting ? <Spinner size={14} /> : <Trash2 size={14} />} {deleting ? 'Deleting…' : 'Delete monitor'}
              </button>
            </>
          }
        >
          {deleteError && <InlineNotice tone="error">{deleteError}</InlineNotice>}
          <InlineNotice tone="warn">
            Sightline will stop checking <strong>{deleteTarget.url}</strong>. Its check history and alerts will be removed. This cannot be undone.
          </InlineNotice>
        </Modal>
      )}
    </div>
  );
}
