import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  CalendarClock, CheckCircle2, ChevronRight, Clock, FlaskConical, History, Info, Play, Plus, Radar,
  RefreshCw, ScanSearch, Share2, Trash2, TriangleAlert, XCircle,
} from 'lucide-react';
import type { Protocol, Scan, Schedule } from '../../shared/types';
import {
  apiDelete, apiGet, apiPatch, apiPost, formatDateTime, formatDuration, formatTime, hostCountHint, isPrivateTarget, pluralize, scheduleTargetHint,
  timeAgo, type CredentialsResponse, type ScansResponse, type SchedulesResponse,
} from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { scrollModalToTop } from '../lib/modal-scroll';
import { SCAN_PROFILES } from '../components/ScanModal';
import {
  ConfirmDialog, EmptyState, Field, InlineNotice, Modal, PageSkeleton, Spinner, Toggle, cx,
} from '../components/ui';

const QUICK_PLAYBOOKS = [
  { profile: 'windows-wmi', title: 'Windows fleet', target: '10.10.30.0/24', desc: 'WMI · workstations', icon: 'win' },
  { profile: 'deep', title: 'Deep inventory', target: '10.20.0.0/24', desc: 'SNMP + WMI + SSH · data centre', icon: 'deep' },
  { profile: 'quick', title: 'Print & IoT VLAN', target: '10.10.40.0/24', desc: 'SNMP system group · fast sweep', icon: 'quick' },
  { profile: 'lldp', title: 'LLDP topology', target: '10.10.0.0/24', desc: 'SNMP + LLDP · EAPs & switches', icon: 'lldp' },
];

const SCAN_STATUS: Record<string, { label: string; cls: string }> = {
  queued: { label: 'Queued', cls: 'queued' },
  running: { label: 'Running', cls: 'running' },
  completed: { label: 'Completed', cls: 'completed' },
  failed: { label: 'Failed', cls: 'failed' },
};

const CADENCE_LABEL: Record<string, string> = { hourly: 'Every hour', daily: 'Every day', weekly: 'Every week' };

function protocolChip(p: string) {
  return <span className={cx('proto-chip', `proto-chip--${p}`)} key={p}>{p.toUpperCase()}</span>;
}

export function Discovery() {
  const { openScan, toast, bumpRefresh, refreshTick, can } = useAppActions();
  const canRun = can('discovery.run');
  const canSeeCredentials = canRun || can('integrations.view') || can('integrations.manage');
  const [searchParams, setSearchParams] = useSearchParams();
  const scanParam = searchParams.get('scan');

  const [scans, setScans] = useState<Scan[]>([]);
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [credentials, setCredentials] = useState<CredentialsResponse['items']>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(scanParam);
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [deletingSchedule, setDeletingSchedule] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Schedule | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [togglingSchedule, setTogglingSchedule] = useState<string | null>(null);
  const deletingTarget = !!deleteTarget && deletingSchedule === deleteTarget.id;

  const prevActive = useRef<Set<string>>(new Set());
  const firstLoad = useRef(true);
  const logRef = useRef<HTMLDivElement>(null);

  const load = useCallback(async (quiet = false) => {
    try {
      if (!quiet) setError(null);
      const credPromise: Promise<CredentialsResponse> = canSeeCredentials
        ? apiGet<CredentialsResponse>('/api/credentials')
        : Promise.resolve({ items: [], runtime: { wmi: { backend: null, command: null, note: '', setupCommand: null } } });
      const [scanRes, schedRes, credRes] = await Promise.all([
        apiGet<ScansResponse>('/api/scans'),
        apiGet<SchedulesResponse>('/api/schedules'),
        credPromise,
      ]);
      setScans(scanRes.items);
      setSchedules(schedRes.items);
      setCredentials(credRes.items);

      const nowActive = new Set(scanRes.items.filter((s) => s.status === 'running' || s.status === 'queued').map((s) => s.id));
      if (!firstLoad.current) {
        let changed = false;
        for (const oldId of prevActive.current) {
          if (!nowActive.has(oldId)) {
            const finished = scanRes.items.find((s) => s.id === oldId);
            if (finished) {
              changed = true;
              if (finished.status === 'completed') toast(`${finished.name} completed · ${finished.discovered} new, ${finished.updated} refreshed.`, 'success');
              else if (finished.status === 'failed') toast(`${finished.name} failed. ${finished.error ?? ''}`.trim(), 'error');
            }
          }
        }
        for (const newId of nowActive) {
          if (!prevActive.current.has(newId)) changed = true;
        }
        if (changed) bumpRefresh();
      }
      prevActive.current = nowActive;
      firstLoad.current = false;
    } catch (err) {
      if (!quiet) setError(err instanceof Error ? err.message : 'Could not load discovery data.');
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [bumpRefresh, toast, canSeeCredentials]);

  useEffect(() => {
    firstLoad.current = true;
    load();
  }, [refreshTick, load]);

  const hasActive = scans.some((s) => s.status === 'running' || s.status === 'queued');

  useEffect(() => {
    if (!hasActive) return;
    const t = window.setInterval(() => { load(true); }, 1000);
    return () => window.clearInterval(t);
  }, [hasActive, load]);

  // Keep the selected scan in sync with the URL and with live data.
  useEffect(() => {
    if (scanParam && scans.some((s) => s.id === scanParam) && scanParam !== selectedId) {
      setSelectedId(scanParam);
    } else if (!selectedId && scans.length) {
      const active = scans.find((s) => s.status === 'running' || s.status === 'queued');
      setSelectedId(active?.id ?? scans[0].id);
    } else if (selectedId && scans.length && !scans.some((s) => s.id === selectedId)) {
      setSelectedId(scans[0].id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanParam, scans]);

  const activeScan = scans.find((s) => s.status === 'running' || s.status === 'queued') ?? null;
  const displayScan = useMemo(() => scans.find((s) => s.id === selectedId) ?? activeScan ?? scans[0] ?? null, [scans, selectedId, activeScan]);
  const isDisplayActive = displayScan?.status === 'running' || displayScan?.status === 'queued';

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [displayScan?.id, displayScan?.logs.length]);

  function pickScan(id: string) {
    setSelectedId(id);
    const next = new URLSearchParams(searchParams);
    next.set('scan', id);
    setSearchParams(next, { replace: true });
  }

  function rescan(scan: Scan) {
    const hint = hostCountHint(scan.target);
    if (scan.mode === 'demo') {
      openScan({ target: hint.count ? scan.target : undefined, profile: scan.profile, mode: 'demo', name: scan.name });
    } else {
      openScan({ target: hint.count ? scan.target : undefined, profile: scan.profile, mode: 'live', name: scan.name });
    }
  }

  async function toggleSchedule(schedule: Schedule) {
    setTogglingSchedule(schedule.id);
    try {
      const res = await apiPatch<{ schedule: Schedule }>(`/api/schedules/${schedule.id}`, { enabled: !schedule.enabled });
      setSchedules((prev) => prev.map((s) => (s.id === schedule.id ? res.schedule : s)));
      toast(res.schedule.enabled ? 'Schedule resumed.' : 'Schedule paused.', 'success');
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not update the schedule.', 'error');
    } finally {
      setTogglingSchedule(null);
    }
  }

  async function removeSchedule(schedule: Schedule) {
    setDeletingSchedule(schedule.id);
    setDeleteError(null);
    try {
      await apiDelete(`/api/schedules/${schedule.id}`);
      setSchedules((prev) => prev.filter((s) => s.id !== schedule.id));
      setDeleteTarget(null);
      toast('Schedule deleted.', 'success');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not delete the schedule.';
      setDeleteError(message);
      toast(message, 'error');
    } finally {
      setDeletingSchedule(null);
    }
  }

  if (loading && !scans.length) return <PageSkeleton rows={3} />;

  const statusMeta = displayScan ? SCAN_STATUS[displayScan.status] ?? SCAN_STATUS.queued : null;

  return (
    <div className="page-stack discovery">
      <div className="page-head">
        <div>
          <div className="eyebrow">Discovery <span className="eyebrow__sep">/</span> Scans &amp; schedules</div>
          <h1>Discovery</h1>
          <p className="page-sub">Sweep your network, pull facts over SNMP, LLDP, WMI and SSH, and keep the inventory fresh on a schedule.</p>
        </div>
        {canRun && (
          <div className="page-head__actions">
            <button type="button" className="btn btn--primary" onClick={() => openScan()}><Plus size={16} /> New scan</button>
          </div>
        )}
      </div>

      {error && <InlineNotice tone="error">{error} <button className="link-btn" onClick={() => load()}>Try again</button></InlineNotice>}

      <div className="discovery-top">
        <section className="scan-console" aria-live="polite">
          <div className="scan-console__pattern" aria-hidden="true" />
          {displayScan ? (
            <>
              <div className="scan-console__head">
                <div className="scan-console__title">
                  <span className="micro-label micro-label--light">{isDisplayActive ? 'Live scan in progress' : 'Selected scan'}</span>
                  <h2>{displayScan.name}</h2>
                  <div className="scan-console__meta">
                    <span className="mono">{displayScan.target}</span>
                    <span className={cx('pill', displayScan.mode === 'demo' ? 'pill--amber' : 'pill--lime')}>
                      {displayScan.mode === 'demo' ? <><FlaskConical size={12} /> Demo lab</> : <><Radar size={12} /> Live network</>}
                    </span>
                    <span className="scan-console__proto">{displayScan.protocols.map((p) => p.toUpperCase()).join(' + ')}</span>
                  </div>
                </div>
                <div className="scan-console__head-right">
                  {statusMeta && (
                    <span className={cx('scan-pill', `scan-pill--${statusMeta.cls}`)}>
                      {displayScan.status === 'running' && <Spinner size={12} />}
                      {displayScan.status === 'completed' && <CheckCircle2 size={13} />}
                      {displayScan.status === 'failed' && <XCircle size={13} />}
                      {statusMeta.label}
                    </span>
                  )}
                  {canRun && !isDisplayActive && hostCountHint(displayScan.target).count > 0 && (
                    <button type="button" className="btn btn--dark-ghost btn--sm" onClick={() => rescan(displayScan)}><RefreshCw size={13} /> Rescan</button>
                  )}
                </div>
              </div>

              <div className="scan-console__progress">
                <div className="scan-console__phase">
                  <span className="scan-console__phase-name">{displayScan.phase}</span>
                  <span className="scan-console__percent mono">{displayScan.progress}%</span>
                </div>
                <div className={cx('progress', displayScan.status === 'running' && 'progress--running', displayScan.status === 'completed' && 'progress--done', displayScan.status === 'failed' && 'progress--failed')}>
                  <span style={{ width: `${Math.max(displayScan.status === 'failed' ? 4 : 0, displayScan.progress)}%` }} />
                </div>
              </div>

              <div className="scan-console__stats">
                <div><span className="micro-label micro-label--light">New assets</span><strong>{displayScan.discovered}</strong></div>
                <div><span className="micro-label micro-label--light">Refreshed</span><strong>{displayScan.updated}</strong></div>
                <div><span className="micro-label micro-label--light">Skipped / failed</span><strong>{displayScan.failed}</strong></div>
                <div><span className="micro-label micro-label--light">Duration</span><strong>{displayScan.durationMs !== null ? formatDuration(displayScan.durationMs) : displayScan.status === 'running' ? 'running…' : '—'}</strong></div>
                <div className="scan-console__stat-time"><span className="micro-label micro-label--light">Started</span><strong>{displayScan.startedAt ? timeAgo(displayScan.startedAt) : '—'}</strong></div>
              </div>

              {displayScan.error && <div className="scan-console__error"><TriangleAlert size={15} /> {displayScan.error}</div>}

              <div className="scan-logs" ref={logRef} aria-label="Scan log">
                {displayScan.logs.length === 0 && <div className="scan-log scan-log--muted"><span className="scan-log__time mono">--:--:--</span><span>Waiting for the first probe result…</span></div>}
                {displayScan.logs.map((l, i) => (
                  <div className={cx('scan-log', `scan-log--${l.level}`)} key={`${l.t}-${i}`}>
                    <span className="scan-log__time mono">{formatTime(l.t)}</span>
                    <span className="scan-log__marker" aria-hidden="true">{l.level === 'success' ? '✓' : l.level === 'warn' ? '!' : l.level === 'error' ? '×' : '›'}</span>
                    <span>{l.message}</span>
                  </div>
                ))}
                {isDisplayActive && <div className="scan-log scan-log--cursor"><span className="scan-log__time mono">{formatTime(new Date().toISOString())}</span><span className="cursor-bar" /></div>}
              </div>
            </>
          ) : (
            <div className="scan-console__empty">
              <EmptyState icon={<ScanSearch size={28} />} title="No discovery scans yet" description="Start with a quick sweep of your network. Sightline probes common ports, queries SNMP and adds what it finds to your inventory." action={canRun ? <button type="button" className="btn btn--lime" onClick={() => openScan()}><Play size={15} /> Run your first scan</button> : undefined} />
            </div>
          )}
        </section>

        <aside className="quick-card card">
          <div className="card__head">
            <div>
              <h2 className="card__title">Start from a playbook</h2>
              <p className="card__sub">Prefilled examples — edit the target before running</p>
            </div>
          </div>
          {canRun ? (
            <>
              <div className="playbook-list">
                {QUICK_PLAYBOOKS.map((p) => (
                  <button type="button" key={p.profile} className="playbook" onClick={() => openScan({ profile: p.profile, target: p.target, mode: 'live' })}>
                    <span className={cx('playbook__icon', `playbook__icon--${p.icon}`)}>
                      {p.icon === 'win' ? <ScanSearch size={18} /> : p.icon === 'deep' ? <Radar size={18} /> : p.icon === 'lldp' ? <Share2 size={18} /> : <FlaskConical size={18} />}
                    </span>
                    <span className="playbook__text">
                      <strong>{p.title}</strong>
                      <span className="mono">{p.target}</span>
                      <small>{p.desc}</small>
                    </span>
                    <ChevronRight size={16} className="playbook__arrow" />
                  </button>
                ))}
              </div>
              <div className="quick-card__foot">
                <div className="quick-card__note"><Info size={14} /> Live playbooks send read-only probes. Windows scans use a temporary scanner service that removes itself.</div>
                <button type="button" className="btn btn--secondary btn--block" onClick={() => openScan({ profile: 'custom' })}><Plus size={15} /> Custom scan</button>
              </div>
            </>
          ) : (
            <div className="empty-inline"><Info size={15} /> Your role can view scans and schedules, but cannot start scans.</div>
          )}
        </aside>
      </div>

      <section className="card history-card">
        <div className="card__head">
          <div>
            <h2 className="card__title">Scan history</h2>
            <p className="card__sub">Select a run to inspect its phases, logs and results</p>
          </div>
          <span className="card__stamp"><History size={13} /> {pluralize(scans.length, 'run')} on record</span>
        </div>
        {scans.length === 0 ? (
          <EmptyState icon={<ScanSearch size={26} />} title="No scans recorded" description="Your completed and failed scans will appear here." />
        ) : (
          <div className="table-scroll">
            <table className="data-table history-table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Target</th>
                  <th>Mode</th>
                  <th>Protocols</th>
                  <th>Status</th>
                  <th>Result</th>
                  <th>Duration</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((scan) => {
                  const meta = SCAN_STATUS[scan.status] ?? SCAN_STATUS.queued;
                  const active = scan.id === displayScan?.id;
                  return (
                    <tr key={scan.id} className={cx('history-row', active && 'history-row--active')} onClick={() => pickScan(scan.id)}>
                      <td>
                        <div className="history-name">
                          <span className={cx('history-name__dot', `history-name__dot--${meta.cls}`)} />
                          <span><strong>{scan.name}</strong><small>{scan.id}</small></span>
                        </div>
                      </td>
                      <td><span className="mono">{scan.target}</span></td>
                      <td><span className={cx('mode-chip', scan.mode === 'demo' && 'mode-chip--demo')}>{scan.mode === 'demo' ? <FlaskConical size={12} /> : <Radar size={12} />} {scan.mode === 'demo' ? 'Demo' : 'Live'}</span></td>
                      <td><div className="proto-row">{scan.protocols.map(protocolChip)}</div></td>
                      <td><span className={cx('scan-pill', `scan-pill--${meta.cls}`)}>{scan.status === 'running' && <Spinner size={11} />}{meta.label}</span></td>
                      <td>
                        {scan.status === 'completed' || scan.status === 'running' ? (
                          <span className="history-result"><b>{scan.discovered}</b> new · <b>{scan.updated}</b> refreshed</span>
                        ) : scan.status === 'failed' ? <span className="muted">No changes</span> : <span className="muted">—</span>}
                      </td>
                      <td><span className="mono">{scan.durationMs !== null ? formatDuration(scan.durationMs) : scan.status === 'running' ? `${scan.progress}%` : '—'}</span></td>
                      <td><span className="time-cell" title={formatDateTime(scan.startedAt ?? scan.createdAt)}>{timeAgo(scan.startedAt ?? scan.createdAt)}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="schedule-section">
        <div className="section-head">
          <div>
            <h2 className="section-title">Scheduled discovery</h2>
            <p className="page-sub">Recurring sweeps run automatically while the Sightline server is online. Real schedules use the first saved credential for each protocol.</p>
          </div>
          {canRun && <button type="button" className="btn btn--secondary" onClick={() => setScheduleOpen(true)}><Plus size={15} /> Add schedule</button>}
        </div>
        {schedules.length === 0 ? (
          <div className="card"><EmptyState icon={<CalendarClock size={26} />} title="No schedules yet" description={canRun ? "Add a schedule so new devices don't wait for someone to press a button." : 'Your role can view schedules, but cannot create them.'} action={canRun ? <button type="button" className="btn btn--primary" onClick={() => setScheduleOpen(true)}><Plus size={15} /> Add schedule</button> : undefined} /></div>
        ) : (
          <div className="schedule-grid">
            {schedules.map((s) => (
              <article key={s.id} className={cx('schedule-card card', !s.enabled && 'schedule-card--paused')}>
                <div className="schedule-card__top">
                  <span className="schedule-card__icon"><CalendarClock size={18} /></span>
                  <div className="schedule-card__title">
                    <h3>{s.name}</h3>
                    <span className="mono">{s.target}</span>
                  </div>
                  <div className="schedule-card__controls">
                    {s.isDemo && <span className="pill pill--neutral" title="Sample schedule. Create a new schedule to automate real scans.">Sample</span>}
                    {canRun && (
                      <>
                        <Toggle checked={s.enabled} onChange={() => toggleSchedule(s)} disabled={s.isDemo || togglingSchedule === s.id} label={`Toggle schedule ${s.name}`} />
                        <button type="button" className="icon-btn icon-btn--sm" onClick={() => { setDeleteError(null); setDeleteTarget(s); }} disabled={deletingSchedule === s.id} aria-label={`Delete schedule ${s.name}`}>{deletingSchedule === s.id ? <Spinner size={14} /> : <Trash2 size={15} />}</button>
                      </>
                    )}
                  </div>
                </div>
                <div className="schedule-card__meta">
                  <span><Clock size={13} /> {CADENCE_LABEL[s.cadence] ?? s.cadence}</span>
                  <span className="mono">{s.mode === 'demo' ? 'DEMO' : 'LIVE'}</span>
                  <div className="proto-row">{s.protocols.map(protocolChip)}</div>
                </div>
                <div className="schedule-card__foot">
                  <span><b>Next run</b> {s.isDemo ? 'Sample only' : s.nextRun ? formatDateTime(s.nextRun) : 'Paused'}</span>
                  <span><b>Last run</b> {s.lastRun ? timeAgo(s.lastRun) : 'Never'}</span>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      {canRun && scheduleOpen && (
        <ScheduleModal
          credentials={credentials}
          onClose={() => setScheduleOpen(false)}
          onCreated={(schedule) => {
            setSchedules((prev) => [...prev, schedule]);
            setScheduleOpen(false);
            toast('Schedule created. It will run automatically while Sightline is online.', 'success');
          }}
        />
      )}
      {canRun && deleteTarget && (
        <ConfirmDialog
          open
          onClose={() => { if (!deletingTarget) { setDeleteTarget(null); setDeleteError(null); } }}
          title="Delete discovery schedule"
          subtitle={deleteTarget.name}
          icon={<Trash2 size={20} />}
          confirmIcon={<Trash2 size={14} />}
          confirmLabel="Delete schedule"
          busyLabel="Deleting…"
          busy={deletingTarget}
          error={deleteError}
          onConfirm={() => { void removeSchedule(deleteTarget); }}
        >
          <InlineNotice tone="warn">
            Sightline will stop running <strong>{deleteTarget.name}</strong> on its schedule. Existing scans stay in history.
          </InlineNotice>
        </ConfirmDialog>
      )}
    </div>
  );
}

function ScheduleModal({ credentials, onClose, onCreated }: { credentials: CredentialsResponse['items']; onClose: () => void; onCreated: (schedule: Schedule) => void }) {
  const [name, setName] = useState('');
  const [target, setTarget] = useState('');
  const [cadence, setCadence] = useState<'hourly' | 'daily' | 'weekly'>('daily');
  const [profile, setProfile] = useState('deep');
  const [mode, setMode] = useState<'live' | 'demo'>('live');
  const [protocols, setProtocols] = useState<Protocol[]>(['snmp', 'wmi', 'ssh']);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const hint = hostCountHint(target);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }
  const activeProfile = SCAN_PROFILES.find((p) => p.key === profile);

  function pickProfile(key: string) {
    setProfile(key);
    const found = SCAN_PROFILES.find((p) => p.key === key);
    if (found && key !== 'custom') setProtocols(found.protocols as Protocol[]);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!target.trim()) { showError('Enter a target IP address, hostname, range or CIDR block.'); return; }
    if (hint.error) { showError(hint.error); return; }
    if (mode === 'live' && !hint.hostname && !isPrivateTarget(target)) { showError('Scheduled live scans are limited to private IPv4 networks. Use demo mode to simulate another range.'); return; }
    if (!protocols.length) { showError('Select at least one protocol.'); return; }
    setSaving(true);
    try {
      const res = await apiPost<{ schedule: Schedule }>('/api/schedules', {
        name: name.trim() || undefined, target: target.trim(), profile, mode, protocols, cadence,
      });
      onCreated(res.schedule);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not create the schedule.');
    } finally {
      setSaving(false);
    }
  }

  const liveProtocols = credentials.filter((c) => !c.isDemo);

  return (
    <Modal open onClose={() => { if (!saving) onClose(); }} title="Add a discovery schedule" subtitle="Sightline will start this scan automatically on your chosen cadence." icon={<CalendarClock size={20} />} size="md">
      <form ref={formRef} onSubmit={submit} className="scan-form">
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <div className="form-grid form-grid--2">
          <Field label="Schedule name" hint="Optional. Defaults to the target and cadence.">
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. HQ user subnet — nightly" maxLength={80} />
          </Field>
          <Field label="Cadence">
            <select className="select" value={cadence} onChange={(e) => setCadence(e.target.value as 'hourly' | 'daily' | 'weekly')}>
              <option value="hourly">Every hour</option>
              <option value="daily">Every day</option>
              <option value="weekly">Every week</option>
            </select>
          </Field>
        </div>
        <Field label="Target" required hint={scheduleTargetHint(target)} error={hint.error}>
          <input className="input mono" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="10.10.30.0/24 or host" maxLength={253} spellCheck={false} />
        </Field>
        {mode === 'live' && target && !hint.error && !hint.hostname && !isPrivateTarget(target) && (
          <InlineNotice tone="error">Scheduled live scans are limited to private IPv4 networks. Use demo mode to simulate public addresses.</InlineNotice>
        )}
        <div className="form-grid form-grid--2">
          <Field label="Profile" hint={activeProfile?.desc}>
            <select className="select" value={profile} onChange={(e) => pickProfile(e.target.value)}>
              {SCAN_PROFILES.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}
            </select>
          </Field>
          <Field label="Run mode" hint={mode === 'demo' ? 'Demo mode simulates each run. No packets are sent.' : 'Live mode sends real read-only probes.'}>
            <select className="select" value={mode} onChange={(e) => setMode(e.target.value as 'live' | 'demo')}>
              <option value="live">Live network</option>
              <option value="demo">Demo lab (simulated)</option>
            </select>
          </Field>
        </div>
        <div className="field">
          <span className="field__label">Protocols</span>
          <div className="chip-options">
            {(['snmp', 'lldp', 'wmi', 'ssh'] as Protocol[]).map((p) => (
              <button type="button" key={p} aria-pressed={protocols.includes(p)} className={cx('chip-option', protocols.includes(p) && 'chip-option--active')} onClick={() => setProtocols((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]))}>
                {protocols.includes(p) && <CheckCircle2 size={14} />} {p.toUpperCase()}
              </button>
            ))}
          </div>
        </div>
        {mode === 'live' && (
          <InlineNotice tone="neutral" icon={<Info size={15} />}>
            {liveProtocols.length === 0
              ? 'You have no real credential profiles yet. Scheduled scans will still run, but only SNMP with the "public" fallback and unauthenticated network probes will work.'
              : `Each run will use your saved ${Array.from(new Set(liveProtocols.map((c) => c.protocol.toUpperCase()))).join(', ')} credential profiles.`}
          </InlineNotice>
        )}
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>{saving ? <><Spinner size={15} /> Creating…</> : <><Plus size={15} /> Create schedule</>}</button>
        </div>
      </form>
    </Modal>
  );
}
