import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Check, CircleAlert, CircleCheck, Filter, RefreshCw, Search, ShieldAlert, ShieldCheck, X,
} from 'lucide-react';
import type { Finding, Severity } from '../../shared/types';
import { apiGet, apiPatch, formatDate, timeAgo, type FindingsResponse } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { EmptyState, InlineNotice, PageSkeleton, SeverityBadge, Spinner, cx } from '../components/ui';

const SEVERITIES: { key: Severity; label: string; blurb: string }[] = [
  { key: 'critical', label: 'Critical', blurb: 'Fix now — direct business risk' },
  { key: 'high', label: 'High', blurb: 'Fix this sprint' },
  { key: 'medium', label: 'Medium', blurb: 'Plan and schedule' },
  { key: 'low', label: 'Low', blurb: 'Housekeeping' },
];

export function Findings() {
  const { toast, refreshTick, bumpRefresh, can } = useAppActions();
  const [searchParams, setSearchParams] = useSearchParams();
  const [status, setStatus] = useState(searchParams.get('status') ?? 'open');
  const [severity, setSeverity] = useState(searchParams.get('severity') ?? 'all');
  const [category, setCategory] = useState(searchParams.get('category') ?? 'all');
  const [query, setQuery] = useState('');
  const [data, setData] = useState<FindingsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    const p = new URLSearchParams(searchParams);
    if (status !== 'all') p.set('status', status); else p.delete('status');
    if (severity !== 'all') p.set('severity', severity); else p.delete('severity');
    if (category !== 'all') p.set('category', category); else p.delete('category');
    setSearchParams(p, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status, severity, category]);

  function load(showSpinner = false) {
    if (showSpinner) setLoading(true);
    setError(null);
    const params = new URLSearchParams();
    params.set('status', status);
    params.set('severity', severity);
    params.set('category', category);
    apiGet<FindingsResponse>(`/api/findings?${params.toString()}`)
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load findings.'))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    load(!data);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status, severity, category, refreshTick]);

  const items = useMemo(() => {
    const list = data?.items ?? [];
    const q = query.trim().toLowerCase();
    if (!q) return list;
    return list.filter((f) => [f.title, f.description, f.assetHostname ?? '', f.assetIp ?? '', f.category].some((v) => v.toLowerCase().includes(q)));
  }, [data, query]);

  async function toggleFinding(finding: Finding) {
    setBusyId(finding.id);
    const next = finding.status === 'open' ? 'resolved' : 'open';
    try {
      await apiPatch(`/api/findings/${finding.id}`, { status: next });
      toast(next === 'resolved' ? `Resolved: ${finding.title}` : `Reopened: ${finding.title}`, 'success');
      bumpRefresh();
      load();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not update the finding.', 'error');
    } finally {
      setBusyId(null);
    }
  }

  if (loading && !data) return <PageSkeleton rows={4} />;

  const summary = data?.summary ?? { open: 0, resolved: 0, critical: 0, high: 0, medium: 0, low: 0 };
  const activeFilters = severity !== 'all' || category !== 'all' || !!query.trim() || status !== 'open';

  function clearFilters() {
    setStatus('open'); setSeverity('all'); setCategory('all'); setQuery('');
  }

  return (
    <div className="page-stack findings-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Findings <span className="eyebrow__sep">/</span> Risk register</div>
          <h1>Findings</h1>
          <p className="page-sub">Security, exposure and lifecycle gaps surfaced by discovery and cloud sync — ranked by what to fix first.</p>
        </div>
        <div className="page-head__actions">
          <span className="resolution-note"><ShieldCheck size={15} /> {summary.resolved} resolved so far</span>
        </div>
      </div>

      <div className="sev-cards" role="group" aria-label="Open findings by severity">
        {SEVERITIES.map((s) => {
          const active = severity === s.key && status === 'open';
          return (
            <button
              type="button"
              key={s.key}
              className={cx('sev-card', `sev-card--${s.key}`, active && 'sev-card--active')}
              onClick={() => { setStatus('open'); setSeverity(active ? 'all' : s.key); }}
            >
              <div className="sev-card__top">
                <SeverityBadge severity={s.key} />
                {active && <Check size={15} />}
              </div>
              <div className="sev-card__value">{summary[s.key]}</div>
              <div className="sev-card__label">open {s.label.toLowerCase()} finding{summary[s.key] === 1 ? '' : 's'}</div>
              <div className="sev-card__blurb">{s.blurb}</div>
            </button>
          );
        })}
      </div>

      <div className="card filter-card">
        <div className="finding-filters">
          <div className="status-tabs" role="tablist" aria-label="Finding status">
            {[
              { key: 'open', label: `Open (${summary.open})` },
              { key: 'resolved', label: `Resolved (${summary.resolved})` },
              { key: 'all', label: 'All' },
            ].map((tab) => (
              <button type="button" key={tab.key} role="tab" aria-selected={status === tab.key} className={cx('status-tab', status === tab.key && 'status-tab--active')} onClick={() => setStatus(tab.key)}>{tab.label}</button>
            ))}
          </div>
          <div className="finding-filters__right">
            <div className="filter-search filter-search--compact">
              <Search size={15} aria-hidden="true" />
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search findings or assets…" aria-label="Search findings" />
              {query && <button type="button" className="filter-search__clear" onClick={() => setQuery('')} aria-label="Clear search"><X size={13} /></button>}
            </div>
            <label className="filter-select">
              <span>Severity</span>
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="all">Any severity</option>
                {SEVERITIES.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
              </select>
            </label>
            <label className="filter-select">
              <span>Category</span>
              <select value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="all">All categories</option>
                {(data?.categories ?? []).map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </label>
            {activeFilters && <button type="button" className="link-btn" onClick={clearFilters}><Filter size={13} /> Reset</button>}
          </div>
        </div>
      </div>

      {error && <InlineNotice tone="error">{error} <button className="link-btn" onClick={() => load(true)}>Try again</button></InlineNotice>}

      <div className={cx('card table-card', loading && 'is-loading')}>
        {items.length === 0 ? (
          <EmptyState
            icon={status === 'open' ? <ShieldCheck size={28} /> : <ShieldAlert size={28} />}
            title={status === 'open' && !query.trim() && severity === 'all' && category === 'all' ? 'No open findings' : 'No findings match these filters'}
            description={status === 'open' && !query.trim() ? 'Everything looks clear. New findings appear here after discovery or cloud sync.' : 'Try a different search term, severity or status.'}
            action={activeFilters ? <button type="button" className="btn btn--secondary" onClick={clearFilters}>Reset filters</button> : undefined}
          />
        ) : (
          <div className="table-scroll">
            <table className="data-table findings-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Asset</th>
                  <th>Category</th>
                  <th>Detected</th>
                  <th>Status</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {items.map((f) => (
                  <tr key={f.id} className={cx('finding-row', f.status === 'resolved' && 'finding-row--resolved')}>
                    <td><SeverityBadge severity={f.severity} /></td>
                    <td>
                      <div className="finding-cell">
                        <strong>{f.title}</strong>
                        <p>{f.description}</p>
                      </div>
                    </td>
                    <td>
                      <Link to={`/assets/${f.assetId}`} className="finding-asset">
                        <strong>{f.assetHostname ?? 'Unknown asset'}</strong>
                        {f.assetIp && <small className="mono">{f.assetIp}</small>}
                      </Link>
                    </td>
                    <td><span className="category-chip">{f.category}</span></td>
                    <td><span className="time-cell" title={formatDate(f.detectedAt)}>{timeAgo(f.detectedAt)}</span></td>
                    <td>
                      <span className={cx('finding-status', f.status === 'open' ? 'finding-status--open' : 'finding-status--resolved')}>
                        {f.status === 'open' ? <CircleAlert size={12} /> : <CircleCheck size={12} />} {f.status === 'open' ? 'Open' : 'Resolved'}
                      </span>
                    </td>
                    <td>
                      {can('findings.manage') ? (
                        <button
                          type="button"
                          className={cx('btn btn--sm', f.status === 'open' ? 'btn--secondary' : 'btn--ghost')}
                          disabled={busyId === f.id}
                          onClick={() => toggleFinding(f)}
                        >
                          {busyId === f.id ? <Spinner size={13} /> : f.status === 'open' ? <Check size={14} /> : <RefreshCw size={13} />}
                          {f.status === 'open' ? 'Resolve' : 'Reopen'}
                        </button>
                      ) : <span className="muted">Read only</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {items.length > 0 && (
          <div className="table-foot">
            <span className="table-foot__info">Showing <b>{items.length}</b> of <b>{data?.total ?? items.length}</b> finding{items.length === 1 ? '' : 's'}{query.trim() ? ' after search' : ''}</span>
            <span className="table-foot__hint">Resolved findings stay on record with the time they were closed.</span>
          </div>
        )}
      </div>
    </div>
  );
}
