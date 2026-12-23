import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight, ArrowUpRight, CircleAlert, Cloud, Radar, RefreshCw, ScanSearch, ShieldAlert, Sparkles, Wrench,
} from 'lucide-react';
import type { Activity, OverviewData } from '../../shared/types';
import { apiGet, formatDateTime, greeting, percent, pluralize, timeAgo, todayLabel, type OverviewResponse } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import {
  AssetTypeIcon, DonutChart, InlineNotice, PageSkeleton, Ring, SeverityBadge, SourceIcon, StatusPill, TYPE_COLORS, TypeGlyph, cx,
} from '../components/ui';

const ACTIVITY_ICONS: Record<Activity['type'], typeof Radar> = {
  discovery: Sparkles,
  scan: ScanSearch,
  cloud: Cloud,
  finding: ShieldAlert,
  system: Wrench,
  asset: Wrench,
};

const SEV_COLORS: Record<string, string> = { critical: '#ff6b6b', high: '#ff9a5c', medium: '#ffb454', low: '#93a4b8' };

export function Overview() {
  const navigate = useNavigate();
  const { openScan, refreshTick, can } = useAppActions();
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  function load() {
    setError(null);
    apiGet<OverviewResponse>('/api/overview')
      .then((res) => setData(res))
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load the overview.'))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshTick]);

  if (loading && !data) return <PageSkeleton rows={4} />;
  if (error && !data) {
    return (
      <InlineNotice tone="error">
        {error} <button className="link-btn" onClick={load}>Try again</button>
      </InlineNotice>
    );
  }
  if (!data) return null;

  const { stats } = data;
  const sites = data.siteDistribution.filter((site) => site.id !== null).length;
  const onlinePct = percent(stats.online, stats.totalAssets);
  const coveredPct = stats.coveragePercent;
  const knownTypes = data.typeDistribution.filter((t) => t.key !== 'unknown');
  const unclassified = data.typeDistribution.find((t) => t.key === 'unknown')?.count ?? 0;
  const topTypes = data.typeDistribution.slice(0, 4);
  const otherCount = stats.totalAssets - topTypes.reduce((s, t) => s + t.count, 0);
  const ringColor = onlinePct >= 85 ? '#36d99a' : onlinePct >= 60 ? '#ffb454' : '#ff6b6b';
  const lastScanStatusLabel = stats.lastScanStatus === 'completed' ? 'Completed' : stats.lastScanStatus === 'failed' ? 'Failed' : stats.lastScanStatus === 'running' ? 'Running' : stats.lastScanStatus ?? 'No scans yet';
  const setupsNeeded = data.protocolHealth.filter((p) => p.status === 'needs_setup');

  return (
    <div className="page-stack overview">
      <div className="page-head">
        <div>
          <div className="eyebrow">{todayLabel()} <span className="eyebrow__sep">/</span> Network overview</div>
          <h1>{greeting()}. Here&apos;s what&apos;s on your network.</h1>
          <p className="page-sub">
            {pluralize(stats.totalAssets, 'asset')} across {pluralize(sites, 'site')}.
            {stats.criticalFindings > 0 ? ` ${stats.criticalFindings} critical finding${stats.criticalFindings === 1 ? '' : 's'} need${stats.criticalFindings === 1 ? 's' : ''} attention.` : ' No critical findings right now.'}
          </p>
        </div>
        <div className="page-head__actions">
          <button type="button" className="btn btn--secondary" onClick={load} title="Refresh overview"><RefreshCw size={15} /> Refresh</button>
          {can('discovery.run') && <button type="button" className="btn btn--primary" onClick={() => openScan()}><Radar size={16} /> Run discovery</button>}
        </div>
      </div>

      <section className="stat-row" aria-label="Key metrics">
        <div className="stat-hero">
          <div className="stat-hero__pattern" aria-hidden="true" />
          <div className="stat-hero__top">
            <span className="micro-label micro-label--light">Assets under management</span>
            <span className="pill pill--lime"><ArrowUpRight size={12} /> {stats.discoveredThisWeek} new this week</span>
          </div>
          <div className="stat-hero__value">{stats.totalAssets}</div>
          <div className="stat-hero__sub">Agentless facts from {stats.sources} collection channels</div>
          <div className="stack-bar" aria-hidden="true">
            {data.typeDistribution.map((t) => (
              <span key={t.key} style={{ width: `${(t.count / Math.max(1, stats.totalAssets)) * 100}%`, background: TYPE_COLORS[t.key] ?? TYPE_COLORS.unknown }} title={`${t.label}: ${t.count}`} />
            ))}
          </div>
          <div className="stat-hero__legend">
            {topTypes.map((t) => (
              <span key={t.key}><i style={{ background: TYPE_COLORS[t.key] ?? TYPE_COLORS.unknown }} /> {t.label} <b>{t.count}</b></span>
            ))}
            {otherCount > 0 && <span>Other <b>{otherCount}</b></span>}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card__head">
            <span className="micro-label">Online right now</span>
            <Ring value={onlinePct} size={48} stroke={5} color={ringColor} />
          </div>
          <div className="kpi-card__value">{stats.online}<span className="kpi-card__of">/ {stats.totalAssets}</span></div>
          <div className="status-bar" aria-hidden="true">
            <span style={{ width: `${percent(stats.online, stats.totalAssets)}%`, background: '#36d99a' }} />
            <span style={{ width: `${percent(stats.warning, stats.totalAssets)}%`, background: '#ffb454' }} />
            <span style={{ width: `${percent(stats.offline, stats.totalAssets)}%`, background: '#7b8fa3' }} />
            <span style={{ width: `${percent(stats.unknown, stats.totalAssets)}%`, background: '#4a6072' }} />
          </div>
          <div className="kpi-card__breakdown">
            <span><i className="dot dot--ok" /> {stats.online} online</span>
            {stats.warning > 0 && <span><i className="dot dot--warn" /> {stats.warning} warning</span>}
            {stats.offline > 0 && <span><i className="dot dot--off" /> {stats.offline} offline</span>}
            {stats.unknown > 0 && <span><i className="dot dot--unknown" /> {stats.unknown} unknown</span>}
          </div>
        </div>

        <Link to="/findings" className="kpi-card kpi-card--link">
          <div className="kpi-card__head">
            <span className="micro-label">Open findings</span>
            <span className="kpi-card__arrow"><ArrowUpRight size={16} /></span>
          </div>
          <div className="kpi-card__value">{stats.openFindings}</div>
          <div className="kpi-card__meta">
            {stats.criticalFindings > 0
              ? <span className="pill pill--danger"><CircleAlert size={12} /> {stats.criticalFindings} critical</span>
              : <span className="pill pill--ok">Nothing critical</span>}
            <span className="kpi-card__muted">across {data.severityDistribution.filter((s) => s.count > 0).length} severity levels</span>
          </div>
          <div className="sev-mini-bar" aria-hidden="true">
            {data.severityDistribution.map((s) => (
              <span key={s.key} style={{ flex: s.count || 0.001, background: SEV_COLORS[s.key] }} title={`${s.label}: ${s.count}`} />
            ))}
          </div>
          <div className="kpi-card__breakdown">
            {data.severityDistribution.map((s) => (
              <span key={s.key}><i className="dot" style={{ background: SEV_COLORS[s.key] }} /> {s.count} {s.label.toLowerCase()}</span>
            ))}
          </div>
        </Link>

        <div className="kpi-card">
          <div className="kpi-card__head">
            <span className="micro-label">Last discovery</span>
            <span className={cx('pill', stats.lastScanStatus === 'completed' ? 'pill--ok' : stats.lastScanStatus === 'failed' ? 'pill--danger' : 'pill--neutral')}>{lastScanStatusLabel}</span>
          </div>
          <div className="kpi-card__value kpi-card__value--time">{stats.lastScanAt ? timeAgo(stats.lastScanAt) : 'Not yet'}</div>
          <div className="kpi-card__meta kpi-card__meta--column">
            <span className="kpi-card__scan-name">{stats.lastScanName ?? 'Run your first discovery scan'}</span>
            {stats.lastScanAt && <span className="kpi-card__muted">{formatDateTime(stats.lastScanAt)}</span>}
          </div>
          <Link to="/discovery" className="inline-link">View scan history <ArrowRight size={14} /></Link>
        </div>
      </section>

      <section className="dash-grid">
        <div className="card span-5">
          <div className="card__head">
            <div>
              <h2 className="card__title">Asset mix</h2>
              <p className="card__sub">Every device class on the network</p>
            </div>
            <Link to="/assets" className="inline-link">All assets <ArrowRight size={14} /></Link>
          </div>
          <div className="mix-body">
            <DonutChart
              size={188}
              thickness={24}
              centerValue={stats.totalAssets}
              centerLabel="assets"
              data={data.typeDistribution.map((t) => ({ label: t.label, value: t.count, color: TYPE_COLORS[t.key] ?? TYPE_COLORS.unknown }))}
            />
            <div className="mix-legend">
              {data.typeDistribution.map((t) => (
                <button type="button" key={t.key} className="mix-legend__row" onClick={() => navigate(`/assets?type=${t.key}`)} title={`View ${t.label.toLowerCase()}`}>
                  <span className="mix-legend__dot" style={{ background: TYPE_COLORS[t.key] ?? TYPE_COLORS.unknown }} />
                  <span className="mix-legend__icon"><AssetTypeIcon type={t.key} size={15} /></span>
                  <span className="mix-legend__name">{t.label}</span>
                  <span className="mix-legend__count">{t.count}</span>
                  <span className="mix-legend__pct">{percent(t.count, stats.totalAssets)}%</span>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="card span-4">
          <div className="card__head">
            <div>
              <h2 className="card__title">Discovery coverage</h2>
              <p className="card__sub">How each asset enters the inventory</p>
            </div>
            <Link to="/integrations" className="inline-link">Collectors <ArrowRight size={14} /></Link>
          </div>
          <div className="coverage-top">
            <Ring value={coveredPct} size={72} stroke={7} color="#38d6ff" label={`${coveredPct}%`} />
            <div>
              <strong>{coveredPct}% of assets are fully inventoried</strong>
              <p>Identified through at least one credentialed protocol, not just a port probe.</p>
            </div>
          </div>
          <div className="coverage-list">
            {data.protocolHealth.map((p) => (
              <Link to="/integrations" key={p.key} className="coverage-row">
                <span className={cx('coverage-row__icon', `coverage-row__icon--${p.key}`)}>
                  {p.key === 'snmp' && <SourceIcon source="snmp" size={16} />}
                  {p.key === 'lldp' && <SourceIcon source="lldp" size={16} />}
                  {p.key === 'wmi' && <SourceIcon source="wmi" size={16} />}
                  {p.key === 'ssh' && <SourceIcon source="ssh" size={16} />}
                  {p.key === 'cloud' && <SourceIcon source="cloud" size={16} />}
                </span>
                <span className="coverage-row__main">
                  <span className="coverage-row__name">{p.label} <b>{p.assets}</b> assets</span>
                  <span className="coverage-row__detail">{p.detail}</span>
                </span>
                <span className={cx('coverage-row__state', p.status === 'operational' ? 'coverage-row__state--ok' : 'coverage-row__state--setup')}>
                  {p.status === 'operational' ? 'Ready' : 'Set up'}
                </span>
              </Link>
            ))}
          </div>
        </div>

        <div className="card span-3">
          <div className="card__head">
            <div>
              <h2 className="card__title">Network segments</h2>
              <p className="card__sub">Assets and reachability by location</p>
            </div>
          </div>
          <div className="segment-list">
            {data.locationDistribution.map((loc) => {
              const pct = percent(loc.online, loc.count);
              const cloud = /AWS|Azure|GCP/.test(loc.location);
              return (
                <div className="segment" key={loc.location}>
                  <div className="segment__top">
                    <span className="segment__name">{cloud && <Cloud size={14} />}{loc.location}</span>
                    <span className="segment__count">{loc.count} <small>assets</small></span>
                  </div>
                  <div className="segment__bar"><span style={{ width: `${pct}%` }} /></div>
                  <div className="segment__foot">
                    <span>{loc.online} online · {loc.count - loc.online} not online</span>
                    <span className="mono">{pct}%</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      <section className="dash-grid">
        <div className="card span-7">
          <div className="card__head">
            <div>
              <h2 className="card__title">Needs attention</h2>
              <p className="card__sub">Highest-severity open findings across the estate</p>
            </div>
            <Link to="/findings" className="inline-link">All {stats.openFindings} findings <ArrowRight size={14} /></Link>
          </div>
          {data.attention.length === 0 ? (
            <div className="empty-inline">No open findings. Your estate is clear for now.</div>
          ) : (
            <div className="attention-list">
              {data.attention.map((item) => (
                <button type="button" key={item.id} className="attention-row" onClick={() => navigate(`/assets/${item.assetId}`)}>
                  <span className="attention-row__bar" style={{ background: SEV_COLORS[item.severity] }} />
                  <SeverityBadge severity={item.severity} />
                  <span className="attention-row__main">
                    <strong>{item.title}</strong>
                    <small>{item.detail}</small>
                  </span>
                  <span className="attention-row__time">{timeAgo(item.createdAt)}</span>
                  <ArrowUpRight size={16} className="attention-row__arrow" />
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="card span-5">
          <div className="card__head">
            <div>
              <h2 className="card__title">Activity</h2>
              <p className="card__sub">Latest discoveries and inventory changes</p>
            </div>
          </div>
          <div className="activity-list">
            {data.recentActivity.slice(0, 7).map((a) => {
              const Icon = ACTIVITY_ICONS[a.type] ?? Sparkles;
              return (
                <div className="activity-row" key={a.id}>
                  <span className={cx('activity-row__icon', `activity-row__icon--${a.type}`)}><Icon size={14} /></span>
                  <div className="activity-row__main">
                    <strong>{a.title}</strong>
                    <span>{a.detail}</span>
                  </div>
                  <time title={formatDateTime(a.createdAt)}>{timeAgo(a.createdAt)}</time>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      <section className="dash-grid">
        <div className="card span-8">
          <div className="card__head">
            <div>
              <h2 className="card__title">Recently discovered</h2>
              <p className="card__sub">Newest assets added to the inventory</p>
            </div>
            <Link to="/assets?sort=firstSeen&order=desc" className="inline-link">Open inventory <ArrowRight size={14} /></Link>
          </div>
          <div className="mini-table" role="table">
            <div className="mini-table__head" role="row">
              <span>Asset</span><span>Type</span><span>IP address</span><span>Source</span><span>Status</span><span>First seen</span>
            </div>
            {data.recentAssets.map((asset) => (
              <Link to={`/assets/${asset.id}`} className="mini-table__row" role="row" key={asset.id}>
                <span className="mini-table__asset">
                  <TypeGlyph type={asset.type} size="sm" />
                  <span><strong>{asset.hostname}</strong><small>{asset.manufacturer ?? 'Unknown vendor'} {asset.model ? `· ${asset.model}` : ''}</small></span>
                </span>
                <span className="mini-table__type">{asset.type === 'unknown' ? 'Unclassified' : asset.type.replace('_', ' ')}</span>
                <span className="mono mini-table__ip">{asset.ip ?? '—'}</span>
                <span className="mini-table__sources">{asset.sources.slice(0, 2).map((s) => <span key={s} title={s.toUpperCase()}><SourceIcon source={s} /></span>)}</span>
                <span><StatusPill status={asset.status} /></span>
                <span className="mini-table__time">{timeAgo(asset.firstSeen)}</span>
              </Link>
            ))}
          </div>
        </div>

        <div className="gap-card span-4">
          <div className="gap-card__dots" aria-hidden="true" />
          <span className="micro-label micro-label--light">Close the gaps</span>
          {unclassified > 0 ? (
            <>
              <div className="gap-card__number">{unclassified}</div>
              <h3>unclassified device{unclassified === 1 ? '' : 's'} on your network</h3>
              <p>These hosts answered probes but have no owner, device type or credentialed facts yet.</p>
              <div className="gap-card__actions">
                <Link to="/assets?type=unknown" className="btn btn--lime">Review devices <ArrowRight size={15} /></Link>
                {setupsNeeded.length > 0 && <Link to="/integrations" className="gap-card__link">Connect collectors</Link>}
              </div>
            </>
          ) : (
            <>
              <div className="gap-card__number">0</div>
              <h3>unclassified devices. Nice and tidy.</h3>
              <p>Keep it that way with scheduled discovery and read-only collector profiles.</p>
              <div className="gap-card__actions">
                <Link to="/discovery" className="btn btn--lime">Schedule a scan <ArrowRight size={15} /></Link>
              </div>
            </>
          )}
          <div className="gap-card__foot">
            <ShieldAlert size={14} /> {knownTypes.length} known device classes · {onlinePct}% online right now
          </div>
        </div>
      </section>
    </div>
  );
}

export type { OverviewData };
