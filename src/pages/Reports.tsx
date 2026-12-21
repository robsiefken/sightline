import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowDownToLine, ArrowUpRight, Boxes, CircleCheck, Cloud, FileJson, FileSpreadsheet, Globe, Layers, MapPin, Printer, ShieldAlert,
} from 'lucide-react';
import {
  Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import {
  apiGet, formatDateTime, percent, pluralize, timeAgo, todayLabel, type OverviewResponse,
} from '../lib/api';
import { useAppActions } from '../lib/app-context';
import {
  DonutChart, InlineNotice, PageSkeleton, Ring, SeverityBadge, TYPE_COLORS,
} from '../components/ui';

const OS_COLORS = ['#38d6ff', '#36d99a', '#ffb454', '#a78bfa', '#ff7b6b', '#2dd4bf', '#c49a6c', '#94a3b8', '#758a9c', '#b8ff5c'];

const SOURCE_META: Record<string, { label: string; color: string; desc: string }> = {
  snmp: { label: 'SNMP', color: '#36d99a', desc: 'Network gear, printers, IoT' },
  wmi: { label: 'WMI', color: '#7fa2ff', desc: 'Windows workstations & servers' },
  ssh: { label: 'SSH', color: '#bfa8ff', desc: 'Linux, macOS & appliances' },
  cloud: { label: 'Cloud APIs', color: '#ffb454', desc: 'AWS, Azure, Google Cloud' },
  network: { label: 'Network probe', color: '#94a3b8', desc: 'Unauthenticated fingerprint' },
};

function ChartTooltip({ active, payload }: any) {
  if (!active || !payload?.length) return null;
  const item = payload[0];
  return (
    <div className="chart-tooltip">
      <span>{item.payload.label ?? item.payload.name}</span>
      <strong>{item.value} assets</strong>
    </div>
  );
}

export function Reports() {
  const { refreshTick } = useAppActions();
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  function load() {
    setError(null);
    apiGet<OverviewResponse>('/api/overview')
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load report data.'))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshTick]);

  if (loading && !data) return <PageSkeleton rows={4} />;
  if (error && !data) return <InlineNotice tone="error">{error} <button className="link-btn" onClick={load}>Try again</button></InlineNotice>;
  if (!data) return null;

  const { stats } = data;
  const typeRows = data.typeDistribution.map((t) => ({ label: t.label.replace('Routers & firewalls', 'Routers / firewalls'), count: t.count, color: TYPE_COLORS[t.key] ?? TYPE_COLORS.unknown }));
  const maxType = Math.max(1, ...typeRows.map((r) => r.count));
  const osData = data.osFamilies.map((o, i) => ({ label: o.name, value: o.count, color: OS_COLORS[i % OS_COLORS.length] }));
  const cloudAssets = data.locationDistribution.filter((l) => /AWS|Azure|GCP/.test(l.location)).reduce((s, l) => s + l.count, 0);
  const onPrem = stats.totalAssets - cloudAssets;
  const managedPct = stats.coveragePercent;
  const siteGroups = data.siteDistribution.filter((site) => site.id !== null).length;
  const openPct = percent(stats.openFindings, stats.totalAssets);
  const printerFindings = data.printerHealthFindings ?? [];

  return (
    <div className="page-stack reports-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Reports <span className="eyebrow__sep">/</span> Inventory intelligence</div>
          <h1>Reports</h1>
          <p className="page-sub">A live snapshot of what you own, where it runs, how it was discovered and where the gaps are.</p>
        </div>
        <div className="page-head__actions">
          <a href="/api/export/assets.json" className="btn btn--secondary" download><FileJson size={15} /> Export JSON</a>
          <a href="/api/export/assets.csv" className="btn btn--primary" download><ArrowDownToLine size={15} /> Export CSV</a>
        </div>
      </div>

      <section className="report-banner">
        <div className="report-banner__pattern" aria-hidden="true" />
        <div className="report-banner__lead">
          <span className="micro-label micro-label--light">Inventory snapshot · {todayLabel()}</span>
          <h2>{pluralize(stats.totalAssets, 'asset')}, {stats.sources} discovery channels, {siteGroups} sites.</h2>
          <p>Everything below is calculated live from the Sightline inventory. Exports use the same data.</p>
        </div>
        <div className="report-banner__stats">
          <div><span className="micro-label micro-label--light">Coverage</span><strong>{managedPct}%</strong></div>
          <div><span className="micro-label micro-label--light">Online</span><strong>{percent(stats.online, stats.totalAssets)}%</strong></div>
          <div><span className="micro-label micro-label--light">Open findings</span><strong>{stats.openFindings}</strong></div>
          <div><span className="micro-label micro-label--light">Last sweep</span><strong>{stats.lastScanAt ? formatDateTime(stats.lastScanAt).split(', ')[1] ?? 'today' : '—'}</strong></div>
        </div>
      </section>

      <div className="reports-grid">
        <section className="card span-12 printer-health-report">
          <div className="card__head">
            <div>
              <h2 className="card__title">Printer health findings</h2>
              <p className="card__sub">Open printer problems from SNMP health checks, with details and suggested fixes</p>
            </div>
            <span className="card__stamp"><Printer size={13} /> {printerFindings.length} open</span>
          </div>
          {printerFindings.length === 0 ? (
            <div className="empty-inline"><CircleCheck size={16} /> No open printer health findings. SNMP health checks did not report a printer problem.</div>
          ) : (
            <div className="report-findings-list">
              {printerFindings.map((finding) => (
                <article key={finding.id} className="finding-card">
                  <div className="finding-card__head">
                    <SeverityBadge severity={finding.severity} />
                    <h3>{finding.title}</h3>
                    <span className="finding-card__age" title={formatDateTime(finding.detectedAt)}>Detected {timeAgo(finding.detectedAt)}</span>
                  </div>
                  <p className="finding-card__desc">{finding.description}</p>
                  <div className="finding-card__fix">
                    <span className="finding-card__fix-label">Suggested fix</span>
                    <p>{finding.remediation}</p>
                  </div>
                  <div className="finding-card__meta report-finding__meta">
                    <Link to={`/assets/${finding.assetId}`} className="report-finding__asset">
                      <Printer size={12} aria-hidden="true" />
                      <span>{finding.assetHostname ?? 'Unknown asset'}</span>
                      {finding.assetIp && <small className="mono">{finding.assetIp}</small>}
                    </Link>
                    <span className="category-chip">{finding.category}</span>
                    <Link to={`/assets/${finding.assetId}`} className="link-btn report-finding__link">Open asset <ArrowUpRight size={12} /></Link>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="card span-7">
          <div className="card__head">
            <div>
              <h2 className="card__title">Inventory by device type</h2>
              <p className="card__sub">How the estate breaks down across servers, endpoints, network and IoT</p>
            </div>
            <span className="card__stamp"><Boxes size={13} /> {stats.totalAssets} assets</span>
          </div>
          <div className="type-bars">
            {typeRows.map((row) => (
              <div className="type-bar-row" key={row.label}>
                <span className="type-bar-row__label">{row.label}</span>
                <div className="type-bar-row__track">
                  <span style={{ width: `${(row.count / maxType) * 100}%`, background: row.color }} />
                </div>
                <span className="type-bar-row__value mono">{row.count}</span>
                <span className="type-bar-row__pct mono">{percent(row.count, stats.totalAssets)}%</span>
              </div>
            ))}
          </div>
        </section>

        <section className="card span-5">
          <div className="card__head">
            <div>
              <h2 className="card__title">Operating systems</h2>
              <p className="card__sub">OS families detected by credentialed protocols</p>
            </div>
          </div>
          <div className="os-chart">
            <DonutChart data={osData} size={168} thickness={22} centerValue={data.osFamilies.length} centerLabel="families" />
            <div className="os-legend">
              {osData.map((o) => (
                <div className="os-legend__row" key={o.label}>
                  <span className="os-legend__dot" style={{ background: o.color }} />
                  <span className="os-legend__name">{o.label}</span>
                  <span className="os-legend__count mono">{o.value}</span>
                  <span className="os-legend__pct mono">{percent(o.value, stats.totalAssets)}%</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="card span-5">
          <div className="card__head">
            <div>
              <h2 className="card__title">Where assets live</h2>
              <p className="card__sub">On-premises sites, unassigned devices and cloud regions</p>
            </div>
            <span className="card__stamp"><Globe size={13} /> {data.locationDistribution.length} groups</span>
          </div>
          <div className="location-split">
            <div className="location-split__bar" aria-hidden="true">
              <span style={{ width: `${percent(onPrem, stats.totalAssets)}%`, background: '#38d6ff' }} />
              <span style={{ width: `${percent(cloudAssets, stats.totalAssets)}%`, background: '#b8ff5c' }} />
            </div>
            <div className="location-split__legend">
              <span><i style={{ background: '#38d6ff' }} /> On-premises <b>{onPrem}</b></span>
              <span><i style={{ background: '#b8ff5c' }} /> Cloud <b>{cloudAssets}</b></span>
            </div>
          </div>
          <div className="loc-report-list">
            {data.locationDistribution.map((loc) => {
              const pct = percent(loc.online, loc.count);
              return (
                <div className="loc-report" key={loc.location}>
                  <div className="loc-report__top">
                    <span>{/AWS|Azure|GCP/.test(loc.location) && <Cloud size={13} />}{loc.location}</span>
                    <span className="mono">{loc.count} assets · {pct}% online</span>
                  </div>
                  <div className="loc-report__bar"><span style={{ width: `${(loc.count / stats.totalAssets) * 100}%`, background: pct >= 85 ? '#36d99a' : pct >= 60 ? '#ffb454' : '#ff6b6b' }} /></div>
                </div>
              );
            })}
          </div>
        </section>

        <section className="card span-7">
          <div className="card__head">
            <div>
              <h2 className="card__title">Assets by site</h2>
              <p className="card__sub">Assigned sites and unassigned devices, with online status</p>
            </div>
            <span className="card__stamp"><MapPin size={13} /> {data.siteDistribution.length} {data.siteDistribution.length === 1 ? 'group' : 'groups'}</span>
          </div>
          {data.siteDistribution.length === 0 ? (
            <div className="empty-inline"><MapPin size={16} /> No sites or assets yet. Assign a site to an asset to see the breakdown.</div>
          ) : (
            <div className="loc-report-list">
              {data.siteDistribution.map((siteItem) => {
                const pct = siteItem.count ? percent(siteItem.online, siteItem.count) : 0;
                const barColor = siteItem.count === 0 ? '#94a3b8' : pct >= 85 ? '#36d99a' : pct >= 60 ? '#ffb454' : '#ff6b6b';
                const href = siteItem.id ? `/assets?site=${encodeURIComponent(siteItem.id)}` : '/assets?site=unassigned';
                return (
                  <Link to={href} className="loc-report loc-report--link" key={siteItem.id ?? 'unassigned'} title={`View assets for ${siteItem.name}`}>
                    <div className="loc-report__top">
                      <span>{siteItem.name} <ArrowUpRight size={12} /></span>
                      <span className="mono">{siteItem.count} asset{siteItem.count === 1 ? '' : 's'} · {pct}% online</span>
                    </div>
                    <div className="loc-report__bar"><span style={{ width: `${stats.totalAssets ? (siteItem.count / stats.totalAssets) * 100 : 0}%`, background: barColor }} /></div>
                  </Link>
                );
              })}
            </div>
          )}
        </section>

        <section className="card span-7">
          <div className="card__head">
            <div>
              <h2 className="card__title">Discovery source adoption</h2>
              <p className="card__sub">How many assets each collection method has enriched — assets can use several</p>
            </div>
            <span className="card__stamp"><Layers size={13} /> {data.sourceDistribution.length} sources active</span>
          </div>
          <div className="source-report-list">
            {data.sourceDistribution.map((src) => {
              const meta = SOURCE_META[src.key] ?? { label: src.label, color: '#94a3b8', desc: '' };
              return (
                <div className="source-report" key={src.key}>
                  <span className="source-report__dot" style={{ background: meta.color }} />
                  <div className="source-report__main">
                    <div className="source-report__top">
                      <strong>{meta.label}</strong>
                      <span>{meta.desc}</span>
                      <b className="mono">{src.count} assets</b>
                    </div>
                    <div className="source-report__track">
                      <span style={{ width: `${Math.min(100, (src.count / Math.max(1, stats.totalAssets)) * 100)}%`, background: meta.color }} />
                    </div>
                  </div>
                  <span className="source-report__pct mono">{percent(src.count, stats.totalAssets)}%</span>
                </div>
              );
            })}
          </div>
          <div className="report-chart">
            <ResponsiveContainer width="100%" height={170}>
              <BarChart data={data.sourceDistribution.map((s) => ({ name: SOURCE_META[s.key]?.label ?? s.label, count: s.count, color: SOURCE_META[s.key]?.color ?? '#94a3b8' }))} margin={{ top: 18, right: 8, left: -22, bottom: 0 }} barSize={34}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#1a2b3a" />
                <XAxis dataKey="name" tick={{ fontSize: 11, fill: '#8098aa', fontFamily: 'JetBrains Mono Variable, monospace' }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fontSize: 11, fill: '#5f788b' }} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255,255,255,0.04)' }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {data.sourceDistribution.map((s) => <Cell key={s.key} fill={SOURCE_META[s.key]?.color ?? '#94a3b8'} />)}
                  <LabelList dataKey="count" position="top" fill="#e8f2f9" fontSize={11} fontWeight={700} />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="report-chart__caption">Source counts overlap: one server can be discovered by TCP probe, confirmed by SNMP and fully inventoried over SSH or WMI.</p>
        </section>

        <section className="card span-5 export-card">
          <div className="card__head">
            <div>
              <h2 className="card__title">Export &amp; share</h2>
              <p className="card__sub">Take the inventory into a spreadsheet, CMDB or ticket</p>
            </div>
          </div>
          <div className="export-option">
            <span className="export-option__icon export-option__icon--csv"><FileSpreadsheet size={20} /></span>
            <div><strong>Inventory spreadsheet (CSV)</strong><span>One row per asset with identity, network, ownership, sources and notes. Opens in Excel, Sheets or Numbers.</span></div>
            <a href="/api/export/assets.csv" className="btn btn--secondary btn--sm" download><ArrowDownToLine size={14} /> CSV</a>
          </div>
          <div className="export-option">
            <span className="export-option__icon export-option__icon--json"><FileJson size={20} /></span>
            <div><strong>Structured snapshot (JSON)</strong><span>Full asset objects including services, tags, cloud placement and timestamps for scripts or pipelines.</span></div>
            <a href="/api/export/assets.json" className="btn btn--secondary btn--sm" download><ArrowDownToLine size={14} /> JSON</a>
          </div>
          <div className="export-note">
            <ShieldAlert size={15} />
            <p>Exports include asset metadata only. Credentials, API keys and secrets are never included.</p>
          </div>
          <div className="export-meta">
            <span>Report generated</span><strong>{formatDateTime(new Date().toISOString())}</strong>
          </div>
        </section>

        <section className="card span-12">
          <div className="card__head">
            <div>
              <h2 className="card__title">Inventory hygiene</h2>
              <p className="card__sub">Quick health checks that make an inventory trustworthy</p>
            </div>
          </div>
          <div className="hygiene-grid">
            <div className="hygiene-item">
              <Ring value={managedPct} size={64} stroke={6} color="#38d6ff" />
              <div><strong>Credentialed coverage</strong><span>{managedPct}% of assets have facts beyond a port probe (target: 95%).</span></div>
            </div>
            <div className="hygiene-item">
              <span className={stats.unknown === 0 ? 'hygiene-icon hygiene-icon--ok' : 'hygiene-icon hygiene-icon--warn'}><Boxes size={20} /></span>
              <div><strong>{stats.unknown} unclassified device{stats.unknown === 1 ? '' : 's'}</strong><span>{stats.unknown === 0 ? 'Every responding host matches a known device class.' : 'Assign an owner or add a credentialed profile to identify them.'}</span></div>
            </div>
            <div className="hygiene-item">
              <span className={stats.criticalFindings === 0 ? 'hygiene-icon hygiene-icon--ok' : 'hygiene-icon hygiene-icon--danger'}><ShieldAlert size={20} /></span>
              <div><strong>{stats.criticalFindings} critical · {stats.openFindings} open findings</strong><span>{openPct} findings per 100 assets. Critical items should be resolved before the next inventory snapshot.</span></div>
            </div>
            <div className="hygiene-item">
              <span className={stats.offline === 0 ? 'hygiene-icon hygiene-icon--ok' : 'hygiene-icon hygiene-icon--neutral'}><ArrowUpRight size={20} /></span>
              <div><strong>{percent(stats.online + stats.warning, stats.totalAssets)}% of assets reachable</strong><span>{stats.online} online, {stats.warning} warning, {stats.offline} offline. Offline assets may be decommissioned or simply powered off.</span></div>
            </div>
            <div className="hygiene-item">
              <span className="hygiene-icon hygiene-icon--ok"><Boxes size={20} /></span>
              <div><strong>{stats.discoveredThisWeek} asset{stats.discoveredThisWeek === 1 ? '' : 's'} discovered this week</strong><span>New devices are being found. Check that each one has an owner and a location.</span></div>
            </div>
            <div className="hygiene-item">
              <span className="hygiene-icon hygiene-icon--neutral"><Layers size={20} /></span>
              <div><strong>{stats.sources} of 4 collection channels in use</strong><span>SNMP, WMI, SSH and cloud APIs all contribute facts to this inventory.</span></div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
