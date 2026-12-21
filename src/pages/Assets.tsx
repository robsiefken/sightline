import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowDownToLine, ArrowRight, ArrowUpDown, Boxes, ChevronLeft, ChevronRight, ExternalLink, ListFilter, Plus, Radar, RefreshCw, Search, X,
} from 'lucide-react';
import type { Asset, AssetStatus, AssetType, Criticality, Paged } from '../../shared/types';
import { apiGet, apiPatch, apiPost, assetWebUrl, pluralize, timeAgo, type AssetsMeta } from '../lib/api';
import { buildManualAssetPayload, EMPTY_MANUAL_ASSET, type ManualAssetForm } from '../lib/manual-asset-form';
import { useAppActions } from '../lib/app-context';
import {
  CriticalityPill, EmptyState, InlineNotice, Modal, SourcePill, Spinner, StatusPill, TYPE_COLORS, TypeGlyph, cx,
} from '../components/ui';
import { deviceTypeLabel, mergeDeviceTypeLabels } from '../lib/device-types';

const PAGE_SIZE = 12;

const SORT_OPTIONS = [
  { value: 'hostname:asc', label: 'Hostname A–Z' },
  { value: 'site:asc', label: 'Site A–Z' },
  { value: 'lastSeen:desc', label: 'Last seen (newest)' },
  { value: 'risk:desc', label: 'Highest risk' },
  { value: 'criticality:desc', label: 'Criticality' },
  { value: 'type:asc', label: 'Device type' },
  { value: 'firstSeen:desc', label: 'Recently discovered' },
];

const RESTART_FILTER_LABELS: Record<string, string> = {
  pending: 'Restart pending',
  required: 'Restart required',
  optional: 'Restart optional',
  none: 'No restart pending',
};

const ASSET_CATEGORY_OPTIONS = [
  { value: 'computers', label: 'Computers' },
  { value: 'network', label: 'Network equipment' },
  { value: 'printers', label: 'Printers' },
  { value: 'iot', label: 'IoT and sensors' },
  { value: 'storage', label: 'Storage' },
  { value: 'unclassified', label: 'Unclassified' },
];

const ASSET_CATEGORY_LABELS: Record<string, string> = Object.fromEntries(ASSET_CATEGORY_OPTIONS.map((option) => [option.value, option.label]));

type Filters = { search: string; category: string; type: string; status: string; source: string; location: string; site: string; department: string; manufacturer: string; restart: string };

export function Assets() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { openScan, toast, refreshTick, bumpRefresh, can } = useAppActions();

  const search = searchParams.get('search') ?? '';
  const category = searchParams.get('category') ?? 'all';
  const type = searchParams.get('type') ?? 'all';
  const status = searchParams.get('status') ?? 'all';
  const source = searchParams.get('source') ?? 'all';
  const location = searchParams.get('location') ?? 'all';
  const site = searchParams.get('site') ?? 'all';
  const department = searchParams.get('department') ?? 'all';
  const manufacturer = searchParams.get('manufacturer') ?? 'all';
  const restart = searchParams.get('restart') ?? 'all';
  const sortParam = searchParams.get('sort') ? `${searchParams.get('sort')}:${searchParams.get('order') ?? 'desc'}` : 'hostname:asc';
  const sort = SORT_OPTIONS.some((s) => s.value === sortParam) ? sortParam : 'hostname:asc';
  const page = Math.max(1, Number(searchParams.get('page')) || 1);

  const [searchInput, setSearchInput] = useState(search);
  const [result, setResult] = useState<Paged<Asset> | null>(null);
  const [meta, setMeta] = useState<AssetsMeta>({ locations: [], types: [], sites: [], people: [], departments: [], manufacturers: [], deviceTypes: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkSiteId, setBulkSiteId] = useState('');
  const [bulkSaving, setBulkSaving] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [manualForm, setManualForm] = useState<ManualAssetForm>(EMPTY_MANUAL_ASSET);
  const [manualError, setManualError] = useState<string | null>(null);
  const manualFormRef = useRef<HTMLFormElement>(null);
  const [manualSaving, setManualSaving] = useState(false);
  const canEdit = can('inventory.manage');

  const updateQuery = useCallback((updates: Record<string, string | null>, options?: { replace?: boolean }) => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      for (const [key, value] of Object.entries(updates)) {
        if (value === null || value === '' || value === 'all') next.delete(key);
        else next.set(key, value);
      }
      return next;
    }, { replace: options?.replace });
  }, [setSearchParams]);

  const setFilter = useCallback((key: string, value: string) => {
    updateQuery({ [key]: value === 'all' ? null : value, page: null });
  }, [updateQuery]);

  // Reflect URL search changes from Back, reload or shared links in the search box.
  useEffect(() => {
    setSearchInput((prev) => (prev.trim() === search ? prev : search));
  }, [search]);

  // Debounce the search box into the URL; replace history so typing does not add entries.
  useEffect(() => {
    const t = window.setTimeout(() => {
      const next = searchInput.trim();
      if (next !== search) updateQuery({ search: next || null, page: null }, { replace: true });
    }, 260);
    return () => window.clearTimeout(t);
  }, [searchInput, search, updateQuery]);

  useEffect(() => {
    apiGet<AssetsMeta>('/api/assets/meta').then(setMeta).catch(() => undefined);
  }, [refreshTick]);

  const queryString = useMemo(() => {
    const [sortKey, order] = sort.split(':');
    const params = new URLSearchParams();
    if (search.trim()) params.set('search', search.trim());
    if (category !== 'all') params.set('category', category);
    if (type !== 'all') params.set('type', type);
    if (status !== 'all') params.set('status', status);
    if (source !== 'all') params.set('source', source);
    if (location !== 'all') params.set('location', location);
    if (site !== 'all') params.set('site', site);
    if (department !== 'all') params.set('department', department);
    if (manufacturer !== 'all') params.set('manufacturer', manufacturer);
    if (restart !== 'all') params.set('restart', restart);
    params.set('sort', sortKey);
    params.set('order', order);
    return params;
  }, [search, category, type, status, source, location, site, department, manufacturer, restart, sort]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    const params = new URLSearchParams(queryString);
    params.set('page', String(page));
    params.set('pageSize', String(PAGE_SIZE));
    apiGet<Paged<Asset>>(`/api/assets?${params.toString()}`)
      .then((res) => { if (active) setResult(res); })
      .catch((err) => { if (active) setError(err instanceof Error ? err.message : 'Could not load assets.'); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [queryString, page, refreshTick]);

  useEffect(() => {
    setSelectedIds(new Set());
    setBulkSiteId('');
  }, [queryString, page]);

  const items = result?.items ?? [];
  const typeLabels = useMemo(() => mergeDeviceTypeLabels(meta.deviceTypes), [meta.deviceTypes]);

  useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const visible = new Set(items.map((asset) => asset.id));
      const next = new Set(Array.from(prev).filter((id) => visible.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [items]);

  const allSelected = items.length > 0 && items.every((asset) => selectedIds.has(asset.id));
  const someSelected = items.some((asset) => selectedIds.has(asset.id));
  const selectedCount = selectedIds.size;

  function toggleAssetSelection(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAll() {
    setSelectedIds(allSelected ? new Set() : new Set(items.map((asset) => asset.id)));
  }

  function clearSelection() {
    setSelectedIds(new Set());
    setBulkSiteId('');
  }

  function setManualField<K extends keyof ManualAssetForm>(key: K, value: ManualAssetForm[K]) {
    setManualForm((prev) => ({ ...prev, [key]: value }));
  }

  async function submitManualAsset(e: FormEvent) {
    e.preventDefault();
    if (manualSaving) return;
    setManualError(null);
    try {
      const payload = buildManualAssetPayload(manualForm);
      setManualSaving(true);
      const res = await apiPost<{ asset: Asset }>('/api/assets', payload);
      setAddOpen(false);
      setManualForm(EMPTY_MANUAL_ASSET);
      toast(`${res.asset.hostname} added to inventory.`, 'success');
      bumpRefresh();
      navigate(`/assets/${res.asset.id}`);
    } catch (err) {
      setManualError(err instanceof Error ? err.message : 'Could not add the asset.');
      requestAnimationFrame(() => manualFormRef.current?.closest('.modal-backdrop')?.scrollTo({ top: 0, behavior: 'smooth' }));
    } finally {
      setManualSaving(false);
    }
  }

  async function updateSelectedSite() {
    if (!bulkSiteId || selectedIds.size === 0 || bulkSaving) return;
    const unassign = bulkSiteId === 'unassigned';
    setBulkSaving(true);
    try {
      const res = await apiPatch<{ ok: boolean; updated: number; site: { id: string; name: string } | null }>('/api/assets/bulk', {
        assetIds: Array.from(selectedIds),
        siteId: unassign ? null : bulkSiteId,
      });
      const target = unassign ? 'Unassigned' : res.site?.name ?? 'the selected site';
      const countLabel = `${res.updated} asset${res.updated === 1 ? '' : 's'}`;
      const message = res.updated > 0
        ? unassign ? `${countLabel} set to Unassigned.` : `${countLabel} assigned to ${target}.`
        : unassign ? 'Selected assets are already Unassigned.' : `Selected assets are already assigned to ${target}.`;
      toast(message, 'success');
      clearSelection();
      bumpRefresh();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not update the selected assets.', 'error');
    } finally {
      setBulkSaving(false);
    }
  }

  const filters: Filters = { search, category, type, status, source, location, site, department, manufacturer, restart };
  const selectedSiteLabel = site === 'all' ? '' : site === 'unassigned' ? 'Unassigned' : meta.sites.find((s) => s.id === site)?.name ?? 'Selected site';
  const activeChips = [
    filters.search && { key: 'search', label: `“${filters.search}”`, clear: clearSearch },
    filters.category !== 'all' && { key: 'category', label: `Category: ${ASSET_CATEGORY_LABELS[filters.category] ?? filters.category}`, clear: () => setFilter('category', 'all') },
    filters.type !== 'all' && { key: 'type', label: `Type: ${typeLabels[filters.type] ?? filters.type}`, clear: () => setFilter('type', 'all') },
    filters.status !== 'all' && { key: 'status', label: `Status: ${filters.status}`, clear: () => setFilter('status', 'all') },
    filters.source !== 'all' && { key: 'source', label: `Source: ${filters.source.toUpperCase()}`, clear: () => setFilter('source', 'all') },
    filters.location !== 'all' && { key: 'location', label: `Location: ${filters.location}`, clear: () => setFilter('location', 'all') },
    filters.site !== 'all' && { key: 'site', label: `Site: ${selectedSiteLabel}`, clear: () => setFilter('site', 'all') },
    filters.department !== 'all' && { key: 'department', label: `Department: ${filters.department === 'unassigned' ? 'Unassigned' : filters.department}`, clear: () => setFilter('department', 'all') },
    filters.manufacturer !== 'all' && { key: 'manufacturer', label: `Manufacturer: ${filters.manufacturer === 'unassigned' ? 'Unassigned' : filters.manufacturer}`, clear: () => setFilter('manufacturer', 'all') },
    filters.restart !== 'all' && { key: 'restart', label: RESTART_FILTER_LABELS[filters.restart] ?? `Restart: ${filters.restart}`, clear: () => setFilter('restart', 'all') },
  ].filter(Boolean) as { key: string; label: string; clear: () => void }[];

  function clearSearch() {
    setSearchInput('');
    updateQuery({ search: null, page: null }, { replace: true });
  }

  function clearAll() {
    setSearchInput('');
    updateQuery({ search: null, category: null, type: null, status: null, source: null, location: null, site: null, department: null, manufacturer: null, restart: null, page: null });
  }

  function changeSort(value: string) {
    const [key, order] = value.split(':');
    if (value === 'hostname:asc') updateQuery({ sort: null, order: null, page: null });
    else updateQuery({ sort: key, order, page: null });
  }

  function goToPage(target: number) {
    updateQuery({ page: target > 1 ? String(target) : null });
  }

  const exportHref = `/api/export/assets.csv?${queryString.toString()}`;
  const total = result?.total ?? 0;
  const pages = result?.pages ?? 1;
  const from = total === 0 ? 0 : (page - 1) * PAGE_SIZE + 1;
  const to = Math.min(total, page * PAGE_SIZE);

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Inventory <span className="eyebrow__sep">/</span> All assets</div>
          <h1>Assets</h1>
          <p className="page-sub">Every server, workstation, switch, printer and connected thing — without an agent on any of them.</p>
        </div>
        <div className="page-head__actions">
          <a className="btn btn--secondary" href={exportHref} download><ArrowDownToLine size={15} /> Export CSV</a>
          {canEdit && <button type="button" className="btn btn--secondary" onClick={() => { setManualError(null); setAddOpen(true); }}><Plus size={16} /> Add manually</button>}
          {can('discovery.run') && <button type="button" className="btn btn--primary" onClick={() => openScan()}><Radar size={16} /> New scan</button>}
        </div>
      </div>

      <div className="card filter-card">
        <div className="filter-bar">
          <div className="filter-search">
            <Search size={16} aria-hidden="true" />
            <input
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search hostname, IP, site name, serial, installed app, assigned to, tag…"
              aria-label="Search assets"
            />
            {searchInput && <button type="button" className="filter-search__clear" onClick={clearSearch} aria-label="Clear search"><X size={14} /></button>}
          </div>
          <label className="filter-select">
            <span>Category</span>
            <select value={category} onChange={(e) => setFilter('category', e.target.value)}>
              <option value="all">All categories</option>
              {ASSET_CATEGORY_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
            </select>
          </label>
          <label className="filter-select">
            <span>Type</span>
            <select value={type} onChange={(e) => setFilter('type', e.target.value)}>
              <option value="all">All types</option>
              {Object.entries(typeLabels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
            </select>
          </label>
          <label className="filter-select">
            <span>Status</span>
            <select value={status} onChange={(e) => setFilter('status', e.target.value)}>
              <option value="all">Any status</option>
              <option value="online">Online</option>
              <option value="warning">Warning</option>
              <option value="offline">Offline</option>
              <option value="unknown">Unknown</option>
            </select>
          </label>
          <label className="filter-select">
            <span>Pending restart</span>
            <select value={restart} onChange={(e) => setFilter('restart', e.target.value)}>
              <option value="all">Any restart</option>
              <option value="pending">Restart pending</option>
              <option value="required">Restart required</option>
              <option value="optional">Restart optional</option>
              <option value="none">No restart pending</option>
            </select>
          </label>
          <label className="filter-select">
            <span>Source</span>
            <select value={source} onChange={(e) => setFilter('source', e.target.value)}>
              <option value="all">Any source</option>
              <option value="snmp">SNMP</option>
              <option value="wmi">WMI</option>
              <option value="ssh">SSH</option>
              <option value="cloud">Cloud API</option>
              <option value="network">Network probe</option>
              <option value="manual">Manual</option>
            </select>
          </label>
          <label className="filter-select filter-select--location">
            <span>Location</span>
            <select value={location} onChange={(e) => setFilter('location', e.target.value)}>
              <option value="all">All locations</option>
              {meta.locations.map((loc) => <option key={loc} value={loc}>{loc}</option>)}
              <option value="Unassigned">Unassigned</option>
            </select>
          </label>
          <label className="filter-select filter-select--site">
            <span>Site</span>
            <select value={site} onChange={(e) => setFilter('site', e.target.value)}>
              <option value="all">All sites</option>
              <option value="unassigned">Unassigned</option>
              {site !== 'all' && site !== 'unassigned' && !meta.sites.some((s) => s.id === site) && <option value={site}>Selected site</option>}
              {meta.sites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </label>
          <label className="filter-select">
            <span>Manufacturer</span>
            <select value={manufacturer} onChange={(e) => setFilter('manufacturer', e.target.value)}>
              <option value="all">All manufacturers</option>
              <option value="unassigned">Unassigned</option>
              {manufacturer !== 'all' && manufacturer.toLowerCase() !== 'unassigned' && !meta.manufacturers.some((name) => name.toLowerCase() === manufacturer.toLowerCase()) && <option value={manufacturer}>{manufacturer}</option>}
              {meta.manufacturers.map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          </label>
          <label className="filter-select">
            <span>Department</span>
            <select value={department} onChange={(e) => setFilter('department', e.target.value)}>
              <option value="all">All departments</option>
              <option value="unassigned">Unassigned</option>
              {department !== 'all' && department.toLowerCase() !== 'unassigned' && !meta.departments.some((name) => name.toLowerCase() === department.toLowerCase()) && <option value={department}>{department}</option>}
              {meta.departments.map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          </label>
        </div>

        <div className="filter-meta">
          <div className="filter-chips">
            <span className="filter-meta__count"><ListFilter size={14} /> {pluralize(total, 'asset')}{activeChips.length ? ' match' : ''}</span>
            {activeChips.map((chip) => (
              <button type="button" className="filter-chip" key={chip.key} onClick={chip.clear}>
                {chip.label} <X size={12} />
              </button>
            ))}
            {activeChips.length > 1 && <button type="button" className="link-btn" onClick={clearAll}>Clear all</button>}
          </div>
          <label className="sort-select">
            <ArrowUpDown size={14} />
            <span className="sr-only">Sort assets</span>
            <select value={sort} onChange={(e) => changeSort(e.target.value)}>
              {SORT_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </label>
        </div>
      </div>

      <div className={cx('card table-card', loading && 'is-loading')} aria-busy={loading}>
        {error ? (
          <EmptyState icon={<Boxes size={26} />} title="Could not load the inventory" description={error} action={<button className="btn btn--secondary" onClick={bumpRefresh}>Try again</button>} />
        ) : !result && loading ? (
          <div className="table-skeleton">
            {Array.from({ length: 8 }).map((_, i) => <div className="sk sk--row" key={i} />)}
          </div>
        ) : items.length === 0 ? (
          <EmptyState
            icon={<Boxes size={28} />}
            title="No assets match these filters"
            description={activeChips.length ? 'Try a different search term or clear the filters to see the full inventory.' : canEdit ? 'Run a discovery scan, or add a device manually if it has no network connection.' : 'Run a discovery scan to find devices on your network.'}
            action={activeChips.length ? <button className="btn btn--secondary" onClick={clearAll}>Clear filters</button> : can('discovery.run') ? <button className="btn btn--primary" onClick={() => openScan()}><Radar size={15} /> Run discovery</button> : canEdit ? <button className="btn btn--primary" onClick={() => { setManualError(null); setAddOpen(true); }}><Plus size={15} /> Add manually</button> : undefined}
          />
        ) : (
          <>
            {canEdit && selectedCount > 0 && (
              <div className="bulk-bar">
                <span className="bulk-bar__count"><b>{selectedCount}</b> selected</span>
                <div className="bulk-bar__actions">
                  {meta.sites.length > 0 ? (
                    <label className="filter-select filter-select--site bulk-bar__site">
                      <span className="sr-only">Change site for selected assets</span>
                      <select value={bulkSiteId} onChange={(e) => setBulkSiteId(e.target.value)} disabled={bulkSaving} aria-label="Change site for selected assets">
                        <option value="">Assign to site…</option>
                        <option value="unassigned">Unassigned</option>
                        {meta.sites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                      </select>
                    </label>
                  ) : (
                    <span className="bulk-bar__hint">No sites yet. <Link to="/settings" className="link-btn">Add a site in Settings</Link></span>
                  )}
                  {meta.sites.length > 0 && (
                    <button type="button" className="btn btn--primary btn--sm" disabled={!bulkSiteId || bulkSaving} onClick={() => void updateSelectedSite()}>
                      {bulkSaving ? 'Saving…' : bulkSiteId === 'unassigned' ? 'Set Unassigned' : 'Assign site'}
                    </button>
                  )}
                  <button type="button" className="btn btn--ghost btn--sm" disabled={bulkSaving} onClick={clearSelection}>Clear selection</button>
                </div>
              </div>
            )}
            <div className="table-scroll">
              <table className={cx('data-table assets-table', canEdit && 'assets-table--selectable')}>
                <thead>
                  <tr>
                    <th className="asset-select-cell">
                      {canEdit ? (
                        <input
                          type="checkbox"
                          className="row-check"
                          checked={allSelected}
                          ref={(el) => { if (el) el.indeterminate = someSelected && !allSelected; }}
                          onChange={toggleSelectAll}
                          aria-label="Select all assets on this page"
                        />
                      ) : null}
                    </th>
                    <th>Asset</th>
                    <th>Site</th>
                    <th>Type</th>
                    <th>IP address</th>
                    <th>Operating system</th>
                    <th>Discovered via</th>
                    <th>Priority</th>
                    <th>Status</th>
                    <th>Restart</th>
                    <th>Last seen</th>
                    <th>Web page</th>
                    <th aria-label="Open" />
                  </tr>
                </thead>
                <tbody>
                  {items.map((asset) => {
                    const webUrl = assetWebUrl(asset);
                    const typeLabel = deviceTypeLabel(asset.type, typeLabels);
                    const typeColor = TYPE_COLORS[asset.type] ?? TYPE_COLORS.unknown;
                    return (
                    <tr
                      key={asset.id}
                      className={cx('data-table__row', selectedIds.has(asset.id) && 'is-selected')}
                      tabIndex={0}
                      onClick={() => navigate(`/assets/${asset.id}`)}
                      onKeyDown={(e) => { if (e.key === 'Enter') navigate(`/assets/${asset.id}`); }}
                    >
                      <td className="asset-select-cell" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
                        {canEdit ? (
                          <input
                            type="checkbox"
                            className="row-check"
                            checked={selectedIds.has(asset.id)}
                            onChange={() => toggleAssetSelection(asset.id)}
                            aria-label={`Select ${asset.hostname}`}
                          />
                        ) : null}
                      </td>
                      <td>
                        <div className="asset-cell">
                          <TypeGlyph type={asset.type} size="md" />
                          <div className="asset-cell__text">
                            <Link to={`/assets/${asset.id}`} className="asset-cell__name" onClick={(e) => e.stopPropagation()}>{asset.hostname}</Link>
                            <span className="asset-cell__meta">{asset.manufacturer ?? 'Unknown vendor'}{asset.model ? ` · ${asset.model}` : ''}</span>
                          </div>
                        </div>
                      </td>
                      <td>
                        {asset.siteName ? (
                          <span className="asset-site" title={asset.siteName}>{asset.siteName}</span>
                        ) : (
                          <span className="muted">Unassigned</span>
                        )}
                      </td>
                      <td>
                        <span className="type-chip" style={{ '--chip-color': typeColor } as CSSProperties}>
                          <i style={{ background: typeColor }} /> {typeLabel}
                        </span>
                      </td>
                      <td>
                        <div className="stack-cell">
                          <span className="mono">{asset.ip ?? '—'}</span>
                          {asset.mac && <small className="mono muted">{asset.mac}</small>}
                        </div>
                      </td>
                      <td>
                        <div className="stack-cell">
                          <span>{asset.os ?? 'Unknown OS'}</span>
                          {asset.osVersion && <small className="muted">{asset.osVersion}</small>}
                        </div>
                      </td>
                      <td>
                        <div className="source-stack">
                          {asset.sources.slice(0, 3).map((s) => <SourcePill key={s} source={s} compact />)}
                          <span className="source-stack__names">{asset.sources.slice(0, 3).map((s) => s.toUpperCase()).join(' · ')}</span>
                        </div>
                      </td>
                      <td><CriticalityPill level={asset.criticality} compact /></td>
                      <td><StatusPill status={asset.status} /></td>
                      <td>
                        {asset.pendingRestart?.pending ? (
                          <span
                            className={cx('pill', asset.pendingRestart.level === 'required' ? 'pill--danger' : 'pill--amber')}
                            title={asset.pendingRestart.reasons.length > 0 ? `Restart ${asset.pendingRestart.level ?? 'pending'}: ${asset.pendingRestart.reasons.join('; ')}` : undefined}
                          >
                            <RefreshCw size={11} aria-hidden="true" /> {asset.pendingRestart.level === 'required' ? 'Required' : 'Optional'}
                          </span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td><span className="time-cell">{timeAgo(asset.lastSeen)}</span></td>
                      <td>
                        {webUrl ? (
                          <a
                            className="row-web-link"
                            href={webUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            title={`Open web page for ${asset.hostname}: ${webUrl}`}
                            aria-label={`Open web page for ${asset.hostname}`}
                            onClick={(e) => e.stopPropagation()}
                            onKeyDown={(e) => e.stopPropagation()}
                          >
                            <ExternalLink size={14} aria-hidden="true" />
                            <span className="row-web-link__label">Open web page</span>
                          </a>
                        ) : (
                          <span className="row-web-link__none" aria-hidden="true">—</span>
                        )}
                      </td>
                      <td><span className="row-arrow"><ChevronRight size={17} /></span></td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="table-foot">
              <span className="table-foot__info">Showing <b>{from}–{to}</b> of <b>{total}</b> assets</span>
              <div className="pagination">
                <button type="button" className="page-btn" disabled={page <= 1} onClick={() => goToPage(page - 1)} aria-label="Previous page"><ChevronLeft size={16} /></button>
                {Array.from({ length: pages }).slice(0, 6).map((_, i) => (
                  <button type="button" key={i} className={cx('page-btn', page === i + 1 && 'page-btn--active')} onClick={() => goToPage(i + 1)} aria-current={page === i + 1 ? 'page' : undefined}>{i + 1}</button>
                ))}
                {pages > 6 && <span className="page-ellipsis">… {pages}</span>}
                <button type="button" className="page-btn" disabled={page >= pages} onClick={() => goToPage(page + 1)} aria-label="Next page"><ChevronRight size={16} /></button>
              </div>
            </div>
          </>
        )}
      </div>

      <div className="table-note">
        <ArrowRight size={13} /> Select any asset to see hardware, network, findings and its discovery trail.
      </div>

      <Modal
        open={addOpen}
        onClose={() => { if (!manualSaving) setAddOpen(false); }}
        title="Add asset manually"
        subtitle="Record a device that cannot be reached by a network scan. No network access is needed."
        icon={<Plus size={18} />}
        size="lg"
        footer={
          <>
            <button type="button" className="btn btn--ghost" onClick={() => setAddOpen(false)} disabled={manualSaving}>Cancel</button>
            <button type="submit" form="manual-asset-form" className="btn btn--primary" disabled={manualSaving}>
              {manualSaving ? <Spinner size={14} /> : <Plus size={14} />} {manualSaving ? 'Adding…' : 'Add asset'}
            </button>
          </>
        }
      >
        <form id="manual-asset-form" ref={manualFormRef} className="edit-form" onSubmit={submitManualAsset} noValidate>
          {manualError && <InlineNotice tone="error">{manualError}</InlineNotice>}
          <div className="form-grid form-grid--2">
            <label className="field">
              <span className="field__label">Hostname <span className="field__req">*</span></span>
              <input className="input" required value={manualForm.hostname} onChange={(e) => setManualField('hostname', e.target.value)} placeholder="e.g. LAB-PRINTER-02" autoFocus />
            </label>
            <label className="field">
              <span className="field__label">Device type</span>
              <select className="select" value={manualForm.type} onChange={(e) => setManualField('type', e.target.value as AssetType)}>
                {Object.entries(typeLabels).map(([type, label]) => <option key={type} value={type}>{label}</option>)}
              </select>
            </label>
          </div>
          <div className="form-grid form-grid--3">
            <label className="field">
              <span className="field__label">Status</span>
              <select className="select" value={manualForm.status} onChange={(e) => setManualField('status', e.target.value as AssetStatus)}>
                <option value="unknown">Unknown</option>
                <option value="online">Online</option>
                <option value="warning">Warning</option>
                <option value="offline">Offline</option>
              </select>
            </label>
            <label className="field">
              <span className="field__label">Business criticality</span>
              <select className="select" value={manualForm.criticality} onChange={(e) => setManualField('criticality', e.target.value as Criticality)}>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
            <label className="field">
              <span className="field__label">Site</span>
              <select className="select" value={manualForm.siteId} onChange={(e) => setManualField('siteId', e.target.value)}>
                <option value="">Unassigned</option>
                {meta.sites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </select>
            </label>
          </div>
          <div className="form-grid form-grid--2">
            <label className="field">
              <span className="field__label">Manufacturer</span>
              <input className="input" list="manual-asset-manufacturers" value={manualForm.manufacturer} onChange={(e) => setManualField('manufacturer', e.target.value)} placeholder="e.g. Dell" />
              <datalist id="manual-asset-manufacturers">{meta.manufacturers.map((name) => <option key={name} value={name} />)}</datalist>
            </label>
            <label className="field">
              <span className="field__label">Model</span>
              <input className="input" value={manualForm.model} onChange={(e) => setManualField('model', e.target.value)} placeholder="e.g. OptiPlex 7010" />
            </label>
            <label className="field">
              <span className="field__label">Serial number</span>
              <input className="input" value={manualForm.serial} onChange={(e) => setManualField('serial', e.target.value)} />
            </label>
            <label className="field">
              <span className="field__label">Operating system</span>
              <input className="input" value={manualForm.os} onChange={(e) => setManualField('os', e.target.value)} placeholder="e.g. Windows 11 Pro" />
            </label>
            <label className="field">
              <span className="field__label">OS version</span>
              <input className="input" value={manualForm.osVersion} onChange={(e) => setManualField('osVersion', e.target.value)} placeholder="e.g. 24H2" />
            </label>
            <label className="field">
              <span className="field__label">Location</span>
              <input className="input" value={manualForm.location} onChange={(e) => setManualField('location', e.target.value)} placeholder="Rack, floor or room" />
            </label>
          </div>
          <div className="form-grid form-grid--2">
            <label className="field">
              <span className="field__label">Assigned to</span>
              <input className="input" list="manual-asset-people" value={manualForm.owner} onChange={(e) => setManualField('owner', e.target.value)} placeholder="Team or person" />
              <datalist id="manual-asset-people">{meta.people.map((name) => <option key={name} value={name} />)}</datalist>
            </label>
            <label className="field">
              <span className="field__label">Department</span>
              <input className="input" list="manual-asset-departments" value={manualForm.department} onChange={(e) => setManualField('department', e.target.value)} placeholder="e.g. Finance" />
              <datalist id="manual-asset-departments">{meta.departments.map((name) => <option key={name} value={name} />)}</datalist>
            </label>
            <label className="field">
              <span className="field__label">IP address (optional)</span>
              <input className="input" value={manualForm.ip} onChange={(e) => setManualField('ip', e.target.value)} placeholder="Leave blank if offline" />
              <span className="field__hint">Not needed for a device with no network connection.</span>
            </label>
            <label className="field">
              <span className="field__label">MAC address (optional)</span>
              <input className="input" value={manualForm.mac} onChange={(e) => setManualField('mac', e.target.value)} placeholder="e.g. 00:1A:2B:3C:4D:5E" />
            </label>
          </div>
          <div className="form-grid form-grid--2">
            <label className="field">
              <span className="field__label">CPU model</span>
              <input className="input" value={manualForm.cpuModel} onChange={(e) => setManualField('cpuModel', e.target.value)} />
            </label>
            <label className="field">
              <span className="field__label">CPU threads</span>
              <input className="input" type="number" min={0} step={1} value={manualForm.cpuCores} onChange={(e) => setManualField('cpuCores', e.target.value)} />
            </label>
            <label className="field">
              <span className="field__label">Memory (GB)</span>
              <input className="input" type="number" min={0} step="any" value={manualForm.memoryGb} onChange={(e) => setManualField('memoryGb', e.target.value)} />
            </label>
            <label className="field">
              <span className="field__label">Storage (GB)</span>
              <input className="input" type="number" min={0} step="any" value={manualForm.diskGb} onChange={(e) => setManualField('diskGb', e.target.value)} />
            </label>
          </div>
          <label className="field">
            <span className="field__label">Tags</span>
            <input className="input" value={manualForm.tags} onChange={(e) => setManualField('tags', e.target.value)} placeholder="Comma separated, e.g. lab, offline" />
          </label>
          <label className="field">
            <span className="field__label">Notes</span>
            <textarea className="textarea" rows={3} value={manualForm.notes} onChange={(e) => setManualField('notes', e.target.value)} placeholder="Maintenance details, dependencies or anything the next engineer should know…" />
          </label>
        </form>
      </Modal>
    </div>
  );
}
