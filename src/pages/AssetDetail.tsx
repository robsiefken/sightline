import { useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent, type ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowLeft, Check, ChevronRight, CircleCheck, Cloud, ExternalLink, LogOut, Pencil, Plus, Power, Radar, RefreshCw, Save, ScanSearch, Server, Terminal, X,
} from 'lucide-react';
import type { Asset, AssetDetailsPatch, AssetPendingChange, AssetStatus, AssetType, Category, Credential, Criticality, DeviceImage, DeviceType, DiscoverySource, Finding, MemoryModule, PortInfo, PrinterHealth, PrinterSupply, PrinterTray, Site, WindowsPowerAction } from '../../shared/types';
import {
  ASSET_TYPE_LABELS, apiGet, apiPatch, apiPost, assetWebUrl, formatDate, formatDateTime, formatDuration, formatUptime, newTag, pluralize, statusLabel, timeAgo,
  type AssetDetailResponse,
} from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { rescanTargetForAsset } from '../lib/rescan-target';
import { scrollModalToTop } from '../lib/modal-scroll';
import { rescanScanDefaults } from '../lib/scan-modal-defaults';
import { deviceTypeLabel, mergeDeviceTypeLabels } from '../lib/device-types';
import { CategoryManagerModal } from '../components/CategoryManagerModal';
import { TerminalShellModal } from '../components/TerminalShellModal';
import { WindowsCommandModal } from '../components/WindowsCommandModal';
import {
  AssetTypeIcon, CriticalityPill, EmptyState, Field, InlineNotice, Modal, PageSkeleton, SeverityBadge, SourceIcon, Spinner,
  StatusPill, TYPE_COLORS, cx,
} from '../components/ui';

interface EditForm { type: AssetType; categoryId: string; criticality: Criticality; siteId: string; owner: string; location: string; department: string; notes: string; tags: string[] }

const POWER_ACTION_COPY: Record<WindowsPowerAction, { title: string; confirm: string; warning: string }> = {
  logoff: {
    title: 'Log out the current user',
    confirm: 'Log out user',
    warning: 'Windows closes the desktop session for the logged-in user. Open apps may close. Save your work first.',
  },
  shutdown: {
    title: 'Shut down this computer',
    confirm: 'Shut down',
    warning: 'Windows shuts down now. The computer stops answering until someone turns it on. Save open work first.',
  },
  restart: {
    title: 'Restart this computer',
    confirm: 'Restart',
    warning: 'Windows restarts now. The computer is offline for a short time. Save open work first.',
  },
};

function formatImageLicense(image: DeviceImage): string | null {
  if (!image.license) return null;
  const name = image.license.toUpperCase();
  return `CC ${name}${image.licenseVersion ? ` ${image.licenseVersion}` : ''}`;
}

function toForm(asset: Asset): EditForm {
  return {
    type: asset.type,
    categoryId: asset.categoryId,
    criticality: asset.criticality,
    siteId: asset.siteId ?? '',
    owner: asset.owner ?? '',
    location: asset.location ?? '',
    department: asset.department ?? '',
    notes: asset.notes ?? '',
    tags: asset.tags ?? [],
  };
}

interface PortEditRow {
  port: string;
  protocol: 'tcp' | 'udp';
  service: string;
  product: string;
  exposed: boolean;
}

interface MemoryModuleEditRow {
  slot: string;
  capacityGb: string;
  inUse: boolean;
}

interface DeviceEditForm {
  hostname: string;
  externalId: string;
  type: AssetType;
  categoryId: string;
  status: AssetStatus;
  criticality: Criticality;
  ip: string;
  mac: string;
  manufacturer: string;
  model: string;
  serial: string;
  os: string;
  osVersion: string;
  loggedOnUser: string;
  firmware: string;
  siteId: string;
  location: string;
  department: string;
  owner: string;
  subnet: string;
  vlan: string;
  gateway: string;
  ports: PortEditRow[];
  uptimeHours: string;
  cpuModel: string;
  cpuCores: string;
  memoryGb: string;
  memoryModules: MemoryModuleEditRow[];
  diskGb: string;
  cloudProvider: string;
  cloudRegion: string;
  cloudAccountId: string;
  instanceType: string;
  tags: string[];
  notes: string;
}

function numberText(value: number | null | undefined): string {
  return value === null || value === undefined ? '' : String(value);
}

function toDeviceEditForm(asset: Asset): DeviceEditForm {
  return {
    hostname: asset.hostname,
    externalId: asset.externalId ?? '',
    type: asset.type,
    categoryId: asset.categoryId,
    status: asset.status,
    criticality: asset.criticality,
    ip: asset.ip ?? '',
    mac: asset.mac ?? '',
    manufacturer: asset.manufacturer ?? '',
    model: asset.model ?? '',
    serial: asset.serial ?? '',
    os: asset.os ?? '',
    osVersion: asset.osVersion ?? '',
    loggedOnUser: asset.loggedOnUser ?? '',
    firmware: asset.firmware ?? '',
    siteId: asset.siteId ?? '',
    location: asset.location ?? '',
    department: asset.department ?? '',
    owner: asset.owner ?? '',
    subnet: asset.subnet ?? '',
    vlan: asset.vlan ?? '',
    gateway: asset.gateway ?? '',
    ports: (asset.openPorts ?? []).map((port) => ({
      port: String(port.port),
      protocol: port.protocol,
      service: port.service,
      product: port.product ?? '',
      exposed: !!port.exposed,
    })),
    uptimeHours: numberText(asset.uptimeHours),
    cpuModel: asset.cpuModel ?? '',
    cpuCores: numberText(asset.cpuCores),
    memoryGb: numberText(asset.memoryGb),
    memoryModules: (asset.memoryModules ?? []).map((module) => ({
      slot: module.slot,
      capacityGb: numberText(module.capacityGb),
      inUse: module.inUse,
    })),
    diskGb: numberText(asset.diskGb),
    cloudProvider: asset.cloudProvider ?? '',
    cloudRegion: asset.cloudRegion ?? '',
    cloudAccountId: asset.cloudAccountId ?? '',
    instanceType: asset.instanceType ?? '',
    tags: [...asset.tags],
    notes: asset.notes,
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
  lldp: 'LLDP neighbor table',
  wmi: 'WMI (Windows)',
  ssh: 'SSH shell',
  cloud: 'Cloud provider API',
  network: 'TCP/HTTP probe',
};

const PENDING_FIELD_LABELS: Record<string, string> = {
  externalId: 'External ID', hostname: 'Hostname', ip: 'IP address', mac: 'MAC address', type: 'Device type',
  manufacturer: 'Manufacturer', model: 'Model', serial: 'Serial number', os: 'Operating system', osVersion: 'OS version',
  loggedOnUser: 'Logged-on user', firmware: 'Firmware', status: 'Status', criticality: 'Business criticality',
  location: 'Location', department: 'Department', owner: 'Assigned to', subnet: 'Subnet', vlan: 'VLAN',
  gateway: 'Default gateway', uptimeHours: 'Uptime (hours)', cpuModel: 'Processor', cpuCores: 'CPU threads',
  memoryGb: 'Memory (GB)', memoryModules: 'Memory modules', diskGb: 'Storage (GB)', openPorts: 'Open services', tags: 'Tags', notes: 'Notes', cloudProvider: 'Cloud provider',
  cloudRegion: 'Cloud region', cloudAccountId: 'Cloud account ID', instanceType: 'Instance type',
};

function formatPendingValue(field: string, value: AssetPendingChange['currentValue'], typeLabels: Record<string, string> = ASSET_TYPE_LABELS): string {
  if (value === null || value === undefined || value === '') return 'None';
  if (Array.isArray(value)) {
    if (field === 'openPorts') {
      const ports = value as PortInfo[];
      return ports.length ? ports.map((port) => `${port.port}/${port.protocol} ${port.service}`).join(', ') : 'None';
    }
    if (field === 'memoryModules') {
      const modules = value as MemoryModule[];
      return modules.length
        ? modules.map((module) => `${module.slot}: ${module.inUse ? (module.capacityGb ? `${module.capacityGb} GB` : 'in use') : 'free'}`).join(', ')
        : 'None';
    }
    return value.length ? (value as string[]).join(', ') : 'None';
  }
  if (field === 'type') return deviceTypeLabel(String(value), typeLabels);
  if (field === 'criticality' || field === 'status') return String(value).charAt(0).toUpperCase() + String(value).slice(1);
  return String(value);
}

function pendingSourceLabel(source: DiscoverySource): string {
  if (source === 'network') return 'Network probe';
  if (source === 'manual') return 'Manual';
  return SOURCE_DESCRIPTION[source];
}

function printerStateLabel(state: PrinterHealth['state']): string {
  if (state === 'ready') return 'Ready';
  if (state === 'printing') return 'Printing';
  if (state === 'warming-up') return 'Warming up';
  if (state === 'busy') return 'Busy';
  if (state === 'error') return 'Error';
  if (state === 'offline') return 'Offline';
  return 'Unknown';
}

function printerStatePillClass(state: PrinterHealth['state']): string {
  if (state === 'ready') return 'pill--ok';
  if (state === 'printing') return 'pill--info';
  if (state === 'warming-up' || state === 'busy') return 'pill--amber';
  if (state === 'error' || state === 'offline') return 'pill--danger';
  return 'pill--neutral';
}

function alertAgeText(seconds: number | null): string | null {
  if (seconds === null) return null;
  if (seconds <= 1) return 'just now';
  if (seconds < 60) return `${Math.round(seconds)} sec ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} d ago`;
}

function supplyLevelText(supply: PrinterSupply): string {
  if (supply.percent !== null) return `${supply.percent}%`;
  if (supply.level === -3) return 'Some remaining';
  if (supply.level === 0) return 'Empty';
  if (supply.level !== null && supply.level > 0) {
    return supply.unit && supply.unit !== 'percent' ? `${supply.level} ${supply.unit}` : String(supply.level);
  }
  return 'Unknown';
}

function supplyStatusLabel(status: PrinterSupply['status']): string {
  if (status === 'low') return 'Low';
  if (status === 'empty') return 'Empty';
  if (status === 'full') return 'Full — replace';
  return 'Unknown';
}

function supplyStatusPillClass(status: PrinterSupply['status']): string {
  if (status === 'low') return 'pill--amber';
  if (status === 'empty' || status === 'full') return 'pill--danger';
  return 'pill--neutral';
}

function supplyMeterClass(supply: PrinterSupply): string {
  if (supply.percent === null || supply.status === 'unknown') return 'printer-meter__fill--unknown';
  if (supply.status === 'empty' || supply.status === 'full' || supply.percent <= 5) return 'printer-meter__fill--danger';
  if (supply.status === 'low' || (supply.supplyClass === 'receptacle' && supply.percent >= 75)) return 'printer-meter__fill--amber';
  return 'printer-meter__fill--ok';
}

function trayLevelText(tray: PrinterTray): string {
  if (tray.percent !== null) return `${tray.percent}%`;
  if (tray.level === 0) return 'Empty';
  if (tray.level === -3) return 'Some paper';
  if (tray.level !== null && tray.level > 0 && tray.maxCapacity !== null && tray.maxCapacity > 0) {
    return `${tray.level} / ${tray.maxCapacity}`;
  }
  if (tray.level !== null && tray.level > 0) return String(tray.level);
  return 'Unknown';
}

function trayStatusPillClass(status: PrinterTray['status']): string {
  if (status === 'ok') return 'pill--ok';
  if (status === 'empty') return 'pill--danger';
  if (status === 'low' || status === 'check') return 'pill--amber';
  return 'pill--neutral';
}

function macLookupKey(value: string | null): string {
  const key = (value ?? '').replace(/[^a-f0-9]/gi, '').toLowerCase();
  return key.length === 12 ? key : '';
}

export function AssetDetail() {
  const { id } = useParams<{ id: string }>();
  const { openScan, toast, bumpRefresh, refreshTick, can } = useAppActions();
  const [data, setData] = useState<AssetDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<EditForm | null>(null);
  const [sites, setSites] = useState<Site[]>([]);
  const [people, setPeople] = useState<string[]>([]);
  const [departments, setDepartments] = useState<string[]>([]);
  const [manufacturers, setManufacturers] = useState<string[]>([]);
  const [deviceTypes, setDeviceTypes] = useState<DeviceType[]>([]);
  const [categories, setCategories] = useState<Category[]>([]);
  const [categoryManagerOpen, setCategoryManagerOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [tagInput, setTagInput] = useState('');
  const [busyFinding, setBusyFinding] = useState<string | null>(null);
  const [busyPending, setBusyPending] = useState<string | null>(null);
  const [editDeviceOpen, setEditDeviceOpen] = useState(false);
  const [powerAction, setPowerAction] = useState<WindowsPowerAction | null>(null);
  const [powerProfiles, setPowerProfiles] = useState<Credential[]>([]);
  const [powerCredentialId, setPowerCredentialId] = useState('');
  const [powerProfilesLoading, setPowerProfilesLoading] = useState(false);
  const [powerProfilesLoaded, setPowerProfilesLoaded] = useState(false);
  const [powerBusy, setPowerBusy] = useState(false);
  const [powerError, setPowerError] = useState<string | null>(null);
  const [sshOpen, setSshOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [deviceImage, setDeviceImage] = useState<DeviceImage | null>(null);
  const [deviceImageFailed, setDeviceImageFailed] = useState(false);
  const [lldpAssetIds, setLldpAssetIds] = useState<Record<string, string>>({});
  const statusCheckedId = useRef<string | null>(null);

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

  const canEdit = can('inventory.manage');

  // Run one quick ping when an asset page opens, then show the live status and any pending change.
  useEffect(() => {
    if (!canEdit || !id || !data || data.asset.id !== id || statusCheckedId.current === id) return;
    statusCheckedId.current = id;
    apiPost<{ asset?: Asset; manualFields?: string[]; pendingChanges?: AssetPendingChange[] }>(`/api/assets/${id}/check-status`, {})
      .then((res) => {
        const checked = res.asset;
        if (!checked) return;
        setData((prev) => (prev && prev.asset.id === checked.id
          ? {
              ...prev,
              asset: { ...prev.asset, status: checked.status, updatedAt: checked.updatedAt },
              ...(res.manualFields && res.pendingChanges ? { manualFields: res.manualFields, pendingChanges: res.pendingChanges } : {}),
            }
          : prev));
      })
      .catch(() => { /* status check is optional */ });
  }, [canEdit, data, id]);

  const rescanTarget = data ? rescanTargetForAsset(data.asset) : undefined;
  const rescanDefaults = rescanScanDefaults(data?.lastScan);
  const assetManufacturer = data?.asset.manufacturer ?? null;
  const assetModel = data?.asset.model ?? null;
  useEffect(() => {
    setDeviceImage(null);
    setDeviceImageFailed(false);
    if (!id || !assetManufacturer || !assetModel) return;
    let active = true;
    apiGet<{ image: DeviceImage | null }>(`/api/assets/${id}/device-image`)
      .then((res) => { if (active) setDeviceImage(res.image); })
      .catch(() => { if (active) setDeviceImage(null); });
    return () => { active = false; };
  }, [id, assetManufacturer, assetModel, refreshTick]);

  useEffect(() => {
    let active = true;
    apiGet<{ items: Category[] }>('/api/categories')
      .then((res) => { if (active) setCategories(res.items); })
      .catch(() => { if (active) setCategories([]); });
    return () => { active = false; };
  }, []);
  useEffect(() => {
    let active = true;
    apiGet<{ items: DeviceType[] }>('/api/device-types')
      .then((res) => { if (active) setDeviceTypes(res.items); })
      .catch(() => { if (active) setDeviceTypes([]); });
    if (!canEdit) { setSites([]); setPeople([]); setDepartments([]); setManufacturers([]); return () => { active = false; }; }
    Promise.all([
      apiGet<{ items: Site[] }>('/api/sites'),
      apiGet<{ items: { name: string }[] }>('/api/people'),
      apiGet<{ items: { name: string }[] }>('/api/departments'),
      apiGet<{ items: { name: string }[] }>('/api/manufacturers'),
    ])
      .then(([siteRes, peopleRes, departmentRes, manufacturerRes]) => {
        if (!active) return;
        setSites(siteRes.items);
        setPeople(peopleRes.items.map((person) => person.name));
        setDepartments(departmentRes.items.map((department) => department.name));
        setManufacturers(manufacturerRes.items.map((manufacturer) => manufacturer.name));
      })
      .catch(() => { if (active) { setSites([]); setPeople([]); setDepartments([]); setManufacturers([]); } });
    return () => { active = false; };
  }, [canEdit]);

  const typeLabels = useMemo(() => mergeDeviceTypeLabels(deviceTypes), [deviceTypes]);
  const categoryLabels = useMemo(() => Object.fromEntries(categories.map((category) => [category.id, category.name])), [categories]);

  // Reload the lookup list only when the asset or its LLDP neighbor list changes, not on other data refreshes.
  const lldpNeighborKey = data && data.asset.id === id && data.asset.lldpLinks?.length
    ? JSON.stringify(data.asset.lldpLinks.map((link) => [link.localPort, link.neighbor, link.neighborPort]))
    : '';
  useEffect(() => {
    if (!id || !lldpNeighborKey) return;
    let active = true;
    apiGet<{ items: Asset[] }>('/api/assets?pageSize=10000')
      .then((res) => {
        if (!active) return;
        const ids: Record<string, string> = {};
        for (const item of res.items) {
          if (item.id === id) continue;
          const hostname = item.hostname.trim().toLowerCase();
          if (hostname) ids[hostname] = item.id;
          const mac = macLookupKey(item.mac);
          if (mac) ids[mac] = item.id;
        }
        setLldpAssetIds(ids);
      })
      .catch(() => { if (active) setLldpAssetIds({}); });
    return () => { active = false; };
  }, [id, lldpNeighborKey]);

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

  const { asset, findings, activity, lastScan, pendingChanges } = data;
  const iconColor = TYPE_COLORS[asset.type] ?? TYPE_COLORS.unknown;
  const webUrl = assetWebUrl(asset);
  const isWindowsAsset = /windows/i.test(`${asset.os ?? ''} ${asset.osVersion ?? ''}`);
  const installedApps = asset.installedApps ?? [];
  const shares = asset.shares ?? [];
  const printers = asset.printers ?? [];
  const printerHealth = asset.printerHealth ?? null;
  const pendingRestart = asset.pendingRestart ?? null;
  const localPrinters = printers.filter((printer) => printer.kind === 'local').length;
  const networkPrinters = printers.filter((printer) => printer.kind === 'network').length;
  const memoryModules = asset.memoryModules ?? [];
  const usedMemoryModules = memoryModules.filter((module) => module.inUse).length;
  const additionalIpConfigurations = (asset.ipConfigurations ?? []).filter((config) => config.ip !== asset.ip);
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
      const res = await apiPatch<{ asset: Asset; manualFields: string[]; pendingChanges: AssetPendingChange[] }>(`/api/assets/${asset.id}`, {
        type: form.type,
        categoryId: form.categoryId,
        criticality: form.criticality,
        siteId: form.siteId || null,
        owner: form.owner.trim() || null,
        location: form.location.trim() || null,
        department: form.department.trim() || null,
        notes: form.notes,
        tags: form.tags,
      });
      setData((prev) => (prev ? { ...prev, asset: res.asset, manualFields: res.manualFields, pendingChanges: res.pendingChanges } : prev));
      setForm(toForm(res.asset));
      toast('Asset record saved.', 'success');
      bumpRefresh();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not save the asset.', 'error');
    } finally {
      setSaving(false);
    }
  }

  async function resolvePending(field: string, action: 'accept' | 'dismiss') {
    if (!asset) return;
    setBusyPending(`${field}:${action}`);
    try {
      const res = await apiPost<{ asset: Asset; manualFields: string[]; pendingChanges: AssetPendingChange[] }>(
        `/api/assets/${asset.id}/pending-changes/${encodeURIComponent(field)}/${action}`,
        {},
      );
      setData((prev) => (prev ? { ...prev, asset: res.asset, manualFields: res.manualFields, pendingChanges: res.pendingChanges } : prev));
      setForm(toForm(res.asset));
      toast(action === 'accept' ? 'Applied the scan value.' : 'Kept the manual value.', 'success');
      bumpRefresh();
    } catch (err) {
      toast(err instanceof Error ? err.message : 'Could not resolve the scan change.', 'error');
    } finally {
      setBusyPending(null);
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
  const lldpLinks = asset.lldpLinks ?? [];
  const lldpNeighborHref = (neighbor: string): string | null => {
    const idForNeighbor = lldpAssetIds[neighbor.trim().toLowerCase()] ?? lldpAssetIds[macLookupKey(neighbor)];
    return idForNeighbor ? `/assets/${idForNeighbor}` : null;
  };
  const canEditAll = can('inventory.manage') && can('users.manage');
  const canViewPowerProfiles = can('integrations.view') || can('integrations.manage') || can('discovery.run');
  const showPowerActions = isWindowsAsset && !asset.isDemo && can('inventory.manage');
  const showDeviceImage = !!deviceImage && !deviceImageFailed;
  const deviceImageAlt = [asset.manufacturer, asset.model].filter(Boolean).join(' ');
  const deviceImageLicense = deviceImage ? formatImageLicense(deviceImage) : null;

  function openPowerAction(action: WindowsPowerAction) {
    setPowerAction(action);
    setPowerError(null);
    setPowerCredentialId('');
    setPowerProfiles([]);
    setPowerProfilesLoaded(false);
    if (!canViewPowerProfiles) return;
    setPowerProfilesLoading(true);
    apiGet<{ items: Credential[] }>('/api/credentials')
      .then((res) => setPowerProfiles(res.items.filter((item) => item.protocol === 'wmi' && !item.isDemo)))
      .catch(() => setPowerProfiles([]))
      .finally(() => {
        setPowerProfilesLoading(false);
        setPowerProfilesLoaded(true);
      });
  }

  function closePowerAction() {
    if (powerBusy) return;
    setPowerAction(null);
    setPowerError(null);
  }

  async function runPowerAction() {
    if (!powerAction || powerBusy) return;
    setPowerBusy(true);
    setPowerError(null);
    try {
      const res = await apiPost<{ ok: boolean; message: string }>(`/api/assets/${asset.id}/power`, {
        action: powerAction,
        ...(powerCredentialId ? { credentialId: powerCredentialId } : {}),
      });
      toast(res.message, 'success');
      setPowerAction(null);
      setPowerProfiles([]);
      bumpRefresh();
    } catch (err) {
      setPowerError(err instanceof Error ? err.message : 'Could not send the power action.');
    } finally {
      setPowerBusy(false);
    }
  }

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
              <span className="type-chip type-chip--light" style={{ '--chip-color': iconColor } as CSSProperties}><i style={{ background: iconColor }} /> {deviceTypeLabel(asset.type, typeLabels)}</span>
              <StatusPill status={asset.status} />
              <CriticalityPill level={asset.criticality} compact />
              {isWindowsAsset && pendingRestart?.pending && (
                <span className={cx('pill', pendingRestart.level === 'required' ? 'pill--danger' : 'pill--amber')}>
                  <RefreshCw size={12} /> Restart {pendingRestart.level === 'required' ? 'required' : 'optional'}
                </span>
              )}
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
          {canEdit && data.sshTerminalAvailable && (
            <button type="button" className="btn btn--lime" onClick={() => setSshOpen(true)} title={`Open an SSH terminal to ${asset.hostname}`}>
              <Terminal size={15} /> SSH terminal
            </button>
          )}
          {canEdit && data.windowsCommandAvailable && (
            <button type="button" className="btn btn--lime" onClick={() => setCommandOpen(true)} title={`Run a command on ${asset.hostname}`}>
              <Terminal size={15} /> Run command
            </button>
          )}
          {webUrl && (
            <a className="btn btn--lime" href={webUrl} target="_blank" rel="noopener noreferrer" title={`Open ${webUrl}`}>
              <ExternalLink size={15} /> Open web page
            </a>
          )}
          {showPowerActions && (
            <>
              <button type="button" className="btn btn--dark-ghost" onClick={() => openPowerAction('logoff')} title={`Log out the current user on ${asset.hostname}`}>
                <LogOut size={15} /> Log out user
              </button>
              <button type="button" className="btn btn--dark-ghost" onClick={() => openPowerAction('shutdown')} title={`Shut down ${asset.hostname}`}>
                <Power size={15} /> Shut down
              </button>
              <button type="button" className="btn btn--dark-ghost" onClick={() => openPowerAction('restart')} title={`Restart ${asset.hostname}`}>
                <RefreshCw size={15} /> Restart
              </button>
            </>
          )}
          {can('discovery.run') && !asset.cloudProvider && rescanTarget && (
            <button type="button" className="btn btn--lime" onClick={() => openScan({ target: rescanTarget, profile: 'deep', ...rescanDefaults, mode: 'live', name: `${asset.hostname} — targeted scan` })}>
              <Radar size={16} /> Scan this asset
            </button>
          )}
          {asset.cloudProvider && can('integrations.manage') && (
            <Link to="/integrations" className="btn btn--lime"><RefreshCw size={15} /> Sync cloud account</Link>
          )}
          {canEditAll && (
            <button type="button" className="btn btn--dark-ghost" onClick={() => setEditDeviceOpen(true)}>
              <Pencil size={15} /> Edit device
            </button>
          )}
          <Link to={`/assets?search=${encodeURIComponent(asset.hostname)}`} className="btn btn--dark-ghost">Find similar</Link>
        </div>
      </div>

      <div className="detail-grid">
        <div className="detail-main">
          {pendingChanges.length > 0 && (
            <section className="card pending-changes-card">
              <div className="card__head">
                <div>
                  <h2 className="card__title">Scan changes for manual fields</h2>
                  <p className="card__sub">A later scan found different data. Your manual values stay in place until you choose.</p>
                </div>
                <span className="pill pill--amber">{pendingChanges.length} pending</span>
              </div>
              <div className="pending-change-list">
                {pendingChanges.map((change) => {
                  const acceptKey = `${change.field}:accept`;
                  const dismissKey = `${change.field}:dismiss`;
                  return (
                    <div className="pending-change-row" key={change.field}>
                      <div className="pending-change-row__head">
                        <strong>{PENDING_FIELD_LABELS[change.field] ?? change.field}</strong>
                        <small>{pendingSourceLabel(change.source)} · {timeAgo(change.detectedAt)}</small>
                      </div>
                      <div className="pending-change-values">
                        <div>
                          <span>Manual value</span>
                          <strong>{formatPendingValue(change.field, change.currentValue, typeLabels)}</strong>
                        </div>
                        <ChevronRight size={15} />
                        <div>
                          <span>Scan value</span>
                          <strong>{formatPendingValue(change.field, change.scannedValue, typeLabels)}</strong>
                        </div>
                      </div>
                      {can('inventory.manage') && (
                        <div className="pending-change-actions">
                          <button
                            type="button"
                            className="btn btn--secondary btn--sm"
                            onClick={() => resolvePending(change.field, 'accept')}
                            disabled={!!busyPending}
                          >
                            {busyPending === acceptKey ? <Spinner size={13} /> : <Check size={14} />} Use scan value
                          </button>
                          <button
                            type="button"
                            className="btn btn--ghost btn--sm"
                            onClick={() => resolvePending(change.field, 'dismiss')}
                            disabled={!!busyPending}
                          >
                            {busyPending === dismissKey ? <Spinner size={13} /> : <X size={14} />} Keep manual value
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>
          )}
          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">System profile</h2>
                <p className="card__sub">Identity and hardware facts collected without an agent</p>
              </div>
              <div className="card-head-actions">
                <span className="card__stamp"><RefreshCw size={12} /> Updated {timeAgo(asset.updatedAt)}</span>
                {canEditAll && (
                  <button type="button" className="btn btn--ghost btn--xs" onClick={() => setEditDeviceOpen(true)}><Pencil size={12} /> Edit</button>
                )}
              </div>
            </div>
            <div className={cx('system-profile__layout', showDeviceImage && 'system-profile__layout--with-image')}>
              <div className="system-profile__main">
            <div className="fact-grid">
              <Fact label="Operating system" value={asset.os ? `${asset.os}${asset.osVersion ? ` ${asset.osVersion}` : ''}` : 'Unknown'} />
              {(asset.loggedOnUser || /windows/i.test(`${asset.os ?? ''} ${asset.osVersion ?? ''}`)) && (
                <Fact label="Logged-on user" value={asset.loggedOnUser ?? 'None'} mono={!!asset.loggedOnUser} />
              )}
              {isWindowsAsset && (
                <Fact
                  label="Pending restart"
                  value={pendingRestart
                    ? pendingRestart.pending
                      ? <span className={cx('pill', pendingRestart.level === 'required' ? 'pill--danger' : 'pill--amber')}>{pendingRestart.level === 'required' ? 'Required' : 'Optional'}</span>
                      : 'None'
                    : 'Not checked'}
                />
              )}
              <Fact label="Firmware" value={asset.firmware ?? '—'} mono />
              <Fact label="Manufacturer" value={asset.manufacturer ?? '—'} />
              <Fact label="Model" value={asset.model ?? '—'} />
              <Fact label="Serial number" value={asset.serial ?? '—'} mono />
              <Fact label="Asset ID" value={asset.id} mono />
              {computeFacts.map((f) => <Fact key={f.label} label={f.label} value={f.value} />)}
            </div>
            {isWindowsAsset && pendingRestart?.pending && (
              <div className={cx('restart-status', pendingRestart.level === 'required' ? 'restart-status--required' : 'restart-status--optional')}>
                <div className="restart-status__head">
                  <span className={cx('pill', pendingRestart.level === 'required' ? 'pill--danger' : 'pill--amber')}>
                    <RefreshCw size={12} /> {pendingRestart.level === 'required' ? 'Restart required' : 'Restart optional'}
                  </span>
                  <span className="card__stamp"><RefreshCw size={12} /> Checked {timeAgo(pendingRestart.collectedAt)}</span>
                </div>
                <div className="restart-status__reasons">
                  {pendingRestart.reasons.length > 0
                    ? pendingRestart.reasons.map((reason) => <span key={reason}>{reason}</span>)
                    : <span>Windows reports a pending restart.</span>}
                </div>
              </div>
            )}
            {memoryModules.length > 0 && (
              <>
                <div className="ports-head">
                  <h3>Memory modules</h3>
                  <span className="muted">{usedMemoryModules} in use · {memoryModules.length - usedMemoryModules} free · {pluralize(memoryModules.length, 'slot')}</span>
                </div>
                <div className="ip-config-list">
                  {memoryModules.map((module, index) => (
                    <div className={cx('ip-config-row', !module.inUse && 'memory-row--free')} key={`${module.slot}-${index}`}>
                      <span className="ip-config-row__ip mono">{module.slot}</span>
                      <span className="ip-config-row__detail">{module.inUse ? (module.capacityGb ? `${module.capacityGb} GB` : 'Physical memory module') : 'Available slot'}</span>
                      <span className={cx('pill', module.inUse ? 'pill--ok' : 'pill--neutral')}>{module.inUse ? 'In use' : 'Free'}</span>
                    </div>
                  ))}
                </div>
              </>
            )}
              </div>
              {showDeviceImage && deviceImage && (
                <figure className="system-profile__media">
                  <div className="system-profile__media-frame">
                    <img
                      src={deviceImage.url}
                      alt={deviceImageAlt || deviceImage.title}
                      loading="lazy"
                      referrerPolicy="no-referrer"
                      onError={() => setDeviceImageFailed(true)}
                    />
                  </div>
                  <figcaption>
                    {deviceImage.sourceUrl ? (
                      <a href={deviceImage.sourceUrl} target="_blank" rel="noopener noreferrer">{deviceImage.title}</a>
                    ) : (
                      <span>{deviceImage.title}</span>
                    )}
                    {(deviceImage.author || deviceImageLicense) && (
                      <span>{[deviceImage.author, deviceImageLicense].filter(Boolean).join(' · ')}</span>
                    )}
                  </figcaption>
                </figure>
              )}
            </div>
          </section>

          {printerHealth && (
            <section className="card">
              <div className="card__head">
                <div>
                  <h2 className="card__title">Printer health</h2>
                  <p className="card__sub">Toner, paper, errors and page count from SNMP Printer MIB</p>
                </div>
                <div className="card-head-actions">
                  <span className={cx('pill', printerStatePillClass(printerHealth.state))}>{printerStateLabel(printerHealth.state)}</span>
                  <span className="card__stamp"><RefreshCw size={12} /> Read {timeAgo(printerHealth.collectedAt)}</span>
                </div>
              </div>
              <div className="fact-grid printer-health__summary">
                <Fact label="Printer state" value={printerStateLabel(printerHealth.state)} />
                <Fact label="Device status" value={printerHealth.deviceStatus ? printerHealth.deviceStatus.charAt(0).toUpperCase() + printerHealth.deviceStatus.slice(1) : 'Unknown'} />
                <Fact label="Total pages" value={printerHealth.pageCount !== null ? printerHealth.pageCount.toLocaleString() : 'Unknown'} />
                <Fact label="Active alerts" value={String(printerHealth.alerts.length)} />
              </div>

              {printerHealth.panelMessage.length > 0 && (
                <div className="printer-panel-message">
                  <span className="micro-label">Control panel</span>
                  <div className="printer-panel-lines">
                    {printerHealth.panelMessage.map((line, index) => <span key={`${line}-${index}`} className="mono">{line}</span>)}
                  </div>
                </div>
              )}

              {printerHealth.errorStates.length > 0 && (
                <>
                  <div className="ports-head">
                    <h3>Detected conditions</h3>
                    <span className="muted">From the printer error state sensor</span>
                  </div>
                  <div className="printer-chip-list">
                    {printerHealth.errorStates.map((condition) => (
                      <span
                        key={condition}
                        className={cx('pill', /jam|out of paper|no toner|no paper|door open|service requested|offline|missing|input tray empty|tray full/i.test(condition) ? 'pill--danger' : 'pill--amber')}
                      >
                        {condition}
                      </span>
                    ))}
                  </div>
                </>
              )}

              <div className="ports-head">
                <h3>Active alerts</h3>
                <span className="muted">{printerHealth.alerts.length ? `${printerHealth.alerts.filter((alert) => alert.severity === 'critical').length} critical · ${printerHealth.alerts.filter((alert) => alert.severity === 'warning').length} warning` : 'No active alerts'}</span>
              </div>
              {printerHealth.alerts.length === 0 ? (
                <div className="empty-inline">No active errors reported by this printer.</div>
              ) : (
                <div className="printer-alert-list">
                  {printerHealth.alerts.map((alert) => (
                    <div className={cx('printer-alert-row', alert.severity === 'critical' && 'printer-alert-row--critical')} key={`${alert.index}-${alert.code ?? 'alert'}`}>
                      <span className={cx('pill', alert.severity === 'critical' ? 'pill--danger' : 'pill--amber')}>{alert.severity === 'critical' ? 'Critical' : 'Warning'}</span>
                      <div className="printer-alert-row__body">
                        <strong>{alert.label}</strong>
                        {alert.description && <p>{alert.description}</p>}
                      </div>
                      {alertAgeText(alert.ageSeconds) && <span className="printer-alert-row__age">{alertAgeText(alert.ageSeconds)}</span>}
                    </div>
                  ))}
                </div>
              )}

              <div className="ports-head">
                <h3>Supplies</h3>
                <span className="muted">{printerHealth.supplies.length ? `${pluralize(printerHealth.supplies.length, 'item')} tracked · ${printerHealth.supplies.filter((supply) => supply.status === 'low').length} low` : 'No supply data'}</span>
              </div>
              {printerHealth.supplies.length === 0 ? (
                <div className="empty-inline">No supply levels were reported. This printer may not support the Printer MIB supply table.</div>
              ) : (
                <div className="printer-supply-list">
                  {printerHealth.supplies.map((supply) => (
                    <div className="printer-supply-row" key={`${supply.index}-${supply.name}`}>
                      <div className="printer-supply-row__head">
                        <span className="printer-supply-row__name">
                          {supply.color && <span className={cx('printer-color-dot', `printer-color-dot--${supply.color.toLowerCase().replace(/[^a-z]/g, '')}`)} />}
                          {supply.name}
                          {supply.type && <small>{supply.type}</small>}
                        </span>
                        <span className="printer-supply-row__level">{supplyLevelText(supply)}</span>
                        {supply.status !== 'ok' && supply.status !== 'unknown' && (
                          <span className={cx('pill', supplyStatusPillClass(supply.status))}>{supplyStatusLabel(supply.status)}</span>
                        )}
                      </div>
                      <div className="printer-meter" role="progressbar" aria-label={`${supply.name} level`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={supply.percent ?? undefined}>
                        <span className={cx('printer-meter__fill', supplyMeterClass(supply))} style={{ width: `${supply.percent ?? 0}%` }} />
                      </div>
                      {supply.level !== null && supply.level >= 0 && supply.maxCapacity !== null && supply.maxCapacity > 0 && supply.unit && supply.unit !== 'percent' && (
                        <small className="printer-supply-row__raw">{supply.level} / {supply.maxCapacity} {supply.unit}</small>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {printerHealth.trays.length > 0 && (
                <>
                  <div className="ports-head">
                    <h3>Paper trays</h3>
                    <span className="muted">{pluralize(printerHealth.trays.length, 'tray')} · {printerHealth.trays.filter((tray) => tray.status === 'empty').length} empty</span>
                  </div>
                  <div className="printer-tray-list">
                    <div className="printer-tray-row printer-tray-row--head">
                      <span>Tray</span>
                      <span>Paper</span>
                      <span>Level</span>
                      <span>Status</span>
                    </div>
                    {printerHealth.trays.map((tray) => (
                      <div className="printer-tray-row" key={`${tray.index}-${tray.name}`}>
                        <span className="printer-tray-row__name">{tray.name}</span>
                        <span>{tray.media ?? '—'}</span>
                        <span>{trayLevelText(tray)}</span>
                        <span><span className={cx('pill', trayStatusPillClass(tray.status))}>{tray.statusLabel}</span></span>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </section>
          )}

          {(isWindowsAsset || installedApps.length > 0) && (
            <section className="card">
              <div className="card__head">
                <div>
                  <h2 className="card__title">Installed applications</h2>
                  <p className="card__sub">Software found in the Windows uninstall registry</p>
                </div>
                <span className="card__stamp">{pluralize(installedApps.length, 'application')}</span>
              </div>
              {installedApps.length === 0 ? (
                <div className="empty-inline">No installed applications were reported. Run a live Windows scan with a WMI profile to collect them.</div>
              ) : (
                <div className="app-list">
                  {installedApps.map((app) => (
                    <div className="app-row" key={`${app.name}-${app.version ?? ''}-${app.publisher ?? ''}`}>
                      <div className="app-row__name">
                        <Link to={`/assets?search=${encodeURIComponent(app.name)}`} className="app-row__name-link" title={`Find computers with ${app.name}`}>{app.name}</Link>
                        {app.publisher && <small>{app.publisher}</small>}
                      </div>
                      {app.version && <span className="app-row__version mono">{app.version}</span>}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {(isWindowsAsset || printers.length > 0) && (
            <section className="card">
              <div className="card__head">
                <div>
                  <h2 className="card__title">Installed printers</h2>
                  <p className="card__sub">Local and network printers installed on this computer</p>
                </div>
                <span className="card__stamp">{pluralize(printers.length, 'printer')} · {localPrinters} local · {networkPrinters} network</span>
              </div>
              {printers.length === 0 ? (
                <div className="empty-inline">No printers were reported. Run a live Windows scan with a WMI profile to collect printers.</div>
              ) : (
                <div className="printer-list">
                  <div className="printer-row printer-row--head">
                    <span>Printer</span>
                    <span>Type</span>
                    <span>Port</span>
                    <span>Driver</span>
                    <span>Status</span>
                  </div>
                  {printers.map((printer) => (
                    <div className="printer-row" key={printer.name}>
                      <span className="printer-row__name">
                        <span className="mono">{printer.name}</span>
                        {printer.default && <span className="pill pill--amber">Default</span>}
                        {printer.shared && <span className="pill pill--neutral">{printer.shareName ? `Shared: ${printer.shareName}` : 'Shared'}</span>}
                      </span>
                      <span><span className={`pill ${printer.kind === 'network' ? 'pill--info' : 'pill--neutral'}`}>{printer.kind === 'network' ? 'Network' : 'Local'}</span></span>
                      <span className="printer-row__port mono">{printer.port ?? '—'}</span>
                      <span className="printer-row__driver">{printer.driver ?? '—'}</span>
                      <span>{printer.status ? <span className={`pill ${/offline|stopped/i.test(printer.status) ? 'pill--danger' : 'pill--neutral'}`}>{printer.status}</span> : '—'}</span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {(isWindowsAsset || shares.length > 0) && (
            <section className="card">
              <div className="card__head">
                <div>
                  <h2 className="card__title">Windows shares</h2>
                  <p className="card__sub">Shared folders and other shares published by this computer</p>
                </div>
                <span className="card__stamp">{pluralize(shares.length, 'share')}</span>
              </div>
              {shares.length === 0 ? (
                <div className="empty-inline">No shares were reported. Run a live Windows scan with a WMI profile to collect shares.</div>
              ) : (
                <div className="share-list">
                  <div className="share-row share-row--head">
                    <span>Share</span>
                    <span>Folder path</span>
                    <span>Description</span>
                    <span>Type</span>
                  </div>
                  {shares.map((share) => (
                    <div className="share-row" key={share.name}>
                      <span className="share-row__name mono">{share.name}</span>
                      <span className="share-row__path mono">{share.path ?? '—'}</span>
                      <span className="share-row__desc">{share.description ?? '—'}</span>
                      <span className="pill pill--neutral">{share.type ?? 'Share'}</span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          <section className="card">
            <div className="card__head">
              <div>
                <h2 className="card__title">Network &amp; services</h2>
                <p className="card__sub">Addressing, cloud placement and reachable services</p>
              </div>
              <div className="card-head-actions">
                <span className="card__stamp">{pluralize(asset.openPorts.length, 'service')} observed</span>
                {canEditAll && (
                  <button type="button" className="btn btn--ghost btn--xs" onClick={() => setEditDeviceOpen(true)}><Pencil size={12} /> Edit</button>
                )}
              </div>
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

            {lldpLinks.length > 0 && (
              <>
                <div className="ports-head">
                  <h3>LLDP neighbors</h3>
                  <span className="muted">{pluralize(lldpLinks.length, 'link')} reported over LLDP</span>
                </div>
                <div className="lldp-table-wrap">
                  <table className="data-table lldp-table">
                    <thead>
                      <tr>
                        <th>Local port</th>
                        <th>Neighbor</th>
                        <th>Neighbor port</th>
                        <th>Capabilities</th>
                      </tr>
                    </thead>
                    <tbody>
                      {lldpLinks.map((link, index) => {
                        const href = lldpNeighborHref(link.neighbor);
                        return (
                          <tr key={`${link.localPort}-${link.neighbor}-${index}`}>
                            <td className="mono">{link.localPort}</td>
                            <td>{href ? <Link to={href} className="inline-link">{link.neighbor}</Link> : link.neighbor}</td>
                            <td className="mono">{link.neighborPort ?? '—'}</td>
                            <td>{link.capabilities.length ? link.capabilities.join(', ') : '—'}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}

            {additionalIpConfigurations.length > 0 && (
              <>
                <div className="ports-head">
                  <h3>Additional IP configurations</h3>
                  <span className="muted">Other addresses reported for this device</span>
                </div>
                <div className="ip-config-list">
                  {additionalIpConfigurations.map((config) => {
                    const details = [
                      config.interface,
                      config.subnet ? `Subnet ${config.subnet}` : null,
                      config.gateway ? `Gateway ${config.gateway}` : null,
                      config.mac ? `MAC ${config.mac}` : null,
                    ].filter(Boolean);
                    return (
                      <div className="ip-config-row" key={config.ip}>
                        <span className="ip-config-row__ip mono">{config.ip}</span>
                        <span className="ip-config-row__detail">{details.length ? details.join(' · ') : 'No adapter details'}</span>
                      </div>
                    );
                  })}
                </div>
              </>
            )}

            <div className="ports-head">
              <h3>Observed services</h3>
              <span className="muted">Port fingerprints and protocol facts</span>
            </div>
            {asset.openPorts.length === 0 ? (
              <div className="empty-inline">No open services were observed. Run a targeted scan with credentials, or use Edit to add services.</div>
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
                <div><span>Category</span><strong>{categoryLabels[asset.categoryId] ?? asset.categoryId}</strong></div>
                <div><span>Business criticality</span><strong>{asset.criticality.charAt(0).toUpperCase() + asset.criticality.slice(1)}</strong></div>
                <div><span>Assigned to</span><strong>{asset.owner ?? '—'}</strong></div>
                <div><span>Department</span><strong>{asset.department ?? '—'}</strong></div>
                <div><span>Site</span><strong>{asset.siteName ?? '—'}</strong></div>
                <div><span>Location</span><strong>{asset.location ?? '—'}</strong></div>
                <div><span>Tags</span><strong>{asset.tags.length ? asset.tags.join(', ') : '—'}</strong></div>
                <div><span>Notes</span><strong>{asset.notes || '—'}</strong></div>
              </div>
            ) : form && (
              <form className="edit-form" onSubmit={(e) => { e.preventDefault(); save(); }}>
                <label className="field">
                  <span className="field__label">Category</span>
                  <select className="select" value={form.categoryId} onChange={(e) => setForm({ ...form, categoryId: e.target.value })}>
                    {categories.map((category) => (
                      <option key={category.id} value={category.id}>{category.name}</option>
                    ))}
                    {!categories.some((category) => category.id === form.categoryId) && (
                      <option value={form.categoryId}>{categoryLabels[form.categoryId] ?? form.categoryId}</option>
                    )}
                  </select>
                  <span className="field__hint">
                    <button type="button" className="link-btn" onClick={() => setCategoryManagerOpen(true)}>Manage categories</button>
                  </span>
                </label>
                <label className="field">
                  <span className="field__label">Device type</span>
                  <select className="select" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value as AssetType })}>
                    {Object.entries(typeLabels).map(([type, label]) => (
                      <option key={type} value={type}>{label}</option>
                    ))}
                  </select>
                </label>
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
                    <span className="field__label">Assigned to</span>
                    <input className="input" list="asset-people-options" value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} placeholder="Team or person" />
                    <datalist id="asset-people-options">{people.map((name) => <option key={name} value={name} />)}</datalist>
                  </label>
                  <label className="field">
                    <span className="field__label">Department</span>
                    <input className="input" list="asset-department-options" value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} placeholder="e.g. Finance" />
                    <datalist id="asset-department-options">{departments.map((name) => <option key={name} value={name} />)}</datalist>
                  </label>
                </div>
                <label className="field">
                  <span className="field__label">Site</span>
                  <select className="select" value={form.siteId} onChange={(e) => setForm({ ...form, siteId: e.target.value })}>
                    <option value="">Unassigned</option>
                    {sites.map((site) => <option key={site.id} value={site.id}>{site.name}</option>)}
                    {form.siteId && !sites.some((site) => site.id === form.siteId) && <option value={form.siteId}>{asset.siteName ?? 'Current site'}</option>}
                  </select>
                  <span className="field__hint">{sites.length ? 'Manage sites in Settings.' : 'No sites yet. Add sites in Settings.'}</span>
                </label>
                <label className="field">
                  <span className="field__label">Location</span>
                  <input className="input" value={form.location} onChange={(e) => setForm({ ...form, location: e.target.value })} placeholder="Rack, floor or cloud region" />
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

      {powerAction && (
        <Modal
          open
          onClose={closePowerAction}
          title={POWER_ACTION_COPY[powerAction].title}
          subtitle={`${asset.hostname}${asset.ip ? ` · ${asset.ip}` : ''}`}
          icon={powerAction === 'logoff' ? <LogOut size={20} /> : powerAction === 'shutdown' ? <Power size={20} /> : <RefreshCw size={20} />}
          size="sm"
          footer={(
            <>
              <button type="button" className="btn btn--ghost" onClick={closePowerAction} disabled={powerBusy}>Cancel</button>
              <button
                type="button"
                className={cx('btn', powerAction === 'logoff' ? 'btn--primary' : 'btn--ghost btn--danger-text')}
                onClick={runPowerAction}
                disabled={powerBusy || powerProfilesLoading || (canViewPowerProfiles && powerProfilesLoaded && powerProfiles.length === 0)}
              >
                {powerBusy ? <><Spinner size={15} /> Sending…</> : POWER_ACTION_COPY[powerAction].confirm}
              </button>
            </>
          )}
        >
          <div className="scan-form">
            <InlineNotice tone="warn">{POWER_ACTION_COPY[powerAction].warning}</InlineNotice>
            {powerProfilesLoading ? (
              <div className="empty-inline"><Spinner size={14} /> Loading WMI profiles…</div>
            ) : powerProfiles.length > 0 ? (
              <Field label="WMI credential profile" hint="Use a saved WMI account with local administrator rights on this computer.">
                <select className="select" value={powerCredentialId} onChange={(e) => setPowerCredentialId(e.target.value)} disabled={powerBusy}>
                  <option value="">Automatic — match the last scan or host hint</option>
                  {powerProfiles.map((profile) => (
                    <option key={profile.id} value={profile.id}>
                      {profile.name}{profile.hostHint ? ` · ${profile.hostHint}` : ''}
                    </option>
                  ))}
                </select>
              </Field>
            ) : canViewPowerProfiles && powerProfilesLoaded ? (
              <InlineNotice tone="warn">No real WMI credential profile is saved. Add a WMI profile in Integrations first.</InlineNotice>
            ) : null}
            {powerError && <InlineNotice tone="error">{powerError}</InlineNotice>}
          </div>
        </Modal>
      )}

      {sshOpen && canEdit && data.sshTerminalAvailable && (
        <TerminalShellModal assetId={asset.id} hostname={asset.hostname} onClose={() => setSshOpen(false)} />
      )}

      {commandOpen && canEdit && data.windowsCommandAvailable && (
        <WindowsCommandModal assetId={asset.id} hostname={asset.hostname} onClose={() => setCommandOpen(false)} />
      )}

      {categoryManagerOpen && canEdit && (
        <CategoryManagerModal
          categories={categories}
          onClose={() => setCategoryManagerOpen(false)}
          onChanged={(items) => {
            setCategories(items);
          }}
        />
      )}

      {editDeviceOpen && canEditAll && (
        <DeviceEditModal
          asset={asset}
          sites={sites}
          typeLabels={typeLabels}
          categories={categories}
          departments={departments}
          manufacturers={manufacturers}
          onClose={() => setEditDeviceOpen(false)}
          onSaved={(updated, state) => {
            setData((prev) => (prev ? { ...prev, asset: updated, ...(state ?? {}) } : prev));
            setForm(toForm(updated));
            setEditDeviceOpen(false);
            toast('Device saved.', 'success');
            bumpRefresh();
          }}
        />
      )}
    </div>
  );
}

function optionalNumber(value: string, label: string, integer = false): number | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < 0 || (integer && !Number.isInteger(parsed))) {
    throw new Error(`${label} must be a non-negative ${integer ? 'whole number' : 'number'}.`);
  }
  return parsed;
}

export function DeviceEditModal({ asset, sites, typeLabels, categories, departments, manufacturers, onClose, onSaved }: {
  asset: Asset;
  sites: Site[];
  typeLabels: Record<string, string>;
  categories: Category[];
  departments: string[];
  manufacturers: string[];
  onClose: () => void;
  onSaved: (asset: Asset, state?: { manualFields: string[]; pendingChanges: AssetPendingChange[] }) => void;
}) {
  const [form, setForm] = useState<DeviceEditForm>(() => toDeviceEditForm(asset));
  const [tagInput, setTagInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  function setField<K extends keyof DeviceEditForm>(key: K, value: DeviceEditForm[K]) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  function updatePort(index: number, patch: Partial<PortEditRow>) {
    setForm((prev) => ({
      ...prev,
      ports: prev.ports.map((row, rowIndex) => rowIndex === index ? { ...row, ...patch } : row),
    }));
  }

  function removePort(index: number) {
    setForm((prev) => ({ ...prev, ports: prev.ports.filter((_, rowIndex) => rowIndex !== index) }));
  }

  function updateMemoryModule(index: number, patch: Partial<MemoryModuleEditRow>) {
    setForm((prev) => ({
      ...prev,
      memoryModules: prev.memoryModules.map((row, rowIndex) => rowIndex === index ? { ...row, ...patch } : row),
    }));
  }

  function removeMemoryModule(index: number) {
    setForm((prev) => ({ ...prev, memoryModules: prev.memoryModules.filter((_, rowIndex) => rowIndex !== index) }));
  }

  function addTag() {
    const clean = newTag(tagInput);
    if (!clean) return;
    if (!form.tags.includes(clean)) setField('tags', [...form.tags, clean].slice(0, 16));
    setTagInput('');
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const hostname = form.hostname.trim();
    if (!hostname) {
      showError('Hostname is required.');
      return;
    }
    let payload: AssetDetailsPatch;
    try {
      const openPorts: PortInfo[] = form.ports.map((row, index) => {
        const port = Number(row.port.trim());
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          throw new Error(`Service ${index + 1}: enter a port from 1 to 65535.`);
        }
        const service = row.service.trim();
        if (!service) throw new Error(`Service ${index + 1}: enter a service name.`);
        const product = row.product.trim();
        return {
          port,
          protocol: row.protocol,
          service,
          ...(product ? { product } : {}),
          ...(row.exposed ? { exposed: true } : {}),
        };
      });
      const seenPorts = new Set<string>();
      for (const port of openPorts) {
        const key = `${port.protocol}:${port.port}`;
        if (seenPorts.has(key)) {
          throw new Error(`Duplicate service ${port.protocol.toUpperCase()}/${port.port}. Use one row for each port and protocol.`);
        }
        seenPorts.add(key);
      }
      const memoryModules: MemoryModule[] = form.memoryModules.map((row, index) => {
        const slot = row.slot.trim();
        if (!slot) throw new Error(`Memory module ${index + 1}: enter a slot name or number.`);
        return {
          slot,
          capacityGb: optionalNumber(row.capacityGb, `Memory module ${index + 1} capacity`),
          inUse: row.inUse,
        };
      });
      const seenSlots = new Set<string>();
      for (const module of memoryModules) {
        const key = module.slot.toLowerCase();
        if (seenSlots.has(key)) throw new Error(`Duplicate memory slot ${module.slot}. Use one row for each slot.`);
        seenSlots.add(key);
      }
      payload = {
        hostname,
        externalId: form.externalId.trim() || null,
        type: form.type,
        categoryId: form.categoryId,
        status: form.status,
        criticality: form.criticality,
        ip: form.ip.trim() || null,
        mac: form.mac.trim() || null,
        manufacturer: form.manufacturer.trim() || null,
        model: form.model.trim() || null,
        serial: form.serial.trim() || null,
        os: form.os.trim() || null,
        osVersion: form.osVersion.trim() || null,
        loggedOnUser: form.loggedOnUser.trim() || null,
        firmware: form.firmware.trim() || null,
        siteId: form.siteId || null,
        location: form.location.trim() || null,
        department: form.department.trim() || null,
        owner: form.owner.trim() || null,
        subnet: form.subnet.trim() || null,
        vlan: form.vlan.trim() || null,
        gateway: form.gateway.trim() || null,
        openPorts,
        uptimeHours: optionalNumber(form.uptimeHours, 'Uptime hours', true),
        cpuModel: form.cpuModel.trim() || null,
        cpuCores: optionalNumber(form.cpuCores, 'CPU threads', true),
        memoryGb: optionalNumber(form.memoryGb, 'Memory'),
        memoryModules,
        diskGb: optionalNumber(form.diskGb, 'Storage'),
        cloudProvider: form.cloudProvider.trim() || null,
        cloudRegion: form.cloudRegion.trim() || null,
        cloudAccountId: form.cloudAccountId.trim() || null,
        instanceType: form.instanceType.trim() || null,
        tags: form.tags,
        notes: form.notes,
      };
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Check the number fields.');
      return;
    }
    setSaving(true);
    try {
      const res = await apiPatch<{ asset: Asset; manualFields: string[]; pendingChanges: AssetPendingChange[] }>(`/api/assets/${asset.id}`, payload);
      onSaved(res.asset, { manualFields: res.manualFields, pendingChanges: res.pendingChanges });
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not save the device.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title="Edit device"
      subtitle={`Update the inventory fields for ${asset.hostname}.`}
      icon={<Pencil size={20} />}
      size="lg"
    >
      <form ref={formRef} onSubmit={submit} className="scan-form" noValidate>
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <InlineNotice tone="neutral">Manually edited fields are protected. If a later scan finds a different value, Sightline shows the change and waits for your choice.</InlineNotice>

        <section className="form-section">
          <div className="form-section__head"><h3 className="form-section__title">Identity</h3></div>
          <div className="form-grid form-grid--2">
            <Field label="Hostname" required>
              <input className="input" value={form.hostname} onChange={(e) => setField('hostname', e.target.value)} maxLength={255} />
            </Field>
            <Field label="External ID">
              <input className="input mono" value={form.externalId} onChange={(e) => setField('externalId', e.target.value)} maxLength={240} />
            </Field>
          </div>
          <div className="form-grid form-grid--2">
            <Field label="Device type">
              <select className="select" value={form.type} onChange={(e) => setField('type', e.target.value as AssetType)}>
                {Object.entries(typeLabels).map(([type, label]) => (
                  <option key={type} value={type}>{label}</option>
                ))}
              </select>
            </Field>
            <Field label="Category">
              <select className="select" value={form.categoryId} onChange={(e) => setField('categoryId', e.target.value)}>
                {categories.map((category) => (
                  <option key={category.id} value={category.id}>{category.name}</option>
                ))}
                {!categories.some((category) => category.id === form.categoryId) && (
                  <option value={form.categoryId}>{form.categoryId}</option>
                )}
              </select>
            </Field>
          </div>
          <div className="form-grid form-grid--2">
            <Field label="Status">
              <select className="select" value={form.status} onChange={(e) => setField('status', e.target.value as AssetStatus)}>
                {(['online', 'offline', 'warning', 'unknown'] as AssetStatus[]).map((status) => (
                  <option key={status} value={status}>{statusLabel(status)}</option>
                ))}
              </select>
            </Field>
            <Field label="Business criticality">
              <select className="select" value={form.criticality} onChange={(e) => setField('criticality', e.target.value as Criticality)}>
                <option value="critical">Critical — outage stops the business</option>
                <option value="high">High — major business impact</option>
                <option value="medium">Medium — team-level impact</option>
                <option value="low">Low — minimal impact</option>
              </select>
            </Field>
          </div>
        </section>

        <section className="form-section">
          <div className="form-section__head">
            <h3 className="form-section__title">System profile</h3>
            <p className="form-section__sub">Operating system, identity and hardware facts.</p>
          </div>
          <div className="form-grid form-grid--2">
            <Field label="Operating system"><input className="input" value={form.os} onChange={(e) => setField('os', e.target.value)} maxLength={200} /></Field>
            <Field label="OS version"><input className="input mono" value={form.osVersion} onChange={(e) => setField('osVersion', e.target.value)} maxLength={120} /></Field>
            <Field label="Logged-on user"><input className="input" value={form.loggedOnUser} onChange={(e) => setField('loggedOnUser', e.target.value)} placeholder="DOMAIN\User" maxLength={200} /></Field>
            <Field label="Firmware"><input className="input mono" value={form.firmware} onChange={(e) => setField('firmware', e.target.value)} maxLength={200} /></Field>
            <Field label="Manufacturer">
              <input className="input" list="device-edit-manufacturers" value={form.manufacturer} onChange={(e) => setField('manufacturer', e.target.value)} maxLength={200} />
              <datalist id="device-edit-manufacturers">{manufacturers.map((name) => <option key={name} value={name} />)}</datalist>
            </Field>
            <Field label="Model"><input className="input" value={form.model} onChange={(e) => setField('model', e.target.value)} maxLength={200} /></Field>
            <Field label="Serial number"><input className="input mono" value={form.serial} onChange={(e) => setField('serial', e.target.value)} maxLength={200} /></Field>
            <Field label="Processor"><input className="input" value={form.cpuModel} onChange={(e) => setField('cpuModel', e.target.value)} maxLength={200} /></Field>
          </div>
          <div className="form-grid form-grid--3">
            <Field label="CPU threads"><input className="input" type="number" min={0} step={1} value={form.cpuCores} onChange={(e) => setField('cpuCores', e.target.value)} /></Field>
            <Field label="Memory (GB)"><input className="input" type="number" min={0} step="any" value={form.memoryGb} onChange={(e) => setField('memoryGb', e.target.value)} /></Field>
            <Field label="Storage (GB)"><input className="input" type="number" min={0} step="any" value={form.diskGb} onChange={(e) => setField('diskGb', e.target.value)} /></Field>
            <Field label="Uptime (hours)"><input className="input" type="number" min={0} step={1} value={form.uptimeHours} onChange={(e) => setField('uptimeHours', e.target.value)} /></Field>
          </div>
          <div className="field">
            <span className="field__label">Memory modules</span>
            {form.memoryModules.length === 0 ? (
              <div className="empty-inline">No memory slots recorded. Use Add memory module to add one.</div>
            ) : (
              <div className="memory-edit-list">
                {form.memoryModules.map((row, index) => (
                  <div className="memory-edit-row" key={index}>
                    <input
                      className="input mono"
                      value={row.slot}
                      onChange={(e) => updateMemoryModule(index, { slot: e.target.value })}
                      placeholder="Slot (e.g. DIMM_A1)"
                      maxLength={120}
                      aria-label={`Memory module ${index + 1} slot`}
                    />
                    <input
                      className="input"
                      type="number"
                      min={0}
                      step="any"
                      value={row.capacityGb}
                      onChange={(e) => updateMemoryModule(index, { capacityGb: e.target.value })}
                      placeholder="Capacity GB"
                      aria-label={`Memory module ${index + 1} capacity in GB`}
                    />
                    <label className="service-edit-check">
                      <input type="checkbox" checked={row.inUse} onChange={(e) => updateMemoryModule(index, { inUse: e.target.checked })} />
                      In use
                    </label>
                    <button type="button" className="icon-btn icon-btn--sm" onClick={() => removeMemoryModule(index)} title="Remove memory module" aria-label={`Remove memory module ${index + 1}`}><X size={14} /></button>
                  </div>
                ))}
              </div>
            )}
            <div className="service-edit-add">
              <button
                type="button"
                className="btn btn--secondary btn--sm"
                onClick={() => setField('memoryModules', [...form.memoryModules, { slot: '', capacityGb: '', inUse: true }])}
              >
                <Plus size={14} /> Add memory module
              </button>
            </div>
          </div>
        </section>

        <section className="form-section">
          <div className="form-section__head">
            <h3 className="form-section__title">Network &amp; cloud</h3>
            <p className="form-section__sub">Addressing and cloud placement.</p>
          </div>
          <div className="form-grid form-grid--2">
            <Field label="IP address"><input className="input mono" value={form.ip} onChange={(e) => setField('ip', e.target.value)} maxLength={120} /></Field>
            <Field label="MAC address"><input className="input mono" value={form.mac} onChange={(e) => setField('mac', e.target.value)} maxLength={64} /></Field>
          </div>
          <div className="form-grid form-grid--3">
            <Field label="Subnet"><input className="input mono" value={form.subnet} onChange={(e) => setField('subnet', e.target.value)} maxLength={64} /></Field>
            <Field label="VLAN"><input className="input mono" value={form.vlan} onChange={(e) => setField('vlan', e.target.value)} maxLength={64} /></Field>
            <Field label="Default gateway"><input className="input mono" value={form.gateway} onChange={(e) => setField('gateway', e.target.value)} maxLength={120} /></Field>
          </div>
          <div className="form-grid form-grid--2">
            <Field label="Cloud provider"><input className="input" value={form.cloudProvider} onChange={(e) => setField('cloudProvider', e.target.value)} placeholder="aws, azure or gcp" maxLength={80} /></Field>
            <Field label="Cloud region"><input className="input" value={form.cloudRegion} onChange={(e) => setField('cloudRegion', e.target.value)} maxLength={80} /></Field>
            <Field label="Cloud account ID"><input className="input mono" value={form.cloudAccountId} onChange={(e) => setField('cloudAccountId', e.target.value)} maxLength={200} /></Field>
            <Field label="Instance type"><input className="input" value={form.instanceType} onChange={(e) => setField('instanceType', e.target.value)} maxLength={120} /></Field>
          </div>
        </section>

        <section className="form-section">
          <div className="form-section__head">
            <h3 className="form-section__title">Network services</h3>
            <p className="form-section__sub">Ports and service facts for this asset. Add, change or remove rows.</p>
          </div>
          {form.ports.length === 0 ? (
            <div className="empty-inline">No services recorded. Use Add service to add one.</div>
          ) : (
            <div className="service-edit-list">
              {form.ports.map((row, index) => (
                <div className="service-edit-row" key={index}>
                  <input
                    className="input mono"
                    type="number"
                    min={1}
                    max={65535}
                    step={1}
                    value={row.port}
                    onChange={(e) => updatePort(index, { port: e.target.value })}
                    placeholder="Port"
                    aria-label={`Service ${index + 1} port`}
                  />
                  <select
                    className="select"
                    value={row.protocol}
                    onChange={(e) => updatePort(index, { protocol: e.target.value as 'tcp' | 'udp' })}
                    aria-label={`Service ${index + 1} protocol`}
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                  </select>
                  <input
                    className="input"
                    value={row.service}
                    onChange={(e) => updatePort(index, { service: e.target.value })}
                    placeholder="Service (e.g. https)"
                    maxLength={80}
                    aria-label={`Service ${index + 1} name`}
                  />
                  <input
                    className="input"
                    value={row.product}
                    onChange={(e) => updatePort(index, { product: e.target.value })}
                    placeholder="Product (optional)"
                    maxLength={160}
                    aria-label={`Service ${index + 1} product`}
                  />
                  <label className="service-edit-check">
                    <input type="checkbox" checked={row.exposed} onChange={(e) => updatePort(index, { exposed: e.target.checked })} />
                    Exposed
                  </label>
                  <button type="button" className="icon-btn icon-btn--sm" onClick={() => removePort(index)} title="Remove service" aria-label={`Remove service ${index + 1}`}><X size={14} /></button>
                </div>
              ))}
            </div>
          )}
          <div className="service-edit-add">
            <button
              type="button"
              className="btn btn--secondary btn--sm"
              onClick={() => setField('ports', [...form.ports, { port: '', protocol: 'tcp', service: '', product: '', exposed: false }])}
            >
              <Plus size={14} /> Add service
            </button>
          </div>
        </section>

        <section className="form-section">
          <div className="form-section__head">
            <h3 className="form-section__title">Ownership &amp; context</h3>
            <p className="form-section__sub">Human facts that no protocol can tell us.</p>
          </div>
          <div className="form-grid form-grid--2">
            <Field label="Assigned to"><input className="input" list="asset-people-options" value={form.owner} onChange={(e) => setField('owner', e.target.value)} maxLength={120} /></Field>
            <Field label="Department">
              <input className="input" list="device-edit-departments" value={form.department} onChange={(e) => setField('department', e.target.value)} maxLength={120} />
              <datalist id="device-edit-departments">{departments.map((name) => <option key={name} value={name} />)}</datalist>
            </Field>
          </div>
          <div className="form-grid form-grid--2">
            <Field label="Site" hint={sites.length ? 'Manage sites in Settings.' : 'No sites yet. Add sites in Settings.'}>
              <select className="select" value={form.siteId} onChange={(e) => setField('siteId', e.target.value)}>
                <option value="">Unassigned</option>
                {sites.map((site) => <option key={site.id} value={site.id}>{site.name}</option>)}
                {form.siteId && !sites.some((site) => site.id === form.siteId) && <option value={form.siteId}>{asset.siteName ?? 'Current site'}</option>}
              </select>
            </Field>
            <Field label="Location"><input className="input" value={form.location} onChange={(e) => setField('location', e.target.value)} maxLength={120} /></Field>
          </div>
          <div className="field">
            <span className="field__label">Tags</span>
            <div className="tag-editor">
              {form.tags.map((tag) => (
                <span key={tag} className="tag-chip">{tag}<button type="button" onClick={() => setField('tags', form.tags.filter((x) => x !== tag))} aria-label={`Remove tag ${tag}`}><X size={11} /></button></span>
              ))}
              {form.tags.length === 0 && <span className="muted tag-editor__empty">No tags yet</span>}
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
          <Field label="Notes"><textarea className="textarea" rows={4} value={form.notes} onChange={(e) => setField('notes', e.target.value)} maxLength={4000} /></Field>
        </section>

        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>
            {saving ? <><Spinner size={15} /> Saving…</> : <><Save size={15} /> Save device</>}
          </button>
        </div>
      </form>
    </Modal>
  );
}
