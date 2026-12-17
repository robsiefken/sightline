import { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell, Boxes, ChevronRight, FileBarChart, LayoutDashboard, LogOut, Menu, PlugZap, Plus, ScanSearch, Search, ShieldAlert, Users, X,
  type LucideIcon,
} from 'lucide-react';
import type { Permission } from '../../shared/auth';
import { apiGet, type HealthData } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { Kbd, cx } from './ui';

type NavItem = { to: string; label: string; icon: LucideIcon; end?: boolean; key: string; any: Permission[] };

const NAV: NavItem[] = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true, key: 'overview', any: ['inventory.view'] },
  { to: '/assets', label: 'Assets', icon: Boxes, key: 'assets', any: ['inventory.view'] },
  { to: '/discovery', label: 'Discovery', icon: ScanSearch, key: 'discovery', any: ['discovery.view', 'discovery.run'] },
  { to: '/findings', label: 'Findings', icon: ShieldAlert, key: 'findings', any: ['inventory.view', 'findings.manage'] },
  { to: '/integrations', label: 'Integrations', icon: PlugZap, key: 'integrations', any: ['integrations.view', 'integrations.manage'] },
  { to: '/reports', label: 'Reports', icon: FileBarChart, key: 'reports', any: ['inventory.view'] },
  { to: '/users', label: 'Users & roles', icon: Users, key: 'users', any: ['users.manage'] },
];

const PAGE_NAMES: Record<string, string> = {
  '': 'Overview',
  assets: 'Assets',
  discovery: 'Discovery',
  findings: 'Findings',
  integrations: 'Integrations',
  reports: 'Reports',
  users: 'Users & roles',
};

function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className={cx('brand', compact && 'brand--compact')}>
      <span className="brand__mark" aria-hidden="true">
        <svg viewBox="0 0 32 32" width="30" height="30">
          <rect width="32" height="32" rx="9" fill="#d7ff52" />
          <path d="M8 12.5 16 8l8 4.5v7L16 24l-8-4.5v-7Z" fill="none" stroke="#0f1318" strokeWidth="2.2" strokeLinejoin="round" />
          <circle cx="16" cy="16" r="3" fill="#0f1318" />
        </svg>
      </span>
      <span className="brand__text">
        <strong>Sightline</strong>
        {!compact && <small>Agentless inventory</small>}
      </span>
    </div>
  );
}

export function Layout() {
  const location = useLocation();
  const navigate = useNavigate();
  const { openScan, refreshTick, user, can, logout } = useAppActions();
  const [health, setHealth] = useState<HealthData | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [query, setQuery] = useState('');
  const searchRef = useRef<HTMLInputElement>(null);

  const section = location.pathname.split('/')[1] ?? '';
  const pageName = section === 'assets' && location.pathname.split('/')[2] ? 'Asset details' : PAGE_NAMES[section] ?? 'Overview';

  useEffect(() => {
    let active = true;
    apiGet<HealthData>('/api/health').then((data) => { if (active) setHealth(data); }).catch(() => undefined);
    return () => { active = false; };
  }, [location.pathname, refreshTick]);

  useEffect(() => { setMobileOpen(false); }, [location.pathname, location.search]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable);
      if (e.key === '/' && !typing) {
        e.preventDefault();
        searchRef.current?.focus();
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  function submitSearch(e: React.FormEvent) {
    e.preventDefault();
    const q = query.trim();
    navigate(q ? `/assets?search=${encodeURIComponent(q)}` : '/assets');
    searchRef.current?.blur();
  }

  const assetCount = health?.counts.assets ?? 0;
  const openFindings = health?.openFindings ?? 0;
  const visibleNav = NAV.filter((item) => item.any.some((permission) => can(permission)));
  const canSearch = can('inventory.view');
  const canViewFindings = can('inventory.view') || can('findings.manage');
  const canRunScan = can('discovery.run');
  const canIntegrations = can('integrations.view') || can('integrations.manage');
  const initials = (user.displayName.trim().charAt(0) || user.username.charAt(0) || 'U').toUpperCase();

  return (
    <div className="app-shell">
      <aside className={cx('sidebar', mobileOpen && 'sidebar--open')}>
        <div className="sidebar__top">
          <Brand />
          <button type="button" className="sidebar__close icon-btn" onClick={() => setMobileOpen(false)} aria-label="Close navigation"><X size={18} /></button>
        </div>

        <div className="workspace-card">
          <span className="workspace-card__avatar">{initials}</span>
          <span className="workspace-card__text">
            <strong>{user.displayName}</strong>
            <small><span className="workspace-card__dot" /> {user.roleName} · {user.username}</small>
          </span>
          <button type="button" className="workspace-card__logout" onClick={() => { void logout(); }} title="Sign out" aria-label="Sign out"><LogOut size={15} /></button>
        </div>

        <div className="sidebar__label">Workspace</div>
        <nav className="sidebar__nav" aria-label="Main navigation">
          {visibleNav.map(({ to, label, icon: Icon, end, key }) => (
            <NavLink key={to} to={to} end={end} className={({ isActive }) => cx('nav-item', isActive && 'nav-item--active')}>
              <Icon size={18} strokeWidth={1.9} />
              <span className="nav-item__label">{label}</span>
              {key === 'assets' && assetCount > 0 && <span className="nav-item__count">{assetCount}</span>}
              {key === 'findings' && openFindings > 0 && <span className={cx('nav-item__count', (health?.criticalFindings ?? 0) > 0 && 'nav-item__count--alert')}>{openFindings}</span>}
              {key === 'discovery' && (health?.activeScans ?? 0) > 0 && <span className="nav-item__pulse" title="Scan running" />}
            </NavLink>
          ))}
        </nav>

        <div className="sidebar__spacer" />

        {canIntegrations && (<NavLink to="/integrations" className="collector-card">
          <div className="collector-card__head">
            <span>Collector status</span>
            <span className="collector-card__live"><span className="pulse-dot" /> Live</span>
          </div>
          <div className="collector-card__rows">
            {(health?.protocolHealth ?? [
              { key: 'snmp', label: 'SNMP', status: 'needs_setup', assets: 0, detail: '' },
              { key: 'wmi', label: 'WMI', status: 'needs_setup', assets: 0, detail: '' },
              { key: 'ssh', label: 'SSH', status: 'needs_setup', assets: 0, detail: '' },
              { key: 'cloud', label: 'Cloud APIs', status: 'needs_setup', assets: 0, detail: '' },
            ]).map((p) => (
              <div className="collector-row" key={p.key}>
                <span className={cx('collector-row__dot', p.status === 'operational' && 'collector-row__dot--ok')} />
                <span className="collector-row__name">{p.label}</span>
                <span className="collector-row__state">{p.status === 'operational' ? 'Ready' : 'Needs setup'}</span>
              </div>
            ))}
          </div>
          <div className="collector-card__foot">Manage collectors <ChevronRight size={13} /></div>
        </NavLink>)}

        <div className="sidebar__version">Sightline v1.0 <span>·</span> Read-only by design</div>
      </aside>

      {mobileOpen && <div className="sidebar-backdrop" onClick={() => setMobileOpen(false)} role="presentation" />}

      <div className="main">
        <header className="topbar">
          <div className="topbar__left">
            <button type="button" className="icon-btn topbar__menu" onClick={() => setMobileOpen(true)} aria-label="Open navigation"><Menu size={20} /></button>
            <div className="crumb">
              <span className="crumb__root">Local workspace</span>
              <ChevronRight size={13} />
              <span className="crumb__current">{pageName}</span>
            </div>
            <div className="topbar__brand-mobile"><Brand compact /></div>
          </div>

          {canSearch && (
            <form className="topbar__search" onSubmit={submitSearch} role="search">
              <Search size={16} aria-hidden="true" />
              <input
                ref={searchRef}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search hostname, IP, owner, model…"
                aria-label="Search inventory"
              />
              <Kbd>/</Kbd>
            </form>
          )}

          <div className="topbar__actions">
            {canViewFindings && (
              <button type="button" className="icon-btn topbar__bell" onClick={() => navigate('/findings')} aria-label={`Open findings (${openFindings} open)`}>
                <Bell size={18} />
                {(health?.criticalFindings ?? 0) > 0 && <span className="topbar__bell-dot">{health?.criticalFindings}</span>}
              </button>
            )}
            {canRunScan && (
              <button type="button" className="btn btn--primary topbar__scan" onClick={() => openScan()}>
                <Plus size={16} strokeWidth={2.4} /> <span>New scan</span>
              </button>
            )}
          </div>
        </header>

        <main className="page">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
