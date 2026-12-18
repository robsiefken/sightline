import { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell, Boxes, ChevronDown, ChevronRight, FileBarChart, Globe, KeyRound, LayoutDashboard, LogOut, Menu, Network, PlugZap, Plus, ScanSearch, Search, ShieldAlert, Users, X,
  type LucideIcon,
} from 'lucide-react';
import { PASSWORD_HINT, isStrongPassword, passwordError, type Permission } from '../../shared/auth';
import { apiGet, apiPatch, type HealthData } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { Field, Kbd, Modal, Spinner, cx } from './ui';

type NavItem = { to: string; label: string; icon: LucideIcon; end?: boolean; key: string; any: Permission[] };

const NAV: NavItem[] = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true, key: 'overview', any: ['inventory.view'] },
  { to: '/assets', label: 'Assets', icon: Boxes, key: 'assets', any: ['inventory.view'] },
  { to: '/discovery', label: 'Discovery', icon: ScanSearch, key: 'discovery', any: ['discovery.view', 'discovery.run'] },
  { to: '/monitors', label: 'Website monitors', icon: Globe, key: 'monitors', any: ['inventory.view'] },
  { to: '/network-tools', label: 'Network Tools', icon: Network, key: 'network-tools', any: ['inventory.view'] },
  { to: '/findings', label: 'Findings', icon: ShieldAlert, key: 'findings', any: ['inventory.view', 'findings.manage'] },
  { to: '/integrations', label: 'Integrations', icon: PlugZap, key: 'integrations', any: ['integrations.view', 'integrations.manage'] },
  { to: '/reports', label: 'Reports', icon: FileBarChart, key: 'reports', any: ['inventory.view'] },
  { to: '/users', label: 'Users & roles', icon: Users, key: 'users', any: ['users.manage'] },
];

const PAGE_NAMES: Record<string, string> = {
  '': 'Overview',
  assets: 'Assets',
  discovery: 'Discovery',
  monitors: 'Website monitors',
  'network-tools': 'Network Tools',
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
      </span>
    </div>
  );
}

export function Layout() {
  const location = useLocation();
  const navigate = useNavigate();
  const { openScan, refreshTick, user, can, logout, toast } = useAppActions();
  const [health, setHealth] = useState<HealthData | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const [passwordModalOpen, setPasswordModalOpen] = useState(false);
  const [query, setQuery] = useState('');
  const searchRef = useRef<HTMLInputElement>(null);
  const accountRef = useRef<HTMLDivElement>(null);

  const section = location.pathname.split('/')[1] ?? '';
  const pageName = section === 'assets' && location.pathname.split('/')[2] ? 'Asset details' : PAGE_NAMES[section] ?? 'Overview';

  useEffect(() => {
    let active = true;
    apiGet<HealthData>('/api/health').then((data) => { if (active) setHealth(data); }).catch(() => undefined);
    return () => { active = false; };
  }, [location.pathname, refreshTick]);

  useEffect(() => { setMobileOpen(false); setAccountOpen(false); }, [location.pathname, location.search]);

  useEffect(() => {
    if (!accountOpen) return;
    const onMouseDown = (e: MouseEvent) => {
      if (accountRef.current && !accountRef.current.contains(e.target as Node)) setAccountOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => { if (e.key === 'Escape') setAccountOpen(false); };
    document.addEventListener('mousedown', onMouseDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onMouseDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [accountOpen]);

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

        <div className="workspace-card" ref={accountRef}>
          <button
            type="button"
            className="workspace-card__trigger"
            onClick={() => setAccountOpen((open) => !open)}
            aria-haspopup="menu"
            aria-expanded={accountOpen}
            title="Account menu"
          >
            <span className="workspace-card__avatar">{initials}</span>
            <span className="workspace-card__text">
              <strong>{user.displayName}</strong>
              <small><span className="workspace-card__dot" /> {user.roleName} · {user.username}</small>
            </span>
            <ChevronDown size={15} className={cx('workspace-card__chevron', accountOpen && 'workspace-card__chevron--open')} />
          </button>
          {accountOpen && (
            <div className="account-menu" role="menu" aria-label="Account menu">
              <button
                type="button"
                role="menuitem"
                className="account-menu__item"
                onClick={() => { setAccountOpen(false); setMobileOpen(false); setPasswordModalOpen(true); }}
              >
                <KeyRound size={15} /> Change password
              </button>
              <button
                type="button"
                role="menuitem"
                className="account-menu__item account-menu__item--danger"
                onClick={() => { setAccountOpen(false); void logout(); }}
              >
                <LogOut size={15} /> Sign out
              </button>
            </div>
          )}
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

        <div className="sidebar__version">Sightline v1.0 <span>·</span> build {__SIGHTLINE_BUILD__}</div>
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
                placeholder="Search hostname, IP, assigned to, model…"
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

      {passwordModalOpen && (
        <ChangePasswordModal
          onClose={() => setPasswordModalOpen(false)}
          onChanged={() => {
            setPasswordModalOpen(false);
            toast('Password changed. Other sessions are signed out.', 'success');
          }}
        />
      )}
    </div>
  );
}

function ChangePasswordModal({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!currentPassword) { setError('Enter your current password.'); return; }
    if (!isStrongPassword(password)) { setError(passwordError('New password')); return; }
    if (password !== confirm) { setError('Passwords do not match.'); return; }
    setSaving(true);
    try {
      await apiPatch<{ ok: boolean }>('/api/account/password', { currentPassword, password });
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not change the password.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title="Change password"
      subtitle="Confirm your current password, then choose a new one. Other sessions are signed out."
      icon={<KeyRound size={20} />}
      size="sm"
    >
      <form onSubmit={submit} className="scan-form">
        <Field label="Current password" required>
          <input
            className="input"
            type="password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder="Your current password"
            autoComplete="current-password"
            maxLength={200}
            autoFocus
          />
        </Field>
        <Field label="New password" required hint={PASSWORD_HINT}>
          <input
            className="input"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="At least 8 characters"
            autoComplete="new-password"
            maxLength={200}
          />
        </Field>
        <Field label="Confirm new password" required>
          <input
            className="input"
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            placeholder="Repeat the new password"
            autoComplete="new-password"
            maxLength={200}
          />
        </Field>
        {error && <div className="form-error" role="alert"><X size={15} /> {error}</div>}
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>
            {saving ? <><Spinner size={15} /> Saving…</> : 'Change password'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
