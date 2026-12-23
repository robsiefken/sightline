import { useEffect, useRef, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Bell, BellRing, Boxes, Check, CheckCircle2, ChevronDown, ChevronRight, FileBarChart, Globe, KeyRound, LayoutDashboard, LogOut, Menu, Network, PlugZap, Plus, ScanSearch, Search, Settings as SettingsIcon, ShieldAlert, UserRound, Users, X, XCircle,
  type LucideIcon,
} from 'lucide-react';
import { PASSWORD_HINT, THEME_LABELS, THEMES, isStrongPassword, passwordError, type Permission, type Theme } from '../../shared/auth';
import type { WebsiteAlertState, WebsiteCertificateWarning } from '../../shared/types';
import { apiGet, apiPatch, certificateStatus, formatDateTime, timeAgo, type HealthData } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { scrollModalToTop } from '../lib/modal-scroll';
import { shouldSuppressWebsiteAlertToast } from '../lib/website-alert-notices';
import { shouldShowDesktopNotification, websiteAlertNotification, websiteCertificateNotification, type WebsiteAlertNotificationContent } from '../lib/website-alert-notifications';
import { Field, InlineNotice, Kbd, Modal, Spinner, cx } from './ui';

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
  { to: '/settings', label: 'Settings', icon: SettingsIcon, key: 'settings', any: ['users.manage'] },
];

const PAGE_NAMES: Record<string, string> = {
  '': 'Overview',
  assets: 'Assets',
  discovery: 'Discovery',
  monitors: 'Website monitors',
  'network-tools': 'Network Tools',
  'shared-contacts': 'Shared Contacts',
  findings: 'Findings',
  integrations: 'Integrations',
  reports: 'Reports',
  settings: 'Settings',
  users: 'Users & roles',
};

function certificateAlertKey(cert: WebsiteCertificateWarning): string {
  const state = Date.parse(cert.expiresAt) <= Date.now() ? 'expired' : 'expiring';
  return `${cert.id}:${cert.expiresAt}:${state}`;
}

function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className={cx('brand', compact && 'brand--compact')}>
      <span className="brand__mark" aria-hidden="true">
        <svg viewBox="0 0 32 32" width="30" height="30">
          <rect width="32" height="32" rx="9" fill="var(--accent)" />
          <path d="M8 12.5 16 8l8 4.5v7L16 24l-8-4.5v-7Z" fill="none" stroke="var(--accent-ink)" strokeWidth="2.2" strokeLinejoin="round" />
          <circle cx="16" cy="16" r="3" fill="var(--accent-ink)" />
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
  const { openScan, refreshTick, bumpRefresh, user, can, logout, toast } = useAppActions();
  const [health, setHealth] = useState<HealthData | null>(null);
  const [alertState, setAlertState] = useState<WebsiteAlertState | null>(null);
  const [alertsOpen, setAlertsOpen] = useState(false);
  const [seenAlertsAt, setSeenAlertsAt] = useState(() => {
    try { return window.localStorage.getItem(`sightline:website-alerts-seen:${user.id}`) ?? ''; } catch { return ''; }
  });
  const [desktopPermission, setDesktopPermission] = useState<NotificationPermission | 'unsupported'>(() => {
    if (typeof window === 'undefined' || !('Notification' in window)) return 'unsupported';
    return Notification.permission;
  });
  const [desktopNotificationsEnabled, setDesktopNotificationsEnabled] = useState(() => {
    if (typeof window === 'undefined' || !('Notification' in window)) return false;
    if (Notification.permission !== 'granted') return false;
    try { return window.localStorage.getItem(`sightline:desktop-notifications:${user.id}`) === 'on'; } catch { return false; }
  });
  const [mobileOpen, setMobileOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [passwordModalOpen, setPasswordModalOpen] = useState(false);
  const [query, setQuery] = useState('');
  const appliedSearchRef = useRef<string | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const accountRef = useRef<HTMLDivElement>(null);
  const alertsRef = useRef<HTMLDivElement>(null);
  const knownAlertIdsRef = useRef<Set<string> | null>(null);
  const knownCertKeysRef = useRef<Set<string> | null>(null);

  const section = location.pathname.split('/')[1] ?? '';
  const pageName = section === 'assets' && location.pathname.split('/')[2] ? 'Asset details' : PAGE_NAMES[section] ?? 'Overview';

  // Keep the top search box in step with the Assets list URL query (shared links, Back, clear chip).
  // Skip filter changes so typed text in the box is not lost before the user submits it.
  useEffect(() => {
    if (section !== 'assets' || location.pathname.split('/')[2]) {
      appliedSearchRef.current = null;
      return;
    }
    const urlSearch = new URLSearchParams(location.search).get('search') ?? '';
    if (urlSearch === appliedSearchRef.current) return;
    appliedSearchRef.current = urlSearch;
    setQuery(urlSearch);
  }, [location.pathname, location.search, section]);

  useEffect(() => {
    let active = true;
    apiGet<HealthData>('/api/health').then((data) => { if (active) setHealth(data); }).catch(() => undefined);
    return () => { active = false; };
  }, [location.pathname, refreshTick]);

  const canViewMonitors = can('inventory.view');

  useEffect(() => {
    if (desktopPermission === 'unsupported') return;
    const refreshPermission = () => {
      const permission = Notification.permission;
      setDesktopPermission(permission);
      if (permission !== 'granted') setDesktopNotificationsEnabled(false);
    };
    window.addEventListener('focus', refreshPermission);
    return () => window.removeEventListener('focus', refreshPermission);
  }, [desktopPermission]);

  function showDesktopContent(content: WebsiteAlertNotificationContent | null): void {
    if (!content) return;
    try {
      const notification = new Notification(content.title, { body: content.body, tag: content.tag });
      notification.onclick = () => {
        window.focus();
        notification.close();
        navigate('/monitors');
      };
    } catch {
      // Desktop notifications are optional and must not block the app.
    }
  }

  async function enableDesktopNotifications(): Promise<void> {
    if (desktopPermission === 'unsupported') return;
    let permission = Notification.permission;
    if (permission === 'default') {
      try { permission = await Notification.requestPermission(); } catch { permission = Notification.permission; }
    }
    setDesktopPermission(permission);
    if (permission === 'granted') {
      setDesktopNotificationsEnabled(true);
      try { window.localStorage.setItem(`sightline:desktop-notifications:${user.id}`, 'on'); } catch { /* storage is optional */ }
      toast('Desktop notifications are on for website down, recovery and certificate alerts.', 'success');
    } else if (permission === 'denied') {
      toast('Desktop notifications are blocked in your browser settings.', 'error');
    } else {
      toast('Desktop notifications were not allowed.', 'info');
    }
  }

  function disableDesktopNotifications(): void {
    setDesktopNotificationsEnabled(false);
    try { window.localStorage.removeItem(`sightline:desktop-notifications:${user.id}`); } catch { /* storage is optional */ }
    toast('Desktop notifications are off.', 'info');
  }

  useEffect(() => {
    if (!canViewMonitors) {
      setAlertState(null);
      return;
    }
    let active = true;
    const loadAlerts = async () => {
      try {
        const data = await apiGet<WebsiteAlertState>('/api/monitors/alerts');
        if (!active) return;
        const certificates = data.certificates ?? [];
        setAlertState({ ...data, certificates });
        const known = knownAlertIdsRef.current;
        const certEntries = certificates.map((cert) => ({ cert, key: certificateAlertKey(cert) }));
        if (known === null) {
          knownAlertIdsRef.current = new Set(data.alerts.map((alert) => alert.id));
          knownCertKeysRef.current = new Set(certEntries.map((entry) => entry.key));
          return;
        }
        const fresh = data.alerts
          .filter((alert) => !known.has(alert.id))
          .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
        for (const alert of fresh) {
          known.add(alert.id);
          if (shouldSuppressWebsiteAlertToast(alert)) continue;
          if (shouldShowDesktopNotification(desktopNotificationsEnabled, desktopPermission, document.visibilityState)) {
            showDesktopContent(websiteAlertNotification(alert));
            continue;
          }
          if (alert.kind === 'down') toast(`Website down: ${alert.name} · ${alert.detail}`, 'error');
          else toast(`Website recovered: ${alert.name} · ${alert.detail}`, 'success');
        }
        const knownCerts = knownCertKeysRef.current ?? new Set<string>();
        knownCertKeysRef.current = knownCerts;
        const freshCerts = certEntries.filter((entry) => !knownCerts.has(entry.key));
        for (const { cert, key } of freshCerts) {
          knownCerts.add(key);
          if (shouldShowDesktopNotification(desktopNotificationsEnabled, desktopPermission, document.visibilityState)) {
            showDesktopContent(websiteCertificateNotification(cert));
            continue;
          }
          const status = certificateStatus(cert.expiresAt);
          if (Date.parse(cert.expiresAt) <= Date.now()) {
            toast(`SSL certificate expired: ${cert.name} · ${status.detail}`, 'error');
          } else {
            toast(`SSL certificate expires soon: ${cert.name} · ${status.detail}`, 'info');
          }
        }
        if (fresh.length > 0 || freshCerts.length > 0) bumpRefresh();
      } catch {
        // Alert polling is optional and must not block the app.
      }
    };
    void loadAlerts();
    const timer = window.setInterval(() => { void loadAlerts(); }, 10000);
    return () => { active = false; window.clearInterval(timer); };
  }, [canViewMonitors, toast, bumpRefresh, desktopNotificationsEnabled, desktopPermission, navigate]);

  const newestAlertAt = alertState?.alerts[0]?.createdAt ?? '';
  useEffect(() => {
    if (!alertsOpen || !newestAlertAt || newestAlertAt <= seenAlertsAt) return;
    setSeenAlertsAt(newestAlertAt);
    try { window.localStorage.setItem(`sightline:website-alerts-seen:${user.id}`, newestAlertAt); } catch { /* storage is optional */ }
  }, [alertsOpen, newestAlertAt, seenAlertsAt, user.id]);

  useEffect(() => { setMobileOpen(false); setAccountOpen(false); setAlertsOpen(false); }, [location.pathname, location.search]);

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
    if (!alertsOpen) return;
    const onMouseDown = (e: MouseEvent) => {
      if (alertsRef.current && !alertsRef.current.contains(e.target as Node)) setAlertsOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => { if (e.key === 'Escape') setAlertsOpen(false); };
    document.addEventListener('mousedown', onMouseDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onMouseDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [alertsOpen]);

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
  const monitorAlerts = alertState?.alerts ?? [];
  const downMonitors = alertState?.down ?? [];
  const certWarnings = alertState?.certificates ?? [];
  const certStatuses = certWarnings.map((cert) => ({ cert, status: certificateStatus(cert.expiresAt) }));
  const certDanger = certStatuses.some(({ status }) => status.tone === 'danger');
  const activeIssueCount = downMonitors.length + certWarnings.length;
  const unseenAlertCount = alertsOpen ? 0 : monitorAlerts.filter((alert) => alert.createdAt > seenAlertsAt).length;
  const alertBadgeCount = activeIssueCount > 0 ? activeIssueCount : unseenAlertCount;
  const alertSubtitle = [
    downMonitors.length > 0 ? `${downMonitors.length} ${downMonitors.length === 1 ? 'website is' : 'websites are'} down` : '',
    certWarnings.length > 0 ? `${certWarnings.length} certificate ${certWarnings.length === 1 ? 'warning' : 'warnings'}` : '',
  ].filter(Boolean).join(' · ') || 'Down, recovery and certificate notices';
  const downTitle = downMonitors.length === 1 ? `${downMonitors[0].name} is down` : `${downMonitors.length} websites are down`;
  const downSummary = downMonitors.length === 1
    ? (downMonitors[0].error ? `${downMonitors[0].error} · ${downMonitors[0].url}` : downMonitors[0].url)
    : `${downMonitors.slice(0, 3).map((monitor) => monitor.name).join(', ')}${downMonitors.length > 3 ? ` and ${downMonitors.length - 3} more` : ''}`;
  const certTitle = certWarnings.length === 1
    ? `${certWarnings[0].name}: ${certStatuses[0].status.title}`
    : `${certWarnings.length} SSL certificates need attention`;
  const certSummary = certWarnings.length === 1
    ? `${certWarnings[0].url} · ${certStatuses[0].status.detail}`
    : `${certStatuses.slice(0, 3).map(({ cert, status }) => `${cert.name} · ${status.detail}`).join(' · ')}${certWarnings.length > 3 ? ` and ${certWarnings.length - 3} more` : ''}`;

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
                onClick={() => { setAccountOpen(false); setMobileOpen(false); setProfileOpen(true); }}
              >
                <UserRound size={15} /> Profile
              </button>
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
              { key: 'lldp', label: 'LLDP', status: 'needs_setup', assets: 0, detail: '' },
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
            {canViewMonitors && (
              <div className="alerts-wrap" ref={alertsRef}>
                <button
                  type="button"
                  className={cx('icon-btn topbar__alerts', alertsOpen && 'topbar__alerts--open')}
                  onClick={() => setAlertsOpen((open) => !open)}
                  aria-haspopup="menu"
                  aria-expanded={alertsOpen}
                  aria-label="Website alerts"
                  title="Website alerts"
                >
                  <BellRing size={18} />
                  {alertBadgeCount > 0 && (
                    <span className={cx(
                      'topbar__alert-dot',
                      (downMonitors.length > 0 || certDanger) && 'topbar__alert-dot--down',
                      activeIssueCount > 0 && downMonitors.length === 0 && !certDanger && 'topbar__alert-dot--warn',
                    )}>{alertBadgeCount}</span>
                  )}
                </button>
                {alertsOpen && (
                  <div className="alerts-menu" role="menu" aria-label="Website alerts">
                    <div className="alerts-menu__head">
                      <div>
                        <strong>Website alerts</strong>
                        <small>{alertSubtitle}</small>
                      </div>
                      <button type="button" className="btn btn--ghost btn--xs" onClick={() => { setAlertsOpen(false); navigate('/monitors'); }}>Open monitors</button>
                    </div>
                    {downMonitors.length > 0 && (
                      <div className="alerts-menu__down">
                        {downMonitors.map((monitor) => (
                          <div className="alerts-menu__down-row" key={monitor.id}>
                            <XCircle size={14} />
                            <div>
                              <strong>{monitor.name} is down</strong>
                              <span>
                                {monitor.error ? `${monitor.error} · ` : ''}
                                <a className="alerts-menu__url" href={monitor.url} target="_blank" rel="noopener noreferrer">{monitor.url}</a>
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    {certWarnings.length > 0 && (
                      <div className="alerts-menu__certs" role="group" aria-label="SSL certificate warnings">
                        {certStatuses.map(({ cert, status }) => (
                          <div
                            role="menuitem"
                            tabIndex={0}
                            className={cx('alerts-menu__cert-row', status.tone === 'danger' && 'alerts-menu__cert-row--danger')}
                            key={cert.id}
                            onClick={(event) => {
                              if ((event.target as HTMLElement).closest('a')) return;
                              setAlertsOpen(false);
                              navigate('/monitors');
                            }}
                            onKeyDown={(event) => {
                              if (event.target !== event.currentTarget) return;
                              if (event.key === 'Enter' || event.key === ' ') {
                                event.preventDefault();
                                setAlertsOpen(false);
                                navigate('/monitors');
                              }
                            }}
                          >
                            <ShieldAlert size={14} />
                            <div>
                              <strong>{cert.name}: {status.title}</strong>
                              <span><a className="alerts-menu__url" href={cert.url} target="_blank" rel="noopener noreferrer">{cert.url}</a> · {status.detail}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="alerts-menu__notify">
                      {desktopPermission === 'unsupported' ? (
                        <span className="alerts-menu__notify-text">This browser does not support desktop notifications.</span>
                      ) : desktopPermission === 'denied' ? (
                        <span className="alerts-menu__notify-text">Desktop notifications are blocked in your browser settings.</span>
                      ) : desktopNotificationsEnabled ? (
                        <>
                          <span className="alerts-menu__notify-text"><Bell size={13} /> Desktop notifications are on for down, recovery and certificate alerts.</span>
                          <button type="button" className="btn btn--ghost btn--xs" onClick={disableDesktopNotifications}>Turn off</button>
                        </>
                      ) : (
                        <>
                          <span className="alerts-menu__notify-text"><Bell size={13} /> Get desktop notices while the Sightline tab is in the background.</span>
                          <button type="button" className="btn btn--primary btn--xs" onClick={() => { void enableDesktopNotifications(); }}>Turn on</button>
                        </>
                      )}
                    </div>
                    <div className="alerts-menu__list">
                      {monitorAlerts.length === 0 ? (
                        <p className="alerts-menu__empty">
                          {activeIssueCount > 0
                            ? 'No earlier down or recovery notices.'
                            : 'No website alerts yet. Sightline posts a notice here when a monitor goes down, recovers, or has an SSL certificate that needs attention.'}
                        </p>
                      ) : monitorAlerts.slice(0, 12).map((alert) => (
                        <div
                          role="menuitem"
                          tabIndex={0}
                          className="alerts-menu__item"
                          key={alert.id}
                          onClick={(event) => {
                            if ((event.target as HTMLElement).closest('a')) return;
                            setAlertsOpen(false);
                            navigate('/monitors');
                          }}
                          onKeyDown={(event) => {
                            if (event.target !== event.currentTarget) return;
                            if (event.key === 'Enter' || event.key === ' ') {
                              event.preventDefault();
                              setAlertsOpen(false);
                              navigate('/monitors');
                            }
                          }}
                        >
                          <span className={cx('alerts-menu__icon', alert.kind === 'down' && 'alerts-menu__icon--down')}>
                            {alert.kind === 'down' ? <XCircle size={14} /> : <CheckCircle2 size={14} />}
                          </span>
                          <span className="alerts-menu__main">
                            <strong>{alert.kind === 'down' ? `Down: ${alert.name}` : `Recovered: ${alert.name}`}</strong>
                            <span><a className="alerts-menu__url" href={alert.url} target="_blank" rel="noopener noreferrer">{alert.url}</a> · {alert.detail}</span>
                          </span>
                          <time title={formatDateTime(alert.createdAt)}>{timeAgo(alert.createdAt)}</time>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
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
          {canViewMonitors && downMonitors.length > 0 && (
            <div className="site-alert-bar" role="alert">
              <span className="site-alert-bar__icon"><XCircle size={16} /></span>
              <div className="site-alert-bar__text">
                <strong>{downTitle}</strong>
                <span>
                  {downMonitors.length === 1 ? (
                    <>
                      {downMonitors[0].error ? `${downMonitors[0].error} · ` : ''}
                      <a className="site-alert-bar__url" href={downMonitors[0].url} target="_blank" rel="noopener noreferrer">{downMonitors[0].url}</a>
                    </>
                  ) : downSummary}
                </span>
              </div>
              <button type="button" className="btn btn--secondary btn--sm" onClick={() => navigate('/monitors')}>View monitors</button>
            </div>
          )}
          {canViewMonitors && certWarnings.length > 0 && (
            <div className={cx('site-alert-bar', !certDanger && 'site-alert-bar--warn')} role="alert">
              <span className="site-alert-bar__icon"><ShieldAlert size={16} /></span>
              <div className="site-alert-bar__text">
                <strong>{certTitle}</strong>
                <span>
                  {certWarnings.length === 1 ? (
                    <>
                      <a className="site-alert-bar__url" href={certWarnings[0].url} target="_blank" rel="noopener noreferrer">{certWarnings[0].url}</a>
                      {' · '}{certStatuses[0].status.detail}
                    </>
                  ) : certSummary}
                </span>
              </div>
              <button type="button" className="btn btn--secondary btn--sm" onClick={() => navigate('/monitors')}>View monitors</button>
            </div>
          )}
          <Outlet />
        </main>
      </div>

      {profileOpen && <ProfileModal onClose={() => setProfileOpen(false)} />}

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

function ProfileModal({ onClose }: { onClose: () => void }) {
  const { user, setTheme, toast } = useAppActions();
  const [saving, setSaving] = useState<Theme | null>(null);
  const [error, setError] = useState<string | null>(null);
  const initials = (user.displayName.trim().charAt(0) || user.username.charAt(0) || 'U').toUpperCase();

  async function chooseTheme(theme: Theme) {
    if (saving || theme === user.theme) return;
    setError(null);
    setSaving(theme);
    try {
      await setTheme(theme);
      toast(`Theme changed to ${THEME_LABELS[theme]}.`, 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not change the theme.');
    } finally {
      setSaving(null);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title="User profile"
      subtitle="Your account details and display theme."
      icon={<UserRound size={20} />}
      size="sm"
    >
      <div className="profile-summary">
        <span className="profile-summary__avatar">{initials}</span>
        <div className="profile-summary__text">
          <strong>{user.displayName}</strong>
          <span>{user.username}</span>
          <span className="profile-summary__role">{user.roleName}</span>
        </div>
      </div>
      <div className="profile-section">
        <div className="profile-section__head">
          <strong>Theme</strong>
          <span>Each user saves their own theme for this account.</span>
        </div>
        <div className="theme-options" role="radiogroup" aria-label="Theme">
          {THEMES.map((theme) => {
            const active = user.theme === theme;
            return (
              <label key={theme} className={cx('theme-option', active && 'theme-option--active')}>
                <input
                  type="radio"
                  name="theme"
                  value={theme}
                  checked={active}
                  onChange={() => { void chooseTheme(theme); }}
                  disabled={!!saving}
                />
                <span className={`theme-swatch theme-swatch--${theme}`} aria-hidden="true"><i /><i /><i /></span>
                <span className="theme-option__text">
                  <strong>{THEME_LABELS[theme]}</strong>
                  <small>{theme === 'dark' ? 'NOC dark theme with cyan signals for low light.' : 'Field Ops light theme with high contrast for daylight.'}</small>
                </span>
                <span className="theme-option__state">{saving === theme ? <Spinner size={14} /> : active ? <Check size={16} /> : null}</span>
              </label>
            );
          })}
        </div>
        {error && <div className="form-error" role="alert"><X size={15} /> {error}</div>}
      </div>
      <div className="scan-form__actions">
        <button type="button" className="btn btn--secondary" onClick={onClose} disabled={!!saving}>Close</button>
      </div>
    </Modal>
  );
}

function ChangePasswordModal({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!currentPassword) { showError('Enter your current password.'); return; }
    if (!isStrongPassword(password)) { showError(passwordError('New password')); return; }
    if (password !== confirm) { showError('Passwords do not match.'); return; }
    setSaving(true);
    try {
      await apiPatch<{ ok: boolean }>('/api/account/password', { currentPassword, password });
      onChanged();
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not change the password.');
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
      <form ref={formRef} onSubmit={submit} className="scan-form">
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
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
