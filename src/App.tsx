import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import type { AuthStatus, AuthUser, Permission, Theme } from '../shared/auth';
import type { Scan } from '../shared/types';
import { Layout } from './components/Layout';
import { ScanModal } from './components/ScanModal';
import { Check, CircleAlert, Info, Lock, X } from 'lucide-react';
import { AppActionsContext, type ScanPrefill, type ToastKind } from './lib/app-context';
import { apiGet, apiPatch, apiPost } from './lib/api';
import { EmptyState, Spinner } from './components/ui';
import { AuthPage } from './pages/AuthPage';
import { Overview } from './pages/Overview';
import { Assets } from './pages/Assets';
import { AssetDetail } from './pages/AssetDetail';
import { Discovery } from './pages/Discovery';
import { Integrations } from './pages/Integrations';
import { Findings } from './pages/Findings';
import { Reports } from './pages/Reports';
import { UsersRoles } from './pages/UsersRoles';
import { WebsiteMonitors } from './pages/WebsiteMonitors';
import { NetworkTools } from './pages/NetworkTools';
import { SharedContacts } from './pages/SharedContacts';
import { Settings } from './pages/Settings';
import { applyTheme, cacheTheme, readCachedTheme, THEME_STORAGE_PREFIX } from './lib/theme';

interface ToastItem { id: number; message: string; kind: ToastKind }

function firstAllowedPath(can: (permission: Permission) => boolean): string | null {
  if (can('inventory.view')) return '/';
  if (can('users.manage')) return '/users';
  if (can('discovery.view') || can('discovery.run')) return '/discovery';
  if (can('integrations.view') || can('integrations.manage')) return '/integrations';
  if (can('findings.manage')) return '/findings';
  return null;
}

export default function App() {
  const [auth, setAuth] = useState<{ loading: boolean; needsSetup: boolean; user: AuthUser | null }>({ loading: true, needsSetup: false, user: null });
  const [theme, setTheme] = useState<Theme>(() => readCachedTheme());

  const refreshAuth = useCallback(() => {
    apiGet<AuthStatus>('/api/auth/status')
      .then((status) => {
        const user = status.user ?? null;
        if (user) {
          cacheTheme(user.id, user.theme);
          setTheme(user.theme);
        }
        setAuth({ loading: false, needsSetup: status.needsSetup, user });
      })
      .catch(() => setAuth({ loading: false, needsSetup: false, user: null }));
  }, []);

  useEffect(() => {
    refreshAuth();
  }, [refreshAuth]);

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  const userId = auth.user?.id;
  const changeTheme = useCallback(async (nextTheme: Theme) => {
    const result = await apiPatch<{ theme: Theme }>('/api/account/theme', { theme: nextTheme });
    if (userId) cacheTheme(userId, result.theme);
    setTheme(result.theme);
    setAuth((prev) => (prev.user ? { ...prev, user: { ...prev.user, theme: result.theme } } : prev));
  }, [userId]);

  // Another tab saved a theme: apply it here too so all open tabs match.
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key !== null && !event.key.startsWith(THEME_STORAGE_PREFIX)) return;
      const nextTheme = readCachedTheme(userId);
      applyTheme(nextTheme);
      setTheme(nextTheme);
      if (userId) {
        setAuth((prev) => (
          prev.user && prev.user.id === userId && prev.user.theme !== nextTheme
            ? { ...prev, user: { ...prev.user, theme: nextTheme } }
            : prev
        ));
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [userId]);

  useEffect(() => {
    const onUnauthorized = () => setAuth((prev) => ({ ...prev, user: null }));
    const onRefresh = () => refreshAuth();
    window.addEventListener('sightline:unauthorized', onUnauthorized);
    window.addEventListener('sightline:refresh-auth', onRefresh);
    return () => {
      window.removeEventListener('sightline:unauthorized', onUnauthorized);
      window.removeEventListener('sightline:refresh-auth', onRefresh);
    };
  }, [refreshAuth]);

  if (auth.loading) {
    return (
      <div className="auth-shell auth-shell--loading">
        <div className="auth-loading"><Spinner size={22} /><span>Loading Sightline…</span></div>
      </div>
    );
  }

  if (!auth.user) {
    return (
      <AuthPage
        mode={auth.needsSetup ? 'setup' : 'login'}
        onAuthenticated={(user) => {
          cacheTheme(user.id, user.theme);
          setTheme(user.theme);
          setAuth({ loading: false, needsSetup: false, user });
        }}
      />
    );
  }

  return <AuthenticatedApp user={auth.user} onLogout={() => setAuth((prev) => ({ ...prev, user: null }))} onThemeChange={changeTheme} />;
}

function AuthenticatedApp({ user, onLogout, onThemeChange }: { user: AuthUser; onLogout: () => void; onThemeChange: (theme: Theme) => Promise<void> }) {
  const navigate = useNavigate();
  const [scanModal, setScanModal] = useState<{ open: boolean; prefill?: ScanPrefill; key: number }>({ open: false, key: 0 });
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [refreshTick, setRefreshTick] = useState(0);

  const bumpRefresh = useCallback(() => setRefreshTick((t) => t + 1), []);
  const can = useCallback((permission: Permission) => user.permissions.includes(permission), [user]);

  const toast = useCallback((message: string, kind: ToastKind = 'success') => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { id, message, kind }].slice(-4));
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 4800);
  }, []);

  const openScan = useCallback((prefill?: ScanPrefill) => {
    if (!can('discovery.run')) {
      toast('Your role cannot start scans.', 'error');
      return;
    }
    setScanModal((prev) => ({ open: true, prefill, key: prev.key + 1 }));
  }, [can, toast]);

  const closeScan = useCallback(() => setScanModal((prev) => ({ ...prev, open: false })), []);

  const handleScanCreated = useCallback((scan: Scan) => {
    setScanModal((prev) => ({ ...prev, open: false }));
    bumpRefresh();
    toast(scan.mode === 'demo' ? 'Demo scan started — results are simulated.' : 'Live scan started.', 'success');
    navigate(`/discovery?scan=${scan.id}`);
  }, [bumpRefresh, navigate, toast]);

  const setTheme = useCallback(async (theme: Theme) => {
    await onThemeChange(theme);
  }, [onThemeChange]);

  const logout = useCallback(async () => {
    try {
      await apiPost('/api/auth/logout', {});
    } catch {
      // End the local session even if the server request fails.
    }
    navigate('/');
    onLogout();
  }, [navigate, onLogout]);

  const actions = useMemo(() => ({ openScan, toast, refreshTick, bumpRefresh, user, can, setTheme, logout }), [openScan, toast, refreshTick, bumpRefresh, user, can, setTheme, logout]);

  const canInventory = can('inventory.view');
  const homePath = firstAllowedPath(can);

  const denied = (
    <div className="page-stack">
      <div className="card">
        <EmptyState
          icon={<Lock size={28} />}
          title="You do not have permission to view this page"
          description="Ask an administrator to update your role if you need access."
          action={homePath ? <Link to={homePath} className="btn btn--primary">Go to my home page</Link> : undefined}
        />
      </div>
    </div>
  );

  return (
    <AppActionsContext.Provider value={actions}>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={canInventory ? <Overview /> : homePath ? <Navigate to={homePath} replace /> : denied} />
          <Route path="assets" element={canInventory ? <Assets /> : denied} />
          <Route path="assets/:id" element={canInventory ? <AssetDetail /> : denied} />
          <Route path="discovery" element={can('discovery.view') || can('discovery.run') ? <Discovery /> : denied} />
          <Route path="monitors" element={canInventory ? <WebsiteMonitors /> : denied} />
          <Route path="network-tools" element={canInventory ? <NetworkTools /> : denied} />
          <Route path="shared-contacts" element={canInventory ? <SharedContacts /> : denied} />
          <Route path="integrations" element={can('integrations.view') || can('integrations.manage') ? <Integrations /> : denied} />
          <Route path="findings" element={canInventory || can('findings.manage') ? <Findings /> : denied} />
          <Route path="reports" element={canInventory ? <Reports /> : denied} />
          <Route path="settings" element={can('users.manage') ? <Settings /> : denied} />
          <Route path="users" element={can('users.manage') ? <UsersRoles /> : denied} />
          <Route path="*" element={homePath ? <Navigate to={homePath} replace /> : denied} />
        </Route>
      </Routes>
      {can('discovery.run') && (
        <ScanModal key={scanModal.key} open={scanModal.open} prefill={scanModal.prefill} onClose={closeScan} onCreated={handleScanCreated} />
      )}

      <div className="toast-viewport" aria-live="polite" aria-atomic="false">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast--${t.kind}`} role="status">
            <span className="toast__icon">{t.kind === 'success' ? <Check size={15} /> : t.kind === 'error' ? <CircleAlert size={15} /> : <Info size={15} />}</span>
            <span className="toast__message">{t.message}</span>
            <button type="button" className="toast__close" onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))} aria-label="Dismiss"><X size={14} /></button>
          </div>
        ))}
      </div>
    </AppActionsContext.Provider>
  );
}
