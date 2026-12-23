import { createContext, useContext } from 'react';
import type { AuthUser, Permission, Theme } from '../../shared/auth';

export type ToastKind = 'success' | 'error' | 'info';

export interface ScanPrefill {
  target?: string;
  profile?: string;
  protocols?: ('snmp' | 'lldp' | 'wmi' | 'ssh')[];
  credentialIds?: string[];
  mode?: 'live' | 'demo';
  name?: string;
}

interface AppActions {
  openScan: (prefill?: ScanPrefill) => void;
  toast: (message: string, kind?: ToastKind) => void;
  refreshTick: number;
  bumpRefresh: () => void;
  user: AuthUser;
  can: (permission: Permission) => boolean;
  setTheme: (theme: Theme) => Promise<void>;
  logout: () => Promise<void>;
}

export const AppActionsContext = createContext<AppActions | null>(null);

export function useAppActions(): AppActions {
  const value = useContext(AppActionsContext);
  if (!value) throw new Error('useAppActions must be used inside the App provider.');
  return value;
}
