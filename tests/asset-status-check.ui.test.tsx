import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import type { AuthUser } from '../shared/auth';
import type { Asset, AssetPendingChange } from '../shared/types';
import { AppActionsContext } from '../src/lib/app-context';
import { AssetDetail } from '../src/pages/AssetDetail';
import { apiGet, apiPost } from '../src/lib/api';

vi.mock('../src/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/lib/api')>();
  return { ...actual, apiGet: vi.fn(), apiPost: vi.fn() };
});

function testAsset(overrides: Partial<Asset> = {}): Asset {
  const now = '2026-01-01T00:00:00.000Z';
  return {
    id: 'ast_test',
    externalId: null,
    hostname: 'TEST-PC',
    ip: '192.0.2.10',
    ipConfigurations: [],
    mac: null,
    type: 'workstation',
    manufacturer: null,
    model: null,
    serial: null,
    os: null,
    osVersion: null,
    loggedOnUser: null,
    pendingRestart: null,
    installedApps: [],
    firmware: null,
    status: 'offline',
    criticality: 'medium',
    location: null,
    siteId: null,
    siteName: null,
    department: null,
    owner: null,
    subnet: null,
    vlan: null,
    gateway: null,
    uptimeHours: null,
    cpuModel: null,
    cpuCores: null,
    memoryGb: null,
    memoryModules: [],
    shares: [],
    printers: [],
    printerHealth: null,
    categoryId: 'unclassified',
    lldpLinks: [],
    diskGb: null,
    openPorts: [],
    sources: ['manual'],
    tags: [],
    notes: '',
    cloudProvider: null,
    cloudRegion: null,
    cloudAccountId: null,
    instanceType: null,
    firstSeen: now,
    lastSeen: now,
    lastScanId: null,
    isDemo: false,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

const appActions = {
  openScan: vi.fn(),
  toast: vi.fn(),
  refreshTick: 0,
  bumpRefresh: vi.fn(),
  user: { id: 'usr_test', username: 'tester', displayName: 'Tester', permissions: ['inventory.manage'] } as unknown as AuthUser,
  can: (permission: string) => permission === 'inventory.manage',
  setTheme: vi.fn(async () => undefined),
  logout: vi.fn(async () => undefined),
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('AssetDetail live status check', () => {
  it('updates the status and pending change banner from the check-status reply without a reload', async () => {
    const manualAsset = testAsset({ id: 'ast_status', status: 'offline' });
    const pendingChange: AssetPendingChange = {
      field: 'status',
      currentValue: 'offline',
      scannedValue: 'online',
      source: 'network',
      scanId: null,
      detectedAt: '2026-01-01T00:10:00.000Z',
    };
    let confirmCheck: (value: unknown) => void = () => undefined;
    const checkReply = new Promise((resolve) => { confirmCheck = resolve; });

    vi.mocked(apiGet).mockImplementation((async (path: string) => {
      if (path === '/api/assets/ast_status') {
        return {
          asset: manualAsset,
          findings: [],
          activity: [],
          lastScan: null,
          manualFields: ['status'],
          pendingChanges: [],
          sshTerminalAvailable: false,
          sshTerminalIdleTimeoutMs: 0,
          windowsCommandAvailable: false,
        };
      }
      if (path === '/api/categories') return { items: [] };
      if (path === '/api/device-types') return { items: [] };
      if (path === '/api/sites' || path === '/api/people' || path === '/api/departments' || path === '/api/manufacturers') {
        return { items: [] };
      }
      throw new Error(`Unexpected GET ${path}`);
    }) as never);
    vi.mocked(apiPost).mockImplementation((async (path: string) => {
      if (path === '/api/assets/ast_status/check-status') return checkReply;
      throw new Error(`Unexpected POST ${path}`);
    }) as never);

    const { container } = render(
      <AppActionsContext.Provider value={appActions}>
        <MemoryRouter
          initialEntries={['/assets/ast_status']}
          future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
        >
          <Routes>
            <Route path="/assets/:id" element={<AssetDetail />} />
          </Routes>
        </MemoryRouter>
      </AppActionsContext.Provider>,
    );

    const heroStatus = () => container.querySelector('.asset-hero .status-pill');
    await waitFor(() => expect(heroStatus()?.textContent).toBe('Offline'));
    expect(screen.queryByText('Scan changes for manual fields')).toBeNull();
    expect(vi.mocked(apiPost)).toHaveBeenCalledWith('/api/assets/ast_status/check-status', {});

    confirmCheck({
      asset: { ...manualAsset, status: 'online', updatedAt: '2026-01-01T00:10:00.000Z' },
      manualFields: ['status'],
      pendingChanges: [pendingChange],
    });

    await waitFor(() => expect(heroStatus()?.textContent).toBe('Online'));
    expect(screen.getByText('Scan changes for manual fields')).toBeTruthy();
    const card = container.querySelector('.pending-changes-card') as HTMLElement;
    expect(card).not.toBeNull();
    expect(card.textContent).toContain('1 pending');
    expect(card.textContent).toContain('Status');
    expect(card.textContent).toContain('Manual value');
    expect(card.textContent).toContain('Offline');
    expect(card.textContent).toContain('Scan value');
    expect(card.textContent).toContain('Online');
    // Only the first page load fetches the asset; the status check patches state in place.
    expect(vi.mocked(apiGet).mock.calls.filter(([path]) => path === '/api/assets/ast_status')).toHaveLength(1);
    expect(vi.mocked(apiPost).mock.calls.filter(([path]) => path === '/api/assets/ast_status/check-status')).toHaveLength(1);
  });
});
