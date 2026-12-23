import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import type { AuthUser } from '../shared/auth';
import type { Asset } from '../shared/types';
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
    ip: null,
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
    status: 'online',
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
  user: { id: 'usr_test', username: 'tester', displayName: 'Tester', permissions: [] } as unknown as AuthUser,
  can: () => false,
  setTheme: vi.fn(async () => undefined),
  logout: vi.fn(async () => undefined),
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('AssetDetail LLDP neighbors', () => {
  it('links an inventory neighbor to its asset page and leaves a non-inventory neighbor as plain text', async () => {
    const switchAsset = testAsset({
      id: 'ast_switch',
      hostname: 'core-switch',
      type: 'switch',
      lldpLinks: [
        { localPort: 'GE1/0/5', neighbor: 'edge-eap', neighborPort: 'eth0', capabilities: ['bridge', 'WLAN access point'] },
        { localPort: 'GE1/0/9', neighbor: 'unknown-printer', neighborPort: null, capabilities: ['station only'] },
      ],
    });
    const eapAsset = testAsset({ id: 'ast_edge_eap', hostname: 'edge-eap', type: 'access_point' });

    vi.mocked(apiGet).mockImplementation((async (path: string) => {
      if (path === '/api/assets/ast_switch') {
        return {
          asset: switchAsset,
          findings: [],
          activity: [],
          lastScan: null,
          manualFields: [],
          pendingChanges: [],
          sshTerminalAvailable: false,
          sshTerminalIdleTimeoutMs: 0,
          windowsCommandAvailable: false,
        };
      }
      if (path === '/api/assets?pageSize=10000') {
        return { items: [switchAsset, eapAsset], total: 2, page: 1, pageSize: 10000, pages: 1 };
      }
      if (path === '/api/categories') return { items: [] };
      if (path === '/api/device-types') return { items: [] };
      throw new Error(`Unexpected GET ${path}`);
    }) as never);
    vi.mocked(apiPost).mockResolvedValue({} as never);

    render(
      <AppActionsContext.Provider value={appActions}>
        <MemoryRouter
          initialEntries={['/assets/ast_switch']}
          future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
        >
          <Routes>
            <Route path="/assets/:id" element={<AssetDetail />} />
          </Routes>
        </MemoryRouter>
      </AppActionsContext.Provider>,
    );

    await waitFor(() => expect(screen.getByText('LLDP neighbors')).toBeTruthy());
    const inventoryLink = await screen.findByRole('link', { name: 'edge-eap' });
    expect(inventoryLink.getAttribute('href')).toBe('/assets/ast_edge_eap');
    expect(screen.queryByRole('link', { name: 'unknown-printer' })).toBeNull();
    expect(screen.getByText('unknown-printer').closest('a')).toBeNull();
  });
});
