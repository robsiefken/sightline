import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import type { AuthUser } from '../shared/auth';
import type { Asset } from '../shared/types';
import { AppActionsContext } from '../src/lib/app-context';
import { scrollModalToTop } from '../src/lib/modal-scroll';
import { Assets } from '../src/pages/Assets';
import { DeviceEditModal } from '../src/pages/AssetDetail';
import { ScanModal } from '../src/components/ScanModal';
import { apiGet, apiPatch, apiPost } from '../src/lib/api';

vi.mock('../src/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/lib/api')>();
  return { ...actual, apiGet: vi.fn(), apiPost: vi.fn(), apiPatch: vi.fn() };
});

const originalScrollTo = HTMLElement.prototype.scrollTo;
let scrollToMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  scrollToMock = vi.fn(function (this: HTMLElement, options?: ScrollToOptions | number) {
    const top = typeof options === 'number' ? options : options?.top;
    if (typeof top === 'number') this.scrollTop = top;
  });
  Object.defineProperty(HTMLElement.prototype, 'scrollTo', { configurable: true, writable: true, value: scrollToMock });
  vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => {
    callback(0);
    return 0;
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

afterAll(() => {
  Object.defineProperty(HTMLElement.prototype, 'scrollTo', { configurable: true, writable: true, value: originalScrollTo });
});

function assertErrorAtTop(message: string): void {
  const notice = screen.getByText(message).closest('.notice');
  const form = document.querySelector('.modal__body form');
  expect(notice).not.toBeNull();
  expect(form?.firstElementChild).toBe(notice);
  const backdrop = document.querySelector('.modal-backdrop') as HTMLElement;
  expect(backdrop.scrollTop).toBe(0);
  expect(scrollToMock).toHaveBeenCalledWith({ top: 0, behavior: 'auto' });
}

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
    manufacturer: 'Dell',
    model: 'OptiPlex 7010',
    serial: null,
    os: 'Windows 11 Pro',
    osVersion: '24H2',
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
    cpuCores: 4,
    memoryGb: 16,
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
  can: () => true,
  setTheme: vi.fn(async () => undefined),
  logout: vi.fn(async () => undefined),
};

describe('modal error placement and scroll', () => {
  it('scrolls the closest modal backdrop to the top immediately', () => {
    const { container } = render(
      <div className="modal-backdrop">
        <form id="helper-form">
          <div className="modal__body"><div className="notice notice--error">Problem</div></div>
        </form>
      </div>,
    );
    const backdrop = container.querySelector('.modal-backdrop') as HTMLElement;
    backdrop.scrollTop = 640;

    scrollModalToTop(container.querySelector('#helper-form'));

    expect(scrollToMock).toHaveBeenCalledWith({ top: 0, behavior: 'auto' });
    expect(backdrop.scrollTop).toBe(0);
  });

  it('shows manual asset errors at the top and scrolls back to them', async () => {
    vi.mocked(apiGet).mockImplementation((async (path: string) => {
      if (path === '/api/assets/meta') {
        return { locations: [], types: [], sites: [], people: [], departments: [], manufacturers: [], deviceTypes: [] };
      }
      if (path.startsWith('/api/assets?')) {
        return { items: [], total: 0, page: 1, pageSize: 12, pages: 0 };
      }
      throw new Error(`Unexpected GET ${path}`);
    }) as never);

    render(
      <AppActionsContext.Provider value={appActions}>
        <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
          <Assets />
        </MemoryRouter>
      </AppActionsContext.Provider>,
    );

    fireEvent.click(await screen.findByRole('button', { name: /Add manually/i }));
    const form = document.getElementById('manual-asset-form') as HTMLFormElement;
    const backdrop = document.querySelector('.modal-backdrop') as HTMLElement;

    backdrop.scrollTop = 720;
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByText('Hostname is required.')).toBeTruthy());
    assertErrorAtTop('Hostname is required.');

    fireEvent.change(screen.getByLabelText(/Hostname/), { target: { value: 'TEST-MANUAL' } });
    fireEvent.change(screen.getByLabelText('CPU threads'), { target: { value: '2.5' } });
    backdrop.scrollTop = 900;
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByText('CPU threads must be a whole number of 0 or more.')).toBeTruthy());
    assertErrorAtTop('CPU threads must be a whole number of 0 or more.');
    expect(apiPost).not.toHaveBeenCalled();
  });

  it('shows Edit device errors at the top and scrolls back to them', async () => {
    const onClose = vi.fn();
    const onSaved = vi.fn();
    render(
      <DeviceEditModal
        asset={testAsset()}
        sites={[]}
        typeLabels={{ workstation: 'Workstation' }}
        categories={[{ id: 'unclassified', name: 'Unclassified', builtIn: true, assetCount: 0, createdAt: '', updatedAt: '' }]}
        departments={[]}
        manufacturers={[]}
        onClose={onClose}
        onSaved={onSaved}
      />,
    );

    const form = document.querySelector('.modal__body form') as HTMLFormElement;
    const backdrop = document.querySelector('.modal-backdrop') as HTMLElement;

    fireEvent.change(screen.getByLabelText(/Hostname/), { target: { value: '' } });
    backdrop.scrollTop = 680;
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByText('Hostname is required.')).toBeTruthy());
    assertErrorAtTop('Hostname is required.');

    fireEvent.change(screen.getByLabelText(/Hostname/), { target: { value: 'TEST-PC' } });
    fireEvent.change(screen.getByLabelText('CPU threads'), { target: { value: '2.5' } });
    backdrop.scrollTop = 840;
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByText('CPU threads must be a non-negative whole number.')).toBeTruthy());
    assertErrorAtTop('CPU threads must be a non-negative whole number.');

    fireEvent.change(screen.getByLabelText('CPU threads'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('Memory (GB)'), { target: { value: '-1' } });
    backdrop.scrollTop = 960;
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByText('Memory must be a non-negative number.')).toBeTruthy());
    assertErrorAtTop('Memory must be a non-negative number.');
    expect(apiPatch).not.toHaveBeenCalled();
    expect(onSaved).not.toHaveBeenCalled();
  });

  it('shows scan modal errors at the top and scrolls back to them', async () => {
    vi.mocked(apiGet).mockImplementation((async (path: string) => {
      if (path === '/api/credentials') {
        return { items: [], runtime: { wmi: { backend: null, command: null, note: '', setupCommand: null } } };
      }
      if (path === '/api/scans') return { items: [], active: [] };
      throw new Error(`Unexpected GET ${path}`);
    }) as never);

    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ScanModal open onClose={vi.fn()} onCreated={vi.fn()} />
      </MemoryRouter>,
    );

    const backdrop = document.querySelector('.modal-backdrop') as HTMLElement;
    backdrop.scrollTop = 760;
    fireEvent.click(screen.getByRole('button', { name: /Start live scan/ }));

    await waitFor(() => expect(screen.getByText('Enter a target IP address, hostname, range or CIDR block.')).toBeTruthy());
    assertErrorAtTop('Enter a target IP address, hostname, range or CIDR block.');
    expect(apiPost).not.toHaveBeenCalled();
  });
});
