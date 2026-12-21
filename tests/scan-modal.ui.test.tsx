import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import type { Credential } from '../shared/types';
import type { ScanPrefill } from '../src/lib/app-context';
import { ScanModal } from '../src/components/ScanModal';
import { apiGet, apiPost } from '../src/lib/api';

vi.mock('../src/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/lib/api')>();
  return { ...actual, apiGet: vi.fn(), apiPost: vi.fn() };
});

function credential(id: string, name: string, protocol: Credential['protocol']): Credential {
  return {
    id,
    name,
    protocol,
    kind: protocol === 'snmp' ? 'snmp_v3' : protocol === 'ssh' ? 'ssh_key' : 'wmi',
    hostHint: null,
    username: null,
    summary: 'Test profile',
    fields: {},
    isDemo: false,
    lastUsedAt: null,
    lastTestStatus: null,
    lastTestMessage: null,
    createdAt: '2026-01-01T00:00:00.000Z',
  };
}

function mockScanApi(credentials: Credential[]) {
  vi.mocked(apiGet).mockImplementation((async (path: string) => {
    if (path === '/api/credentials') {
      return { items: credentials, runtime: { wmi: { backend: null, command: null, note: '', setupCommand: null } } };
    }
    if (path === '/api/scans') return { items: [], active: [] };
    throw new Error(`Unexpected GET ${path}`);
  }) as never);
}

function renderScanModal(prefill?: ScanPrefill) {
  const onClose = vi.fn();
  const onCreated = vi.fn();
  render(
    <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
      <ScanModal open prefill={prefill} onClose={onClose} onCreated={onCreated} />
    </MemoryRouter>,
  );
  return { onClose, onCreated };
}

function protocolButton(name: 'SNMP' | 'WMI' | 'SSH'): HTMLButtonElement {
  return screen.getByRole('button', { name: new RegExp(`^${name}\\b`) }) as HTMLButtonElement;
}

function fieldValue(label: string | RegExp): string {
  return (screen.getByLabelText(label) as HTMLInputElement | HTMLSelectElement).value;
}

function credentialFieldLabels(): string[] {
  return Array.from(document.querySelectorAll('.cred-picker .field__label')).map((label) => label.textContent?.trim() ?? '');
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('ScanModal', () => {
  it('prefills rescan target, name, stored profile, protocols and credential selections', async () => {
    mockScanApi([
      credential('snmp-a', 'SNMP Primary', 'snmp'),
      credential('snmp-b', 'SNMP Backup', 'snmp'),
      credential('wmi-a', 'WMI Primary', 'wmi'),
      credential('wmi-b', 'WMI Backup', 'wmi'),
      credential('ssh-a', 'SSH Primary', 'ssh'),
    ]);

    renderScanModal({
      name: 'DESKTOP-OPX7010 — targeted scan',
      target: '192.168.10.21',
      mode: 'live',
      profile: 'custom',
      protocols: ['snmp', 'wmi'],
      credentialIds: ['snmp-b', 'wmi-b'],
    });

    expect(fieldValue(/^Scan name/)).toBe('DESKTOP-OPX7010 — targeted scan');
    expect(fieldValue(/^Target/)).toBe('192.168.10.21');
    expect(fieldValue(/^Profile/)).toBe('custom');
    expect(protocolButton('SNMP').getAttribute('aria-pressed')).toBe('true');
    expect(protocolButton('WMI').getAttribute('aria-pressed')).toBe('true');
    expect(protocolButton('SSH').getAttribute('aria-pressed')).toBe('false');

    await waitFor(() => {
      expect(fieldValue('SNMP profile')).toBe('snmp-b');
      expect(fieldValue('WMI profile')).toBe('wmi-b');
    });
    expect(screen.queryByLabelText('SSH profile')).toBeNull();
  });

  it('uses changed credential profiles in the scan request', async () => {
    vi.mocked(apiPost).mockResolvedValue({ scan: { id: 'scn_test' } } as never);
    mockScanApi([
      credential('snmp-a', 'SNMP Primary', 'snmp'),
      credential('snmp-b', 'SNMP Backup', 'snmp'),
      credential('wmi-a', 'WMI Primary', 'wmi'),
      credential('wmi-b', 'WMI Backup', 'wmi'),
    ]);

    const { onCreated } = renderScanModal({
      target: '10.20.0.5',
      mode: 'live',
      profile: 'custom',
      protocols: ['snmp', 'wmi'],
      credentialIds: ['snmp-a', 'wmi-a'],
    });

    await waitFor(() => {
      expect(fieldValue('SNMP profile')).toBe('snmp-a');
      expect(fieldValue('WMI profile')).toBe('wmi-a');
    });

    fireEvent.change(screen.getByLabelText('SNMP profile'), { target: { value: 'snmp-b' } });
    fireEvent.change(screen.getByLabelText('WMI profile'), { target: { value: 'wmi-b' } });

    expect(fieldValue('SNMP profile')).toBe('snmp-b');
    expect(fieldValue('WMI profile')).toBe('wmi-b');

    fireEvent.click(screen.getByRole('button', { name: /Start live scan/ }));

    await waitFor(() => expect(apiPost).toHaveBeenCalledTimes(1));
    expect(apiPost).toHaveBeenCalledWith('/api/scans', expect.objectContaining({
      target: '10.20.0.5',
      mode: 'live',
      profile: 'custom',
      protocols: ['snmp', 'wmi'],
      credentialIds: ['snmp-b', 'wmi-b'],
    }));
    expect(onCreated).toHaveBeenCalledWith({ id: 'scn_test' });
  });

  it('toggles protocols off and on, keeps credential fields in order and keeps saved selections', async () => {
    mockScanApi([
      credential('snmp-a', 'SNMP Primary', 'snmp'),
      credential('wmi-a', 'WMI Primary', 'wmi'),
      credential('ssh-a', 'SSH Primary', 'ssh'),
    ]);

    renderScanModal({
      target: '10.20.0.5',
      mode: 'live',
      profile: 'deep',
      protocols: ['snmp', 'wmi', 'ssh'],
      credentialIds: ['snmp-a', 'wmi-a', 'ssh-a'],
    });

    await waitFor(() => {
      expect(fieldValue('SNMP profile')).toBe('snmp-a');
      expect(fieldValue('WMI profile')).toBe('wmi-a');
      expect(fieldValue('SSH profile')).toBe('ssh-a');
    });
    expect(credentialFieldLabels()).toEqual(['SNMP profile', 'WMI profile', 'SSH profile']);

    const snmp = protocolButton('SNMP');
    fireEvent.click(snmp);
    expect(snmp.getAttribute('aria-pressed')).toBe('false');
    expect(screen.queryByLabelText('SNMP profile')).toBeNull();
    expect(credentialFieldLabels()).toEqual(['WMI profile', 'SSH profile']);
    expect(fieldValue(/^Profile/)).toBe('custom');

    fireEvent.click(snmp);
    expect(snmp.getAttribute('aria-pressed')).toBe('true');
    expect(credentialFieldLabels()).toEqual(['SNMP profile', 'WMI profile', 'SSH profile']);
    expect(fieldValue('SNMP profile')).toBe('snmp-a');
    expect(fieldValue(/^Profile/)).toBe('custom');

    const ssh = protocolButton('SSH');
    fireEvent.click(ssh);
    expect(ssh.getAttribute('aria-pressed')).toBe('false');
    expect(screen.queryByLabelText('SSH profile')).toBeNull();
    expect(credentialFieldLabels()).toEqual(['SNMP profile', 'WMI profile']);

    fireEvent.click(ssh);
    expect(ssh.getAttribute('aria-pressed')).toBe('true');
    expect(credentialFieldLabels()).toEqual(['SNMP profile', 'WMI profile', 'SSH profile']);
    expect(fieldValue('SSH profile')).toBe('ssh-a');
  });
});
