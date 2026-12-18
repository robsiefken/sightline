import fs from 'node:fs';

const originalFetch = globalThis.fetch;
const stateFile = process.env.CLOUD_MOCK_STATE_FILE;

function makeVm(name) {
  return {
    id: `/subscriptions/sub-test/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/${name}`,
    name,
    location: 'eastus',
    properties: {
      vmId: `${name}-id`,
      hardwareProfile: { vmSize: 'Standard_B1s' },
      storageProfile: { osDisk: { osType: 'Linux', diskSizeGB: 30 } },
      networkProfile: { networkInterfaces: [] },
    },
  };
}

const dismissVm = makeVm('cloud-dismiss-vm');
const vmByName = new Map(
  ['cloud-pending-vm', 'cloud-dismissed-vm', 'cloud-auto-vm'].map((name) => [name, makeVm(name)]),
);

function cloudState() {
  try {
    return fs.readFileSync(stateFile, 'utf8').trim();
  } catch {
    return 'missing';
  }
}

function presentVms() {
  const state = cloudState();
  if (state === 'present') return [dismissVm];
  if (!state || state === 'missing') return [];
  try {
    const names = JSON.parse(state);
    if (Array.isArray(names)) {
      return names.map((name) => vmByName.get(String(name))).filter(Boolean);
    }
  } catch {
    // Treat invalid state as no resources.
  }
  return [];
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

globalThis.fetch = async (input, init) => {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  if (url.startsWith('https://login.microsoftonline.com/')) {
    return json({ access_token: 'mock-azure-token' });
  }
  if (url.startsWith('https://management.azure.com/')) {
    const pathname = new URL(url).pathname;
    if (pathname.endsWith('/virtualMachines')) return json({ value: presentVms() });
    if (pathname.endsWith('/networkInterfaces')) return json({ value: [] });
    if (pathname.endsWith('/publicIPAddresses')) return json({ value: [] });
  }
  return originalFetch(input, init);
};
