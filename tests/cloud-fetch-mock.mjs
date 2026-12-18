import fs from 'node:fs';

const originalFetch = globalThis.fetch;
const stateFile = process.env.CLOUD_MOCK_STATE_FILE;

const vm = {
  id: '/subscriptions/sub-test/resourceGroups/rg-test/providers/Microsoft.Compute/virtualMachines/cloud-dismiss-vm',
  name: 'cloud-dismiss-vm',
  location: 'eastus',
  properties: {
    vmId: 'cloud-dismiss-vm-id',
    hardwareProfile: { vmSize: 'Standard_B1s' },
    storageProfile: { osDisk: { osType: 'Linux', diskSizeGB: 30 } },
    networkProfile: { networkInterfaces: [] },
  },
};

function cloudState() {
  try {
    return fs.readFileSync(stateFile, 'utf8').trim();
  } catch {
    return 'missing';
  }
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
    if (pathname.endsWith('/virtualMachines')) {
      return json({ value: cloudState() === 'present' ? [vm] : [] });
    }
    if (pathname.endsWith('/networkInterfaces')) return json({ value: [] });
    if (pathname.endsWith('/publicIPAddresses')) return json({ value: [] });
  }
  return originalFetch(input, init);
};
