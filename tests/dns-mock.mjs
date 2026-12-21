import dns from 'node:dns/promises';

const originalLookup = dns.lookup;
const answers = new Map([
  ['private-host.test', [{ address: '10.0.0.42', family: 4 }]],
  ['public-host.test', [{ address: '93.184.216.34', family: 4 }]],
  ['mixed-host.test', [{ address: '10.0.0.42', family: 4 }, { address: '8.8.8.8', family: 4 }]],
]);

dns.lookup = async (hostname, options) => {
  const key = String(hostname).replace(/\.$/, '').toLowerCase();
  const mocked = answers.get(key);
  if (mocked) return mocked;
  if (key === 'missing-host.test') {
    throw new Error(`getaddrinfo ENOTFOUND ${key}`);
  }
  if (key === 'hanging-host.test') {
    return new Promise(() => {});
  }
  return originalLookup.call(dns, hostname, options);
};
