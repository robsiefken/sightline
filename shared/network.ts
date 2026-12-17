const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export function isValidHostname(raw: string): boolean {
  const name = raw.trim().replace(/\.$/, '');
  if (!name || name.length > 253 || !/[a-z]/i.test(name)) return false;
  return name.split('.').every((label) => HOST_LABEL_RE.test(label));
}

function parseIpv4(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) return null;
  const numbers = parts.map(Number);
  if (numbers.some((n) => n > 255)) return null;
  return numbers;
}

export function isIpv4(value: string): boolean {
  return parseIpv4(value) !== null;
}

export function isValidHostTarget(value: string): boolean {
  const target = value.trim();
  return isIpv4(target) || isValidHostname(target);
}

export function isPrivateIp(ip: string): boolean {
  const parts = parseIpv4(ip);
  if (!parts) return false;
  const [a, b] = parts;
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}
