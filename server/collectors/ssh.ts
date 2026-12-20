import { Client } from 'ssh2';
import type { AssetInput, AssetType } from '../../shared/types';

export interface SshConfig {
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  port?: number;
  timeoutMs?: number;
}

interface SshFact extends AssetInput {
  hostname: string;
  ip: string;
  type: AssetType;
}

const COLLECT_SCRIPT = [
  'echo "###OS"; ( . /etc/os-release 2>/dev/null && printf "%s\\n" "$PRETTY_NAME" ) || { sw_vers -productName 2>/dev/null; sw_vers -productVersion 2>/dev/null; }',
  'echo "###HOST"; hostname 2>/dev/null || uname -n',
  'echo "###UNAME"; uname -srm 2>/dev/null',
  'echo "###CPU"; lscpu 2>/dev/null | awk -F: "/^Model name/{gsub(/^ +/,\\"\\",\\$2); print \\$2; exit}"; sysctl -n machdep.cpu.brand_string 2>/dev/null',
  'echo "###CORES"; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null',
  'echo "###MEM"; awk "/^MemTotal:/{print \\$2*1024}" /proc/meminfo 2>/dev/null || sysctl -n hw.memsize 2>/dev/null',
  'echo "###DISK"; df -B1 / 2>/dev/null | awk "NR==2{print \\$2}"',
  'echo "###VENDOR"; cat /sys/class/dmi/id/sys_vendor 2>/dev/null || true',
  'echo "###PRODUCT"; cat /sys/class/dmi/id/product_name 2>/dev/null || true',
  'echo "###SERIAL"; cat /sys/class/dmi/id/product_serial 2>/dev/null | tr -d "\\n"; echo',
  'echo "###END"',
].join('; ');

export function normalizePrivateKey(raw: string): string {
  let key = raw.trim();
  if (key.includes('\\n')) key = key.replace(/\\n/g, '\n');
  // Accept pasted JSON-escaped or base64-wrapped keys.
  if (!key.includes('-----BEGIN')) {
    try {
      const decoded = Buffer.from(key, 'base64').toString('utf8');
      if (decoded.includes('-----BEGIN')) key = decoded;
    } catch { /* keep original */ }
  }
  return key.endsWith('\n') ? key : `${key}\n`;
}

function sshExec(host: string, cfg: SshConfig, command: string, timeoutMs = cfg.timeoutMs ?? 15000): Promise<string> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    const finish = (err: Error | null, output?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimeout);
      try { client.end(); } catch { /* ignore */ }
      if (err) reject(err);
      else resolve(output ?? '');
    };
    const hardTimeout = setTimeout(() => finish(new Error(`SSH session to ${host} timed out after ${timeoutMs} ms`)), timeoutMs + 1000);

    client.on('ready', () => {
      client.exec(command, (err, stream) => {
        if (err) {
          finish(new Error(`SSH command failed: ${err.message}`));
          return;
        }
        let stdout = '';
        let stderr = '';
        stream.on('close', (code?: number | null) => {
          if (code && code !== 0 && !stdout) finish(new Error(stderr.trim() || `Remote command exited with code ${code}`));
          else finish(null, stdout);
        });
        stream.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8'); });
        stream.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8'); });
      });
    });
    client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finishPrompt) => {
      finishPrompt(prompts.map(() => cfg.password ?? ''));
    });
    client.on('error', (err) => {
      const message = /All configured authentication methods failed/i.test(err.message)
        ? `SSH authentication failed for ${cfg.username}@${host}`
        : `SSH connection to ${host}:${cfg.port ?? 22} failed: ${err.message}`;
      finish(new Error(message));
    });
    client.on('close', () => {
      if (!settled) finish(new Error(`SSH connection to ${host} closed before a command finished`));
    });

    const connectConfig: Parameters<Client['connect']>[0] = {
      host,
      port: cfg.port ?? 22,
      username: cfg.username,
      readyTimeout: timeoutMs,
      tryKeyboard: true,
      keepaliveInterval: 0,
      ...(cfg.privateKey ? { privateKey: normalizePrivateKey(cfg.privateKey), ...(cfg.passphrase ? { passphrase: cfg.passphrase } : {}) } : { password: cfg.password ?? '' }),
    };
    try {
      client.connect(connectConfig);
    } catch (err) {
      finish(new Error(`SSH configuration error: ${err instanceof Error ? err.message : String(err)}`));
    }
  });
}

function parseSections(output: string): Record<string, string> {
  const sections: Record<string, string> = {};
  let current = '';
  for (const line of output.replace(/\r/g, '').split('\n')) {
    const marker = line.match(/^###([A-Z]+)\s*$/);
    if (marker) {
      current = marker[1];
      sections[current] = sections[current] ?? '';
    } else if (current) {
      sections[current] += `${line}\n`;
    }
  }
  for (const key of Object.keys(sections)) sections[key] = sections[key].trim();
  return sections;
}

function parseOs(raw: string): { os: string | null; osVersion: string | null } {
  const lines = raw.split('\n').map((l) => l.trim()).filter(Boolean);
  const text = lines[0] ?? '';
  if (!text) return { os: null, osVersion: null };
  if (/^macOS$/i.test(text) && lines[1]) return { os: 'macOS', osVersion: lines[1] };
  if (/^macOS/i.test(text) && /\d/.test(text)) return { os: 'macOS', osVersion: text.replace(/^macOS\s*/i, '') };
  const patterns: [RegExp, string][] = [
    [/^Ubuntu\s+(.+)$/i, 'Ubuntu'],
    [/^Debian(?:\s+GNU\/Linux)?\s+(.+)$/i, 'Debian'],
    [/^Amazon Linux\s+(.+)$/i, 'Amazon Linux'],
    [/^Red Hat Enterprise Linux\s+(.+)$/i, 'Red Hat Enterprise Linux'],
    [/^Rocky Linux\s+(.+)$/i, 'Rocky Linux'],
    [/^AlmaLinux\s+(.+)$/i, 'AlmaLinux'],
    [/^Fedora Linux\s+(.+)$/i, 'Fedora Linux'],
    [/^CentOS Linux\s+(.+)$/i, 'CentOS Linux'],
    [/^Alpine Linux\s+(.+)$/i, 'Alpine Linux'],
    [/^openSUSE\s+(.+)$/i, 'openSUSE'],
    [/^SLES\s+(.+)$/i, 'SUSE Linux Enterprise'],
  ];
  for (const [re, name] of patterns) {
    const m = text.match(re);
    if (m) return { os: name, osVersion: (m[1] ?? '').replace(/\s*\(.*?\)\s*/g, ' ').trim() || null };
  }
  return { os: text.slice(0, 48), osVersion: lines[1] ?? null };
}

function cleanVendor(raw: string): string | null {
  const v = raw.trim().replace(/\s+(Inc\.?|Corporation|Corp\.?|Ltd\.?|LLC|Company)$/i, '').trim();
  if (!v || /to be filled|system manufacturer|default string|none/i.test(v)) return null;
  const map: [RegExp, string][] = [
    [/^dell/i, 'Dell'], [/^hewlett[- ]packard|^hp$/i, 'HP'], [/^hpe$/i, 'HPE'], [/^lenovo/i, 'Lenovo'],
    [/^apple/i, 'Apple'], [/^framework/i, 'Framework'], [/^supermicro/i, 'Supermicro'], [/^asustek|^asustor/i, 'ASUS'],
  ];
  for (const [re, name] of map) if (re.test(v)) return name;
  return v.slice(0, 48);
}

export async function sshCollect(host: string, cfg: SshConfig): Promise<SshFact | null> {
  const output = await sshExec(host, cfg, COLLECT_SCRIPT, cfg.timeoutMs ?? 15000);
  const sections = parseSections(output);
  if (!sections.HOST && !sections.OS) {
    // Device (often a switch or appliance) accepted the command but not POSIX shell utilities.
    return null;
  }
  const { os, osVersion } = parseOs(sections.OS ?? '');
  const hostname = (sections.HOST || host).split('\n')[0].trim() || host;
  const memBytes = Number((sections.MEM ?? '').split(/\s+/)[0]);
  const diskBytes = Number((sections.DISK ?? '').split(/\s+/)[0]);
  const cores = Number((sections.CORES ?? '').split(/\s+/)[0]);
  const cpu = (sections.CPU ?? '').split('\n').map((l) => l.trim()).find(Boolean) ?? null;
  const vendor = cleanVendor(sections.VENDOR ?? '');
  const product = (sections.PRODUCT ?? '').split('\n')[0]?.trim() || null;
  const serialRaw = (sections.SERIAL ?? '').split('\n')[0]?.trim() || '';
  const serial = serialRaw && !/to be filled|default string|not specified|none/i.test(serialRaw) ? serialRaw : null;
  const isWorkstation = /^(ws|mac|lab|lt|desktop|nb)-/i.test(hostname) || /macbook|mac mini|imac|thinkpad|latitude|elitebook|probook/i.test(product ?? '');
  const type: AssetType = isWorkstation ? 'workstation' : 'server';
  return {
    hostname,
    ip: host,
    type,
    manufacturer: vendor ?? (/^macOS$/i.test(os ?? '') || /macbook|imac|mac mini/i.test(product ?? '') ? 'Apple' : null),
    model: product,
    serial,
    os,
    osVersion,
    cpuModel: cpu,
    cpuCores: Number.isFinite(cores) && cores > 0 ? cores : null,
    memoryGb: Number.isFinite(memBytes) && memBytes > 0 ? Math.round((memBytes / 1024 ** 3) * 2) / 2 : null,
    diskGb: Number.isFinite(diskBytes) && diskBytes > 0 ? Math.round(diskBytes / 1024 ** 3) : null,
    sources: ['ssh'],
  };
}

export async function sshTest(host: string, cfg: SshConfig): Promise<string> {
  const started = Date.now();
  const output = await sshExec(host, cfg, 'uname -srm 2>/dev/null || echo unknown', 8000);
  const ms = Date.now() - started;
  return `SSH handshake succeeded as ${cfg.username} in ${ms} ms · remote: ${output.trim().split('\n')[0] || 'shell ready'}`;
}
