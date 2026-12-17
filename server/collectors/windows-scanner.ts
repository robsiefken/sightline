import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchWmiPowerShell, wmiCollect, wmiFactFromData, type WmiConfig, type WmiFact } from './wmi';

export interface WindowsScannerConfig {
  token: string;
  callbackBaseUrl: string;
  serviceName: string;
  workDir: string;
}

type ScannerReport =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; error: string };

interface ActiveScannerDeployment extends WindowsScannerConfig {
  host: string;
  createdAt: number;
  settled: boolean;
  resolve: (report: ScannerReport) => void;
}

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const WINDOWS_SCRIPTS_DIR = path.join(PROJECT_ROOT, 'scripts', 'windows');
const SCANNER_TEMPLATE = fs.readFileSync(path.join(WINDOWS_SCRIPTS_DIR, 'scanner.ps1'), 'utf8');
const BOOTSTRAP_TEMPLATE = fs.readFileSync(path.join(WINDOWS_SCRIPTS_DIR, 'scanner-bootstrap.ps1'), 'utf8');
const SERVICE_SOURCE = fs.readFileSync(path.join(WINDOWS_SCRIPTS_DIR, 'scanner-service.cs'), 'utf8');

const activeDeployments = new Map<string, ActiveScannerDeployment>();

function escapePowerShellSingleQuoted(value: string): string {
  return value.replace(/'/g, "''");
}

function renderTemplate(template: string, config: WindowsScannerConfig): string {
  const values: Record<string, string> = {
    __SIGHTLINE_TOKEN__: config.token,
    __SIGHTLINE_CALLBACK_BASE__: config.callbackBaseUrl,
    __SIGHTLINE_SERVICE_NAME__: config.serviceName,
    __SIGHTLINE_WORK_DIR__: config.workDir,
  };
  return template.replace(/__SIGHTLINE_[A-Z_]+__/g, (placeholder) => {
    if (!(placeholder in values)) throw new Error(`Unknown scanner template placeholder: ${placeholder}`);
    return escapePowerShellSingleQuoted(values[placeholder]);
  });
}

export function renderWindowsScannerScript(config: WindowsScannerConfig): string {
  return renderTemplate(SCANNER_TEMPLATE, config);
}

export function renderWindowsScannerBootstrap(config: WindowsScannerConfig): string {
  return renderTemplate(BOOTSTRAP_TEMPLATE, config);
}

export function getWindowsScannerPayload(token: string, file: 'scanner.ps1' | 'service.cs'): string | null {
  const deployment = activeDeployments.get(token);
  if (!deployment) return null;
  return file === 'scanner.ps1' ? renderWindowsScannerScript(deployment) : SERVICE_SOURCE;
}

export function handleWindowsScannerResult(
  token: string,
  body: unknown,
): { status: number; error?: string } {
  const deployment = activeDeployments.get(token);
  if (!deployment) return { status: 404, error: 'Scanner deployment not found or expired.' };
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, error: 'Scanner result must be a JSON object.' };
  }
  const result = body as Record<string, unknown>;
  if (typeof result.ok !== 'boolean') {
    return { status: 400, error: 'Scanner result must include a boolean ok field.' };
  }
  if (deployment.settled) return { status: 409, error: 'Scanner deployment already completed.' };
  if (result.ok) {
    if (!result.data || typeof result.data !== 'object' || Array.isArray(result.data)) {
      return { status: 400, error: 'A successful scanner result must include a data object.' };
    }
    deployment.settled = true;
    activeDeployments.delete(token);
    deployment.resolve({ ok: true, data: result.data as Record<string, unknown> });
    return { status: 200 };
  }
  const message = typeof result.error === 'string' && result.error.trim()
    ? result.error.trim().slice(0, 500)
    : 'The local scanner failed.';
  deployment.settled = true;
  activeDeployments.delete(token);
  deployment.resolve({ ok: false, error: message });
  return { status: 200 };
}

export function windowsScannerFactFromData(data: Record<string, unknown>, host: string): WmiFact {
  return wmiFactFromData(data, host, { tags: ['wmi-verified', 'local-scanner'] });
}

function fallbackLocalIpv4(): string {
  for (const addresses of Object.values(os.networkInterfaces())) {
    for (const address of addresses ?? []) {
      if (address.family === 'IPv4' && !address.internal) return address.address;
    }
  }
  return '127.0.0.1';
}

function localAddressFor(host: string): Promise<string> {
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    let finished = false;
    const finish = (address: string) => {
      if (finished) return;
      finished = true;
      try { socket.close(); } catch { /* already closed */ }
      resolve(address);
    };
    const timer = setTimeout(() => finish(fallbackLocalIpv4()), 800);
    socket.once('error', () => {
      clearTimeout(timer);
      finish(fallbackLocalIpv4());
    });
    socket.connect(135, host, () => {
      clearTimeout(timer);
      try {
        finish(socket.address().address);
      } catch {
        finish(fallbackLocalIpv4());
      }
    });
  });
}

export async function resolveWindowsScannerCallbackBaseUrl(
  host: string,
  port = Number(process.env.PORT) || 3000,
): Promise<string> {
  const override = (process.env.SIGHTLINE_SCANNER_CALLBACK_URL ?? '').trim().replace(/\/+$/, '');
  if (override) return override;
  const address = await localAddressFor(host);
  const hostPart = address.includes(':') ? `[${address}]` : address;
  return `http://${hostPart}:${port}`;
}

function scannerCleanupScript(config: WindowsScannerConfig): string {
  const serviceName = escapePowerShellSingleQuoted(config.serviceName);
  const workDir = escapePowerShellSingleQuoted(config.workDir);
  return `
$ErrorActionPreference = 'SilentlyContinue'
& sc.exe stop '${serviceName}' | Out-Null
& sc.exe delete '${serviceName}' | Out-Null
Start-Sleep -Seconds 1
Remove-Item -LiteralPath '${workDir}' -Recurse -Force -ErrorAction SilentlyContinue
`.trim();
}

export interface WindowsScannerCollectOptions {
  timeoutMs?: number;
  callbackBaseUrl?: string;
  port?: number;
  launch?: typeof launchWmiPowerShell;
}

export async function windowsScannerCollect(
  host: string,
  cfg: WmiConfig,
  options: WindowsScannerCollectOptions = {},
): Promise<WmiFact> {
  const launch = options.launch ?? launchWmiPowerShell;
  const token = crypto.randomBytes(18).toString('hex');
  const serviceName = `SightlineScanner_${token.slice(0, 12)}`;
  const workDir = `C:\\ProgramData\\Sightline\\Scanner\\${token}`;
  const callbackBaseUrl = options.callbackBaseUrl ?? await resolveWindowsScannerCallbackBaseUrl(host, options.port);
  const config: WindowsScannerConfig = { token, callbackBaseUrl, serviceName, workDir };

  let resolveReport!: (report: ScannerReport) => void;
  const reportPromise = new Promise<ScannerReport>((resolve) => { resolveReport = resolve; });
  const deployment: ActiveScannerDeployment = {
    ...config,
    host,
    createdAt: Date.now(),
    settled: false,
    resolve: resolveReport,
  };
  activeDeployments.set(token, deployment);

  const waitMs = options.timeoutMs ?? (Number(process.env.SIGHTLINE_SCANNER_TIMEOUT_MS) || 60000);
  let timer: NodeJS.Timeout | undefined;
  try {
    const bootstrap = renderWindowsScannerBootstrap(config);
    await launch(host, cfg, bootstrap, Math.max(cfg.timeoutMs ?? 30000, 60000));
    const report = await Promise.race<ScannerReport>([
      reportPromise,
      new Promise<ScannerReport>((resolve) => {
        timer = setTimeout(() => {
          resolve({ ok: false, error: `The local scanner did not return data within ${Math.round(waitMs / 1000)} seconds.` });
        }, waitMs);
      }),
    ]);
    if (!report.ok) throw new Error(report.error);
    return windowsScannerFactFromData(report.data, host);
  } catch (err) {
    if (timer) clearTimeout(timer);
    activeDeployments.delete(token);
    await launch(host, cfg, scannerCleanupScript(config), 15000).catch(() => {});
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
    activeDeployments.delete(token);
  }
}

export async function collectWindowsWithFallback(
  host: string,
  cfg: WmiConfig,
  options: WindowsScannerCollectOptions & {
    directCollector?: (host: string, cfg: WmiConfig) => Promise<WmiFact>;
    onScannerError?: (message: string) => void | Promise<void>;
  } = {},
): Promise<{ fact: WmiFact; used: 'scanner' | 'direct' }> {
  try {
    return { fact: await windowsScannerCollect(host, cfg, options), used: 'scanner' };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await options.onScannerError?.(message);
    const directCollector = options.directCollector ?? wmiCollect;
    return { fact: await directCollector(host, cfg), used: 'direct' };
  }
}
