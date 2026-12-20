import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchWmiPowerShell, type WmiConfig } from './wmi';
import { resolveWindowsScannerCallbackBaseUrl } from './windows-scanner';

export type WindowsCommandShell = 'powershell' | 'cmd';

export interface WindowsCommandResult {
  shell: WindowsCommandShell;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

interface WindowsCommandConfig {
  token: string;
  callbackBaseUrl: string;
  workDir: string;
  shell: WindowsCommandShell;
  commandBase64: string;
  timeoutMs: number;
}

type CommandReport =
  | ({ ok: true } & WindowsCommandResult)
  | { ok: false; error: string };

interface ActiveCommandDeployment extends WindowsCommandConfig {
  host: string;
  createdAt: number;
  settled: boolean;
  resolve: (report: CommandReport) => void;
}

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const WINDOWS_SCRIPTS_DIR = path.join(PROJECT_ROOT, 'scripts', 'windows');
const COMMAND_AGENT_TEMPLATE = fs.readFileSync(path.join(WINDOWS_SCRIPTS_DIR, 'command-agent.ps1'), 'utf8');
const COMMAND_BOOTSTRAP_TEMPLATE = fs.readFileSync(path.join(WINDOWS_SCRIPTS_DIR, 'command-bootstrap.ps1'), 'utf8');
const MAX_OUTPUT_CHARS = 65536;
const MAX_ERROR_CHARS = 1000;

const activeCommands = new Map<string, ActiveCommandDeployment>();

function escapePowerShellSingleQuoted(value: string): string {
  return value.replace(/'/g, "''");
}

function renderTemplate(template: string, config: WindowsCommandConfig): string {
  const values: Record<string, string> = {
    __SIGHTLINE_TOKEN__: config.token,
    __SIGHTLINE_CALLBACK_BASE__: config.callbackBaseUrl,
    __SIGHTLINE_WORK_DIR__: config.workDir,
    __SIGHTLINE_SHELL__: config.shell,
    __SIGHTLINE_COMMAND_BASE64__: config.commandBase64,
    __SIGHTLINE_TIMEOUT_MS__: String(config.timeoutMs),
  };
  return template.replace(/__SIGHTLINE_[A-Z0-9_]+__/g, (placeholder) => {
    if (!(placeholder in values)) throw new Error(`Unknown command agent template placeholder: ${placeholder}`);
    return escapePowerShellSingleQuoted(values[placeholder]);
  });
}

export function renderWindowsCommandAgentScript(config: Pick<WindowsCommandConfig, 'token' | 'callbackBaseUrl' | 'workDir' | 'shell' | 'commandBase64' | 'timeoutMs'>): string {
  return renderTemplate(COMMAND_AGENT_TEMPLATE, config);
}

export function renderWindowsCommandBootstrap(config: Pick<WindowsCommandConfig, 'token' | 'callbackBaseUrl' | 'workDir' | 'shell' | 'commandBase64' | 'timeoutMs'>): string {
  return renderTemplate(COMMAND_BOOTSTRAP_TEMPLATE, config);
}

export function getWindowsCommandPayload(token: string): string | null {
  const deployment = activeCommands.get(token);
  if (!deployment) return null;
  return renderWindowsCommandAgentScript(deployment);
}

export function handleWindowsCommandResult(
  token: string,
  body: unknown,
): { status: number; error?: string } {
  const deployment = activeCommands.get(token);
  if (!deployment) return { status: 404, error: 'Command agent not found or expired.' };
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, error: 'Command result must be a JSON object.' };
  }
  const result = body as Record<string, unknown>;
  if (typeof result.ok !== 'boolean') {
    return { status: 400, error: 'Command result must include a boolean ok field.' };
  }
  if (deployment.settled) return { status: 409, error: 'Command agent already completed.' };
  if (result.ok) {
    const timedOut = result.timedOut === true;
    const rawExit = result.exitCode;
    const exitCode = typeof rawExit === 'number' && Number.isInteger(rawExit) ? rawExit : null;
    if (!timedOut && exitCode === null) {
      return { status: 400, error: 'A completed command result must include an integer exitCode.' };
    }
    const stdout = typeof result.stdout === 'string' ? result.stdout.slice(0, MAX_OUTPUT_CHARS) : '';
    const stderr = typeof result.stderr === 'string' ? result.stderr.slice(0, MAX_OUTPUT_CHARS) : '';
    const durationMs = typeof result.durationMs === 'number' && Number.isFinite(result.durationMs) && result.durationMs >= 0
      ? Math.round(result.durationMs)
      : 0;
    deployment.settled = true;
    activeCommands.delete(token);
    deployment.resolve({
      ok: true,
      shell: deployment.shell,
      exitCode,
      stdout,
      stderr,
      timedOut,
      durationMs,
    });
    return { status: 200 };
  }
  const message = typeof result.error === 'string' && result.error.trim()
    ? result.error.trim().slice(0, MAX_ERROR_CHARS)
    : 'The temporary command agent failed.';
  deployment.settled = true;
  activeCommands.delete(token);
  deployment.resolve({ ok: false, error: message });
  return { status: 200 };
}

function commandCleanupScript(workDir: string): string {
  const safeWorkDir = escapePowerShellSingleQuoted(workDir);
  return `$ErrorActionPreference = 'SilentlyContinue'\nRemove-Item -LiteralPath '${safeWorkDir}' -Recurse -Force -ErrorAction SilentlyContinue`;
}

export interface RunWindowsCommandOptions {
  timeoutMs?: number;
  waitMs?: number;
  callbackBaseUrl?: string;
  port?: number;
  launch?: typeof launchWmiPowerShell;
}

function resolveCommandTimeoutMs(options: RunWindowsCommandOptions): number {
  const envValue = Number(process.env.SIGHTLINE_WINDOWS_COMMAND_TIMEOUT_MS);
  const configured = options.timeoutMs ?? (Number.isFinite(envValue) && envValue > 0 ? envValue : 60000);
  return Math.min(300000, Math.max(1, Math.round(configured)));
}

/**
 * Run one command locally on a Windows target through a temporary agent.
 * The WMI session starts the bootstrap with the discovery account, so the agent
 * and the command run under that account, not LocalSystem.
 */
export async function runWindowsCommand(
  host: string,
  cfg: WmiConfig,
  shell: WindowsCommandShell,
  command: string,
  options: RunWindowsCommandOptions = {},
): Promise<WindowsCommandResult> {
  const launch = options.launch ?? launchWmiPowerShell;
  const timeoutMs = resolveCommandTimeoutMs(options);
  const waitMs = options.waitMs ?? timeoutMs + 15000;
  const token = crypto.randomBytes(18).toString('hex');
  const workDir = `C:\\ProgramData\\Sightline\\Command\\${token}`;
  const callbackBaseUrl = options.callbackBaseUrl ?? await resolveWindowsScannerCallbackBaseUrl(host, options.port);
  const config: WindowsCommandConfig = {
    token,
    callbackBaseUrl,
    workDir,
    shell,
    commandBase64: Buffer.from(command, 'utf8').toString('base64'),
    timeoutMs,
  };

  let resolveReport!: (report: CommandReport) => void;
  const reportPromise = new Promise<CommandReport>((resolve) => { resolveReport = resolve; });
  const deployment: ActiveCommandDeployment = {
    ...config,
    host,
    createdAt: Date.now(),
    settled: false,
    resolve: resolveReport,
  };
  activeCommands.set(token, deployment);

  let timer: NodeJS.Timeout | undefined;
  try {
    const bootstrap = renderWindowsCommandBootstrap(config);
    await launch(host, cfg, bootstrap, Math.max(cfg.timeoutMs ?? 30000, timeoutMs + 30000));
    const report = await Promise.race<CommandReport>([
      reportPromise,
      new Promise<CommandReport>((resolve) => {
        timer = setTimeout(() => {
          resolve({ ok: false, error: `The temporary command agent did not return a result within ${Math.round(waitMs / 1000)} seconds.` });
        }, waitMs);
      }),
    ]);
    if (!report.ok) throw new Error(report.error);
    return {
      shell: report.shell,
      exitCode: report.exitCode,
      stdout: report.stdout,
      stderr: report.stderr,
      timedOut: report.timedOut,
      durationMs: report.durationMs,
    };
  } catch (err) {
    if (timer) clearTimeout(timer);
    activeCommands.delete(token);
    await launch(host, cfg, commandCleanupScript(workDir), 15000).catch(() => {});
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
    activeCommands.delete(token);
  }
}
