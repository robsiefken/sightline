import cp from 'node:child_process';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';

const logFile = process.env.WINDOWS_SCANNER_MOCK_LOG ?? '';
const stateFile = process.env.WINDOWS_SCANNER_MOCK_STATE_FILE ?? '';

function appendEvent(event) {
  if (logFile) fs.appendFileSync(logFile, JSON.stringify(event) + '\n');
}

function scenario() {
  try {
    const value = fs.readFileSync(stateFile, 'utf8').trim();
    return ['timeout', 'power-fail', 'command-fail', 'command-timeout', 'command-exit'].includes(value) ? value : 'success';
  } catch {
    return 'success';
  }
}

function isPowerAction(script) {
  return !!script && script.includes('Win32Shutdown');
}

function powerFlags(script) {
  const match = /Win32Shutdown[^\n]*Flags = (\d+)/.exec(String(script ?? ''));
  return match ? Number(match[1]) : null;
}

function scannerData() {
  return {
    hostname: 'WIN-SCANNER-API',
    manufacturer: 'Dell Inc.',
    model: 'OptiPlex 7010',
    serial: 'API-SCAN-1234',
    os: 'Microsoft Windows 11 Pro',
    osVersion: '10.0.22631.4169',
    loggedOnUser: 'CORP\\api-scanner',
    pendingRestart: {
      pending: true,
      level: 'required',
      reasons: ['Windows Update needs a restart'],
      requiredReasons: ['Windows Update needs a restart'],
      optionalReasons: [],
      collectedAt: '2026-12-19T10:00:00.000Z',
    },
    installedApps: [
      { name: '7-Zip 23.01 (x64)', version: '23.01', publisher: 'Igor Pavlov', installDate: '20260115' },
      { name: 'Microsoft Edge', version: '131.0.2903.86', publisher: 'Microsoft Corporation', installDate: null },
    ],
    lastBoot: '2026-12-16T10:00:00Z',
    cpu: 'Intel Core i7-12700',
    cores: 12,
    memoryBytes: 32 * 1024 ** 3,
    diskBytes: 512 * 1024 ** 3,
    mac: 'AA:BB:CC:DD:EE:FF',
    memoryModules: [
      { slot: 'DIMM_A1', capacityGb: 16, inUse: true },
      { slot: 'DIMM_A2', capacityGb: 16, inUse: true },
      { slot: 'Slot 3', capacityGb: null, inUse: false },
      { slot: 'Slot 4', capacityGb: null, inUse: false },
    ],
    shares: [
      { name: 'ADMIN$', path: 'C:\\Windows', description: 'Remote Admin', type: 0 },
      { name: 'Data', path: 'D:\\Data', description: 'Team files', type: 0 },
      { name: 'HP-LaserJet', path: null, description: 'Printer queue', type: 1 },
    ],
    printers: [
      { name: 'Front Desk', kind: 'local', port: 'USB001', driver: 'HP LaserJet Pro', shared: true, shareName: 'FrontDesk', default: true, status: 3 },
      { name: 'Office MFP', kind: 'network', port: '\\\\print01\\Office', driver: 'Ricoh IM C300', shared: false, shareName: null, default: false, status: 3 },
    ],
    ipConfigurations: [
      { ip: '192.168.50.10', subnet: '255.255.255.0', gateway: '192.168.50.1', mac: 'AA:BB:CC:DD:EE:FF', interface: 'Ethernet' },
      { ip: '10.20.0.10', subnet: '255.255.255.0', gateway: null, mac: 'AA:BB:CC:DD:EE:01', interface: 'Wi-Fi' },
    ],
  };
}

function directWmiData() {
  return {
    hostname: 'WIN-DIRECT-FALLBACK',
    manufacturer: 'HP Inc.',
    model: 'EliteBook 840',
    serial: 'DIRECT-5678',
    os: 'Microsoft Windows 10 Pro',
    osVersion: '10.0.19045',
    loggedOnUser: 'CORP\\direct-user',
    pendingRestart: {
      pending: true,
      level: 'optional',
      reasons: ['File changes are waiting for a restart'],
      requiredReasons: [],
      optionalReasons: ['File changes are waiting for a restart'],
      collectedAt: '2026-12-19T10:05:00.000Z',
    },
    installedApps: [{ name: 'Notepad++', version: '8.7.1', publisher: 'Don Ho', installDate: null }],
    lastBoot: '2026-12-15T09:00:00Z',
    cpu: 'Intel Core i5',
    cores: 4,
    memoryBytes: 8 * 1024 ** 3,
    diskBytes: 256 * 1024 ** 3,
    mac: '11:22:33:44:55:66',
    memoryModules: [
      { slot: 'DIMM_A1', capacityGb: 8, inUse: true },
      { slot: 'Slot 2', capacityGb: null, inUse: false },
    ],
    shares: [{ name: 'IPC$', path: null, description: 'Remote IPC', type: 3 }],
    printers: [
      { name: 'Reception', kind: 'local', port: 'USB002', driver: 'Canon Generic', shared: false, shareName: null, default: true, status: 7 },
    ],
    ipConfigurations: [
      { ip: '192.168.50.20', subnet: '255.255.255.0', gateway: '192.168.50.1', mac: '11:22:33:44:55:66', interface: 'Ethernet' },
      { ip: '172.16.5.20', subnet: '255.255.0.0', gateway: null, mac: '11:22:33:44:55:67', interface: 'VPN adapter' },
    ],
  };
}

function decodeEncodedCommand(command) {
  const match = /-EncodedCommand\s+([A-Za-z0-9+/=]+)/.exec(String(command ?? ''));
  if (!match) return null;
  return Buffer.from(match[1], 'base64').toString('utf16le');
}

function scriptField(script, name) {
  const match = new RegExp('\\$' + name + " = '((?:[^']|'')*)'").exec(script);
  return match ? match[1].replace(/''/g, "'") : null;
}

function targetFromArgs(args) {
  const first = String(args[0] ?? '');
  const at = first.lastIndexOf('@');
  return at >= 0 ? first.slice(at + 1) : null;
}

async function runBootstrap(script, target) {
  const token = scriptField(script, 'Token');
  const base = scriptField(script, 'BaseUrl');
  const serviceName = scriptField(script, 'ServiceName');
  const workDir = scriptField(script, 'WorkDir');
  appendEvent({ type: 'bootstrap', target, token, base, serviceName, workDir });
  if (scenario() === 'timeout') return;

  const scannerRes = await fetch(`${base}/api/windows-scanner/${token}/scanner.ps1`);
  const scannerText = await scannerRes.text();
  const serviceRes = await fetch(`${base}/api/windows-scanner/${token}/service.cs`);
  const serviceText = await serviceRes.text();
  appendEvent({
    type: 'download',
    token,
    scannerStatus: scannerRes.status,
    serviceStatus: serviceRes.status,
    scannerHasToken: scannerText.includes(token),
    serviceHasClass: serviceText.includes('SightlineTempScannerService'),
  });

  const resultRes = await fetch(`${base}/api/windows-scanner/${token}/result`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ok: true, data: scannerData() }),
  });
  appendEvent({ type: 'callback', token, status: resultRes.status });
}

async function runCommandBootstrap(script, target) {
  const token = scriptField(script, 'Token');
  const base = scriptField(script, 'BaseUrl');
  const workDir = scriptField(script, 'WorkDir');
  appendEvent({ type: 'command-bootstrap', target, token, base, workDir });
  if (scenario() === 'timeout') return;

  const agentRes = await fetch(`${base}/api/windows-command/${token}/agent.ps1`);
  const agentText = await agentRes.text();
  const shell = scriptField(agentText, 'Shell');
  const commandBase64 = scriptField(agentText, 'CommandBase64') ?? '';
  const command = commandBase64 ? Buffer.from(commandBase64, 'base64').toString('utf8') : null;
  appendEvent({
    type: 'command-download',
    token,
    agentStatus: agentRes.status,
    agentHasToken: agentText.includes(token),
    shell,
    command,
  });

  const resultUrl = `${base}/api/windows-command/${token}/result`;
  if (scenario() === 'command-fail') {
    const failRes = await fetch(resultUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ok: false, shell, error: 'mock command agent failure' }),
    });
    appendEvent({ type: 'command-callback', token, status: failRes.status, ok: false });
    return;
  }
  const body = scenario() === 'command-timeout'
    ? { ok: true, shell, exitCode: null, stdout: 'partial-output', stderr: '', timedOut: true, durationMs: 42 }
    : {
      ok: true,
      shell,
      exitCode: scenario() === 'command-exit' ? 3 : 0,
      stdout: `mock-${shell}-output:${command}`,
      stderr: 'mock-stderr',
      timedOut: false,
      durationMs: 12,
    };
  const resultRes = await fetch(resultUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  appendEvent({ type: 'command-callback', token, status: resultRes.status, ok: true });
}

function recordCommandCleanup(script, target) {
  const workDir = /Remove-Item -LiteralPath '([^']+)'/.exec(script)?.[1] ?? null;
  appendEvent({ type: 'command-cleanup', target, workDir, hasRemove: script.includes('Remove-Item') });
}

function recordCleanup(script, target) {
  const serviceName = /& sc\.exe stop '([^']+)'/.exec(script)?.[1] ?? null;
  const workDir = /Remove-Item -LiteralPath '([^']+)'/.exec(script)?.[1] ?? null;
  appendEvent({
    type: 'cleanup',
    target,
    serviceName,
    workDir,
    hasStop: script.includes('& sc.exe stop'),
    hasDelete: script.includes('& sc.exe delete'),
    hasRemove: script.includes('Remove-Item'),
  });
}

function isDirectQuery(script) {
  return !!script && script.includes('Win32_OperatingSystem') && !script.includes('$Token') && !script.includes("& sc.exe stop '");
}

async function runRemoteScript(script, target) {
  if (!script) return;
  if (script.includes('/api/windows-command/') && script.includes('$AgentUrl')) {
    await runCommandBootstrap(script, target);
    return;
  }
  if (script.includes('$Token') && script.includes('New-Service -Name $ServiceName')) {
    await runBootstrap(script, target);
    return;
  }
  if (script.includes("& sc.exe stop '")) {
    recordCleanup(script, target);
  } else if (script.includes('Remove-Item -LiteralPath') && script.includes('Sightline\\Command')) {
    recordCommandCleanup(script, target);
  }
}

const originalExecFileSync = cp.execFileSync;
cp.execFileSync = function patchedExecFileSync(file, args, options) {
  const name = Array.isArray(args) ? String(args[0] ?? '') : '';
  if (file === 'which' || file === 'where') {
    if (name === 'impacket-wmiexec' || name === 'impacket-wmiexec.py' || name === 'wmiexec.py') {
      return Buffer.from(process.platform === 'win32' ? 'C:\\fake\\impacket-wmiexec.cmd\r\n' : '/fake/impacket-wmiexec\n');
    }
    if (name === 'powershell.exe' || name === 'pwsh.exe' || name === 'pwsh') {
      return Buffer.from(process.platform === 'win32' ? 'C:\\fake\\powershell.exe\r\n' : '/fake/powershell\n');
    }
  }
  return originalExecFileSync.call(cp, file, args, options);
};

const originalExecFile = cp.execFile;
cp.execFile = function patchedExecFile(file, args, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const fileName = String(file ?? '');
  const argList = Array.isArray(args) ? args.map(String) : [];
  const isImpacket = /(?:^|[\\/])(?:impacket-wmiexec(?:\.py)?|wmiexec\.py)$/i.test(fileName);
  const isPowerShell = /(?:^|[\\/])(?:powershell|pwsh)(?:\.exe)?$/i.test(fileName);

  if (isImpacket) {
    const encodedArg = argList.find((arg) => arg.includes('-EncodedCommand')) ?? argList[argList.length - 1];
    const remoteScript = decodeEncodedCommand(encodedArg);
    if (isPowerAction(remoteScript)) {
      const flags = powerFlags(remoteScript);
      appendEvent({ type: 'power', target: targetFromArgs(argList), flags, scenario: scenario() });
      setImmediate(() => callback(null, JSON.stringify({ returnValue: scenario() === 'power-fail' ? 3 : 0, flags }), ''));
      return;
    }
    if (isDirectQuery(remoteScript)) {
      setImmediate(() => callback(null, JSON.stringify(directWmiData()), ''));
      return;
    }
    Promise.resolve(runRemoteScript(remoteScript, targetFromArgs(argList)))
      .then(() => callback(null, '', ''))
      .catch((err) => callback(err, '', String(err)));
    return;
  }

  if (isPowerShell) {
    const remoteCommand = options?.env?.SIGHTLINE_REMOTE_COMMAND;
    const commandText = argList.join(' ');
    if (isPowerAction(commandText)) {
      const flags = powerFlags(commandText);
      appendEvent({ type: 'power', target: '127.0.0.1', flags, scenario: scenario() });
      setImmediate(() => callback(null, JSON.stringify({ returnValue: scenario() === 'power-fail' ? 3 : 0, flags }), ''));
      return;
    }
    if (commandText.includes('Win32_Process') && remoteCommand) {
      const remoteScript = decodeEncodedCommand(remoteCommand);
      Promise.resolve(runRemoteScript(remoteScript, '127.0.0.1'))
        .then(() => callback(null, JSON.stringify({ returnValue: 0, processId: 4321 }), ''))
        .catch((err) => callback(err, '', String(err)));
      return;
    }
    setImmediate(() => callback(null, JSON.stringify(directWmiData()), ''));
    return;
  }

  return originalExecFile.call(cp, file, args, options, callback);
};

syncBuiltinESMExports();
