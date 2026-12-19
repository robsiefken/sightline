import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const helperPath = path.join(root, 'tests', 'wmi-pending-restart-script.mjs');

test('rendered WMI pending restart script keeps registry backslashes', () => {
  const script = execFileSync(process.execPath, [helperPath], { encoding: 'utf8' });
  assert.match(script, /function Get-PendingRestart/);
  assert.equal(
    script.split(String.raw`'HKLM:\' + $Path`).length - 1,
    5,
    'HKLM registry paths lost their trailing backslash',
  );
  const registryPaths = [
    String.raw`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
    String.raw`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
    String.raw`SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName`,
    String.raw`SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`,
    String.raw`SYSTEM\CurrentControlSet\Services\Netlogon`,
    String.raw`SYSTEM\CurrentControlSet\Control\Session Manager`,
  ];
  for (const registryPath of registryPaths) {
    assert.ok(script.includes(`'${registryPath}'`), `Rendered script is missing registry path: ${registryPath}`);
  }
  for (const collapsed of ['HKLM:+ $Path', 'SOFTWAREMicrosoft', 'SYSTEMCurrentControlSet']) {
    assert.equal(script.includes(collapsed), false, `Rendered script lost backslashes: ${collapsed}`);
  }
});
