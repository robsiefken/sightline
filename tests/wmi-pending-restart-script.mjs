import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sourcePath = path.join(root, 'server', 'collectors', 'wmi.ts');
const source = fs.readFileSync(sourcePath, 'utf8');
const match = source.match(/function pendingRestartPowerShell\(\): string \{\s*return `([\s\S]*?)`;\s*\}/);
if (!match) {
  console.error('Could not find pendingRestartPowerShell in server/collectors/wmi.ts.');
  process.exit(1);
}
const body = match[1];
if (body.includes('${')) {
  console.error('pendingRestartPowerShell uses interpolation. Update the test helper to render it.');
  process.exit(1);
}
const script = new Function('return `' + body + '`;')();
process.stdout.write(script);
