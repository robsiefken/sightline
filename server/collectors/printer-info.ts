import type {
  PrinterAlert,
  PrinterAlertSeverity,
  PrinterHealth,
  PrinterState,
  PrinterSupply,
  PrinterSupplyClass,
  PrinterSupplyStatus,
  PrinterTray,
  PrinterTrayStatus,
  Severity,
} from '../../shared/types';

export interface PrinterFindingInput {
  title: string;
  description: string;
  severity: Severity;
  category: string;
  remediation: string;
}

export interface PrinterWalkVarbind {
  oid: string;
  value: unknown;
}

export interface PrinterWalks {
  supplies?: PrinterWalkVarbind[];
  colorants?: PrinterWalkVarbind[];
  alerts?: PrinterWalkVarbind[];
  inputs?: PrinterWalkVarbind[];
  pageCount?: PrinterWalkVarbind[];
  console?: PrinterWalkVarbind[];
  hrPrinter?: PrinterWalkVarbind[];
  hrDeviceStatus?: PrinterWalkVarbind[];
}

export const PRINTER_WALK_OIDS = {
  supplies: '1.3.6.1.2.1.43.11.1.1',
  colorants: '1.3.6.1.2.1.43.12.1.1',
  alerts: '1.3.6.1.2.1.43.18.1.1',
  inputs: '1.3.6.1.2.1.43.8.2.1',
  pageCount: '1.3.6.1.2.1.43.10.2.1.4',
  console: '1.3.6.1.2.1.43.16.5.1.2',
  hrPrinter: '1.3.6.1.2.1.25.3.5.1',
  hrDeviceStatus: '1.3.6.1.2.1.25.3.2.1.5',
} as const;

const SUPPLY_TYPES: Record<number, string> = {
  1: 'Other supply',
  2: 'Unknown supply',
  3: 'Toner',
  4: 'Waste toner',
  5: 'Ink',
  6: 'Ink cartridge',
  7: 'Ink ribbon',
  8: 'Waste ink',
  9: 'Photoconductor drum',
  10: 'Developer',
  11: 'Fuser oil',
  12: 'Solid wax',
  13: 'Ribbon wax',
  14: 'Waste wax',
  15: 'Fuser',
  16: 'Corona wire',
  17: 'Fuser oil wick',
  18: 'Cleaner unit',
  19: 'Fuser cleaning pad',
  20: 'Transfer unit',
  21: 'Toner cartridge',
  22: 'Fuser oiler',
  23: 'Water',
  24: 'Waste water',
  25: 'Glue water additive',
  26: 'Waste paper',
  27: 'Binding supply',
  28: 'Banding supply',
  29: 'Stitching wire',
  30: 'Shrink wrap',
  31: 'Paper wrap',
  32: 'Staples',
  33: 'Inserts',
  34: 'Covers',
  35: 'Matte toner',
  36: 'Matte ink',
};

const SUPPLY_UNITS: Record<number, string> = {
  1: 'other',
  2: 'unknown',
  3: '0.0001 in',
  4: 'micrometers',
  7: 'impressions',
  8: 'sheets',
  11: 'hours',
  12: '0.001 oz',
  13: '0.1 g',
  14: '0.01 fl oz',
  15: '0.1 ml',
  16: 'feet',
  17: 'meters',
  18: 'items',
  19: 'percent',
};

const ALERT_LABELS: Record<number, string> = {
  1: 'Other printer alert',
  2: 'Unknown printer alert',
  3: 'Cover open',
  5: 'Interlock open',
  8: 'Paper jam',
  9: 'Part or tray missing',
  10: 'Part life almost over',
  11: 'Part life over — replace part',
  12: 'Supply almost empty',
  13: 'Supply empty',
  14: 'Waste container almost full',
  15: 'Waste container full — replace container',
  16: 'Part near limit',
  17: 'Part at limit',
  18: 'Part opened',
  21: 'Part turned off',
  22: 'Part offline',
  29: 'Recoverable failure',
  30: 'Unrecoverable failure',
  31: 'Recoverable storage error',
  32: 'Unrecoverable storage error',
  33: 'Motor failure',
  34: 'Memory exhausted',
  35: 'Under temperature',
  36: 'Over temperature',
  37: 'Timing failure',
  38: 'Thermistor failure',
  501: 'Door open',
  801: 'Input tray missing',
  807: 'Paper low',
  808: 'Out of paper',
  809: 'Paper change requested',
  810: 'Manual paper feed requested',
  811: 'Input tray position failure',
  812: 'Input tray elevation failure',
  813: 'Cannot feed selected paper size',
  901: 'Output tray missing',
  902: 'Output tray almost full',
  903: 'Output tray full',
  904: 'Mailbox selection failure',
  1001: 'Fuser under temperature',
  1002: 'Fuser over temperature',
  1003: 'Fuser timing failure',
  1004: 'Fuser thermistor failure',
  1005: 'Adjusting print quality',
  1101: 'Toner empty',
  1102: 'Ink empty',
  1103: 'Print ribbon empty',
  1104: 'Toner almost empty — replace soon',
  1105: 'Ink almost empty',
  1106: 'Print ribbon almost empty',
  1107: 'Waste toner container almost full',
  1108: 'Waste ink container almost full',
  1109: 'Waste toner container full — replace container',
  1110: 'Waste ink container full — replace container',
  1111: 'Photoconductor life almost over',
  1112: 'Photoconductor life over — replace drum',
  1113: 'Developer almost empty',
  1114: 'Developer empty',
  1115: 'Toner cartridge missing',
  1301: 'Paper path tray missing',
  1302: 'Paper path tray almost full',
  1303: 'Paper path tray full',
  1304: 'Selected paper cannot duplex',
  1501: 'Interpreter memory increased',
  1502: 'Interpreter memory decreased',
  1503: 'Interpreter cartridge added',
  1504: 'Interpreter cartridge removed',
  1505: 'Interpreter resource added',
  1506: 'Interpreter resource removed',
  1507: 'Interpreter resource unavailable',
  1509: 'Complex page encountered',
};

const BENIGN_ALERT_CODES = new Set([
  4, 6, 7, 19, 20, 23, 24, 25, 27, 28, 502, 503, 504, 505, 506, 507,
  802, 803, 804, 805, 806, 1501, 1502, 1503, 1504, 1505, 1506, 1801,
]);

const FINISHER_ALERT_DEVICES: Record<number, string> = {
  302: 'Stapler',
  303: 'Stitcher',
  304: 'Folder',
  305: 'Binder',
  306: 'Trimmer',
  307: 'Die cutter',
  308: 'Puncher',
  309: 'Perforater',
  310: 'Slitter',
  311: 'Separation cutter',
  312: 'Imprinter',
  313: 'Wrapper',
  314: 'Bander',
  315: 'Envelope maker',
  316: 'Stacker',
  317: 'Sheet rotator',
  318: 'Inserter',
};

const FINISHER_ALERT_SUFFIXES: Record<number, string> = {
  3: 'cover open',
  5: 'interlock open',
  8: 'jam',
  9: 'missing',
  10: 'life almost over',
  11: 'life over — replace part',
  12: 'almost empty',
  13: 'empty',
  14: 'almost full',
  15: 'full',
  16: 'near limit',
  17: 'at limit',
  18: 'opened',
  21: 'turned off',
  22: 'offline',
  29: 'recoverable failure',
  30: 'unrecoverable failure',
  31: 'recoverable storage error',
  32: 'unrecoverable storage error',
  33: 'motor failure',
  34: 'memory exhausted',
  35: 'under temperature',
  36: 'over temperature',
  37: 'timing failure',
  38: 'thermistor failure',
};

const BENIGN_FINISHER_SUFFIXES = new Set([4, 6, 7, 19, 20, 23, 24, 25, 27, 28]);

const ERROR_STATE_BITS: { bit: number; label: string; severe: boolean }[] = [
  { bit: 0, label: 'Low paper', severe: false },
  { bit: 1, label: 'Out of paper', severe: true },
  { bit: 2, label: 'Low toner', severe: false },
  { bit: 3, label: 'No toner', severe: true },
  { bit: 4, label: 'Door open', severe: true },
  { bit: 5, label: 'Paper jam', severe: true },
  { bit: 6, label: 'Offline', severe: true },
  { bit: 7, label: 'Service requested', severe: true },
  { bit: 8, label: 'Input tray missing', severe: true },
  { bit: 9, label: 'Output tray missing', severe: false },
  { bit: 10, label: 'Supply missing', severe: true },
  { bit: 11, label: 'Output tray almost full', severe: false },
  { bit: 12, label: 'Output tray full', severe: true },
  { bit: 13, label: 'Input tray empty', severe: true },
  { bit: 14, label: 'Preventive maintenance due', severe: false },
];

const DEVICE_STATUS: Record<number, string> = {
  1: 'unknown',
  2: 'running',
  3: 'warning',
  4: 'testing',
  5: 'down',
};

function toNumber(value: unknown): number | null {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'bigint') return Number(value);
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function rawString(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (Buffer.isBuffer(value)) return value.toString('utf8');
  if (value instanceof Uint8Array) return Buffer.from(value).toString('utf8');
  return String(value);
}

function cleanText(value: unknown, max = 200): string {
  return rawString(value)
    .replace(/\0/g, '')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

function clampPercent(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function compareSuffix(a: string, b: string): number {
  return a.localeCompare(b, undefined, { numeric: true });
}

function tableRows(walk: PrinterWalkVarbind[] | undefined, baseOid: string): Map<string, Record<number, unknown>> {
  const rows = new Map<string, Record<number, unknown>>();
  if (!walk?.length) return rows;
  const prefix = `${baseOid}.`;
  for (const vb of walk) {
    if (!vb.oid.startsWith(prefix)) continue;
    const rest = vb.oid.slice(prefix.length);
    const firstDot = rest.indexOf('.');
    if (firstDot <= 0) continue;
    const column = Number(rest.slice(0, firstDot));
    const suffix = rest.slice(firstDot + 1);
    if (!Number.isInteger(column) || !suffix) continue;
    const row = rows.get(suffix) ?? {};
    row[column] = vb.value;
    rows.set(suffix, row);
  }
  return rows;
}

function columnValues(walk: PrinterWalkVarbind[] | undefined, baseOid: string): Map<string, unknown> {
  const values = new Map<string, unknown>();
  if (!walk?.length) return values;
  const prefix = `${baseOid}.`;
  for (const vb of walk) {
    if (!vb.oid.startsWith(prefix)) continue;
    const suffix = vb.oid.slice(prefix.length);
    if (suffix) values.set(suffix, vb.value);
  }
  return values;
}

export function decodePrinterAlertCode(code: number | null): string | null {
  if (code === null) return null;
  if (ALERT_LABELS[code]) return ALERT_LABELS[code];
  if (code >= 30000) {
    const deviceCode = Math.floor(code / 100);
    const suffix = code % 100;
    const device = FINISHER_ALERT_DEVICES[deviceCode];
    const suffixLabel = FINISHER_ALERT_SUFFIXES[suffix];
    if (device && suffixLabel) return `${device} ${suffixLabel}`;
  }
  return null;
}

export function isBenignPrinterAlert(code: number | null): boolean {
  if (code === null) return false;
  if (BENIGN_ALERT_CODES.has(code)) return true;
  if (code >= 30000) return BENIGN_FINISHER_SUFFIXES.has(code % 100);
  return false;
}

export function decodeDetectedErrorState(raw: unknown): string[] {
  let bytes: number[] = [];
  if (Buffer.isBuffer(raw)) bytes = Array.from(raw);
  else if (raw instanceof Uint8Array) bytes = Array.from(raw);
  else if (Array.isArray(raw)) bytes = raw.map((value) => Number(value) & 0xff);
  else if (typeof raw === 'string' && raw.trim()) {
    const text = raw.trim();
    const hex = text.replace(/^0x/i, '').replace(/\s+/g, '');
    if (/^[0-9a-f]+$/i.test(hex) && (hex.length % 2 === 0) && (text.length === hex.length || /^0x/i.test(text))) {
      for (let i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
    } else {
      bytes = Array.from(Buffer.from(text, 'latin1'));
    }
  }
  const labels: string[] = [];
  for (const condition of ERROR_STATE_BITS) {
    const byte = bytes[Math.floor(condition.bit / 8)] ?? 0;
    const mask = 1 << (7 - (condition.bit % 8));
    if ((byte & mask) !== 0) labels.push(condition.label);
  }
  return labels;
}

function supplyPercent(level: number | null, maxCapacity: number | null, unitCode: number | null): number | null {
  if (level === null || level < 0) return null;
  if (maxCapacity !== null && maxCapacity > 0) return clampPercent((level / maxCapacity) * 100);
  if (unitCode === 19) return clampPercent(level);
  return null;
}

function supplyStatus(supplyClass: PrinterSupplyClass, level: number | null, percent: number | null): PrinterSupplyStatus {
  if (supplyClass === 'receptacle') {
    if (percent !== null) return percent >= 90 ? 'full' : 'ok';
    if (level === 0) return 'ok';
    return 'unknown';
  }
  if (level === 0 || percent === 0) return 'empty';
  if (percent !== null) return percent <= 15 ? 'low' : 'ok';
  return 'unknown';
}

function titleColor(value: string): string {
  return value
    .split(/\s+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(' ')
    .slice(0, 40);
}

function trayStatusInfo(level: number | null, percent: number | null, rawStatus: number | null): { status: PrinterTrayStatus; label: string } {
  if (level === 0 || percent === 0) return { status: 'empty', label: 'Empty' };
  if (percent !== null && percent <= 15) return { status: 'low', label: 'Low paper' };
  if (rawStatus !== null) {
    const availability = rawStatus & 7;
    const nonCritical = (rawStatus & 8) !== 0;
    const critical = (rawStatus & 16) !== 0;
    const offline = (rawStatus & 32) !== 0;
    if (critical || availability === 3) return { status: 'check', label: 'Error' };
    if (offline) return { status: 'check', label: 'Offline' };
    if (nonCritical) return { status: 'low', label: 'Check paper' };
    if (availability === 1) return { status: 'check', label: 'Not available' };
    if (availability === 5) return { status: 'unknown', label: 'Unknown' };
  }
  if (percent !== null || level === -3 || (level !== null && level > 0)) return { status: 'ok', label: 'Ready' };
  return { status: 'unknown', label: 'Unknown' };
}

function cleanList(values: (string | null | undefined)[], max: number): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    const text = cleanText(value, 260);
    if (!text || seen.has(text)) continue;
    seen.add(text);
    result.push(text);
    if (result.length >= max) break;
  }
  return result;
}

export function buildPrinterHealth(walks: PrinterWalks, sysUpTimeTicks: number | null = null): PrinterHealth | null {
  const colorantRows = tableRows(walks.colorants, PRINTER_WALK_OIDS.colorants);
  const colorants = new Map<string, string>();
  for (const [suffix, cols] of colorantRows) {
    const markerIndex = toNumber(cols[2]);
    const colorantIndex = toNumber(cols[1]) ?? toNumber(suffix.split('.').pop());
    const value = cleanText(cols[4], 40);
    if (!value) continue;
    const color = titleColor(value);
    if (colorantIndex !== null) {
      colorants.set(String(colorantIndex), color);
      if (markerIndex !== null) colorants.set(`${markerIndex}:${colorantIndex}`, color);
    }
  }

  const supplies: PrinterSupply[] = [];
  for (const [suffix, cols] of [...tableRows(walks.supplies, PRINTER_WALK_OIDS.supplies)].sort(([a], [b]) => compareSuffix(a, b))) {
    const markerIndex = toNumber(cols[2]);
    const colorantIndex = toNumber(cols[3]);
    const classCode = toNumber(cols[4]);
    const typeCode = toNumber(cols[5]);
    const description = cleanText(cols[6], 160);
    const unitCode = toNumber(cols[7]);
    const maxCapacity = toNumber(cols[8]);
    const level = toNumber(cols[9]);
    const typeName = typeCode !== null ? (SUPPLY_TYPES[typeCode] ?? null) : null;
    const color = (markerIndex !== null && colorantIndex !== null ? colorants.get(`${markerIndex}:${colorantIndex}`) : null)
      ?? (colorantIndex !== null ? colorants.get(String(colorantIndex)) : null)
      ?? null;
    let supplyClass: PrinterSupplyClass = classCode === 3 ? 'consumed' : classCode === 4 ? 'receptacle' : 'other';
    if (supplyClass === 'other' && /waste/i.test(`${typeName ?? ''} ${description}`)) supplyClass = 'receptacle';
    const percent = supplyPercent(level, maxCapacity, unitCode);
    const status = supplyStatus(supplyClass, level, percent);
    let name = description;
    if (!name) {
      const base = typeName ?? 'Supply';
      name = color && !new RegExp(color, 'i').test(base) ? `${color} ${base}` : base;
    }
    supplies.push({
      index: suffix,
      name: name.slice(0, 160),
      type: typeName,
      color,
      supplyClass,
      level,
      maxCapacity,
      percent,
      unit: unitCode !== null ? (SUPPLY_UNITS[unitCode] ?? null) : null,
      status,
    });
    if (supplies.length >= 48) break;
  }

  const alerts: PrinterAlert[] = [];
  for (const [suffix, cols] of [...tableRows(walks.alerts, PRINTER_WALK_OIDS.alerts)].sort(([a], [b]) => compareSuffix(a, b))) {
    const severityCode = toNumber(cols[2]);
    const code = toNumber(cols[7]);
    const description = cleanText(cols[8], 260) || null;
    if (isBenignPrinterAlert(code)) continue;
    const decoded = decodePrinterAlertCode(code);
    if ((code === 1 || code === 2 || code === null) && !description) continue;
    const label = decoded ?? description ?? (code !== null ? `Printer alert ${code}` : 'Printer alert');
    const severity: PrinterAlertSeverity = severityCode === 3 ? 'critical' : 'warning';
    const alertTime = toNumber(cols[9]);
    const ageSeconds = alertTime !== null && sysUpTimeTicks !== null && alertTime >= 0
      ? Math.max(0, Math.round((sysUpTimeTicks - alertTime) / 100))
      : null;
    alerts.push({
      index: suffix,
      severity,
      code,
      label,
      description: description && description.toLowerCase() !== label.toLowerCase() ? description : null,
      ageSeconds,
    });
    if (alerts.length >= 64) break;
  }
  alerts.sort((a, b) => (a.severity === b.severity ? compareSuffix(a.index, b.index) : a.severity === 'critical' ? -1 : 1));

  const trays: PrinterTray[] = [];
  for (const [suffix, cols] of [...tableRows(walks.inputs, PRINTER_WALK_OIDS.inputs)].sort(([a], [b]) => compareSuffix(a, b))) {
    const media = cleanText(cols[12], 80) || null;
    const inputName = cleanText(cols[13], 120);
    const description = cleanText(cols[18], 120);
    const maxCapacity = toNumber(cols[9]);
    const level = toNumber(cols[10]);
    const rawStatus = toNumber(cols[11]);
    const percent = level !== null && level >= 0 && maxCapacity !== null && maxCapacity > 0
      ? clampPercent((level / maxCapacity) * 100)
      : null;
    const statusInfo = trayStatusInfo(level, percent, rawStatus);
    const fallbackName = `Tray ${suffix.split('.').pop() ?? suffix}`;
    trays.push({
      index: suffix,
      name: (inputName || description || media || fallbackName).slice(0, 120),
      media: media ? media.slice(0, 80) : null,
      level,
      maxCapacity,
      percent,
      status: statusInfo.status,
      statusLabel: statusInfo.label,
    });
    if (trays.length >= 24) break;
  }

  const pageValues = columnValues(walks.pageCount, PRINTER_WALK_OIDS.pageCount);
  let pageCount: number | null = null;
  for (const suffix of [...pageValues.keys()].sort(compareSuffix)) {
    const value = toNumber(pageValues.get(suffix));
    if (value !== null && value >= 0) { pageCount = value; break; }
  }

  const consoleValues = columnValues(walks.console, PRINTER_WALK_OIDS.console);
  const panelMessage = cleanList(
    [...consoleValues.keys()].sort(compareSuffix).map((suffix) => cleanText(consoleValues.get(suffix), 160)),
    5,
  );

  const hrPrinterRows = [...tableRows(walks.hrPrinter, PRINTER_WALK_OIDS.hrPrinter)].sort(([a], [b]) => compareSuffix(a, b));
  let printerStatusCode: number | null = null;
  const errorStates: string[] = [];
  for (const [, cols] of hrPrinterRows) {
    if (printerStatusCode === null) printerStatusCode = toNumber(cols[1]);
    if (!errorStates.length) errorStates.push(...decodeDetectedErrorState(cols[2]));
  }

  const hrDeviceValues = columnValues(walks.hrDeviceStatus, PRINTER_WALK_OIDS.hrDeviceStatus);
  let deviceStatus: string | null = null;
  for (const suffix of [...hrDeviceValues.keys()].sort(compareSuffix)) {
    const value = toNumber(hrDeviceValues.get(suffix));
    if (value !== null) { deviceStatus = DEVICE_STATUS[value] ?? null; break; }
  }

  const hasData = supplies.length > 0 || alerts.length > 0 || trays.length > 0 || pageCount !== null
    || panelMessage.length > 0 || errorStates.length > 0 || printerStatusCode !== null || deviceStatus !== null;
  if (!hasData) return null;

  let state: PrinterState = printerStatusCode === 3
    ? 'ready'
    : printerStatusCode === 4
      ? 'printing'
      : printerStatusCode === 5
        ? 'warming-up'
        : 'unknown';
  const severeConditions = new Set(ERROR_STATE_BITS.filter((item) => item.severe).map((item) => item.label));
  const hasSevereCondition = errorStates.some((label) => severeConditions.has(label));
  if (deviceStatus === 'down' || errorStates.includes('Offline')) state = 'offline';
  else if (alerts.some((alert) => alert.severity === 'critical') || hasSevereCondition) state = 'error';
  else if (deviceStatus === 'testing') state = 'busy';

  return {
    state,
    deviceStatus,
    pageCount,
    supplies,
    alerts,
    trays,
    errorStates,
    panelMessage,
    collectedAt: new Date().toISOString(),
  };
}

function finiteNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  return null;
}

export function normalizePrinterHealth(value: unknown): PrinterHealth | null {
  let raw = value;
  if (typeof raw === 'string') {
    try { raw = JSON.parse(raw); } catch { return null; }
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const input = raw as Record<string, unknown>;
  const states: PrinterState[] = ['ready', 'printing', 'warming-up', 'busy', 'error', 'offline', 'unknown'];
  const state = states.includes(input.state as PrinterState) ? input.state as PrinterState : 'unknown';
  const deviceStatus = typeof input.deviceStatus === 'string' && input.deviceStatus.trim() ? input.deviceStatus.trim().slice(0, 40) : null;
  const pageCountRaw = finiteNumber(input.pageCount);
  const pageCount = pageCountRaw !== null && pageCountRaw >= 0 ? Math.round(pageCountRaw) : null;

  const supplies: PrinterSupply[] = [];
  if (Array.isArray(input.supplies)) {
    for (const item of input.supplies.slice(0, 48)) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const s = item as Record<string, unknown>;
      const name = typeof s.name === 'string' ? s.name.trim().slice(0, 160) : '';
      if (!name) continue;
      const classes: PrinterSupplyClass[] = ['consumed', 'receptacle', 'other'];
      const statuses: PrinterSupplyStatus[] = ['ok', 'low', 'empty', 'full', 'unknown'];
      const supplyClass = classes.includes(s.supplyClass as PrinterSupplyClass) ? s.supplyClass as PrinterSupplyClass : 'other';
      const percentRaw = finiteNumber(s.percent);
      supplies.push({
        index: typeof s.index === 'string' ? s.index.slice(0, 40) : String(supplies.length + 1),
        name,
        type: typeof s.type === 'string' && s.type.trim() ? s.type.trim().slice(0, 80) : null,
        color: typeof s.color === 'string' && s.color.trim() ? s.color.trim().slice(0, 40) : null,
        supplyClass,
        level: finiteNumber(s.level),
        maxCapacity: finiteNumber(s.maxCapacity),
        percent: percentRaw !== null ? Math.max(0, Math.min(100, Math.round(percentRaw))) : null,
        unit: typeof s.unit === 'string' && s.unit.trim() ? s.unit.trim().slice(0, 40) : null,
        status: statuses.includes(s.status as PrinterSupplyStatus) ? s.status as PrinterSupplyStatus : 'unknown',
      });
    }
  }

  const alerts: PrinterAlert[] = [];
  if (Array.isArray(input.alerts)) {
    for (const item of input.alerts.slice(0, 64)) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const a = item as Record<string, unknown>;
      const label = typeof a.label === 'string' ? a.label.trim().slice(0, 260) : '';
      if (!label) continue;
      const age = finiteNumber(a.ageSeconds);
      alerts.push({
        index: typeof a.index === 'string' ? a.index.slice(0, 40) : String(alerts.length + 1),
        severity: a.severity === 'critical' ? 'critical' : 'warning',
        code: finiteNumber(a.code),
        label,
        description: typeof a.description === 'string' && a.description.trim() ? a.description.trim().slice(0, 260) : null,
        ageSeconds: age !== null && age >= 0 ? Math.round(age) : null,
      });
    }
  }

  const trays: PrinterTray[] = [];
  if (Array.isArray(input.trays)) {
    for (const item of input.trays.slice(0, 24)) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const t = item as Record<string, unknown>;
      const name = typeof t.name === 'string' ? t.name.trim().slice(0, 120) : '';
      if (!name) continue;
      const statuses: PrinterTrayStatus[] = ['ok', 'low', 'empty', 'check', 'unknown'];
      const percentRaw = finiteNumber(t.percent);
      trays.push({
        index: typeof t.index === 'string' ? t.index.slice(0, 40) : String(trays.length + 1),
        name,
        media: typeof t.media === 'string' && t.media.trim() ? t.media.trim().slice(0, 80) : null,
        level: finiteNumber(t.level),
        maxCapacity: finiteNumber(t.maxCapacity),
        percent: percentRaw !== null ? Math.max(0, Math.min(100, Math.round(percentRaw))) : null,
        status: statuses.includes(t.status as PrinterTrayStatus) ? t.status as PrinterTrayStatus : 'unknown',
        statusLabel: typeof t.statusLabel === 'string' && t.statusLabel.trim() ? t.statusLabel.trim().slice(0, 60) : 'Unknown',
      });
    }
  }

  const stringList = (value: unknown, max: number, limit: number): string[] => Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0).map((item) => item.trim().slice(0, limit)).slice(0, max)
    : [];
  const errorStates = stringList(input.errorStates, 15, 80);
  const panelMessage = stringList(input.panelMessage, 5, 160);
  const hasData = supplies.length > 0 || alerts.length > 0 || trays.length > 0 || pageCount !== null
    || panelMessage.length > 0 || errorStates.length > 0 || state !== 'unknown' || deviceStatus !== null;
  if (!hasData) return null;

  return {
    state,
    deviceStatus,
    pageCount,
    supplies,
    alerts,
    trays,
    errorStates,
    panelMessage,
    collectedAt: typeof input.collectedAt === 'string' && input.collectedAt.trim() ? input.collectedAt : new Date().toISOString(),
  };
}

export function formatPrinterHealthLog(host: string, health: PrinterHealth | null): string {
  if (!health) return `SNMP printer health for ${host} · no Printer MIB or HOST-RESOURCES-MIB printer data returned`;
  const low = health.supplies.filter((supply) => supply.status === 'low').length;
  const empty = health.supplies.filter((supply) => supply.status === 'empty').length;
  const full = health.supplies.filter((supply) => supply.status === 'full').length;
  const critical = health.alerts.filter((alert) => alert.severity === 'critical').length;
  const warning = health.alerts.length - critical;
  const trayEmpty = health.trays.filter((tray) => tray.status === 'empty').length;
  const parts = [
    `state ${health.state}`,
    `supplies ${health.supplies.length}${health.supplies.length ? ` (${low} low, ${empty} empty${full ? `, ${full} full` : ''})` : ''}`,
    `alerts ${health.alerts.length}${health.alerts.length ? ` (${critical} critical, ${warning} warning)` : ''}`,
    `trays ${health.trays.length}${health.trays.length ? ` (${trayEmpty} empty)` : ''}`,
    `pages ${health.pageCount ?? 'unknown'}`,
  ];
  if (health.errorStates.length) parts.push(`conditions ${health.errorStates.join(', ')}`);
  return `SNMP printer health for ${host} · ${parts.join(' · ')}`;
}

const PRINTER_JAM_PATTERN = /paper\s*jam|jam(?:med)?\s*paper/i;
const PRINTER_OUT_OF_PAPER_PATTERN = /out of paper|no paper|input tray empty|paper tray empty|tray .*\bempty\b|load paper|add paper/i;
const PRINTER_TONER_PATTERN = /toner|ink/i;
const PRINTER_PART_REPLACEMENT_PATTERN = /replace(?:ment)?\s+(?:part|parts|container|drum|fuser|developer|photoconductor|transfer|cleaner|maintenance|kit|roller|belt|stapler|staple)|replace\s+(?:the\s+)?(?:fuser|drum|developer|photoconductor|transfer|cleaner|maintenance|kit|roller|belt|stapler|staple|waste)|part life (?:almost )?over|part (?:near|at) limit|parts? (?:need|needs|require)|maintenance (?:due|kit|needed)|preventive maintenance|service requested|photoconductor life|(?:fuser|drum|developer|photoconductor|maintenance kit|roller|belt).*(?:life|limit|end of life|replace)|waste (?:toner |ink )?container (?:is )?(?:almost )?full|developer (?:almost )?empty/i;

function uniquePrinterText(values: (string | null | undefined)[], limit = 6): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    const text = value?.replace(/\s+/g, ' ').trim();
    if (!text) continue;
    const key = text.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(text.slice(0, 200));
    if (result.length >= limit) break;
  }
  return result;
}

function formatPrinterAlertText(alert: PrinterAlert): string {
  const label = alert.label.trim();
  const description = alert.description?.trim() ?? '';
  if (!description || description.toLowerCase() === label.toLowerCase()) return label;
  const lowerLabel = label.toLowerCase();
  const lowerDescription = description.toLowerCase();
  if (lowerDescription.includes(lowerLabel)) return description;
  if (lowerLabel.includes(lowerDescription)) return label;
  return `${label} — ${description}`;
}

function printerSentence(values: string[]): string {
  if (!values.length) return '';
  return `${values.map((value) => value.replace(/[.!?]+$/, '')).join('. ')}.`;
}

function isTonerSupply(supply: PrinterSupply): boolean {
  if (supply.supplyClass === 'receptacle') return false;
  const label = `${supply.type ?? ''} ${supply.name}`;
  if (/waste|drum|fuser|developer|photoconductor|cleaner|transfer/i.test(label)) return false;
  return PRINTER_TONER_PATTERN.test(label) || supply.supplyClass === 'consumed';
}

function formatPrinterSupply(supply: PrinterSupply): string {
  if (supply.percent !== null) return `${supply.name} (${supply.percent}%)`;
  if (supply.level !== null) return `${supply.name} (level ${supply.level})`;
  return supply.name;
}

function isReplacementPartSupply(supply: PrinterSupply): boolean {
  if (isTonerSupply(supply)) return false;
  const label = `${supply.type ?? ''} ${supply.name}`;
  if (supply.supplyClass === 'receptacle') return supply.status === 'full' && /waste|container/i.test(label);
  if (supply.status !== 'low' && supply.status !== 'empty') return false;
  return /waste|drum|fuser|developer|photoconductor|cleaner|transfer|maintenance|kit|roller|belt|stapler|staple|corona|oiler|pad|unit/i.test(label) || supply.supplyClass === 'consumed';
}

function formatPrinterPartSupply(supply: PrinterSupply): string {
  const detail = formatPrinterSupply(supply);
  if (supply.status === 'full') return `${detail} is full`;
  if (supply.status === 'empty') return `${detail} is empty`;
  return `${detail} is low`;
}

function tonerTextLevel(text: string): 'empty' | 'low' | null {
  const lower = text.toLowerCase();
  if (!PRINTER_TONER_PATTERN.test(lower)) return null;
  if (/(?:no toner|out of toner|toner empty|empty toner|toner cartridge missing|toner.*\bmissing\b|toner.*\bexhausted\b)/.test(lower)) return 'empty';
  if (/(?:toner|ink).*\bempty\b/.test(lower) && !/almost\s+empty/.test(lower)) return 'empty';
  if (/(?:toner|ink).*(?:\blow\b|almost\s+empty|replace soon|replace cartridge)/.test(lower)) return 'low';
  return null;
}

/** Turn SNMP printer health conditions into stable, deduplicated finding definitions. */
export function buildPrinterFindings(hostname: string, health: PrinterHealth | null | undefined): PrinterFindingInput[] {
  if (!health) return [];
  const name = hostname.trim() || 'This printer';
  const alertTexts = health.alerts.map(formatPrinterAlertText);
  const conditionTexts = uniquePrinterText([...alertTexts, ...health.errorStates], 20);
  const panelTexts = uniquePrinterText(health.panelMessage, 10);
  const findings: PrinterFindingInput[] = [];

  const jamDetails = uniquePrinterText([
    ...conditionTexts.filter((text) => PRINTER_JAM_PATTERN.test(text)),
    ...panelTexts.filter((text) => PRINTER_JAM_PATTERN.test(text)),
  ]);
  const hasJam = jamDetails.length > 0;

  const emptyTrays = uniquePrinterText(health.trays.filter((tray) => tray.status === 'empty').map((tray) => `${tray.name} is empty`), 6);
  const outOfPaperDetails = uniquePrinterText([
    ...emptyTrays,
    ...conditionTexts.filter((text) => PRINTER_OUT_OF_PAPER_PATTERN.test(text) && !PRINTER_JAM_PATTERN.test(text)),
    ...panelTexts.filter((text) => PRINTER_OUT_OF_PAPER_PATTERN.test(text) && !PRINTER_JAM_PATTERN.test(text)),
  ]);
  const hasOutOfPaper = outOfPaperDetails.length > 0;

  const tonerSupplies = health.supplies.filter(isTonerSupply);
  const lowTonerSupplies = tonerSupplies.filter((supply) => supply.status === 'low');
  const emptyTonerSupplies = tonerSupplies.filter((supply) => supply.status === 'empty');
  const tonerTexts = uniquePrinterText([...conditionTexts, ...panelTexts].filter((text) => PRINTER_TONER_PATTERN.test(text)), 12);
  const lowTonerDetails = lowTonerSupplies.length
    ? lowTonerSupplies.map(formatPrinterSupply)
    : tonerTexts.filter((text) => tonerTextLevel(text) === 'low');
  const emptyTonerDetails = emptyTonerSupplies.length
    ? emptyTonerSupplies.map(formatPrinterSupply)
    : tonerTexts.filter((text) => tonerTextLevel(text) === 'empty');
  const hasLowToner = lowTonerDetails.length > 0;
  const hasEmptyToner = emptyTonerDetails.length > 0;

  const partTexts = uniquePrinterText([...conditionTexts, ...panelTexts].filter((text) => PRINTER_PART_REPLACEMENT_PATTERN.test(text)), 10);
  const partSupplyDetails = health.supplies.filter(isReplacementPartSupply).map(formatPrinterPartSupply);
  const partDetails = uniquePrinterText([...partTexts, ...partSupplyDetails], 10);
  const hasPartReplacement = partDetails.length > 0;

  const hasReportedError = health.state === 'error' || health.state === 'offline' || health.alerts.some((alert) => alert.severity === 'critical') || health.errorStates.length > 0;
  const isCoveredCondition = (text: string): boolean => PRINTER_JAM_PATTERN.test(text) || PRINTER_OUT_OF_PAPER_PATTERN.test(text) || PRINTER_TONER_PATTERN.test(text) || PRINTER_PART_REPLACEMENT_PATTERN.test(text);
  const otherAlertDetails = uniquePrinterText(alertTexts.filter((text) => !isCoveredCondition(text)));
  const otherStateDetails = uniquePrinterText(health.errorStates.filter((text) => !isCoveredCondition(text)));
  const otherPanelDetails = hasReportedError
    ? uniquePrinterText(panelTexts.filter((text) => !isCoveredCondition(text) && !/^(ready|sleep|idle|warming up|processing|online)\b/i.test(text)))
    : [];
  const errorDetails = uniquePrinterText([...otherAlertDetails, ...otherStateDetails, ...otherPanelDetails], 8);
  const unexplainedError = (health.state === 'error' || health.state === 'offline') && !hasJam && !hasOutOfPaper && !hasLowToner && !hasEmptyToner && !hasPartReplacement;
  const hasPrinterError = errorDetails.length > 0 || unexplainedError;

  if (hasPrinterError) {
    const severe = health.state === 'error' || health.state === 'offline' || health.alerts.some((alert) => alert.severity === 'critical');
    const details = errorDetails.length ? errorDetails : [`Printer state is ${health.state}`];
    findings.push({
      title: 'Printer error',
      description: `${name} reports a printer error. ${printerSentence(details)}`,
      severity: severe ? 'high' : 'medium',
      category: 'Printer health',
      remediation: 'Check the printer panel message and error details. Clear the error or restart the printer, then run a new scan to confirm the printer is ready.',
    });
  }
  if (hasPartReplacement) {
    const criticalPartAlert = health.alerts.some((alert) => alert.severity === 'critical' && PRINTER_PART_REPLACEMENT_PATTERN.test(formatPrinterAlertText(alert)));
    const urgentPart = partDetails.some((text) => /life over|replace part|replace container|replace drum|replace (?:the )?(?:fuser|developer|photoconductor|transfer|cleaner|maintenance|kit|roller|belt|stapler|staple)|waste .*container full|part at limit|service requested|is full|is empty/i.test(text));
    findings.push({
      title: 'Printer part needs replacement',
      description: `${name} reports a printer part that needs replacement. ${printerSentence(partDetails)}`,
      severity: criticalPartAlert || urgentPart ? 'high' : 'medium',
      category: 'Printer health',
      remediation: 'Order or replace the listed printer part or maintenance kit. Check the printer service documentation, then run a new scan after the repair.',
    });
  }
  if (hasJam) {
    findings.push({
      title: 'Printer paper jam',
      description: `${name} reports a paper jam. ${printerSentence(jamDetails)}`,
      severity: 'high',
      category: 'Printer health',
      remediation: 'Open the printer covers and remove the jammed paper from the tray and paper path. Run a new scan after the printer is ready.',
    });
  }
  if (hasOutOfPaper) {
    findings.push({
      title: 'Printer out of paper',
      description: `${name} is out of paper. ${printerSentence(outOfPaperDetails)}`,
      severity: 'medium',
      category: 'Printer health',
      remediation: 'Load paper in the empty tray. Check the paper size and alignment, then run a new scan.',
    });
  }
  if (hasEmptyToner) {
    findings.push({
      title: 'Printer toner empty',
      description: `${name} has empty toner. ${printerSentence(emptyTonerDetails)}`,
      severity: 'high',
      category: 'Printer health',
      remediation: 'Replace the empty toner cartridge. Run a new scan to confirm the printer is ready.',
    });
  }
  if (hasLowToner) {
    findings.push({
      title: 'Printer toner low',
      description: `${name} has low toner. ${printerSentence(lowTonerDetails)}`,
      severity: 'medium',
      category: 'Printer health',
      remediation: 'Order or replace the low toner cartridge before it runs out.',
    });
  }
  return findings;
}
