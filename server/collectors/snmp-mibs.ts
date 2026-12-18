export type SnmpMibField = 'model' | 'serial' | 'firmware';

export interface SnmpMibRead {
  field: SnmpMibField;
  oid: string;
}

export interface SnmpVendorMib {
  id: string;
  name: string;
  /** Enterprise OID prefixes from sysObjectID, such as 1.3.6.1.4.1.9. */
  enterpriseOids: string[];
  /** Fallback match when sysObjectID is generic or missing. */
  sysDescr?: RegExp;
  reads: SnmpMibRead[];
}

// Read-only identity objects. The first readable value for a field wins, so
// scalar and vendor-specific objects come before generic ENTITY-MIB fallbacks.
export const SNMP_VENDOR_MIBS: SnmpVendorMib[] = [
  {
    id: 'cisco',
    name: 'Cisco',
    enterpriseOids: ['1.3.6.1.4.1.9'],
    sysDescr: /\bcisco\b|cisco ios|nx-os/i,
    reads: [
      { field: 'serial', oid: '1.3.6.1.4.1.9.3.6.3.0' }, // OLD-CISCO-CHASSIS-MIB::chassisId
      { field: 'serial', oid: '1.3.6.1.4.1.9.5.1.2.19.0' }, // CISCO-STACK-MIB::chassisSerialNumberString
      { field: 'serial', oid: '1.3.6.1.2.1.47.1.1.1.1.11.1' }, // ENTITY-MIB::entPhysicalSerialNum.1
      { field: 'serial', oid: '1.3.6.1.2.1.47.1.1.1.1.11.67109120' }, // Catalyst 1200/1300 and CBS250/350
      { field: 'model', oid: '1.3.6.1.2.1.47.1.1.1.1.13.1' }, // ENTITY-MIB::entPhysicalModelName.1
      { field: 'model', oid: '1.3.6.1.2.1.47.1.1.1.1.13.67109120' },
      { field: 'firmware', oid: '1.3.6.1.2.1.47.1.1.1.1.10.1' }, // ENTITY-MIB::entPhysicalSoftwareRev.1
      { field: 'firmware', oid: '1.3.6.1.2.1.47.1.1.1.1.10.67109120' },
    ],
  },
  {
    id: 'hp',
    name: 'HP',
    enterpriseOids: ['1.3.6.1.4.1.11', '1.3.6.1.4.1.232'],
    sysDescr: /\bhp\b|hewlett[- ]packard|\bhpe\b|procurve|laserjet|officejet|deskjet|aruba/i,
    reads: [
      { field: 'serial', oid: '1.3.6.1.4.1.11.2.36.1.1.2.9.0' }, // HP-httpManageable-MIB::hpHttpMgSerialNumber
      { field: 'serial', oid: '1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0' }, // HP-LASERJET-COMMON-MIB::serial-number
      { field: 'serial', oid: '1.3.6.1.4.1.11.2.3.7.11.17.7.1.1.1.4.1' }, // HP-SYSTEM-MIB::hpProductSerialNumber
      { field: 'serial', oid: '1.3.6.1.2.1.47.1.1.1.1.11.1' }, // ENTITY-MIB
      { field: 'serial', oid: '1.3.6.1.2.1.43.5.1.1.17.1' }, // Printer-MIB::prtGeneralSerialNumber
      { field: 'model', oid: '1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.2.0' }, // HP-LASERJET-COMMON-MIB::model-name
      { field: 'model', oid: '1.3.6.1.4.1.11.2.14.11.1.2.4.1.4.1' }, // NETSWITCH-MIB::hpSwitchType
      { field: 'model', oid: '1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.1.0' }, // HP-LASERJET-COMMON-MIB::model-number
      { field: 'model', oid: '1.3.6.1.2.1.47.1.1.1.1.13.1' }, // ENTITY-MIB
      { field: 'model', oid: '1.3.6.1.2.1.25.3.2.1.3.1' }, // HOST-RESOURCES-MIB::hrDeviceDescr
      { field: 'firmware', oid: '1.3.6.1.4.1.11.2.14.11.5.1.1.3.0' }, // NETSWITCH-MIB::hpSwitchOsVersion
      { field: 'firmware', oid: '1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.6.0' }, // HP-LASERJET-COMMON-MIB::version
      { field: 'firmware', oid: '1.3.6.1.4.1.11.2.36.1.1.2.6.0' }, // HP-httpManageable-MIB::hpHttpMgVersion
      { field: 'firmware', oid: '1.3.6.1.4.1.11.2.3.7.11.17.7.1.1.1.3.1' }, // HP-SYSTEM-MIB::hpProductSWVersion
      { field: 'firmware', oid: '1.3.6.1.2.1.47.1.1.1.1.10.1' }, // ENTITY-MIB
    ],
  },
  {
    id: 'sophos',
    name: 'Sophos',
    enterpriseOids: ['1.3.6.1.4.1.2604', '1.3.6.1.4.1.2064'],
    sysDescr: /sophos|\bsfos\b|astaro/i,
    reads: [
      { field: 'model', oid: '1.3.6.1.4.1.2604.5.1.1.2.0' }, // SFOS-FIREWALL-MIB::sfosDeviceType
      { field: 'model', oid: '1.3.6.1.4.1.2064.1.1.2.0' }, // SFOS-FIREWALL-OLD-MIB
      { field: 'firmware', oid: '1.3.6.1.4.1.2604.5.1.1.3.0' }, // SFOS-FIREWALL-MIB::sfosDeviceFWVersion
      { field: 'firmware', oid: '1.3.6.1.4.1.2064.1.1.3.0' },
      { field: 'serial', oid: '1.3.6.1.4.1.2604.5.1.1.4.0' }, // SFOS-FIREWALL-MIB::sfosDeviceAppKey
      { field: 'serial', oid: '1.3.6.1.4.1.2064.1.1.4.0' },
    ],
  },
  {
    id: 'linksys',
    name: 'Linksys',
    enterpriseOids: ['1.3.6.1.4.1.3955'],
    sysDescr: /linksys|lapac\d|wrt\d|velop/i,
    reads: [
      { field: 'model', oid: '1.3.6.1.4.1.3955.1.1.0' }, // LINKSYS-MODEL-MIB::commonModelId
      { field: 'firmware', oid: '1.3.6.1.4.1.3955.1.3.0' }, // LINKSYS-MODEL-MIB::commonFirmwareVer
      { field: 'serial', oid: '1.3.6.1.4.1.3955.1000.203.1.1.7.0' }, // LINKSYS-WLAN-ACCESS-POINT-MIB::apSysConfSerialNumber
      { field: 'serial', oid: '1.3.6.1.2.1.47.1.1.1.1.11.1' }, // ENTITY-MIB
      { field: 'model', oid: '1.3.6.1.2.1.47.1.1.1.1.13.1' },
      { field: 'firmware', oid: '1.3.6.1.2.1.47.1.1.1.1.10.1' },
    ],
  },
  {
    id: 'ricoh',
    name: 'Ricoh',
    enterpriseOids: ['1.3.6.1.4.1.367'],
    sysDescr: /\bricoh\b|aficio|imagio|savin|lanier|gestetner|nashuatec/i,
    reads: [
      { field: 'model', oid: '1.3.6.1.4.1.367.3.2.1.1.1.1.0' }, // RicohPrivateMIB::ricohSysName
      { field: 'serial', oid: '1.3.6.1.4.1.367.3.2.1.2.1.4.0' }, // RicohPrivateMIB::ricohEngSerialNumber
      { field: 'firmware', oid: '1.3.6.1.4.1.367.3.2.1.1.1.2.0' }, // RicohPrivateMIB::ricohSysVers
      { field: 'model', oid: '1.3.6.1.2.1.25.3.2.1.3.1' }, // HOST-RESOURCES-MIB::hrDeviceDescr
      { field: 'serial', oid: '1.3.6.1.2.1.43.5.1.1.17.1' }, // Printer-MIB::prtGeneralSerialNumber
      { field: 'serial', oid: '1.3.6.1.2.1.47.1.1.1.1.11.1' }, // ENTITY-MIB
      { field: 'firmware', oid: '1.3.6.1.2.1.47.1.1.1.1.10.1' }, // ENTITY-MIB
    ],
  },
  {
    id: 'xerox',
    name: 'Xerox',
    enterpriseOids: ['1.3.6.1.4.1.253'],
    sysDescr: /\bxerox\b|versalink|altalink|workcentre|workcenter|phaser|docucentre|docuprint/i,
    reads: [
      { field: 'serial', oid: '1.3.6.1.4.1.253.8.53.3.2.1.3.1' }, // XEROX-HOST-RESOURCES-EXT-MIB::xcmHrDevInfoSerialNumber
      { field: 'model', oid: '1.3.6.1.2.1.25.3.2.1.3.1' }, // HOST-RESOURCES-MIB::hrDeviceDescr
      { field: 'serial', oid: '1.3.6.1.2.1.43.5.1.1.17.1' }, // Printer-MIB::prtGeneralSerialNumber
      { field: 'serial', oid: '1.3.6.1.2.1.47.1.1.1.1.11.1' }, // ENTITY-MIB
      { field: 'model', oid: '1.3.6.1.2.1.47.1.1.1.1.13.1' }, // ENTITY-MIB
      { field: 'firmware', oid: '1.3.6.1.2.1.47.1.1.1.1.10.1' }, // ENTITY-MIB
    ],
  },
  {
    id: 'tp-link',
    name: 'TP-Link',
    enterpriseOids: ['1.3.6.1.4.1.11863'],
    sysDescr: /tp-link|tplink|jetstream/i,
    reads: [
      { field: 'serial', oid: '1.3.6.1.4.1.11863.6.1.1.8.0' }, // TPLINK-SYSINFO-MIB::tpSysInfoSerialNum
      { field: 'firmware', oid: '1.3.6.1.4.1.11863.6.1.1.6.0' }, // TPLINK-SYSINFO-MIB::tpSysInfoSwVersion
      { field: 'serial', oid: '1.3.6.1.2.1.47.1.1.1.1.11.1' }, // ENTITY-MIB
      { field: 'model', oid: '1.3.6.1.2.1.47.1.1.1.1.13.1' },
      { field: 'firmware', oid: '1.3.6.1.2.1.47.1.1.1.1.10.1' },
    ],
  },
];

function normalizeOid(value: string): string {
  return value.trim().replace(/^\./, '');
}

export function selectSnmpVendorMibs(sysObjectID: string, sysDescr: string): SnmpVendorMib[] {
  const oid = normalizeOid(sysObjectID);
  const text = sysDescr ?? '';
  return SNMP_VENDOR_MIBS.filter((mib) => {
    if (oid && mib.enterpriseOids.some((prefix) => oid === prefix || oid.startsWith(`${prefix}.`))) return true;
    return !!mib.sysDescr && mib.sysDescr.test(text);
  });
}

const PLACEHOLDER = /^(?:unknown|none|null|n\/?a|not available|not supported|unavailable|default string|to be filled by o\.e\.m\.?|0+)$/i;

export function cleanSnmpMibValue(value: string | undefined, field: SnmpMibField): string | null {
  if (!value) return null;
  const text = value.replace(/\0/g, '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  if (!text || PLACEHOLDER.test(text)) return null;
  if (field === 'serial' && /^(?:to be filled|system serial|chassis serial|serial number)/i.test(text)) return null;
  return text.slice(0, field === 'firmware' ? 120 : 200);
}
