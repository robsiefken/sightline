import type { PortInfo, Protocol, ScanLogEntry, Severity } from '../shared/types';
import {
  addActivity,
  createCloudAccount,
  createCredential,
  createFinding,
  createScan,
  createSchedule,
  db,
  getDataCounts,
  updateScan,
  upsertDiscoveredAsset,
  type AssetInput,
} from './db';

function ago(opts: { days?: number; hours?: number; minutes?: number }): string {
  const ms = ((opts.days ?? 0) * 24 * 3600 + (opts.hours ?? 0) * 3600 + (opts.minutes ?? 0) * 60) * 1000;
  return new Date(Date.now() - ms).toISOString();
}

function fromNow(opts: { days?: number; hours?: number; minutes?: number }): string {
  const ms = ((opts.days ?? 0) * 24 * 3600 + (opts.hours ?? 0) * 3600 + (opts.minutes ?? 0) * 60) * 1000;
  return new Date(Date.now() + ms).toISOString();
}

function p(port: number, service: string, product?: string, protocol: 'tcp' | 'udp' = 'tcp'): PortInfo {
  return { port, protocol, service, ...(product ? { product } : {}) };
}

const PORTS = {
  win: [p(135, 'msrpc'), p(139, 'netbios-ssn'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server'), p(5985, 'wsman')],
  snmp: [p(161, 'snmp', 'net-snmp', 'udp')],
  network: [p(22, 'ssh', 'Cisco IOS'), p(443, 'https', 'Cisco web UI'), p(161, 'snmp', undefined, 'udp')],
};

interface SeedAsset extends AssetInput {
  key: string;
  firstSeenDaysAgo: number;
  lastSeenMinutesAgo: number;
}

const SUBNET_INFO: { prefix: string; subnet: string; vlan: string; gateway: string; location: string }[] = [
  { prefix: '10.10.20.', subnet: '10.10.20.0/24', vlan: '20', gateway: '10.10.20.1', location: 'Austin HQ' },
  { prefix: '10.10.30.', subnet: '10.10.30.0/24', vlan: '30', gateway: '10.10.20.1', location: 'Austin HQ' },
  { prefix: '10.10.40.', subnet: '10.10.40.0/24', vlan: '40', gateway: '10.10.20.1', location: 'Austin HQ' },
  { prefix: '10.20.0.', subnet: '10.20.0.0/24', vlan: '100', gateway: '10.20.0.1', location: 'Denver DC' },
  { prefix: '172.16.5.', subnet: '172.16.5.0/24', vlan: '50', gateway: '172.16.5.1', location: 'Frankfurt Office' },
];

const A = (a: SeedAsset): SeedAsset => a;
const win = PORTS.win;

const SEED_ASSETS: SeedAsset[] = [
  // ── Servers ────────────────────────────────────────────────
  A({
    key: 'dc-core-01', hostname: 'dc-core-01', ip: '10.20.0.11', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R750',
    serial: 'DL750-9F3K2A1', os: 'Windows Server 2022', osVersion: '21H2 (20348.2966)', firmware: 'BIOS 1.11.2', status: 'online',
    criticality: 'critical', owner: 'Core Infrastructure', department: 'IT Operations', uptimeHours: 1488, cpuModel: '2 × Intel Xeon Silver 4314', cpuCores: 32,
    memoryGb: 256, diskGb: 3840, openPorts: [...win, p(53, 'domain', 'Microsoft DNS'), p(88, 'kerberos'), p(389, 'ldap'), p(636, 'ldaps'), ...PORTS.snmp],
    sources: ['wmi', 'snmp'], tags: ['domain-controller', 'tier-0', 'dns'], firstSeenDaysAgo: 412, lastSeenMinutesAgo: 2,
    mac: 'b0:7b:25:4e:11:0a',
  }),
  A({
    key: 'dc-core-02', hostname: 'dc-core-02', ip: '10.20.0.12', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R750',
    serial: 'DL750-9F3K2A2', os: 'Windows Server 2022', osVersion: '21H2 (20348.2966)', firmware: 'BIOS 1.11.2', status: 'warning',
    criticality: 'critical', owner: 'Core Infrastructure', department: 'IT Operations', uptimeHours: 1488, cpuModel: '2 × Intel Xeon Silver 4314', cpuCores: 32,
    memoryGb: 256, diskGb: 3840, openPorts: [...win, p(53, 'domain', 'Microsoft DNS'), p(88, 'kerberos'), p(389, 'ldap'), ...PORTS.snmp],
    sources: ['wmi', 'snmp'], tags: ['domain-controller', 'tier-0', 'dns'], firstSeenDaysAgo: 412, lastSeenMinutesAgo: 2,
    mac: 'b0:7b:25:4e:11:0b',
  }),
  A({
    key: 'app-prod-01', hostname: 'app-prod-01', ip: '10.20.0.21', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R6515',
    serial: 'DL6515-7H2P9C4', os: 'Ubuntu', osVersion: '22.04.5 LTS', firmware: 'BIOS 2.8.4', status: 'online', criticality: 'critical',
    owner: 'Platform Engineering', department: 'Engineering', uptimeHours: 792, cpuModel: 'AMD EPYC 7443P', cpuCores: 24, memoryGb: 128, diskGb: 1920,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.9p1'), p(80, 'http', 'nginx 1.18.0'), p(443, 'https', 'nginx 1.18.0'), p(9100, 'node-exporter', 'Prometheus node_exporter'), ...PORTS.snmp],
    sources: ['ssh', 'snmp'], tags: ['production', 'kubernetes', 'pci'], firstSeenDaysAgo: 286, lastSeenMinutesAgo: 4, mac: 'b0:7b:25:31:21:aa',
  }),
  A({
    key: 'app-prod-02', hostname: 'app-prod-02', ip: '10.20.0.22', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R6515',
    serial: 'DL6515-7H2P9C5', os: 'Ubuntu', osVersion: '22.04.5 LTS', firmware: 'BIOS 2.8.4', status: 'online', criticality: 'critical',
    owner: 'Platform Engineering', department: 'Engineering', uptimeHours: 792, cpuModel: 'AMD EPYC 7443P', cpuCores: 24, memoryGb: 128, diskGb: 1920,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.9p1'), p(80, 'http', 'nginx 1.18.0'), p(443, 'https', 'nginx 1.18.0'), p(9100, 'node-exporter', 'Prometheus node_exporter'), ...PORTS.snmp],
    sources: ['ssh', 'snmp'], tags: ['production', 'kubernetes', 'pci'], firstSeenDaysAgo: 286, lastSeenMinutesAgo: 4, mac: 'b0:7b:25:31:21:ab',
  }),
  A({
    key: 'db-primary-01', hostname: 'db-primary-01', ip: '10.20.0.31', type: 'server', manufacturer: 'HPE', model: 'ProLiant DL380 Gen10',
    serial: 'HPE380-2M8XQ7', os: 'Ubuntu', osVersion: '22.04.5 LTS', firmware: 'iLO 5 2.78', status: 'online', criticality: 'critical',
    owner: 'Data Platform', department: 'Engineering', uptimeHours: 2232, cpuModel: '2 × Intel Xeon Gold 6248', cpuCores: 40, memoryGb: 512, diskGb: 7680,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.9p1'), p(5432, 'postgresql', 'PostgreSQL 14.11'), p(9100, 'node-exporter', 'Prometheus node_exporter'), ...PORTS.snmp],
    sources: ['ssh', 'snmp'], tags: ['production', 'database', 'pci'], firstSeenDaysAgo: 320, lastSeenMinutesAgo: 6, mac: '94:40:c9:02:31:4d',
  }),
  A({
    key: 'db-replica-01', hostname: 'db-replica-01', ip: '10.20.0.32', type: 'server', manufacturer: 'HPE', model: 'ProLiant DL380 Gen10',
    serial: 'HPE380-2M8XQ8', os: 'Ubuntu', osVersion: '22.04.5 LTS', firmware: 'iLO 5 2.78', status: 'online', criticality: 'high',
    owner: 'Data Platform', department: 'Engineering', uptimeHours: 2210, cpuModel: '2 × Intel Xeon Gold 6248', cpuCores: 40, memoryGb: 512, diskGb: 7680,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.9p1'), p(5432, 'postgresql', 'PostgreSQL 14.11'), p(9100, 'node-exporter', 'Prometheus node_exporter'), ...PORTS.snmp],
    sources: ['ssh', 'snmp'], tags: ['production', 'database', 'pci'], firstSeenDaysAgo: 320, lastSeenMinutesAgo: 6, mac: '94:40:c9:02:31:4e',
  }),
  A({
    key: 'web-edge-01', hostname: 'web-edge-01', ip: '10.10.20.5', type: 'server', manufacturer: 'Supermicro', model: 'SYS-1029U-TR4',
    serial: 'SM1029-44A71B', os: 'Debian', osVersion: '12 (bookworm)', firmware: 'BIOS 3.6', status: 'online', criticality: 'high',
    owner: 'Platform Engineering', department: 'Engineering', uptimeHours: 340, cpuModel: 'Intel Xeon Gold 6230', cpuCores: 20, memoryGb: 64, diskGb: 960,
    openPorts: [p(22, 'ssh', 'OpenSSH 9.2p1'), p(80, 'http', 'nginx 1.22.1'), p(443, 'https', 'nginx 1.22.1')],
    sources: ['ssh', 'snmp'], tags: ['production', 'edge', 'internet-facing'], firstSeenDaysAgo: 198, lastSeenMinutesAgo: 8, mac: '3c:ec:ef:20:05:01',
  }),
  A({
    key: 'gitlab-runner-01', hostname: 'gitlab-runner-01', ip: '10.20.0.41', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R440',
    serial: 'DL440-6C1R8Z2', os: 'Ubuntu', osVersion: '24.04.1 LTS', firmware: 'BIOS 2.15.1', status: 'online', criticality: 'medium',
    owner: 'Developer Experience', department: 'Engineering', uptimeHours: 520, cpuModel: 'Intel Xeon Silver 4214R', cpuCores: 24, memoryGb: 96, diskGb: 1920,
    openPorts: [p(22, 'ssh', 'OpenSSH 9.6p1')],
    sources: ['ssh'], tags: ['ci-cd', 'production'], firstSeenDaysAgo: 145, lastSeenMinutesAgo: 11, mac: 'b0:7b:25:88:41:02',
  }),
  A({
    key: 'monitoring-01', hostname: 'monitoring-01', ip: '10.20.0.45', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R450',
    serial: 'DL450-1K9T3M7', os: 'Ubuntu', osVersion: '22.04.5 LTS', firmware: 'BIOS 1.9.2', status: 'online', criticality: 'high',
    owner: 'Core Infrastructure', department: 'IT Operations', uptimeHours: 1110, cpuModel: 'Intel Xeon Silver 4310', cpuCores: 24, memoryGb: 128, diskGb: 3840,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.9p1'), p(3000, 'http', 'Grafana 11.3.0'), p(9090, 'http', 'Prometheus 2.53.1'), p(9100, 'node-exporter')],
    sources: ['ssh', 'snmp'], tags: ['observability', 'production'], firstSeenDaysAgo: 250, lastSeenMinutesAgo: 5, mac: 'b0:7b:25:77:45:01',
  }),
  A({
    key: 'erp-app-01', hostname: 'erp-app-01', ip: '10.20.0.25', type: 'server', manufacturer: 'HPE', model: 'ProLiant DL360 Gen10',
    serial: 'HPE360-5R2W9N', os: 'Windows Server 2019', osVersion: '1809 (17763.6414)', firmware: 'iLO 5 2.72', status: 'warning', criticality: 'critical',
    owner: 'Business Applications', department: 'Finance', uptimeHours: 2844, cpuModel: '2 × Intel Xeon Gold 5218', cpuCores: 32, memoryGb: 256, diskGb: 2880,
    openPorts: [...win, p(8080, 'http', 'Microsoft IIS 10.0'), ...PORTS.snmp],
    sources: ['wmi', 'snmp'], tags: ['erp', 'production', 'pci'], firstSeenDaysAgo: 380, lastSeenMinutesAgo: 3, mac: '94:40:c9:05:25:0a',
  }),
  A({
    key: 'file-server-01', hostname: 'file-server-01', ip: '10.20.0.15', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R740xd',
    serial: 'DL740-3B7N1P9', os: 'Windows Server 2022', osVersion: '21H2 (20348.2966)', firmware: 'BIOS 2.19.1', status: 'online', criticality: 'high',
    owner: 'Core Infrastructure', department: 'IT Operations', uptimeHours: 1990, cpuModel: '2 × Intel Xeon Silver 4214', cpuCores: 24, memoryGb: 128, diskGb: 15360,
    openPorts: [...win, p(445, 'microsoft-ds', 'SMB 3.1.1')],
    sources: ['wmi', 'snmp'], tags: ['file-services', 'production'], firstSeenDaysAgo: 402, lastSeenMinutesAgo: 7, mac: 'b0:7b:25:4e:15:01',
  }),
  A({
    key: 'k8s-node-01', hostname: 'k8s-node-01', ip: '10.20.0.51', type: 'server', manufacturer: 'Dell', model: 'PowerEdge R660',
    serial: 'DL660-8T4Q2V6', os: 'Ubuntu', osVersion: '22.04.5 LTS', firmware: 'BIOS 1.6.5', status: 'online', criticality: 'high',
    owner: 'Platform Engineering', department: 'Engineering', uptimeHours: 600, cpuModel: '2 × Intel Xeon Gold 6438Y+', cpuCores: 64, memoryGb: 512, diskGb: 7680,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.9p1'), p(10250, 'kubelet', 'Kubernetes kubelet 1.30'), p(30000, 'http', 'Kubernetes NodePort'), p(9100, 'node-exporter')],
    sources: ['ssh', 'snmp'], tags: ['production', 'kubernetes'], firstSeenDaysAgo: 88, lastSeenMinutesAgo: 5, mac: 'b0:7b:25:99:51:01',
  }),
  A({
    key: 'cloud-web-01', hostname: 'cloud-web-01', ip: '54.210.44.18', type: 'server', manufacturer: 'Amazon', model: 'm7g.large',
    externalId: 'aws:i-0a1b2c3d4e5f60718', os: 'Ubuntu', osVersion: '24.04.1 LTS', status: 'online', criticality: 'high',
    owner: 'Platform Engineering', department: 'Engineering', cpuModel: 'AWS Graviton3', cpuCores: 2, memoryGb: 8, diskGb: 30,
    openPorts: [p(22, 'ssh', 'OpenSSH 9.6p1'), p(80, 'http', 'nginx 1.24.0'), p(443, 'https', 'nginx 1.24.0')],
    sources: ['cloud'], tags: ['production', 'aws', 'internet-facing'], cloudProvider: 'aws', cloudRegion: 'us-east-1', instanceType: 'm7g.large',
    firstSeenDaysAgo: 62, lastSeenMinutesAgo: 14, notes: 'Internet-facing web tier behind an Application Load Balancer.',
  }),
  A({
    key: 'cloud-api-01', hostname: 'cloud-api-01', ip: '3.130.192.77', type: 'server', manufacturer: 'Amazon', model: 'c7g.xlarge',
    externalId: 'aws:i-0f9e8d7c6b5a43210', os: 'Amazon Linux', osVersion: '2023.6.20241209', status: 'online', criticality: 'high',
    owner: 'API Platform', department: 'Engineering', cpuModel: 'AWS Graviton3', cpuCores: 4, memoryGb: 8, diskGb: 40,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.7p1'), p(443, 'https', 'Envoy proxy'), p(8443, 'https', 'Envoy admin')],
    sources: ['cloud'], tags: ['production', 'aws', 'api'], cloudProvider: 'aws', cloudRegion: 'us-east-1', instanceType: 'c7g.xlarge',
    firstSeenDaysAgo: 62, lastSeenMinutesAgo: 14,
  }),
  A({
    key: 'cloud-worker-01', hostname: 'cloud-worker-01', ip: '20.42.118.64', type: 'server', manufacturer: 'Microsoft Corporation', model: 'Standard_D4s_v5',
    externalId: '/subscriptions/b7e4c9a2-1f3d-4c8e-9a21-7d6e5f4c3b2a/resourceGroups/rg-core-prod/providers/Microsoft.Compute/virtualMachines/cloud-worker-01',
    os: 'Ubuntu', osVersion: '22.04.5 LTS', status: 'online', criticality: 'medium', owner: 'Data Platform', department: 'Engineering',
    cpuModel: 'Intel Xeon Platinum 8370C', cpuCores: 4, memoryGb: 16, diskGb: 128,
    openPorts: [p(22, 'ssh', 'OpenSSH 8.9p1')],
    sources: ['cloud'], tags: ['production', 'azure', 'batch'], cloudProvider: 'azure', cloudRegion: 'eastus', instanceType: 'Standard_D4s_v5',
    firstSeenDaysAgo: 47, lastSeenMinutesAgo: 14,
  }),
  A({
    key: 'cloud-jump-01', hostname: 'cloud-jump-01', ip: '20.42.118.91', type: 'server', manufacturer: 'Microsoft Corporation', model: 'Standard_B2s',
    externalId: '/subscriptions/b7e4c9a2-1f3d-4c8e-9a21-7d6e5f4c3b2a/resourceGroups/rg-core-prod/providers/Microsoft.Compute/virtualMachines/cloud-jump-01',
    os: 'Windows Server 2022', osVersion: '21H2 (20348.2966)', status: 'online', criticality: 'medium', owner: 'Core Infrastructure', department: 'IT Operations',
    cpuModel: 'Intel Xeon Platinum 8370C', cpuCores: 2, memoryGb: 4, diskGb: 64,
    openPorts: [p(3389, 'ms-wbt-server')],
    sources: ['cloud'], tags: ['production', 'azure', 'jump-host'], cloudProvider: 'azure', cloudRegion: 'eastus', instanceType: 'Standard_B2s',
    firstSeenDaysAgo: 40, lastSeenMinutesAgo: 14,
  }),

  // ── Workstations ───────────────────────────────────────────
  A({
    key: 'ws-fin-014', hostname: 'ws-fin-014', ip: '10.10.30.41', type: 'workstation', manufacturer: 'Dell', model: 'OptiPlex 7010',
    serial: 'OP7010-A14F9K2', os: 'Windows 11 Pro', osVersion: '23H2 (22631.4460)', firmware: 'BIOS 1.14.0', status: 'online', criticality: 'medium',
    owner: 'Maya Chen', department: 'Finance', uptimeHours: 76, cpuModel: 'Intel Core i7-13700', cpuCores: 16, memoryGb: 32, diskGb: 1024,
    openPorts: [p(135, 'msrpc'), p(139, 'netbios-ssn'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server'), p(5357, 'wsdapi')],
    sources: ['wmi'], tags: ['managed', 'finance'], firstSeenDaysAgo: 210, lastSeenMinutesAgo: 9, mac: 'd0:57:7b:41:30:29',
  }),
  A({
    key: 'ws-fin-022', hostname: 'ws-fin-022', ip: '10.10.30.42', type: 'workstation', manufacturer: 'Dell', model: 'OptiPlex 7010',
    serial: 'OP7010-A22F9K3', os: 'Windows 11 Pro', osVersion: '23H2 (22631.4460)', firmware: 'BIOS 1.14.0', status: 'online', criticality: 'medium',
    owner: 'Daniel Okafor', department: 'Finance', uptimeHours: 31, cpuModel: 'Intel Core i7-13700', cpuCores: 16, memoryGb: 32, diskGb: 1024,
    openPorts: [p(135, 'msrpc'), p(139, 'netbios-ssn'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server'), p(5357, 'wsdapi')],
    sources: ['wmi'], tags: ['managed', 'finance'], firstSeenDaysAgo: 210, lastSeenMinutesAgo: 9, mac: 'd0:57:7b:41:30:36',
  }),
  A({
    key: 'ws-hr-003', hostname: 'ws-hr-003', ip: '10.10.30.18', type: 'workstation', manufacturer: 'HP', model: 'EliteDesk 800 G9',
    serial: 'HP800-3HR8Z1', os: 'Windows 11 Pro', osVersion: '24H2 (26100.2605)', firmware: 'BIOS 3.12.0', status: 'online', criticality: 'medium',
    owner: 'Sofia Ramirez', department: 'People', uptimeHours: 118, cpuModel: 'Intel Core i7-12700', cpuCores: 12, memoryGb: 16, diskGb: 512,
    openPorts: [p(135, 'msrpc'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server'), p(5357, 'wsdapi')],
    sources: ['wmi'], tags: ['managed', 'hr'], firstSeenDaysAgo: 180, lastSeenMinutesAgo: 12, mac: '3c:52:82:18:30:03',
  }),
  A({
    key: 'ws-eng-041', hostname: 'ws-eng-041', ip: '10.10.30.61', type: 'workstation', manufacturer: 'Lenovo', model: 'ThinkStation P3 Tower',
    serial: 'LNV P3-041X7', os: 'Windows 11 Enterprise', osVersion: '24H2 (26100.2605)', firmware: 'BIOS 12A', status: 'online', criticality: 'high',
    owner: 'Priya Nair', department: 'Engineering', uptimeHours: 54, cpuModel: 'Intel Core i9-13900K', cpuCores: 24, memoryGb: 64, diskGb: 2048,
    openPorts: [p(135, 'msrpc'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server'), p(5985, 'wsman')],
    sources: ['wmi'], tags: ['managed', 'engineering', 'bitlocker'], firstSeenDaysAgo: 160, lastSeenMinutesAgo: 7, mac: '54:e1:ad:61:30:41',
  }),
  A({
    key: 'ws-eng-042', hostname: 'ws-eng-042', ip: '10.10.30.62', type: 'workstation', manufacturer: 'Lenovo', model: 'ThinkStation P3 Tower',
    serial: 'LNV P3-042X8', os: 'Windows 11 Enterprise', osVersion: '23H2 (22631.4460)', firmware: 'BIOS 10B', status: 'online', criticality: 'high',
    owner: 'Tom Becker', department: 'Engineering', uptimeHours: 210, cpuModel: 'Intel Core i9-13900K', cpuCores: 24, memoryGb: 64, diskGb: 2048,
    openPorts: [p(135, 'msrpc'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server'), p(5985, 'wsman')],
    sources: ['wmi'], tags: ['managed', 'engineering'], firstSeenDaysAgo: 160, lastSeenMinutesAgo: 7, mac: '54:e1:ad:61:30:42',
  }),
  A({
    key: 'ws-mkt-017', hostname: 'ws-mkt-017', ip: '10.10.30.71', type: 'workstation', manufacturer: 'Dell', model: 'OptiPlex 7080',
    serial: 'OP7080-M17D4R', os: 'Windows 10 Pro', osVersion: '22H2 (19045.4529)', firmware: 'BIOS 1.9.1', status: 'warning', criticality: 'medium',
    owner: 'Olivia Grant', department: 'Marketing', uptimeHours: 48, cpuModel: 'Intel Core i7-10700', cpuCores: 16, memoryGb: 16, diskGb: 512,
    openPorts: [p(135, 'msrpc'), p(139, 'netbios-ssn'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server')],
    sources: ['wmi'], tags: ['managed', 'marketing', 'eol-os'], firstSeenDaysAgo: 360, lastSeenMinutesAgo: 13, mac: 'd0:57:7b:71:30:17',
  }),
  A({
    key: 'ws-sales-009', hostname: 'ws-sales-009', ip: '10.10.30.80', type: 'workstation', manufacturer: 'Dell', model: 'Latitude 5540',
    serial: 'LAT5540-S09K2', os: 'Windows 11 Pro', osVersion: '23H2 (22631.4460)', firmware: 'BIOS 1.19.1', status: 'online', criticality: 'low',
    owner: 'James Carter', department: 'Sales', uptimeHours: 19, cpuModel: 'Intel Core i5-1345U', cpuCores: 10, memoryGb: 16, diskGb: 512,
    openPorts: [p(135, 'msrpc'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server'), p(5357, 'wsdapi')],
    sources: ['wmi'], tags: ['managed', 'sales'], firstSeenDaysAgo: 120, lastSeenMinutesAgo: 16, mac: 'd0:57:7b:80:30:09',
  }),
  A({
    key: 'mac-eng-007', hostname: 'mac-eng-007', ip: '10.10.30.91', type: 'workstation', manufacturer: 'Apple', model: 'MacBook Pro 16-inch (M3 Pro)',
    serial: 'C02XK7M3PRO7', os: 'macOS', osVersion: '15.2 (24C101)', firmware: 'iBoot 11881.61.3', status: 'online', criticality: 'medium',
    owner: 'Elena Rossi', department: 'Engineering', uptimeHours: 92, cpuModel: 'Apple M3 Pro', cpuCores: 12, memoryGb: 36, diskGb: 1024,
    openPorts: [p(22, 'ssh', 'OpenSSH 9.8p1'), p(5900, 'vnc', 'Apple Remote Desktop')],
    sources: ['ssh'], tags: ['managed', 'engineering'], firstSeenDaysAgo: 95, lastSeenMinutesAgo: 20, mac: 'a8:5c:2c:91:30:07',
  }),
  A({
    key: 'mac-design-004', hostname: 'mac-design-004', ip: '10.10.30.92', type: 'workstation', manufacturer: 'Apple', model: 'MacBook Pro 14-inch (M3)',
    serial: 'C02XK7M3PRO4', os: 'macOS', osVersion: '14.6.1 (23G93)', firmware: 'iBoot 10151.140.19', status: 'online', criticality: 'low',
    owner: 'Noah Williams', department: 'Design', uptimeHours: 35, cpuModel: 'Apple M3', cpuCores: 8, memoryGb: 16, diskGb: 512,
    openPorts: [p(5000, 'airplay', 'AirPlay receiver'), p(5353, 'mdns', undefined, 'udp')],
    sources: ['network'], tags: ['byod', 'design'], firstSeenDaysAgo: 70, lastSeenMinutesAgo: 24, mac: 'a8:5c:2c:92:30:04',
  }),
  A({
    key: 'ws-frankfurt-01', hostname: 'ws-frankfurt-01', ip: '172.16.5.31', type: 'workstation', manufacturer: 'HP', model: 'ProBook 450 G10',
    serial: 'HP450-FR31K8', os: 'Windows 11 Pro', osVersion: '23H2 (22631.4460)', firmware: 'BIOS 1.8.2', status: 'online', criticality: 'medium',
    owner: 'Lukas Weber', department: 'Sales', uptimeHours: 60, cpuModel: 'Intel Core i5-1340P', cpuCores: 12, memoryGb: 16, diskGb: 512,
    openPorts: [p(135, 'msrpc'), p(445, 'microsoft-ds'), p(3389, 'ms-wbt-server')],
    sources: ['wmi'], tags: ['managed', 'frankfurt'], firstSeenDaysAgo: 130, lastSeenMinutesAgo: 28, mac: '3c:52:82:31:05:31',
  }),
  A({
    key: 'ws-frankfurt-02', hostname: 'ws-frankfurt-02', ip: '172.16.5.32', type: 'workstation', manufacturer: 'HP', model: 'ProBook 450 G10',
    serial: 'HP450-FR32K9', os: 'Windows 11 Pro', osVersion: '23H2 (22631.4460)', firmware: 'BIOS 1.8.2', status: 'offline', criticality: 'medium',
    owner: 'Anna Schmidt', department: 'Finance', uptimeHours: 0, cpuModel: 'Intel Core i5-1340P', cpuCores: 12, memoryGb: 16, diskGb: 512,
    openPorts: [], sources: ['wmi'], tags: ['managed', 'frankfurt'], firstSeenDaysAgo: 130, lastSeenMinutesAgo: 1460, mac: '3c:52:82:31:05:32',
  }),
  A({
    key: 'lab-ubuntu-01', hostname: 'lab-ubuntu-01', ip: '10.10.30.110', type: 'workstation', manufacturer: 'Framework', model: 'Laptop 13 (AMD Ryzen 7040)',
    serial: 'FRMW-13-110AB', os: 'Ubuntu', osVersion: '24.04.1 LTS', firmware: 'BIOS 3.05', status: 'online', criticality: 'low',
    owner: 'Leo Martins', department: 'Engineering', uptimeHours: 28, cpuModel: 'AMD Ryzen 7 7840U', cpuCores: 16, memoryGb: 32, diskGb: 1024,
    openPorts: [p(22, 'ssh', 'OpenSSH 9.6p1')], sources: ['ssh'], tags: ['engineering', 'lab'], firstSeenDaysAgo: 44, lastSeenMinutesAgo: 17, mac: '9c:bf:0d:11:30:01',
  }),

  // ── Switches ───────────────────────────────────────────────
  A({
    key: 'sw-core-01', hostname: 'sw-core-01', ip: '10.10.20.2', type: 'switch', manufacturer: 'Cisco', model: 'Catalyst 9300-48P',
    serial: 'FCW2314A0B1', os: 'Cisco IOS XE', osVersion: '17.9.4a', firmware: '17.9.4a', status: 'online', criticality: 'critical', uptimeHours: 4320,
    memoryGb: 8, diskGb: 16, openPorts: [p(22, 'ssh', 'Cisco IOS SSH 2.0'), p(443, 'https', 'Cisco web UI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['core', 'redundant', 'poe'], firstSeenDaysAgo: 400, lastSeenMinutesAgo: 1, mac: '00:1a:2b:20:00:02',
    vlan: '20/30/40',
  }),
  A({
    key: 'sw-core-02', hostname: 'sw-core-02', ip: '10.10.20.3', type: 'switch', manufacturer: 'Cisco', model: 'Catalyst 9300-48P',
    serial: 'FCW2314A0B2', os: 'Cisco IOS XE', osVersion: '17.9.4a', firmware: '17.9.4a', status: 'online', criticality: 'critical', uptimeHours: 4320,
    memoryGb: 8, diskGb: 16, openPorts: [p(22, 'ssh', 'Cisco IOS SSH 2.0'), p(443, 'https', 'Cisco web UI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['core', 'redundant', 'poe'], firstSeenDaysAgo: 400, lastSeenMinutesAgo: 1, mac: '00:1a:2b:20:00:03',
    vlan: '20/30/40',
  }),
  A({
    key: 'sw-access-01', hostname: 'sw-access-01', ip: '10.10.30.2', type: 'switch', manufacturer: 'Cisco', model: 'Catalyst 2960X-48TS',
    serial: 'FCW2148C1D4', os: 'Cisco IOS', osVersion: '15.2(7)E7', firmware: '15.2(7)E7', status: 'online', criticality: 'high', uptimeHours: 7800,
    memoryGb: 1, diskGb: 1, openPorts: [p(23, 'telnet', 'Cisco IOS telnet'), p(22, 'ssh', 'Cisco IOS SSH 1.99'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['access', 'users-vlan'], firstSeenDaysAgo: 380, lastSeenMinutesAgo: 2, mac: '00:1a:2b:30:00:02',
  }),
  A({
    key: 'sw-access-02', hostname: 'sw-access-02', ip: '10.10.40.2', type: 'switch', manufacturer: 'Cisco', model: 'Catalyst 2960X-24TS',
    serial: 'FCW2148C2D5', os: 'Cisco IOS', osVersion: '15.2(7)E7', firmware: '15.2(7)E7', status: 'online', criticality: 'high', uptimeHours: 7800,
    memoryGb: 1, diskGb: 1, openPorts: [p(23, 'telnet', 'Cisco IOS telnet'), p(22, 'ssh', 'Cisco IOS SSH 1.99'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['access', 'print-iot-vlan'], firstSeenDaysAgo: 380, lastSeenMinutesAgo: 2, mac: '00:1a:2b:40:00:02',
  }),
  A({
    key: 'sw-dc-01', hostname: 'sw-dc-01', ip: '10.20.0.2', type: 'switch', manufacturer: 'Arista', model: '7050SX3-48YC8',
    serial: 'JPE2301001', os: 'Arista EOS', osVersion: '4.31.2F', firmware: '4.31.2F', status: 'online', criticality: 'critical', uptimeHours: 6500,
    memoryGb: 16, diskGb: 32, openPorts: [p(22, 'ssh', 'Arista EOS SSH'), p(443, 'https', 'Arista EOS eAPI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['datacenter', 'leaf', 'redundant'], firstSeenDaysAgo: 390, lastSeenMinutesAgo: 1, mac: '44:4c:a8:20:00:02', vlan: '100',
  }),
  A({
    key: 'sw-dc-02', hostname: 'sw-dc-02', ip: '10.20.0.3', type: 'switch', manufacturer: 'Arista', model: '7050SX3-48YC8',
    serial: 'JPE2301002', os: 'Arista EOS', osVersion: '4.31.2F', firmware: '4.31.2F', status: 'online', criticality: 'critical', uptimeHours: 6500,
    memoryGb: 16, diskGb: 32, openPorts: [p(22, 'ssh', 'Arista EOS SSH'), p(443, 'https', 'Arista EOS eAPI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['datacenter', 'leaf', 'redundant'], firstSeenDaysAgo: 390, lastSeenMinutesAgo: 1, mac: '44:4c:a8:20:00:03', vlan: '100',
  }),
  A({
    key: 'sw-frankfurt-01', hostname: 'sw-frankfurt-01', ip: '172.16.5.2', type: 'switch', manufacturer: 'Ubiquiti', model: 'UniFi Switch Pro 48 PoE',
    serial: 'UBNT-FR5-0002', os: 'UniFi OS', osVersion: '7.1.26', firmware: '7.1.26', status: 'online', criticality: 'medium', uptimeHours: 2900,
    memoryGb: 2, diskGb: 8, openPorts: [p(22, 'ssh', 'Dropbear SSH'), p(443, 'https', 'UniFi Network'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['branch', 'poe'], firstSeenDaysAgo: 175, lastSeenMinutesAgo: 6, mac: '78:8a:20:05:00:02', vlan: '50',
  }),

  // ── Routers & firewalls ────────────────────────────────────
  A({
    key: 'fw-edge-01', hostname: 'fw-edge-01', ip: '10.10.20.1', type: 'router', manufacturer: 'Fortinet', model: 'FortiGate 200F',
    serial: 'FG200FTK21001', os: 'FortiOS', osVersion: '7.4.5', firmware: '7.4.5 build 2734', status: 'online', criticality: 'critical', uptimeHours: 2200,
    memoryGb: 8, diskGb: 128, openPorts: [p(443, 'https', 'FortiOS admin'), p(541, 'forticlient', 'SSL VPN portal'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['edge', 'firewall', 'internet-facing'], firstSeenDaysAgo: 395, lastSeenMinutesAgo: 1, mac: '90:6c:ac:20:00:01', vlan: '20/30/40',
  }),
  A({
    key: 'fw-dc-01', hostname: 'fw-dc-01', ip: '10.20.0.1', type: 'router', manufacturer: 'Palo Alto Networks', model: 'PA-3410',
    serial: 'PA3410-DC-0001', os: 'PAN-OS', osVersion: '11.1.4-h4', firmware: '11.1.4-h4', status: 'online', criticality: 'critical', uptimeHours: 3100,
    memoryGb: 16, diskGb: 240, openPorts: [p(443, 'https', 'PAN-OS web interface'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['datacenter', 'firewall', 'segmentation'], firstSeenDaysAgo: 395, lastSeenMinutesAgo: 1, mac: 'b4:0c:25:20:00:01', vlan: '100',
  }),
  A({
    key: 'rtr-branch-01', hostname: 'rtr-branch-01', ip: '172.16.5.1', type: 'router', manufacturer: 'Cisco', model: 'ISR 4331',
    serial: 'FDO2315R0A1', os: 'Cisco IOS XE', osVersion: '17.6.5', firmware: '17.6.5', status: 'online', criticality: 'high', uptimeHours: 5600,
    memoryGb: 4, diskGb: 8, openPorts: [p(22, 'ssh', 'Cisco IOS SSH 2.0'), p(443, 'https', 'Cisco web UI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['branch', 'sd-wan'], firstSeenDaysAgo: 200, lastSeenMinutesAgo: 4, mac: '00:1a:2b:05:00:01', vlan: '50',
  }),

  // ── Printers ───────────────────────────────────────────────
  A({
    key: 'prn-hq-2f-01', hostname: 'prn-hq-2f-01', ip: '10.10.40.11', type: 'printer', manufacturer: 'HP', model: 'LaserJet Enterprise M611dn',
    serial: 'CNBRM6110011', os: 'HP FutureSmart', osVersion: '5.7', firmware: '5.7.0', status: 'online', criticality: 'low', uptimeHours: 1020,
    memoryGb: 1, openPorts: [p(80, 'http', 'HP Embedded Web Server'), p(443, 'https', 'HP Embedded Web Server'), p(515, 'printer', 'LPD'), p(631, 'ipp', 'IPP Everywhere'), p(9100, 'pdl-datastream', 'RAW printing'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['printer', 'floor-2'], firstSeenDaysAgo: 300, lastSeenMinutesAgo: 22, mac: '3c:d9:2b:40:00:11',
  }),
  A({
    key: 'prn-hq-2f-02', hostname: 'prn-hq-2f-02', ip: '10.10.40.12', type: 'printer', manufacturer: 'HP', model: 'Color LaserJet MFP E77822',
    serial: 'CNBWE7780012', os: 'HP FutureSmart', osVersion: '4.11', firmware: '4.11.2', status: 'online', criticality: 'low', uptimeHours: 1460,
    memoryGb: 2, openPorts: [p(80, 'http', 'HP Embedded Web Server'), p(443, 'https', 'HP Embedded Web Server'), p(515, 'printer', 'LPD'), p(631, 'ipp', 'IPP Everywhere'), p(9100, 'pdl-datastream', 'RAW printing'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['printer', 'mfp', 'floor-2'], firstSeenDaysAgo: 300, lastSeenMinutesAgo: 22, mac: '3c:d9:2b:40:00:12',
  }),
  A({
    key: 'prn-hq-3f-01', hostname: 'prn-hq-3f-01', ip: '10.10.40.13', type: 'printer', manufacturer: 'Xerox', model: 'VersaLink C7025',
    serial: 'XRX7025-0013', os: 'Xerox AltaLink Firmware', osVersion: '26.11.11', firmware: '26.11.11', status: 'warning', criticality: 'low', uptimeHours: 850,
    memoryGb: 2, openPorts: [p(80, 'http', 'Xerox CentreWare'), p(443, 'https', 'Xerox CentreWare'), p(515, 'printer', 'LPD'), p(631, 'ipp', 'AirPrint'), p(9100, 'pdl-datastream', 'RAW printing'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['printer', 'mfp', 'floor-3'], firstSeenDaysAgo: 280, lastSeenMinutesAgo: 24, mac: '9c:93:4e:40:00:13',
  }),
  A({
    key: 'prn-dc-01', hostname: 'prn-dc-01', ip: '10.20.0.71', type: 'printer', manufacturer: 'Brother', model: 'MFC-L8900CDW',
    serial: 'BRO8900-0071', os: 'Brother Embedded', osVersion: 'Firmware 1.21', firmware: '1.21', status: 'online', criticality: 'low', uptimeHours: 600,
    memoryGb: 0.5, openPorts: [p(80, 'http', 'Brother Web Based Management'), p(515, 'printer', 'LPD'), p(631, 'ipp', 'IPP'), p(9100, 'pdl-datastream', 'RAW printing'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['printer', 'datacenter'], firstSeenDaysAgo: 260, lastSeenMinutesAgo: 30, mac: '30:05:5c:00:00:71',
  }),
  A({
    key: 'prn-frankfurt-01', hostname: 'prn-frankfurt-01', ip: '172.16.5.21', type: 'printer', manufacturer: 'Lexmark', model: 'CX860de',
    serial: 'LEX860-0521', os: 'Lexmark eSF', osVersion: '061.021', firmware: '061.021', status: 'offline', criticality: 'low', uptimeHours: 0,
    memoryGb: 2, openPorts: [], sources: ['snmp'], tags: ['printer', 'frankfurt'], firstSeenDaysAgo: 210, lastSeenMinutesAgo: 2900, mac: '84:8e:0c:00:05:21',
  }),

  // ── IoT & sensors ──────────────────────────────────────────
  A({
    key: 'iot-cam-lobby-01', hostname: 'iot-cam-lobby-01', ip: '10.10.40.61', type: 'iot', manufacturer: 'Axis', model: 'Q6135-LE PTZ Camera',
    serial: 'AXIS6135-0061', os: 'AXIS OS', osVersion: '11.11.73', firmware: '11.11.73', status: 'online', criticality: 'high', uptimeHours: 1300,
    memoryGb: 2, openPorts: [p(80, 'http', 'AXIS Embedded Web Server'), p(443, 'https', 'AXIS Embedded Web Server'), p(554, 'rtsp', 'AXIS streaming'), p(1900, 'upnp', undefined, 'udp'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'network'], tags: ['iot', 'camera', 'physical-security', 'vlan-40'], firstSeenDaysAgo: 190, lastSeenMinutesAgo: 5, mac: 'b8:a4:4f:40:00:61',
  }),
  A({
    key: 'iot-cam-dock-01', hostname: 'iot-cam-dock-01', ip: '10.10.40.62', type: 'iot', manufacturer: 'Axis', model: 'Q6135-LE PTZ Camera',
    serial: 'AXIS6135-0062', os: 'AXIS OS', osVersion: '11.8.64', firmware: '11.8.64', status: 'online', criticality: 'medium', uptimeHours: 1300,
    memoryGb: 2, openPorts: [p(80, 'http', 'AXIS Embedded Web Server'), p(443, 'https', 'AXIS Embedded Web Server'), p(554, 'rtsp', 'AXIS streaming'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['iot', 'camera', 'physical-security'], firstSeenDaysAgo: 190, lastSeenMinutesAgo: 5, mac: 'b8:a4:4f:40:00:62',
  }),
  A({
    key: 'iot-hvac-01', hostname: 'iot-hvac-01', ip: '10.10.40.51', type: 'iot', manufacturer: 'Siemens', model: 'Desigo PXC4.E16',
    serial: 'SIE-PXC4-0051', os: 'Desigo Compact Firmware', osVersion: 'V2.1.7', firmware: 'V2.1.7', status: 'online', criticality: 'high', uptimeHours: 4100,
    memoryGb: 0.5, openPorts: [p(80, 'http', 'Desigo web server'), p(443, 'https', 'Desigo web server'), p(47808, 'bacnet', 'BACnet/IP', 'udp'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'network'], tags: ['iot', 'hvac', 'building-control', 'vlan-40'], firstSeenDaysAgo: 240, lastSeenMinutesAgo: 6, mac: '00:0c:8c:40:00:51',
  }),
  A({
    key: 'iot-badge-01', hostname: 'iot-badge-01', ip: '10.10.40.71', type: 'iot', manufacturer: 'HID Global', model: 'Aero X1100',
    serial: 'HID-X1100-0071', os: 'HID Mercury Firmware', osVersion: '1.28.4', firmware: '1.28.4', status: 'warning', criticality: 'medium', uptimeHours: 0,
    openPorts: [p(80, 'http', 'HID web interface'), p(443, 'https', 'HID web interface')],
    sources: ['network'], tags: ['iot', 'access-control', 'needs-review'], firstSeenDaysAgo: 30, lastSeenMinutesAgo: 11, mac: '00:15:83:40:00:71',
  }),
  A({
    key: 'iot-tv-conf-01', hostname: 'iot-tv-conf-01', ip: '10.10.40.81', type: 'iot', manufacturer: 'Samsung', model: 'QB75N-W 75" Display',
    serial: 'SAMQB75N-0081', os: 'Tizen', osVersion: '6.5', firmware: 'T-NKPTDEUC-1490.3', status: 'online', criticality: 'low', uptimeHours: 2300,
    openPorts: [p(80, 'http', 'Samsung web server'), p(8001, 'http', 'Tizen remote control'), p(8002, 'https', 'Tizen remote control'), p(9110, 'unknown', 'SmartView')],
    sources: ['network'], tags: ['iot', 'display', 'conference-room'], firstSeenDaysAgo: 120, lastSeenMinutesAgo: 9, mac: '8c:79:f5:40:00:81',
  }),
  A({
    key: 'iot-sensor-lab-01', hostname: 'iot-sensor-lab-01', ip: '10.10.40.91', type: 'iot', manufacturer: 'Hanwell', model: 'EMS Environmental Monitor',
    serial: 'HW-EMS-0091', os: 'Hanwell Embedded', osVersion: '3.14', firmware: '3.14', status: 'online', criticality: 'low', uptimeHours: 5200,
    memoryGb: 0.25, openPorts: [p(80, 'http', 'Hanwell web UI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['iot', 'sensor', 'lab'], firstSeenDaysAgo: 150, lastSeenMinutesAgo: 10, mac: '00:04:a3:40:00:91',
  }),

  // ── Access points ──────────────────────────────────────────
  A({
    key: 'ap-hq-2f-01', hostname: 'ap-hq-2f-01', ip: '10.10.20.8', type: 'access_point', manufacturer: 'Cisco', model: 'Catalyst 9130AXI',
    serial: 'FCW2320AP08', os: 'Cisco IOS XE', osVersion: '17.9.4a', firmware: '17.9.4a', status: 'online', criticality: 'medium', uptimeHours: 3900,
    memoryGb: 2, openPorts: [p(22, 'ssh', 'Cisco IOS SSH'), p(443, 'https', 'Cisco web UI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['wireless', 'wifi-6', 'floor-2'], firstSeenDaysAgo: 360, lastSeenMinutesAgo: 3, mac: '00:1a:2b:20:00:08',
  }),
  A({
    key: 'ap-hq-3f-01', hostname: 'ap-hq-3f-01', ip: '10.10.20.9', type: 'access_point', manufacturer: 'Cisco', model: 'Catalyst 9130AXI',
    serial: 'FCW2320AP09', os: 'Cisco IOS XE', osVersion: '17.9.4a', firmware: '17.9.4a', status: 'online', criticality: 'medium', uptimeHours: 3900,
    memoryGb: 2, openPorts: [p(22, 'ssh', 'Cisco IOS SSH'), p(443, 'https', 'Cisco web UI'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['wireless', 'wifi-6', 'floor-3'], firstSeenDaysAgo: 360, lastSeenMinutesAgo: 3, mac: '00:1a:2b:20:00:09',
  }),
  A({
    key: 'ap-frankfurt-01', hostname: 'ap-frankfurt-01', ip: '172.16.5.3', type: 'access_point', manufacturer: 'Ubiquiti', model: 'UniFi U6-Pro',
    serial: 'UBNT-U6-0503', os: 'UniFi OS', osVersion: '6.6.77', firmware: '6.6.77', status: 'online', criticality: 'medium', uptimeHours: 2800,
    memoryGb: 1, openPorts: [p(22, 'ssh', 'Dropbear SSH'), p(443, 'https', 'UniFi Network'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['wireless', 'frankfurt'], firstSeenDaysAgo: 175, lastSeenMinutesAgo: 6, mac: '78:8a:20:05:00:03',
  }),

  // ── Storage ────────────────────────────────────────────────
  A({
    key: 'nas-hq-01', hostname: 'nas-hq-01', ip: '10.20.0.81', type: 'storage', manufacturer: 'Synology', model: 'RS4021xs+',
    serial: 'SYN4021-0081', os: 'Synology DSM', osVersion: '7.2.2-72806', firmware: '7.2.2-72806', status: 'warning', criticality: 'high', uptimeHours: 6100,
    cpuModel: 'Intel Xeon D-1541', cpuCores: 8, memoryGb: 32, diskGb: 96000, openPorts: [p(22, 'ssh', 'OpenSSH 8.2'), p(443, 'https', 'DSM web interface'), p(5000, 'http', 'DSM web interface'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp', 'ssh'], tags: ['storage', 'nas', 'backups', 'vlan-100'], firstSeenDaysAgo: 330, lastSeenMinutesAgo: 8, mac: '00:11:32:00:00:81', vlan: '100',
  }),
  A({
    key: 'san-dc-01', hostname: 'san-dc-01', ip: '10.20.0.82', type: 'storage', manufacturer: 'Pure Storage', model: 'FlashArray//X70 R3',
    serial: 'PURE-X70-0082', os: 'Purity//FA', osVersion: '6.6.4', firmware: '6.6.4', status: 'online', criticality: 'critical', uptimeHours: 5200,
    memoryGb: 128, diskGb: 368000, openPorts: [p(443, 'https', 'Pure1 management'), p(3260, 'iscsi', 'iSCSI target'), p(161, 'snmp', undefined, 'udp')],
    sources: ['snmp'], tags: ['storage', 'san', 'tier-0', 'datacenter'], firstSeenDaysAgo: 340, lastSeenMinutesAgo: 2, mac: '24:a9:37:00:00:82', vlan: '100',
  }),

  // ── Unclassified ───────────────────────────────────────────
  A({
    key: 'unknown-40-120', hostname: '10.10.40.120', ip: '10.10.40.120', type: 'unknown', manufacturer: 'Unknown', model: 'Unclassified network device',
    status: 'unknown', criticality: 'medium', memoryGb: 0, openPorts: [p(80, 'http', 'lighttpd 1.4.35'), p(443, 'https', 'lighttpd 1.4.35'), p(8080, 'http', 'GoAhead WebServer')],
    sources: ['network'], tags: ['needs-review', 'unclassified', 'vlan-40'], firstSeenDaysAgo: 12, lastSeenMinutesAgo: 26, mac: '3c:52:82:1a:9f:0e',
  }),
  A({
    key: 'unknown-30-140', hostname: '10.10.30.140', ip: '10.10.30.140', type: 'unknown', manufacturer: 'Unknown', model: 'Unclassified network device',
    status: 'unknown', criticality: 'medium', memoryGb: 0, openPorts: [p(80, 'http', 'Boa HTTPd 0.94'), p(1900, 'upnp', undefined, 'udp')],
    sources: ['network'], tags: ['needs-review', 'unclassified', 'vlan-30'], firstSeenDaysAgo: 2, lastSeenMinutesAgo: 34, mac: 'f4:ec:38:1a:8b:22',
  }),
];

interface SeedFinding {
  key: string;
  title: string;
  description: string;
  severity: Severity;
  category: string;
  remediation: string;
  ageDays: number;
  status?: 'open' | 'resolved';
  resolvedDaysAgo?: number;
}

const SEED_FINDINGS: SeedFinding[] = [
  { key: 'sw-core-01', title: 'Default SNMP community string in use', severity: 'critical', category: 'Configuration', ageDays: 9,
    description: 'sw-core-01 responds to the default read-only community "public". Anyone on the management VLAN can read interface tables, ARP entries and running configuration pointers.',
    remediation: 'Replace "public" with a unique read-only community or move to SNMPv3 authPriv. Restrict UDP/161 to the Sightline collector IP.' },
  { key: 'sw-core-02', title: 'Default SNMP community string in use', severity: 'critical', category: 'Configuration', ageDays: 9,
    description: 'sw-core-02 accepts SNMP queries with the default community "public".',
    remediation: 'Rotate to SNMPv3 authPriv and apply a management ACL for the collector.' },
  { key: 'iot-cam-lobby-01', title: 'Vendor default administrator password', severity: 'critical', category: 'Credentials', ageDays: 21,
    description: 'The lobby PTZ camera still accepts the vendor default password on its web interface.',
    remediation: 'Set a unique 20+ character password, disable the default admin user and require HTTPS only.' },
  { key: 'cloud-web-01', title: 'SSH open to the internet (0.0.0.0/0)', severity: 'critical', category: 'Cloud exposure', ageDays: 3,
    description: 'Security group sg-0f31c8a2 allows TCP/22 from 0.0.0.0/0. The instance is reachable from any internet address.',
    remediation: 'Restrict ingress on TCP/22 to the corporate VPN range or replace SSH with AWS Systems Manager Session Manager.' },
  { key: 'ws-mkt-017', title: 'Windows 10 22H2 is end of support', severity: 'high', category: 'Patch management', ageDays: 34,
    description: 'Windows 10 22H2 stopped receiving security updates in October 2025. This workstation remains on the network with an unsupported OS build.',
    remediation: 'Upgrade the device to Windows 11 or enroll it in Extended Security Updates. Block domain sign-in until migrated.' },
  { key: 'erp-app-01', title: '3 cumulative updates missing on Windows Server 2019', severity: 'high', category: 'Patch management', ageDays: 12,
    description: 'The ERP application server is 3 cumulative updates behind. The latest installed build is 17763.6414.',
    remediation: 'Schedule a maintenance window and install the current Server 2019 cumulative update. Reboot and verify the build.' },
  { key: 'dc-core-01', title: 'LDAP signing is not enforced', severity: 'high', category: 'Configuration', ageDays: 48,
    description: 'The domain controller accepts unsigned LDAP binds, which exposes the directory to relay attacks.',
    remediation: 'Set "Domain controller: LDAP server signing requirements" to Require signing via GPO and audit legacy clients first.' },
  { key: 'monitoring-01', title: 'Grafana administrator password is default', severity: 'high', category: 'Credentials', ageDays: 17,
    description: 'Grafana 11.3.0 on port 3000 accepts the default admin credentials.',
    remediation: 'Change the admin password, enable SSO and restrict port 3000 to the corporate network.' },
  { key: 'db-primary-01', title: 'PostgreSQL 14 reached end of life', severity: 'high', category: 'Patch management', ageDays: 7,
    description: 'PostgreSQL 14 no longer receives security fixes after November 2026. The primary database runs 14.11.',
    remediation: 'Plan an upgrade to PostgreSQL 17 or 18. Test against the replica before promoting.' },
  { key: 'ns-badge', title: 'Unauthenticated management endpoint', severity: 'high', category: 'Configuration', ageDays: 5, status: 'open',
    description: 'The access controller exposes an unauthenticated configuration endpoint on TCP/80 from the whole office VLAN.', remediation: 'Move the controller to an isolated IoT VLAN and require authentication.' },
  { key: 'ws-eng-042', title: 'Browser 4 versions behind with known CVEs', severity: 'high', category: 'Vulnerability', ageDays: 11,
    description: 'A Chromium-based browser is installed at version 126.0.6478.126 with 4 known high-severity CVEs.', remediation: 'Push the current browser build through the software management policy.' },
  { key: 'iot-tv-conf-01', title: 'Telnet service exposed on conference display', severity: 'high', category: 'Configuration', ageDays: 19, status: 'open',
    description: 'The Samsung display accepts unencrypted remote-control commands on legacy ports.',
    remediation: 'Disable the legacy remote-control service, update Tizen firmware and isolate the display on VLAN 40.' },
  { key: 'fw-edge-01', title: 'SSL VPN portal reachable from the internet', severity: 'medium', category: 'Exposure', ageDays: 6,
    description: 'TCP/541 on fw-edge-01 is reachable from the public internet. The portal is not behind MFA for external contractors.',
    remediation: 'Require MFA for all SSL VPN users or move the portal behind the identity-aware proxy.' },
  { key: 'web-edge-01', title: 'TLS 1.0 and TLS 1.1 enabled', severity: 'medium', category: 'Configuration', ageDays: 14,
    description: 'nginx accepts deprecated TLS 1.0 and TLS 1.1 handshakes on the public listener.',
    remediation: 'Set ssl_protocols TLSv1.2 TLSv1.3 in the nginx configuration and reload.' },
  { key: 'nas-hq-01', title: 'Storage volume at 86% capacity', severity: 'medium', category: 'Capacity', ageDays: 2,
    description: 'Volume 1 on nas-hq-01 is 86% full (82.6 TB of 96 TB). Backup jobs may fail when it reaches 90%.',
    remediation: 'Review snapshot retention, archive old backups to cold storage or expand the volume.' },
  { key: 'ap-frankfurt-01', title: 'Access point firmware is 2 releases behind', severity: 'medium', category: 'Patch management', ageDays: 16,
    description: 'UniFi U6-Pro runs firmware 6.6.77. The current release is 7.0.24.',
    remediation: 'Schedule a rolling firmware update from the UniFi controller.' },
  { key: 'ws-hr-003', title: 'BitLocker disk encryption is disabled', severity: 'medium', category: 'Configuration', ageDays: 23,
    description: 'The system drive on ws-hr-003 is not encrypted. HR device loss would expose personal data.',
    remediation: 'Enable BitLocker with TPM protection and escrow the recovery key in Entra ID.' },
  { key: 'cloud-api-01', title: 'IMDSv1 is still allowed', severity: 'medium', category: 'Cloud exposure', ageDays: 4,
    description: 'The EC2 instance metadata service accepts IMDSv1 requests. An SSRF flaw could expose temporary credentials.',
    remediation: 'Set HttpTokens to required (IMDSv2 only) on the instance metadata options.' },
  { key: 'cloud-worker-01', title: 'Security patches pending for 9 days', severity: 'medium', category: 'Patch management', ageDays: 9,
    description: 'The Azure worker VM has 14 pending package updates, including 3 marked security.',
    remediation: 'Run the monthly patch pipeline or enable Azure Automanage patch orchestration.' },
  { key: 'ws-fin-014', title: 'Local administrator account shares password across devices', severity: 'medium', category: 'Credentials', ageDays: 28,
    description: 'The local admin account uses the same password as two other finance workstations.',
    remediation: 'Deploy Windows LAPS to rotate unique local administrator passwords.' },
  { key: 'iot-hvac-01', title: 'Building controller reachable from user VLAN', severity: 'medium', category: 'Network segmentation', ageDays: 10,
    description: 'BACnet traffic from VLAN 30 can reach the HVAC controller on UDP/47808.',
    remediation: 'Apply an ACL that blocks inter-VLAN traffic to 10.10.40.51 except from the building management jump host.' },
  { key: 'gitlab-runner-01', title: 'Docker socket writable by CI jobs', severity: 'medium', category: 'Configuration', ageDays: 18,
    description: 'The runner mounts /var/run/docker.sock into build containers. Any job can control the Docker daemon.',
    remediation: 'Use rootless Docker or a dedicated runner with isolated executors.' },
  { key: 'prn-hq-3f-01', title: 'Black toner at 6%', severity: 'low', category: 'Maintenance', ageDays: 1,
    description: 'The black toner cartridge on prn-hq-3f-01 is at 6%.',
    remediation: 'Replace the black toner cartridge (part 106R04077).' },
  { key: 'sw-access-02', title: 'Unused access ports are still enabled', severity: 'low', category: 'Configuration', ageDays: 40,
    description: '14 access ports on sw-access-02 have no active MAC addresses but remain administratively up on VLAN 40.',
    remediation: 'Shut down unused ports or apply an 802.1X port-authentication policy.' },
  { key: 'san-dc-01', title: 'Unused iSCSI initiator registered', severity: 'low', category: 'Configuration', ageDays: 55,
    description: 'An iSCSI initiator for a decommissioned host is still registered on the SAN.',
    remediation: 'Remove the stale initiator iqn.2016-05.com.example:esx-old-04.' },
  // Resolved history
  { key: 'sw-access-01', title: 'Telnet management enabled on access switch', severity: 'high', category: 'Configuration', ageDays: 62, status: 'resolved', resolvedDaysAgo: 44,
    description: 'Telnet was enabled for management on sw-access-01.', remediation: 'Disabled Telnet and enforced SSHv2.' },
  { key: 'dc-core-02', title: 'SMBv1 protocol enabled', severity: 'critical', category: 'Configuration', ageDays: 70, status: 'resolved', resolvedDaysAgo: 51,
    description: 'The SMBv1 feature was still installed on the secondary domain controller.', remediation: 'Removed the SMBv1 feature and rebooted.' },
  { key: 'ws-sales-009', title: 'Outdated VPN client', severity: 'medium', category: 'Vulnerability', ageDays: 36, status: 'resolved', resolvedDaysAgo: 20,
    description: 'The installed VPN client had a local privilege escalation flaw.', remediation: 'Upgraded to version 7.2.4.' },
  { key: 'cloud-jump-01', title: 'Public IP attached to jump host', severity: 'high', category: 'Cloud exposure', ageDays: 30, status: 'resolved', resolvedDaysAgo: 22,
    description: 'The Azure jump host had a public IP attached directly to its NIC.', remediation: 'Removed the public IP and routed access through Azure Bastion.' },
];

function seedScans(): void {
  const completed = (
    name: string, target: string, profile: string, protocols: Protocol[], hoursAgo: number,
    durationMs: number, discovered: number, updated: number, logs: string[],
  ) => {
    const start = ago({ hours: hoursAgo, minutes: 3 });
    const end = ago({ hours: hoursAgo });
    const scan = createScan({ name, target, profile, mode: 'demo', protocols, credentialIds: [] });
    db.prepare('UPDATE scans SET created_at = ? WHERE id = ?').run(start, scan.id);
    updateScan(scan.id, {
      status: 'completed', progress: 100, phase: 'Completed', discovered, updated, failed: 0, startedAt: start, completedAt: end,
      durationMs, logs: logs.map((message, i): ScanLogEntry => ({
        t: new Date(new Date(start).getTime() + (durationMs * (i + 1)) / (logs.length + 1)).toISOString(),
        message, level: i === logs.length - 1 ? 'success' : 'info',
      })),
    });
  };

  completed(
    'Denver DC — deep inventory', '10.20.0.0/24', 'deep', ['snmp', 'wmi', 'ssh'], 0.3, 194000, 0, 18,
    [
      'Loaded encrypted credential profiles: SNMPv3, WMI service account, Linux SSH key',
      'Probing 254 addresses on TCP 22, 135, 443, 445, 3389, 9100 and UDP 161',
      '23 hosts responded · 18 matched known assets · 5 skipped (no inventory protocol)',
      'Collected OS, hardware, interface and storage facts over SNMP, WMI and SSH',
      'Scan complete · 0 new assets · 18 assets refreshed',
    ],
  );
  completed(
    'HQ user subnet sweep', '10.10.30.0/24', 'windows-wmi', ['snmp', 'wmi', 'ssh'], 2, 118000, 0, 12,
    [
      'Loaded WMI service account for MERIDIAN domain',
      'Probing 254 addresses on Windows RPC, SMB and WMI ports',
      '13 hosts responded · 12 matched existing workstations',
      'Queried Win32_OperatingSystem, Win32_ComputerSystem and Win32_LogicalDisk',
      'Scan complete · 12 assets refreshed',
    ],
  );
  completed(
    'HQ core & edge', '10.10.20.0/24', 'network-snmp', ['snmp', 'ssh'], 4, 96000, 0, 10,
    [
      'Walking standard MIB-II system group on responsive hosts',
      'Identified Cisco Catalyst switches, FortiGate firewall and Catalyst access points',
      'Parsed sysDescr, sysName, sysLocation, sysUpTime and ifDescr',
      'Scan complete · 10 assets refreshed',
    ],
  );
  completed(
    'Cloud posture sync', 'AWS · Azure', 'cloud', ['cloud'], 5, 18400, 0, 4,
    [
      'Authenticating with AWS STS (read-only role) in us-east-1',
      'EC2 DescribeInstances returned 2 running instances',
      'Azure Resource Manager returned 2 virtual machines in eastus',
      'Cloud sync complete · 4 assets refreshed',
    ],
  );
  completed(
    'Print & IoT VLAN sweep', '10.10.40.0/24', 'quick', ['snmp', 'ssh'], 27, 74000, 1, 10,
    [
      'Probing TCP 80, 443, 515, 631, 9100 and UDP 161 across 254 addresses',
      '11 hosts responded · printers identified via IPP and RAW print ports',
      'SNMP sysDescr confirmed Axis cameras, Siemens HVAC and Hanwell sensor',
      '1 new unclassified device found at 10.10.40.120',
      'Scan complete · 1 asset discovered · 10 assets refreshed',
    ],
  );
  completed(
    'Frankfurt branch discovery', '172.16.5.0/24', 'deep', ['snmp', 'wmi', 'ssh'], 49, 62000, 0, 5,
    [
      'Loaded branch SNMP community profile',
      'Probed 254 addresses through site-to-site tunnel',
      '6 hosts responded · 5 matched assets',
      'Scan complete · 5 assets refreshed',
    ],
  );
  // A failed scan for realistic error handling history.
  {
    const start = ago({ days: 2, hours: 1 });
    const scan = createScan({ name: 'Guest Wi-Fi range', target: '192.168.50.0/24', profile: 'quick', mode: 'demo', protocols: ['snmp'], credentialIds: [] });
    db.prepare('UPDATE scans SET created_at = ? WHERE id = ?').run(start, scan.id);
    updateScan(scan.id, {
      status: 'failed', progress: 34, phase: 'Failed', discovered: 0, updated: 0, failed: 1, startedAt: start, completedAt: ago({ days: 2 }),
      durationMs: 42000, error: 'No route to host: 192.168.50.1. Check the VPN tunnel or run the scan from a collector on that network.',
      logs: [
        { t: start, message: 'Starting network probe on 192.168.50.0/24', level: 'info' },
        { t: ago({ days: 2, hours: 0, minutes: 44 }), message: 'Gateway 192.168.50.1 did not respond to ICMP or TCP probes', level: 'warn' },
        { t: ago({ days: 2 }), message: 'No route to host: 192.168.50.1. Scan aborted.', level: 'error' },
      ],
    });
  }

  // Schedules
  createSchedule({
    name: 'HQ user subnet — nightly inventory', target: '10.10.30.0/24', profile: 'windows-wmi', mode: 'live', protocols: ['snmp', 'wmi', 'ssh'],
    cadence: 'daily', nextRun: fromNow({ days: 1, hours: 2 }), isDemo: true,
  });
  createSchedule({
    name: 'Denver DC servers — 6-hour refresh', target: '10.20.0.0/24', profile: 'deep', mode: 'live', protocols: ['snmp', 'wmi', 'ssh'],
    cadence: 'daily', nextRun: fromNow({ hours: 4 }), isDemo: true,
  });
  createSchedule({
    name: 'Print & IoT VLAN — weekly', target: '10.10.40.0/24', profile: 'quick', mode: 'live', protocols: ['snmp', 'ssh'],
    cadence: 'weekly', nextRun: fromNow({ days: 5 }), isDemo: true,
  });
  createSchedule({
    name: 'Frankfurt branch — daily', target: '172.16.5.0/24', profile: 'deep', mode: 'live', protocols: ['snmp', 'wmi', 'ssh'],
    cadence: 'daily', nextRun: fromNow({ hours: 9 }), isDemo: true,
  });
}

export function seedIfEmpty(): boolean {
  const counts = getDataCounts();
  if (counts.assets > 0 || counts.scans > 0) return false;

  // Sample cloud accounts (clearly marked as sample; replace with real credentials to sync).
  const aws = createCloudAccount({
    provider: 'aws', name: 'AWS Production', accountId: '4821-9037-1156', regions: ['us-east-1', 'us-west-2'],
    summary: 'Read-only role · SightlineInventory', meta: { accessKeyHint: 'AKIA••••7Q2D' },
    secret: { sample: 'true' }, status: 'sample', assetCount: 2, lastSync: ago({ minutes: 14 }), isDemo: true,
  });
  const azure = createCloudAccount({
    provider: 'azure', name: 'Azure Core', accountId: 'b7e4c9a2-1f3d-4c8e-9a21-7d6e5f4c3b2a', regions: ['eastus'],
    summary: 'Reader · App registration', meta: { tenantId: '8f2c1d44-6b7a-4e90-9c11-3a5b7c9d1e2f', clientId: 'c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f', subscriptionId: 'b7e4c9a2-1f3d-4c8e-9a21-7d6e5f4c3b2a' },
    secret: { sample: 'true' }, status: 'sample', assetCount: 2, lastSync: ago({ minutes: 14 }), isDemo: true,
  });

  const idByKey = new Map<string, string>();
  for (const a of SEED_ASSETS) {
    const info = SUBNET_INFO.find((s) => a.ip?.startsWith(s.prefix));
    const { key, firstSeenDaysAgo, lastSeenMinutesAgo, ...rest } = a;
    const input: AssetInput = { ...rest };
    if (info) {
      input.subnet = info.subnet;
      input.vlan = input.vlan ?? info.vlan;
      input.gateway = info.gateway;
      input.location = input.location ?? info.location;
    }
    if (a.cloudProvider === 'aws') input.cloudAccountId = aws.id;
    if (a.cloudProvider === 'azure') input.cloudAccountId = azure.id;
    if (a.cloudProvider && a.cloudRegion && !input.location) {
      const label = a.cloudProvider === 'aws' ? 'AWS' : a.cloudProvider === 'azure' ? 'Azure' : 'GCP';
      input.location = `${label} · ${a.cloudRegion}`;
    }
    const source = input.sources?.[0] ?? 'network';
    if (input.cloudAccountId && input.sources) input.sources = input.sources.filter((s) => s !== 'cloud') as any;
    if (input.cloudAccountId && input.sources) input.sources.push('cloud');
    const { asset } = upsertDiscoveredAsset(input, 'manual', null, { isDemo: true });
    // Replace seeded source list with the exact intended list, and fix visibility times.
    db.prepare('UPDATE assets SET sources = ?, first_seen = ?, last_seen = ?, is_demo = 1 WHERE id = ?').run(
      JSON.stringify(a.sources ?? [source]), ago({ days: firstSeenDaysAgo }), ago({ minutes: lastSeenMinutesAgo }), asset.id,
    );
    idByKey.set(key, asset.id);
  }
  // Fix unknown key used in the HID badge finding.
  idByKey.set('ns-badge', idByKey.get('iot-badge-01')!);

  // Credentials (sample profiles for the demo workspace).
  createCredential({
    name: 'Core switching — SNMPv2c', protocol: 'snmp', kind: 'snmp_v2c', hostHint: '10.10.20.0/24', username: null,
    summary: 'Community · ••••••-demo', meta: { port: '161' }, secret: { community: 'sightline-ro-demo' }, isDemo: true,
  });
  createCredential({
    name: 'Denver DC — SNMPv3 authPriv', protocol: 'snmp', kind: 'snmp_v3', hostHint: '10.20.0.0/24', username: 'sightline',
    summary: 'SHA-256 / AES-128 · authPriv', meta: { securityLevel: 'authPriv', authProtocol: 'sha256', privProtocol: 'aes128', port: '161' },
    secret: { authKey: 'demo-auth-key', privKey: 'demo-priv-key' }, isDemo: true,
  });
  createCredential({
    name: 'Linux fleet — SSH key', protocol: 'ssh', kind: 'ssh_key', hostHint: '10.20.0.0/24', username: 'inventory',
    summary: 'Ed25519 key · no passphrase', meta: { port: '22' }, secret: { privateKey: 'DEMO-PRIVATE-KEY', passphrase: '' }, isDemo: true,
  });
  createCredential({
    name: 'Windows fleet — WMI', protocol: 'wmi', kind: 'wmi', hostHint: '10.10.30.0/24', username: 'svc_inventory',
    summary: 'Domain MERIDIAN · least privilege', meta: { domain: 'MERIDIAN' }, secret: { password: 'demo-password' }, isDemo: true,
  });
  db.prepare("UPDATE credentials SET last_test_status = 'ok', last_test_message = ?, last_used_at = ? WHERE protocol = 'snmp'").run('SNMP agent replied in 18 ms', ago({ minutes: 18 }));
  db.prepare("UPDATE credentials SET last_test_status = 'ok', last_test_message = ?, last_used_at = ? WHERE protocol = 'ssh'").run('SSH handshake succeeded · OpenSSH 8.9p1', ago({ minutes: 18 }));
  db.prepare("UPDATE credentials SET last_test_status = 'ok', last_test_message = ?, last_used_at = ? WHERE protocol = 'wmi'").run('WMI query returned Win32_OperatingSystem in 142 ms', ago({ minutes: 18 }));

  // Findings
  let fi = 0;
  for (const f of SEED_FINDINGS) {
    fi += 1;
    const assetId = idByKey.get(f.key);
    if (!assetId) continue;
    createFinding({
      id: `fnd_seed_${String(fi).padStart(3, '0')}`,
      assetId, title: f.title, description: f.description, severity: f.severity, category: f.category, remediation: f.remediation,
      status: f.status ?? 'open', detectedAt: ago({ days: f.ageDays }),
      resolvedAt: f.status === 'resolved' ? ago({ days: f.resolvedDaysAgo ?? 1 }) : null,
    });
  }

  // Scan history must be inserted after assets so that scan updates don't clash.
  seedScans();

  // Activity feed
  addActivity('scan', 'Denver DC deep inventory completed', '18 assets refreshed · 0 new · 3 min 14 s', null, ago({ minutes: 18 }));
  addActivity('cloud', 'Cloud accounts synced', 'AWS Production & Azure Core · 4 instances refreshed', null, ago({ minutes: 14 }));
  addActivity('finding', 'Critical finding on cloud-web-01', 'SSH open to the internet (0.0.0.0/0)', idByKey.get('cloud-web-01')!, ago({ hours: 3 }));
  addActivity('scan', 'HQ user subnet sweep completed', '12 workstations refreshed · 0 new', null, ago({ hours: 2 }));
  addActivity('discovery', 'Unclassified device found', '10.10.30.140 responded on HTTP and UPnP · needs review', idByKey.get('unknown-30-140')!, ago({ hours: 6, minutes: 10 }));
  addActivity('finding', 'PostgreSQL 14 end-of-life flagged', 'db-primary-01 runs PostgreSQL 14.11', idByKey.get('db-primary-01')!, ago({ hours: 7 }));
  addActivity('scan', 'HQ core & edge finished', '10 switches, firewalls and access points refreshed', null, ago({ hours: 4 }));
  addActivity('discovery', 'New device discovered', '10.10.40.120 · lighttpd web server on the print & IoT VLAN', idByKey.get('unknown-40-120')!, ago({ days: 1, hours: 2 }));
  addActivity('finding', 'Toner low on prn-hq-3f-01', 'Black toner at 6%', idByKey.get('prn-hq-3f-01')!, ago({ days: 1, hours: 4 }));
  addActivity('finding', 'Resolved: Public IP removed from cloud-jump-01', 'Now reachable only through Azure Bastion', idByKey.get('cloud-jump-01')!, ago({ days: 1, hours: 8 }));
  addActivity('scan', 'Frankfurt branch discovery completed', '5 assets refreshed', null, ago({ days: 2, hours: 1 }));
  addActivity('scan', 'Guest Wi-Fi range scan failed', 'No route to host: 192.168.50.1', null, ago({ days: 2, hours: 2 }));

  return true;
}
