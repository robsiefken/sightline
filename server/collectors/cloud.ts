import crypto from 'node:crypto';
import {
  DescribeInstancesCommand,
  DescribeSecurityGroupsCommand,
  EC2Client,
  type Instance,
  type SecurityGroup,
} from '@aws-sdk/client-ec2';
import type { AssetInput, AssetType, CloudProvider, PortInfo, Severity } from '../../shared/types';

interface CloudFact extends AssetInput {
  hostname: string;
  ip: string | null;
  type: AssetType;
  externalId: string;
}

interface CloudFindingInput {
  externalId: string;
  title: string;
  description: string;
  severity: Severity;
  category: string;
  remediation: string;
}

interface CloudCollectResult {
  facts: CloudFact[];
  findings: CloudFindingInput[];
  notes: string[];
}

const EXPOSED_PORT_SERVICES: Record<number, { service: string; severity: Severity; risk: string }> = {
  21: { service: 'ftp', severity: 'high', risk: 'unencrypted file transfer' },
  22: { service: 'ssh', severity: 'critical', risk: 'remote shell access' },
  23: { service: 'telnet', severity: 'critical', risk: 'unencrypted remote shell' },
  25: { service: 'smtp', severity: 'medium', risk: 'mail relay' },
  80: { service: 'http', severity: 'medium', risk: 'unencrypted web traffic' },
  443: { service: 'https', severity: 'low', risk: 'public web service' },
  445: { service: 'microsoft-ds', severity: 'critical', risk: 'file sharing' },
  1433: { service: 'ms-sql', severity: 'critical', risk: 'database access' },
  3306: { service: 'mysql', severity: 'critical', risk: 'database access' },
  3389: { service: 'ms-wbt-server', severity: 'critical', risk: 'remote desktop' },
  5432: { service: 'postgresql', severity: 'critical', risk: 'database access' },
  5985: { service: 'wsman', severity: 'high', risk: 'remote management' },
  6379: { service: 'redis', severity: 'critical', risk: 'in-memory database access' },
  8080: { service: 'http-alt', severity: 'medium', risk: 'web admin service' },
  8443: { service: 'https-alt', severity: 'medium', risk: 'web admin service' },
  9200: { service: 'elasticsearch', severity: 'critical', risk: 'search cluster API' },
  27017: { service: 'mongodb', severity: 'critical', risk: 'database access' },
};

function tagValue(tags: Record<string, string> | undefined, names: string[]): string | null {
  if (!tags) return null;
  for (const [key, value] of Object.entries(tags)) {
    if (names.some((n) => n.toLowerCase() === key.toLowerCase())) return value;
  }
  return null;
}

function environmentTag(tags: Record<string, string> | undefined): { tagList: string[]; criticality: 'high' | 'medium' } {
  const env = tagValue(tags, ['env', 'environment', 'stage']);
  const list = env ? [`env:${env.toLowerCase()}`] : [];
  const prod = env ? /prod|production|prd/i.test(env) : false;
  return { tagList: list, criticality: prod ? 'high' : 'medium' };
}

// ── AWS ──────────────────────────────────────────────────────

async function collectAws(config: Record<string, string>, regions: string[], accountId: string): Promise<CloudCollectResult> {
  const accessKeyId = config.accessKeyId;
  const secretAccessKey = config.secretAccessKey;
  if (!accessKeyId || !secretAccessKey) throw new Error('AWS needs an access key ID and secret access key.');
  const regionList = regions.length ? regions : ['us-east-1'];
  const facts: CloudFact[] = [];
  const findings: CloudFindingInput[] = [];
  const notes: string[] = [];
  let succeeded = 0;

  for (const region of regionList) {
    const client = new EC2Client({
      region,
      credentials: { accessKeyId, secretAccessKey, ...(config.sessionToken ? { sessionToken: config.sessionToken } : {}) },
      requestHandler: { requestTimeout: 20000, connectionTimeout: 8000 },
      maxAttempts: 2,
    });
    try {
      const instances: Instance[] = [];
      let nextToken: string | undefined;
      do {
        const res = await client.send(new DescribeInstancesCommand({ NextToken: nextToken, MaxResults: 500 }));
        for (const reservation of res.Reservations ?? []) instances.push(...(reservation.Instances ?? []));
        nextToken = res.NextToken;
      } while (nextToken);

      // Look up security groups for internet-exposed ports.
      const groupIds = Array.from(new Set(instances.flatMap((i) => (i.SecurityGroups ?? []).map((g) => g.GroupId).filter(Boolean) as string[])));
      const groupMap = new Map<string, SecurityGroup>();
      for (let i = 0; i < groupIds.length; i += 80) {
        const res = await client.send(new DescribeSecurityGroupsCommand({ GroupIds: groupIds.slice(i, i + 80) }));
        for (const group of res.SecurityGroups ?? []) if (group.GroupId) groupMap.set(group.GroupId, group);
      }

      for (const inst of instances) {
        const state = inst.State?.Name ?? 'unknown';
        if (state === 'terminated' || state === 'shutting-down') continue;
        const instanceId = inst.InstanceId ?? crypto.randomUUID();
        const nameTag = (inst.Tags ?? []).find((t) => t.Key === 'Name')?.Value;
        const hostname = nameTag || instanceId;
        const tagsObj: Record<string, string> = {};
        for (const t of inst.Tags ?? []) if (t.Key && t.Value) tagsObj[t.Key] = t.Value;
        const env = environmentTag(tagsObj);
        const platform = inst.PlatformDetails ?? (/windows/i.test(inst.Platform ?? '') ? 'Windows' : 'Linux/UNIX');
        const isWindows = /windows/i.test(platform);
        const openPorts: PortInfo[] = [];
        for (const sg of inst.SecurityGroups ?? []) {
          const group = sg.GroupId ? groupMap.get(sg.GroupId) : undefined;
          if (group) openPorts.push(...publicPortsFromAwsGroup(group));
        }
        const deduped = dedupePorts(openPorts).slice(0, 12);
        const exposed = deduped.filter((p) => p.exposed && EXPOSED_PORT_SERVICES[p.port]);
        for (const port of exposed) {
          const risk = EXPOSED_PORT_SERVICES[port.port];
          findings.push({
            externalId: `aws:${instanceId}`,
            title: `Port ${port.port} (${risk.service}) open to the internet`,
            description: `${hostname} in ${region} allows inbound ${port.protocol.toUpperCase()}/${port.port} from the whole internet (0.0.0.0/0 or ::/0). This exposes ${risk.risk}.`,
            severity: risk.severity,
            category: 'Cloud exposure',
            remediation: `Restrict the security group rule on ${hostname} to known CIDR ranges or a VPN, or put the service behind a load balancer or private endpoint.`,
          });
        }
        const vcpuCount = (inst.CpuOptions?.CoreCount ?? 0) * (inst.CpuOptions?.ThreadsPerCore ?? 1);
        facts.push({
          hostname,
          ip: inst.PublicIpAddress ?? inst.PrivateIpAddress ?? inst.Ipv6Address ?? null,
          type: 'server',
          externalId: `aws:${instanceId}`,
          manufacturer: isWindows ? 'Amazon Web Services' : 'Amazon',
          model: inst.InstanceType ?? null,
          serial: instanceId,
          os: isWindows ? 'Windows Server' : platform.includes('Linux') ? 'Linux' : platform,
          osVersion: null,
          status: state === 'running' ? 'online' : state === 'stopped' ? 'offline' : 'warning',
          criticality: env.criticality,
          cpuCores: vcpuCount > 0 ? vcpuCount : null,
          memoryGb: null,
          diskGb: null,
          openPorts: deduped,
          tags: ['aws', region, ...env.tagList],
          sources: ['cloud'],
          cloudProvider: 'aws',
          cloudRegion: region,
          cloudAccountId: accountId,
          instanceType: inst.InstanceType ?? null,
          location: `AWS · ${region}`,
          subnet: inst.SubnetId ?? null,
          vlan: inst.VpcId ?? null,
          gateway: null,
          notes: inst.PrivateIpAddress ? `Private IP: ${inst.PrivateIpAddress}${inst.PublicIpAddress ? ' · Public IP assigned' : ''}` : '',
          uptimeHours: null,
        });
      }
      notes.push(`${region}: ${instances.length} EC2 instance${instances.length === 1 ? '' : 's'} returned`);
      succeeded += 1;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      notes.push(`${region}: ${message}`);
    }
  }
  if (!succeeded) {
    throw new Error(`AWS request failed in every region. ${notes.join(' ')} — check the access key, secret key and read-only EC2 permissions (ec2:DescribeInstances, ec2:DescribeSecurityGroups).`);
  }
  return { facts, findings, notes };
}

function publicPortsFromAwsGroup(group: SecurityGroup): PortInfo[] {
  const ports: PortInfo[] = [];
  for (const perm of group.IpPermissions ?? []) {
    const openToWorld = (perm.IpRanges ?? []).some((r) => r.CidrIp === '0.0.0.0/0') || (perm.Ipv6Ranges ?? []).some((r) => r.CidrIpv6 === '::/0');
    if (!openToWorld) continue;
    const from = perm.FromPort ?? -1;
    const to = perm.ToPort ?? -1;
    if (from === -1 || (from === 0 && to === 0)) continue; // "all traffic" rules are summarized by the caller's other rules
    const protocol: 'tcp' | 'udp' = perm.IpProtocol === 'udp' ? 'udp' : 'tcp';
    const upper = Math.min(to === -1 ? from : to, from + 24);
    for (let port = from; port <= upper; port += 1) {
      if (!EXPOSED_PORT_SERVICES[port] && port !== from) continue;
      ports.push({ port, protocol, service: EXPOSED_PORT_SERVICES[port]?.service ?? 'tcp', product: '0.0.0.0/0', exposed: true });
    }
  }
  return ports;
}

// ── Azure ────────────────────────────────────────────────────

interface ArmVm {
  id: string;
  name: string;
  location: string;
  tags?: Record<string, string>;
  properties?: {
    vmId?: string;
    hardwareProfile?: { vmSize?: string };
    storageProfile?: { osDisk?: { osType?: string; diskSizeGB?: number }; imageReference?: { offer?: string; sku?: string } };
    osProfile?: { computerName?: string };
    networkProfile?: { networkInterfaces?: { id: string; properties?: { primary?: boolean } }[] };
  };
}

interface ArmNic {
  id: string;
  properties?: {
    ipConfigurations?: {
      properties?: { privateIPAddress?: string; publicIPAddress?: { id?: string }; primary?: boolean };
    }[];
  };
}

async function collectAzure(config: Record<string, string>, regions: string[], accountId: string): Promise<CloudCollectResult> {
  const { tenantId, clientId, clientSecret, subscriptionId } = config;
  if (!tenantId || !clientId || !clientSecret || !subscriptionId) throw new Error('Azure needs tenant ID, client ID, client secret and subscription ID.');
  const tokenRes = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret, scope: 'https://management.azure.com/.default',
    }),
  });
  if (!tokenRes.ok) {
    const text = await tokenRes.text();
    throw new Error(`Azure sign-in failed (${tokenRes.status}). Check tenant ID, client ID and client secret. ${text.slice(0, 200)}`);
  }
  const token = ((await tokenRes.json()) as { access_token?: string }).access_token;
  if (!token) throw new Error('Azure sign-in did not return an access token.');

  const arm = async <T>(path: string): Promise<T> => {
    const res = await fetch(`https://management.azure.com${path}`, { headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Azure Resource Manager returned ${res.status}: ${text.slice(0, 240)}`);
    }
    return (await res.json()) as T;
  };

  const sub = encodeURIComponent(subscriptionId);
  const [vmRes, nicRes, pipRes] = await Promise.all([
    arm<{ value: ArmVm[] }>(`/subscriptions/${sub}/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01`),
    arm<{ value: ArmNic[] }>(`/subscriptions/${sub}/providers/Microsoft.Network/networkInterfaces?api-version=2024-05-01`),
    arm<{ value: { id: string; properties?: { ipAddress?: string } }[] }>(`/subscriptions/${sub}/providers/Microsoft.Network/publicIPAddresses?api-version=2024-05-01`),
  ]);
  const nicMap = new Map(nicRes.value.map((n) => [n.id.toLowerCase(), n]));
  const pipMap = new Map(pipRes.value.map((p) => [p.id.toLowerCase(), p.properties?.ipAddress ?? null]));
  const regionFilter = regions.map((r) => r.toLowerCase());
  const facts: CloudFact[] = [];
  const findings: CloudFindingInput[] = [];
  const notes: string[] = [];

  for (const vm of vmRes.value) {
    if (regionFilter.length && !regionFilter.includes(vm.location.toLowerCase())) continue;
    const props = vm.properties ?? {};
    const osType = props.storageProfile?.osDisk?.osType ?? (/windows/i.test(props.storageProfile?.imageReference?.offer ?? '') ? 'Windows' : 'Linux');
    const isWindows = /windows/i.test(osType);
    const nics = (props.networkProfile?.networkInterfaces ?? [])
      .map((n) => nicMap.get(n.id.toLowerCase()))
      .filter(Boolean) as ArmNic[];
    const primaryNic = nics.find((n) => n.properties?.ipConfigurations?.some((c) => c.properties?.primary)) ?? nics[0];
    const ipConfigs = primaryNic?.properties?.ipConfigurations ?? [];
    const primaryIp = ipConfigs.find((c) => c.properties?.primary) ?? ipConfigs[0];
    const privateIp = primaryIp?.properties?.privateIPAddress ?? null;
    const publicIpId = primaryIp?.properties?.publicIPAddress?.id;
    const publicIp = publicIpId ? pipMap.get(publicIpId.toLowerCase()) ?? null : null;
    const tags = vm.tags ?? {};
    const env = environmentTag(tags);
    const externalId = vm.id;
    const size = props.hardwareProfile?.vmSize ?? null;
    const hostname = vm.name;
    if (publicIp) {
      findings.push({
        externalId,
        title: 'Virtual machine has a public IP address',
        description: `${hostname} (${vm.location}) has public IP ${publicIp}. Internet-facing virtual machines increase the attack surface.`,
        severity: 'high',
        category: 'Cloud exposure',
        remediation: 'Use Azure Bastion, a VPN or a load balancer with a private endpoint. Remove the public IP from the NIC if direct access is not required.',
      });
    }
    facts.push({
      hostname,
      ip: publicIp ?? privateIp,
      type: 'server',
      externalId,
      manufacturer: 'Microsoft Azure',
      model: size,
      serial: props.vmId ?? vm.name,
      os: isWindows ? 'Windows Server' : osType === 'Linux' ? 'Linux' : osType,
      osVersion: props.storageProfile?.imageReference?.sku ?? props.storageProfile?.imageReference?.offer ?? null,
      status: 'online',
      criticality: env.criticality,
      diskGb: props.storageProfile?.osDisk?.diskSizeGB ?? null,
      openPorts: [],
      tags: ['azure', vm.location, ...env.tagList],
      sources: ['cloud'],
      cloudProvider: 'azure',
      cloudRegion: vm.location,
      cloudAccountId: accountId,
      instanceType: size,
      location: `Azure · ${vm.location}`,
      subnet: null,
      vlan: null,
      gateway: null,
      notes: privateIp ? `Private IP: ${privateIp}${publicIp ? ` · Public IP: ${publicIp}` : ''}` : '',
      uptimeHours: null,
    });
  }
  notes.push(`${vmRes.value.length} virtual machine${vmRes.value.length === 1 ? '' : 's'} returned from subscription ${subscriptionId.slice(0, 8)}…`);
  return { facts, findings, notes };
}

// ── Google Cloud ─────────────────────────────────────────────

interface GcpInstance {
  id?: string;
  name?: string;
  machineType?: string;
  zone?: string;
  status?: string;
  labels?: Record<string, string>;
  tags?: { items?: string[] };
  networkInterfaces?: { networkIP?: string; accessConfigs?: { natIP?: string }[] }[];
  disks?: { diskSizeGb?: string; licenses?: string[] }[];
}

function base64url(input: string | Buffer): string {
  return Buffer.from(input).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

async function collectGcp(config: Record<string, string>, _regions: string[], accountId: string): Promise<CloudCollectResult> {
  let sa: { client_email?: string; private_key?: string; project_id?: string; token_uri?: string };
  try {
    sa = typeof config.serviceAccountJson === 'string' ? JSON.parse(config.serviceAccountJson) : config.serviceAccountJson ?? {};
  } catch {
    throw new Error('GCP service account key is not valid JSON. Paste the full contents of the downloaded JSON key file.');
  }
  if (!sa.client_email || !sa.private_key) throw new Error('GCP service account key is missing client_email or private_key.');
  const projectId = config.projectId || sa.project_id;
  if (!projectId) throw new Error('GCP needs a project ID.');

  const now = Math.floor(Date.now() / 1000);
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = base64url(JSON.stringify({
    iss: sa.client_email, scope: 'https://www.googleapis.com/auth/compute.readonly',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600,
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(`${header}.${claim}`);
  const signature = signer.sign(sa.private_key, 'base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  const assertion = `${header}.${claim}.${signature}`;

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }),
  });
  if (!tokenRes.ok) {
    const text = await tokenRes.text();
    throw new Error(`Google sign-in failed (${tokenRes.status}). Check the service account key. ${text.slice(0, 200)}`);
  }
  const token = ((await tokenRes.json()) as { access_token?: string }).access_token;
  if (!token) throw new Error('Google sign-in did not return an access token.');

  const facts: CloudFact[] = [];
  const findings: CloudFindingInput[] = [];
  const notes: string[] = [];
  let pageToken = '';
  let total = 0;
  do {
    const url = `https://compute.googleapis.com/compute/v1/projects/${encodeURIComponent(projectId)}/aggregated/instances?maxResults=500${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ''}`;
    const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Google Compute API returned ${res.status}: ${text.slice(0, 260)}`);
    }
    const data = (await res.json()) as { items?: Record<string, { instances?: GcpInstance[] }>; nextPageToken?: string };
    for (const [zoneKey, scope] of Object.entries(data.items ?? {})) {
      const zone = zoneKey.split('/').pop() ?? zoneKey;
      for (const inst of scope.instances ?? []) {
        total += 1;
        const id = inst.id ?? crypto.randomUUID();
        const name = inst.name ?? `gce-${id}`;
        const machineType = inst.machineType?.split('/').pop() ?? null;
        const natIp = inst.networkInterfaces?.[0]?.accessConfigs?.find((a) => a.natIP)?.natIP ?? null;
        const privateIp = inst.networkInterfaces?.[0]?.networkIP ?? null;
        const licenseText = (inst.disks ?? []).flatMap((d) => d.licenses ?? []).join(' ');
        const isWindows = /windows/i.test(licenseText) || /windows/i.test(name);
        const env = environmentTag({ ...(inst.labels ?? {}), ...(inst.tags?.items?.length ? { env: inst.tags.items[0] } : {}) });
        const externalId = `gcp:${projectId}/${zone}/${name}`;
        const diskGb = (inst.disks ?? []).reduce((sum, d) => sum + (Number(d.diskSizeGb) || 0), 0);
        const running = /RUNNING/i.test(inst.status ?? '');
        if (natIp) {
          findings.push({
            externalId,
            title: 'Compute instance has an external IP address',
            description: `${name} in ${zone} has external IP ${natIp}. Confirm firewall rules do not expose management ports to 0.0.0.0/0.`,
            severity: 'medium',
            category: 'Cloud exposure',
            remediation: 'Remove the external IP and use Identity-Aware Proxy, Cloud VPN or a private Service Connect endpoint for management access.',
          });
        }
        facts.push({
          hostname: name,
          ip: natIp ?? privateIp,
          type: 'server',
          externalId,
          manufacturer: 'Google Cloud',
          model: machineType,
          serial: String(id),
          os: isWindows ? 'Windows Server' : 'Linux',
          osVersion: null,
          status: running ? 'online' : 'offline',
          criticality: env.criticality,
          diskGb: diskGb > 0 ? diskGb : null,
          openPorts: [],
          tags: ['gcp', zone, ...env.tagList, ...(inst.labels?.app ? [`app:${inst.labels.app}`] : [])],
          sources: ['cloud'],
          cloudProvider: 'gcp',
          cloudRegion: zone,
          cloudAccountId: accountId,
          instanceType: machineType,
          location: `GCP · ${zone}`,
          subnet: null,
          vlan: null,
          gateway: null,
          notes: privateIp ? `Private IP: ${privateIp}${natIp ? ` · External IP: ${natIp}` : ''}` : '',
          uptimeHours: null,
        });
      }
    }
    pageToken = data.nextPageToken ?? '';
  } while (pageToken);
  notes.push(`${total} Compute Engine instance${total === 1 ? '' : 's'} returned from project ${projectId}`);
  return { facts, findings, notes };
}

function dedupePorts(ports: PortInfo[]): PortInfo[] {
  const seen = new Set<string>();
  const out: PortInfo[] = [];
  for (const p of ports) {
    const key = `${p.protocol}:${p.port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
  }
  return out;
}

export async function collectCloud(
  provider: CloudProvider,
  config: Record<string, string>,
  regions: string[],
  accountId: string,
): Promise<CloudCollectResult> {
  if (provider === 'aws') return collectAws(config, regions, accountId);
  if (provider === 'azure') return collectAzure(config, regions, accountId);
  if (provider === 'gcp') return collectGcp(config, regions, accountId);
  throw new Error(`Unsupported cloud provider: ${provider}`);
}

export function formatMissingCloudResourceNote(summary: { total: number; keptManual: number; pendingOffline: number }): string {
  if (!summary.total) return '';
  const markedOffline = summary.total - summary.keptManual;
  const keptWithoutPending = summary.keptManual - summary.pendingOffline;
  const parts: string[] = [];
  if (markedOffline > 0) {
    parts.push(summary.total === markedOffline ? 'marked offline' : `${markedOffline} marked offline`);
  }
  if (summary.pendingOffline > 0) {
    const label = `offline change${summary.pendingOffline === 1 ? '' : 's'} pending`;
    parts.push(summary.total === summary.pendingOffline ? label : `${summary.pendingOffline} ${label}`);
  }
  if (keptWithoutPending > 0) {
    const label = `manual status${keptWithoutPending === 1 ? '' : 'es'} kept, not marked offline`;
    parts.push(summary.total === keptWithoutPending ? label : `${keptWithoutPending} ${label}`);
  }
  return `${summary.total} resource${summary.total === 1 ? '' : 's'} no longer returned · ${parts.join(' · ')}`;
}
