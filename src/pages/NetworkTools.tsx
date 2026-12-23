import { useMemo, useState, type FormEvent } from 'react';
import {
  Activity, CheckCircle2, Clock, FileText, Globe, Link, MapPin, Network, RotateCcw, Route, Search, Server, Terminal, Users, XCircle, ZoomIn, ZoomOut,
} from 'lucide-react';
import { apiGet, apiPost, formatDateTime, pluralize } from '../lib/api';
import { isValidHostTarget } from '../../shared/network';
import { Field, InlineNotice, Modal, Spinner, cx } from '../components/ui';
import { TerminalShellModal, type TerminalShellKind } from '../components/TerminalShellModal';
import { useAppActions } from '../lib/app-context';

interface DnsResult {
  ok: boolean;
  host: string;
  addresses: { address: string; family: number }[];
  reverse: string[];
  durationMs: number;
  error?: string;
}

interface PortResult {
  ok: boolean;
  host: string;
  port: number;
  open: boolean;
  durationMs: number;
  error?: string;
}

interface PingResult {
  ok: boolean;
  host: string;
  sent: number;
  received: number;
  lossPercent: number;
  minMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  durationMs: number;
  raw: string;
  error?: string;
}

interface HopGeo {
  latitude: number;
  longitude: number;
  city: string | null;
  region: string | null;
  country: string | null;
  countryCode: string | null;
  isp: string | null;
  org: string | null;
}

interface TraceHop {
  hop: number;
  host: string | null;
  timesMs: (number | null)[];
  geo?: HopGeo | null;
}

interface TracerouteResult {
  ok: boolean;
  host: string;
  hops: TraceHop[];
  reached: boolean;
  durationMs: number;
  raw: string;
  error?: string;
}

interface UrlResult {
  ok: boolean;
  url: string;
  finalUrl: string | null;
  status: number | null;
  statusText: string | null;
  up: boolean;
  responseMs: number;
  durationMs: number;
  error?: string;
}

interface WhoisResult {
  ok: boolean;
  query: string;
  type: 'domain' | 'ip';
  name: string | null;
  registrar: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  expiresAt: string | null;
  statuses: string[];
  nameservers: string[];
  network: string | null;
  country: string | null;
  durationMs: number;
  error?: string;
}

type ToolId = 'dns' | 'url' | 'whois' | 'port' | 'ping' | 'traceroute' | 'contacts';

interface ShellCredential {
  id: string;
  name: string;
  hostHint: string | null;
}

const shellCredentialLabel = (credential: ShellCredential) => `${credential.name}${credential.hostHint ? ` · ${credential.hostHint}` : ''}`;

const TOOLS: { id: ToolId; label: string; description: string; icon: typeof Search }[] = [
  { id: 'dns', label: 'DNS lookup', description: 'Find IP addresses for a host name.', icon: Search },
  { id: 'url', label: 'URL status', description: 'Check HTTP status and response time.', icon: Link },
  { id: 'whois', label: 'WHOIS lookup', description: 'Look up domain registration or IP network details.', icon: FileText },
  { id: 'port', label: 'TCP port check', description: 'Test if a TCP port accepts a connection.', icon: Server },
  { id: 'ping', label: 'Ping test', description: 'Send ICMP echo requests and measure reply time.', icon: Activity },
  { id: 'traceroute', label: 'Visual traceroute', description: 'Trace and map the network path to a host.', icon: Route },
  { id: 'contacts', label: 'Shared Contacts', description: 'Open the Google Workspace Shared Contacts Manager.', icon: Users },
];

const MAP_WIDTH = 1000;
const MAP_HEIGHT = 500;
const MAP_ZOOM_MIN = 1;
const MAP_ZOOM_MAX = 5;

// Simplified continent shapes as [longitude, latitude] points. The map is a schematic, not a survey map.
const MAP_LAND: [number, number][][] = [
  [[-168, 65], [-140, 70], [-110, 72], [-85, 70], [-62, 60], [-55, 48], [-66, 44], [-70, 32], [-82, 25], [-97, 18], [-106, 23], [-115, 30], [-124, 40], [-130, 55], [-150, 60]],
  [[-52, 60], [-22, 68], [-20, 82], [-45, 84], [-62, 78], [-55, 68]],
  [[-98, 18], [-84, 10], [-77, 8], [-82, 16], [-95, 21]],
  [[-80, 10], [-62, 11], [-35, -6], [-40, -22], [-55, -35], [-68, -55], [-75, -45], [-81, -15]],
  [[-10, 36], [0, 44], [8, 54], [18, 62], [30, 71], [42, 66], [42, 48], [30, 40], [18, 36]],
  [[-17, 36], [10, 37], [32, 32], [43, 12], [51, -15], [36, -35], [20, -35], [11, -5], [-8, 5], [-17, 15]],
  [[42, 66], [62, 76], [100, 78], [140, 73], [170, 66], [160, 50], [142, 42], [130, 26], [110, 10], [98, 20], [78, 8], [62, 24], [46, 35], [42, 48]],
  [[68, 24], [78, 8], [84, 18], [80, 28], [70, 28]],
  [[95, 5], [118, -8], [132, -4], [125, -1], [104, 2]],
  [[114, -22], [130, -11], [145, -15], [153, -28], [146, -39], [125, -35], [113, -26]],
  [[166, -46], [174, -41], [178, -37], [172, -34], [167, -42]],
  [[130, 32], [141, 42], [145, 44], [140, 35], [135, 33]],
];

function mapPoint(longitude: number, latitude: number): { x: number; y: number } {
  return {
    x: ((longitude + 180) / 360) * MAP_WIDTH,
    y: ((90 - latitude) / 180) * MAP_HEIGHT,
  };
}

function geoLocationLabel(geo: HopGeo): string {
  const parts = [geo.city, geo.region, geo.country].filter((value, index, list): value is string => !!value && list.indexOf(value) === index);
  return parts.join(', ') || 'Unknown location';
}

function formatLatency(value: number | null): string {
  if (value === null) return '—';
  return `${value} ms`;
}

function formatHopTime(value: number | null): string {
  if (value === null) return '*';
  return value === 0.5 ? '<1 ms' : `${value} ms`;
}

function formatDateValue(value: string | null): string {
  if (!value) return '—';
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? formatDateTime(value) : value;
}

function TracerouteMap({
  hops,
  reached,
  zoom,
  onZoomIn,
  onZoomOut,
  onZoomReset,
}: {
  hops: TraceHop[];
  reached: boolean;
  zoom: number;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onZoomReset: () => void;
}) {
  const plotted = useMemo(() => hops.flatMap((hop) => {
    if (!hop.host || !hop.geo) return [];
    return [{ hop, geo: hop.geo, point: mapPoint(hop.geo.longitude, hop.geo.latitude) }];
  }), [hops]);
  const focus = useMemo(() => {
    if (plotted.length === 0) return { x: MAP_WIDTH / 2, y: MAP_HEIGHT / 2 };
    const xs = plotted.map((item) => item.point.x);
    const ys = plotted.map((item) => item.point.y);
    return {
      x: (Math.min(...xs) + Math.max(...xs)) / 2,
      y: (Math.min(...ys) + Math.max(...ys)) / 2,
    };
  }, [plotted]);
  const viewWidth = MAP_WIDTH / zoom;
  const viewHeight = MAP_HEIGHT / zoom;
  const viewX = Math.min(Math.max(focus.x - viewWidth / 2, 0), MAP_WIDTH - viewWidth);
  const viewY = Math.min(Math.max(focus.y - viewHeight / 2, 0), MAP_HEIGHT - viewHeight);
  const scale = 1 / zoom;
  const lastHopNumber = hops[hops.length - 1]?.hop ?? 0;
  const gridX = Array.from({ length: 13 }, (_, index) => (index * MAP_WIDTH) / 12);
  const gridY = Array.from({ length: 7 }, (_, index) => (index * MAP_HEIGHT) / 6);
  const polyline = plotted.map((item) => `${item.point.x},${item.point.y}`).join(' ');
  const hasGap = plotted.some((item, index) => index > 0 && item.hop.hop - plotted[index - 1].hop.hop > 1);

  return (
    <div className="trace-map">
      <div className="trace-map__head">
        <span className="trace-map__title"><MapPin size={13} /> Hop map</span>
        <div className="trace-map__zoom" role="group" aria-label="Map zoom">
          <button type="button" className="trace-map__zoom-btn" onClick={onZoomOut} disabled={zoom <= MAP_ZOOM_MIN + 0.001} aria-label="Zoom out" title="Zoom out">
            <ZoomOut size={15} />
          </button>
          <span className="trace-map__zoom-value" aria-live="polite">{Math.round(zoom * 100)}%</span>
          <button type="button" className="trace-map__zoom-btn" onClick={onZoomIn} disabled={zoom >= MAP_ZOOM_MAX - 0.001} aria-label="Zoom in" title="Zoom in">
            <ZoomIn size={15} />
          </button>
          <button type="button" className="trace-map__zoom-btn" onClick={onZoomReset} disabled={zoom <= MAP_ZOOM_MIN + 0.001} aria-label="Reset zoom" title="Reset zoom">
            <RotateCcw size={13} />
          </button>
        </div>
      </div>
      <div className="trace-map__canvas">
        <svg
          viewBox={`${viewX} ${viewY} ${viewWidth} ${viewHeight}`}
          role="img"
          aria-label={`Traceroute map with ${pluralize(plotted.length, 'located hop')}`}
        >
          <rect x={0} y={0} width={MAP_WIDTH} height={MAP_HEIGHT} className="trace-map__ocean" />
          {gridX.map((x) => (
            <line key={`gx-${x}`} x1={x} y1={0} x2={x} y2={MAP_HEIGHT} className="trace-map__grid" strokeWidth={0.6 * scale} />
          ))}
          {gridY.map((y) => (
            <line key={`gy-${y}`} x1={0} y1={y} x2={MAP_WIDTH} y2={y} className="trace-map__grid" strokeWidth={0.6 * scale} />
          ))}
          {MAP_LAND.map((polygon, index) => (
            <polygon
              key={`land-${index}`}
              points={polygon.map(([longitude, latitude]) => {
                const point = mapPoint(longitude, latitude);
                return `${point.x},${point.y}`;
              }).join(' ')}
              className="trace-map__land"
              strokeWidth={0.8 * scale}
            />
          ))}
          {plotted.length > 1 && (
            <polyline
              points={polyline}
              className="trace-map__path"
              strokeWidth={2.2 * scale}
              strokeDasharray={hasGap ? `${6 * scale} ${4 * scale}` : undefined}
            />
          )}
          {plotted.map(({ hop, geo, point }) => {
            const isTarget = reached && hop.hop === lastHopNumber;
            const radius = (isTarget ? 10 : 8) * scale;
            return (
              <g key={hop.hop} className={cx('trace-map__marker', isTarget && 'trace-map__marker--target')}>
                <title>{`Hop ${hop.hop}: ${hop.host} · ${geoLocationLabel(geo)}${geo.isp ? ` · ${geo.isp}` : ''}`}</title>
                <circle cx={point.x} cy={point.y} r={radius} strokeWidth={2 * scale} />
                <text x={point.x} y={point.y} textAnchor="middle" dominantBaseline="central" fontSize={9 * scale} fontWeight={700}>{hop.hop}</text>
              </g>
            );
          })}
          {plotted.length === 0 && (
            <text x={MAP_WIDTH / 2} y={MAP_HEIGHT / 2} textAnchor="middle" className="trace-map__empty" fontSize={13 * scale}>
              No public hop locations to plot.
            </text>
          )}
        </svg>
      </div>
      <p className="trace-map__note">Approximate IP locations from ipwho.is. Private and local hops do not have a map location.</p>
    </div>
  );
}

export function NetworkTools() {
  const { can } = useAppActions();
  const [activeTool, setActiveTool] = useState<ToolId | null>(null);
  const [shellOpen, setShellOpen] = useState<TerminalShellKind | null>(null);
  const [shellHost, setShellHost] = useState('');
  const [shellPort, setShellPort] = useState('');
  const [shellCredentials, setShellCredentials] = useState<ShellCredential[]>([]);
  const [shellCredentialId, setShellCredentialId] = useState('');
  const [shellError, setShellError] = useState<string | null>(null);
  const [shellTarget, setShellTarget] = useState<{ kind: TerminalShellKind; host: string; port?: number; credentialId?: string } | null>(null);
  const [dnsHost, setDnsHost] = useState('');
  const [dnsBusy, setDnsBusy] = useState(false);
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [dnsResult, setDnsResult] = useState<DnsResult | null>(null);

  const [urlValue, setUrlValue] = useState('');
  const [urlBusy, setUrlBusy] = useState(false);
  const [urlError, setUrlError] = useState<string | null>(null);
  const [urlResult, setUrlResult] = useState<UrlResult | null>(null);

  const [whoisQuery, setWhoisQuery] = useState('');
  const [whoisBusy, setWhoisBusy] = useState(false);
  const [whoisError, setWhoisError] = useState<string | null>(null);
  const [whoisResult, setWhoisResult] = useState<WhoisResult | null>(null);

  const [portHost, setPortHost] = useState('');
  const [portNumber, setPortNumber] = useState('');
  const [portBusy, setPortBusy] = useState(false);
  const [portError, setPortError] = useState<string | null>(null);
  const [portResult, setPortResult] = useState<PortResult | null>(null);

  const [pingHost, setPingHost] = useState('');
  const [pingBusy, setPingBusy] = useState(false);
  const [pingError, setPingError] = useState<string | null>(null);
  const [pingResult, setPingResult] = useState<PingResult | null>(null);

  const [traceHost, setTraceHost] = useState('');
  const [traceBusy, setTraceBusy] = useState(false);
  const [traceError, setTraceError] = useState<string | null>(null);
  const [traceResult, setTraceResult] = useState<TracerouteResult | null>(null);
  const [traceZoom, setTraceZoom] = useState(MAP_ZOOM_MIN);

  async function runDns(e: FormEvent) {
    e.preventDefault();
    setDnsError(null);
    setDnsResult(null);
    if (!dnsHost.trim()) { setDnsError('Enter a host name or IP address.'); return; }
    setDnsBusy(true);
    try {
      setDnsResult(await apiPost<DnsResult>('/api/tools/dns', { host: dnsHost.trim() }));
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : 'Could not run the DNS lookup.');
    } finally {
      setDnsBusy(false);
    }
  }

  async function runUrlCheck(e: FormEvent) {
    e.preventDefault();
    setUrlError(null);
    setUrlResult(null);
    if (!urlValue.trim()) { setUrlError('Enter a website URL.'); return; }
    setUrlBusy(true);
    try {
      setUrlResult(await apiPost<UrlResult>('/api/tools/url', { url: urlValue.trim() }));
    } catch (err) {
      setUrlError(err instanceof Error ? err.message : 'Could not check the URL.');
    } finally {
      setUrlBusy(false);
    }
  }

  async function runWhois(e: FormEvent) {
    e.preventDefault();
    setWhoisError(null);
    setWhoisResult(null);
    if (!whoisQuery.trim()) { setWhoisError('Enter a domain name or IP address.'); return; }
    setWhoisBusy(true);
    try {
      setWhoisResult(await apiPost<WhoisResult>('/api/tools/whois', { query: whoisQuery.trim() }));
    } catch (err) {
      setWhoisError(err instanceof Error ? err.message : 'Could not run the WHOIS lookup.');
    } finally {
      setWhoisBusy(false);
    }
  }

  async function runPortCheck(e: FormEvent) {
    e.preventDefault();
    setPortError(null);
    setPortResult(null);
    if (!portHost.trim()) { setPortError('Enter a host name or IP address.'); return; }
    const port = Number(portNumber);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setPortError('Enter a port number from 1 to 65535.');
      return;
    }
    setPortBusy(true);
    try {
      setPortResult(await apiPost<PortResult>('/api/tools/port', { host: portHost.trim(), port }));
    } catch (err) {
      setPortError(err instanceof Error ? err.message : 'Could not run the port check.');
    } finally {
      setPortBusy(false);
    }
  }

  async function runPing(e: FormEvent) {
    e.preventDefault();
    setPingError(null);
    setPingResult(null);
    if (!pingHost.trim()) { setPingError('Enter a host name or IP address.'); return; }
    setPingBusy(true);
    try {
      setPingResult(await apiPost<PingResult>('/api/tools/ping', { host: pingHost.trim() }));
    } catch (err) {
      setPingError(err instanceof Error ? err.message : 'Could not run the ping test.');
    } finally {
      setPingBusy(false);
    }
  }

  async function runTraceroute(e: FormEvent) {
    e.preventDefault();
    setTraceError(null);
    setTraceResult(null);
    if (!traceHost.trim()) { setTraceError('Enter a host name or IP address.'); return; }
    setTraceBusy(true);
    try {
      setTraceResult(await apiPost<TracerouteResult>('/api/tools/traceroute', { host: traceHost.trim() }));
      setTraceZoom(MAP_ZOOM_MIN);
    } catch (err) {
      setTraceError(err instanceof Error ? err.message : 'Could not run the traceroute test.');
    } finally {
      setTraceBusy(false);
    }
  }

  function changeTraceZoom(delta: number) {
    setTraceZoom((value) => Math.min(MAP_ZOOM_MAX, Math.max(MAP_ZOOM_MIN, Math.round((value + delta) * 10) / 10)));
  }

  function openShellDialog(kind: TerminalShellKind) {
    setShellHost('');
    setShellPort('');
    setShellCredentialId('');
    setShellCredentials([]);
    setShellError(null);
    setShellOpen(kind);
    if (kind === 'ssh') {
      apiGet<{ items: ShellCredential[] }>('/api/tools/ssh-credentials')
        .then((res) => setShellCredentials(res.items ?? []))
        .catch(() => setShellCredentials([]));
    }
  }

  function submitShellDialog(e: FormEvent) {
    e.preventDefault();
    if (!shellOpen) return;
    const host = shellHost.trim();
    if (!host) { setShellError('Enter an IP address or host name.'); return; }
    if (!isValidHostTarget(host)) { setShellError('Enter a valid IP address or host name.'); return; }
    let port: number | undefined;
    if (shellOpen === 'telnet' && shellPort.trim()) {
      port = Number(shellPort.trim());
      if (!Number.isInteger(port) || port < 1 || port > 65535) { setShellError('Enter a port number from 1 to 65535.'); return; }
    }
    setShellError(null);
    setShellTarget({ kind: shellOpen, host, port, credentialId: shellCredentialId || undefined });
    setShellOpen(null);
  }

  return (
    <div className="page-stack network-tools-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Network Tools <span className="eyebrow__sep">/</span> Diagnostics</div>
          <h1>Network Tools</h1>
          <p className="page-sub">Run quick checks on host names, URLs, domain records, TCP ports and network paths from the Sightline server, and open SSH or Telnet terminals to hosts.</p>
        </div>
        {can('inventory.manage') && (
          <div className="page-head__actions">
            <button type="button" className="btn btn--primary" onClick={() => openShellDialog('ssh')}><Terminal size={15} /> SSH terminal</button>
            <button type="button" className="btn btn--secondary" onClick={() => openShellDialog('telnet')}><Terminal size={15} /> Telnet terminal</button>
          </div>
        )}
      </div>

      <InlineNotice tone="neutral" icon={<Network size={16} />}>
        These checks run from the Sightline server, not from your browser. They can reach only the hosts and ports that the Sightline server can reach. WHOIS and hop location lookups use public internet services.
      </InlineNotice>

      <div className="tool-picker" role="group" aria-label="Network tools">
        {TOOLS.map((tool) => {
          const Icon = tool.icon;
          const active = activeTool === tool.id;
          return (
            <button
              key={tool.id}
              type="button"
              className={cx('tool-picker__btn', active && 'is-active')}
              aria-pressed={active}
              title={tool.description}
              onClick={() => setActiveTool(tool.id)}
            >
              <span className="tool-picker__icon"><Icon size={16} /></span>
              <span>{tool.label}</span>
            </button>
          );
        })}
      </div>

      <div className="network-tools-grid">
        {activeTool === 'dns' && (
        <section className="card tool-card">
          <div className="card__head">
            <div>
              <h2 className="card__title">DNS lookup</h2>
              <p className="card__sub">Find the IP addresses for a host name. For an IPv4 address, Sightline also tries a reverse DNS lookup.</p>
            </div>
            <span className="tool-card__icon"><Search size={18} /></span>
          </div>
          <form className="tool-form" onSubmit={runDns} noValidate>
            <Field label="Host name or IP address" required>
              <input
                className="input mono"
                value={dnsHost}
                onChange={(e) => setDnsHost(e.target.value)}
                placeholder="example.local or 10.0.0.10"
                maxLength={253}
                autoFocus
              />
            </Field>
            <button type="submit" className="btn btn--primary" disabled={dnsBusy}>
              {dnsBusy ? <Spinner size={14} /> : <Search size={15} />} {dnsBusy ? 'Looking up…' : 'Look up'}
            </button>
          </form>

          {dnsError && <InlineNotice tone="error">{dnsError}</InlineNotice>}
          {dnsResult && (
            dnsResult.ok ? (
              <div className="tool-result">
                <div className="tool-result__head">
                  <span className="tool-result__icon tool-result__icon--ok"><CheckCircle2 size={16} /></span>
                  <div>
                    <strong>{dnsResult.host} resolved</strong>
                    <small><Clock size={11} /> {dnsResult.durationMs} ms</small>
                  </div>
                </div>
                <div className="tool-result__rows">
                  {dnsResult.addresses.map((item) => (
                    <div className="tool-result__row" key={`${item.family}-${item.address}`}>
                      <span>IPv{item.family}</span>
                      <strong className="mono">{item.address}</strong>
                    </div>
                  ))}
                  {dnsResult.reverse.map((name) => (
                    <div className="tool-result__row" key={name}>
                      <span>Reverse name</span>
                      <strong className="mono">{name}</strong>
                    </div>
                  ))}
                </div>
                <p className="tool-result__note">{pluralize(dnsResult.addresses.length, 'address', 'addresses')} found.</p>
              </div>
            ) : (
              <div className="tool-result tool-result--fail">
                <div className="tool-result__head">
                  <span className="tool-result__icon tool-result__icon--fail"><XCircle size={16} /></span>
                  <div>
                    <strong>Lookup failed</strong>
                    <small><Clock size={11} /> {dnsResult.durationMs} ms</small>
                  </div>
                </div>
                <p className="tool-result__error">{dnsResult.error}</p>
              </div>
            )
          )}
        </section>
        )}

        {activeTool === 'url' && (
        <section className="card tool-card">
          <div className="card__head">
            <div>
              <h2 className="card__title">URL status checker</h2>
              <p className="card__sub">Request a URL and show the HTTP status, final address after redirects and response time.</p>
            </div>
            <span className="tool-card__icon"><Link size={18} /></span>
          </div>
          <form className="tool-form" onSubmit={runUrlCheck} noValidate>
            <Field label="Website URL" required>
              <input
                className="input mono"
                value={urlValue}
                onChange={(e) => setUrlValue(e.target.value)}
                placeholder="https://example.com"
                maxLength={2048}
              />
            </Field>
            <button type="submit" className="btn btn--primary" disabled={urlBusy}>
              {urlBusy ? <Spinner size={14} /> : <Link size={15} />} {urlBusy ? 'Checking…' : 'Check URL'}
            </button>
          </form>

          {urlError && <InlineNotice tone="error">{urlError}</InlineNotice>}
          {urlResult && (
            <div className={cx('tool-result', !urlResult.up && 'tool-result--fail')}>
              <div className="tool-result__head">
                <span className={cx('tool-result__icon', urlResult.up ? 'tool-result__icon--ok' : 'tool-result__icon--fail')}>
                  {urlResult.up ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                </span>
                <div>
                  <strong>
                    {urlResult.ok
                      ? `HTTP ${urlResult.status}${urlResult.statusText ? ` ${urlResult.statusText}` : ''}`
                      : 'No HTTP response'}
                  </strong>
                  <small><Clock size={11} /> {urlResult.durationMs} ms</small>
                </div>
                <span className={cx('pill', urlResult.up ? 'pill--ok' : 'pill--danger')}>
                  {urlResult.up ? 'Up' : urlResult.ok ? `HTTP ${urlResult.status}` : 'Failed'}
                </span>
              </div>
              {urlResult.error && <p className="tool-result__error">{urlResult.error}</p>}
              <div className="tool-result__rows">
                <div className="tool-result__row">
                  <span>Requested URL</span>
                  <strong className="mono"><a className="tool-result__url" href={urlResult.url} target="_blank" rel="noopener noreferrer">{urlResult.url}</a></strong>
                </div>
                {urlResult.finalUrl && urlResult.finalUrl !== urlResult.url && (
                  <div className="tool-result__row">
                    <span>Final URL</span>
                    <strong className="mono"><a className="tool-result__url" href={urlResult.finalUrl} target="_blank" rel="noopener noreferrer">{urlResult.finalUrl}</a></strong>
                  </div>
                )}
                <div className="tool-result__row">
                  <span>Response time</span>
                  <strong className="mono">{urlResult.responseMs} ms</strong>
                </div>
              </div>
              {!urlResult.up && !urlResult.error && <p className="tool-result__note">The URL did not return a success or redirect status.</p>}
            </div>
          )}
        </section>
        )}

        {activeTool === 'whois' && (
        <section className="card tool-card">
          <div className="card__head">
            <div>
              <h2 className="card__title">WHOIS lookup</h2>
              <p className="card__sub">Look up domain registration or IP network details through RDAP, the structured WHOIS service.</p>
            </div>
            <span className="tool-card__icon"><FileText size={18} /></span>
          </div>
          <form className="tool-form" onSubmit={runWhois} noValidate>
            <Field label="Domain name or IP address" required>
              <input
                className="input mono"
                value={whoisQuery}
                onChange={(e) => setWhoisQuery(e.target.value)}
                placeholder="example.com or 8.8.8.8"
                maxLength={253}
              />
            </Field>
            <button type="submit" className="btn btn--primary" disabled={whoisBusy}>
              {whoisBusy ? <Spinner size={14} /> : <FileText size={15} />} {whoisBusy ? 'Looking up…' : 'Look up WHOIS'}
            </button>
          </form>

          {whoisError && <InlineNotice tone="error">{whoisError}</InlineNotice>}
          {whoisResult && (
            <div className={cx('tool-result', !whoisResult.ok && 'tool-result--fail')}>
              <div className="tool-result__head">
                <span className={cx('tool-result__icon', whoisResult.ok ? 'tool-result__icon--ok' : 'tool-result__icon--fail')}>
                  {whoisResult.ok ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                </span>
                <div>
                  <strong>{whoisResult.ok ? (whoisResult.name ?? whoisResult.query) : `No record for ${whoisResult.query}`}</strong>
                  <small><Clock size={11} /> {whoisResult.durationMs} ms · {whoisResult.type === 'domain' ? 'Domain' : 'IP address'}</small>
                </div>
                <span className={cx('pill', whoisResult.ok ? 'pill--ok' : 'pill--danger')}>{whoisResult.ok ? 'Found' : 'Not found'}</span>
              </div>
              {whoisResult.error && <p className="tool-result__error">{whoisResult.error}</p>}
              {whoisResult.ok && (
                <div className="tool-result__rows">
                  {whoisResult.registrar && (
                    <div className="tool-result__row"><span>Registrar</span><strong>{whoisResult.registrar}</strong></div>
                  )}
                  {whoisResult.createdAt && (
                    <div className="tool-result__row"><span>Created</span><strong>{formatDateValue(whoisResult.createdAt)}</strong></div>
                  )}
                  {whoisResult.updatedAt && (
                    <div className="tool-result__row"><span>Updated</span><strong>{formatDateValue(whoisResult.updatedAt)}</strong></div>
                  )}
                  {whoisResult.expiresAt && (
                    <div className="tool-result__row"><span>Expires</span><strong>{formatDateValue(whoisResult.expiresAt)}</strong></div>
                  )}
                  {whoisResult.network && (
                    <div className="tool-result__row"><span>Network</span><strong className="mono">{whoisResult.network}</strong></div>
                  )}
                  {whoisResult.country && (
                    <div className="tool-result__row"><span>Country</span><strong>{whoisResult.country}</strong></div>
                  )}
                  {whoisResult.statuses.length > 0 && (
                    <div className="tool-result__row"><span>Status</span><strong>{whoisResult.statuses.join(', ')}</strong></div>
                  )}
                  {whoisResult.nameservers.length > 0 && (
                    <div className="tool-result__row"><span>Nameservers</span><strong className="mono">{whoisResult.nameservers.join(', ')}</strong></div>
                  )}
                </div>
              )}
              {whoisResult.ok && <p className="tool-result__note">WHOIS data comes from RDAP, the structured WHOIS service.</p>}
            </div>
          )}
        </section>
        )}

        {activeTool === 'port' && (
        <section className="card tool-card">
          <div className="card__head">
            <div>
              <h2 className="card__title">TCP port check</h2>
              <p className="card__sub">Test if a TCP port accepts a connection from the Sightline server.</p>
            </div>
            <span className="tool-card__icon"><Server size={18} /></span>
          </div>
          <form className="tool-form" onSubmit={runPortCheck} noValidate>
            <div className="form-grid form-grid--2">
              <Field label="Host name or IP address" required>
                <input
                  className="input mono"
                  value={portHost}
                  onChange={(e) => setPortHost(e.target.value)}
                  placeholder="10.0.0.10"
                  maxLength={253}
                />
              </Field>
              <Field label="TCP port" required>
                <input
                  className="input mono"
                  value={portNumber}
                  onChange={(e) => setPortNumber(e.target.value)}
                  placeholder="443"
                  inputMode="numeric"
                  maxLength={5}
                />
              </Field>
            </div>
            <button type="submit" className="btn btn--primary" disabled={portBusy}>
              {portBusy ? <Spinner size={14} /> : <Globe size={15} />} {portBusy ? 'Checking…' : 'Check port'}
            </button>
          </form>

          {portError && <InlineNotice tone="error">{portError}</InlineNotice>}
          {portResult && (
            <div className={cx('tool-result', !portResult.open && 'tool-result--fail')}>
              <div className="tool-result__head">
                <span className={cx('tool-result__icon', portResult.open ? 'tool-result__icon--ok' : 'tool-result__icon--fail')}>
                  {portResult.open ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                </span>
                <div>
                  <strong>{portResult.host}:{portResult.port} {portResult.open ? 'is open' : 'is closed'}</strong>
                  <small><Clock size={11} /> {portResult.durationMs} ms</small>
                </div>
                <span className={cx('pill', portResult.open ? 'pill--ok' : 'pill--danger')}>{portResult.open ? 'Open' : 'Closed'}</span>
              </div>
              {portResult.error && <p className="tool-result__error">{portResult.error}</p>}
            </div>
          )}
        </section>
        )}

        {activeTool === 'ping' && (
        <section className="card tool-card">
          <div className="card__head">
            <div>
              <h2 className="card__title">Ping test</h2>
              <p className="card__sub">Send four ICMP echo requests to a host and measure the reply time. Some hosts and firewalls block these requests.</p>
            </div>
            <span className="tool-card__icon"><Activity size={18} /></span>
          </div>
          <form className="tool-form" onSubmit={runPing} noValidate>
            <Field label="Host name or IP address" required>
              <input
                className="input mono"
                value={pingHost}
                onChange={(e) => setPingHost(e.target.value)}
                placeholder="example.local or 10.0.0.10"
                maxLength={253}
              />
            </Field>
            <button type="submit" className="btn btn--primary" disabled={pingBusy}>
              {pingBusy ? <Spinner size={14} /> : <Activity size={15} />} {pingBusy ? 'Pinging…' : 'Run ping'}
            </button>
          </form>

          {pingError && <InlineNotice tone="error">{pingError}</InlineNotice>}
          {pingResult && (
            <div className={cx('tool-result', !pingResult.ok && 'tool-result--fail')}>
              <div className="tool-result__head">
                <span className={cx('tool-result__icon', pingResult.ok ? 'tool-result__icon--ok' : 'tool-result__icon--fail')}>
                  {pingResult.ok ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                </span>
                <div>
                  <strong>{pingResult.host} {pingResult.ok ? 'replied' : 'did not reply'}</strong>
                  <small><Clock size={11} /> {pingResult.durationMs} ms</small>
                </div>
                <span className={cx('pill', pingResult.ok ? 'pill--ok' : 'pill--danger')}>
                  {pingResult.received}/{pingResult.sent} replies
                </span>
              </div>
              {pingResult.error && <p className="tool-result__error">{pingResult.error}</p>}
              {pingResult.sent > 0 && (
                <div className="tool-stats">
                  <div className="tool-stat"><span>Sent</span><strong>{pingResult.sent}</strong></div>
                  <div className="tool-stat"><span>Received</span><strong>{pingResult.received}</strong></div>
                  <div className="tool-stat"><span>Loss</span><strong>{pingResult.lossPercent}%</strong></div>
                  <div className="tool-stat"><span>Min</span><strong>{formatLatency(pingResult.minMs)}</strong></div>
                  <div className="tool-stat"><span>Avg</span><strong>{formatLatency(pingResult.avgMs)}</strong></div>
                  <div className="tool-stat"><span>Max</span><strong>{formatLatency(pingResult.maxMs)}</strong></div>
                </div>
              )}
              {pingResult.raw && <pre className="tool-output">{pingResult.raw}</pre>}
            </div>
          )}
        </section>
        )}

        {activeTool === 'traceroute' && (
        <section className="card tool-card tool-card--wide">
          <div className="card__head">
            <div>
              <h2 className="card__title">Visual traceroute</h2>
              <p className="card__sub">Trace the network path to a host, up to 15 hops, and plot the approximate location of each public hop. A hop that does not answer shows *.</p>
            </div>
            <span className="tool-card__icon"><Route size={18} /></span>
          </div>
          <form className="tool-form tool-form--inline" onSubmit={runTraceroute} noValidate>
            <Field label="Host name or IP address" required>
              <input
                className="input mono"
                value={traceHost}
                onChange={(e) => setTraceHost(e.target.value)}
                placeholder="example.com or 8.8.8.8"
                maxLength={253}
              />
            </Field>
            <button type="submit" className="btn btn--primary" disabled={traceBusy}>
              {traceBusy ? <Spinner size={14} /> : <Route size={15} />} {traceBusy ? 'Tracing…' : 'Trace route'}
            </button>
          </form>

          {traceError && <InlineNotice tone="error">{traceError}</InlineNotice>}
          {traceResult && (
            <div className={cx('tool-result', !traceResult.ok && 'tool-result--fail')}>
              <div className="tool-result__head">
                <span className={cx('tool-result__icon', traceResult.ok ? 'tool-result__icon--ok' : 'tool-result__icon--fail')}>
                  {traceResult.ok ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                </span>
                <div>
                  <strong>
                    {traceResult.reached
                      ? `Reached ${traceResult.host} in ${pluralize(traceResult.hops.length, 'hop', 'hops')}`
                      : `Did not reach ${traceResult.host}`}
                  </strong>
                  <small><Clock size={11} /> {traceResult.durationMs} ms</small>
                </div>
                <span className={cx('pill', traceResult.ok ? 'pill--ok' : 'pill--danger')}>
                  {traceResult.reached ? 'Reached' : 'Not reached'}
                </span>
              </div>
              {traceResult.error && <p className="tool-result__error">{traceResult.error}</p>}
              {traceResult.hops.length > 0 && (
                <>
                  <TracerouteMap
                    hops={traceResult.hops}
                    reached={traceResult.reached}
                    zoom={traceZoom}
                    onZoomIn={() => changeTraceZoom(0.5)}
                    onZoomOut={() => changeTraceZoom(-0.5)}
                    onZoomReset={() => setTraceZoom(MAP_ZOOM_MIN)}
                  />
                  <div className="tool-hops">
                    {traceResult.hops.map((hop) => {
                      const timedOut = !hop.host && hop.timesMs.every((value) => value === null);
                      const geo = hop.geo;
                      return (
                        <div className={cx('tool-hop', timedOut && 'tool-hop--timeout')} key={hop.hop}>
                          <span className="tool-hop__num">{hop.hop}</span>
                          <div className="tool-hop__main">
                            <strong className="tool-hop__host">{hop.host ?? 'No reply'}</strong>
                            {geo && (
                              <span className="tool-hop__geo">
                                <MapPin size={11} /> {geoLocationLabel(geo)}{geo.isp ? ` · ${geo.isp}` : ''}
                              </span>
                            )}
                          </div>
                          <span className="tool-hop__times">{hop.timesMs.map(formatHopTime).join(' · ')}</span>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}
            </div>
          )}
        </section>
        )}

        {activeTool === 'contacts' && (
          <section className="card tool-card tool-card--contacts">
            <div className="card__head">
              <div>
                <h2 className="card__title">Google Workspace Shared Contacts Manager</h2>
                <p className="card__sub">Read and manage your Google Workspace shared contacts inside Sightline.</p>
              </div>
              <span className="tool-card__icon"><Users size={18} /></span>
            </div>
            <div className="shared-contacts-page">
              <iframe
                className="shared-contacts-frame shared-contacts-frame--embedded"
                src="/shared-contacts/index.html?v=3"
                title="Google Workspace Shared Contacts Manager"
              />
            </div>
          </section>
        )}
      </div>

      {shellOpen && (
        <Modal
          open
          onClose={() => setShellOpen(null)}
          title={shellOpen === 'telnet' ? 'Open Telnet terminal' : 'Open SSH terminal'}
          subtitle={shellOpen === 'telnet'
            ? 'Enter an IP address or host name. The session connects over Telnet without encryption.'
            : 'Enter an IP address or host name. Sightline connects with a saved SSH credential profile.'}
          icon={<Terminal size={20} />}
          size="sm"
          footer={
            <>
              <button type="button" className="btn btn--ghost" onClick={() => setShellOpen(null)}>Cancel</button>
              <button type="submit" form="shell-terminal-form" className="btn btn--primary"><Terminal size={15} /> Open terminal</button>
            </>
          }
        >
          <form id="shell-terminal-form" onSubmit={submitShellDialog} noValidate>
            <Field label="IP address or host name" required error={shellError ?? undefined}>
              <input
                className="input mono"
                value={shellHost}
                onChange={(e) => setShellHost(e.target.value)}
                placeholder="10.0.0.10 or server.example.local"
                maxLength={253}
                autoFocus
              />
            </Field>
            {shellOpen === 'ssh' && shellCredentials.length > 0 && (
              <Field
                label="SSH credential profile"
                hint={shellCredentials.length === 1
                  ? 'The only saved SSH credential profile. Sightline uses it for this session.'
                  : 'Keep Match host automatically to pick the best profile for the host.'}
              >
                {shellCredentials.length === 1 ? (
                  <input className="input" value={shellCredentialLabel(shellCredentials[0])} readOnly />
                ) : (
                  <select className="select" value={shellCredentialId} onChange={(e) => setShellCredentialId(e.target.value)}>
                    <option value="">Match host automatically</option>
                    {shellCredentials.map((credential) => (
                      <option key={credential.id} value={credential.id}>{shellCredentialLabel(credential)}</option>
                    ))}
                  </select>
                )}
              </Field>
            )}
            {shellOpen === 'telnet' && (
              <Field label="Port" hint="Leave blank for port 23.">
                <input
                  className="input mono"
                  value={shellPort}
                  onChange={(e) => setShellPort(e.target.value)}
                  placeholder="23"
                  maxLength={5}
                  inputMode="numeric"
                />
              </Field>
            )}
          </form>
        </Modal>
      )}

      {shellTarget && (
        <TerminalShellModal
          kind={shellTarget.kind}
          hostname={shellTarget.host}
          port={shellTarget.port}
          credentialId={shellTarget.credentialId}
          onClose={() => setShellTarget(null)}
        />
      )}
    </div>
  );
}
