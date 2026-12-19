import { useState, type FormEvent } from 'react';
import {
  Activity, CheckCircle2, Clock, Globe, Network, Route, Search, Server, XCircle,
} from 'lucide-react';
import { apiPost, pluralize } from '../lib/api';
import { Field, InlineNotice, Spinner, cx } from '../components/ui';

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

interface TraceHop {
  hop: number;
  host: string | null;
  timesMs: (number | null)[];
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

function formatLatency(value: number | null): string {
  if (value === null) return '—';
  return `${value} ms`;
}

function formatHopTime(value: number | null): string {
  if (value === null) return '*';
  return value === 0.5 ? '<1 ms' : `${value} ms`;
}

export function NetworkTools() {
  const [dnsHost, setDnsHost] = useState('');
  const [dnsBusy, setDnsBusy] = useState(false);
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [dnsResult, setDnsResult] = useState<DnsResult | null>(null);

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
    } catch (err) {
      setTraceError(err instanceof Error ? err.message : 'Could not run the traceroute test.');
    } finally {
      setTraceBusy(false);
    }
  }

  return (
    <div className="page-stack network-tools-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Network Tools <span className="eyebrow__sep">/</span> Diagnostics</div>
          <h1>Network Tools</h1>
          <p className="page-sub">Run quick read-only checks on host names, IP addresses, TCP ports and network paths from the Sightline server.</p>
        </div>
      </div>

      <InlineNotice tone="neutral" icon={<Network size={16} />}>
        These checks run from the Sightline server, not from your browser. They can reach only the hosts and ports that the Sightline server can reach.
      </InlineNotice>

      <div className="network-tools-grid">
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

        <section className="card tool-card">
          <div className="card__head">
            <div>
              <h2 className="card__title">Traceroute test</h2>
              <p className="card__sub">Trace the network path to a host, up to 15 hops. A hop that does not answer shows *.</p>
            </div>
            <span className="tool-card__icon"><Route size={18} /></span>
          </div>
          <form className="tool-form" onSubmit={runTraceroute} noValidate>
            <Field label="Host name or IP address" required>
              <input
                className="input mono"
                value={traceHost}
                onChange={(e) => setTraceHost(e.target.value)}
                placeholder="example.local or 10.0.0.10"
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
                <div className="tool-hops">
                  {traceResult.hops.map((hop) => {
                    const timedOut = !hop.host && hop.timesMs.every((value) => value === null);
                    return (
                      <div className={cx('tool-hop', timedOut && 'tool-hop--timeout')} key={hop.hop}>
                        <span className="tool-hop__num">{hop.hop}</span>
                        <strong className="tool-hop__host">{hop.host ?? 'No reply'}</strong>
                        <span className="tool-hop__times">{hop.timesMs.map(formatHopTime).join(' · ')}</span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
