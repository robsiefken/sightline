import { useEffect, type CSSProperties, type ReactNode } from 'react';
import {
  Check, CircleAlert, CircleHelp, Cloud, Cpu, HardDrive, Info, Laptop, Loader2, Monitor, Network, Pencil, Printer,
  Radar, Router, Server, Share2, Terminal, TriangleAlert, Wifi, X, type LucideIcon,
} from 'lucide-react';
import type { AssetStatus, AssetType, Criticality, DiscoverySource, Severity } from '../../shared/types';
import { ASSET_TYPE_LABELS, severityLabel, statusLabel } from '../lib/api';

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

export const TYPE_COLORS: Record<string, string> = {
  server: '#38d6ff',
  laptop: '#60a5fa',
  workstation: '#b8ff5c',
  switch: '#ffb454',
  router: '#ff7b6b',
  printer: '#a78bfa',
  iot: '#f472b6',
  storage: '#94a3b8',
  access_point: '#2dd4bf',
  unknown: '#758a9c',
};

const TYPE_ICONS: Record<string, LucideIcon> = {
  server: Server,
  laptop: Laptop,
  workstation: Monitor,
  switch: Network,
  router: Router,
  printer: Printer,
  iot: Cpu,
  storage: HardDrive,
  access_point: Wifi,
  unknown: CircleHelp,
};

export function AssetTypeIcon({ type, size = 18, strokeWidth = 1.8 }: { type: AssetType; size?: number; strokeWidth?: number }) {
  const Icon = TYPE_ICONS[type] ?? CircleHelp;
  return <Icon size={size} strokeWidth={strokeWidth} aria-hidden="true" />;
}

export function TypeGlyph({ type, size = 'md' }: { type: AssetType; size?: 'sm' | 'md' | 'lg' | 'xl' }) {
  const color = TYPE_COLORS[type] ?? TYPE_COLORS.unknown;
  const style = { '--glyph-color': color } as CSSProperties;
  return (
    <span className={cx('type-glyph', `type-glyph--${size}`)} style={style} title={ASSET_TYPE_LABELS[type] ?? type}>
      <AssetTypeIcon type={type} size={size === 'xl' ? 30 : size === 'lg' ? 22 : size === 'sm' ? 14 : 18} />
    </span>
  );
}

export function StatusPill({ status, dotOnly = false }: { status: AssetStatus | string; dotOnly?: boolean }) {
  return (
    <span className={cx('status-pill', `status-pill--${status}`)} title={statusLabel(status)}>
      <span className="status-dot" aria-hidden="true" />
      {dotOnly ? <span className="sr-only">{statusLabel(status)}</span> : statusLabel(status)}
    </span>
  );
}

export function SeverityBadge({ severity, soft = true }: { severity: Severity | string; soft?: boolean }) {
  return <span className={cx('sev-badge', `sev-badge--${severity}`, !soft && 'sev-badge--solid')}>{severityLabel(severity)}</span>;
}

export function CriticalityPill({ level, compact = false }: { level: Criticality | string; compact?: boolean }) {
  return (
    <span className={cx('crit-pill', `crit-pill--${level}`, compact && 'crit-pill--compact')}>
      <span className="crit-pill__bar" aria-hidden="true" />
      {level.charAt(0).toUpperCase() + level.slice(1)}
    </span>
  );
}

const SOURCE_ICONS: Record<DiscoverySource, LucideIcon> = {
  snmp: Network,
  lldp: Share2,
  wmi: Monitor,
  ssh: Terminal,
  cloud: Cloud,
  network: Radar,
  manual: Pencil,
};

const SOURCE_NAMES: Record<DiscoverySource, string> = {
  snmp: 'SNMP',
  lldp: 'LLDP',
  wmi: 'WMI',
  ssh: 'SSH',
  cloud: 'Cloud API',
  network: 'Probe',
  manual: 'Manual',
};

export function SourceIcon({ source, size = 13 }: { source: DiscoverySource; size?: number }) {
  const Icon = SOURCE_ICONS[source] ?? Radar;
  return <Icon size={size} strokeWidth={2} aria-hidden="true" />;
}

export function SourcePill({ source, compact = false }: { source: DiscoverySource; compact?: boolean }) {
  return (
    <span className={cx('source-pill', `source-pill--${source}`)} title={SOURCE_NAMES[source]}>
      <SourceIcon source={source} />
      {!compact && SOURCE_NAMES[source]}
    </span>
  );
}

export function Spinner({ size = 16, className }: { size?: number; className?: string }) {
  return <Loader2 size={size} className={cx('spin', className)} aria-hidden="true" />;
}

export function Toggle({ checked, onChange, disabled, label }: { checked: boolean; onChange: (next: boolean) => void; disabled?: boolean; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      className={cx('toggle', checked && 'toggle--on')}
      onClick={(e) => { e.stopPropagation(); onChange(!checked); }}
    >
      <span className="toggle__thumb" />
    </button>
  );
}

export function Ring({ value, size = 56, stroke = 6, color = '#38d6ff', track = '#173043', label }: { value: number; size?: number; stroke?: number; color?: string; track?: string; label?: string }) {
  const r = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const clamped = Math.max(0, Math.min(100, value));
  return (
    <span className="ring" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={track} strokeWidth={stroke} />
        <circle
          cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={`${(clamped / 100) * circ} ${circ}`} transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      <span className="ring__label">{label ?? `${Math.round(clamped)}%`}</span>
    </span>
  );
}

interface DonutSegment { label: string; value: number; color: string }

export function DonutChart({ data, size = 196, thickness = 26, centerValue, centerLabel }: { data: DonutSegment[]; size?: number; thickness?: number; centerValue?: string | number; centerLabel?: string }) {
  const total = data.reduce((sum, d) => sum + d.value, 0);
  const r = (size - thickness) / 2;
  const circ = 2 * Math.PI * r;
  const gap = data.length > 1 ? 2.2 : 0;
  let offset = 0;
  return (
    <div className="donut" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`${centerLabel ?? 'Distribution'}: ${centerValue ?? total}`}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="#173043" strokeWidth={thickness} />
        {total > 0 && data.map((seg) => {
          const part = seg.value / total;
          const dash = Math.max(0, part * circ - gap);
          const el = (
            <circle
              key={seg.label}
              cx={size / 2} cy={size / 2} r={r} fill="none" stroke={seg.color} strokeWidth={thickness}
              strokeDasharray={`${dash} ${circ - dash}`} strokeDashoffset={-offset}
              transform={`rotate(-90 ${size / 2} ${size / 2})`}
            >
              <title>{seg.label}: {seg.value} ({Math.round(part * 100)}%)</title>
            </circle>
          );
          offset += part * circ;
          return el;
        })}
      </svg>
      <div className="donut__center">
        <span className="donut__value">{centerValue ?? total}</span>
        {centerLabel && <span className="donut__label">{centerLabel}</span>}
      </div>
    </div>
  );
}

export function Modal({ open, onClose, title, subtitle, icon, children, footer, size = 'md' }: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  icon?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  size?: 'sm' | 'md' | 'lg';
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKey);
      document.body.style.overflow = prev;
    };
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={cx('modal', `modal--${size}`)} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal__head">
          <div className="modal__head-main">
            {icon && <span className="modal__icon">{icon}</span>}
            <div>
              <h2 className="modal__title">{title}</h2>
              {subtitle && <p className="modal__subtitle">{subtitle}</p>}
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close dialog"><X size={18} /></button>
        </div>
        <div className="modal__body">{children}</div>
        {footer && <div className="modal__foot">{footer}</div>}
      </div>
    </div>
  );
}

export function EmptyState({ icon, title, description, action }: { icon?: ReactNode; title: string; description?: string; action?: ReactNode }) {
  return (
    <div className="empty-state">
      {icon && <span className="empty-state__icon">{icon}</span>}
      <h3>{title}</h3>
      {description && <p>{description}</p>}
      {action && <div className="empty-state__action">{action}</div>}
    </div>
  );
}

export function InlineNotice({ tone = 'info', children, icon }: { tone?: 'info' | 'warn' | 'error' | 'success' | 'neutral'; children: ReactNode; icon?: ReactNode }) {
  const defaultIcon = tone === 'warn' ? <TriangleAlert size={16} /> : tone === 'error' ? <CircleAlert size={16} /> : tone === 'success' ? <Check size={16} /> : <Info size={16} />;
  return (
    <div className={cx('notice', `notice--${tone}`)}>
      <span className="notice__icon">{icon ?? defaultIcon}</span>
      <div className="notice__body">{children}</div>
    </div>
  );
}

export function ConfirmDialog({ open, onClose, title, subtitle, icon, confirmIcon, children, confirmLabel, busyLabel = 'Working…', busy = false, error, onConfirm }: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  icon?: ReactNode;
  confirmIcon?: ReactNode;
  children: ReactNode;
  confirmLabel: string;
  busyLabel?: string;
  busy?: boolean;
  error?: string | null;
  onConfirm: () => void;
}) {
  if (!open) return null;
  return (
    <Modal
      open
      onClose={() => { if (!busy) onClose(); }}
      title={title}
      subtitle={subtitle}
      icon={icon}
      size="sm"
      footer={
        <>
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={busy}>Cancel</button>
          <button type="button" className="btn btn--ghost btn--danger-text" onClick={onConfirm} disabled={busy}>
            {busy ? <Spinner size={14} /> : confirmIcon} {busy ? busyLabel : confirmLabel}
          </button>
        </>
      }
    >
      {error && <InlineNotice tone="error">{error}</InlineNotice>}
      {children}
    </Modal>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}

export function PageSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="page-skeleton" aria-busy="true" aria-label="Loading">
      <div className="sk sk--title" />
      <div className="sk-grid">
        {Array.from({ length: rows }).map((_, i) => <div key={i} className="sk sk--card" />)}
      </div>
    </div>
  );
}

export function Field({ label, hint, error, children, required }: { label: string; hint?: string; error?: string; children: ReactNode; required?: boolean }) {
  return (
    <label className="field">
      <span className="field__label">{label}{required && <span className="field__req"> *</span>}</span>
      {children}
      {hint && !error && <span className="field__hint">{hint}</span>}
      {error && <span className="field__error">{error}</span>}
    </label>
  );
}
