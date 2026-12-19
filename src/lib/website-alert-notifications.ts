import type { WebsiteAlert, WebsiteCertificateWarning } from '../../shared/types';
import { certificateStatus } from './api';

export interface WebsiteAlertNotificationContent {
  title: string;
  body: string;
  tag: string;
}

export function websiteAlertNotification(
  alert: Pick<WebsiteAlert, 'id' | 'kind' | 'name' | 'url' | 'detail'>,
): WebsiteAlertNotificationContent | null {
  if (alert.kind !== 'down' && alert.kind !== 'recovered') return null;
  return {
    title: alert.kind === 'down' ? `Website down: ${alert.name}` : `Website recovered: ${alert.name}`,
    body: `${alert.url} · ${alert.detail}`,
    tag: `sightline-website-${alert.id}`,
  };
}

export function websiteCertificateNotification(
  cert: Pick<WebsiteCertificateWarning, 'id' | 'name' | 'url' | 'expiresAt'>,
  now = Date.now(),
): WebsiteAlertNotificationContent {
  const status = certificateStatus(cert.expiresAt, now);
  const expired = Date.parse(cert.expiresAt) <= now;
  return {
    title: expired ? `SSL certificate expired: ${cert.name}` : `SSL certificate expires soon: ${cert.name}`,
    body: `${cert.url} · ${status.detail}`,
    tag: `sightline-certificate-${cert.id}-${cert.expiresAt}-${expired ? 'expired' : 'expiring'}`,
  };
}

/** Show a desktop notice only when the user turned it on and the Sightline tab is in the background. */
export function shouldShowDesktopNotification(enabled: boolean, permission: string, visibility: string): boolean {
  return enabled && permission === 'granted' && visibility === 'hidden';
}
