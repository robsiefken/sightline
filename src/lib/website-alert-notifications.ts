import type { WebsiteAlert } from '../../shared/types';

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

/** Show a desktop notice only when the user turned it on and the Sightline tab is in the background. */
export function shouldShowDesktopNotification(enabled: boolean, permission: string, visibility: string): boolean {
  return enabled && permission === 'granted' && visibility === 'hidden';
}
