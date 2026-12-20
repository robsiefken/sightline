import type { Theme } from '../../shared/auth';

export const THEME_STORAGE_PREFIX = 'sightline:theme:';

export const THEME_STORAGE = {
  last: `${THEME_STORAGE_PREFIX}last`,
  lastUser: `${THEME_STORAGE_PREFIX}last-user`,
  user: (userId: string) => `${THEME_STORAGE_PREFIX}user:${userId}`,
} as const;

export function isTheme(value: unknown): value is Theme {
  return value === 'dark' || value === 'light';
}

function readStorage(key: string): string | null {
  try { return window.localStorage.getItem(key); } catch { return null; }
}

function writeStorage(key: string, value: string): void {
  try { window.localStorage.setItem(key, value); } catch { /* storage is optional */ }
}

/** Read the cached theme for a user, or the last theme used on this browser. */
export function readCachedTheme(userId?: string | null): Theme {
  const id = userId ?? readStorage(THEME_STORAGE.lastUser);
  if (id) {
    const userTheme = readStorage(THEME_STORAGE.user(id));
    if (isTheme(userTheme)) return userTheme;
  }
  const lastTheme = readStorage(THEME_STORAGE.last);
  return isTheme(lastTheme) ? lastTheme : 'dark';
}

/** Save a server-confirmed theme for this user and as the last theme on this browser. */
export function cacheTheme(userId: string, theme: Theme): void {
  writeStorage(THEME_STORAGE.user(userId), theme);
  writeStorage(THEME_STORAGE.lastUser, userId);
  writeStorage(THEME_STORAGE.last, theme);
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme === 'light' ? 'light' : 'dark';
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', theme === 'light' ? '#edf2ee' : '#070d14');
}
