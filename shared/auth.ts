export const PERMISSIONS = [
  { key: 'inventory.view', label: 'View inventory', description: 'See the overview, assets, findings and reports.' },
  { key: 'inventory.manage', label: 'Edit assets', description: 'Change asset details and delete assets. Also needs View inventory.' },
  { key: 'findings.manage', label: 'Manage findings', description: 'Resolve and reopen findings.' },
  { key: 'discovery.view', label: 'View discovery', description: 'See scans and schedules.' },
  { key: 'discovery.run', label: 'Run discovery', description: 'Start scans and create, pause or delete schedules.' },
  { key: 'integrations.view', label: 'View integrations', description: 'See credential profiles and cloud accounts.' },
  { key: 'integrations.manage', label: 'Manage integrations', description: 'Add, test and remove credential profiles and cloud accounts.' },
  { key: 'users.manage', label: 'Manage users and roles', description: 'Create users and roles, assign permissions and reset passwords.' },
] as const;

export type Permission = typeof PERMISSIONS[number]['key'];

export const ALL_PERMISSIONS: Permission[] = PERMISSIONS.map((permission) => permission.key);

export const THEMES = ['dark', 'light'] as const;
export type Theme = typeof THEMES[number];
export const THEME_LABELS: Record<Theme, string> = {
  dark: 'Dark Mode',
  light: 'Light mode',
};

export const PASSWORD_HINT = 'At least 8 characters, including 1 uppercase letter, 1 lowercase letter, 1 number and 1 symbol.';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function isValidEmail(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const email = value.trim();
  return email.length <= 254 && EMAIL_RE.test(email);
}

export function isStrongPassword(value: unknown): value is string {
  return typeof value === 'string'
    && value.length >= 8
    && /[A-Z]/.test(value)
    && /[a-z]/.test(value)
    && /[0-9]/.test(value)
    && /[^A-Za-z0-9\s]/.test(value);
}

export function passwordError(label = 'Password'): string {
  return `${label} must be at least 8 characters and include 1 uppercase letter, 1 lowercase letter, 1 number and 1 symbol.`;
}

export interface Role {
  id: string;
  name: string;
  description: string;
  permissions: Permission[];
  isBuiltIn: boolean;
  userCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface User {
  id: string;
  username: string;
  displayName: string;
  roleId: string;
  roleName: string;
  enabled: boolean;
  theme: Theme;
  lastLoginAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuthUser {
  id: string;
  username: string;
  displayName: string;
  roleId: string;
  roleName: string;
  permissions: Permission[];
  theme: Theme;
}

export interface UserSession {
  id: string;
  createdAt: string;
  expiresAt: string;
  current: boolean;
  ipAddress: string;
  browser: string;
  os: string;
  deviceType: string;
}

export interface AuthStatus {
  needsSetup: boolean;
  authenticated: boolean;
  user?: AuthUser;
}

export const ROLE_IDS = {
  admin: 'role_admin',
  technician: 'role_technician',
  viewer: 'role_viewer',
} as const;

export const BUILTIN_ROLES: { id: string; name: string; description: string; permissions: Permission[] }[] = [
  {
    id: ROLE_IDS.admin,
    name: 'Administrator',
    description: 'Full access to inventory, discovery, integrations and access control.',
    permissions: [...ALL_PERMISSIONS],
  },
  {
    id: ROLE_IDS.technician,
    name: 'Technician',
    description: 'Can discover devices, edit inventory and resolve findings. Cannot manage users or saved credentials.',
    permissions: ['inventory.view', 'inventory.manage', 'findings.manage', 'discovery.view', 'discovery.run', 'integrations.view'],
  },
  {
    id: ROLE_IDS.viewer,
    name: 'Viewer',
    description: 'Read-only access to the overview, assets, findings and reports.',
    permissions: ['inventory.view'],
  },
];
