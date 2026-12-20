import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { AuthStatus, AuthUser, Permission, Role, Theme, User, UserSession } from '../shared/auth';
import { ALL_PERMISSIONS, BUILTIN_ROLES, ROLE_IDS, THEMES, isStrongPassword, isValidEmail, passwordError } from '../shared/auth';
import { db, nowIso } from './db';
import { newId } from './crypto';

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthUser;
      authTokenHash?: string;
    }
  }
}

const SESSION_COOKIE = 'sightline_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILURES = 10;
const loginFailures = new Map<string, { count: number; resetAt: number }>();

type Row = Record<string, any>;

export class AuthError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

// ── Input checks ─────────────────────────────────────────────

function normalizeEmail(value: unknown): string {
  const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!isValidEmail(email)) throw new AuthError(400, 'Enter a valid email address.');
  return email;
}

function normalizeDisplayName(value: unknown): string {
  const name = typeof value === 'string' ? value.trim() : '';
  if (!name) throw new AuthError(400, 'Display name is required.');
  if (name.length > 80) throw new AuthError(400, 'Display name must be 80 characters or fewer.');
  return name;
}

function normalizePassword(value: unknown, label = 'Password'): string {
  if (!isStrongPassword(value)) throw new AuthError(400, passwordError(label));
  if (value.length > 200) throw new AuthError(400, `${label} must be 200 characters or fewer.`);
  return value;
}

function normalizeRoleName(value: unknown): string {
  const name = typeof value === 'string' ? value.trim().replace(/\s+/g, ' ').slice(0, 60) : '';
  if (name.length < 2) throw new AuthError(400, 'Role name must be at least 2 characters.');
  return name;
}

function readTheme(value: unknown): Theme {
  return typeof value === 'string' && (THEMES as readonly string[]).includes(value) ? value as Theme : 'dark';
}

function normalizeTheme(value: unknown): Theme {
  if (typeof value !== 'string' || !(THEMES as readonly string[]).includes(value)) {
    throw new AuthError(400, 'Choose a valid theme.');
  }
  return value as Theme;
}

function normalizePermissions(value: unknown): Permission[] {
  if (!Array.isArray(value)) throw new AuthError(400, 'Permissions must be a list.');
  if (value.some((p) => typeof p !== 'string' || !ALL_PERMISSIONS.includes(p as Permission))) {
    throw new AuthError(400, 'One or more permissions are not valid.');
  }
  const selected = new Set(value as Permission[]);
  const permissions = ALL_PERMISSIONS.filter((p) => selected.has(p));
  if (!permissions.length) throw new AuthError(400, 'Select at least one permission.');
  if (permissions.includes('inventory.manage') && !permissions.includes('inventory.view')) {
    throw new AuthError(400, 'Edit assets also needs View inventory.');
  }
  return permissions;
}

function parsePermissions(value: unknown): Permission[] {
  let parsed = value;
  if (typeof value === 'string') {
    try { parsed = JSON.parse(value); } catch { return []; }
  }
  if (!Array.isArray(parsed)) return [];
  return ALL_PERMISSIONS.filter((p) => parsed.includes(p));
}

// ── Passwords and sessions ───────────────────────────────────

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const [scheme, saltHex, hashHex] = stored.split('$');
  if (scheme !== 'scrypt' || !saltHex || !hashHex) return false;
  try {
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(hashHex, 'hex');
    if (salt.length !== 16 || expected.length !== 64) return false;
    const actual = crypto.scryptSync(password, salt, 64);
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

const DUMMY_PASSWORD_HASH = hashPassword('sightline-invalid-password');

function tokenHash(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function publicSessionId(hash: string): string {
  return crypto.createHash('sha256').update(`session:${hash}`).digest('hex').slice(0, 24);
}

function cleanIpAddress(raw: string | undefined): string {
  const value = (raw ?? '').trim();
  return (value.startsWith('::ffff:') ? value.slice(7) : value).slice(0, 64);
}

function browserLabel(raw: string | undefined): string {
  const ua = (raw ?? '').trim();
  if (!ua) return 'Unknown browser';
  const checks: Array<{ pattern: RegExp; name: string }> = [
    { pattern: /\bEdg(?:A|iOS)?\/(\d+)/, name: 'Edge' },
    { pattern: /\bOPR\/(\d+)/, name: 'Opera' },
    { pattern: /\bFirefox\/(\d+)/, name: 'Firefox' },
    { pattern: /\b(?:HeadlessChrome|Chrome|CriOS)\/(\d+)/, name: 'Chrome' },
    { pattern: /\bVersion\/(\d+).*Safari\//, name: 'Safari' },
    { pattern: /\bSafari\//, name: 'Safari' },
    { pattern: /\bMSIE (\d+)/, name: 'Internet Explorer' },
    { pattern: /\bTrident\//, name: 'Internet Explorer' },
    { pattern: /\bcurl\/(\d+)/, name: 'curl' },
  ];
  for (const { pattern, name } of checks) {
    const match = pattern.exec(ua);
    if (match) return match[1] ? `${name} ${match[1]}` : name;
  }
  return 'Unknown browser';
}

function osLabel(raw: string | undefined): string {
  const ua = (raw ?? '').trim();
  if (!ua) return 'Unknown OS';
  if (/Windows Phone/i.test(ua)) return 'Windows Phone';
  if (/Android/i.test(ua)) return 'Android';
  if (/\b(?:iPhone|iPad|iPod)\b/i.test(ua) || (/Macintosh/i.test(ua) && /Mobile\//i.test(ua))) return 'iOS';
  if (/Windows NT/i.test(ua)) return 'Windows';
  if (/CrOS/i.test(ua)) return 'ChromeOS';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'macOS';
  if (/Linux|X11/i.test(ua)) return 'Linux';
  return 'Unknown OS';
}

function deviceTypeLabel(raw: string | undefined): string {
  const ua = (raw ?? '').trim();
  if (!ua) return 'Unknown';
  if (/bot|crawler|spider|slurp/i.test(ua)) return 'Bot';
  if (/\biPad\b/i.test(ua) || (/Macintosh/i.test(ua) && /Mobile\//i.test(ua))) return 'Tablet';
  if (/\bAndroid\b/i.test(ua) && !/\bMobile\b/i.test(ua)) return 'Tablet';
  if (/\b(?:iPhone|iPod|Windows Phone|Mobile)\b/i.test(ua)) return 'Mobile';
  if (/Windows NT|Macintosh|Mac OS X|X11|Linux|CrOS/i.test(ua)) return 'Desktop';
  if (/curl|Wget|HTTPie|python/i.test(ua)) return 'Other';
  return 'Unknown';
}

function readCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    if (part.slice(0, index).trim() !== name) continue;
    const raw = part.slice(index + 1).trim();
    try { return decodeURIComponent(raw); } catch { return raw; }
  }
  return null;
}

function authUserFromToken(token: string | null): AuthUser | null {
  if (!token) return null;
  const hash = tokenHash(token);
  const row = db.prepare(`
    SELECT s.expires_at, u.id, u.username, u.display_name, u.role_id, u.enabled, u.theme,
           r.name AS role_name, r.permissions AS role_permissions
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    JOIN roles r ON r.id = u.role_id
    WHERE s.token_hash = ?
  `).get(hash) as Row | undefined;
  if (!row) return null;
  if (new Date(row.expires_at).getTime() <= Date.now() || !row.enabled) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hash);
    return null;
  }
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    roleId: row.role_id,
    roleName: row.role_name,
    permissions: parsePermissions(row.role_permissions),
    theme: readTheme(row.theme),
  };
}

function authenticateRequest(req: Request): AuthUser | null {
  const token = readCookie(req.headers.cookie, SESSION_COOKIE);
  const user = authUserFromToken(token);
  req.authUser = user ?? undefined;
  req.authTokenHash = user && token ? tokenHash(token) : undefined;
  return user;
}

function issueSession(req: Request, res: Response, userId: string): void {
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso());
  const token = crypto.randomBytes(32).toString('base64url');
  const now = nowIso();
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  const rawAgent = req.headers['user-agent'];
  const userAgent = Array.isArray(rawAgent) ? rawAgent.join(' ') : rawAgent;
  const ipAddress = cleanIpAddress(req.ip ?? req.socket.remoteAddress);
  const browser = browserLabel(userAgent);
  const os = osLabel(userAgent);
  const deviceType = deviceTypeLabel(userAgent);
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at, ip_address, browser, os, device_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
    tokenHash(token), userId, expiresAt, now, ipAddress, browser, os, deviceType,
  );
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_TTL_MS,
  });
}

function clearSession(req: Request, res: Response): void {
  const token = readCookie(req.headers.cookie, SESSION_COOKIE);
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash(token));
  res.clearCookie(SESSION_COOKIE, { path: '/' });
}

function revokeUserSessions(userId: string): void {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

export function listUserSessions(targetId: string, currentTokenHash?: string): UserSession[] {
  if (!getUser(targetId)) throw new AuthError(404, 'User not found.');
  const rows = db.prepare(`
    SELECT token_hash, created_at, expires_at, ip_address, browser, os, device_type
    FROM sessions
    WHERE user_id = ? AND expires_at > ?
    ORDER BY created_at DESC
  `).all(targetId, nowIso()) as Row[];
  return rows.map((row) => ({
    id: publicSessionId(row.token_hash),
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    current: !!currentTokenHash && row.token_hash === currentTokenHash,
    ipAddress: row.ip_address ?? '',
    browser: row.browser ?? '',
    os: row.os || 'Unknown OS',
    deviceType: row.device_type || 'Unknown',
  }));
}

export function endUserSession(targetId: string, sessionId: string, currentTokenHash?: string): { endedCurrent: boolean } {
  if (!getUser(targetId)) throw new AuthError(404, 'User not found.');
  const rows = db.prepare('SELECT token_hash FROM sessions WHERE user_id = ? AND expires_at > ?').all(targetId, nowIso()) as Row[];
  const match = rows.find((row) => publicSessionId(row.token_hash) === sessionId);
  if (!match) throw new AuthError(404, 'Active session not found.');
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(match.token_hash);
  return { endedCurrent: !!currentTokenHash && match.token_hash === currentTokenHash };
}

export function endUserSessions(targetId: string, currentTokenHash?: string): { ended: number; endedCurrent: boolean } {
  const active = listUserSessions(targetId, currentTokenHash);
  revokeUserSessions(targetId);
  return { ended: active.length, endedCurrent: active.some((session) => session.current) };
}

export function getAuthStatus(req: Request): AuthStatus {
  if (countUsers() === 0) return { needsSetup: true, authenticated: false };
  const user = authenticateRequest(req);
  return user ? { needsSetup: false, authenticated: true, user } : { needsSetup: false, authenticated: false };
}

// ── Roles ────────────────────────────────────────────────────

function rowToRole(row: Row): Role {
  return {
    id: row.id,
    name: row.name,
    description: row.description ?? '',
    permissions: parsePermissions(row.permissions),
    isBuiltIn: !!row.is_builtin,
    userCount: Number(row.user_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

const ROLE_SELECT = `
  SELECT r.*, (SELECT COUNT(*) FROM users u WHERE u.role_id = r.id) AS user_count
  FROM roles r
`;

export function listRoles(): Role[] {
  const rows = db.prepare(`${ROLE_SELECT} ORDER BY r.is_builtin DESC, r.created_at ASC, r.name COLLATE NOCASE ASC`).all() as Row[];
  return rows.map(rowToRole);
}

function getRole(id: string): Role | null {
  const row = db.prepare(`${ROLE_SELECT} WHERE r.id = ?`).get(id) as Row | undefined;
  return row ? rowToRole(row) : null;
}

function assertRoleNameAvailable(name: string, excludeId?: string): void {
  const row = excludeId
    ? db.prepare('SELECT id FROM roles WHERE name = ? COLLATE NOCASE AND id != ?').get(name, excludeId)
    : db.prepare('SELECT id FROM roles WHERE name = ? COLLATE NOCASE').get(name);
  if (row) throw new AuthError(409, 'A role with this name already exists.');
}

function countActiveManagers(exclude: { userId?: string; roleId?: string } = {}): number {
  const rows = db.prepare(`
    SELECT u.id, u.role_id, r.permissions
    FROM users u JOIN roles r ON r.id = u.role_id
    WHERE u.enabled = 1
  `).all() as Row[];
  return rows.filter((row) => {
    if (exclude.userId && row.id === exclude.userId) return false;
    if (exclude.roleId && row.role_id === exclude.roleId) return false;
    return parsePermissions(row.permissions).includes('users.manage');
  }).length;
}

export function createRole(input: { name: unknown; description?: unknown; permissions: unknown }): Role {
  const name = normalizeRoleName(input.name);
  const description = typeof input.description === 'string' ? input.description.trim().slice(0, 240) : '';
  const permissions = normalizePermissions(input.permissions);
  assertRoleNameAvailable(name);
  const id = newId('rol');
  const now = nowIso();
  db.prepare(`
    INSERT INTO roles (id, name, description, permissions, is_builtin, created_at, updated_at)
    VALUES (?, ?, ?, ?, 0, ?, ?)
  `).run(id, name, description, JSON.stringify(permissions), now, now);
  return getRole(id)!;
}

export function updateRole(id: string, input: { name?: unknown; description?: unknown; permissions?: unknown }): Role {
  const existing = getRole(id);
  if (!existing) throw new AuthError(404, 'Role not found.');
  const name = input.name !== undefined ? normalizeRoleName(input.name) : existing.name;
  const description = input.description !== undefined
    ? (typeof input.description === 'string' ? input.description.trim().slice(0, 240) : '')
    : existing.description;
  const permissions = input.permissions !== undefined ? normalizePermissions(input.permissions) : existing.permissions;
  assertRoleNameAvailable(name, id);

  const activeUsers = Number((db.prepare('SELECT COUNT(*) AS c FROM users WHERE role_id = ? AND enabled = 1').get(id) as Row).c);
  if (existing.permissions.includes('users.manage') && !permissions.includes('users.manage') && activeUsers > 0 && countActiveManagers({ roleId: id }) < 1) {
    throw new AuthError(400, 'Sightline must keep at least one active user who can manage users and roles.');
  }

  db.prepare('UPDATE roles SET name = ?, description = ?, permissions = ?, updated_at = ? WHERE id = ?').run(
    name, description, JSON.stringify(permissions), nowIso(), id,
  );
  return getRole(id)!;
}

export function resetBuiltInRole(id: string): Role {
  const existing = getRole(id);
  if (!existing) throw new AuthError(404, 'Role not found.');
  const defaults = BUILTIN_ROLES.find((role) => role.id === id);
  if (!existing.isBuiltIn || !defaults) throw new AuthError(400, 'Only built-in roles can be reset.');
  assertRoleNameAvailable(defaults.name, id);

  const activeUsers = Number((db.prepare('SELECT COUNT(*) AS c FROM users WHERE role_id = ? AND enabled = 1').get(id) as Row).c);
  if (existing.permissions.includes('users.manage') && !defaults.permissions.includes('users.manage') && activeUsers > 0 && countActiveManagers({ roleId: id }) < 1) {
    throw new AuthError(400, 'Sightline must keep at least one active user who can manage users and roles.');
  }

  db.prepare('UPDATE roles SET name = ?, description = ?, permissions = ?, updated_at = ? WHERE id = ?').run(
    defaults.name, defaults.description, JSON.stringify(defaults.permissions), nowIso(), id,
  );
  return getRole(id)!;
}

export function deleteRole(id: string): void {
  const existing = getRole(id);
  if (!existing) throw new AuthError(404, 'Role not found.');
  if (existing.isBuiltIn) throw new AuthError(400, 'Built-in roles cannot be deleted.');
  if (existing.userCount > 0) throw new AuthError(400, 'Move users to another role before deleting this role.');
  db.prepare('DELETE FROM roles WHERE id = ?').run(id);
}

// ── Users ────────────────────────────────────────────────────

function rowToUser(row: Row): User {
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    roleId: row.role_id,
    roleName: row.role_name,
    enabled: !!row.enabled,
    theme: readTheme(row.theme),
    lastLoginAt: row.last_login_at ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

const USER_SELECT = `
  SELECT u.id, u.username, u.display_name, u.role_id, u.enabled, u.theme, u.last_login_at, u.created_at, u.updated_at,
         r.name AS role_name
  FROM users u JOIN roles r ON r.id = u.role_id
`;

function countUsers(): number {
  return Number((db.prepare('SELECT COUNT(*) AS c FROM users').get() as Row).c);
}

export function listUsers(): User[] {
  const rows = db.prepare(`${USER_SELECT} ORDER BY u.created_at ASC, u.username COLLATE NOCASE ASC`).all() as Row[];
  return rows.map(rowToUser);
}

function getUser(id: string): User | null {
  const row = db.prepare(`${USER_SELECT} WHERE u.id = ?`).get(id) as Row | undefined;
  return row ? rowToUser(row) : null;
}

function toAuthUser(user: User): AuthUser {
  const role = getRole(user.roleId);
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    roleId: user.roleId,
    roleName: user.roleName,
    permissions: role?.permissions ?? [],
    theme: user.theme,
  };
}

export function createUser(input: { username: unknown; displayName: unknown; roleId: unknown; password: unknown; enabled?: unknown }): User {
  const username = normalizeEmail(input.username);
  const displayName = normalizeDisplayName(input.displayName);
  const password = normalizePassword(input.password);
  const roleId = typeof input.roleId === 'string' ? input.roleId.trim() : '';
  if (!roleId || !getRole(roleId)) throw new AuthError(400, 'Choose a valid role.');
  if (input.enabled !== undefined && typeof input.enabled !== 'boolean') throw new AuthError(400, 'enabled must be true or false.');
  const enabled = input.enabled === undefined ? true : input.enabled;
  if (db.prepare('SELECT id FROM users WHERE username = ?').get(username)) {
    throw new AuthError(409, 'A user with this email already exists.');
  }
  const id = newId('usr');
  const now = nowIso();
  db.prepare(`
    INSERT INTO users (id, username, display_name, role_id, password_hash, enabled, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, username, displayName, roleId, hashPassword(password), enabled ? 1 : 0, now, now);
  return getUser(id)!;
}

function setupAdministrator(input: { username: unknown; displayName: unknown; password: unknown }): User {
  if (countUsers() > 0) throw new AuthError(400, 'Setup is already complete. Sign in instead.');
  return createUser({ username: input.username, displayName: input.displayName, roleId: ROLE_IDS.admin, password: input.password });
}

function authenticateUser(usernameRaw: unknown, passwordRaw: unknown): User {
  const username = typeof usernameRaw === 'string' ? usernameRaw.trim().toLowerCase() : '';
  const password = typeof passwordRaw === 'string' ? passwordRaw : '';
  const row = db.prepare(`
    SELECT u.id, u.password_hash, u.enabled
    FROM users u WHERE u.username = ?
  `).get(username) as Row | undefined;
  const valid = verifyPassword(password, row?.password_hash ?? DUMMY_PASSWORD_HASH);
  if (!row || !valid) throw new AuthError(401, 'Invalid email or password.');
  if (!row.enabled) throw new AuthError(403, 'This account is disabled.');
  const now = nowIso();
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now, row.id);
  return getUser(row.id)!;
}

export function updateUserAccount(
  actorId: string,
  targetId: string,
  input: { displayName?: unknown; roleId?: unknown; password?: unknown; enabled?: unknown },
): { user: User; passwordChanged: boolean } {
  const existing = getUser(targetId);
  if (!existing) throw new AuthError(404, 'User not found.');

  const displayName = input.displayName !== undefined ? normalizeDisplayName(input.displayName) : existing.displayName;
  const roleId = input.roleId !== undefined ? (typeof input.roleId === 'string' ? input.roleId.trim() : '') : existing.roleId;
  if (targetId === actorId && roleId !== existing.roleId) throw new AuthError(400, 'You cannot change your own role.');
  const nextRole = getRole(roleId);
  if (!nextRole) throw new AuthError(400, 'Choose a valid role.');

  if (input.enabled !== undefined && typeof input.enabled !== 'boolean') throw new AuthError(400, 'enabled must be true or false.');
  const enabled = input.enabled !== undefined ? input.enabled : existing.enabled;
  if (!enabled && targetId === actorId) throw new AuthError(400, 'You cannot disable your own account.');

  let newPasswordHash: string | null = null;
  if (input.password !== undefined && input.password !== null && input.password !== '') {
    const password = normalizePassword(input.password, 'New password');
    newPasswordHash = hashPassword(password);
  }

  const existingRole = getRole(existing.roleId);
  const targetWasActiveManager = existing.enabled && !!existingRole?.permissions.includes('users.manage');
  const targetStaysActiveManager = enabled && nextRole.permissions.includes('users.manage');
  if (targetWasActiveManager && !targetStaysActiveManager && countActiveManagers({ userId: targetId }) < 1) {
    throw new AuthError(400, 'Sightline must keep at least one active user who can manage users and roles.');
  }

  db.prepare(`
    UPDATE users SET display_name = ?, role_id = ?, enabled = ?, password_hash = COALESCE(?, password_hash), updated_at = ? WHERE id = ?
  `).run(displayName, roleId, enabled ? 1 : 0, newPasswordHash, nowIso(), targetId);

  if (!enabled || newPasswordHash) revokeUserSessions(targetId);
  return { user: getUser(targetId)!, passwordChanged: !!newPasswordHash };
}

export function changeOwnPassword(userId: string, input: { currentPassword: unknown; password: unknown }): void {
  if (typeof input.currentPassword !== 'string' || !input.currentPassword) {
    throw new AuthError(400, 'Enter your current password.');
  }
  const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(userId) as Row | undefined;
  if (!row || !verifyPassword(input.currentPassword, row.password_hash)) {
    throw new AuthError(400, 'Current password is not correct.');
  }
  if (typeof input.password !== 'string' || !input.password) {
    throw new AuthError(400, passwordError('New password'));
  }
  updateUserAccount(userId, userId, { password: input.password });
}

export function setOwnTheme(userId: string, value: unknown): Theme {
  const theme = normalizeTheme(value);
  const result = db.prepare('UPDATE users SET theme = ?, updated_at = ? WHERE id = ?').run(theme, nowIso(), userId);
  if (!Number(result.changes)) throw new AuthError(404, 'User not found.');
  return theme;
}

export function deleteUserAccount(actorId: string, targetId: string): void {
  if (actorId === targetId) throw new AuthError(400, 'You cannot delete your own account.');
  const existing = getUser(targetId);
  if (!existing) throw new AuthError(404, 'User not found.');
  const role = getRole(existing.roleId);
  if (existing.enabled && role?.permissions.includes('users.manage') && countActiveManagers({ userId: targetId }) < 1) {
    throw new AuthError(400, 'Sightline must keep at least one active user who can manage users and roles.');
  }
  revokeUserSessions(targetId);
  db.prepare('DELETE FROM users WHERE id = ?').run(targetId);
}

// ── HTTP middleware and session actions ──────────────────────

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const user = req.authUser ?? authenticateRequest(req);
  if (!user) {
    res.status(401).json({ error: 'Sign in to continue.' });
    return;
  }
  next();
}

function authorize(check: (permissions: Permission[]) => boolean) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const user = req.authUser ?? authenticateRequest(req);
    if (!user) {
      res.status(401).json({ error: 'Sign in to continue.' });
      return;
    }
    if (!check(user.permissions)) {
      res.status(403).json({ error: 'You do not have permission to do this.' });
      return;
    }
    next();
  };
}

export function requirePermission(permission: Permission) {
  return authorize((permissions) => permissions.includes(permission));
}

export function requireAnyPermission(permissions: Permission[]) {
  return authorize((allowed) => permissions.some((permission) => allowed.includes(permission)));
}

export function setupSession(req: Request, res: Response): { user: AuthUser } {
  const body = req.body ?? {};
  const user = setupAdministrator({ username: body.username, displayName: body.displayName, password: body.password });
  issueSession(req, res, user.id);
  return { user: toAuthUser(user) };
}

export function loginSession(req: Request, res: Response): { user: AuthUser } {
  const body = req.body ?? {};
  const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
  const key = `${req.ip ?? ''}|${username}`;
  const now = Date.now();
  const record = loginFailures.get(key);
  if (record && record.resetAt > now && record.count >= LOGIN_MAX_FAILURES) {
    throw new AuthError(429, 'Too many sign-in attempts. Wait 15 minutes and try again.');
  }
  let user: User;
  try {
    user = authenticateUser(body.username, body.password);
  } catch (err) {
    if (record && record.resetAt > now) record.count += 1;
    else loginFailures.set(key, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
    if (loginFailures.size > 1000) {
      for (const [entryKey, entry] of loginFailures) {
        if (entry.resetAt <= now) loginFailures.delete(entryKey);
      }
    }
    throw err;
  }
  loginFailures.delete(key);
  issueSession(req, res, user.id);
  return { user: toAuthUser(user) };
}

export function logoutSession(req: Request, res: Response): void {
  clearSession(req, res);
}

export function refreshUserSession(req: Request, res: Response, userId: string): void {
  issueSession(req, res, userId);
}
