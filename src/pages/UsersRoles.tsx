import { useCallback, useEffect, useRef, useState } from 'react';
import { Check, KeyRound, LogOut, Pencil, RotateCcw, Shield, ShieldCheck, Trash2, UserPlus, Users } from 'lucide-react';
import type { Permission, Role, User, UserSession } from '../../shared/auth';
import { ALL_PERMISSIONS, BUILTIN_ROLES, PASSWORD_HINT, PERMISSIONS, ROLE_IDS, isStrongPassword, isValidEmail, passwordError } from '../../shared/auth';
import { apiDelete, apiGet, apiPatch, apiPost, formatDate, formatDateTime, pluralize, timeAgo } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { scrollModalToTop } from '../lib/modal-scroll';
import { ConfirmDialog, EmptyState, Field, InlineNotice, Modal, PageSkeleton, Spinner, cx } from '../components/ui';

const PERMISSION_LABEL: Record<string, string> = Object.fromEntries(PERMISSIONS.map((permission) => [permission.key, permission.label]));
const DEFAULT_ROLE_BY_ID = new Map(BUILTIN_ROLES.map((role) => [role.id, role]));

function isDefaultRole(role: Role): boolean {
  const defaults = DEFAULT_ROLE_BY_ID.get(role.id);
  if (!defaults) return false;
  if (role.name !== defaults.name || role.description !== defaults.description) return false;
  if (role.permissions.length !== defaults.permissions.length) return false;
  const defaultsSet = new Set(defaults.permissions);
  return role.permissions.every((permission) => defaultsSet.has(permission));
}

function initials(name: string, fallback: string): string {
  return (name.trim().charAt(0) || fallback.charAt(0) || 'U').toUpperCase();
}

type ConfirmAction =
  | { kind: 'delete-user'; user: User }
  | { kind: 'delete-role'; role: Role }
  | { kind: 'reset-role'; role: Role };

export function UsersRoles() {
  const { toast, user: currentUser } = useAppActions();
  const [users, setUsers] = useState<User[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [userModal, setUserModal] = useState<{ open: boolean; existing?: User; key: number }>({ open: false, key: 0 });
  const [roleModal, setRoleModal] = useState<{ open: boolean; existing?: Role; key: number }>({ open: false, key: 0 });
  const [deletingUser, setDeletingUser] = useState<string | null>(null);
  const [deletingRole, setDeletingRole] = useState<string | null>(null);
  const [resettingRole, setResettingRole] = useState<string | null>(null);
  const [confirmAction, setConfirmAction] = useState<ConfirmAction | null>(null);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [sessionsFor, setSessionsFor] = useState<User | null>(null);
  const confirmBusy = !!confirmAction && (
    confirmAction.kind === 'delete-user'
      ? deletingUser === confirmAction.user.id
      : confirmAction.kind === 'delete-role'
        ? deletingRole === confirmAction.role.id
        : resettingRole === confirmAction.role.id
  );

  const load = useCallback(() => {
    setError(null);
    Promise.all([apiGet<{ items: User[] }>('/api/users'), apiGet<{ items: Role[] }>('/api/roles')])
      .then(([userRes, roleRes]) => {
        setUsers(userRes.items);
        setRoles(roleRes.items);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load users and roles.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function removeUser(target: User) {
    setDeletingUser(target.id);
    setConfirmError(null);
    try {
      await apiDelete(`/api/users/${target.id}`);
      toast('User deleted.', 'success');
      setConfirmAction(null);
      load();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not delete the user.';
      setConfirmError(message);
      toast(message, 'error');
    } finally {
      setDeletingUser(null);
    }
  }

  async function removeRole(role: Role) {
    setDeletingRole(role.id);
    setConfirmError(null);
    try {
      await apiDelete(`/api/roles/${role.id}`);
      toast('Role deleted.', 'success');
      setConfirmAction(null);
      load();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not delete the role.';
      setConfirmError(message);
      toast(message, 'error');
    } finally {
      setDeletingRole(null);
    }
  }

  async function resetRole(role: Role) {
    const defaults = DEFAULT_ROLE_BY_ID.get(role.id);
    const label = defaults?.name ?? role.name;
    setResettingRole(role.id);
    setConfirmError(null);
    try {
      await apiPost(`/api/roles/${role.id}/reset`, {});
      toast(`${label} reset to defaults.`, 'success');
      setConfirmAction(null);
      window.dispatchEvent(new Event('sightline:refresh-auth'));
      load();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not reset the role.';
      setConfirmError(message);
      toast(message, 'error');
    } finally {
      setResettingRole(null);
    }
  }

  if (loading && !users.length && !roles.length) return <PageSkeleton rows={4} />;

  const activeUsers = users.filter((user) => user.enabled).length;

  return (
    <div className="page-stack users-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Access <span className="eyebrow__sep">/</span> Users, roles &amp; permissions</div>
          <h1>Users &amp; roles</h1>
          <p className="page-sub">Create sign-in accounts for your team. Assign a role to each user. Each role grants a set of permissions that the server checks on every request.</p>
        </div>
        <div className="page-head__actions">
          <button type="button" className="btn btn--secondary" onClick={() => setRoleModal((prev) => ({ open: true, key: prev.key + 1 }))}><Shield size={15} /> New role</button>
          <button type="button" className="btn btn--primary" onClick={() => setUserModal((prev) => ({ open: true, key: prev.key + 1 }))}><UserPlus size={16} /> New user</button>
        </div>
      </div>

      {error && <InlineNotice tone="error">{error} <button className="link-btn" onClick={load}>Try again</button></InlineNotice>}

      <div className="access-summary">
        <div className="integration-summary__item"><Users size={16} /><span><b>{pluralize(users.length, 'user')}</b> · {activeUsers} active</span></div>
        <div className="integration-summary__item"><Shield size={16} /><span><b>{pluralize(roles.length, 'role')}</b> · {roles.filter((role) => !role.isBuiltIn).length} custom</span></div>
        <div className="integration-summary__item"><ShieldCheck size={16} /><span><b>{PERMISSIONS.length}</b> permissions available</span></div>
      </div>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Users</h2>
            <p className="page-sub">Each user signs in with an email address and password and gets the permissions of their role.</p>
          </div>
        </div>
        <div className="card table-card">
          {users.length === 0 ? (
            <EmptyState
              icon={<Users size={28} />}
              title="No users yet"
              description="Create a user account and assign a role."
              action={<button type="button" className="btn btn--primary" onClick={() => setUserModal((prev) => ({ open: true, key: prev.key + 1 }))}><UserPlus size={15} /> New user</button>}
            />
          ) : (
            <div className="table-scroll">
              <table className="data-table users-table">
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Last sign-in</th>
                    <th>Created</th>
                    <th aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {users.map((account) => {
                    const isSelf = account.id === currentUser.id;
                    return (
                      <tr key={account.id}>
                        <td>
                          <div className="user-cell">
                            <span className="user-avatar">{initials(account.displayName, account.username)}</span>
                            <span className="user-cell__text">
                              <strong>{account.displayName} {isSelf && <span className="pill pill--info user-you">You</span>}</strong>
                              <small className="mono">{account.username}</small>
                            </span>
                          </div>
                        </td>
                        <td><span className="role-chip">{account.roleName}</span></td>
                        <td><span className={cx('pill', account.enabled ? 'pill--ok' : 'pill--neutral')}>{account.enabled ? 'Active' : 'Disabled'}</span></td>
                        <td><span className="time-cell" title={account.lastLoginAt ? formatDateTime(account.lastLoginAt) : undefined}>{account.lastLoginAt ? timeAgo(account.lastLoginAt) : 'Never'}</span></td>
                        <td><span className="time-cell">{formatDate(account.createdAt)}</span></td>
                        <td>
                          <div className="row-actions">
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => setSessionsFor(account)} aria-label={`Active sessions for ${account.displayName}`} title="Active sessions"><KeyRound size={14} /></button>
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => setUserModal((prev) => ({ open: true, existing: account, key: prev.key + 1 }))} aria-label={`Edit ${account.displayName}`} title="Edit user"><Pencil size={14} /></button>
                            <button
                              type="button"
                              className="icon-btn icon-btn--sm"
                              onClick={() => { setConfirmError(null); setConfirmAction({ kind: 'delete-user', user: account }); }}
                              disabled={isSelf || deletingUser === account.id}
                              title={isSelf ? 'You cannot delete your own account.' : 'Delete user'}
                              aria-label={`Delete ${account.displayName}`}
                            >
                              {deletingUser === account.id ? <Spinner size={13} /> : <Trash2 size={14} />}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Roles &amp; permissions</h2>
            <p className="page-sub">Edit any role to change its permissions, or create a custom role. Built-in roles cannot be deleted.</p>
          </div>
        </div>
        <div className="role-grid">
          {roles.map((role) => {
            const roleIsDefault = role.isBuiltIn && isDefaultRole(role);
            return (
            <article className="card role-card" key={role.id}>
              <div className="role-card__head">
                <span className="role-card__icon"><Shield size={18} /></span>
                <div className="role-card__title">
                  <h3>{role.name}</h3>
                  <span>{role.isBuiltIn ? 'Built-in role' : `${pluralize(role.userCount, 'user')} assigned`}</span>
                </div>
                <span className={cx('pill', role.isBuiltIn ? 'pill--neutral' : 'pill--info')}>{role.isBuiltIn ? 'Built-in' : 'Custom'}</span>
              </div>
              <p className="role-card__desc">{role.description || 'No description.'}</p>
              <div className="role-card__perms">
                {role.permissions.map((permission) => (
                  <span className="perm-chip" key={permission}><Check size={11} /> {PERMISSION_LABEL[permission] ?? permission}</span>
                ))}
              </div>
              <div className="role-card__foot">
                <span className="role-card__note">{role.isBuiltIn ? 'Built-in role. Edit to change it, or reset it to defaults.' : role.userCount > 0 ? 'Assigned to users.' : 'Not assigned yet.'}</span>
                <div className="role-card__actions">
                  <button type="button" className="btn btn--ghost btn--xs" onClick={() => setRoleModal((prev) => ({ open: true, existing: role, key: prev.key + 1 }))}><Pencil size={12} /> Edit</button>
                  {role.isBuiltIn && (
                    <button
                      type="button"
                      className="btn btn--ghost btn--xs"
                      onClick={() => { setConfirmError(null); setConfirmAction({ kind: 'reset-role', role }); }}
                      disabled={roleIsDefault || resettingRole === role.id}
                      title={roleIsDefault ? 'This role already uses the default values.' : 'Restore default name, description and permissions.'}
                    >
                      {resettingRole === role.id ? <Spinner size={12} /> : <RotateCcw size={12} />} Reset
                    </button>
                  )}
                  {!role.isBuiltIn && (
                    <button
                      type="button"
                      className="btn btn--ghost btn--xs btn--danger-text"
                      onClick={() => { setConfirmError(null); setConfirmAction({ kind: 'delete-role', role }); }}
                      disabled={deletingRole === role.id || role.userCount > 0}
                      title={role.userCount > 0 ? 'Move users to another role first.' : 'Delete role'}
                    >
                      {deletingRole === role.id ? <Spinner size={12} /> : <Trash2 size={12} />} Delete
                    </button>
                  )}
                </div>
              </div>
            </article>
            );
          })}
        </div>
      </section>

      {userModal.open && (
        <UserModal
          key={userModal.key}
          existing={userModal.existing}
          roles={roles}
          isSelf={userModal.existing?.id === currentUser.id}
          onClose={() => setUserModal((prev) => ({ ...prev, open: false }))}
          onSaved={(saved) => {
            setUserModal((prev) => ({ ...prev, open: false }));
            toast(userModal.existing ? 'User updated.' : 'User created.', 'success');
            if (saved.id === currentUser.id) {
              // Pick up a new display name or role in the sidebar after a self edit.
              window.dispatchEvent(new Event('sightline:refresh-auth'));
            }
            load();
          }}
        />
      )}
      {roleModal.open && (
        <RoleModal
          key={roleModal.key}
          existing={roleModal.existing}
          onClose={() => setRoleModal((prev) => ({ ...prev, open: false }))}
          onSaved={() => {
            setRoleModal((prev) => ({ ...prev, open: false }));
            toast(roleModal.existing ? 'Role updated.' : 'Role created.', 'success');
            // Pick up role name or permission changes for the signed-in user.
            window.dispatchEvent(new Event('sightline:refresh-auth'));
            load();
          }}
        />
      )}
      {sessionsFor && (
        <SessionsModal
          key={sessionsFor.id}
          user={sessionsFor}
          onClose={() => setSessionsFor(null)}
        />
      )}
      {confirmAction && (
        <ConfirmDialog
          open
          onClose={() => { if (!confirmBusy) { setConfirmAction(null); setConfirmError(null); } }}
          title={confirmAction.kind === 'delete-user' ? 'Delete user' : confirmAction.kind === 'delete-role' ? 'Delete role' : 'Reset role to defaults'}
          subtitle={confirmAction.kind === 'delete-user' ? confirmAction.user.displayName : confirmAction.role.name}
          icon={confirmAction.kind === 'reset-role' ? <RotateCcw size={20} /> : <Trash2 size={20} />}
          confirmIcon={confirmAction.kind === 'reset-role' ? <RotateCcw size={14} /> : <Trash2 size={14} />}
          confirmLabel={confirmAction.kind === 'delete-user' ? 'Delete user' : confirmAction.kind === 'delete-role' ? 'Delete role' : 'Reset role'}
          busyLabel={confirmAction.kind === 'reset-role' ? 'Resetting…' : 'Deleting…'}
          busy={confirmBusy}
          error={confirmError}
          onConfirm={() => {
            if (confirmAction.kind === 'delete-user') void removeUser(confirmAction.user);
            else if (confirmAction.kind === 'delete-role') void removeRole(confirmAction.role);
            else void resetRole(confirmAction.role);
          }}
        >
          {confirmAction.kind === 'delete-user' && (
            <InlineNotice tone="warn">
              Sightline will delete the account for <strong>{confirmAction.user.displayName}</strong> and end their active sessions immediately. This cannot be undone.
            </InlineNotice>
          )}
          {confirmAction.kind === 'delete-role' && (
            <InlineNotice tone="warn">
              Sightline will delete the custom role <strong>{confirmAction.role.name}</strong>. This cannot be undone.
            </InlineNotice>
          )}
          {confirmAction.kind === 'reset-role' && (
            <InlineNotice tone="warn">
              Reset <strong>{confirmAction.role.name}</strong> to the default {DEFAULT_ROLE_BY_ID.get(confirmAction.role.id)?.name ?? confirmAction.role.name} role? This restores its default name, description and permissions.
            </InlineNotice>
          )}
        </ConfirmDialog>
      )}
    </div>
  );
}

function SessionsModal({ user, onClose }: { user: User; onClose: () => void }) {
  const { toast } = useAppActions();
  const [sessions, setSessions] = useState<UserSession[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [confirmEndAll, setConfirmEndAll] = useState(false);
  const [endAllError, setEndAllError] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    setLoading(true);
    apiGet<{ items: UserSession[] }>(`/api/users/${user.id}/sessions`)
      .then((res) => setSessions(res.items))
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load active sessions.'))
      .finally(() => setLoading(false));
  }, [user.id]);

  useEffect(() => {
    load();
  }, [load]);

  async function endOne(sessionId: string) {
    setBusy(sessionId);
    setError(null);
    try {
      const res = await apiDelete<{ ok: boolean; endedCurrent: boolean }>(`/api/users/${user.id}/sessions/${sessionId}`);
      if (res.endedCurrent) {
        onClose();
        window.dispatchEvent(new Event('sightline:unauthorized'));
        return;
      }
      setSessions((prev) => prev.filter((session) => session.id !== sessionId));
      toast('Session ended. That device must sign in again.', 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not end the session.');
    } finally {
      setBusy(null);
    }
  }

  async function endAll() {
    if (!sessions.length) return;
    setBusy('all');
    setError(null);
    setEndAllError(null);
    try {
      const res = await apiDelete<{ ok: boolean; endedCurrent: boolean; ended: number }>(`/api/users/${user.id}/sessions`);
      if (res.endedCurrent) {
        onClose();
        window.dispatchEvent(new Event('sightline:unauthorized'));
        return;
      }
      setSessions([]);
      setConfirmEndAll(false);
      toast(`${pluralize(res.ended, 'session')} ended.`, 'success');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not end the sessions.';
      setError(message);
      setEndAllError(message);
    } finally {
      setBusy(null);
    }
  }

  if (confirmEndAll) {
    const includesCurrent = sessions.some((session) => session.current);
    return (
      <ConfirmDialog
        open
        onClose={() => { if (busy !== 'all') { setConfirmEndAll(false); setEndAllError(null); } }}
        title="End all active sessions"
        subtitle={user.displayName}
        icon={<LogOut size={20} />}
        confirmIcon={<LogOut size={14} />}
        confirmLabel="End all sessions"
        busyLabel="Ending sessions…"
        busy={busy === 'all'}
        error={endAllError}
        onConfirm={() => { void endAll(); }}
      >
        <InlineNotice tone="warn">
          End every active session for <strong>{user.displayName}</strong>?{includesCurrent ? ' This includes your current session, so you will be signed out.' : ' Each device must sign in again.'}
        </InlineNotice>
      </ConfirmDialog>
    );
  }

  return (
    <Modal
      open
      onClose={() => { if (!busy) onClose(); }}
      title="Active sessions"
      subtitle={`${user.displayName} · ${user.username}. Each session ends on its own at the expiry time.`}
      icon={<KeyRound size={20} />}
      size="md"
      footer={
        <>
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={!!busy}>Close</button>
          <button type="button" className="btn btn--ghost btn--danger-text" onClick={() => { setEndAllError(null); setConfirmEndAll(true); }} disabled={!sessions.length || !!busy}>
            {busy === 'all' ? <Spinner size={13} /> : <LogOut size={13} />} End all sessions
          </button>
        </>
      }
    >
      {error && <InlineNotice tone="error">{error}</InlineNotice>}
      {loading ? (
        <div className="empty-inline"><Spinner size={14} /> Loading active sessions…</div>
      ) : sessions.length === 0 ? (
        <div className="empty-inline"><KeyRound size={14} /> No active sessions. This user is not signed in on any device.</div>
      ) : (
        <div className="session-list">
          {sessions.map((session) => (
            <div className="session-row" key={session.id}>
              <span className="session-row__icon"><KeyRound size={15} /></span>
              <div className="session-row__text">
                <strong>
                  <span>{session.browser || 'Unknown browser'}</span>
                  <span className="session-row__device">{session.os || 'Unknown OS'} · {session.deviceType || 'Unknown device'}</span>
                  {session.current && <span className="pill pill--info">Current</span>}
                </strong>
                <small>
                  {session.current ? 'This browser' : 'Signed-in device'} · IP {session.ipAddress || 'unknown'}
                </small>
                <small title={`Expires ${formatDateTime(session.expiresAt)}`}>
                  Signed in {formatDateTime(session.createdAt)} · Expires {timeAgo(session.expiresAt)}
                </small>
              </div>
              <button
                type="button"
                className="btn btn--ghost btn--xs btn--danger-text"
                onClick={() => endOne(session.id)}
                disabled={!!busy}
                aria-label={session.current ? 'End your current session' : 'End this session'}
              >
                {busy === session.id ? <Spinner size={12} /> : <LogOut size={12} />} End
              </button>
            </div>
          ))}
        </div>
      )}
    </Modal>
  );
}

function UserModal({ existing, roles, isSelf, onClose, onSaved }: {
  existing?: User;
  roles: Role[];
  isSelf: boolean;
  onClose: () => void;
  onSaved: (user: User) => void;
}) {
  const [displayName, setDisplayName] = useState(existing?.displayName ?? '');
  const [username, setUsername] = useState(existing?.username ?? '');
  const defaultRole = existing?.roleId ?? roles.find((role) => role.id === ROLE_IDS.viewer)?.id ?? roles[0]?.id ?? '';
  const [roleId, setRoleId] = useState(defaultRole);
  const [password, setPassword] = useState('');
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!displayName.trim()) { showError('Display name is required.'); return; }
    if (!existing && !username.trim()) { showError('Email is required.'); return; }
    if (!existing && !isValidEmail(username)) { showError('Enter a valid email address.'); return; }
    if (!roleId) { showError('Choose a role.'); return; }
    if (!existing && !isStrongPassword(password)) { showError(passwordError()); return; }
    if (existing && password && !isStrongPassword(password)) { showError(passwordError('New password')); return; }
    setSaving(true);
    try {
      if (existing) {
        const res = await apiPatch<{ user: User }>(`/api/users/${existing.id}`, {
          displayName: displayName.trim(),
          ...(isSelf ? {} : { roleId, enabled }),
          ...(password ? { password } : {}),
        });
        onSaved(res.user);
      } else {
        const res = await apiPost<{ user: User }>('/api/users', {
          username: username.trim(),
          displayName: displayName.trim(),
          roleId,
          password,
          enabled,
        });
        onSaved(res.user);
      }
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not save the user.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title={existing ? 'Edit user' : 'Create user'}
      subtitle={existing ? 'Update this account, role or password.' : 'The user signs in with this email address and password.'}
      icon={<UserPlus size={20} />}
      size="md"
    >
      <form ref={formRef} onSubmit={submit} className="scan-form" noValidate>
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <div className="form-grid form-grid--2">
          <Field label="Display name" required>
            <input className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Alex Morgan" maxLength={80} autoFocus />
          </Field>
          <Field label="Email" required hint={existing ? 'Email cannot be changed.' : 'Used to sign in. Example: alex@company.com.'}>
            <input className="input mono" type="email" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="alex@company.com" maxLength={254} disabled={!!existing} autoComplete="off" spellCheck={false} />
          </Field>
        </div>
        <div className="form-grid form-grid--2">
          <Field label="Role" required hint={isSelf ? 'You cannot change your own role.' : 'The role grants permissions to this user.'}>
            <select className="select" value={roleId} onChange={(e) => setRoleId(e.target.value)} disabled={isSelf}>
              {roles.map((role) => <option key={role.id} value={role.id}>{role.name}</option>)}
            </select>
          </Field>
          <Field label={existing ? 'New password (optional)' : 'Password'} required={!existing} hint={existing ? `Leave empty to keep the current password. A new password ends existing sessions. ${PASSWORD_HINT}` : PASSWORD_HINT}>
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder={existing ? 'Leave empty to keep it' : 'At least 8 characters'} autoComplete="new-password" maxLength={200} />
          </Field>
        </div>
        <label className={cx('check-row', isSelf && 'check-row--muted')} title={isSelf ? 'You cannot disable your own account.' : undefined}>
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} disabled={isSelf} />
          <span><strong>Account is active</strong><small>{isSelf ? 'You cannot disable your own account.' : 'Disabled users cannot sign in. Their sessions end immediately.'}</small></span>
        </label>
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>{saving ? <><Spinner size={15} /> Saving…</> : existing ? 'Save user' : 'Create user'}</button>
        </div>
      </form>
    </Modal>
  );
}

function RoleModal({ existing, onClose, onSaved }: { existing?: Role; onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState(existing?.name ?? '');
  const [description, setDescription] = useState(existing?.description ?? '');
  const [selected, setSelected] = useState<Permission[]>(() => {
    const initial = existing?.permissions ?? ['inventory.view'];
    if (initial.includes('inventory.manage') && !initial.includes('inventory.view')) {
      return ALL_PERMISSIONS.filter((key) => key === 'inventory.view' || initial.includes(key));
    }
    return initial;
  });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  function toggle(permission: Permission) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(permission)) next.delete(permission);
      else next.add(permission);
      if (permission === 'inventory.manage' && next.has(permission)) next.add('inventory.view');
      return ALL_PERMISSIONS.filter((key) => next.has(key));
    });
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (name.trim().length < 2) { showError('Role name must be at least 2 characters.'); return; }
    if (!selected.length) { showError('Select at least one permission.'); return; }
    setSaving(true);
    try {
      const body = { name: name.trim(), description: description.trim(), permissions: selected };
      if (existing) await apiPatch(`/api/roles/${existing.id}`, body);
      else await apiPost('/api/roles', body);
      onSaved();
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not save the role.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title={existing ? 'Edit role' : 'Create role'}
      subtitle={existing?.isBuiltIn ? 'Change the name, description or permissions for this built-in role. It cannot be deleted.' : 'Choose the actions this role can perform in Sightline.'}
      icon={<ShieldCheck size={20} />}
      size="lg"
    >
      <form ref={formRef} onSubmit={submit} className="scan-form">
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <div className="form-grid form-grid--2">
          <Field label="Role name" required>
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. NOC operator" maxLength={60} autoFocus />
          </Field>
          <Field label="Description" hint="Shown on the role card.">
            <input className="input" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What this role is for" maxLength={240} />
          </Field>
        </div>
        <div className="field">
          <span className="field__label">Permissions <span className="field__req">*</span></span>
          <div className="perm-grid">
            {PERMISSIONS.map((permission) => {
              const active = selected.includes(permission.key);
              const lockedView = permission.key === 'inventory.view' && selected.includes('inventory.manage');
              return (
                <label className={cx('perm-option', active && 'perm-option--active')} key={permission.key}>
                  <input type="checkbox" checked={active} disabled={lockedView} onChange={() => toggle(permission.key)} />
                  <span><strong>{permission.label}</strong><small>{permission.description}</small></span>
                </label>
              );
            })}
          </div>
        </div>
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>{saving ? <><Spinner size={15} /> Saving…</> : existing ? 'Save role' : 'Create role'}</button>
        </div>
      </form>
    </Modal>
  );
}
