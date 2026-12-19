import { useState } from 'react';
import { ArrowRight, Lock, ShieldCheck, UserRound, X } from 'lucide-react';
import type { AuthUser } from '../../shared/auth';
import { PASSWORD_HINT, isStrongPassword, isValidEmail, passwordError } from '../../shared/auth';
import { apiPost } from '../lib/api';
import { Field, Spinner } from '../components/ui';

export function AuthPage({ mode, onAuthenticated }: { mode: 'setup' | 'login'; onAuthenticated: (user: AuthUser) => void }) {
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const setup = mode === 'setup';

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!username.trim()) { setError('Enter an email address.'); return; }
    if (setup && !isValidEmail(username)) { setError('Enter a valid email address.'); return; }
    if (setup && !displayName.trim()) { setError('Enter a display name.'); return; }
    if (!password) { setError('Enter a password.'); return; }
    if (setup && !isStrongPassword(password)) { setError(passwordError()); return; }
    if (setup && password !== confirm) { setError('Passwords do not match.'); return; }
    setBusy(true);
    try {
      const res = setup
        ? await apiPost<{ user: AuthUser }>('/api/auth/setup', { username: username.trim(), displayName: displayName.trim(), password })
        : await apiPost<{ user: AuthUser }>('/api/auth/login', { username: username.trim(), password });
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not sign in.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-shell">
      <div className="auth-shell__glow" aria-hidden="true" />
      <div className="auth-card">
        <div className="auth-card__main">
          <div className="auth-brand">
            <span className="auth-brand__mark" aria-hidden="true">
              <svg viewBox="0 0 32 32" width="34" height="34">
                <rect width="32" height="32" rx="9" fill="var(--accent)" />
                <path d="M8 12.5 16 8l8 4.5v7L16 24l-8-4.5v-7Z" fill="none" stroke="var(--accent-ink)" strokeWidth="2.2" strokeLinejoin="round" />
                <circle cx="16" cy="16" r="3" fill="var(--accent-ink)" />
              </svg>
            </span>
            <span className="auth-brand__text">
              <strong>Sightline</strong>
            </span>
          </div>

          <div className="eyebrow">{setup ? 'First-run setup' : 'Workspace sign in'}</div>
          <h1>{setup ? 'Create your administrator account' : 'Welcome back'}</h1>
          <p className="auth-sub">
            {setup
              ? 'This is the first account for this Sightline workspace. It gets the Administrator role with full access. You can add more users and roles after you sign in.'
              : 'Sign in with your Sightline email address and password to open the inventory workspace.'}
          </p>

          <form className="scan-form auth-form" onSubmit={submit} noValidate>
            <Field label="Email" required hint={setup ? 'Used to sign in. Example: alex@company.com.' : undefined}>
              <input
                className="input"
                type={setup ? 'email' : 'text'}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={setup ? 'admin@example.com' : 'you@example.com'}
                autoComplete="email"
                maxLength={254}
                autoFocus
                spellCheck={false}
              />
            </Field>
            {setup && (
              <Field label="Display name" required hint="Shown on your account and in activity. Example: Alex Morgan.">
                <input
                  className="input"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Alex Morgan"
                  autoComplete="name"
                  maxLength={80}
                />
              </Field>
            )}
            <Field label="Password" required hint={setup ? PASSWORD_HINT : undefined}>
              <input
                className="input"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={setup ? 'Create a password' : 'Your password'}
                autoComplete={setup ? 'new-password' : 'current-password'}
                maxLength={200}
              />
            </Field>
            {setup && (
              <Field label="Confirm password" required>
                <input
                  className="input"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="Repeat the password"
                  autoComplete="new-password"
                  maxLength={200}
                />
              </Field>
            )}
            {error && <div className="form-error" role="alert"><X size={15} /> {error}</div>}
            <button type="submit" className="btn btn--primary btn--block auth-submit" disabled={busy}>
              {busy ? <><Spinner size={15} /> {setup ? 'Creating account…' : 'Signing in…'}</> : <>{setup ? 'Create administrator' : 'Sign in'} <ArrowRight size={15} /></>}
            </button>
          </form>
        </div>

        <aside className="auth-card__aside">
          <span className="auth-pill"><ShieldCheck size={14} /> Local access control</span>
          <h2>Each user gets a role. Each role gets permissions.</h2>
          <ul className="auth-points">
            <li><Lock size={16} /><span>Passwords are hashed with scrypt. Sign-in sessions use HTTP-only cookies.</span></li>
            <li><UserRound size={16} /><span>Built-in Administrator, Technician and Viewer roles. Create custom roles for other duties.</span></li>
            <li><ShieldCheck size={16} /><span>API routes check permissions on every request.</span></li>
          </ul>
        </aside>
      </div>
      <p className="auth-foot">Sightline v1.0 · Local workspace</p>
    </div>
  );
}
