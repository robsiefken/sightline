import {
  deleteOldGoogleOAuthStates,
  finishGoogleOAuthStateRow,
  getGoogleOAuthStateRow,
  saveGoogleOAuthStateRow,
  saveGoogleSettingsRow,
} from './db';
import {
  DEFAULT_AUTH_URL,
  DEFAULT_TOKEN_URL,
  GOOGLE_SCOPE,
  isGoogleDomain,
  parseUrlSetting,
} from './google';
import type { Env } from './types';

const OAUTH_STATE_TTL_MS = 15 * 60 * 1000;

export type OAuthStartResult =
  | { ok: true; state: string; url: string; redirectUri: string }
  | { ok: false; fields: Record<string, string>; message: string };

export interface OAuthCallbackResult {
  ok: boolean;
  message: string;
}

/** The redirect URI the Google Cloud OAuth client must allow for this app origin. */
export function googleOAuthRedirectUri(origin: string): string {
  return `${origin}/api/shared-contacts/oauth/callback`;
}

function oauthEndpoints(env: Env): { authUrl: string; tokenUrl: string; problems: string[] } {
  const problems: string[] = [];
  const authUrl = parseUrlSetting(env.GOOGLE_AUTH_URL, DEFAULT_AUTH_URL, 'GOOGLE_AUTH_URL', problems);
  const tokenUrl = parseUrlSetting(env.GOOGLE_TOKEN_URL, DEFAULT_TOKEN_URL, 'GOOGLE_TOKEN_URL', problems);
  return { authUrl, tokenUrl, problems };
}

/** Check the entered OAuth client values and build the Google consent URL. */
export async function startGoogleOAuth(
  env: Env,
  origin: string,
  raw: Record<string, unknown>,
): Promise<OAuthStartResult> {
  const text = (key: string): string => (typeof raw[key] === 'string' ? (raw[key] as string).trim() : '');
  const fields: Record<string, string> = {};

  const domain = text('domain').toLowerCase();
  if (!domain) fields.domain = 'Enter your Google Workspace domain.';
  else if (!isGoogleDomain(domain)) fields.domain = 'Use a domain name such as example.com.';

  const clientId = text('client_id');
  if (!clientId) fields.client_id = 'Enter the OAuth client ID.';

  // An empty secret falls back to the saved value or .dev.vars, like the settings form.
  const clientSecret = text('client_secret') || (env.GOOGLE_CLIENT_SECRET ?? '').trim();
  if (!clientSecret) fields.client_secret = 'Enter the OAuth client secret.';

  if (Object.keys(fields).length > 0) {
    return { ok: false, fields, message: 'Check the Google settings.' };
  }

  const { authUrl, problems } = oauthEndpoints(env);
  if (problems.length > 0) return { ok: false, fields: {}, message: problems[0] };

  const redirectUri = googleOAuthRedirectUri(origin);
  const state = crypto.randomUUID();
  await deleteOldGoogleOAuthStates(env.DB, new Date(Date.now() - OAUTH_STATE_TTL_MS).toISOString());
  await saveGoogleOAuthStateRow(env.DB, {
    state,
    domain,
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: redirectUri,
    status: 'pending',
    message: '',
    created_at: new Date().toISOString(),
  });

  const url = new URL(authUrl);
  url.search = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: GOOGLE_SCOPE,
    access_type: 'offline',
    prompt: 'consent',
    state,
  }).toString();
  return { ok: true, state, url: url.toString(), redirectUri };
}

function tokenErrorMessage(text: string, status: number): string {
  try {
    const data = JSON.parse(text) as { error?: unknown; error_description?: unknown };
    const detail = typeof data.error_description === 'string'
      ? data.error_description
      : typeof data.error === 'string'
        ? data.error
        : '';
    if (detail) return `Google token request failed (${status}): ${detail}`;
  } catch {
    // Use the generic message below.
  }
  return `Google token request failed (${status}).`;
}

/** Exchange the Google authorization code for a refresh token and save the settings. */
export async function completeGoogleOAuth(
  env: Env,
  params: URLSearchParams,
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>,
): Promise<OAuthCallbackResult> {
  const state = (params.get('state') ?? '').trim();
  if (!state) return { ok: false, message: 'The Google sign-in request is missing its state value. Try again.' };

  const row = await getGoogleOAuthStateRow(env.DB, state);
  if (!row) return { ok: false, message: 'This Google sign-in link expired or was already used. Try again.' };
  if (row.status !== 'pending') return { ok: row.status === 'done', message: row.message };

  const finish = async (ok: boolean, message: string): Promise<OAuthCallbackResult> => {
    await finishGoogleOAuthStateRow(env.DB, state, ok ? 'done' : 'error', message);
    return { ok, message };
  };

  const error = (params.get('error') ?? '').trim();
  if (error) {
    return await finish(
      false,
      error === 'access_denied' ? 'Google sign-in was cancelled.' : `Google sign-in failed: ${error}.`,
    );
  }
  const code = (params.get('code') ?? '').trim();
  if (!code) return await finish(false, 'Google did not return an authorization code. Try again.');

  const { tokenUrl, problems } = oauthEndpoints(env);
  if (problems.length > 0) return await finish(false, problems[0]);

  const doFetch = fetchImpl ?? ((input: string, init?: RequestInit) => fetch(input, init));
  let response: Response;
  try {
    response = await doFetch(tokenUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        client_id: row.client_id,
        client_secret: row.client_secret,
        redirect_uri: row.redirect_uri,
      }).toString(),
    });
  } catch (caught) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    return await finish(false, `Could not reach Google: ${detail}`);
  }

  const text = await response.text();
  if (!response.ok) return await finish(false, tokenErrorMessage(text, response.status));

  let refreshToken = '';
  try {
    const data = JSON.parse(text) as { refresh_token?: unknown };
    if (typeof data.refresh_token === 'string') refreshToken = data.refresh_token.trim();
  } catch {
    // Handled below.
  }
  if (!refreshToken) {
    return await finish(
      false,
      'Google did not return a refresh token. Remove this app in your Google Account access settings and try again.',
    );
  }

  await saveGoogleSettingsRow(
    env.DB,
    {
      domain: row.domain,
      client_id: row.client_id,
      client_secret: row.client_secret,
      refresh_token: refreshToken,
    },
    new Date().toISOString(),
  );
  return await finish(true, 'Google is connected. The refresh token is saved.');
}
