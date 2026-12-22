-- Pending in-app Google OAuth sign-in requests. Each state value is used once.
CREATE TABLE google_oauth_states (
  state TEXT PRIMARY KEY,
  domain TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  message TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
