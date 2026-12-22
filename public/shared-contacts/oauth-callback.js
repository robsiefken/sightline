const params = new URLSearchParams(window.location.search);
const ok = params.get('status') === 'ok';
const message = params.get('message')
  || (ok ? 'Google is connected. The refresh token is saved.' : 'Google sign-in failed. Try again.');

document.getElementById('oauth-callback-title').textContent = ok ? 'Google is connected' : 'Google sign-in failed';
document.getElementById('oauth-callback-message').textContent = message;
document.body.classList.add(ok ? 'oauth-callback--ok' : 'oauth-callback--error');
document.getElementById('oauth-callback-close').addEventListener('click', () => window.close());

if (window.opener) {
  try {
    window.opener.postMessage({ type: 'shared-contacts-google-oauth', ok, message }, window.location.origin);
  } catch {
    // The app window may have closed. The app also checks the result on its own.
  }
}
if (ok) window.setTimeout(() => window.close(), 800);
