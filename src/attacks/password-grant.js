import express from 'express';

// Attack 3: password grant (ROPC). The app shows its own sign-in form and sends
// the user's password to Keycloak itself. The app (or anyone who copies it,
// such as a phishing page) sees the password, and Keycloak's own sign-in page,
// with its lockout messages, MFA and consent, is skipped. Only the vulnerable
// client allows it.

export const menu = `
    <h2>Attack 3: the app asks for your password (password grant)</h2>
    <ul>
      <li><a href="/vuln/password-login">Sign in with a form inside the app</a></li>
    </ul>`;

export function register(app, { clients, page, escapeHtml, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET }) {
  const form = (message = '') =>
    page(
      'Sign in (inside the app)',
      `${message}
       <p>This form belongs to the app, not to Keycloak. Whatever you type here, the app sees.</p>
       <form method="post" action="/vuln/password-login">
         <label>Username <input name="username" autocomplete="off" required></label>
         <label>Password <input name="password" type="password" required></label>
         <label><input type="radio" name="client" value="vulnerable" checked> Vulnerable client</label>
         <label><input type="radio" name="client" value="hardened"> Hardened client</label>
         <button type="submit">Sign in</button>
       </form>
       <p><a href="/">Back</a></p>`,
    );

  app.get('/vuln/password-login', (req, res) => res.send(form()));

  app.post('/vuln/password-login', express.urlencoded({ extended: false, limit: '4kb' }), async (req, res) => {
    const { username = '', password = '', client = 'vulnerable' } = req.body ?? {};
    const hardened = client === 'hardened';
    const tokenEndpoint = clients.vulnerable.config.serverMetadata().token_endpoint;
    const body = new URLSearchParams({
      grant_type: 'password',
      client_id: hardened ? OIDC_CLIENT_ID : clients.vulnerable.clientId,
      username,
      password,
      scope: 'openid',
    });
    if (hardened) body.set('client_secret', OIDC_CLIENT_SECRET);

    // What a malicious copy of this app would quietly keep:
    const seen = `<p class="bad">The app saw the password for <strong>${escapeHtml(username)}</strong>
      (${password.length} characters). A phishing copy of this page would keep it.</p>`;

    const r = await fetch(tokenEndpoint, { method: 'POST', body });
    const json = await r.json().catch(() => ({}));
    if (r.ok && json.access_token) {
      return res.send(
        form(`${seen}<p class="bad"><strong>ATTACK WORKED:</strong> Keycloak issued tokens without ever showing its own
          sign-in page (${escapeHtml(client)} client).</p>`),
      );
    }
    res.send(
      form(`${seen}<p class="good"><strong>BLOCKED (${escapeHtml(client)} client):</strong>
        ${escapeHtml(json.error ?? r.status)}: ${escapeHtml(json.error_description ?? '')}</p>`),
    );
  });
}
