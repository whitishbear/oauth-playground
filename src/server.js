import express from 'express';
import session from 'express-session';
import * as oidc from 'openid-client';

const {
  APP_BASE_URL = 'http://localhost:3000',
  PORT = '3000',
  OIDC_ISSUER,
  OIDC_CLIENT_ID,
  OIDC_CLIENT_SECRET,
  OIDC_VULN_CLIENT_ID = 'playground-vulnerable',
  SESSION_SECRET,
} = process.env;

for (const [name, value] of Object.entries({ OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, SESSION_SECRET })) {
  if (!value) {
    console.error(`Missing ${name}. Copy .env.example to .env and fill it in.`);
    process.exit(1);
  }
}

// Two clients for the same app. Each reads the realm's discovery document
// (https://<issuer>/.well-known/openid-configuration) once at startup.
const clients = {
  // Confidential client with PKCE (S256): the fixed configuration.
  hardened: {
    label: 'hardened',
    prefix: '',
    pkce: true,
    config: await oidc.discovery(new URL(OIDC_ISSUER), OIDC_CLIENT_ID, OIDC_CLIENT_SECRET),
  },
  // Public client without PKCE: deliberately vulnerable. Keycloak only lets it
  // sign in while Terraform has it enabled (playground_vulnerable_enabled=true).
  vulnerable: {
    label: 'vulnerable',
    prefix: '/vuln',
    pkce: false,
    config: await oidc.discovery(new URL(OIDC_ISSUER), OIDC_VULN_CLIENT_ID, undefined, oidc.None()),
  },
};

const app = express();
app.set('trust proxy', 1); // behind Cloudflare Tunnel, trust X-Forwarded-Proto
app.use(
  session({
    name: 'playground.sid',
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: APP_BASE_URL.startsWith('https://'),
      maxAge: 30 * 60 * 1000,
    },
  }),
);

const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const page = (title, body) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:48rem;margin:2rem auto;padding:0 1rem}pre{background:#f4f4f4;padding:1rem;overflow:auto;white-space:pre-wrap;word-break:break-all}</style>
</head><body><h1>${escapeHtml(title)}</h1>${body}</body></html>`;

app.get('/', (req, res) => {
  const user = req.session.user;
  const links = `
    <h2>Sign in</h2>
    <ul>
      <li><a href="/login">Hardened client</a> (confidential, PKCE S256)</li>
      <li><a href="/vuln/login">Vulnerable client</a> (public, no PKCE)</li>
    </ul>
    <h2>Attack: stolen authorization code</h2>
    <p>These links stop at the callback and show the code instead of using it, as if an attacker had grabbed it.</p>
    <ul>
      <li><a href="/vuln/login?intercept=1">Intercept a code from the vulnerable client</a></li>
      <li><a href="/login?intercept=1">Intercept a code from the hardened client</a></li>
    </ul>`;
  if (!user) {
    return res.send(page('OAuth Playground', `<p>Not signed in.</p>${links}`));
  }
  res.send(
    page(
      'OAuth Playground',
      `<p>Signed in as <strong>${escapeHtml(user.claims.preferred_username ?? user.claims.sub)}</strong>
       through the <strong>${escapeHtml(user.client)}</strong> client.</p>
       <h2>ID token claims</h2><pre>${escapeHtml(JSON.stringify(user.claims, null, 2))}</pre>
       <p><a href="/logout">Sign out</a></p>${links}`,
    ),
  );
});

for (const client of Object.values(clients)) {
  const { config, prefix, pkce, label } = client;
  const redirectUri = `${APP_BASE_URL}${prefix}/callback`;

  app.get(`${prefix}/login`, async (req, res, next) => {
    try {
      const state = oidc.randomState();
      const nonce = oidc.randomNonce();
      const params = { redirect_uri: redirectUri, scope: 'openid profile email', state, nonce };
      const login = { state, nonce, intercept: req.query.intercept === '1' };

      if (pkce) {
        // PKCE: a secret verifier stays here; only its SHA-256 hash goes in the URL.
        login.codeVerifier = oidc.randomPKCECodeVerifier();
        params.code_challenge = await oidc.calculatePKCECodeChallenge(login.codeVerifier);
        params.code_challenge_method = 'S256';
      }

      req.session.login = login;
      const url = oidc.buildAuthorizationUrl(config, params);
      req.session.save(() => res.redirect(url.href));
    } catch (err) {
      next(err);
    }
  });

  app.get(`${prefix}/callback`, async (req, res, next) => {
    const login = req.session.login;
    delete req.session.login; // each state and verifier is single use
    if (!login) return res.status(400).send(page('Sign-in failed', '<p>No sign-in in progress.</p>'));

    if (login.intercept) {
      // Attack simulation: the app does not redeem the code, so it is still valid.
      const code = new URL(req.originalUrl, APP_BASE_URL).searchParams.get('code') ?? '';
      return res.send(
        page(
          `Intercepted code (${label} client)`,
          `<p>An attacker who sees this code has about a minute to redeem it.</p>
           <pre>${escapeHtml(code)}</pre>
           <p>Run <code>scripts\\redeem-code.ps1</code> with this code and
           <code>-Client ${escapeHtml(label)}</code> to try.</p><p><a href="/">Back</a></p>`,
        ),
      );
    }

    try {
      const currentUrl = new URL(req.originalUrl, APP_BASE_URL);
      // Checks state, exchanges the code (plus verifier and secret where used),
      // then validates the ID token signature, issuer, audience, expiry and nonce.
      const tokens = await oidc.authorizationCodeGrant(config, currentUrl, {
        pkceCodeVerifier: login.codeVerifier,
        expectedState: login.state,
        expectedNonce: login.nonce,
      });
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.user = { client: label, claims: tokens.claims(), idToken: tokens.id_token };
        res.redirect('/');
      });
    } catch (err) {
      console.error(`Callback failed (${label}):`, err.message);
      res.status(400).send(page('Sign-in failed', `<pre>${escapeHtml(err.message)}</pre><p><a href="/">Back</a></p>`));
    }
  });
}

app.get('/logout', (req, res) => {
  const user = req.session.user;
  req.session.destroy(() => {
    if (!user?.idToken) return res.redirect('/');
    const url = oidc.buildEndSessionUrl(clients[user.client].config, {
      id_token_hint: user.idToken,
      post_logout_redirect_uri: `${APP_BASE_URL}/`,
    });
    res.redirect(url.href);
  });
});

app.listen(Number(PORT), () => console.log(`OAuth Playground on ${APP_BASE_URL}`));
