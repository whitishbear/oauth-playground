import express from 'express';
import session from 'express-session';
import * as oidc from 'openid-client';
import { escapeHtml, page } from './html.js';
import * as evil from './evil.js';
import * as implicitFlow from './attacks/implicit-flow.js';
import * as passwordGrant from './attacks/password-grant.js';
import * as redirectUri from './attacks/redirect-uri.js';
import * as cors from './attacks/cors.js';

const {
  APP_BASE_URL = 'http://localhost:3000',
  PORT = '3000',
  OIDC_ISSUER,
  OIDC_CLIENT_ID,
  OIDC_CLIENT_SECRET,
  OIDC_VULN_CLIENT_ID = 'playground-vulnerable',
  SESSION_SECRET,
  ATTACK_DEMOS = 'off',
} = process.env;

for (const [name, value] of Object.entries({ OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, SESSION_SECRET })) {
  if (!value) {
    console.error(`Missing ${name}. Copy .env.example to .env and fill it in.`);
    process.exit(1);
  }
}

// Attack demos (the vulnerable client and the simulated attacker) only run
// when ATTACK_DEMOS=on. Leave it off anywhere other people can reach the app.
const demos = ATTACK_DEMOS === 'on';

// Attacks 2 to 5 each live in their own file under src/attacks/.
const attacks = [implicitFlow, passwordGrant, redirectUri, cors];

// Each client reads the realm's discovery document
// (https://<issuer>/.well-known/openid-configuration) once at startup.
const clients = {
  // Confidential client with PKCE (S256): the fixed configuration.
  hardened: {
    label: 'hardened',
    prefix: '',
    pkce: true,
    clientId: OIDC_CLIENT_ID,
    config: await oidc.discovery(new URL(OIDC_ISSUER), OIDC_CLIENT_ID, OIDC_CLIENT_SECRET),
  },
};
if (demos) {
  // Public client without PKCE: deliberately vulnerable. Keycloak only lets it
  // sign in while Terraform has it enabled (playground_vulnerable_enabled=true).
  clients.vulnerable = {
    label: 'vulnerable',
    prefix: '/vuln',
    pkce: false,
    clientId: OIDC_VULN_CLIENT_ID,
    config: await oidc.discovery(new URL(OIDC_ISSUER), OIDC_VULN_CLIENT_ID, undefined, oidc.None()),
  };
}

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

const menu = () => {
  let html = `
    <h2>Sign in</h2>
    <ul><li><a href="/login">Hardened client</a> (confidential, PKCE S256)</li>
    ${demos ? '<li><a href="/vuln/login">Vulnerable client</a> (public, no PKCE)</li>' : ''}</ul>`;
  if (!demos) return `${html}<p>Attack demos are off (set <code>ATTACK_DEMOS=on</code> to show them).</p>`;
  html += `
    <h2>Attack 1: stolen authorization code (no PKCE)</h2>
    <p>These links stop at the callback and show the code instead of using it, as if an attacker had grabbed it.</p>
    <ul>
      <li><a href="/vuln/login?intercept=1">Intercept a code from the vulnerable client</a></li>
      <li><a href="/login?intercept=1">Intercept a code from the hardened client</a></li>
    </ul>`;
  return `${html}${attacks.map((a) => a.menu).join('')}
    <h2>The attacker</h2><ul><li><a href="/evil/loot">Attacker's loot page</a></li></ul>`;
};

app.get('/', (req, res) => {
  const user = req.session.user;
  if (!user) return res.send(page('OAuth Playground', `<p>Not signed in.</p>${menu()}`));
  const tokenForDemos = demos
    ? `<h2>Access token (shown only because ATTACK_DEMOS=on)</h2><pre>${escapeHtml(user.accessToken)}</pre>`
    : '';
  res.send(
    page(
      'OAuth Playground',
      `<p>Signed in as <strong>${escapeHtml(user.claims.preferred_username ?? user.claims.sub)}</strong>
       through the <strong>${escapeHtml(user.client)}</strong> client.</p>
       <h2>ID token claims</h2><pre>${escapeHtml(JSON.stringify(user.claims, null, 2))}</pre>
       ${tokenForDemos}
       <p><a href="/logout">Sign out</a></p>${menu()}`,
    ),
  );
});

// Attack 1 lives here: the same sign-in code serves both clients, and the only
// differences are PKCE and the client secret.
for (const client of Object.values(clients)) {
  const { config, prefix, pkce, label } = client;
  const redirectUri = `${APP_BASE_URL}${prefix}/callback`;

  app.get(`${prefix}/login`, async (req, res, next) => {
    try {
      const state = oidc.randomState();
      const nonce = oidc.randomNonce();
      const params = { redirect_uri: redirectUri, scope: 'openid profile email', state, nonce };
      const login = { state, nonce, intercept: demos && req.query.intercept === '1' };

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
           <p>Run <code>.\\scripts\\redeem-code.ps1 -Client ${escapeHtml(label)} -Code "..."</code> to try.</p>
           <p><a href="/">Back</a></p>`,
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
        req.session.user = {
          client: label,
          claims: tokens.claims(),
          idToken: tokens.id_token,
          accessToken: tokens.access_token,
        };
        res.redirect('/');
      });
    } catch (err) {
      console.error(`Callback failed (${label}):`, err.message);
      res.status(400).send(page('Sign-in failed', `<pre>${escapeHtml(err.message)}</pre><p><a href="/">Back</a></p>`));
    }
  });
}

if (demos) {
  evil.register(app);
  for (const attack of attacks) {
    attack.register(app, { clients, page, escapeHtml, APP_BASE_URL, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET });
  }
}

app.get('/logout', (req, res) => {
  const user = req.session.user;
  req.session.destroy(() => {
    const config = clients[user?.client]?.config;
    if (!user?.idToken || !config) return res.redirect('/');
    const url = oidc.buildEndSessionUrl(config, {
      id_token_hint: user.idToken,
      post_logout_redirect_uri: `${APP_BASE_URL}/`,
    });
    res.redirect(url.href);
  });
});

app.listen(Number(PORT), () =>
  console.log(`OAuth Playground on ${APP_BASE_URL} (attack demos ${demos ? 'ON' : 'off'})`),
);
