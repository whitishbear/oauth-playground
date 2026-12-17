import express from 'express';
import session from 'express-session';
import * as oidc from 'openid-client';

const {
  APP_BASE_URL = 'http://localhost:3000',
  PORT = '3000',
  OIDC_ISSUER,
  OIDC_CLIENT_ID,
  OIDC_CLIENT_SECRET,
  SESSION_SECRET,
} = process.env;

for (const [name, value] of Object.entries({ OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, SESSION_SECRET })) {
  if (!value) {
    console.error(`Missing ${name}. Copy .env.example to .env and fill it in.`);
    process.exit(1);
  }
}

const redirectUri = `${APP_BASE_URL}/callback`;

// Reads https://<issuer>/.well-known/openid-configuration once at startup:
// endpoints, supported algorithms and the signing keys come from there.
const config = await oidc.discovery(new URL(OIDC_ISSUER), OIDC_CLIENT_ID, OIDC_CLIENT_SECRET);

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
<style>body{font-family:system-ui,sans-serif;max-width:48rem;margin:2rem auto;padding:0 1rem}pre{background:#f4f4f4;padding:1rem;overflow:auto}</style>
</head><body><h1>${escapeHtml(title)}</h1>${body}</body></html>`;

app.get('/', (req, res) => {
  const user = req.session.user;
  if (!user) {
    return res.send(page('OAuth Playground', '<p>Not signed in.</p><p><a href="/login">Sign in with Northwind</a></p>'));
  }
  res.send(
    page(
      'OAuth Playground',
      `<p>Signed in as <strong>${escapeHtml(user.claims.preferred_username ?? user.claims.sub)}</strong>.</p>
       <h2>ID token claims</h2><pre>${escapeHtml(JSON.stringify(user.claims, null, 2))}</pre>
       <p><a href="/logout">Sign out</a></p>`,
    ),
  );
});

app.get('/login', async (req, res, next) => {
  try {
    // PKCE, state and nonce: one fresh random value each per login attempt.
    const codeVerifier = oidc.randomPKCECodeVerifier();
    const codeChallenge = await oidc.calculatePKCECodeChallenge(codeVerifier);
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    req.session.login = { codeVerifier, state, nonce };

    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri: redirectUri,
      scope: 'openid profile email',
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state,
      nonce,
    });
    req.session.save(() => res.redirect(url.href));
  } catch (err) {
    next(err);
  }
});

app.get('/callback', async (req, res, next) => {
  const login = req.session.login;
  delete req.session.login; // each state and verifier is single use
  if (!login) return res.status(400).send(page('Sign-in failed', '<p>No sign-in in progress.</p>'));
  try {
    const currentUrl = new URL(req.originalUrl, APP_BASE_URL);
    // Checks state, exchanges the code with the verifier and client secret,
    // then validates the ID token signature, issuer, audience, expiry and nonce.
    const tokens = await oidc.authorizationCodeGrant(config, currentUrl, {
      pkceCodeVerifier: login.codeVerifier,
      expectedState: login.state,
      expectedNonce: login.nonce,
    });
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.user = { claims: tokens.claims(), idToken: tokens.id_token };
      res.redirect('/');
    });
  } catch (err) {
    console.error('Callback failed:', err.message);
    res.status(400).send(page('Sign-in failed', `<pre>${escapeHtml(err.message)}</pre><p><a href="/">Back</a></p>`));
  }
});

app.get('/logout', (req, res) => {
  const idToken = req.session.user?.idToken;
  req.session.destroy(() => {
    if (!idToken) return res.redirect('/');
    const url = oidc.buildEndSessionUrl(config, {
      id_token_hint: idToken,
      post_logout_redirect_uri: `${APP_BASE_URL}/`,
    });
    res.redirect(url.href);
  });
});

app.listen(Number(PORT), () => console.log(`OAuth Playground on ${APP_BASE_URL}`));
