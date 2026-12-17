import { escapeHtml, page, peekJwt } from './html.js';

// The simulated attacker. In real life this is someone else's server; here it
// shares the app's process so the demo runs on one machine. Memory only.
const loot = [];

export function steal(how, token) {
  const claims = peekJwt(token);
  loot.unshift({
    at: new Date().toISOString(),
    how,
    who: claims.preferred_username ?? claims.sub ?? '?',
    exp: claims.exp ? new Date(claims.exp * 1000).toISOString() : '?',
    token,
  });
  loot.length = Math.min(loot.length, 10);
}

export function register(app) {
  app.get('/evil/loot', (req, res) => {
    const rows = loot
      .map(
        (l) => `<h3 class="bad">${escapeHtml(l.who)}: ${escapeHtml(l.how)}</h3>
          <p>Stolen ${escapeHtml(l.at)}, expires ${escapeHtml(l.exp)}</p><pre>${escapeHtml(l.token)}</pre>`,
      )
      .join('');
    res.send(
      page(
        "Attacker's loot",
        `${rows || '<p>Nothing stolen yet.</p>'}
         <p>Try a token with <code>.\\scripts\\use-token.ps1 -Token "..."</code></p><p><a href="/">Back</a></p>`,
      ),
    );
  });
}
