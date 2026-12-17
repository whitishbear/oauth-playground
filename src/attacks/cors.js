// Attack 5: CORS open to every origin (web_origins = "*"). Keycloak adds
// Access-Control-Allow-Origin for any website to responses for tokens of the
// vulnerable client, so JavaScript on any site can read them in a victim's
// browser. Server-side apps like this one need no CORS at all.
// No routes: the demo is scripts\check-cors.ps1, which asks Keycloak directly.

export const menu = `
    <h2>Attack 5: any website may read the responses (CORS *)</h2>
    <p>Run <code>.\\scripts\\check-cors.ps1 -Token "..."</code> with a vulnerable-client token from the
    <a href="/evil/loot">loot page</a>, then with a token from the hardened client.</p>`;

export function register() {}
