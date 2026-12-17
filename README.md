# OAuth Playground: attack and defend

Five common OAuth 2.0 / OpenID Connect mistakes, each exploited against a deliberately misconfigured client and then blocked by a hardened one. Same app, same identity provider, same user. The only difference is the client configuration.

Part of my IAM portfolio, built on the [Northwind Lab](https://github.com/whitishbear/iam-lab) (Keycloak realm `northwind`, managed with Terraform). Write-up: [gilbertobi.com/blog](https://gilbertobi.com/blog).

All users are synthetic. The vulnerable client is disabled by default and only switched on while recording a demo.

## The two clients

Both are defined in Terraform in [`iam-lab/terraform/keycloak/oauth-playground.tf`](https://github.com/whitishbear/iam-lab/blob/main/terraform/keycloak/oauth-playground.tf).

| Setting | `playground-vulnerable` | `playground-hardened` |
|---|---|---|
| Client type | Public (no secret) | Confidential (client secret) |
| PKCE | Not required | Required, S256 |
| Implicit flow | On | Off |
| Password grant (ROPC) | On | Off |
| Redirect URIs | `https://app.gilbertobi.com/*` (wildcard) | Exact `/callback` only |
| Web origins (CORS) | `*` | none |
| Access token lifetime | Realm default | 5 minutes |

## The attacks

| # | Attack | Vulnerable client | Hardened client | Fix (RFC 9700) |
|---|---|---|---|---|
| 1 | Stolen authorization code | Code alone gets tokens | Blocked without the secret, and still blocked with it (no PKCE verifier) | PKCE S256 for every client |
| 2 | Token in the URL (implicit flow) | Token in browser history, stolen by a third-party script | Keycloak refuses the implicit flow | Authorization code flow only |
| 3 | App collects the password (ROPC) | App sees the password, Keycloak's sign-in page is skipped | Keycloak refuses the password grant | Never use the password grant |
| 4 | Phishing link with a changed `redirect_uri` | Code lands on the attacker's page and is redeemed | Keycloak rejects the redirect URI | Exact redirect URI matching |
| 5 | CORS open to every origin | Any website can read responses made with the token | No CORS header for other sites | No web origins for server-side apps |

Step-by-step demos with expected output: [docs/demo-walkthrough.md](docs/demo-walkthrough.md).

## How it works

```
Browser ──► OAuth Playground (Node.js, localhost:3000) ──► Keycloak (sso.gilbertobi.com, realm northwind)
               │                                              ▲
               └── /evil/*: simulated attacker ───────────────┘
```

- `src/server.js`: sign-in for both clients with [`openid-client`](https://github.com/panva/openid-client), and attack 1.
- `src/attacks/`: one file per attack (2 to 5).
- `src/evil.js`: the simulated attacker's loot page. In real life this would be another site; here it runs in the same process so the demo fits on one machine.
- `scripts/`: PowerShell scripts that act as the attacker or check the defence from outside the browser.

The hardened sign-in checks `state`, uses PKCE S256 and a client secret, validates the ID token (signature, issuer, audience, expiry, nonce), regenerates the session after sign-in, and ends the Keycloak session on sign-out.

## Run it

Prerequisites: the [Northwind Lab](https://github.com/whitishbear/iam-lab) running, Node.js 22+, PowerShell.

```powershell
git clone https://github.com/whitishbear/oauth-playground.git
cd oauth-playground
Copy-Item .env.example .env     # fill in OIDC_ISSUER, OIDC_CLIENT_SECRET, SESSION_SECRET
npm install
npm run dev                     # http://localhost:3000
```

Set `ATTACK_DEMOS=on` in `.env` to show the attacks, and enable the vulnerable client only while you use them:

```powershell
# in iam-lab\terraform\keycloak
terraform apply -var playground_vulnerable_enabled=true   # on
terraform apply                                           # off again
```

## Safety

- The vulnerable client is disabled in Keycloak unless you switch it on, and the app hides every attack route unless `ATTACK_DEMOS=on`.
- Keep `ATTACK_DEMOS=off` anywhere other people can reach the app.
- No secrets in Git: `.env` is ignored and `.env.example` holds placeholders only.

## License

[MIT](LICENSE)
