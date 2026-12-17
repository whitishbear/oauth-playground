# Demo walkthrough

Each demo follows the same pattern: run the attack against `playground-vulnerable`, then run it against `playground-hardened` and watch it fail. Expected output is shown for each step. Keycloak's exact error wording can vary between versions.

## Before every recording

1. **Turn the vulnerable client on** (from an up-to-date `main` of iam-lab):
   ```powershell
   cd C:\Users\Admin\iam-lab
   git switch main; git pull
   . .\scripts\load-env.ps1
   cd terraform\keycloak
   terraform plan  -var playground_vulnerable_enabled=true   # 1 to change: enabled false -> true
   terraform apply -var playground_vulnerable_enabled=true
   ```
2. **Start the app** (window 1). `.env` must have `ATTACK_DEMOS=on`.
   ```powershell
   cd C:\Users\Admin\oauth-playground
   npm run dev      # OAuth Playground on http://localhost:3000 (attack demos ON)
   ```
3. **📝 Start your notes** (window 2), using a new file per attack:
   ```powershell
   cd C:\Users\Admin\oauth-playground
   Start-Transcript -Path C:\Users\Admin\blog-notes\p3-attackN-name.txt -Append
   ```
4. Use a **private browser window** and sign in as `bob.martin`.

## Attack 1: stolen authorization code

A code can leak through logs, browser history, a `Referer` header or another app on the device.

1. Click **Intercept a code from the vulnerable client**, sign in, copy the code. Within a minute:
   ```powershell
   .\scripts\redeem-code.ps1 -Client vulnerable -Code "CODE"
   ```
   Expected: **ATTACK WORKED**, an access token for `bob.martin`.
2. Click **Intercept a code from the hardened client**, then:
   ```powershell
   .\scripts\redeem-code.ps1 -Client hardened -Code "CODE"
   ```
   Expected: **ATTACK BLOCKED**, `unauthorized_client` (no client secret).
3. Fresh hardened code, this time assuming the secret leaked too:
   ```powershell
   .\scripts\redeem-code.ps1 -Client hardened -Code "CODE" -WithSecret
   ```
   Expected: **ATTACK BLOCKED**, `invalid_grant: PKCE code verifier not specified`. PKCE protects the code even when the secret is gone.

## Attack 2: token in the URL (implicit flow)

1. Click **Sign in with the implicit flow (vulnerable client)** and sign in.
   Expected: the page says the app received a token. The address bar contains `#...access_token=...`.
2. Open **Attacker's loot page**.
   Expected: a token for `bob.martin`, "read from the URL by a third-party script". The fake analytics widget sent it.
3. Use the stolen token:
   ```powershell
   .\scripts\use-token.ps1 -Token "TOKEN FROM LOOT PAGE"
   ```
   Expected: **ATTACK WORKED**, bob's username and email.
4. Optional: open your browser history (Ctrl+H) and find the callback URL with the token in it.
5. Defence:
   ```powershell
   .\scripts\check-implicit.ps1 -Client vulnerable   # ALLOWED
   .\scripts\check-implicit.ps1 -Client hardened     # REFUSED: unauthorized_client, implicit flow is disabled
   ```

## Attack 3: the app asks for the password (password grant)

1. Click **Sign in with a form inside the app**. Enter bob's username and password, choose **Vulnerable client**, then **Sign in**.
   Expected: "The app saw the password" and **ATTACK WORKED**. Keycloak issued tokens without showing its own sign-in page, so MFA, lockout messages and consent never appear.
2. Same form, choose **Hardened client**.
   Expected: the app still saw the password, but Keycloak answers **BLOCKED**, `unauthorized_client`, client not allowed for direct access grants. A correctly configured client can't use this flow, so a legitimate app never has a reason to ask for the password.

## Attack 4: phishing link with a changed redirect URI

The link points at the real Keycloak, so it passes a "check the domain" test. Only `redirect_uri` has changed, to `/evil/catch`.

1. Click **Click the phishing link (vulnerable client)** and sign in.
   Expected: "Thanks for signing in!" Then the **Attacker's loot page** shows a token, "code sent to the attacker by a wildcard redirect URI". The `/*` redirect rule accepted the attacker's path.
2. Click **Click the phishing link (hardened client)**.
   Expected: Keycloak shows **Invalid parameter: redirect_uri** and never asks for a password. Exact matching on `/callback` rejects any other path.

## Attack 5: CORS open to every origin

1. Get a vulnerable-client token from the loot page (attack 2 or 4), then:
   ```powershell
   .\scripts\check-cors.ps1 -Token "VULNERABLE TOKEN"
   ```
   Expected: `allowed-origins in token: *` and **ATTACK WORKED**, `Access-Control-Allow-Origin: https://evil.example`.
2. Sign in with **Hardened client** from the home page. The page shows the access token (only when `ATTACK_DEMOS=on`). Copy it:
   ```powershell
   .\scripts\check-cors.ps1 -Token "HARDENED TOKEN"
   ```
   Expected: `allowed-origins in token: (none)` and **ATTACK BLOCKED**.

## After every recording

```powershell
Stop-Transcript                                  # 📝 window 2
# window 1: Ctrl+C to stop the app
cd C:\Users\Admin\iam-lab\terraform\keycloak
terraform apply                                  # vulnerable client off
terraform plan                                   # No changes
```
