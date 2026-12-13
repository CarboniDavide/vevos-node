# Vevos Node.js SDK

A server-side OpenID Connect client for applications using Vevos.

The SDK uses OIDC discovery and the Authorization Code flow with PKCE S256.
It verifies ID token signatures, issuer, audience, expiration, and nonce.
Both RS256 and ML-DSA-87 signatures are supported.

## Requirements

- Node.js 20 or later for RS256.
- Node.js 24.7 or later with compatible OpenSSL for ML-DSA-87. Node's ML-DSA
  Web Crypto API is experimental and may emit a runtime warning.
- A client registered in Vevos with an exact redirect URI.

## Installation

```sh
npm install vevos
```

## Configuration

```js
import { createClient } from 'vevos';

const client = await createClient({
  issuer: 'https://auth.example.com',
  clientId: 'my-app',
  clientSecret: process.env.VEVOS_CLIENT_SECRET, // Omit for public clients
  redirectUri: 'https://app.example.com/auth/callback',
  signingAlgorithm: 'ML-DSA-87' // Omit for RS256
});
```

The issuer must match the issuer configured in Vevos and must not have a
trailing slash. The redirect URI must exactly match a URI registered in Vevos.
Keep confidential client secrets on the server; public clients have no secret.

`signingAlgorithm` must match the client's `id_token_signed_response_alg` in
Vevos. It defaults to `RS256`. The SDK rejects other algorithms and does not
automatically fall back to another algorithm.

## Login

1. Call `client.start()` to obtain `{ url, transaction }`.
2. Store the transaction **on the server**, bound to the browser's session and
   with a short expiration. Redirect the browser to `url`.
3. On the callback, retrieve and **atomically remove** the transaction from the
   session before calling `complete`, including when the login fails:

   ```js
   const { tokens, claims } = await client.complete(callbackUrl, transaction);
   // claims.sub is the verified user identity.
   // Keep tokens on the server.
   ```

`callbackUrl` is the URL received from the browser, including its query
parameters. If validation or the token exchange fails, reject the login and
start a new flow. Do not retry the same authorization code after an error or
timeout.

Never take the stored transaction from callback parameters, share it between
users, or allow it to be reused. The SDK does not manage sessions, cookies,
transaction storage, or expiration. Use appropriately configured `HttpOnly`,
`Secure`, and `SameSite` session cookies, and protect the application against
CSRF.

## Logout

End the local application session first, then redirect the browser to the URL
returned by `client.logoutUrl(postLogoutRedirectUri)`. The redirect URI must be
allowed by Vevos. Vevos may ask the user to confirm the logout.

## Limitations

- The SDK is intended for backend applications.
- ML-DSA-87 ID tokens containing `at_hash` are rejected; Vevos does not
  currently issue this claim.
- ML-DSA-87 ID tokens are large. Do not store them in cookies.
- HTTPS is required for the issuer and redirect URIs, except for loopback HTTP
  during development.
- Confidential clients use `client_secret_post`.
- Vevos does not issue OIDC refresh tokens. Start a new login flow to renew
  tokens.

```
