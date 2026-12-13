import { Issuer, generators } from 'openid-client';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';

function validateURL(value, issuer = false) {
  const url = new URL(value);
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' ||
    (isIP(url.hostname.replace(/^\[|\]$/g, '')) === 6 && url.hostname === '[::1]');
  if ((url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) ||
      url.username || url.password || url.hash ||
      (issuer && (url.search || value.endsWith('/')))) {
    throw new Error('URL must use HTTPS (HTTP is allowed for loopback development only)');
  }
}

export async function createClient({ issuer, clientId, clientSecret, redirectUri, signingAlgorithm = 'RS256' }) {
  if (!clientId) throw new Error('clientId is required');
  if (!['RS256', 'ML-DSA-87'].includes(signingAlgorithm)) throw new Error('unsupported ID token algorithm');
  if (signingAlgorithm === 'ML-DSA-87') {
    const [major, minor] = process.versions.node.split('.').map(Number);
    if (major < 24 || (major === 24 && minor < 7) ||
        (typeof globalThis.SubtleCrypto?.supports === 'function' &&
         !globalThis.SubtleCrypto.supports('verify', 'ML-DSA-87'))) {
      throw new Error('ML-DSA-87 requires Node.js 24.7 or later with compatible OpenSSL');
    }
  }
  validateURL(issuer, true);
  validateURL(redirectUri);
  const provider = await Issuer.discover(issuer);
  if (provider.issuer !== issuer) throw new Error('OIDC issuer mismatch');
  const client = new provider.Client({
    client_id: clientId,
    client_secret: clientSecret || undefined,
    token_endpoint_auth_method: clientSecret ? 'client_secret_post' : 'none',
    redirect_uris: [redirectUri],
    response_types: ['code'],
    id_token_signed_response_alg: signingAlgorithm
  });
  let jwks;
  if (signingAlgorithm === 'ML-DSA-87') {
    validateURL(provider.jwks_uri);
    jwks = createRemoteJWKSet(new URL(provider.jwks_uri));
  }

  return {
    start() {
      const transaction = {
        state: generators.state(),
        nonce: generators.nonce(),
        verifier: generators.codeVerifier()
      };
      return {
        url: client.authorizationUrl({
          scope: 'openid email profile',
          state: transaction.state,
          nonce: transaction.nonce,
          code_challenge: generators.codeChallenge(transaction.verifier),
          code_challenge_method: 'S256'
        }),
        transaction
      };
    },
    async complete(callbackUrl, transaction) {
      if (!transaction?.state || !transaction?.nonce || !transaction?.verifier) {
        throw new Error('invalid login transaction');
      }
      const callback = new URL(callbackUrl, redirectUri);
      for (const name of ['state', 'code', 'error', 'iss']) {
        if (callback.searchParams.getAll(name).length > 1) throw new Error(`duplicate ${name} parameter`);
      }
      if (['id_token', 'access_token', 'token_type', 'response'].some((name) => callback.searchParams.has(name))) {
        throw new Error('unexpected authorization response');
      }
      const params = client.callbackParams(callbackUrl);
      if (signingAlgorithm === 'ML-DSA-87') {
        const state = params.state;
        if (typeof state !== 'string' || Buffer.byteLength(state) !== Buffer.byteLength(transaction.state) ||
            !timingSafeEqual(Buffer.from(state), Buffer.from(transaction.state))) {
          throw new Error('invalid login state');
        }
        if ((params.iss && params.iss !== issuer) ||
            (provider.authorization_response_iss_parameter_supported && !params.iss)) {
          throw new Error('invalid authorization response issuer');
        }
        if (params.error) throw new Error(`authorization failed: ${params.error}`);
        if (typeof params.code !== 'string' || !params.code) throw new Error('missing authorization code');
        const tokens = await client.grant({
          grant_type: 'authorization_code', code: params.code,
          redirect_uri: redirectUri, code_verifier: transaction.verifier
        });
        if (typeof tokens.id_token !== 'string' || typeof tokens.access_token !== 'string' ||
            tokens.token_type?.toLowerCase() !== 'bearer') {
          throw new Error('invalid token response');
        }
        const { payload: claims } = await jwtVerify(tokens.id_token, jwks, {
          issuer, audience: clientId, algorithms: ['ML-DSA-87'],
          requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat', 'nonce']
        });
        if (typeof claims.sub !== 'string' || !claims.sub || claims.nonce !== transaction.nonce ||
            (Array.isArray(claims.aud) && claims.aud.some((aud) => typeof aud !== 'string')) ||
            (claims.azp !== undefined && claims.azp !== clientId) ||
            (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== clientId) ||
            claims.at_hash !== undefined) {
          throw new Error('invalid or unsupported ID token claims');
        }
        return { tokens, claims };
      }
      const tokens = await client.callback(redirectUri, params, {
        state: transaction.state,
        nonce: transaction.nonce,
        code_verifier: transaction.verifier,
        response_type: 'code'
      });
      const claims = tokens.claims();
      if (!claims.sub) throw new Error('ID token subject is missing');
      return { tokens, claims };
    },
    logoutUrl(postLogoutRedirectUri) {
      validateURL(postLogoutRedirectUri);
      return client.endSessionUrl({ client_id: clientId, post_logout_redirect_uri: postLogoutRedirectUri });
    }
  };
}
