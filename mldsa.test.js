import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { webcrypto } from 'node:crypto';
import { createClient } from './index.js';

test('ML-DSA-87 validates signed ID tokens and pins the algorithm', async (t) => {
  let pair;
  try {
    pair = await webcrypto.subtle.generateKey('ML-DSA-87', true, ['sign', 'verify']);
  } catch (error) {
    if (error.name === 'NotSupportedError') {
      await assert.rejects(createClient({
        issuer: 'http://localhost:8080', clientId: 'app',
        redirectUri: 'http://localhost:3000/callback', signingAlgorithm: 'ML-DSA-87'
      }), /requires Node.js 24\.7/);
      t.skip('ML-DSA requires Node.js 24.7 or later with compatible OpenSSL');
      return;
    }
    throw error;
  }
  const jwk = await webcrypto.subtle.exportKey('jwk', pair.publicKey);
  let issuer, nonce, expectedSecret = '', exchanges = 0;
  const server = createServer(async (req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration') {
      res.end(JSON.stringify({
        issuer, authorization_endpoint: `${issuer}/oidc/authorize`,
        token_endpoint: `${issuer}/oidc/token`, jwks_uri: `${issuer}/.well-known/jwks.json`,
        end_session_endpoint: `${issuer}/oidc/logout`,
        id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-87']
      }));
    } else if (req.url === '/.well-known/jwks.json') {
      res.end(JSON.stringify({ keys: [
        { kty: 'RSA', kid: 'rsa', alg: 'RS256' },
        { ...jwk, kid: 'pq', use: 'sig' }
      ] }));
    } else if (req.url === '/oidc/token') {
      exchanges++;
      let body = '';
      for await (const chunk of req) body += chunk;
      const form = new URLSearchParams(body);
      assert.equal(form.get('client_id'), 'app');
      assert.equal(form.get('client_secret') ?? '', expectedSecret);
      assert.ok(form.get('code_verifier'));
      const code = form.get('code');
      const header = { alg: code === 'bad-algorithm' ? 'RS256' : 'ML-DSA-87', kid: code === 'unknown-kid' ? 'unknown' : 'pq' };
      if (code === 'critical') Object.assign(header, { crit: ['unknown'], unknown: true });
      const claims = {
        iss: code === 'bad-issuer' ? 'https://other.example' : issuer,
        aud: code === 'bad-audience' ? 'other' : code === 'bad-azp' ? ['app', 'other'] : 'app',
        sub: 'user', nonce, iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + (code === 'expired' ? -3600 : 60)
      };
      if (code === 'missing-iat') delete claims.iat;
      if (code === 'bad-azp') claims.azp = 'other';
      if (code === 'at-hash') claims.at_hash = 'unexpected';
      const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
      const data = `${encode(header)}.${encode(claims)}`;
      const signature = Buffer.from(await webcrypto.subtle.sign('ML-DSA-87', pair.privateKey, Buffer.from(data)));
      if (code === 'bad-signature') signature[0] ^= 0xff;
      res.end(JSON.stringify({ access_token: 'access', token_type: 'Bearer', id_token: `${data}.${signature.toString('base64url')}` }));
    } else {
      res.writeHead(404).end('{}');
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  issuer = `http://127.0.0.1:${server.address().port}`;
  const config = { issuer, clientId: 'app', redirectUri: `${issuer}/callback`, signingAlgorithm: 'ML-DSA-87' };
  const client = await createClient(config);
  const { transaction } = client.start();
  nonce = transaction.nonce;
  const callback = (state, code) => `${issuer}/callback?state=${state}&code=${code}`;
  assert.equal((await client.complete(callback(transaction.state, 'ok'), transaction)).claims.sub, 'user');
  const before = exchanges;
  await assert.rejects(client.complete(callback('wrong', 'ok'), transaction));
  assert.equal(exchanges, before);
  for (const code of ['bad-issuer', 'bad-audience', 'expired', 'missing-iat', 'bad-azp', 'unknown-kid', 'bad-algorithm', 'critical', 'bad-signature', 'at-hash']) {
    await assert.rejects(client.complete(callback(transaction.state, code), transaction), code);
  }
  nonce = 'wrong';
  await assert.rejects(client.complete(callback(transaction.state, 'ok'), transaction));
  nonce = transaction.nonce;
  const rsa = await createClient({ ...config, signingAlgorithm: 'RS256' });
  await assert.rejects(rsa.complete(callback(transaction.state, 'ok'), transaction));
  expectedSecret = 'secret';
  const confidential = await createClient({ ...config, clientSecret: expectedSecret });
  assert.equal((await confidential.complete(callback(transaction.state, 'ok'), transaction)).claims.sub, 'user');
  await assert.rejects(createClient({ ...config, signingAlgorithm: 'none' }));
});
