import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { generateKeyPairSync, createSign, createHash } from 'node:crypto';
import { createClient } from './index.js';

test('OIDC login validates state, nonce and signature with mixed JWKS', async (t) => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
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
        { kty: 'AKP', alg: 'ML-DSA-87', kid: 'pq', pub: 'AA' },
        { ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: 'rsa' }
      ] }));
    } else if (req.url === '/oidc/token') {
      exchanges++;
      let body = '';
      for await (const chunk of req) body += chunk;
      const form = new URLSearchParams(body);
      assert.equal(form.get('client_id'), 'app');
      assert.equal(form.get('client_secret') ?? '', expectedSecret);
      assert.ok(form.get('code_verifier'));
      const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
      const code = form.get('code');
      const data = `${encode({ alg: 'RS256', kid: 'rsa' })}.${encode({
        iss: code === 'bad-issuer' ? 'https://other.example' : issuer,
        aud: code === 'bad-audience' ? 'other' : 'app', sub: 'user', nonce,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + (code === 'expired' ? -3600 : 60)
      })}`;
      const signature = createSign('RSA-SHA256').update(data).sign(privateKey);
      if (form.get('code') === 'bad-signature') signature[0] ^= 0xff;
      res.end(JSON.stringify({
        access_token: 'access', token_type: 'Bearer',
        id_token: `${data}.${signature.toString('base64url')}`
      }));
    } else {
      res.writeHead(404).end('{}');
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  issuer = `http://127.0.0.1:${server.address().port}`;
  for (const secret of ['', 'secret']) {
    expectedSecret = secret;
    const client = await createClient({ issuer, clientId: 'app', clientSecret: secret, redirectUri: `${issuer}/callback` });
    const { url, transaction } = client.start();
    const params = new URL(url).searchParams;
    assert.equal(params.get('code_challenge_method'), 'S256');
    assert.equal(params.get('code_challenge'), createHash('sha256').update(transaction.verifier).digest('base64url'));
    nonce = transaction.nonce;
    const callback = (state, code) => `${issuer}/callback?state=${state}&code=${code}`;
    const result = await client.complete(callback(transaction.state, 'ok'), transaction);
    assert.equal(result.claims.sub, 'user');
    const before = exchanges;
    await assert.rejects(client.complete(callback('wrong', 'ok'), transaction));
    assert.equal(exchanges, before);
    await assert.rejects(client.complete(`${callback(transaction.state, 'ok')}&code=second`, transaction));
    await assert.rejects(client.complete(`${callback(transaction.state, 'ok')}&id_token=unexpected`, transaction));
    assert.equal(exchanges, before);
    await assert.rejects(client.complete(callback(transaction.state, 'bad-signature'), transaction));
    for (const code of ['bad-issuer', 'bad-audience', 'expired']) {
      await assert.rejects(client.complete(callback(transaction.state, code), transaction));
    }
    nonce = 'wrong';
    await assert.rejects(client.complete(callback(transaction.state, 'ok'), transaction));
    assert.equal(new URL(client.logoutUrl(`${issuer}/signed-out`)).searchParams.get('client_id'), 'app');
  }
});

test('rejects insecure remote issuer', async () => {
  await assert.rejects(createClient({ issuer: 'http://example.com', clientId: 'app', redirectUri: 'http://localhost/callback' }));
});
