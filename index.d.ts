import type { TokenSet, IdTokenClaims } from 'openid-client';

export interface Config {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  signingAlgorithm?: 'RS256' | 'ML-DSA-87';
}

export interface Transaction {
  state: string;
  nonce: string;
  verifier: string;
}

export interface VevosClient {
  start(): { url: string; transaction: Transaction };
  complete(callbackUrl: string, transaction: Transaction): Promise<{ tokens: TokenSet; claims: IdTokenClaims }>;
  logoutUrl(postLogoutRedirectUri: string): string;
}

export function createClient(config: Config): Promise<VevosClient>;
