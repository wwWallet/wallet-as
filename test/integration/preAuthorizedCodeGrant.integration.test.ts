import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';

const mockConsumePreAuthorizedCode = vi.fn();

vi.mock('../../src/services/preAuthorizedCodeService', () => ({
  consumePreAuthorizedCode: mockConsumePreAuthorizedCode,
}));

async function createProof(htu: string) {
  const { privateKey, publicKey } = await generateKeyPair('ES256');

  return new SignJWT({ htm: 'POST', htu })
    .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: await exportJWK(publicKey) })
    .setJti(crypto.randomUUID())
    .setIssuedAt()
    .sign(privateKey);
}

describe('pre-authorized code grant', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    vi.resetModules();
    process.env = {
      ...originalEnv,
      SERVICE_URL: 'http://as.example.test',
      BASE_PATH: '',
      PRE_AUTHORIZED_CREDENTIAL_ISSUANCE: 'true',
      PRE_AUTHORIZED_CODE_API_URL: 'http://issuer.test',
      PRE_AUTHORIZED_CODE_API_BEARER_TOKEN: 'test-token',
    };

    mockConsumePreAuthorizedCode.mockResolvedValue({
      credential_configuration_ids: ['test-credential'],
      account_id: 'user-123',
      allow_refresh_token: false,
      tx_code: true,
      tx_value: '12345',
      scope: 'openid',
    });

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          credential_configurations_supported: {
            'test-credential': {
              scope: 'openid',
            },
          },
        }),
      }),
    );
  });

  afterEach(() => {
    process.env = originalEnv;
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it('issues an access token for a valid pre-authorized grant request', async () => {
    const { createApp } = await import('../../src/app');
    const { app, provider } = createApp();
    const proof = await createProof(provider.issuer + '/token');

    const res = await request(app)
      .post('/token')
      .set('Host', 'as.example.test')
      .type('form')
      .set('DPoP', proof)
      .send({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': 'test-code',
        tx_code: '12345',
      });

    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body.access_token).toBeDefined();
    expect(res.body.token_type).toBe('DPoP');
    expect(mockConsumePreAuthorizedCode).toHaveBeenCalledWith('test-code', '12345');

    const replay = await request(app)
      .post('/token')
      .set('Host', 'as.example.test')
      .type('form')
      .set('DPoP', proof)
      .send({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': 'another-code',
        tx_code: '12345',
      });

    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe('invalid_grant');
    expect(mockConsumePreAuthorizedCode).toHaveBeenCalledTimes(1);
  });

  it('rejects an invalid proof before consuming the code', async () => {
    const { createApp } = await import('../../src/app');
    const { app } = createApp();

    const res = await request(app)
      .post('/token')
      .set('Host', 'as.example.test')
      .type('form')
      .set('DPoP', 'invalid-proof')
      .send({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': 'test-code',
      });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_dpop_proof');
    expect(mockConsumePreAuthorizedCode).not.toHaveBeenCalled();
  });

  it('rejects an issuer error after forwarding the code and transaction code', async () => {
    mockConsumePreAuthorizedCode.mockResolvedValueOnce({ error: 'invalid_grant' });
    const { createApp } = await import('../../src/app');
    const { app, provider } = createApp();
    const proof = await createProof(provider.issuer + '/token');

    const res = await request(app)
      .post('/token')
      .set('Host', 'as.example.test')
      .type('form')
      .set('DPoP', proof)
      .send({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': 'another-code',
        tx_code: '12345',
      });

    expect(res.status).toBe(400);
    expect(res.body.access_token).toBeUndefined();
    expect(mockConsumePreAuthorizedCode).toHaveBeenLastCalledWith('another-code', '12345');
  });
});
