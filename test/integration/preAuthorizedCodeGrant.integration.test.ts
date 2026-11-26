import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

const mockConsumePreAuthorizedCode = vi.fn();

vi.mock('../../src/services/preAuthorizedCodeService', () => ({
  consumePreAuthorizedCode: mockConsumePreAuthorizedCode,
}));

describe('pre-authorized code grant', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    vi.resetModules();
    process.env = {
      ...originalEnv,
      PRE_AUTHORIZED_CREDENTIAL_ISSUANCE: 'true',
      OPENID4VC_PROFILE: 'DEFAULT',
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

  it.each([
    { profile: 'DEFAULT', anonymous: true },
    { profile: 'WEBUILD', anonymous: false },
  ])(
    'advertises anonymous pre-authorized access under $profile as $anonymous',
    async ({ profile, anonymous }) => {
      process.env.OPENID4VC_PROFILE = profile;
      const { createApp } = await import('../../src/app');
      const { app } = createApp();

      const response = await request(app).get('/.well-known/openid-configuration').expect(200);
      expect(response.body['pre-authorized_grant_anonymous_access_supported']).toBe(anonymous);
    },
  );

  it('rejects anonymous WEBUILD redemption before consuming the code', async () => {
    process.env.OPENID4VC_PROFILE = 'WEBUILD';
    const { createApp } = await import('../../src/app');
    const { app } = createApp();

    const response = await request(app).post('/token').type('form').send({
      grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      'pre-authorized_code': 'test-code',
      tx_code: '12345',
    });

    expect(response.body.error).toBe('invalid_client');
    expect(mockConsumePreAuthorizedCode).not.toHaveBeenCalled();
  });

  it('issues an access token for a valid pre-authorized grant request', async () => {
    const { createApp } = await import('../../src/app');
    const { app } = createApp();

    const res = await request(app).post('/token').type('form').send({
      grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      'pre-authorized_code': 'test-code',
      tx_code: '12345',
    });

    expect(res.body).toMatchObject({ token_type: 'Bearer' });
    expect(res.status).toBe(200);
    expect(res.body.access_token).toBeDefined();
    expect(mockConsumePreAuthorizedCode).toHaveBeenCalledWith('test-code', '12345');
  });

  it('issues a DPoP token to a None client that sends a valid DPoP proof', async () => {
    const { createApp } = await import('../../src/app');
    const { app, provider } = createApp();
    const { privateKey, publicKey } = await generateKeyPair('ES256');
    const proof = await new SignJWT({ htm: 'POST', htu: 'https://as.example.test/token' })
      .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: await exportJWK(publicKey) })
      .setIssuedAt()
      .setJti(randomUUID())
      .sign(privateKey);

    const res = await request(app)
      .post('/token')
      .set('Host', 'as.example.test')
      .set('X-Forwarded-Proto', 'https')
      .set('DPoP', proof)
      .type('form')
      .send({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': 'test-code',
        client_id: '__pre-authorized_code_client__',
        tx_code: '12345',
      });

    expect(res.body).toMatchObject({ token_type: 'DPoP' });
    expect(res.status).toBe(200);
    expect((await provider.AccessToken.find(res.body.access_token))?.jkt).toEqual(
      expect.any(String),
    );
  });

  it('rejects an invalid DPoP proof before consuming the code', async () => {
    const { createApp } = await import('../../src/app');
    const { app } = createApp();

    const res = await request(app).post('/token').type('form').set('DPoP', 'invalid').send({
      grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      'pre-authorized_code': 'test-code',
      tx_code: '12345',
    });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_dpop_proof');
    expect(mockConsumePreAuthorizedCode).not.toHaveBeenCalled();
  });

  it('passes the pre-authorized code and transaction code to the issuer API', async () => {
    const { createApp } = await import('../../src/app');
    const { app } = createApp();

    await request(app).post('/token').type('form').send({
      grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      'pre-authorized_code': 'another-code',
      tx_code: '12345',
    });

    expect(mockConsumePreAuthorizedCode).toHaveBeenLastCalledWith('another-code', '12345');
  });
});
