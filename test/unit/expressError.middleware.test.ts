import type { RequestHandler, Router } from 'express';
import request from 'supertest';
import { beforeEach, expect, it, vi } from 'vitest';
import { createApp } from '../../src/app';

vi.mock('../../src/logger', () => ({
  logger: { child: () => ({ error: vi.fn(), warn: vi.fn(), info: vi.fn() }) },
}));

const { registerInteractions } = vi.hoisted(() => ({ registerInteractions: vi.fn() }));

vi.mock('../../src/middlewares/httpLogger.middleware', () => ({}));
vi.mock('../../src/routes/interactions', () => ({ default: registerInteractions }));
vi.mock('../../src/stores/dataStoreClient', () => ({ dataStoreClient: {} }));
vi.mock('../../src/config', async (importOriginal) => {
  const { default: config } = await importOriginal<typeof import('../../src/config')>();
  return { default: { ...config, basePath: '', logHttp: false } };
});

beforeEach(() => vi.clearAllMocks());

function appWithErrorRoute(handler: RequestHandler) {
  registerInteractions.mockImplementation((router: Router) => router.get('/test-error', handler));
  const { app } = createApp();
  app.set('env', 'production');
  return app;
}

it('preserves the error status and headers while omitting private details', async () => {
  const app = appWithErrorRoute((_req, _res, next) => {
    next(
      Object.assign(new Error('private error detail'), {
        status: 503,
        headers: { 'Retry-After': '60' },
      }),
    );
  });

  const res = await request(app).get('/test-error').expect(503).expect('Retry-After', '60');

  expect(res.text).not.toContain('private error detail');
});

it('closes a response if an error arrives after headers have been sent', async () => {
  const app = appWithErrorRoute((_req, res, next) => {
    res.write('partial response');
    setImmediate(() => next(new Error('late error')));
  });

  await expect(request(app).get('/test-error')).rejects.toMatchObject({ code: 'ECONNRESET' });
});
