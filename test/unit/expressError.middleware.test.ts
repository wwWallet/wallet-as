import type { RequestHandler, Router } from 'express';
import request from 'supertest';
import { beforeEach, expect, it, vi } from 'vitest';
import { createApp } from '../../src/app';

const { logError, logWarn } = vi.hoisted(() => ({ logError: vi.fn(), logWarn: vi.fn() }));

vi.mock('../../src/logger', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/logger')>()),
  logger: { child: () => ({ error: logError, warn: logWarn, info: vi.fn() }) },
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

it('routes Express errors to Pino and preserves the error status and headers', async () => {
  const app = appWithErrorRoute((_req, _res, next) => {
    next(
      Object.assign(new Error('private error detail'), {
        status: 503,
        headers: { 'Retry-After': '60' },
      }),
    );
  });

  const res = await request(app).get('/test-error').expect(503).expect('Retry-After', '60');

  expect(res.text).toContain('Service Unavailable');
  expect(res.text).not.toContain('private error detail');
  expect(logError).toHaveBeenCalledExactlyOnceWith({ status: 503 }, 'Express request failed');
});

it('uses a valid statusCode when status is invalid and logs 4xx at warn', async () => {
  const app = appWithErrorRoute((_req, _res, next) => {
    next(Object.assign(new Error('private error detail'), { status: 200, statusCode: 400 }));
  });

  const res = await request(app).get('/test-error').expect(400);

  expect(res.text).toBe('Bad Request');
  expect(logWarn).toHaveBeenCalledExactlyOnceWith({ status: 400 }, 'Express request failed');
});

it('closes a response if an error arrives after headers have been sent', async () => {
  const app = appWithErrorRoute((_req, res, next) => {
    res.write('partial response');
    setImmediate(() => next(new Error('late error')));
  });

  await expect(request(app).get('/test-error')).rejects.toMatchObject({ code: 'ECONNRESET' });
  expect(logError).toHaveBeenLastCalledWith({ status: 500 }, 'Express request failed');
});
