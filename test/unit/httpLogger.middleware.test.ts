import { Writable } from 'node:stream';
import express from 'express';
import request from 'supertest';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  HttpLoggerErrorMiddleware,
  HttpLoggerMiddleware,
} from '../../src/middlewares/httpLogger.middleware';

const { writeLog } = vi.hoisted(() => ({ writeLog: vi.fn() }));

vi.mock('../../src/config', () => ({ default: { basePath: '/as' } }));

vi.mock('../../src/logger', async () => {
  const { pino } = await import('pino');
  const sink = new Writable({
    write(chunk, _encoding, callback) {
      writeLog(JSON.parse(chunk.toString()));
      callback();
    },
  });
  return { logger: pino(sink) };
});

describe('HttpLoggerMiddleware', () => {
  beforeEach(() => writeLog.mockClear());

  it('classifies a forwarded error without logging its message or details', async () => {
    const app = express();
    app.set('env', 'test');
    app.use(HttpLoggerMiddleware);
    app.post('/as/interaction/:uid/login', (_req, _res, next) => {
      class SessionNotFound extends Error {}
      next(
        Object.assign(new SessionNotFound('private error message'), {
          status: 400,
          error_detail: 'private error detail',
        }),
      );
    });
    app.use(HttpLoggerErrorMiddleware);

    await request(app).post('/as/interaction/InteractionId/login').expect(400);

    expect(writeLog).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        level: 40,
        req: expect.objectContaining({ url: '/as/interaction/:uid/login' }),
        res: expect.objectContaining({ statusCode: 400 }),
        err: { type: 'SessionNotFound' },
      }),
    );
    expect(JSON.stringify(writeLog.mock.calls)).not.toContain('private error');
  });

  it('skips static asset requests under the base path and logs other routes', async () => {
    const app = express();
    app.use(HttpLoggerMiddleware);
    app.get('/as/styles/base.css', (_req, res) => res.sendStatus(200));
    app.head('/as/images/logo.png', (_req, res) => res.sendStatus(304));
    app.get('/as/icons/pid-card.svg', (_req, res) => res.sendStatus(200));

    await request(app).get('/as/styles/base.css?v=1').expect(200);
    await request(app).head('/as/images/logo.png').expect(304);
    await request(app).get('/as/icons/pid-card.svg').expect(200);
    await request(app).get('/as/styles/missing.css').expect(404);
    expect(writeLog).not.toHaveBeenCalled();

    await request(app).get('/as/missing').expect(404);
    expect(writeLog).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        level: 40,
        req: expect.objectContaining({ url: '/as/missing' }),
        res: expect.objectContaining({ statusCode: 404 }),
      }),
    );
  });

  it('sanitizes logged interaction paths and redirect data while preserving the response', async () => {
    const app = express();
    const redirect =
      'https://wallet.example/as/Auth/ResumeId?code=SecretCode&state=SecretState#SecretFragment';
    app.use(HttpLoggerMiddleware);
    app.post('/as/interaction/:uid/confirm', (_req, res) => res.redirect(redirect));

    const response = await request(app)
      .post('/as/Interaction/InteractionId/confirm?state=RequestState')
      .set('Referer', 'https://as.example/as/interaction/ReferrerId');

    expect(response.status).toBe(302);
    expect(response.headers.location).toBe(redirect);
    expect(writeLog).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        req: expect.objectContaining({
          url: '/as/interaction/:uid/confirm',
          query: { state: '[redacted]' },
          headers: expect.objectContaining({ referer: '[redacted]' }),
        }),
        res: expect.objectContaining({
          headers: expect.objectContaining({ location: 'https://wallet.example/as/auth/:uid' }),
        }),
      }),
    );
    expect(JSON.stringify(writeLog.mock.calls)).not.toMatch(
      /ResumeId|SecretCode|SecretState|SecretFragment|InteractionId|RequestState|ReferrerId/,
    );
  });
});
