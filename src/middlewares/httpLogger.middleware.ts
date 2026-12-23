import type { ErrorRequestHandler } from 'express';
import { pinoHttp } from 'pino-http';
import config from '../config';
import { logger } from '../logger';

const staticAssetPrefixes = ['/styles/', '/images/', '/icons/'].map(
  (prefix) => config.basePath + prefix,
);

function sanitizeUrl(url: string) {
  const [path] = url.split(/[?#]/, 1);
  return path
    .replace(/\/interaction\/(?!authBroker\/callback$)[^/]+/gi, '/interaction/:uid')
    .replace(/\/auth\/[^/]+/gi, '/auth/:uid');
}

function serializeRes<T extends { headers?: Record<string, unknown> }>(res: T): T {
  const location = res.headers?.location;
  if (typeof location !== 'string') return res;
  return { ...res, headers: { ...res.headers, location: sanitizeUrl(location) } };
}

export const HttpLoggerErrorMiddleware: ErrorRequestHandler = (err: unknown, _req, res, next) => {
  res.err = err instanceof Error ? err : new Error();
  next(err);
};

export const HttpLoggerMiddleware = pinoHttp({
  logger: logger.child({ module: 'HTTP' }),

  autoLogging: {
    ignore: (req) => {
      const path = req.url?.split('?')[0] ?? '';
      return (
        (req.method === 'GET' || req.method === 'HEAD') &&
        staticAssetPrefixes.some((prefix) => path.startsWith(prefix))
      );
    },
  },

  customLogLevel: (_req, res, err) => {
    if (err || res.statusCode >= 500) return 'error';
    if (res.statusCode >= 400) return 'warn';
    return 'info';
  },

  serializers: {
    req: (req) => ({
      method: req.method,
      url: req.url && sanitizeUrl(req.url),
      query: req.query,
      headers: req.headers,
      remoteAddress: req.remoteAddress,
    }),
    res: serializeRes,
    err: (err) => ({ type: err.type }),
  },

  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      'req.headers.dpop',
      'req.headers.referer',
      'req.query.*',
      'res.headers["set-cookie"]',
    ],
    censor: '[redacted]',
  },
});
