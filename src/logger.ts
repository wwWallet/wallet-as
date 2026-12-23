import { pino } from 'pino';

const CENSOR = '[redacted]';

const redactPaths = [
  'client_secret',
  'access_token',
  'refresh_token',
  'id_token',
  '["pre-authorized_code"]',
  'tx_code',
  '*.client_secret',
  '*.access_token',
  '*.refresh_token',
  '*.id_token',
  '*["pre-authorized_code"]',
  '*.tx_code',
];

export const logger = pino({
  level: process.env.LOG_LEVEL || 'info',

  redact: {
    paths: redactPaths,
    censor: CENSOR,
  },

  transport:
    process.env.NODE_ENV !== 'production'
      ? {
          target: 'pino-pretty',
          options: {
            colorize: true,
            messageFormat: '{if module}[{module}] {end}{msg}',
            ignore: 'pid,hostname,module',
          },
        }
      : undefined,
});
