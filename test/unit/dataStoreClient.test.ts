import { beforeEach, expect, it, vi } from 'vitest';
import { dataStoreClient } from '../../src/stores/dataStoreClient';

const { logError } = vi.hoisted(() => ({ logError: vi.fn() }));

vi.mock('iovalkey', async () => {
  const { EventEmitter } = await import('node:events');
  return { default: EventEmitter };
});
vi.mock('../../src/config', () => ({
  default: { dataStoreHost: 'localhost', dataStorePort: 6379 },
}));
vi.mock('../../src/logger', () => ({
  logger: { child: () => ({ error: logError }) },
}));

beforeEach(() => logError.mockClear());

it.each(['ECONNREFUSED', 'ETIMEDOUT', 'EMFILE', 'FUTURE_ERROR'])(
  'logs the %s code without raw error details',
  (code) => {
    const err = Object.assign(new Error('private command detail'), {
      code,
      command: { args: ['private command argument'] },
    });
    dataStoreClient.emit('error', err);

    expect(logError).toHaveBeenCalledExactlyOnceWith({ code }, 'Valkey client error');
  },
);

it.each(['NOAUTH', 'WRONGPASS'])('logs only the %s prefix from a reply error', (code) => {
  const err = Object.assign(new Error(`${code} private server detail`), { name: 'ReplyError' });
  dataStoreClient.emit('error', err);

  expect(logError).toHaveBeenCalledExactlyOnceWith({ code }, 'Valkey client error');
});

it.each(['private command detail', 'NOAUTH private non-reply detail'])(
  'uses the generic log for uncoded non-reply errors',
  (message) => {
    dataStoreClient.emit('error', new Error(message));

    expect(logError).toHaveBeenCalledExactlyOnceWith({}, 'Valkey client error');
  },
);
