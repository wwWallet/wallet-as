import Valkey, { RedisOptions } from 'iovalkey';
import config from '../config';
import { logger } from '../logger';

const log = logger.child({ module: 'Valkey' });

const valkeyConfigOptions: RedisOptions = {
  host: config.dataStoreHost,
  port: config.dataStorePort,
};

if (config.dataStorePassword) {
  valkeyConfigOptions.password = config.dataStorePassword;
}

export const dataStoreClient = new Valkey(valkeyConfigOptions);

function extractAuthCodeFromReplyError(err: Error): 'NOAUTH' | 'WRONGPASS' | undefined {
  if (err.name !== 'ReplyError') return undefined;

  const prefix = err.message.split(' ', 1)[0];
  if (prefix === 'NOAUTH' || prefix === 'WRONGPASS') {
    return prefix;
  }

  return undefined;
}

dataStoreClient.on('error', (err: NodeJS.ErrnoException) => {
  const code = err.code ?? extractAuthCodeFromReplyError(err);
  log.error(typeof code === 'string' ? { code } : {}, 'Valkey client error');
});
