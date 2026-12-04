import express, { type NextFunction, type Request, type Response } from 'express';
import config from './config';
import path from 'path';
import * as oidc from 'oidc-provider';
import interactions from './routes/interactions';
import { DemoAccountSource } from './account/DemoAccountSource';
import { FileAccountSource } from './account/FileAccountSource';
import { introspectionAllowedPolicy } from './util/introspectionHelpers';
import { interactionPolicies } from './policies/interactionPolicies';
import { issueRefreshToken } from './policies/issueRefreshToken';
import { loadAuthenticator } from './authenticators';
import {
  consumeIssuerStateForAuthorizationCode,
  saveIssuerStateForAuthorizationCode,
} from './stores/issuerStateStore';
import { dataStoreClient } from './stores/dataStoreClient';
import { createOidcValkeyAdapter } from './stores/OidcValkeyAdapter';
import preAuthorizedCodeHandler from './oid4vci/preAuthorizedCodeHandler';
import {
  HttpLoggerErrorMiddleware,
  HttpLoggerMiddleware,
} from './middlewares/httpLogger.middleware';
import { logger } from './logger';
const log = logger.child({ module: 'App' });
const providerLog = logger.child({ module: 'OIDCProvider' });

function isErrorStatus(status: unknown): status is number {
  return typeof status === 'number' && Number.isInteger(status) && status >= 400 && status <= 599;
}

export function createApp() {
  const app = express();

  if (config.logHttp) {
    app.use(HttpLoggerMiddleware);
  }

  app.set('trust proxy', true);
  const authenticator = loadAuthenticator(config.authenticator);
  // Keep templates alongside source for both ts-node and compiled runs.
  const viewsPath = path.join(__dirname, '../src/views');

  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  app.set('views', viewsPath);
  app.set('view engine', 'pug');
  const publicPath = path.join(process.cwd(), 'public');
  app.locals.displayName = config.displayName;
  app.locals.baseUrl = config.serviceUrl;
  app.locals.demoMode = config.demoUsername || false;
  app.locals.demoUsername = config.demoUsername;
  app.locals.demoPassword = config.demoPassword;

  const oidClients: oidc.ClientMetadata[] = [...config.oidClients];

  if (config.introspectionClient && config.introspectionClientSecret) {
    log.info('Adding introspection client');
    oidClients.push({
      client_id: config.introspectionClient,
      client_secret: config.introspectionClientSecret,
      redirect_uris: ['http://localhost'],
    });
  }

  const provider = new oidc.Provider(config.serviceUrl, {
    adapter: createOidcValkeyAdapter(dataStoreClient),
    clients: oidClients,
    jwks: config.oidcJwks,

    discovery: {
      ...(config.preAuthorizedCredentialIssuance
        ? {
            'pre-authorized_grant_anonymous_access_supported': true,
          }
        : {}),
    },
    scopes: config.scopes,
    interactions: {
      policy: interactionPolicies(),
      url(_ctx, interaction) {
        if (interaction.prompt.name === 'login') {
          const loginUrl = authenticator.getLoginInteractionUrl(interaction);
          if (loginUrl) {
            return loginUrl;
          }
          throw new Error(
            'No login interaction URL could be resolved from configured authenticator',
          );
        }
        return `${config.basePath}/interaction/${interaction.uid}`;
      },
    },
    features: {
      devInteractions: { enabled: false },
      introspection: {
        enabled: true,
        allowedPolicy: introspectionAllowedPolicy,
      },
      jwtResponseModes: {
        enabled: true,
      },
      pushedAuthorizationRequests: {
        enabled: true,
      },
      resourceIndicators: {
        enabled: true,
        async getResourceServerInfo(_ctx, resourceIndicator, _client) {
          if (!resourceIndicator || !config.trustedIssuers.includes(resourceIndicator)) {
            throw new oidc.errors.InvalidTarget();
          }

          return {
            scope: config.scopes.join(' '),
            audience: resourceIndicator,
          };
        },
        async defaultResource(_ctx, _client, oneOf) {
          if (oneOf && oneOf.length > 0) {
            return oneOf[0];
          }

          if (config.trustedIssuers.length > 0) {
            return config.trustedIssuers[0];
          }

          return [];
        },
        async useGrantedResource(_ctx, _model) {
          return true;
        },
      },
    },
    issueRefreshToken: issueRefreshToken,
    ttl: {
      AccessToken: config.ttl.accessToken,
      RefreshToken: config.ttl.refreshToken,
      AuthorizationCode: config.ttl.authorizationCode,
    },
    extraParams: ['issuer_state'],
    async extraTokenClaims(ctx, _token) {
      const issuerState = await consumeIssuerStateForAuthorizationCode(
        ctx.oidc.entities.AuthorizationCode?.jti,
      );
      return issuerState ? { issuer_state: issuerState } : undefined;
    },
  });
  provider.on('server_error', () => {
    providerLog.error('OIDC provider request failed');
  });
  // The provider typings overload on() for OIDC events and omit Koa's error event.
  const koaEvents: NodeJS.EventEmitter = provider;
  koaEvents.on('error', (err: Error & { status?: number; expose?: boolean }) => {
    if (err.status !== 404 && !err.expose) {
      providerLog.error('OIDC provider middleware failed');
    }
  });
  provider.on('authorization_code.saved', (authorizationCode) => {
    const issuerState = oidc.Provider.ctx?.oidc.params?.issuer_state;
    void saveIssuerStateForAuthorizationCode(authorizationCode.jti, issuerState);
  });
  provider.proxy = true;
  const accountSource = config.demoUsername ? new DemoAccountSource() : new FileAccountSource();

  const routesRoot = express.Router();
  routesRoot.use(express.static(publicPath));
  routesRoot.get('/', (_req, res) => res.render('index'));
  authenticator.registerRoutes(routesRoot, provider, accountSource);
  interactions(routesRoot, provider, accountSource, authenticator);

  if (config.preAuthorizedCredentialIssuance) {
    provider.registerGrantType(
      'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      preAuthorizedCodeHandler,
      ['pre-authorized_code', 'tx_code'],
      [],
    );

    routesRoot.post('/token', (req, _res, next) => {
      if (req.body?.grant_type === 'urn:ietf:params:oauth:grant-type:pre-authorized_code') {
        req.body.client_id = '__pre-authorized_code_client__';
      }

      next();
    });
  }

  routesRoot.use(provider.callback());
  app.use(config.basePath || '/', routesRoot);

  if (config.logHttp) {
    app.use(HttpLoggerErrorMiddleware);
  }

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    let errorStatus: number | undefined;
    let headers: unknown;
    if (typeof err === 'object' && err !== null) {
      if ('status' in err && isErrorStatus(err.status)) {
        errorStatus = err.status;
      } else if ('statusCode' in err && isErrorStatus(err.statusCode)) {
        errorStatus = err.statusCode;
      }

      if ('headers' in err) {
        headers = err.headers;
      }
    }

    let status = 500;
    if (errorStatus !== undefined) {
      status = errorStatus;
    } else if (isErrorStatus(res.statusCode)) {
      status = res.statusCode;
    }

    if (res.headersSent || status >= 500) {
      log.error({ status }, 'Express request failed');
    } else {
      log.warn({ status }, 'Express request failed');
    }

    if (res.headersSent) {
      // A response is already underway. Close it so the client sees the interruption.
      res.destroy();
      return;
    }

    res.removeHeader('Content-Encoding');
    res.removeHeader('Content-Language');
    res.removeHeader('Content-Range');

    if (errorStatus !== undefined && typeof headers === 'object' && headers !== null) {
      res.set(headers as Record<string, string | string[]>);
    }

    res.set('Content-Security-Policy', "default-src 'none'");
    res.set('X-Content-Type-Options', 'nosniff');
    res.sendStatus(status);
  });

  return { app, provider };
}

if (require.main === module) {
  process.on('unhandledRejection', (reason) => {
    log.fatal({ err: reason }, 'Unhandled promise rejection, exiting');
    logger.flush(() => process.exit(1));
  });

  process.on('uncaughtException', (err) => {
    log.fatal({ err }, 'Uncaught exception, exiting');
    logger.flush(() => process.exit(1));
  });

  const { app } = createApp();
  const port = process.env.PORT || 6060;
  app.listen(port, (err?: Error) => {
    if (err) {
      log.fatal({ err }, 'Server failed to bind, exiting');
      logger.flush(() => process.exit(1));
      return;
    }
    log.info({ url: config.serviceUrl, port }, `Server listening`);
  });
}
