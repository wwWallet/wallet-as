import { createHash } from 'node:crypto';
import Express from 'express';
import Provider from 'oidc-provider';
import IAccountSource from '../interfaces/IAccountSource';
import { createVctProviderFromEnv } from '../util/vctResolution';
import { getConsentPreviewDataUri, type IssuerDisplay } from '../util/consentPreview';
import { Authenticator } from '../authenticators';
import { prependToPath, type CredentialConfigurationSupported } from 'wallet-common';
import { logger } from '../logger';

const log = logger.child({ module: 'Interactions' });

export const DATA_URI_FALLBACK = '/images/fallback-credential.svg';

const vctEngine = createVctProviderFromEnv();

type ConsentPromptDetails = {
  missingOIDCScope?: string[];
  missingOIDCClaims?: string[];
  missingResourceScopes?: Record<string, string[]>;
};

type IssuerMetadata = {
  credential_configurations_supported?: Record<string, CredentialConfigurationSupported>;
};

export default (
  app: Express.Router,
  provider: Provider,
  _accountSource: IAccountSource,
  authenticator: Authenticator,
) => {
  const buildConsentResult = async (
    interaction: Awaited<ReturnType<typeof provider.interactionDetails>>,
  ) => {
    const {
      prompt: { name },
      params,
      session,
      grantId: existingGrantId,
    } = interaction;

    if (name !== 'consent') {
      throw new Error('Invalid prompt for consent completion');
    }

    const accountId = session?.accountId;
    if (!accountId) {
      throw new Error('Missing accountId in session');
    }

    const details = interaction.prompt.details as ConsentPromptDetails;
    let grantId = existingGrantId;
    let grant = grantId ? await provider.Grant.find(grantId) : undefined;

    const isNewGrant = !grant;
    if (!grant) {
      // establish a new grant if none exists or if lookup failed
      grant = new provider.Grant({
        accountId,
        clientId: params.client_id as string,
      });
    }

    if (details.missingOIDCScope) {
      grant.addOIDCScope(details.missingOIDCScope.join(' '));
    }
    if (details.missingOIDCClaims) {
      grant.addOIDCClaims(details.missingOIDCClaims);
    }
    const missingResourceScopes = details.missingResourceScopes;
    if (missingResourceScopes) {
      for (const [indicator, scopes] of Object.entries(missingResourceScopes)) {
        grant.addResourceScope(indicator, scopes.join(' '));
      }
    }

    grantId = await grant.save();

    const consent: { grantId?: string } = {};
    if (isNewGrant) {
      // we don't have to pass grantId to consent when modifying an existing one
      consent.grantId = grantId;
    }

    return { consent };
  };

  app.get('/interaction/:uid', async (req, res, next) => {
    try {
      const interaction = await provider.interactionDetails(req, res);
      const { uid, prompt, params } = interaction;

      const client = await provider.Client.find(params.client_id as string);
      const flow = createHash('sha256').update(uid).digest('hex').slice(0, 12);
      log.debug({ flow, prompt: prompt.name }, 'Handling interaction');
      let issuerMetadata: IssuerMetadata | null = null;
      let credentialConfigs: Array<{
        scope: string;
        vct: string | null;
        display: IssuerDisplay | null;
      }> = [];
      if (prompt.name === 'consent') {
        const issuerIdentifier = params.resource as string | undefined;
        const issuerMetadataUrl = prependToPath(
          issuerIdentifier ?? '',
          '.well-known/openid-credential-issuer',
        );
        if (issuerMetadataUrl) {
          try {
            const issuerMetadataResponse = await fetch(issuerMetadataUrl, {
              headers: {
                Accept: 'application/json',
              },
            });
            if (issuerMetadataResponse.ok) {
              issuerMetadata = (await issuerMetadataResponse.json()) as IssuerMetadata;
            }
            if (issuerMetadata) {
              const vctScope = String(params.scope || '')
                .trim()
                .split(/\s+/)
                .filter((scope) => scope !== 'openid')
                .join(' ');

              credentialConfigs = vctScope
                .split(' ')
                .filter(Boolean)
                .map((scope: string) => {
                  const configs = issuerMetadata?.credential_configurations_supported ?? {};
                  const cfg = Object.values(configs).find((candidate) => candidate.scope === scope);
                  return {
                    scope,
                    vct: cfg && 'vct' in cfg ? cfg.vct : null,
                    display: cfg?.credential_metadata?.display ?? null,
                  };
                });
            }
          } catch (err) {
            log.warn({ err }, 'Could not fetch issuer metadata');
          }
        }
      }

      switch (prompt.name) {
        case 'login': {
          return res.sendStatus(404);
        }
        case 'consent': {
          const shouldAutoApproveConsent =
            authenticator.shouldAutoApproveConsent?.(interaction) === true;
          if (shouldAutoApproveConsent) {
            const result = await buildConsentResult(interaction);
            await provider.interactionFinished(req, res, result, { mergeWithLastSubmission: true });
            return undefined;
          }

          const cfg0 = credentialConfigs[0];
          let dataUri = '/images/fallback-credential.svg';
          try {
            const preview = await getConsentPreviewDataUri({
              vctEngine,
              vct: cfg0?.vct,
              issuerDisplayArray: cfg0?.display,
              langs: ['en-US'],
            });
            dataUri = preview.dataUri || DATA_URI_FALLBACK;
          } catch (error) {
            log.warn({ err: error }, 'Could not generate AS consent credential preview');
          }

          return res.render('consent', {
            client,
            uid,
            details: prompt.details,
            params,
            credentialConfigs,
            dataUri,
            fallbackDataUri: DATA_URI_FALLBACK,
          });
        }
        default:
          return undefined;
      }
    } catch (err) {
      return next(err);
    }
  });

  app.post('/interaction/:uid/confirm', async (req, res, next) => {
    try {
      const interaction = await provider.interactionDetails(req, res);
      if (interaction.prompt.name !== 'consent') {
        return res.sendStatus(404);
      }
      const result = await buildConsentResult(interaction);
      await provider.interactionFinished(req, res, result, { mergeWithLastSubmission: true });
    } catch (err) {
      next(err);
    }
  });

  app.post('/interaction/:uid/abort', async (req, res, next) => {
    try {
      const result = {
        error: 'access_denied',
        error_description: 'End-User aborted interaction',
      };
      await provider.interactionFinished(req, res, result, { mergeWithLastSubmission: false });
    } catch (err) {
      next(err);
    }
  });
};
