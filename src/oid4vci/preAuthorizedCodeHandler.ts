import { errors, type TokenEndpointGrantContext } from 'oidc-provider';
import validateDpop, { checkDpopReplay } from 'oidc-provider/lib/helpers/validate_dpop.js';
import { consumePreAuthorizedCode } from '../services/preAuthorizedCodeService';

type PreAuthorizedCodeGrantParams = {
  'pre-authorized_code': string;
  tx_code?: string | number;
};

type GrantContext = TokenEndpointGrantContext<PreAuthorizedCodeGrantParams>;

export default async function preAuthorizedCodeHandler(ctx: GrantContext) {
  const { provider, params } = ctx.oidc;

  const client = await provider.Client.find('__pre-authorized_code_client__');
  if (!client) {
    throw new errors.InvalidClient('Could not find pre-authorized_code client');
  }

  const proof = await validateDpop(provider, ctx);
  if (!proof) {
    throw new errors.InvalidGrant('DPoP proof JWT not provided');
  }
  await checkDpopReplay(provider, ctx, proof, client.clientId);

  const pre_authorized_code = params['pre-authorized_code'];
  const tx_code = params['tx_code'];

  const grant = await consumePreAuthorizedCode(pre_authorized_code, tx_code);

  if ('error' in grant) {
    console.log(`Error consuming pre-authorized code: ${grant.error_description}`);
    throw new errors.InvalidRequest(grant.error);
  }
  const scope = grant.scope;
  if (typeof scope !== 'string' || !scope.trim()) {
    throw new errors.InvalidGrant('Could not resolve scope from grant.');
  }

  const accountId = grant.account_id;
  if (typeof accountId !== 'string' || !accountId.trim()) {
    throw new errors.AccessDenied('invalid account_id');
  }

  const token = new provider.AccessToken({
    accountId,
    client,
    scope,
    gty: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
  } as ConstructorParameters<typeof provider.AccessToken>[0]);

  token.setThumbprint('jkt', proof.thumbprint);

  const accessToken = await token.save();

  const rt = new provider.RefreshToken({
    accountId,
    client,
    scope,
    jkt: proof.thumbprint,
  } as ConstructorParameters<typeof provider.RefreshToken>[0]);

  const refreshToken = await rt.save();

  ctx.body = {
    access_token: accessToken,
    token_type: token.tokenType,
    expires_in: token.expiration,
    refresh_token: refreshToken,
  };
}
