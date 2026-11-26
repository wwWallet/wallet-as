import { errors, type TokenEndpointGrantContext } from 'oidc-provider';
import {
  consumePreAuthorizedCode,
  type PreAuthorizedCodeStoreItem,
} from '../services/preAuthorizedCodeService';

type PreAuthorizedCodeGrantParams = {
  'pre-authorized_code': string;
  tx_code?: string | number;
};

type GrantContext = TokenEndpointGrantContext<PreAuthorizedCodeGrantParams>;
type DpopProof = { thumbprint: string; jti: string };

// Custom grants use the same DPoP helpers as oidc-provider's built-in grants.
const { default: validateDpop, checkDpopReplay } =
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  require('oidc-provider/lib/helpers/validate_dpop.js') as {
    default: (
      provider: GrantContext['oidc']['provider'],
      ctx: GrantContext,
    ) => Promise<DpopProof | undefined>;
    checkDpopReplay: (
      provider: GrantContext['oidc']['provider'],
      ctx: GrantContext,
      proof: DpopProof,
      clientId: string,
    ) => Promise<void>;
  };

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

  if ('error' in grant && grant.error) {
    console.log(`Error consuming pre-authorized code: ${grant.error_description}`);
    throw new errors.InvalidRequest(grant.error);
  }
  const consumedGrant = grant as PreAuthorizedCodeStoreItem;

  validatePreAuthorizedCodeGrant(consumedGrant, tx_code);

  const scope = consumedGrant.scope;
  if (!scope) {
    throw new errors.InvalidGrant('Could not resolve scope from grant.');
  }

  const accountId = consumedGrant.account_id;
  if (!accountId) {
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

async function validatePreAuthorizedCodeGrant(
  grant: PreAuthorizedCodeStoreItem,
  txCodeReceived?: string | number,
) {
  if (!grant) {
    throw new errors.InvalidGrant('unknown pre-authorized code');
  }

  const expectedTxCodeStructure = grant?.tx_code;
  const expectedTxCodeValue = grant?.tx_value;
  const expectedExpDateMs = grant?.exp;

  if (expectedExpDateMs && expectedExpDateMs < Date.now()) {
    throw new errors.InvalidGrant('pre-authorized code has expired');
  }

  if (expectedTxCodeStructure) {
    if (!txCodeReceived) {
      throw new errors.InvalidRequest('tx_code required');
    }

    const txCodeValidationResult = String(txCodeReceived) === String(expectedTxCodeValue);

    if (txCodeValidationResult === false) {
      throw new errors.InvalidGrant('invalid tx_code');
    }
  }

  if (!expectedTxCodeStructure && txCodeReceived) {
    throw new errors.InvalidRequest('server does not expect tx_code');
  }
}
