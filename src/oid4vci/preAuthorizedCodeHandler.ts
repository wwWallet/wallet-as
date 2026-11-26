import validateDpop, { checkDpopReplay } from 'oidc-provider/lib/helpers/validate_dpop.js';
import config from '../config';
import { loadAttestationClientAuthenticationProfile } from '../services/attestationBasedClientAuthentication';
import { errors, type TokenEndpointGrantContext } from 'oidc-provider';
import {
  consumePreAuthorizedCode,
  type PreAuthorizedCodeStoreItem,
} from '../services/preAuthorizedCodeService';

type PreAuthorizedCodeGrantParams = {
  'pre-authorized_code': string;
  tx_code?: string | number;
};

export default async function preAuthorizedCodeHandler(
  ctx: TokenEndpointGrantContext<PreAuthorizedCodeGrantParams>,
) {
  const { provider, params } = ctx.oidc;

  const client = ctx.oidc.client;
  const { preAuthorizedGrant } = loadAttestationClientAuthenticationProfile(
    config.openid4vcProfile,
  );
  if (preAuthorizedGrant.requireWalletAttestation && !ctx.oidc.clientAttestation) {
    throw new errors.InvalidClient('Wallet Attestation is required for pre-authorized issuance');
  }

  const dpop = await validateDpop(provider, ctx);
  if (!dpop && (preAuthorizedGrant.requireDpop || client.dpopBoundAccessTokens)) {
    throw new errors.InvalidDpopProof('DPoP proof is required');
  }
  if (dpop) {
    await checkDpopReplay(provider, ctx, dpop, client.clientId);
  }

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

  if (dpop) {
    token.setThumbprint('jkt', dpop.thumbprint);
  }

  ctx.body = {
    access_token: await token.save(),
    token_type: dpop ? 'DPoP' : 'Bearer',
    expires_in: token.expiration,
  };
}

function validatePreAuthorizedCodeGrant(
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
