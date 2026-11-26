import { PreAuthorizedCodeGrant } from 'wallet-common';
import config from '../config';

export interface PreAuthorizedCodeStoreItem extends PreAuthorizedCodeGrant {
  exp?: number;
  tx_value?: string | number;
  credential_configuration_ids?: string[];
  account_id?: string;
  scope?: string;
}

type PreAuthorizedCodeError = {
  error: string;
  error_description?: string;
};

export async function consumePreAuthorizedCode(
  code: string,
  token?: string | number,
): Promise<PreAuthorizedCodeStoreItem | PreAuthorizedCodeError> {
  const grantResponse = await fetch(`${config.preAuthorizedCodeApiUrl}/pre-authorized-code`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${config.preAuthorizedCodeApiBearerToken}`,
    },
    body: JSON.stringify({
      'pre-authorized_code': code,
      tx_code: token,
    }),
  });

  const responseBody: unknown = await grantResponse.json();
  if (
    !responseBody ||
    typeof responseBody !== 'object' ||
    (!grantResponse.ok && !('error' in responseBody))
  ) {
    return { error: 'Invalid response from the pre-authorized code API.' };
  }
  return responseBody as PreAuthorizedCodeStoreItem | PreAuthorizedCodeError;
}
