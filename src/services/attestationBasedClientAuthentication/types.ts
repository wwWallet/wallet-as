import type * as oidc from 'oidc-provider';

export type AttestationClientAuthenticationProfileId = 'DEFAULT' | 'WEBUILD';

export interface AttestationValidationInput {
  attestation: oidc.JWTVerificationResult;
}

export interface AttestationClientAuthenticationProfile {
  readonly id: AttestationClientAuthenticationProfileId;
  readonly preAuthorizedGrant: {
    readonly requireWalletAttestation: boolean;
    readonly requireDpop: boolean;
  };
  // Called after provider verification and shared validation.
  validate(input: AttestationValidationInput): Promise<void>;
}
