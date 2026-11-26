// Private oidc-provider helpers used by the custom pre-authorized grant.
declare module 'oidc-provider/lib/helpers/validate_dpop.js' {
  import type { Provider, TokenEndpointGrantContext } from 'oidc-provider';

  interface DpopProof {
    thumbprint: string;
    jti: string;
    iat: number;
  }

  export default function validateDpop<Params extends object>(
    provider: Provider,
    ctx: TokenEndpointGrantContext<Params>,
  ): Promise<DpopProof | undefined>;

  export function checkDpopReplay<Params extends object>(
    provider: Provider,
    ctx: TokenEndpointGrantContext<Params>,
    proof: DpopProof,
    clientId: string,
  ): Promise<void>;
}
