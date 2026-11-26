declare module 'oidc-provider/lib/helpers/validate_dpop.js' {
  import type { Provider, TokenEndpointGrantContext } from 'oidc-provider';

  interface DpopProof {
    thumbprint: string;
    jti: string;
    iat: number;
  }

  export default function validateDpop(
    provider: Provider,
    ctx: TokenEndpointGrantContext,
  ): Promise<DpopProof | undefined>;

  export function checkDpopReplay(
    provider: Provider,
    ctx: TokenEndpointGrantContext,
    proof: DpopProof,
    clientId: string,
  ): Promise<void>;
}
