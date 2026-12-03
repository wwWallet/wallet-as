import type { Request, RequestHandler, Response } from 'express';
import { describe, expect, it, vi } from 'vitest';
import registerInteractions from '../../src/routes/interactions';

const { debug } = vi.hoisted(() => ({ debug: vi.fn() }));

vi.mock('../../src/logger', () => ({
  logger: { child: () => ({ debug }) },
}));

describe('interaction logging', () => {
  it('logs a stable flow fingerprint and prompt without logging the interaction data', async () => {
    const uid = 'test-interaction-uid';
    const router = { get: vi.fn<(path: string, handler: RequestHandler) => void>(), post: vi.fn() };
    const provider = {
      interactionDetails: vi.fn().mockResolvedValue({
        uid,
        prompt: { name: 'login' },
        params: { client_id: 'test-client', state: 'request-state' },
        session: { accountId: 'test-account' },
      }),
      Client: { find: vi.fn().mockResolvedValue({ client_secret: 'test-client-secret' }) },
    };
    type RegistrationArgs = Parameters<typeof registerInteractions>;
    registerInteractions(
      router as unknown as RegistrationArgs[0],
      provider as unknown as RegistrationArgs[1],
      {} as RegistrationArgs[2],
      {} as RegistrationArgs[3],
    );

    const [, handleInteraction] = router.get.mock.calls[0];
    const response = { sendStatus: vi.fn() } as unknown as Response;
    const next = vi.fn();
    await handleInteraction({} as Request, response, next);
    await handleInteraction({} as Request, response, next);

    expect(next).not.toHaveBeenCalled();
    expect(debug).toHaveBeenCalledTimes(2);
    expect(debug.mock.calls[0]).toEqual([
      { flow: expect.stringMatching(/^[0-9a-f]{12}$/), prompt: 'login' },
      'Handling interaction',
    ]);
    expect(debug.mock.calls[1]).toEqual(debug.mock.calls[0]);
  });
});
