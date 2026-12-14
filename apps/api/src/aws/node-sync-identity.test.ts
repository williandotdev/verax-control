import { parseNodeSyncAwsCredential } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { signNodeSyncAws, signNodeSyncAwsIdentity } from './node-sync-identity.js';

// Valores de exemplo, no formato (não são credenciais).
const CREDENTIALS = {
  accessKeyId: 'ASIAEXEMPLO0000000000',
  secretAccessKey: 'segredoDeExemploNaoReal0000000000000000',
  sessionToken: 'IQoJb3JpZ2luX2VjEXEMPLO+token/ABC==',
};
const AUDIENCE = 'https://conta.exemplo.com.br/v1/node-sync';
const NOW = new Date('2026-12-14T12:00:00.000Z');
/**
 * A mesma assinatura calculada pelo `signRequest` do plano de controle (`apps/control-plane/src/aws/sigv4.ts`, conferido
 * com o exemplo da documentação da AWS), com os mesmos cabeçalhos e o mesmo corpo: os dois lados assinam igual.
 */
const EXPECTED_SIGNATURE = '7af9c9072859361ac45e36c2cc73b6accd398c33614918dd26dc926b9a6fbb22';

describe('assinatura da identidade do nó na AWS', () => {
  it('assina o GetCallerIdentity com o audience e manda só o que o plano de controle precisa', () => {
    const value = signNodeSyncAws(CREDENTIALS, AUDIENCE, NOW);
    expect(parseNodeSyncAwsCredential(value)).toEqual({
      accessKeyId: CREDENTIALS.accessKeyId,
      amzDate: '20261214T120000Z',
      signature: EXPECTED_SIGNATURE,
      sessionToken: CREDENTIALS.sessionToken,
    });
    expect(value).not.toContain(CREDENTIALS.secretAccessKey);
  });

  it('outro audience dá outra assinatura', () => {
    const other = parseNodeSyncAwsCredential(
      signNodeSyncAws(CREDENTIALS, 'https://outro.exemplo.com.br/v1/node-sync', NOW),
    );
    expect(other?.signature).not.toBe(EXPECTED_SIGNATURE);
  });

  it('recusa uma credencial sem token de sessão (chave fixa)', () => {
    expect(() =>
      signNodeSyncAws(
        { accessKeyId: 'AKIAEXEMPLO0000000000', secretAccessKey: 'x'.repeat(40) },
        AUDIENCE,
        NOW,
      ),
    ).toThrow(/não é temporária/);
  });

  it('recusa uma credencial fora do formato', () => {
    expect(() =>
      signNodeSyncAws({ ...CREDENTIALS, accessKeyId: 'AKIAEXEMPLO0000000000' }, AUDIENCE, NOW),
    ).toThrow(/fora do formato/);
  });

  it('busca a credencial a cada chamada e respeita o cancelamento', async () => {
    let calls = 0;
    const credentials = () => {
      calls += 1;
      return Promise.resolve(CREDENTIALS);
    };
    const value = await signNodeSyncAwsIdentity(AUDIENCE, new AbortController().signal, {
      credentials,
      now: () => NOW,
    });
    expect(parseNodeSyncAwsCredential(value)?.signature).toBe(EXPECTED_SIGNATURE);
    const aborted = new AbortController();
    aborted.abort(new Error('parado'));
    await expect(signNodeSyncAwsIdentity(AUDIENCE, aborted.signal, { credentials })).rejects.toThrow(
      'parado',
    );
    expect(calls).toBe(1);
  });
});
