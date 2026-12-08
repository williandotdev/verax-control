import { describe, expect, it } from 'vitest';
import { sharedEntry, signedList, testSigningKey } from '../../test/support/shared-intel.js';
import { openSharedIntelList } from './signed-list.js';

// Dados fictícios: IPs das faixas de documentação (RFC 5737); a chave é gerada no teste.
const NOW = new Date('2026-12-04T12:00:00.000Z');

describe('inteligência compartilhada: a lista que o nó aceita', () => {
  const key = testSigningKey();

  it('abre a lista assinada pela chave fixada, no contrato e dentro da validade', () => {
    const opened = openSharedIntelList(signedList(key, {}, NOW), NOW, [key.x]);
    expect(opened).toMatchObject({ ok: true, list: { version: '01JF0000000000000000000001' } });
  });

  it('sem a chave fixada (a lista padrão do código está vazia), recusa', () => {
    expect(openSharedIntelList(signedList(key, {}, NOW), NOW)).toEqual({
      ok: false,
      reason: 'untrusted_key',
    });
    const other = testSigningKey();
    expect(openSharedIntelList(signedList(other, {}, NOW), NOW, [key.x])).toEqual({
      ok: false,
      reason: 'untrusted_key',
    });
  });

  it('recusa o conteúdo trocado depois da assinatura', () => {
    const signed = signedList(key, {}, NOW);
    const tampered = Buffer.from(
      JSON.stringify({
        ...JSON.parse(Buffer.from(signed.payload, 'base64url').toString('utf8')),
        entries: [],
      }),
    ).toString('base64url');
    expect(openSharedIntelList({ ...signed, payload: tampered }, NOW, [key.x])).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
  });

  it('recusa a lista vencida e a que não segue o contrato, mesmo assinada', () => {
    expect(
      openSharedIntelList(signedList(key, { notAfter: '2026-12-04T12:00:00.000Z' }, NOW), NOW, [key.x]),
    ).toEqual({ ok: false, reason: 'expired' });
    const outside = signedList(key, { entries: [sharedEntry('203.0.113.0/24')] }, NOW);
    expect(openSharedIntelList(outside, NOW, [key.x])).toEqual({ ok: false, reason: 'invalid' });
    expect(openSharedIntelList({ nada: true }, NOW, [key.x])).toEqual({ ok: false, reason: 'invalid' });
    expect(openSharedIntelList(null, NOW, [key.x])).toEqual({ ok: false, reason: 'invalid' });
  });
});
